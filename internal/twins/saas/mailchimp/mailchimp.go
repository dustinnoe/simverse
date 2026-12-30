package mailchimp

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time check that Twin satisfies core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

// Twin implements the Mailchimp Marketing API v3.0 SaaS twin across
// mailchimp.<tld> and us1.api.mailchimp.<tld>.
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

func defaultCredentials(tld string) []saasutil.Credential {
	ownerEmail := "admin@mailchimp." + tld
	return []saasutil.Credential{
		{
			ID:    "default-mailchimp-api-key",
			Kind:  saasutil.AuthKindAPIKey,
			Key:   DefaultAPIKey,
			Token: DefaultAPIKey,
			Owner: "Simverse Mailchimp Admin",
			Email: ownerEmail,
		},
		{
			ID:    "default-mailchimp-oauth-token",
			Kind:  saasutil.AuthKindOAuthAccess,
			Token: DefaultOAuthToken,
			Owner: "Simverse Mailchimp OAuth",
			Email: ownerEmail,
		},
		{
			ID:           "default-mailchimp-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        "Simverse Mailchimp App",
			Email:        ownerEmail,
		},
	}
}

// New constructs a new Mailchimp Marketing API v3.0 SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	if strings.TrimSpace(tld) == "" {
		tld = "simverse"
	}
	repo := st.NewRepository("mailchimp")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials(tld)),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin identifier.
func (t *Twin) Name() string { return "mailchimp" }

// Hostnames returns the virtual hostnames routed to this twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"mailchimp." + t.tld,
		"us1.api.mailchimp." + t.tld,
	}
}

// Handler returns the HTTP handler serving Mailchimp OAuth 2.0 and Marketing API v3.0.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset clears all persisted Mailchimp records, credentials, and webhook deliveries.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// AuthStore exposes the twin's persistent credential store for inspection and revocation.
func (t *Twin) AuthStore() *saasutil.AuthStore {
	return t.auth
}

// WebhookDeliveries returns all recorded outbound webhook delivery attempts.
func (t *Twin) WebhookDeliveries(ctx context.Context) ([]saasutil.WebhookDelivery, error) {
	return t.webhooks.ListDeliveries(ctx)
}

// SubscriberHash computes Mailchimp's documented subscriber_hash:
// the lowercase hexadecimal MD5 digest of the lowercased, trimmed email address.
func SubscriberHash(email string) string {
	sum := md5.Sum([]byte(strings.ToLower(strings.TrimSpace(email))))
	return hex.EncodeToString(sum[:])
}

func (t *Twin) apiBaseURL() string {
	return "https://us1.api.mailchimp." + t.tld + "/3.0"
}

func nowISO() string {
	return time.Now().UTC().Format(time.RFC3339)
}

func (t *Twin) nextID(ctx context.Context, name string, startAt int64) (int64, error) {
	var c counterRecord
	err := t.repo.Get(ctx, kindCounter, name, &c)
	if errors.Is(err, store.ErrNotFound) {
		c.Value = startAt
	} else if err != nil {
		return 0, err
	} else {
		c.Value++
	}
	if err := t.repo.Put(ctx, kindCounter, name, c); err != nil {
		return 0, err
	}
	return c.Value, nil
}

func (t *Twin) bumpCounter(ctx context.Context, name string, val int64) {
	if val <= 0 {
		return
	}
	var c counterRecord
	err := t.repo.Get(ctx, kindCounter, name, &c)
	if errors.Is(err, store.ErrNotFound) || (err == nil && val > c.Value) {
		c.Value = val
		_ = t.repo.Put(ctx, kindCounter, name, c)
	}
}

// -----------------------------------------------------------------------------
// RFC 7807 Problem JSON Helpers
// -----------------------------------------------------------------------------

func writeProblem(w http.ResponseWriter, status int, title, detail string, fieldErrors ...FieldError) {
	w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	w.WriteHeader(status)
	resp := ProblemError{
		Type:     errorDocsTypeURL,
		Title:    title,
		Status:   status,
		Detail:   detail,
		Instance: store.NewUUIDv7(),
		Errors:   fieldErrors,
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func writeAuthError(w http.ResponseWriter) {
	writeProblem(
		w,
		http.StatusUnauthorized,
		"API Key Invalid",
		"Your API key may be invalid, or you've attempted to access the wrong data center.",
	)
}

func writeNotFound(w http.ResponseWriter, detail string) {
	if detail == "" {
		detail = "The requested resource could not be found."
	}
	writeProblem(w, http.StatusNotFound, "Resource Not Found", detail)
}

func writeMethodNotAllowed(w http.ResponseWriter) {
	writeProblem(w, http.StatusMethodNotAllowed, "Method Not Allowed", "The requested HTTP method is not allowed for this resource.")
}

func writeInvalidResource(w http.ResponseWriter, detail string, errs ...FieldError) {
	if detail == "" {
		detail = "The resource submitted could not be validated."
	}
	writeProblem(w, http.StatusBadRequest, "Invalid Resource", detail, errs...)
}

// -----------------------------------------------------------------------------
// Authentication
// -----------------------------------------------------------------------------

// authenticate enforces Mailchimp's documented authentication schemes:
//  1. HTTP Basic Auth: <any_username>:<api_key> (username is ignored; password must be a valid API key)
//  2. OAuth 2.0: Authorization: Bearer <token> or Authorization: OAuth <token>
func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, bool) {
	scheme, _ := saasutil.ParseAuthHeader(r)
	switch {
	case strings.EqualFold(scheme, "Basic"):
		user, pass, ok := saasutil.ExtractBasic(r)
		if !ok || strings.TrimSpace(pass) == "" {
			return saasutil.Credential{}, false
		}
		return t.validateBasicAPIKey(r.Context(), user, pass)

	case strings.EqualFold(scheme, "Bearer"):
		tok, ok := saasutil.ExtractBearer(r)
		if !ok {
			return saasutil.Credential{}, false
		}
		return t.auth.ValidateToken(r.Context(), tok, saasutil.AuthKindOAuthAccess, saasutil.AuthKindBearer)

	case strings.EqualFold(scheme, "OAuth"):
		tok, ok := saasutil.ExtractSchemeToken(r, "OAuth")
		if !ok {
			return saasutil.Credential{}, false
		}
		return t.auth.ValidateToken(r.Context(), tok, saasutil.AuthKindOAuthAccess, saasutil.AuthKindBearer)

	default:
		return saasutil.Credential{}, false
	}
}

func (t *Twin) validateBasicAPIKey(ctx context.Context, user, pass string) (saasutil.Credential, bool) {
	creds, err := t.auth.ListEffective(ctx)
	if err != nil {
		return saasutil.Credential{}, false
	}
	for _, c := range creds {
		if c.Kind != saasutil.AuthKindAPIKey && c.Kind != saasutil.AuthKindBasic {
			continue
		}
		matched := false
		switch {
		case c.Token != "" && c.Token == pass:
			matched = true
		case c.Key != "" && c.Key == pass:
			matched = true
		case c.Password != "" && c.Password == pass && (c.Username == "" || c.Username == user):
			matched = true
		}
		if matched {
			if c.Revoked || c.IsExpired() {
				return c, false
			}
			return c, true
		}
	}
	return saasutil.Credential{}, false
}

// -----------------------------------------------------------------------------
// HTTP Routing
// -----------------------------------------------------------------------------

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if path == "" {
		path = "/"
	}

	// Unauthenticated root health probe only.
	if path == "/" && r.Method == http.MethodGet {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"service":     "simverse-mailchimp",
			"status":      "ok",
			"api_version": "3.0",
			"dc":          DefaultDataCenter,
		})
		return
	}

	trimmed := strings.TrimSuffix(path, "/")

	// OAuth 2.0 token exchange endpoint (validates client_id + client_secret inside HandleOAuth2Token).
	if trimmed == "/oauth2/token" {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
			TokenPrefix:   "mc_at_",
			RefreshPrefix: "mc_rt_",
			ExpiresIn:     3600,
		})
		return
	}

	// OAuth 2.0 metadata endpoint (requires OAuth/Bearer access token).
	if trimmed == "/oauth2/metadata" {
		t.mu.Lock()
		defer t.mu.Unlock()
		if r.Method != http.MethodGet {
			writeMethodNotAllowed(w)
			return
		}
		scheme, _ := saasutil.ParseAuthHeader(r)
		if !strings.EqualFold(scheme, "OAuth") && !strings.EqualFold(scheme, "Bearer") {
			writeAuthError(w)
			return
		}
		cred, ok := t.authenticate(r)
		if !ok {
			writeAuthError(w)
			return
		}
		email := cred.Email
		if email == "" {
			email = "admin@mailchimp." + t.tld
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"dc":           DefaultDataCenter,
			"role":         "owner",
			"accountname":  "Simverse Mailchimp",
			"user_id":      1001,
			"login":        map[string]any{"email": email, "login_id": 1001, "login_name": cred.Owner},
			"login_url":    "https://mailchimp." + t.tld,
			"api_endpoint": "https://us1.api.mailchimp." + t.tld,
		})
		return
	}

	// All /3.0/* API endpoints require valid Mailchimp authentication.
	t.mu.Lock()
	defer t.mu.Unlock()

	cred, ok := t.authenticate(r)
	if !ok {
		writeAuthError(w)
		return
	}

	if trimmed == "/3.0" {
		t.handleAPIRoot(w, r, cred)
		return
	}

	if !strings.HasPrefix(trimmed, "/3.0/") {
		writeNotFound(w, "The requested resource could not be found.")
		return
	}

	rel := strings.TrimPrefix(trimmed, "/3.0/")
	segs := strings.Split(rel, "/")

	switch segs[0] {
	case "ping":
		if len(segs) != 1 {
			writeNotFound(w, "")
			return
		}
		if r.Method != http.MethodGet {
			writeMethodNotAllowed(w)
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]string{
			"health_status": "Everything's Chimpy!",
		})
		return

	case "lists":
		t.routeLists(w, r, segs[1:])
		return

	case "campaigns":
		t.routeCampaigns(w, r, segs[1:])
		return

	default:
		writeNotFound(w, "The requested resource could not be found.")
	}
}

func (t *Twin) handleAPIRoot(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}
	members, _ := t.listAllMembers(r.Context())
	subCount := 0
	for _, m := range members {
		if m.Status == "subscribed" {
			subCount++
		}
	}
	email := cred.Email
	if email == "" {
		email = "admin@mailchimp." + t.tld
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"account_id":        "simverse-mc-acct-01",
		"login_id":          "1001",
		"account_name":      "Simverse Mailchimp",
		"email":             email,
		"first_name":        "Simverse",
		"last_name":         "Admin",
		"username":          "simverse-admin",
		"role":              "owner",
		"pricing_plan_type": "monthly",
		"total_subscribers": subCount,
		"_links": []Link{
			{Rel: "self", Href: t.apiBaseURL() + "/", Method: http.MethodGet},
			{Rel: "lists", Href: t.apiBaseURL() + "/lists", Method: http.MethodGet},
			{Rel: "campaigns", Href: t.apiBaseURL() + "/campaigns", Method: http.MethodGet},
		},
	})
}

// -----------------------------------------------------------------------------
// Lists / Audiences Routing & Handlers
// -----------------------------------------------------------------------------

func (t *Twin) routeLists(w http.ResponseWriter, r *http.Request, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListAudiences(w, r)
		case http.MethodPost:
			t.handleCreateAudience(w, r)
		default:
			writeMethodNotAllowed(w)
		}
	case 1:
		listID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetAudience(w, r, listID)
		case http.MethodPatch:
			t.handlePatchAudience(w, r, listID)
		case http.MethodDelete:
			t.handleDeleteAudience(w, r, listID)
		default:
			writeMethodNotAllowed(w)
		}
	default:
		listID := rest[0]
		sub := rest[1]
		subRest := rest[2:]
		switch sub {
		case "members":
			t.routeMembers(w, r, listID, subRest)
		case "segments":
			t.routeSegments(w, r, listID, subRest)
		case "webhooks":
			t.routeWebhooks(w, r, listID, subRest)
		default:
			writeNotFound(w, "")
		}
	}
}

func (t *Twin) listAllLists(ctx context.Context) ([]List, error) {
	recs, err := t.repo.List(ctx, kindList)
	if err != nil {
		return nil, err
	}
	out := make([]List, 0, len(recs))
	for _, rec := range recs {
		var l List
		if err := json.Unmarshal(rec.Payload, &l); err == nil {
			out = append(out, l)
		}
	}
	return out, nil
}

func (t *Twin) getList(ctx context.Context, listID string) (List, bool) {
	var l List
	if err := t.repo.Get(ctx, kindList, listID, &l); err != nil {
		return List{}, false
	}
	return l, true
}

func (t *Twin) enrichList(ctx context.Context, l List) List {
	members, _ := t.listMembersForList(ctx, l.ID)
	campaigns, _ := t.listAllCampaigns(ctx)

	var stats ListStats
	stats.MergeFieldCount = 4
	for _, m := range members {
		stats.TotalContacts++
		switch m.Status {
		case "subscribed":
			stats.MemberCount++
			if m.LastChanged > stats.LastSubDate {
				stats.LastSubDate = m.LastChanged
			}
		case "unsubscribed":
			stats.UnsubscribeCount++
			if m.LastChanged > stats.LastUnsubDate {
				stats.LastUnsubDate = m.LastChanged
			}
		case "cleaned":
			stats.CleanedCount++
		}
	}
	for _, c := range campaigns {
		if c.Recipients.ListID == l.ID {
			stats.CampaignCount++
			if c.SendTime > stats.CampaignLastSent {
				stats.CampaignLastSent = c.SendTime
			}
		}
	}
	l.Stats = stats
	if l.Modules == nil {
		l.Modules = []string{}
	}
	l.Links = []Link{
		{Rel: "self", Href: fmt.Sprintf("%s/lists/%s", t.apiBaseURL(), l.ID), Method: http.MethodGet},
		{Rel: "members", Href: fmt.Sprintf("%s/lists/%s/members", t.apiBaseURL(), l.ID), Method: http.MethodGet},
		{Rel: "segments", Href: fmt.Sprintf("%s/lists/%s/segments", t.apiBaseURL(), l.ID), Method: http.MethodGet},
		{Rel: "webhooks", Href: fmt.Sprintf("%s/lists/%s/webhooks", t.apiBaseURL(), l.ID), Method: http.MethodGet},
	}
	return l
}

func (t *Twin) handleListAudiences(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	lists, err := t.listAllLists(ctx)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	emailFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("email")))
	sinceCreated := strings.TrimSpace(r.URL.Query().Get("since_date_created"))
	beforeCreated := strings.TrimSpace(r.URL.Query().Get("before_date_created"))

	filtered := make([]List, 0, len(lists))
	for _, l := range lists {
		if sinceCreated != "" && l.DateCreated < sinceCreated {
			continue
		}
		if beforeCreated != "" && l.DateCreated > beforeCreated {
			continue
		}
		if emailFilter != "" {
			hash := SubscriberHash(emailFilter)
			if _, exists := t.getMember(ctx, l.ID, hash); !exists {
				continue
			}
		}
		filtered = append(filtered, t.enrichList(ctx, l))
	}

	count := saasutil.IntQuery(r, "count", 10, 1000)
	offset := saasutil.IntQuery(r, "offset", 0, 100000)
	page, _ := saasutil.PaginateSlice(filtered, offset, count)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"lists":       page,
		"total_items": len(filtered),
		"_links": []Link{
			{Rel: "self", Href: t.apiBaseURL() + "/lists", Method: http.MethodGet},
			{Rel: "create", Href: t.apiBaseURL() + "/lists", Method: http.MethodPost},
		},
	})
}

func (t *Twin) handleCreateAudience(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name                 string            `json:"name"`
		Contact              *ListContact      `json:"contact"`
		PermissionReminder   string            `json:"permission_reminder"`
		UseArchiveBar        bool              `json:"use_archive_bar"`
		CampaignDefaults     *CampaignDefaults `json:"campaign_defaults"`
		NotifyOnSubscribe    string            `json:"notify_on_subscribe"`
		NotifyOnUnsubscribe  string            `json:"notify_on_unsubscribe"`
		EmailTypeOption      bool              `json:"email_type_option"`
		Visibility           string            `json:"visibility"`
		DoubleOptin          bool              `json:"double_optin"`
		MarketingPermissions bool              `json:"marketing_permissions"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeInvalidResource(w, "Invalid JSON payload.")
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		writeInvalidResource(w, "The resource submitted could not be validated.", FieldError{
			Field:   "name",
			Message: "This value should not be blank.",
		})
		return
	}

	ctx := r.Context()
	id := saasutil.RandomID("", 5)
	webID, err := t.nextID(ctx, "list_web_id", 1001)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	contact := ListContact{
		Company:  "Simverse Inc.",
		Address1: "100 Main St",
		City:     "Atlanta",
		State:    "GA",
		Zip:      "30308",
		Country:  "US",
	}
	if body.Contact != nil {
		contact = *body.Contact
	}
	defaults := CampaignDefaults{
		FromName:  body.Name,
		FromEmail: "newsletter@mailchimp." + t.tld,
		Subject:   "",
		Language:  "en",
	}
	if body.CampaignDefaults != nil {
		defaults = *body.CampaignDefaults
		if defaults.Language == "" {
			defaults.Language = "en"
		}
	}
	perm := body.PermissionReminder
	if perm == "" {
		perm = "You are receiving this email because you opted in."
	}
	vis := body.Visibility
	if vis == "" {
		vis = "prv"
	}

	list := List{
		ID:                   id,
		WebID:                webID,
		Name:                 strings.TrimSpace(body.Name),
		Contact:              contact,
		PermissionReminder:   perm,
		UseArchiveBar:        body.UseArchiveBar,
		CampaignDefaults:     defaults,
		NotifyOnSubscribe:    body.NotifyOnSubscribe,
		NotifyOnUnsubscribe:  body.NotifyOnUnsubscribe,
		DateCreated:          nowISO(),
		EmailTypeOption:      body.EmailTypeOption,
		SubscribeURLShort:    fmt.Sprintf("http://eepurl.%s/%s", t.tld, id),
		SubscribeURLLong:     fmt.Sprintf("https://mailchimp.%s/subscribe?id=%s", t.tld, id),
		BeamerAddress:        fmt.Sprintf("%s@inbound.mailchimp.%s", id, t.tld),
		Visibility:           vis,
		DoubleOptin:          body.DoubleOptin,
		MarketingPermissions: body.MarketingPermissions,
		Modules:              []string{},
	}

	if err := t.repo.Put(ctx, kindList, list.ID, list); err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.enrichList(ctx, list))
}

func (t *Twin) handleGetAudience(w http.ResponseWriter, r *http.Request, listID string) {
	list, ok := t.getList(r.Context(), listID)
	if !ok {
		writeNotFound(w, fmt.Sprintf("List '%s' could not be found.", listID))
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.enrichList(r.Context(), list))
}

func (t *Twin) handlePatchAudience(w http.ResponseWriter, r *http.Request, listID string) {
	ctx := r.Context()
	list, ok := t.getList(ctx, listID)
	if !ok {
		writeNotFound(w, fmt.Sprintf("List '%s' could not be found.", listID))
		return
	}
	var patch map[string]any
	if err := saasutil.DecodeJSON(r, &patch); err != nil {
		writeInvalidResource(w, "Invalid JSON payload.")
		return
	}

	if v, ok := patch["name"].(string); ok {
		if strings.TrimSpace(v) == "" {
			writeInvalidResource(w, "The resource submitted could not be validated.", FieldError{Field: "name", Message: "This value should not be blank."})
			return
		}
		list.Name = strings.TrimSpace(v)
	}
	if v, ok := patch["permission_reminder"].(string); ok {
		list.PermissionReminder = v
	}
	if v, ok := patch["use_archive_bar"].(bool); ok {
		list.UseArchiveBar = v
	}
	if v, ok := patch["notify_on_subscribe"].(string); ok {
		list.NotifyOnSubscribe = v
	}
	if v, ok := patch["notify_on_unsubscribe"].(string); ok {
		list.NotifyOnUnsubscribe = v
	}
	if v, ok := patch["email_type_option"].(bool); ok {
		list.EmailTypeOption = v
	}
	if v, ok := patch["visibility"].(string); ok {
		list.Visibility = v
	}
	if v, ok := patch["double_optin"].(bool); ok {
		list.DoubleOptin = v
	}
	if v, ok := patch["marketing_permissions"].(bool); ok {
		list.MarketingPermissions = v
	}
	if rawContact, ok := patch["contact"]; ok {
		b, _ := json.Marshal(rawContact)
		var c ListContact
		if json.Unmarshal(b, &c) == nil {
			list.Contact = c
		}
	}
	if rawDef, ok := patch["campaign_defaults"]; ok {
		b, _ := json.Marshal(rawDef)
		var cd CampaignDefaults
		if json.Unmarshal(b, &cd) == nil {
			list.CampaignDefaults = cd
		}
	}

	if err := t.repo.Put(ctx, kindList, list.ID, list); err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.enrichList(ctx, list))
}

func (t *Twin) handleDeleteAudience(w http.ResponseWriter, r *http.Request, listID string) {
	ctx := r.Context()
	deleted, err := t.repo.Delete(ctx, kindList, listID)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	if !deleted {
		writeNotFound(w, fmt.Sprintf("List '%s' could not be found.", listID))
		return
	}

	// Cascade delete members, segments, and webhooks scoped to this list.
	if members, err := t.listMembersForList(ctx, listID); err == nil {
		for _, m := range members {
			_, _ = t.repo.Delete(ctx, kindMember, memberRecordKey(listID, m.ID))
		}
	}
	if segments, err := t.listSegmentsForList(ctx, listID); err == nil {
		for _, s := range segments {
			_, _ = t.repo.Delete(ctx, kindSegment, segmentRecordKey(listID, s.ID))
		}
	}
	if hooks, err := t.listWebhooksForList(ctx, listID); err == nil {
		for _, h := range hooks {
			_, _ = t.repo.Delete(ctx, kindWebhook, webhookRecordKey(listID, h.ID))
		}
	}

	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Members (Subscribers) & Tags Routing & Handlers
// -----------------------------------------------------------------------------

func memberRecordKey(listID, subHash string) string {
	return listID + ":" + strings.ToLower(strings.TrimSpace(subHash))
}

func normalizeSubscriberHash(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "@") {
		return SubscriberHash(s)
	}
	return strings.ToLower(s)
}

func validMemberStatus(s string) bool {
	switch s {
	case "subscribed", "unsubscribed", "cleaned", "pending", "transactional", "archived":
		return true
	default:
		return false
	}
}

func computeFullName(mergeFields map[string]any) string {
	fname := saasutil.StringParam(mergeFields, "FNAME")
	lname := saasutil.StringParam(mergeFields, "LNAME")
	return strings.TrimSpace(fname + " " + lname)
}

func (t *Twin) routeMembers(w http.ResponseWriter, r *http.Request, listID string, rest []string) {
	if _, ok := t.getList(r.Context(), listID); !ok {
		writeNotFound(w, fmt.Sprintf("List '%s' could not be found.", listID))
		return
	}

	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListMembers(w, r, listID)
		case http.MethodPost:
			t.handleCreateMember(w, r, listID)
		default:
			writeMethodNotAllowed(w)
		}
	case 1:
		subHash := normalizeSubscriberHash(rest[0])
		switch r.Method {
		case http.MethodGet:
			t.handleGetMember(w, r, listID, subHash)
		case http.MethodPatch:
			t.handlePatchMember(w, r, listID, subHash)
		case http.MethodPut:
			t.handlePutMember(w, r, listID, subHash)
		case http.MethodDelete:
			t.handleDeleteMember(w, r, listID, subHash)
		default:
			writeMethodNotAllowed(w)
		}
	case 2:
		subHash := normalizeSubscriberHash(rest[0])
		if rest[1] == "tags" {
			switch r.Method {
			case http.MethodGet:
				t.handleGetMemberTags(w, r, listID, subHash)
			case http.MethodPost:
				t.handleUpdateMemberTags(w, r, listID, subHash)
			default:
				writeMethodNotAllowed(w)
			}
			return
		}
		writeNotFound(w, "")
	case 3:
		subHash := normalizeSubscriberHash(rest[0])
		if rest[1] == "actions" && rest[2] == "delete-permanent" {
			if r.Method != http.MethodPost {
				writeMethodNotAllowed(w)
				return
			}
			t.handleDeleteMember(w, r, listID, subHash)
			return
		}
		writeNotFound(w, "")
	default:
		writeNotFound(w, "")
	}
}

func (t *Twin) listAllMembers(ctx context.Context) ([]Member, error) {
	recs, err := t.repo.List(ctx, kindMember)
	if err != nil {
		return nil, err
	}
	out := make([]Member, 0, len(recs))
	for _, rec := range recs {
		var m Member
		if err := json.Unmarshal(rec.Payload, &m); err == nil {
			out = append(out, m)
		}
	}
	return out, nil
}

func (t *Twin) listMembersForList(ctx context.Context, listID string) ([]Member, error) {
	all, err := t.listAllMembers(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Member, 0)
	for _, m := range all {
		if m.ListID == listID {
			out = append(out, m)
		}
	}
	return out, nil
}

func (t *Twin) getMember(ctx context.Context, listID, subHash string) (Member, bool) {
	var m Member
	if err := t.repo.Get(ctx, kindMember, memberRecordKey(listID, subHash), &m); err != nil {
		return Member{}, false
	}
	return m, true
}

func (t *Twin) enrichMember(m Member) Member {
	if m.MergeFields == nil {
		m.MergeFields = map[string]any{}
	}
	if m.Interests == nil {
		m.Interests = map[string]bool{}
	}
	if m.Tags == nil {
		m.Tags = []MemberTag{}
	}
	m.TagsCount = len(m.Tags)
	m.FullName = computeFullName(m.MergeFields)
	m.Links = []Link{
		{Rel: "self", Href: fmt.Sprintf("%s/lists/%s/members/%s", t.apiBaseURL(), m.ListID, m.ID), Method: http.MethodGet},
		{Rel: "parent", Href: fmt.Sprintf("%s/lists/%s/members", t.apiBaseURL(), m.ListID), Method: http.MethodGet},
		{Rel: "update", Href: fmt.Sprintf("%s/lists/%s/members/%s", t.apiBaseURL(), m.ListID, m.ID), Method: http.MethodPatch},
		{Rel: "upsert", Href: fmt.Sprintf("%s/lists/%s/members/%s", t.apiBaseURL(), m.ListID, m.ID), Method: http.MethodPut},
		{Rel: "delete", Href: fmt.Sprintf("%s/lists/%s/members/%s", t.apiBaseURL(), m.ListID, m.ID), Method: http.MethodDelete},
		{Rel: "tags", Href: fmt.Sprintf("%s/lists/%s/members/%s/tags", t.apiBaseURL(), m.ListID, m.ID), Method: http.MethodGet},
	}
	return m
}

func (t *Twin) parseIncomingTags(ctx context.Context, raw any) []MemberTag {
	if raw == nil {
		return nil
	}
	now := nowISO()
	b, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var strTags []string
	if err := json.Unmarshal(b, &strTags); err == nil {
		out := make([]MemberTag, 0, len(strTags))
		seen := make(map[string]bool)
		for _, name := range strTags {
			name = strings.TrimSpace(name)
			if name == "" || seen[strings.ToLower(name)] {
				continue
			}
			seen[strings.ToLower(name)] = true
			id, _ := t.nextID(ctx, "tag_id", 1)
			out = append(out, MemberTag{ID: id, Name: name, DateAdded: now})
		}
		return out
	}
	var objTags []MemberTag
	if err := json.Unmarshal(b, &objTags); err == nil {
		out := make([]MemberTag, 0, len(objTags))
		seen := make(map[string]bool)
		for _, tg := range objTags {
			name := strings.TrimSpace(tg.Name)
			if name == "" || seen[strings.ToLower(name)] {
				continue
			}
			seen[strings.ToLower(name)] = true
			if tg.ID == 0 {
				tg.ID, _ = t.nextID(ctx, "tag_id", 1)
			} else {
				t.bumpCounter(ctx, "tag_id", tg.ID)
			}
			if tg.DateAdded == "" {
				tg.DateAdded = now
			}
			tg.Name = name
			out = append(out, tg)
		}
		return out
	}
	return nil
}

func (t *Twin) handleListMembers(w http.ResponseWriter, r *http.Request, listID string) {
	members, err := t.listMembersForList(r.Context(), listID)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	q := r.URL.Query()
	statusFilter := strings.TrimSpace(q.Get("status"))
	emailTypeFilter := strings.TrimSpace(q.Get("email_type"))
	uniqueEmailID := strings.TrimSpace(q.Get("unique_email_id"))
	vipOnly := strings.EqualFold(strings.TrimSpace(q.Get("vip_only")), "true")
	sinceOpt := strings.TrimSpace(q.Get("since_timestamp_opt"))
	beforeOpt := strings.TrimSpace(q.Get("before_timestamp_opt"))
	sinceChanged := strings.TrimSpace(q.Get("since_last_changed"))
	beforeChanged := strings.TrimSpace(q.Get("before_last_changed"))

	filtered := make([]Member, 0, len(members))
	for _, m := range members {
		if statusFilter != "" && m.Status != statusFilter {
			continue
		}
		if emailTypeFilter != "" && m.EmailType != emailTypeFilter {
			continue
		}
		if uniqueEmailID != "" && m.UniqueEmailID != uniqueEmailID {
			continue
		}
		if vipOnly && !m.VIP {
			continue
		}
		if sinceOpt != "" && m.TimestampOpt < sinceOpt {
			continue
		}
		if beforeOpt != "" && m.TimestampOpt > beforeOpt {
			continue
		}
		if sinceChanged != "" && m.LastChanged < sinceChanged {
			continue
		}
		if beforeChanged != "" && m.LastChanged > beforeChanged {
			continue
		}
		filtered = append(filtered, t.enrichMember(m))
	}

	count := saasutil.IntQuery(r, "count", 10, 1000)
	offset := saasutil.IntQuery(r, "offset", 0, 100000)
	page, _ := saasutil.PaginateSlice(filtered, offset, count)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"members":     page,
		"list_id":     listID,
		"total_items": len(filtered),
		"_links": []Link{
			{Rel: "self", Href: fmt.Sprintf("%s/lists/%s/members", t.apiBaseURL(), listID), Method: http.MethodGet},
			{Rel: "create", Href: fmt.Sprintf("%s/lists/%s/members", t.apiBaseURL(), listID), Method: http.MethodPost},
		},
	})
}

func (t *Twin) handleCreateMember(w http.ResponseWriter, r *http.Request, listID string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeInvalidResource(w, "Invalid JSON payload.")
		return
	}

	email := strings.TrimSpace(saasutil.StringParam(body, "email_address"))
	status := strings.TrimSpace(saasutil.StringParam(body, "status"))

	var fieldErrs []FieldError
	if email == "" || !strings.Contains(email, "@") {
		fieldErrs = append(fieldErrs, FieldError{Field: "email_address", Message: "Please provide a valid email address."})
	}
	if !validMemberStatus(status) {
		fieldErrs = append(fieldErrs, FieldError{Field: "status", Message: "Status must be one of: subscribed, unsubscribed, cleaned, pending, transactional."})
	}
	if len(fieldErrs) > 0 {
		writeInvalidResource(w, "The resource submitted could not be validated.", fieldErrs...)
		return
	}

	ctx := r.Context()
	subHash := SubscriberHash(email)
	if _, exists := t.getMember(ctx, listID, subHash); exists {
		writeProblem(
			w,
			http.StatusBadRequest,
			"Member Exists",
			fmt.Sprintf("%s is already a list member. Use PUT to insert or update list members.", email),
		)
		return
	}

	m, err := t.buildNewMember(ctx, listID, email, status, body)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	if err := t.repo.Put(ctx, kindMember, memberRecordKey(listID, m.ID), m); err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	if m.Status == "subscribed" {
		t.fireMemberWebhook(ctx, listID, "subscribe", m, nil)
	}

	saasutil.WriteJSON(w, http.StatusOK, t.enrichMember(m))
}

func (t *Twin) buildNewMember(ctx context.Context, listID, email, status string, body map[string]any) (Member, error) {
	now := nowISO()
	webID, err := t.nextID(ctx, "member_web_id", 10001)
	if err != nil {
		return Member{}, err
	}
	emailType := strings.TrimSpace(saasutil.StringParam(body, "email_type"))
	if emailType == "" {
		emailType = "html"
	}

	mergeFields := map[string]any{}
	if mf, ok := body["merge_fields"].(map[string]any); ok {
		for k, v := range mf {
			mergeFields[k] = v
		}
	}
	interests := map[string]bool{}
	if rawInt, ok := body["interests"].(map[string]any); ok {
		for k, v := range rawInt {
			if b, ok := v.(bool); ok {
				interests[k] = b
			}
		}
	}
	vip, _ := body["vip"].(bool)
	var loc MemberLocation
	if rawLoc, ok := body["location"]; ok {
		b, _ := json.Marshal(rawLoc)
		_ = json.Unmarshal(b, &loc)
	}

	tags := t.parseIncomingTags(ctx, body["tags"])
	if tags == nil {
		tags = []MemberTag{}
	}

	tsOpt := strings.TrimSpace(saasutil.StringParam(body, "timestamp_opt"))
	if tsOpt == "" {
		tsOpt = now
	}
	tsSignup := strings.TrimSpace(saasutil.StringParam(body, "timestamp_signup"))

	return Member{
		ID:              SubscriberHash(email),
		EmailAddress:    email,
		UniqueEmailID:   saasutil.RandomID("", 5),
		FullName:        computeFullName(mergeFields),
		WebID:           webID,
		EmailType:       emailType,
		Status:          status,
		MergeFields:     mergeFields,
		Interests:       interests,
		IPSignup:        saasutil.StringParam(body, "ip_signup"),
		TimestampSignup: tsSignup,
		IPOpt:           saasutil.StringParam(body, "ip_opt"),
		TimestampOpt:    tsOpt,
		MemberRating:    2,
		LastChanged:     now,
		Language:        saasutil.StringParam(body, "language"),
		VIP:             vip,
		Location:        loc,
		Source:          "API - Generic",
		TagsCount:       len(tags),
		Tags:            tags,
		ListID:          listID,
	}, nil
}

func (t *Twin) handleGetMember(w http.ResponseWriter, r *http.Request, listID, subHash string) {
	m, ok := t.getMember(r.Context(), listID, subHash)
	if !ok {
		writeNotFound(w, "The requested resource could not be found.")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.enrichMember(m))
}

func (t *Twin) applyMemberPatch(ctx context.Context, listID string, m Member, body map[string]any) (updated Member, oldHash string, events []string, extras map[string]string, errResp *ProblemError) {
	oldHash = m.ID
	oldEmail := m.EmailAddress
	oldStatus := m.Status
	profileChanged := false
	extras = map[string]string{}

	if v, ok := body["email_address"].(string); ok {
		v = strings.TrimSpace(v)
		if v == "" || !strings.Contains(v, "@") {
			return m, oldHash, nil, nil, &ProblemError{
				Status: http.StatusBadRequest,
				Title:  "Invalid Resource",
				Detail: "The resource submitted could not be validated.",
				Errors: []FieldError{{Field: "email_address", Message: "Please provide a valid email address."}},
			}
		}
		if !strings.EqualFold(v, m.EmailAddress) {
			m.EmailAddress = v
			m.ID = SubscriberHash(v)
			events = append(events, "upemail")
			extras["old_email"] = oldEmail
			extras["new_email"] = v
			extras["old_id"] = oldHash
			extras["new_id"] = m.ID
		}
	}

	if v, ok := body["status"].(string); ok && strings.TrimSpace(v) != "" {
		v = strings.TrimSpace(v)
		if !validMemberStatus(v) {
			return m, oldHash, nil, nil, &ProblemError{
				Status: http.StatusBadRequest,
				Title:  "Invalid Resource",
				Detail: "The resource submitted could not be validated.",
				Errors: []FieldError{{Field: "status", Message: "Invalid member status."}},
			}
		}
		m.Status = v
	}

	if v, ok := body["email_type"].(string); ok && strings.TrimSpace(v) != "" {
		m.EmailType = strings.TrimSpace(v)
		profileChanged = true
	}
	if v, ok := body["language"].(string); ok {
		m.Language = v
		profileChanged = true
	}
	if v, ok := body["vip"].(bool); ok {
		m.VIP = v
		profileChanged = true
	}
	if v, ok := body["unsubscribe_reason"].(string); ok {
		m.UnsubscribeReason = v
	}
	if mf, ok := body["merge_fields"].(map[string]any); ok {
		if m.MergeFields == nil {
			m.MergeFields = map[string]any{}
		}
		for k, v := range mf {
			m.MergeFields[k] = v
		}
		profileChanged = true
	}
	if rawInt, ok := body["interests"].(map[string]any); ok {
		if m.Interests == nil {
			m.Interests = map[string]bool{}
		}
		for k, v := range rawInt {
			if b, ok := v.(bool); ok {
				m.Interests[k] = b
			}
		}
		profileChanged = true
	}
	if rawLoc, ok := body["location"]; ok {
		b, _ := json.Marshal(rawLoc)
		var loc MemberLocation
		if json.Unmarshal(b, &loc) == nil {
			m.Location = loc
			profileChanged = true
		}
	}
	if rawTags, exists := body["tags"]; exists {
		parsed := t.parseIncomingTags(ctx, rawTags)
		if parsed != nil {
			m.Tags = parsed
			m.TagsCount = len(parsed)
		}
		profileChanged = true
	}

	m.FullName = computeFullName(m.MergeFields)
	m.LastChanged = nowISO()

	if m.Status != oldStatus {
		switch m.Status {
		case "subscribed":
			events = append(events, "subscribe")
		case "unsubscribed":
			events = append(events, "unsubscribe")
			extras["action"] = "unsub"
			extras["reason"] = "manual"
		case "cleaned":
			events = append(events, "cleaned")
			extras["reason"] = "hard"
		}
	}
	if profileChanged {
		events = append(events, "profile")
	}
	return m, oldHash, events, extras, nil
}

func (t *Twin) handlePatchMember(w http.ResponseWriter, r *http.Request, listID, subHash string) {
	ctx := r.Context()
	m, ok := t.getMember(ctx, listID, subHash)
	if !ok {
		writeNotFound(w, "The requested resource could not be found.")
		return
	}
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeInvalidResource(w, "Invalid JSON payload.")
		return
	}

	updated, oldHash, events, extras, errResp := t.applyMemberPatch(ctx, listID, m, body)
	if errResp != nil {
		writeProblem(w, errResp.Status, errResp.Title, errResp.Detail, errResp.Errors...)
		return
	}

	if oldHash != updated.ID {
		_, _ = t.repo.Delete(ctx, kindMember, memberRecordKey(listID, oldHash))
	}
	if err := t.repo.Put(ctx, kindMember, memberRecordKey(listID, updated.ID), updated); err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	for _, ev := range events {
		t.fireMemberWebhook(ctx, listID, ev, updated, extras)
	}

	saasutil.WriteJSON(w, http.StatusOK, t.enrichMember(updated))
}

func (t *Twin) handlePutMember(w http.ResponseWriter, r *http.Request, listID, subHash string) {
	ctx := r.Context()
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeInvalidResource(w, "Invalid JSON payload.")
		return
	}

	// Existing member -> update in place.
	if existing, ok := t.getMember(ctx, listID, subHash); ok {
		updated, oldHash, events, extras, errResp := t.applyMemberPatch(ctx, listID, existing, body)
		if errResp != nil {
			writeProblem(w, errResp.Status, errResp.Title, errResp.Detail, errResp.Errors...)
			return
		}
		if oldHash != updated.ID {
			_, _ = t.repo.Delete(ctx, kindMember, memberRecordKey(listID, oldHash))
		}
		if err := t.repo.Put(ctx, kindMember, memberRecordKey(listID, updated.ID), updated); err != nil {
			writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
			return
		}
		for _, ev := range events {
			t.fireMemberWebhook(ctx, listID, ev, updated, extras)
		}
		saasutil.WriteJSON(w, http.StatusOK, t.enrichMember(updated))
		return
	}

	// New member -> create via upsert (uses status_if_new or falls back to status).
	email := strings.TrimSpace(saasutil.StringParam(body, "email_address"))
	status := strings.TrimSpace(saasutil.StringParam(body, "status_if_new"))
	if status == "" {
		status = strings.TrimSpace(saasutil.StringParam(body, "status"))
	}

	var fieldErrs []FieldError
	if email == "" || !strings.Contains(email, "@") {
		fieldErrs = append(fieldErrs, FieldError{Field: "email_address", Message: "Please provide a valid email address."})
	}
	if !validMemberStatus(status) {
		fieldErrs = append(fieldErrs, FieldError{Field: "status_if_new", Message: "status_if_new must be one of: subscribed, unsubscribed, cleaned, pending, transactional."})
	}
	if len(fieldErrs) > 0 {
		writeInvalidResource(w, "The resource submitted could not be validated.", fieldErrs...)
		return
	}

	m, err := t.buildNewMember(ctx, listID, email, status, body)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	if err := t.repo.Put(ctx, kindMember, memberRecordKey(listID, m.ID), m); err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	if m.Status == "subscribed" {
		t.fireMemberWebhook(ctx, listID, "subscribe", m, nil)
	}
	saasutil.WriteJSON(w, http.StatusOK, t.enrichMember(m))
}

func (t *Twin) handleDeleteMember(w http.ResponseWriter, r *http.Request, listID, subHash string) {
	ctx := r.Context()
	m, ok := t.getMember(ctx, listID, subHash)
	if !ok {
		writeNotFound(w, "The requested resource could not be found.")
		return
	}
	if _, err := t.repo.Delete(ctx, kindMember, memberRecordKey(listID, subHash)); err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	t.fireMemberWebhook(ctx, listID, "unsubscribe", m, map[string]string{
		"action": "delete",
		"reason": "manual",
	})
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleGetMemberTags(w http.ResponseWriter, r *http.Request, listID, subHash string) {
	m, ok := t.getMember(r.Context(), listID, subHash)
	if !ok {
		writeNotFound(w, "The requested resource could not be found.")
		return
	}
	tags := m.Tags
	if tags == nil {
		tags = []MemberTag{}
	}
	count := saasutil.IntQuery(r, "count", 10, 1000)
	offset := saasutil.IntQuery(r, "offset", 0, 100000)
	page, _ := saasutil.PaginateSlice(tags, offset, count)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"tags":        page,
		"total_items": len(tags),
		"_links": []Link{
			{Rel: "self", Href: fmt.Sprintf("%s/lists/%s/members/%s/tags", t.apiBaseURL(), listID, subHash), Method: http.MethodGet},
		},
	})
}

func (t *Twin) handleUpdateMemberTags(w http.ResponseWriter, r *http.Request, listID, subHash string) {
	ctx := r.Context()
	m, ok := t.getMember(ctx, listID, subHash)
	if !ok {
		writeNotFound(w, "The requested resource could not be found.")
		return
	}
	var body struct {
		Tags []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"tags"`
		IsSyncing bool `json:"is_syncing"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeInvalidResource(w, "Invalid JSON payload.")
		return
	}
	if len(body.Tags) == 0 {
		writeInvalidResource(w, "The resource submitted could not be validated.", FieldError{
			Field:   "tags",
			Message: "tags must contain at least one tag entry.",
		})
		return
	}

	now := nowISO()
	for _, change := range body.Tags {
		name := strings.TrimSpace(change.Name)
		status := strings.ToLower(strings.TrimSpace(change.Status))
		if name == "" || (status != "active" && status != "inactive") {
			writeInvalidResource(w, "The resource submitted could not be validated.", FieldError{
				Field:   "tags",
				Message: "Each tag requires a non-empty name and status of 'active' or 'inactive'.",
			})
			return
		}
		if status == "active" {
			found := false
			for _, existing := range m.Tags {
				if strings.EqualFold(existing.Name, name) {
					found = true
					break
				}
			}
			if !found {
				id, _ := t.nextID(ctx, "tag_id", 1)
				m.Tags = append(m.Tags, MemberTag{ID: id, Name: name, DateAdded: now})
			}
		} else {
			kept := make([]MemberTag, 0, len(m.Tags))
			for _, existing := range m.Tags {
				if !strings.EqualFold(existing.Name, name) {
					kept = append(kept, existing)
				}
			}
			m.Tags = kept
		}
	}

	m.TagsCount = len(m.Tags)
	m.LastChanged = now
	if err := t.repo.Put(ctx, kindMember, memberRecordKey(listID, m.ID), m); err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Segments Routing & Handlers
// -----------------------------------------------------------------------------

func segmentRecordKey(listID string, segID int64) string {
	return fmt.Sprintf("%s:%d", listID, segID)
}

func (t *Twin) routeSegments(w http.ResponseWriter, r *http.Request, listID string, rest []string) {
	if _, ok := t.getList(r.Context(), listID); !ok {
		writeNotFound(w, fmt.Sprintf("List '%s' could not be found.", listID))
		return
	}

	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListSegments(w, r, listID)
		case http.MethodPost:
			t.handleCreateSegment(w, r, listID)
		default:
			writeMethodNotAllowed(w)
		}
	case 1:
		segID, err := strconv.ParseInt(rest[0], 10, 64)
		if err != nil {
			writeNotFound(w, "The requested segment could not be found.")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleGetSegment(w, r, listID, segID)
		case http.MethodPatch:
			t.handlePatchSegment(w, r, listID, segID)
		case http.MethodDelete:
			t.handleDeleteSegment(w, r, listID, segID)
		default:
			writeMethodNotAllowed(w)
		}
	case 2:
		segID, err := strconv.ParseInt(rest[0], 10, 64)
		if err != nil || rest[1] != "members" {
			writeNotFound(w, "")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleListSegmentMembers(w, r, listID, segID)
		case http.MethodPost:
			t.handleAddSegmentMember(w, r, listID, segID)
		default:
			writeMethodNotAllowed(w)
		}
	case 3:
		segID, err := strconv.ParseInt(rest[0], 10, 64)
		if err != nil || rest[1] != "members" {
			writeNotFound(w, "")
			return
		}
		if r.Method != http.MethodDelete {
			writeMethodNotAllowed(w)
			return
		}
		t.handleRemoveSegmentMember(w, r, listID, segID, normalizeSubscriberHash(rest[2]))
	default:
		writeNotFound(w, "")
	}
}

func (t *Twin) listSegmentsForList(ctx context.Context, listID string) ([]storedSegment, error) {
	recs, err := t.repo.List(ctx, kindSegment)
	if err != nil {
		return nil, err
	}
	out := make([]storedSegment, 0)
	for _, rec := range recs {
		var s storedSegment
		if err := json.Unmarshal(rec.Payload, &s); err == nil && s.ListID == listID {
			out = append(out, s)
		}
	}
	return out, nil
}

func (t *Twin) getSegment(ctx context.Context, listID string, segID int64) (storedSegment, bool) {
	var s storedSegment
	if err := t.repo.Get(ctx, kindSegment, segmentRecordKey(listID, segID), &s); err != nil {
		return storedSegment{}, false
	}
	return s, true
}

func (t *Twin) enrichSegment(ctx context.Context, s storedSegment) Segment {
	seg := s.Segment
	if seg.Type == "static" {
		seg.MemberCount = len(s.StaticMembers)
	} else {
		// Saved segment: compute count from members matching simple status/tag conditions if any.
		members, _ := t.listMembersForList(ctx, seg.ListID)
		seg.MemberCount = countSavedSegmentMembers(members, seg.Options)
	}
	seg.Links = []Link{
		{Rel: "self", Href: fmt.Sprintf("%s/lists/%s/segments/%d", t.apiBaseURL(), seg.ListID, seg.ID), Method: http.MethodGet},
		{Rel: "parent", Href: fmt.Sprintf("%s/lists/%s/segments", t.apiBaseURL(), seg.ListID), Method: http.MethodGet},
		{Rel: "members", Href: fmt.Sprintf("%s/lists/%s/segments/%d/members", t.apiBaseURL(), seg.ListID, seg.ID), Method: http.MethodGet},
	}
	return seg
}

func countSavedSegmentMembers(members []Member, opts *SegmentOptions) int {
	if opts == nil || len(opts.Conditions) == 0 {
		return len(members)
	}
	matchAll := !strings.EqualFold(opts.Match, "any")
	count := 0
	for _, m := range members {
		matched := matchAll
		for _, cond := range opts.Conditions {
			ok := evalSegmentCondition(m, cond)
			if matchAll && !ok {
				matched = false
				break
			}
			if !matchAll && ok {
				matched = true
				break
			}
		}
		if matched {
			count++
		}
	}
	return count
}

func evalSegmentCondition(m Member, cond SegmentCondition) bool {
	valStr := strings.ToLower(strings.TrimSpace(fmt.Sprint(cond.Value)))
	field := strings.ToLower(strings.TrimSpace(cond.Field))
	op := strings.ToLower(strings.TrimSpace(cond.Op))

	var actual string
	switch field {
	case "email", "email_address":
		actual = strings.ToLower(m.EmailAddress)
	case "status":
		actual = strings.ToLower(m.Status)
	case "vip":
		actual = strconv.FormatBool(m.VIP)
	default:
		if v, ok := m.MergeFields[cond.Field]; ok {
			actual = strings.ToLower(fmt.Sprint(v))
		} else if v, ok := m.MergeFields[strings.ToUpper(cond.Field)]; ok {
			actual = strings.ToLower(fmt.Sprint(v))
		}
	}

	switch op {
	case "is", "eq", "":
		return actual == valStr
	case "not", "neq":
		return actual != valStr
	case "contains":
		return strings.Contains(actual, valStr)
	case "notcontain":
		return !strings.Contains(actual, valStr)
	default:
		return true
	}
}

func dedupeHashesFromEmails(emails []string) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(emails))
	for _, e := range emails {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		h := normalizeSubscriberHash(e)
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

func (t *Twin) handleListSegments(w http.ResponseWriter, r *http.Request, listID string) {
	ctx := r.Context()
	segs, err := t.listSegmentsForList(ctx, listID)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	typeFilter := strings.TrimSpace(r.URL.Query().Get("type"))
	sinceCreated := strings.TrimSpace(r.URL.Query().Get("since_created_at"))
	beforeCreated := strings.TrimSpace(r.URL.Query().Get("before_created_at"))

	filtered := make([]Segment, 0, len(segs))
	for _, s := range segs {
		if typeFilter != "" && s.Type != typeFilter {
			continue
		}
		if sinceCreated != "" && s.CreatedAt < sinceCreated {
			continue
		}
		if beforeCreated != "" && s.CreatedAt > beforeCreated {
			continue
		}
		filtered = append(filtered, t.enrichSegment(ctx, s))
	}

	count := saasutil.IntQuery(r, "count", 10, 1000)
	offset := saasutil.IntQuery(r, "offset", 0, 100000)
	page, _ := saasutil.PaginateSlice(filtered, offset, count)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"segments":    page,
		"list_id":     listID,
		"total_items": len(filtered),
		"_links": []Link{
			{Rel: "self", Href: fmt.Sprintf("%s/lists/%s/segments", t.apiBaseURL(), listID), Method: http.MethodGet},
			{Rel: "create", Href: fmt.Sprintf("%s/lists/%s/segments", t.apiBaseURL(), listID), Method: http.MethodPost},
		},
	})
}

func (t *Twin) handleCreateSegment(w http.ResponseWriter, r *http.Request, listID string) {
	var body struct {
		Name          string          `json:"name"`
		StaticSegment []string        `json:"static_segment"`
		Options       *SegmentOptions `json:"options"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeInvalidResource(w, "Invalid JSON payload.")
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		writeInvalidResource(w, "The resource submitted could not be validated.", FieldError{
			Field:   "name",
			Message: "This value should not be blank.",
		})
		return
	}

	ctx := r.Context()
	segID, err := t.nextID(ctx, "segment_id", 1001)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	segType := "static"
	if body.Options != nil && body.StaticSegment == nil {
		segType = "saved"
	}
	now := nowISO()
	stored := storedSegment{
		Segment: Segment{
			ID:        segID,
			Name:      strings.TrimSpace(body.Name),
			Type:      segType,
			CreatedAt: now,
			UpdatedAt: now,
			Options:   body.Options,
			ListID:    listID,
		},
		StaticMembers: dedupeHashesFromEmails(body.StaticSegment),
	}

	if err := t.repo.Put(ctx, kindSegment, segmentRecordKey(listID, segID), stored); err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.enrichSegment(ctx, stored))
}

func (t *Twin) handleGetSegment(w http.ResponseWriter, r *http.Request, listID string, segID int64) {
	s, ok := t.getSegment(r.Context(), listID, segID)
	if !ok {
		writeNotFound(w, "The requested segment could not be found.")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.enrichSegment(r.Context(), s))
}

func (t *Twin) handlePatchSegment(w http.ResponseWriter, r *http.Request, listID string, segID int64) {
	ctx := r.Context()
	s, ok := t.getSegment(ctx, listID, segID)
	if !ok {
		writeNotFound(w, "The requested segment could not be found.")
		return
	}
	var body struct {
		Name          *string         `json:"name"`
		StaticSegment []string        `json:"static_segment"`
		Options       *SegmentOptions `json:"options"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeInvalidResource(w, "Invalid JSON payload.")
		return
	}
	if body.Name != nil {
		if strings.TrimSpace(*body.Name) == "" {
			writeInvalidResource(w, "The resource submitted could not be validated.", FieldError{Field: "name", Message: "This value should not be blank."})
			return
		}
		s.Name = strings.TrimSpace(*body.Name)
	}
	if body.StaticSegment != nil {
		s.StaticMembers = dedupeHashesFromEmails(body.StaticSegment)
		s.Type = "static"
	}
	if body.Options != nil {
		s.Options = body.Options
		s.Type = "saved"
	}
	s.UpdatedAt = nowISO()

	if err := t.repo.Put(ctx, kindSegment, segmentRecordKey(listID, segID), s); err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.enrichSegment(ctx, s))
}

func (t *Twin) handleDeleteSegment(w http.ResponseWriter, r *http.Request, listID string, segID int64) {
	deleted, err := t.repo.Delete(r.Context(), kindSegment, segmentRecordKey(listID, segID))
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	if !deleted {
		writeNotFound(w, "The requested segment could not be found.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleListSegmentMembers(w http.ResponseWriter, r *http.Request, listID string, segID int64) {
	ctx := r.Context()
	s, ok := t.getSegment(ctx, listID, segID)
	if !ok {
		writeNotFound(w, "The requested segment could not be found.")
		return
	}
	members := make([]Member, 0)
	if s.Type == "static" {
		for _, hash := range s.StaticMembers {
			if m, exists := t.getMember(ctx, listID, hash); exists {
				members = append(members, t.enrichMember(m))
			}
		}
	} else {
		all, _ := t.listMembersForList(ctx, listID)
		for _, m := range all {
			if countSavedSegmentMembers([]Member{m}, s.Options) > 0 {
				members = append(members, t.enrichMember(m))
			}
		}
	}
	count := saasutil.IntQuery(r, "count", 10, 1000)
	offset := saasutil.IntQuery(r, "offset", 0, 100000)
	page, _ := saasutil.PaginateSlice(members, offset, count)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"members":     page,
		"total_items": len(members),
	})
}

func (t *Twin) handleAddSegmentMember(w http.ResponseWriter, r *http.Request, listID string, segID int64) {
	ctx := r.Context()
	s, ok := t.getSegment(ctx, listID, segID)
	if !ok {
		writeNotFound(w, "The requested segment could not be found.")
		return
	}
	var body struct {
		EmailAddress string `json:"email_address"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil || strings.TrimSpace(body.EmailAddress) == "" {
		writeInvalidResource(w, "Please provide a valid email_address.")
		return
	}
	hash := SubscriberHash(body.EmailAddress)
	m, exists := t.getMember(ctx, listID, hash)
	if !exists {
		writeNotFound(w, "Email address does not exist in this list.")
		return
	}
	found := false
	for _, h := range s.StaticMembers {
		if h == hash {
			found = true
			break
		}
	}
	if !found {
		s.StaticMembers = append(s.StaticMembers, hash)
		s.UpdatedAt = nowISO()
		_ = t.repo.Put(ctx, kindSegment, segmentRecordKey(listID, segID), s)
	}
	saasutil.WriteJSON(w, http.StatusOK, t.enrichMember(m))
}

func (t *Twin) handleRemoveSegmentMember(w http.ResponseWriter, r *http.Request, listID string, segID int64, subHash string) {
	ctx := r.Context()
	s, ok := t.getSegment(ctx, listID, segID)
	if !ok {
		writeNotFound(w, "The requested segment could not be found.")
		return
	}
	kept := make([]string, 0, len(s.StaticMembers))
	removed := false
	for _, h := range s.StaticMembers {
		if h == subHash {
			removed = true
			continue
		}
		kept = append(kept, h)
	}
	if !removed {
		writeNotFound(w, "Member is not part of this segment.")
		return
	}
	s.StaticMembers = kept
	s.UpdatedAt = nowISO()
	_ = t.repo.Put(ctx, kindSegment, segmentRecordKey(listID, segID), s)
	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Campaigns Routing & Handlers
// -----------------------------------------------------------------------------

func validCampaignType(s string) bool {
	switch s {
	case "regular", "plaintext", "absplit", "rss", "variate":
		return true
	default:
		return false
	}
}

func (t *Twin) routeCampaigns(w http.ResponseWriter, r *http.Request, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListCampaigns(w, r)
		case http.MethodPost:
			t.handleCreateCampaign(w, r)
		default:
			writeMethodNotAllowed(w)
		}
	case 1:
		campaignID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetCampaign(w, r, campaignID)
		case http.MethodPatch:
			t.handlePatchCampaign(w, r, campaignID)
		case http.MethodDelete:
			t.handleDeleteCampaign(w, r, campaignID)
		default:
			writeMethodNotAllowed(w)
		}
	case 2:
		campaignID := rest[0]
		if rest[1] == "content" {
			switch r.Method {
			case http.MethodGet:
				t.handleGetCampaignContent(w, r, campaignID)
			case http.MethodPut:
				t.handlePutCampaignContent(w, r, campaignID)
			default:
				writeMethodNotAllowed(w)
			}
			return
		}
		writeNotFound(w, "")
	case 3:
		campaignID := rest[0]
		if rest[1] == "actions" && rest[2] == "send" {
			if r.Method != http.MethodPost {
				writeMethodNotAllowed(w)
				return
			}
			t.handleSendCampaign(w, r, campaignID)
			return
		}
		writeNotFound(w, "")
	default:
		writeNotFound(w, "")
	}
}

func (t *Twin) listAllCampaigns(ctx context.Context) ([]Campaign, error) {
	recs, err := t.repo.List(ctx, kindCampaign)
	if err != nil {
		return nil, err
	}
	out := make([]Campaign, 0, len(recs))
	for _, rec := range recs {
		var c Campaign
		if err := json.Unmarshal(rec.Payload, &c); err == nil {
			out = append(out, c)
		}
	}
	return out, nil
}

func (t *Twin) getCampaign(ctx context.Context, campaignID string) (Campaign, bool) {
	var c Campaign
	if err := t.repo.Get(ctx, kindCampaign, campaignID, &c); err != nil {
		return Campaign{}, false
	}
	return c, true
}

func (t *Twin) computeCampaignRecipientCount(ctx context.Context, rec CampaignRecipients) int {
	if rec.ListID == "" {
		return 0
	}
	members, err := t.listMembersForList(ctx, rec.ListID)
	if err != nil {
		return 0
	}
	var staticSet map[string]bool
	var savedOpts *SegmentOptions
	if rec.SegmentOpts != nil && rec.SegmentOpts.SavedSegmentID > 0 {
		if seg, ok := t.getSegment(ctx, rec.ListID, rec.SegmentOpts.SavedSegmentID); ok {
			if seg.Type == "static" {
				staticSet = make(map[string]bool, len(seg.StaticMembers))
				for _, h := range seg.StaticMembers {
					staticSet[h] = true
				}
			} else {
				savedOpts = seg.Options
			}
		}
	} else if rec.SegmentOpts != nil && len(rec.SegmentOpts.Conditions) > 0 {
		savedOpts = &SegmentOptions{
			Match:      rec.SegmentOpts.Match,
			Conditions: rec.SegmentOpts.Conditions,
		}
	}

	count := 0
	for _, m := range members {
		if m.Status != "subscribed" {
			continue
		}
		if staticSet != nil && !staticSet[m.ID] {
			continue
		}
		if savedOpts != nil && countSavedSegmentMembers([]Member{m}, savedOpts) == 0 {
			continue
		}
		count++
	}
	return count
}

func (t *Twin) enrichCampaign(ctx context.Context, c Campaign) Campaign {
	if c.Status != "sent" && c.Recipients.ListID != "" {
		if l, ok := t.getList(ctx, c.Recipients.ListID); ok {
			c.Recipients.ListIsActive = true
			c.Recipients.ListName = l.Name
			c.Recipients.RecipientCount = t.computeCampaignRecipientCount(ctx, c.Recipients)
		} else {
			c.Recipients.ListIsActive = false
		}
	}
	c.Links = []Link{
		{Rel: "self", Href: fmt.Sprintf("%s/campaigns/%s", t.apiBaseURL(), c.ID), Method: http.MethodGet},
		{Rel: "parent", Href: t.apiBaseURL() + "/campaigns", Method: http.MethodGet},
		{Rel: "update", Href: fmt.Sprintf("%s/campaigns/%s", t.apiBaseURL(), c.ID), Method: http.MethodPatch},
		{Rel: "delete", Href: fmt.Sprintf("%s/campaigns/%s", t.apiBaseURL(), c.ID), Method: http.MethodDelete},
		{Rel: "content", Href: fmt.Sprintf("%s/campaigns/%s/content", t.apiBaseURL(), c.ID), Method: http.MethodGet},
		{Rel: "send", Href: fmt.Sprintf("%s/campaigns/%s/actions/send", t.apiBaseURL(), c.ID), Method: http.MethodPost},
	}
	return c
}

func (t *Twin) handleListCampaigns(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	campaigns, err := t.listAllCampaigns(ctx)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	q := r.URL.Query()
	typeFilter := strings.TrimSpace(q.Get("type"))
	statusFilter := strings.TrimSpace(q.Get("status"))
	listFilter := strings.TrimSpace(q.Get("list_id"))
	folderFilter := strings.TrimSpace(q.Get("folder_id"))
	sinceCreate := strings.TrimSpace(q.Get("since_create_time"))
	beforeCreate := strings.TrimSpace(q.Get("before_create_time"))
	sinceSend := strings.TrimSpace(q.Get("since_send_time"))
	beforeSend := strings.TrimSpace(q.Get("before_send_time"))

	filtered := make([]Campaign, 0, len(campaigns))
	for _, c := range campaigns {
		if typeFilter != "" && c.Type != typeFilter {
			continue
		}
		if statusFilter != "" && c.Status != statusFilter {
			continue
		}
		if listFilter != "" && c.Recipients.ListID != listFilter {
			continue
		}
		if folderFilter != "" && c.Settings.FolderID != folderFilter {
			continue
		}
		if sinceCreate != "" && c.CreateTime < sinceCreate {
			continue
		}
		if beforeCreate != "" && c.CreateTime > beforeCreate {
			continue
		}
		if sinceSend != "" && (c.SendTime == "" || c.SendTime < sinceSend) {
			continue
		}
		if beforeSend != "" && (c.SendTime == "" || c.SendTime > beforeSend) {
			continue
		}
		filtered = append(filtered, t.enrichCampaign(ctx, c))
	}

	count := saasutil.IntQuery(r, "count", 10, 1000)
	offset := saasutil.IntQuery(r, "offset", 0, 100000)
	page, _ := saasutil.PaginateSlice(filtered, offset, count)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"campaigns":   page,
		"total_items": len(filtered),
		"_links": []Link{
			{Rel: "self", Href: t.apiBaseURL() + "/campaigns", Method: http.MethodGet},
			{Rel: "create", Href: t.apiBaseURL() + "/campaigns", Method: http.MethodPost},
		},
	})
}

func (t *Twin) handleCreateCampaign(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Type        string              `json:"type"`
		Recipients  *CampaignRecipients `json:"recipients"`
		Settings    *CampaignSettings   `json:"settings"`
		Tracking    *CampaignTracking   `json:"tracking"`
		ContentType string              `json:"content_type"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeInvalidResource(w, "Invalid JSON payload.")
		return
	}
	if !validCampaignType(body.Type) {
		writeInvalidResource(w, "The resource submitted could not be validated.", FieldError{
			Field:   "type",
			Message: "type must be one of: regular, plaintext, absplit, rss, variate.",
		})
		return
	}

	ctx := r.Context()
	var rec CampaignRecipients
	if body.Recipients != nil {
		rec = *body.Recipients
		if rec.ListID != "" {
			list, ok := t.getList(ctx, rec.ListID)
			if !ok {
				writeInvalidResource(w, "The resource submitted could not be validated.", FieldError{
					Field:   "recipients.list_id",
					Message: fmt.Sprintf("List '%s' does not exist.", rec.ListID),
				})
				return
			}
			rec.ListIsActive = true
			rec.ListName = list.Name
			rec.RecipientCount = t.computeCampaignRecipientCount(ctx, rec)
		}
	}

	settings := CampaignSettings{
		Authenticate: true,
		AutoFooter:   false,
	}
	if body.Settings != nil {
		settings = *body.Settings
	}
	tracking := CampaignTracking{
		Opens:      true,
		HTMLClicks: true,
		TextClicks: false,
	}
	if body.Tracking != nil {
		tracking = *body.Tracking
	}
	contentType := body.ContentType
	if contentType == "" {
		contentType = "template"
	}

	id := saasutil.RandomID("", 5)
	webID, err := t.nextID(ctx, "campaign_web_id", 2001)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	c := Campaign{
		ID:             id,
		WebID:          webID,
		Type:           body.Type,
		CreateTime:     nowISO(),
		ArchiveURL:     fmt.Sprintf("http://eepurl.%s/%s", t.tld, id),
		LongArchiveURL: fmt.Sprintf("https://mailchimp.%s/campaigns/%s/archive", t.tld, id),
		Status:         "save",
		ContentType:    contentType,
		Resendable:     false,
		Recipients:     rec,
		Settings:       settings,
		Tracking:       tracking,
		DeliveryStatus: CampaignDeliveryStatus{Enabled: false},
	}

	if err := t.repo.Put(ctx, kindCampaign, c.ID, c); err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.enrichCampaign(ctx, c))
}

func (t *Twin) handleGetCampaign(w http.ResponseWriter, r *http.Request, campaignID string) {
	c, ok := t.getCampaign(r.Context(), campaignID)
	if !ok {
		writeNotFound(w, fmt.Sprintf("Campaign '%s' could not be found.", campaignID))
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.enrichCampaign(r.Context(), c))
}

func (t *Twin) handlePatchCampaign(w http.ResponseWriter, r *http.Request, campaignID string) {
	ctx := r.Context()
	c, ok := t.getCampaign(ctx, campaignID)
	if !ok {
		writeNotFound(w, fmt.Sprintf("Campaign '%s' could not be found.", campaignID))
		return
	}
	if c.Status == "sent" {
		writeProblem(w, http.StatusBadRequest, "Invalid Action", "Cannot update a campaign that has already been sent.")
		return
	}

	var body struct {
		Recipients *CampaignRecipients `json:"recipients"`
		Settings   map[string]any      `json:"settings"`
		Tracking   *CampaignTracking   `json:"tracking"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeInvalidResource(w, "Invalid JSON payload.")
		return
	}
	if body.Recipients != nil {
		rec := *body.Recipients
		if rec.ListID != "" {
			list, exists := t.getList(ctx, rec.ListID)
			if !exists {
				writeInvalidResource(w, "The resource submitted could not be validated.", FieldError{
					Field:   "recipients.list_id",
					Message: fmt.Sprintf("List '%s' does not exist.", rec.ListID),
				})
				return
			}
			rec.ListIsActive = true
			rec.ListName = list.Name
			rec.RecipientCount = t.computeCampaignRecipientCount(ctx, rec)
		}
		c.Recipients = rec
	}
	if body.Settings != nil {
		// Merge settings fields into existing settings.
		curBytes, _ := json.Marshal(c.Settings)
		var curMap map[string]any
		_ = json.Unmarshal(curBytes, &curMap)
		if curMap == nil {
			curMap = map[string]any{}
		}
		for k, v := range body.Settings {
			curMap[k] = v
		}
		mergedBytes, _ := json.Marshal(curMap)
		_ = json.Unmarshal(mergedBytes, &c.Settings)
	}
	if body.Tracking != nil {
		c.Tracking = *body.Tracking
	}

	if err := t.repo.Put(ctx, kindCampaign, c.ID, c); err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.enrichCampaign(ctx, c))
}

func (t *Twin) handleDeleteCampaign(w http.ResponseWriter, r *http.Request, campaignID string) {
	ctx := r.Context()
	deleted, err := t.repo.Delete(ctx, kindCampaign, campaignID)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	if !deleted {
		writeNotFound(w, fmt.Sprintf("Campaign '%s' could not be found.", campaignID))
		return
	}
	_, _ = t.repo.Delete(ctx, kindCampaignContent, campaignID)
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleGetCampaignContent(w http.ResponseWriter, r *http.Request, campaignID string) {
	ctx := r.Context()
	if _, ok := t.getCampaign(ctx, campaignID); !ok {
		writeNotFound(w, fmt.Sprintf("Campaign '%s' could not be found.", campaignID))
		return
	}
	var content CampaignContent
	if err := t.repo.Get(ctx, kindCampaignContent, campaignID, &content); errors.Is(err, store.ErrNotFound) {
		content = CampaignContent{}
	} else if err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	content.Links = []Link{
		{Rel: "self", Href: fmt.Sprintf("%s/campaigns/%s/content", t.apiBaseURL(), campaignID), Method: http.MethodGet},
		{Rel: "parent", Href: fmt.Sprintf("%s/campaigns/%s", t.apiBaseURL(), campaignID), Method: http.MethodGet},
	}
	saasutil.WriteJSON(w, http.StatusOK, content)
}

func (t *Twin) handlePutCampaignContent(w http.ResponseWriter, r *http.Request, campaignID string) {
	ctx := r.Context()
	c, ok := t.getCampaign(ctx, campaignID)
	if !ok {
		writeNotFound(w, fmt.Sprintf("Campaign '%s' could not be found.", campaignID))
		return
	}
	if c.Status == "sent" {
		writeProblem(w, http.StatusBadRequest, "Invalid Action", "Cannot edit content of a campaign that has already been sent.")
		return
	}
	var body struct {
		PlainText string `json:"plain_text"`
		HTML      string `json:"html"`
		URL       string `json:"url"`
		Template  *struct {
			ID       int64             `json:"id"`
			Sections map[string]string `json:"sections"`
		} `json:"template"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeInvalidResource(w, "Invalid JSON payload.")
		return
	}

	htmlBody := body.HTML
	if htmlBody == "" && body.Template != nil && len(body.Template.Sections) > 0 {
		keys := make([]string, 0, len(body.Template.Sections))
		for k := range body.Template.Sections {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, body.Template.Sections[k])
		}
		htmlBody = strings.Join(parts, "\n")
	}
	if htmlBody == "" && body.URL != "" {
		htmlBody = fmt.Sprintf("<html><body>Imported from %s</body></html>", body.URL)
	}

	content := CampaignContent{
		CampaignID:  campaignID,
		PlainText:   body.PlainText,
		HTML:        htmlBody,
		ArchiveHTML: htmlBody,
	}
	if err := t.repo.Put(ctx, kindCampaignContent, campaignID, content); err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	content.Links = []Link{
		{Rel: "self", Href: fmt.Sprintf("%s/campaigns/%s/content", t.apiBaseURL(), campaignID), Method: http.MethodGet},
		{Rel: "parent", Href: fmt.Sprintf("%s/campaigns/%s", t.apiBaseURL(), campaignID), Method: http.MethodGet},
	}
	saasutil.WriteJSON(w, http.StatusOK, content)
}

func (t *Twin) handleSendCampaign(w http.ResponseWriter, r *http.Request, campaignID string) {
	ctx := r.Context()
	c, ok := t.getCampaign(ctx, campaignID)
	if !ok {
		writeNotFound(w, fmt.Sprintf("Campaign '%s' could not be found.", campaignID))
		return
	}
	if c.Status == "sent" {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "This campaign has already been sent.")
		return
	}
	if c.Recipients.ListID == "" {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "Campaign is not ready to send: recipients.list_id is required.")
		return
	}
	list, exists := t.getList(ctx, c.Recipients.ListID)
	if !exists {
		writeProblem(w, http.StatusBadRequest, "Bad Request", fmt.Sprintf("Campaign target list '%s' does not exist.", c.Recipients.ListID))
		return
	}

	recipientCount := t.computeCampaignRecipientCount(ctx, c.Recipients)
	now := nowISO()

	c.Status = "sent"
	c.SendTime = now
	c.EmailsSent = recipientCount
	c.Recipients.ListIsActive = true
	c.Recipients.ListName = list.Name
	c.Recipients.RecipientCount = recipientCount
	c.DeliveryStatus = CampaignDeliveryStatus{
		Enabled:        true,
		CanCancel:      false,
		Status:         "sent",
		EmailsSent:     recipientCount,
		EmailsCanceled: 0,
	}

	if err := t.repo.Put(ctx, kindCampaign, c.ID, c); err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	t.fireCampaignWebhook(ctx, c)
	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Webhooks Routing, Handlers & Outbound Dispatch
// -----------------------------------------------------------------------------

func webhookRecordKey(listID, hookID string) string {
	return listID + ":" + hookID
}

func defaultWebhookEvents() WebhookEvents {
	return WebhookEvents{
		Subscribe:   true,
		Unsubscribe: true,
		Profile:     true,
		Cleaned:     true,
		Upemail:     true,
		Campaign:    true,
	}
}

func defaultWebhookSources() WebhookSources {
	return WebhookSources{
		User:  true,
		Admin: true,
		API:   true,
	}
}

func (t *Twin) routeWebhooks(w http.ResponseWriter, r *http.Request, listID string, rest []string) {
	if _, ok := t.getList(r.Context(), listID); !ok {
		writeNotFound(w, fmt.Sprintf("List '%s' could not be found.", listID))
		return
	}

	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListWebhooks(w, r, listID)
		case http.MethodPost:
			t.handleCreateWebhook(w, r, listID)
		default:
			writeMethodNotAllowed(w)
		}
	case 1:
		hookID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetWebhook(w, r, listID, hookID)
		case http.MethodPatch:
			t.handlePatchWebhook(w, r, listID, hookID)
		case http.MethodDelete:
			t.handleDeleteWebhook(w, r, listID, hookID)
		default:
			writeMethodNotAllowed(w)
		}
	default:
		writeNotFound(w, "")
	}
}

func (t *Twin) listWebhooksForList(ctx context.Context, listID string) ([]storedWebhook, error) {
	recs, err := t.repo.List(ctx, kindWebhook)
	if err != nil {
		return nil, err
	}
	out := make([]storedWebhook, 0)
	for _, rec := range recs {
		var h storedWebhook
		if err := json.Unmarshal(rec.Payload, &h); err == nil && h.ListID == listID {
			out = append(out, h)
		}
	}
	return out, nil
}

func (t *Twin) getWebhook(ctx context.Context, listID, hookID string) (storedWebhook, bool) {
	var h storedWebhook
	if err := t.repo.Get(ctx, kindWebhook, webhookRecordKey(listID, hookID), &h); err != nil {
		return storedWebhook{}, false
	}
	return h, true
}

func (t *Twin) enrichWebhook(h storedWebhook) Webhook {
	wh := h.Webhook
	wh.Links = []Link{
		{Rel: "self", Href: fmt.Sprintf("%s/lists/%s/webhooks/%s", t.apiBaseURL(), wh.ListID, wh.ID), Method: http.MethodGet},
		{Rel: "parent", Href: fmt.Sprintf("%s/lists/%s/webhooks", t.apiBaseURL(), wh.ListID), Method: http.MethodGet},
		{Rel: "update", Href: fmt.Sprintf("%s/lists/%s/webhooks/%s", t.apiBaseURL(), wh.ListID, wh.ID), Method: http.MethodPatch},
		{Rel: "delete", Href: fmt.Sprintf("%s/lists/%s/webhooks/%s", t.apiBaseURL(), wh.ListID, wh.ID), Method: http.MethodDelete},
	}
	return wh
}

func (t *Twin) handleListWebhooks(w http.ResponseWriter, r *http.Request, listID string) {
	hooks, err := t.listWebhooksForList(r.Context(), listID)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	out := make([]Webhook, 0, len(hooks))
	for _, h := range hooks {
		out = append(out, t.enrichWebhook(h))
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"webhooks":    out,
		"list_id":     listID,
		"total_items": len(out),
		"_links": []Link{
			{Rel: "self", Href: fmt.Sprintf("%s/lists/%s/webhooks", t.apiBaseURL(), listID), Method: http.MethodGet},
			{Rel: "create", Href: fmt.Sprintf("%s/lists/%s/webhooks", t.apiBaseURL(), listID), Method: http.MethodPost},
		},
	})
}

func (t *Twin) handleCreateWebhook(w http.ResponseWriter, r *http.Request, listID string) {
	var body struct {
		URL     string          `json:"url"`
		Events  *WebhookEvents  `json:"events"`
		Sources *WebhookSources `json:"sources"`
		Secret  string          `json:"secret"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeInvalidResource(w, "Invalid JSON payload.")
		return
	}
	targetURL := strings.TrimSpace(body.URL)
	parsedURL, err := url.Parse(targetURL)
	if targetURL == "" || err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		writeInvalidResource(w, "The resource submitted could not be validated.", FieldError{
			Field:   "url",
			Message: "Please provide a valid HTTP(S) webhook URL.",
		})
		return
	}

	events := defaultWebhookEvents()
	if body.Events != nil {
		events = *body.Events
	}
	sources := defaultWebhookSources()
	if body.Sources != nil {
		sources = *body.Sources
	}
	secret := strings.TrimSpace(body.Secret)
	if secret == "" {
		secret = DefaultWebhookSecret
	}

	stored := storedWebhook{
		Webhook: Webhook{
			ID:      saasutil.RandomID("", 5),
			URL:     targetURL,
			Events:  events,
			Sources: sources,
			ListID:  listID,
		},
		Secret: secret,
	}

	if err := t.repo.Put(r.Context(), kindWebhook, webhookRecordKey(listID, stored.ID), stored); err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.enrichWebhook(stored))
}

func (t *Twin) handleGetWebhook(w http.ResponseWriter, r *http.Request, listID, hookID string) {
	h, ok := t.getWebhook(r.Context(), listID, hookID)
	if !ok {
		writeNotFound(w, "The requested webhook could not be found.")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.enrichWebhook(h))
}

func (t *Twin) handlePatchWebhook(w http.ResponseWriter, r *http.Request, listID, hookID string) {
	ctx := r.Context()
	h, ok := t.getWebhook(ctx, listID, hookID)
	if !ok {
		writeNotFound(w, "The requested webhook could not be found.")
		return
	}
	var body struct {
		URL     *string         `json:"url"`
		Events  *WebhookEvents  `json:"events"`
		Sources *WebhookSources `json:"sources"`
		Secret  *string         `json:"secret"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeInvalidResource(w, "Invalid JSON payload.")
		return
	}
	if body.URL != nil {
		u := strings.TrimSpace(*body.URL)
		parsed, err := url.Parse(u)
		if u == "" || err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			writeInvalidResource(w, "The resource submitted could not be validated.", FieldError{
				Field:   "url",
				Message: "Please provide a valid HTTP(S) webhook URL.",
			})
			return
		}
		h.URL = u
	}
	if body.Events != nil {
		h.Events = *body.Events
	}
	if body.Sources != nil {
		h.Sources = *body.Sources
	}
	if body.Secret != nil {
		h.Secret = strings.TrimSpace(*body.Secret)
	}
	if err := t.repo.Put(ctx, kindWebhook, webhookRecordKey(listID, hookID), h); err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.enrichWebhook(h))
}

func (t *Twin) handleDeleteWebhook(w http.ResponseWriter, r *http.Request, listID, hookID string) {
	deleted, err := t.repo.Delete(r.Context(), kindWebhook, webhookRecordKey(listID, hookID))
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	if !deleted {
		writeNotFound(w, "The requested webhook could not be found.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func webhookMatchesEvent(h storedWebhook, eventType string) bool {
	if !h.Sources.API {
		return false
	}
	switch eventType {
	case "subscribe":
		return h.Events.Subscribe
	case "unsubscribe":
		return h.Events.Unsubscribe
	case "profile":
		return h.Events.Profile
	case "cleaned":
		return h.Events.Cleaned
	case "upemail":
		return h.Events.Upemail
	case "campaign":
		return h.Events.Campaign
	default:
		return false
	}
}

func (t *Twin) dispatchWebhookForm(h storedWebhook, eventType string, form url.Values) {
	body := []byte(form.Encode())
	secret := h.Secret
	if secret == "" {
		secret = DefaultWebhookSecret
	}
	sig := "sha256=" + saasutil.HMACSHA256Hex(secret, body)
	headers := map[string]string{
		"Content-Type":          "application/x-www-form-urlencoded",
		"User-Agent":            "MailChimp",
		"X-Mailchimp-Event":     eventType,
		"X-Mailchimp-Signature": sig,
	}
	t.webhooks.DispatchAsync(h.ID, eventType, h.URL, body, headers)
}

func (t *Twin) fireMemberWebhook(ctx context.Context, listID, eventType string, m Member, extras map[string]string) {
	hooks, err := t.listWebhooksForList(ctx, listID)
	if err != nil || len(hooks) == 0 {
		return
	}

	form := url.Values{}
	form.Set("type", eventType)
	form.Set("fired_at", time.Now().UTC().Format("2006-01-02 15:04:05"))
	form.Set("data[id]", m.UniqueEmailID)
	form.Set("data[list_id]", listID)
	form.Set("data[email]", m.EmailAddress)
	form.Set("data[email_type]", m.EmailType)
	form.Set("data[web_id]", strconv.FormatInt(m.WebID, 10))
	form.Set("data[merges][EMAIL]", m.EmailAddress)
	for k, v := range m.MergeFields {
		if v != nil {
			form.Set(fmt.Sprintf("data[merges][%s]", k), fmt.Sprint(v))
		}
	}
	for k, v := range extras {
		form.Set(fmt.Sprintf("data[%s]", k), v)
	}

	for _, h := range hooks {
		if webhookMatchesEvent(h, eventType) {
			t.dispatchWebhookForm(h, eventType, form)
		}
	}
}

func (t *Twin) fireCampaignWebhook(ctx context.Context, c Campaign) {
	if c.Recipients.ListID == "" {
		return
	}
	hooks, err := t.listWebhooksForList(ctx, c.Recipients.ListID)
	if err != nil || len(hooks) == 0 {
		return
	}
	form := url.Values{}
	form.Set("type", "campaign")
	form.Set("fired_at", time.Now().UTC().Format("2006-01-02 15:04:05"))
	form.Set("data[id]", c.ID)
	form.Set("data[subject]", c.Settings.SubjectLine)
	form.Set("data[status]", c.Status)
	form.Set("data[reason]", "")
	form.Set("data[list_id]", c.Recipients.ListID)

	for _, h := range hooks {
		if webhookMatchesEvent(h, "campaign") {
			t.dispatchWebhookForm(h, "campaign", form)
		}
	}
}

// -----------------------------------------------------------------------------
// Seeding
// -----------------------------------------------------------------------------

// Seed populates credentials, lists, members, segments, campaigns, and webhooks
// from scenario YAML/JSON data.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindOAuthAccess); err != nil {
		return fmt.Errorf("seed mailchimp auth: %w", err)
	}

	now := nowISO()

	// Seed audiences/lists.
	if rawLists, ok := data["lists"]; ok && rawLists != nil {
		b, err := json.Marshal(rawLists)
		if err != nil {
			return err
		}
		var items []List
		if err := json.Unmarshal(b, &items); err != nil {
			return fmt.Errorf("decode mailchimp lists: %w", err)
		}
		for _, l := range items {
			if l.ID == "" {
				l.ID = saasutil.RandomID("", 5)
			}
			if l.WebID == 0 {
				l.WebID, _ = t.nextID(ctx, "list_web_id", 1001)
			} else {
				t.bumpCounter(ctx, "list_web_id", l.WebID)
			}
			if l.DateCreated == "" {
				l.DateCreated = now
			}
			if l.Visibility == "" {
				l.Visibility = "prv"
			}
			if l.Modules == nil {
				l.Modules = []string{}
			}
			if err := t.repo.Put(ctx, kindList, l.ID, l); err != nil {
				return err
			}
		}
	}

	// Seed members.
	if rawMembers, ok := data["members"]; ok && rawMembers != nil {
		b, err := json.Marshal(rawMembers)
		if err != nil {
			return err
		}
		var items []map[string]any
		if err := json.Unmarshal(b, &items); err != nil {
			return fmt.Errorf("decode mailchimp members: %w", err)
		}
		for _, item := range items {
			listID := saasutil.StringParam(item, "list_id")
			email := saasutil.StringParam(item, "email_address")
			if listID == "" || email == "" {
				continue
			}
			status := saasutil.StringParam(item, "status")
			if !validMemberStatus(status) {
				status = "subscribed"
			}
			m, err := t.buildNewMember(ctx, listID, email, status, item)
			if err != nil {
				return err
			}
			if err := t.repo.Put(ctx, kindMember, memberRecordKey(listID, m.ID), m); err != nil {
				return err
			}
		}
	}

	// Seed segments.
	if rawSegs, ok := data["segments"]; ok && rawSegs != nil {
		b, err := json.Marshal(rawSegs)
		if err != nil {
			return err
		}
		var items []struct {
			ID            int64           `json:"id"`
			ListID        string          `json:"list_id"`
			Name          string          `json:"name"`
			Type          string          `json:"type"`
			StaticSegment []string        `json:"static_segment"`
			Options       *SegmentOptions `json:"options"`
		}
		if err := json.Unmarshal(b, &items); err != nil {
			return fmt.Errorf("decode mailchimp segments: %w", err)
		}
		for _, item := range items {
			if item.ListID == "" || item.Name == "" {
				continue
			}
			segID := item.ID
			if segID == 0 {
				segID, _ = t.nextID(ctx, "segment_id", 1001)
			} else {
				t.bumpCounter(ctx, "segment_id", segID)
			}
			segType := item.Type
			if segType == "" {
				if item.Options != nil && len(item.StaticSegment) == 0 {
					segType = "saved"
				} else {
					segType = "static"
				}
			}
			stored := storedSegment{
				Segment: Segment{
					ID:        segID,
					Name:      item.Name,
					Type:      segType,
					CreatedAt: now,
					UpdatedAt: now,
					Options:   item.Options,
					ListID:    item.ListID,
				},
				StaticMembers: dedupeHashesFromEmails(item.StaticSegment),
			}
			if err := t.repo.Put(ctx, kindSegment, segmentRecordKey(item.ListID, segID), stored); err != nil {
				return err
			}
		}
	}

	// Seed campaigns (including optional inline html / plain_text content).
	if rawCamps, ok := data["campaigns"]; ok && rawCamps != nil {
		b, err := json.Marshal(rawCamps)
		if err != nil {
			return err
		}
		var items []struct {
			Campaign
			HTML      string `json:"html"`
			PlainText string `json:"plain_text"`
		}
		if err := json.Unmarshal(b, &items); err != nil {
			return fmt.Errorf("decode mailchimp campaigns: %w", err)
		}
		for _, item := range items {
			c := item.Campaign
			if c.ID == "" {
				c.ID = saasutil.RandomID("", 5)
			}
			if c.WebID == 0 {
				c.WebID, _ = t.nextID(ctx, "campaign_web_id", 2001)
			} else {
				t.bumpCounter(ctx, "campaign_web_id", c.WebID)
			}
			if c.Type == "" {
				c.Type = "regular"
			}
			if c.Status == "" {
				c.Status = "save"
			}
			if c.CreateTime == "" {
				c.CreateTime = now
			}
			if c.ContentType == "" {
				c.ContentType = "template"
			}
			if err := t.repo.Put(ctx, kindCampaign, c.ID, c); err != nil {
				return err
			}
			if item.HTML != "" || item.PlainText != "" {
				_ = t.repo.Put(ctx, kindCampaignContent, c.ID, CampaignContent{
					CampaignID:  c.ID,
					HTML:        item.HTML,
					PlainText:   item.PlainText,
					ArchiveHTML: item.HTML,
				})
			}
		}
	}

	// Seed webhooks.
	if rawHooks, ok := data["webhooks"]; ok && rawHooks != nil {
		b, err := json.Marshal(rawHooks)
		if err != nil {
			return err
		}
		var items []struct {
			ID      string          `json:"id"`
			ListID  string          `json:"list_id"`
			URL     string          `json:"url"`
			Events  *WebhookEvents  `json:"events"`
			Sources *WebhookSources `json:"sources"`
			Secret  string          `json:"secret"`
		}
		if err := json.Unmarshal(b, &items); err != nil {
			return fmt.Errorf("decode mailchimp webhooks: %w", err)
		}
		for _, item := range items {
			if item.ListID == "" || item.URL == "" {
				continue
			}
			id := item.ID
			if id == "" {
				id = saasutil.RandomID("", 5)
			}
			events := defaultWebhookEvents()
			if item.Events != nil {
				events = *item.Events
			}
			sources := defaultWebhookSources()
			if item.Sources != nil {
				sources = *item.Sources
			}
			secret := item.Secret
			if secret == "" {
				secret = DefaultWebhookSecret
			}
			stored := storedWebhook{
				Webhook: Webhook{
					ID:      id,
					URL:     item.URL,
					Events:  events,
					Sources: sources,
					ListID:  item.ListID,
				},
				Secret: secret,
			}
			if err := t.repo.Put(ctx, kindWebhook, webhookRecordKey(item.ListID, id), stored); err != nil {
				return err
			}
		}
	}

	return nil
}

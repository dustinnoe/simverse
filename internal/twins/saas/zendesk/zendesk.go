package zendesk

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time verification that Twin implements core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

// Twin implements the high-fidelity Zendesk Support REST API v2 SaaS twin.
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

func defaultAdminEmail(tld string) string {
	return DefaultAdminLocalPart + tld
}

func defaultCredentials(tld string) []saasutil.Credential {
	email := defaultAdminEmail(tld)
	return []saasutil.Credential{
		{
			ID:       "default-zendesk-api-token",
			Kind:     saasutil.AuthKindAPIKey,
			Username: email + "/token",
			Email:    email,
			Token:    DefaultAPIToken,
			Owner:    "Admin Agent",
			Scopes:   strings.Fields(DefaultOAuthScope),
		},
		{
			ID:       "default-zendesk-basic-password",
			Kind:     saasutil.AuthKindBasic,
			Username: email,
			Email:    email,
			Password: DefaultPassword,
			Owner:    "Admin Agent",
			Scopes:   strings.Fields(DefaultOAuthScope),
		},
		{
			ID:     "default-zendesk-oauth-token",
			Kind:   saasutil.AuthKindOAuthAccess,
			Token:  DefaultOAuthToken,
			Email:  email,
			Owner:  "Admin Agent",
			Scopes: strings.Fields(DefaultOAuthScope),
		},
		{
			ID:           "default-zendesk-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Email:        email,
			Owner:        "Simverse Zendesk OAuth App",
			Scopes:       strings.Fields(DefaultOAuthScope),
		},
	}
}

// New creates a new Zendesk SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	tld = strings.TrimSpace(tld)
	if tld == "" {
		tld = "simverse"
	}
	repo := st.NewRepository("zendesk")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials(tld)),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse SaaS twin name.
func (t *Twin) Name() string { return "zendesk" }

// Hostnames returns the virtual hostnames routed to this twin.
func (t *Twin) Hostnames() []string {
	return []string{"zendesk." + t.tld}
}

// Handler returns the HTTP handler serving Zendesk OAuth 2.0 and Support REST API v2 endpoints.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset clears all persisted Zendesk records and credentials.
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

func (t *Twin) baseURL() string {
	return "https://zendesk." + t.tld
}

func (t *Twin) userURL(id int64) string {
	return fmt.Sprintf("%s/api/v2/users/%d.json", t.baseURL(), id)
}

func (t *Twin) orgURL(id int64) string {
	return fmt.Sprintf("%s/api/v2/organizations/%d.json", t.baseURL(), id)
}

func (t *Twin) ticketURL(id int64) string {
	return fmt.Sprintf("%s/api/v2/tickets/%d.json", t.baseURL(), id)
}

// Seed populates credentials, organizations, users, tickets (with optional comments), and webhooks.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed zendesk auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedComment struct {
		ID        int64  `json:"id"`
		AuthorID  int64  `json:"author_id"`
		Body      string `json:"body"`
		HTMLBody  string `json:"html_body"`
		PlainBody string `json:"plain_body"`
		Public    *bool  `json:"public"`
		CreatedAt string `json:"created_at"`
	}
	type seedTicket struct {
		Ticket
		Comment  *seedComment  `json:"comment"`
		Comments []seedComment `json:"comments"`
	}
	type seedWebhook struct {
		Webhook
		URL    string `json:"url"`
		Secret string `json:"secret"`
	}
	var seed struct {
		Organizations []Organization `json:"organizations"`
		Users         []User         `json:"users"`
		Tickets       []seedTicket   `json:"tickets"`
		Webhooks      []seedWebhook  `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode zendesk seed: %w", err)
	}

	now := store.NowUTC()
	counters := t.loadCountersLocked(ctx)

	// Organizations
	for _, org := range seed.Organizations {
		if org.ID == 0 {
			org.ID = counters.NextOrgID
			counters.NextOrgID++
		} else if org.ID >= counters.NextOrgID {
			counters.NextOrgID = org.ID + 1
		}
		if org.Name == "" {
			org.Name = fmt.Sprintf("Organization %d", org.ID)
		}
		org.URL = t.orgURL(org.ID)
		org.DomainNames = normalizeStringSlice(org.DomainNames)
		org.Tags = normalizeTags(org.Tags)
		if org.CreatedAt == "" {
			org.CreatedAt = now
		}
		if org.UpdatedAt == "" {
			org.UpdatedAt = now
		}
		if err := t.repo.Put(ctx, kindOrganization, strconv.FormatInt(org.ID, 10), org); err != nil {
			return err
		}
	}

	// Users
	adminSeeded := false
	adminEmail := defaultAdminEmail(t.tld)
	for _, u := range seed.Users {
		if u.ID == 0 {
			u.ID = counters.NextUserID
			counters.NextUserID++
		} else if u.ID >= counters.NextUserID {
			counters.NextUserID = u.ID + 1
		}
		if u.ID == DefaultAdminUserID || strings.EqualFold(u.Email, adminEmail) {
			adminSeeded = true
		}
		if u.Name == "" {
			u.Name = fmt.Sprintf("User %d", u.ID)
		}
		if u.Role == "" {
			u.Role = "end-user"
		}
		if u.TimeZone == "" {
			u.TimeZone = "UTC"
		}
		if u.Locale == "" {
			u.Locale = "en-US"
		}
		if !u.Active {
			u.Active = true
		}
		u.URL = t.userURL(u.ID)
		u.Tags = normalizeTags(u.Tags)
		if u.CreatedAt == "" {
			u.CreatedAt = now
		}
		if u.UpdatedAt == "" {
			u.UpdatedAt = now
		}
		if err := t.repo.Put(ctx, kindUser, strconv.FormatInt(u.ID, 10), u); err != nil {
			return err
		}
	}
	if !adminSeeded {
		t.ensureAdminUserLocked(ctx, now)
	}

	// Tickets & Comments
	for _, stkt := range seed.Tickets {
		tk := stkt.Ticket
		if tk.ID == 0 {
			tk.ID = counters.NextTicketID
			counters.NextTicketID++
		} else if tk.ID >= counters.NextTicketID {
			counters.NextTicketID = tk.ID + 1
		}
		if tk.Status == "" {
			tk.Status = "new"
		} else {
			tk.Status = strings.ToLower(strings.TrimSpace(tk.Status))
		}
		tk.Priority = strings.ToLower(strings.TrimSpace(tk.Priority))
		tk.Type = strings.ToLower(strings.TrimSpace(tk.Type))
		if tk.RawSubject == "" {
			tk.RawSubject = tk.Subject
		}
		if tk.RequesterID == 0 {
			tk.RequesterID = DefaultAdminUserID
		}
		if tk.SubmitterID == 0 {
			tk.SubmitterID = tk.RequesterID
		}
		tk.URL = t.ticketURL(tk.ID)
		tk.Tags = normalizeTags(tk.Tags)
		if tk.CustomFields == nil {
			tk.CustomFields = []CustomField{}
		}
		if tk.CreatedAt == "" {
			tk.CreatedAt = now
		}
		if tk.UpdatedAt == "" {
			tk.UpdatedAt = now
		}

		// Collect comments to persist.
		var commentsToSave []seedComment
		if stkt.Comment != nil && (strings.TrimSpace(stkt.Comment.Body) != "" || strings.TrimSpace(stkt.Comment.HTMLBody) != "") {
			commentsToSave = append(commentsToSave, *stkt.Comment)
		}
		commentsToSave = append(commentsToSave, stkt.Comments...)
		if len(commentsToSave) == 0 && strings.TrimSpace(tk.Description) != "" {
			pub := true
			commentsToSave = append(commentsToSave, seedComment{
				AuthorID:  tk.RequesterID,
				Body:      tk.Description,
				Public:    &pub,
				CreatedAt: tk.CreatedAt,
			})
		}
		if tk.Description == "" && len(commentsToSave) > 0 {
			tk.Description = commentsToSave[0].Body
		}

		if err := t.repo.Put(ctx, kindTicket, strconv.FormatInt(tk.ID, 10), tk); err != nil {
			return err
		}

		for _, sc := range commentsToSave {
			cid := sc.ID
			if cid == 0 {
				cid = counters.NextCommentID
				counters.NextCommentID++
			} else if cid >= counters.NextCommentID {
				counters.NextCommentID = cid + 1
			}
			authorID := sc.AuthorID
			if authorID == 0 {
				authorID = tk.RequesterID
			}
			pub := true
			if sc.Public != nil {
				pub = *sc.Public
			}
			createdAt := sc.CreatedAt
			if createdAt == "" {
				createdAt = now
			}
			body := sc.Body
			if body == "" {
				body = sc.HTMLBody
			}
			plainBody := sc.PlainBody
			if plainBody == "" {
				plainBody = body
			}
			htmlBody := sc.HTMLBody
			if htmlBody == "" {
				htmlBody = "<p>" + body + "</p>"
			}
			cmt := TicketComment{
				ID:        cid,
				TicketID:  tk.ID,
				Type:      "Comment",
				AuthorID:  authorID,
				Body:      body,
				HTMLBody:  htmlBody,
				PlainBody: plainBody,
				Public:    pub,
				CreatedAt: createdAt,
				Via:       &Via{Channel: "api"},
			}
			if err := t.repo.Put(ctx, kindComment, commentKey(tk.ID, cmt.ID), persistedComment{
				TicketID: tk.ID,
				Comment:  cmt,
			}); err != nil {
				return err
			}
		}
	}

	// Webhooks
	for _, swh := range seed.Webhooks {
		wh := swh.Webhook
		if wh.ID == "" {
			wh.ID = store.NewUUIDv7()
		}
		if wh.Endpoint == "" {
			wh.Endpoint = swh.URL
		}
		if wh.SigningSecret == "" {
			wh.SigningSecret = swh.Secret
		}
		if wh.SigningSecret == "" {
			wh.SigningSecret = DefaultWebhookSecret
		}
		if wh.Name == "" {
			wh.Name = "Webhook " + wh.ID
		}
		if wh.HTTPMethod == "" {
			wh.HTTPMethod = http.MethodPost
		} else {
			wh.HTTPMethod = strings.ToUpper(strings.TrimSpace(wh.HTTPMethod))
		}
		if wh.RequestFormat == "" {
			wh.RequestFormat = "json"
		}
		if wh.Status == "" {
			wh.Status = "active"
		} else {
			wh.Status = strings.ToLower(strings.TrimSpace(wh.Status))
		}
		wh.Subscriptions = normalizeStringSlice(wh.Subscriptions)
		if len(wh.Subscriptions) == 0 {
			wh.Subscriptions = []string{"conditional_ticket_events"}
		}
		if wh.CreatedAt == "" {
			wh.CreatedAt = now
		}
		if wh.UpdatedAt == "" {
			wh.UpdatedAt = now
		}
		if err := t.repo.Put(ctx, kindWebhook, wh.ID, wh); err != nil {
			return err
		}
	}

	return t.saveCountersLocked(ctx, counters)
}

func (t *Twin) loadCountersLocked(ctx context.Context) Counters {
	var c Counters
	if err := t.repo.Get(ctx, kindCounters, "default", &c); err != nil {
		return defaultCounters()
	}
	def := defaultCounters()
	if c.NextUserID == 0 {
		c.NextUserID = def.NextUserID
	}
	if c.NextOrgID == 0 {
		c.NextOrgID = def.NextOrgID
	}
	if c.NextTicketID == 0 {
		c.NextTicketID = def.NextTicketID
	}
	if c.NextCommentID == 0 {
		c.NextCommentID = def.NextCommentID
	}
	return c
}

func (t *Twin) saveCountersLocked(ctx context.Context, c Counters) error {
	return t.repo.Put(ctx, kindCounters, "default", c)
}

func (t *Twin) ensureAdminUserLocked(ctx context.Context, now string) User {
	var u User
	if err := t.repo.Get(ctx, kindUser, strconv.FormatInt(DefaultAdminUserID, 10), &u); err == nil {
		return u
	}
	if now == "" {
		now = store.NowUTC()
	}
	u = User{
		ID:        DefaultAdminUserID,
		URL:       t.userURL(DefaultAdminUserID),
		Name:      "Admin Agent",
		Email:     defaultAdminEmail(t.tld),
		CreatedAt: now,
		UpdatedAt: now,
		TimeZone:  "UTC",
		Locale:    "en-US",
		Role:      "admin",
		Verified:  true,
		Active:    true,
		Suspended: false,
		Tags:      []string{},
	}
	_ = t.repo.Put(ctx, kindUser, strconv.FormatInt(u.ID, 10), u)
	return u
}

// serveHTTP dispatches incoming requests across health, OAuth2, and authenticated /api/v2/* routes.
func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	// Unauthenticated service health check.
	if r.Method == http.MethodGet && (path == "/" || path == "/health") {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"service": "zendesk",
		})
		return
	}

	// Zendesk OAuth 2.0 token endpoint (RFC 6749).
	if path == "/oauth/tokens" {
		t.handleOAuthTokens(w, r)
		return
	}

	// All Zendesk Support REST API v2 routes require authentication.
	if !strings.HasPrefix(path, "/api/v2/") {
		writeNotFound(w)
		return
	}

	cred, ok := t.authenticateRequest(r)
	if !ok {
		writeAuthError(w)
		return
	}

	t.routeAPIv2(w, r, cred, strings.TrimPrefix(path, "/api/v2"))
}

// handleOAuthTokens serves POST /oauth/tokens for authorization_code, client_credentials, and refresh_token.
func (t *Twin) handleOAuthTokens(w http.ResponseWriter, r *http.Request) {
	t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
		TokenPrefix:   "zd_at_",
		RefreshPrefix: "zd_rt_",
		DefaultScope:  DefaultOAuthScope,
		ExpiresIn:     7200,
		AllowedGrants: []string{"authorization_code", "client_credentials", "refresh_token"},
	})
}

// authenticateRequest enforces Zendesk's three documented auth schemes:
//  1. HTTP Basic API Token: {email}/token:{api_token}
//  2. HTTP Basic Password:  {email}:{password}
//  3. OAuth 2.0 Bearer:     Authorization: Bearer <oauth_token>
func (t *Twin) authenticateRequest(r *http.Request) (saasutil.Credential, bool) {
	scheme, _ := saasutil.ParseAuthHeader(r)
	if scheme == "" {
		return saasutil.Credential{}, false
	}
	ctx := r.Context()

	switch {
	case strings.EqualFold(scheme, "Bearer"):
		tok, ok := saasutil.ExtractBearer(r)
		if !ok {
			return saasutil.Credential{}, false
		}
		return t.auth.ValidateToken(ctx, tok, saasutil.AuthKindBearer, saasutil.AuthKindOAuthAccess)

	case strings.EqualFold(scheme, "Basic"):
		user, pass, ok := saasutil.ExtractBasic(r)
		if !ok || strings.TrimSpace(user) == "" || pass == "" {
			return saasutil.Credential{}, false
		}
		return t.validateZendeskBasic(ctx, user, pass)

	default:
		// Reject undocumented schemes (e.g., Token, APIKey, Digest).
		return saasutil.Credential{}, false
	}
}

func (t *Twin) validateZendeskBasic(ctx context.Context, user, pass string) (saasutil.Credential, bool) {
	creds, err := t.auth.ListEffective(ctx)
	if err != nil {
		return saasutil.Credential{}, false
	}

	isTokenAuth := strings.HasSuffix(user, "/token")
	emailPart := strings.TrimSuffix(user, "/token")

	for _, c := range creds {
		if c.Kind == saasutil.AuthKindOAuthClient || c.Kind == saasutil.AuthKindOAuthRefresh {
			continue
		}

		matched := false
		if isTokenAuth {
			// API Token auth: {email}/token:{api_token}
			if c.Token != "" && c.Token == pass && (c.Kind == saasutil.AuthKindAPIKey || c.Kind == saasutil.AuthKindToken || c.Kind == saasutil.AuthKindBasic) {
				switch {
				case c.Username != "" && strings.EqualFold(c.Username, user):
					matched = true
				case c.Email != "" && strings.EqualFold(c.Email, emailPart):
					matched = true
				case c.Username == "" && c.Email == "" && strings.TrimSpace(emailPart) != "":
					// Supports string-shorthand seeded api_keys: ["my_api_token"]
					matched = true
				}
			}
		} else {
			// Password auth: {email}:{password}
			if c.Password != "" && c.Password == pass {
				if (c.Username != "" && strings.EqualFold(c.Username, user)) ||
					(c.Email != "" && strings.EqualFold(c.Email, user)) {
					matched = true
				}
			}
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

// resolveActorLocked resolves the Zendesk User corresponding to the authenticated credential.
func (t *Twin) resolveActorLocked(ctx context.Context, cred saasutil.Credential) User {
	users, err := t.listUsersLocked(ctx)
	if err == nil && cred.Email != "" {
		for _, u := range users {
			if strings.EqualFold(u.Email, cred.Email) {
				return u
			}
		}
	}
	return t.ensureAdminUserLocked(ctx, store.NowUTC())
}

// dispatchWebhookLocked delivers signed Zendesk webhook events to matching active subscriptions.
// Zendesk signs deliveries with:
//
//	X-Zendesk-Webhook-Signature-Timestamp: <RFC3339 UTC timestamp>
//	X-Zendesk-Webhook-Signature: base64(HMAC-SHA256(secret, timestamp + body))
func (t *Twin) dispatchWebhookLocked(ctx context.Context, eventType, subject string, detail any, extra map[string]any, alreadyNotified map[string]bool) map[string]bool {
	if alreadyNotified == nil {
		alreadyNotified = make(map[string]bool)
	}
	hooks, err := t.listWebhooksLocked(ctx)
	if err != nil || len(hooks) == 0 {
		return alreadyNotified
	}

	now := time.Now().UTC().Format(time.RFC3339)
	envelope := map[string]any{
		"type":                  eventType,
		"account_id":            1,
		"id":                    store.NewUUIDv7(),
		"time":                  now,
		"zendesk_event_version": "2022-11-06",
		"subject":               subject,
		"detail":                detail,
	}
	for k, v := range extra {
		envelope[k] = v
	}

	raw, err := json.Marshal(envelope)
	if err != nil {
		return alreadyNotified
	}

	for _, wh := range hooks {
		if alreadyNotified[wh.ID] {
			continue
		}
		if !strings.EqualFold(wh.Status, "active") {
			continue
		}
		if !webhookMatchesEvent(wh.Subscriptions, eventType) {
			continue
		}

		secret := wh.SigningSecret
		if secret == "" {
			secret = DefaultWebhookSecret
		}

		signedMsg := make([]byte, 0, len(now)+len(raw))
		signedMsg = append(signedMsg, now...)
		signedMsg = append(signedMsg, raw...)
		sig := saasutil.HMACSHA256Base64(secret, signedMsg)

		headers := map[string]string{
			"X-Zendesk-Webhook-Signature":           sig,
			"X-Zendesk-Webhook-Signature-Timestamp": now,
			"X-Zendesk-Webhook-Event-Type":          eventType,
		}
		for k, v := range wh.CustomHeaders {
			headers[k] = v
		}

		t.webhooks.DispatchAsync(wh.ID, eventType, wh.Endpoint, raw, headers)
		alreadyNotified[wh.ID] = true
	}

	return alreadyNotified
}

func webhookMatchesEvent(subscriptions []string, eventType string) bool {
	if len(subscriptions) == 0 {
		return true
	}
	shortEvent := strings.TrimPrefix(eventType, "zen:event-type:")
	isTicketEvent := strings.HasPrefix(shortEvent, "ticket.")
	for _, sub := range subscriptions {
		s := strings.TrimSpace(sub)
		if s == "" {
			continue
		}
		if s == "*" || s == eventType || s == shortEvent {
			return true
		}
		if s == "conditional_ticket_events" && isTicketEvent {
			return true
		}
		if strings.HasSuffix(s, ".*") {
			prefix := strings.TrimSuffix(s, "*")
			if strings.HasPrefix(eventType, prefix) || strings.HasPrefix(shortEvent, prefix) {
				return true
			}
		}
	}
	return false
}

// Persistence helpers (caller holds t.mu).

func (t *Twin) listUsersLocked(ctx context.Context) ([]User, error) {
	recs, err := t.repo.List(ctx, kindUser)
	if err != nil {
		return nil, err
	}
	out := make([]User, 0, len(recs))
	for _, rec := range recs {
		var u User
		if err := json.Unmarshal(rec.Payload, &u); err == nil {
			out = append(out, u)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) getUserLocked(ctx context.Context, id int64) (User, error) {
	var u User
	err := t.repo.Get(ctx, kindUser, strconv.FormatInt(id, 10), &u)
	return u, err
}

func (t *Twin) listOrganizationsLocked(ctx context.Context) ([]Organization, error) {
	recs, err := t.repo.List(ctx, kindOrganization)
	if err != nil {
		return nil, err
	}
	out := make([]Organization, 0, len(recs))
	for _, rec := range recs {
		var org Organization
		if err := json.Unmarshal(rec.Payload, &org); err == nil {
			out = append(out, org)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) getOrganizationLocked(ctx context.Context, id int64) (Organization, error) {
	var org Organization
	err := t.repo.Get(ctx, kindOrganization, strconv.FormatInt(id, 10), &org)
	return org, err
}

func (t *Twin) listTicketsLocked(ctx context.Context) ([]Ticket, error) {
	recs, err := t.repo.List(ctx, kindTicket)
	if err != nil {
		return nil, err
	}
	out := make([]Ticket, 0, len(recs))
	for _, rec := range recs {
		var tk Ticket
		if err := json.Unmarshal(rec.Payload, &tk); err == nil {
			out = append(out, tk)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) getTicketLocked(ctx context.Context, id int64) (Ticket, error) {
	var tk Ticket
	err := t.repo.Get(ctx, kindTicket, strconv.FormatInt(id, 10), &tk)
	return tk, err
}

func (t *Twin) listTicketCommentsLocked(ctx context.Context, ticketID int64) ([]TicketComment, error) {
	recs, err := t.repo.List(ctx, kindComment)
	if err != nil {
		return nil, err
	}
	out := make([]TicketComment, 0)
	for _, rec := range recs {
		var pc persistedComment
		if err := json.Unmarshal(rec.Payload, &pc); err == nil && pc.TicketID == ticketID {
			pc.Comment.TicketID = pc.TicketID
			out = append(out, pc.Comment)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) listAllCommentsByTicketLocked(ctx context.Context) map[int64][]TicketComment {
	out := make(map[int64][]TicketComment)
	recs, err := t.repo.List(ctx, kindComment)
	if err != nil {
		return out
	}
	for _, rec := range recs {
		var pc persistedComment
		if err := json.Unmarshal(rec.Payload, &pc); err == nil {
			pc.Comment.TicketID = pc.TicketID
			out[pc.TicketID] = append(out[pc.TicketID], pc.Comment)
		}
	}
	return out
}

func (t *Twin) deleteTicketCommentsLocked(ctx context.Context, ticketID int64) {
	recs, err := t.repo.List(ctx, kindComment)
	if err != nil {
		return
	}
	for _, rec := range recs {
		var pc persistedComment
		if err := json.Unmarshal(rec.Payload, &pc); err == nil && pc.TicketID == ticketID {
			_, _ = t.repo.Delete(ctx, kindComment, rec.Key)
		}
	}
}

func (t *Twin) listWebhooksLocked(ctx context.Context) ([]Webhook, error) {
	recs, err := t.repo.List(ctx, kindWebhook)
	if err != nil {
		return nil, err
	}
	out := make([]Webhook, 0, len(recs))
	for _, rec := range recs {
		var wh Webhook
		if err := json.Unmarshal(rec.Payload, &wh); err == nil {
			out = append(out, wh)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out, nil
}

func (t *Twin) getWebhookLocked(ctx context.Context, id string) (Webhook, error) {
	var wh Webhook
	err := t.repo.Get(ctx, kindWebhook, id, &wh)
	return wh, err
}

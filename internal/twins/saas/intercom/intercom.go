package intercom

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time verification that Twin satisfies core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

const (
	// DefaultAccessToken is the built-in Intercom Access Token accepted by the twin.
	DefaultAccessToken = "dG9rSimverseIntercomToken"
	// DefaultOAuthClientID is the built-in OAuth 2.0 client_id for POST /auth/eagle/token.
	DefaultOAuthClientID = "simverse-intercom-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 client_secret for POST /auth/eagle/token.
	DefaultOAuthClientSecret = "simverse-intercom-secret"

	// DefaultWorkspaceID is the default Intercom workspace / app id_code.
	DefaultWorkspaceID = "simverse01"
	// DefaultWorkspaceName is the default Intercom workspace name.
	DefaultWorkspaceName = "Simverse Workspace"
	// DefaultAdminID is the default Intercom workspace admin ID.
	DefaultAdminID = "500001"
	// DefaultAdminName is the default Intercom admin display name.
	DefaultAdminName = "Simverse Admin"
	// DefaultAdminEmail is the default Intercom admin email.
	DefaultAdminEmail = "admin@simverse.example"

	// DefaultIntercomVersion is echoed when the caller does not send Intercom-Version.
	DefaultIntercomVersion = "2.11"

	kindApp          = "app"
	kindAdmin        = "admin"
	kindContact      = "contact"
	kindCompany      = "company"
	kindConversation = "conversation"
	kindTag          = "tag"
	kindEvent        = "event"
	kindTicket       = "ticket"
	kindWebhook      = "webhook"
)

// Twin implements the Intercom REST API v2 SaaS twin (intercom.<tld>, api.intercom.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
	seq      int64
}

func defaultCredentials() []saasutil.Credential {
	return []saasutil.Credential{
		{
			ID:    "default-intercom-access-token",
			Kind:  saasutil.AuthKindBearer,
			Token: DefaultAccessToken,
			Owner: DefaultAdminID,
			Email: DefaultAdminEmail,
			Metadata: map[string]string{
				"admin_id":     DefaultAdminID,
				"admin_name":   DefaultAdminName,
				"workspace_id": DefaultWorkspaceID,
			},
		},
		{
			ID:           "default-intercom-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        DefaultAdminID,
			Email:        DefaultAdminEmail,
			Metadata: map[string]string{
				"admin_id":     DefaultAdminID,
				"admin_name":   DefaultAdminName,
				"workspace_id": DefaultWorkspaceID,
			},
		},
	}
}

func defaultWorkspaceApp() WorkspaceApp {
	return WorkspaceApp{
		Type:                 "app",
		IDCode:               DefaultWorkspaceID,
		Name:                 DefaultWorkspaceName,
		CreatedAt:            1700000000,
		Secure:               true,
		IdentityVerification: true,
		Timezone:             "UTC",
		Region:               "US",
	}
}

func defaultAdmin() Admin {
	return Admin{
		Type:             "admin",
		ID:               DefaultAdminID,
		Name:             DefaultAdminName,
		Email:            DefaultAdminEmail,
		JobTitle:         "Support Lead",
		AwayModeEnabled:  false,
		AwayModeReassign: false,
		HasInboxSeat:     true,
		TeamIDs:          []string{},
		EmailVerified:    true,
		Avatar:           &Avatar{Type: "avatar", ImageURL: ""},
	}
}

// New creates a new Intercom SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("intercom")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin name.
func (t *Twin) Name() string { return "intercom" }

// Hostnames returns the virtual hostnames routed to the Intercom twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"intercom." + t.tld,
		"api.intercom." + t.tld,
	}
}

// Handler returns the HTTP handler for the Intercom twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset wipes all persisted Intercom state and resets sequence counters.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seq = 0
	return t.repo.ClearTwin(ctx)
}

// AuthStore exposes the twin's credential store for revocation and test verification.
func (t *Twin) AuthStore() *saasutil.AuthStore {
	return t.auth
}

// WebhookDispatcher exposes the twin's webhook dispatcher for delivery inspection.
func (t *Twin) WebhookDispatcher() *saasutil.WebhookDispatcher {
	return t.webhooks
}

func (t *Twin) nextNumericID(prefix string) string {
	t.seq++
	return fmt.Sprintf("%s%d%03d", prefix, time.Now().UnixNano()%1000000, t.seq)
}

func (t *Twin) setCommonHeaders(w http.ResponseWriter, r *http.Request) string {
	ver := strings.TrimSpace(r.Header.Get("Intercom-Version"))
	if ver == "" {
		ver = DefaultIntercomVersion
	}
	reqID := saasutil.RandomID("000", 8)
	w.Header().Set("Intercom-Version", ver)
	w.Header().Set("X-Request-Id", reqID)
	w.Header().Set("X-RateLimit-Limit", "1000")
	w.Header().Set("X-RateLimit-Remaining", "999")
	return reqID
}

func (t *Twin) writeError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	reqID := w.Header().Get("X-Request-Id")
	if reqID == "" {
		reqID = t.setCommonHeaders(w, r)
	}
	saasutil.WriteJSON(w, status, map[string]any{
		"type":       "error.list",
		"request_id": reqID,
		"errors": []map[string]any{
			{
				"code":    code,
				"message": message,
			},
		},
	})
}

func (t *Twin) authenticate(w http.ResponseWriter, r *http.Request) (saasutil.Credential, bool) {
	rawAuth := strings.TrimSpace(r.Header.Get("Authorization"))
	if rawAuth == "" {
		t.writeError(w, r, http.StatusUnauthorized, "unauthorized", "Authorization header missing")
		return saasutil.Credential{}, false
	}
	tok, ok := saasutil.ExtractBearer(r)
	if !ok {
		t.writeError(w, r, http.StatusUnauthorized, "unauthorized", "Invalid authentication scheme; expected Bearer token")
		return saasutil.Credential{}, false
	}
	cred, valid := t.auth.ValidateToken(
		r.Context(),
		tok,
		saasutil.AuthKindBearer,
		saasutil.AuthKindOAuthAccess,
		saasutil.AuthKindAPIKey,
		saasutil.AuthKindToken,
	)
	if !valid {
		if cred.Revoked {
			t.writeError(w, r, http.StatusUnauthorized, "unauthorized", "Access Token Revoked")
		} else if cred.IsExpired() {
			t.writeError(w, r, http.StatusUnauthorized, "unauthorized", "Access Token Expired")
		} else {
			t.writeError(w, r, http.StatusUnauthorized, "unauthorized", "Access Token Invalid")
		}
		return saasutil.Credential{}, false
	}
	return cred, true
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	t.setCommonHeaders(w, r)

	path := cleanPath(r.URL.Path)

	// Unauthenticated OAuth 2.0 token endpoint per Intercom docs.
	if path == "/auth/eagle/token" {
		t.handleOAuthToken(w, r)
		return
	}

	// All REST API v2 endpoints require Bearer authentication.
	cred, ok := t.authenticate(w, r)
	if !ok {
		return
	}

	segs := splitPath(path)
	if len(segs) == 0 {
		t.writeError(w, r, http.StatusNotFound, "not_found", "Resource Not Found")
		return
	}

	switch segs[0] {
	case "me":
		if len(segs) == 1 && r.Method == http.MethodGet {
			t.handleGetMe(w, r, cred)
			return
		}
		if len(segs) == 1 {
			t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
			return
		}

	case "admins":
		t.routeAdmins(w, r, segs[1:])
		return

	case "contacts":
		t.routeContacts(w, r, segs[1:])
		return

	case "companies":
		t.routeCompanies(w, r, segs[1:])
		return

	case "conversations":
		t.routeConversations(w, r, cred, segs[1:])
		return

	case "tags":
		t.routeTags(w, r, segs[1:])
		return

	case "events":
		t.routeEvents(w, r, segs[1:])
		return

	case "tickets":
		t.routeTickets(w, r, segs[1:])
		return
	}

	t.writeError(w, r, http.StatusNotFound, "not_found", "Resource Not Found")
}

func (t *Twin) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
		TokenPrefix:   "dG9rSim_",
		RefreshPrefix: "refSim_",
		DefaultScope:  "read write",
		ExpiresIn:     3600,
		AllowedGrants: []string{"authorization_code", "client_credentials", "refresh_token"},
		ExtraFields: func(_ map[string]any, access, _ string) map[string]any {
			return map[string]any{
				"type":  "token",
				"token": access,
			}
		},
	})
}

// Seed populates initial Intercom credentials, workspace app metadata, admins,
// tags, companies, contacts, conversations, events, tickets, and webhooks.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed intercom auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("marshal intercom seed: %w", err)
	}

	var seed struct {
		App           *WorkspaceApp `json:"app"`
		Admins        []Admin       `json:"admins"`
		Tags          []Tag         `json:"tags"`
		Companies     []struct {
			ID               string         `json:"id"`
			CompanyID        string         `json:"company_id"`
			Name             string         `json:"name"`
			Plan             any            `json:"plan"`
			Size             int            `json:"size"`
			Website          string         `json:"website"`
			Industry         string         `json:"industry"`
			MonthlySpend     int64          `json:"monthly_spend"`
			SessionCount     int64          `json:"session_count"`
			RemoteCreatedAt  int64          `json:"remote_created_at"`
			CustomAttributes map[string]any `json:"custom_attributes"`
			TagIDs           []string       `json:"tag_ids"`
		} `json:"companies"`
		Contacts []struct {
			ID                     string         `json:"id"`
			ExternalID             string         `json:"external_id"`
			Role                   string         `json:"role"`
			Email                  string         `json:"email"`
			Phone                  string         `json:"phone"`
			Name                   string         `json:"name"`
			Avatar                 string         `json:"avatar"`
			OwnerID                string         `json:"owner_id"`
			SignedUpAt             int64          `json:"signed_up_at"`
			LastSeenAt             int64          `json:"last_seen_at"`
			UnsubscribedFromEmails bool           `json:"unsubscribed_from_emails"`
			CustomAttributes       map[string]any `json:"custom_attributes"`
			Tags                   []string       `json:"tags"`
			TagIDs                 []string       `json:"tag_ids"`
			Companies              []string       `json:"companies"`
			CompanyIDs             []string       `json:"company_ids"`
		} `json:"contacts"`
		Conversations []struct {
			ID               string             `json:"id"`
			Title            string             `json:"title"`
			State            string             `json:"state"`
			Read             bool               `json:"read"`
			Priority         string             `json:"priority"`
			AdminAssigneeID  string             `json:"admin_assignee_id"`
			TeamAssigneeID   string             `json:"team_assignee_id"`
			Subject          string             `json:"subject"`
			Body             string             `json:"body"`
			ContactID        string             `json:"contact_id"`
			ContactIDs       []string           `json:"contact_ids"`
			TagIDs           []string           `json:"tag_ids"`
			CustomAttributes map[string]any     `json:"custom_attributes"`
			Source           *ConversationSource `json:"source"`
			Parts            []ConversationPart `json:"conversation_parts"`
		} `json:"conversations"`
		Events  []EventRecord `json:"events"`
		Tickets []struct {
			ID               string         `json:"id"`
			TicketID         string         `json:"ticket_id"`
			Category         string         `json:"category"`
			TicketTypeID     string         `json:"ticket_type_id"`
			TicketTypeName   string         `json:"ticket_type_name"`
			State            string         `json:"state"`
			Title            string         `json:"title"`
			Description      string         `json:"description"`
			TicketAttributes map[string]any `json:"ticket_attributes"`
			IsShared         bool           `json:"is_shared"`
			AdminAssigneeID  string         `json:"admin_assignee_id"`
			TeamAssigneeID   string         `json:"team_assignee_id"`
			CompanyID        string         `json:"company_id"`
			ContactIDs       []string       `json:"contact_ids"`
		} `json:"tickets"`
		Webhooks []struct {
			ID     string   `json:"id"`
			URL    string   `json:"url"`
			Secret string   `json:"secret"`
			Topics []string `json:"topics"`
			Events []string `json:"events"`
			Active *bool    `json:"active"`
		} `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("parse intercom seed: %w", err)
	}

	now := time.Now().Unix()

	if seed.App != nil {
		app := defaultWorkspaceApp()
		if seed.App.IDCode != "" {
			app.IDCode = seed.App.IDCode
		}
		if seed.App.Name != "" {
			app.Name = seed.App.Name
		}
		if seed.App.Timezone != "" {
			app.Timezone = seed.App.Timezone
		}
		if seed.App.Region != "" {
			app.Region = seed.App.Region
		}
		if err := t.repo.Put(ctx, kindApp, "default", app); err != nil {
			return err
		}
	}

	app := t.getWorkspaceApp(ctx)

	for _, a := range seed.Admins {
		if a.ID == "" {
			a.ID = t.nextNumericID("5")
		}
		a.Type = "admin"
		if a.TeamIDs == nil {
			a.TeamIDs = []string{}
		}
		if a.Avatar == nil {
			a.Avatar = &Avatar{Type: "avatar"}
		}
		if !a.HasInboxSeat {
			a.HasInboxSeat = true
		}
		if err := t.repo.Put(ctx, kindAdmin, a.ID, a); err != nil {
			return err
		}
	}

	for _, tg := range seed.Tags {
		if tg.ID == "" {
			tg.ID = t.nextNumericID("tag_")
		}
		tg.Type = "tag"
		if err := t.repo.Put(ctx, kindTag, tg.ID, tg); err != nil {
			return err
		}
	}

	for _, c := range seed.Companies {
		id := c.ID
		if id == "" {
			id = saasutil.RandomID("comp_", 6)
		}
		compID := c.CompanyID
		if compID == "" {
			compID = id
		}
		rec := CompanyRecord{
			ID:               id,
			CompanyID:        compID,
			AppID:            app.IDCode,
			Name:             c.Name,
			CreatedAt:        now,
			UpdatedAt:        now,
			RemoteCreatedAt:  c.RemoteCreatedAt,
			MonthlySpend:     c.MonthlySpend,
			SessionCount:     c.SessionCount,
			Size:             c.Size,
			Website:          c.Website,
			Industry:         c.Industry,
			Plan:             parseCompanyPlan(c.Plan),
			CustomAttributes: cloneMap(c.CustomAttributes),
			TagIDs:           uniqueStrings(c.TagIDs),
		}
		if err := t.repo.Put(ctx, kindCompany, rec.ID, rec); err != nil {
			return err
		}
	}

	for _, ct := range seed.Contacts {
		id := ct.ID
		if id == "" {
			id = saasutil.RandomID("cont_", 6)
		}
		role := strings.ToLower(strings.TrimSpace(ct.Role))
		if role == "" {
			if ct.ExternalID != "" {
				role = "user"
			} else {
				role = "lead"
			}
		}
		tagIDs := uniqueStrings(append(ct.TagIDs, ct.Tags...))
		compIDs := uniqueStrings(append(ct.CompanyIDs, ct.Companies...))
		rec := ContactRecord{
			ID:                     id,
			WorkspaceID:            app.IDCode,
			ExternalID:             ct.ExternalID,
			Role:                   role,
			Email:                  ct.Email,
			Phone:                  ct.Phone,
			Name:                   ct.Name,
			Avatar:                 ct.Avatar,
			OwnerID:                ct.OwnerID,
			CreatedAt:              now,
			UpdatedAt:              now,
			SignedUpAt:             ct.SignedUpAt,
			LastSeenAt:             ct.LastSeenAt,
			UnsubscribedFromEmails: ct.UnsubscribedFromEmails,
			CustomAttributes:       cloneMap(ct.CustomAttributes),
			TagIDs:                 tagIDs,
			CompanyIDs:             compIDs,
		}
		if err := t.repo.Put(ctx, kindContact, rec.ID, rec); err != nil {
			return err
		}
	}

	for _, cv := range seed.Conversations {
		id := cv.ID
		if id == "" {
			id = t.nextNumericID("1")
		}
		state := strings.ToLower(strings.TrimSpace(cv.State))
		if state == "" {
			state = "open"
		}
		priority := strings.TrimSpace(cv.Priority)
		if priority == "" {
			priority = "not_priority"
		}
		contactIDs := append([]string(nil), cv.ContactIDs...)
		if cv.ContactID != "" {
			contactIDs = append(contactIDs, cv.ContactID)
		}
		contactIDs = uniqueStrings(contactIDs)

		var src ConversationSource
		if cv.Source != nil {
			src = *cv.Source
			if src.Type == "" {
				src.Type = "conversation"
			}
			if src.ID == "" {
				src.ID = saasutil.RandomID("src_", 6)
			}
			if src.DeliveredAs == "" {
				src.DeliveredAs = "customer_initiated"
			}
		} else {
			author := AuthorRef{Type: "user"}
			if len(contactIDs) > 0 {
				var ct ContactRecord
				if err := t.repo.Get(ctx, kindContact, contactIDs[0], &ct); err == nil {
					author = AuthorRef{Type: ct.Role, ID: ct.ID, Name: ct.Name, Email: ct.Email}
				} else {
					author.ID = contactIDs[0]
				}
			}
			src = ConversationSource{
				Type:        "conversation",
				ID:          saasutil.RandomID("src_", 6),
				DeliveredAs: "customer_initiated",
				Subject:     cv.Subject,
				Body:        cv.Body,
				Author:      author,
			}
		}

		parts := make([]ConversationPart, 0, len(cv.Parts))
		for _, p := range cv.Parts {
			if p.ID == "" {
				p.ID = t.nextNumericID("part_")
			}
			p.Type = "conversation_part"
			if p.PartType == "" {
				p.PartType = "comment"
			}
			if p.CreatedAt == 0 {
				p.CreatedAt = now
			}
			if p.UpdatedAt == 0 {
				p.UpdatedAt = p.CreatedAt
			}
			if p.NotifiedAt == 0 {
				p.NotifiedAt = p.CreatedAt
			}
			parts = append(parts, p)
		}

		rec := ConversationRecord{
			ID:               id,
			Title:            cv.Title,
			CreatedAt:        now,
			UpdatedAt:        now,
			Open:             state == "open",
			State:            state,
			Read:             cv.Read,
			Priority:         priority,
			AdminAssigneeID:  cv.AdminAssigneeID,
			TeamAssigneeID:   cv.TeamAssigneeID,
			Source:           src,
			ContactIDs:       contactIDs,
			TagIDs:           uniqueStrings(cv.TagIDs),
			CustomAttributes: cloneMap(cv.CustomAttributes),
			Parts:            parts,
		}
		if err := t.repo.Put(ctx, kindConversation, rec.ID, rec); err != nil {
			return err
		}
	}

	for _, ev := range seed.Events {
		if ev.ID == "" {
			ev.ID = saasutil.RandomID("evt_", 8)
		}
		ev.Type = "event"
		if ev.CreatedAt == 0 {
			ev.CreatedAt = now
		}
		if err := t.repo.Put(ctx, kindEvent, ev.ID, ev); err != nil {
			return err
		}
	}

	for _, tk := range seed.Tickets {
		id := tk.ID
		if id == "" {
			id = t.nextNumericID("tkt_")
		}
		ticketID := tk.TicketID
		if ticketID == "" {
			ticketID = id
		}
		cat := tk.Category
		if cat == "" {
			cat = "Customer"
		}
		ttID := tk.TicketTypeID
		if ttID == "" {
			ttID = "1"
		}
		ttName := tk.TicketTypeName
		if ttName == "" {
			ttName = "Support Ticket"
		}
		attrs := cloneMap(tk.TicketAttributes)
		if tk.Title != "" {
			if _, ok := attrs["_default_title_"]; !ok {
				attrs["_default_title_"] = tk.Title
			}
		}
		if tk.Description != "" {
			if _, ok := attrs["_default_description_"]; !ok {
				attrs["_default_description_"] = tk.Description
			}
		}
		stRef := buildTicketState(tk.State)
		rec := TicketRecord{
			ID:               id,
			TicketID:         ticketID,
			Category:         cat,
			TicketType:       TicketTypeRef{Type: "ticket_type", ID: ttID, Name: ttName},
			TicketAttributes: attrs,
			TicketState:      stRef,
			Open:             stRef.Category != "resolved",
			IsShared:         tk.IsShared,
			AdminAssigneeID:  tk.AdminAssigneeID,
			TeamAssigneeID:   tk.TeamAssigneeID,
			CompanyID:        tk.CompanyID,
			ContactIDs:       uniqueStrings(tk.ContactIDs),
			CreatedAt:        now,
			UpdatedAt:        now,
		}
		if err := t.repo.Put(ctx, kindTicket, rec.ID, rec); err != nil {
			return err
		}
	}

	for _, wh := range seed.Webhooks {
		if strings.TrimSpace(wh.URL) == "" {
			continue
		}
		id := wh.ID
		if id == "" {
			id = saasutil.RandomID("wh_", 6)
		}
		active := true
		if wh.Active != nil {
			active = *wh.Active
		}
		topics := uniqueStrings(append(wh.Topics, wh.Events...))
		rec := WebhookSubscription{
			ID:        id,
			URL:       strings.TrimSpace(wh.URL),
			Secret:    wh.Secret,
			Topics:    topics,
			Active:    active,
			CreatedAt: now,
		}
		if err := t.repo.Put(ctx, kindWebhook, rec.ID, rec); err != nil {
			return err
		}
	}

	return nil
}

// dispatchWebhook sends signed Intercom notification_event payloads to all active matching webhooks.
func (t *Twin) dispatchWebhook(ctx context.Context, topic string, item any) {
	recs, err := t.repo.List(ctx, kindWebhook)
	if err != nil || len(recs) == 0 {
		return
	}
	app := t.getWorkspaceApp(ctx)
	envelope := map[string]any{
		"type":              "notification_event",
		"app_id":            app.IDCode,
		"id":                "notif_" + store.NewUUIDv7(),
		"topic":             topic,
		"created_at":        time.Now().Unix(),
		"delivery_status":   "pending",
		"delivery_attempts": 1,
		"data": map[string]any{
			"type": "notification_event_data",
			"item": item,
		},
	}
	payload, err := json.Marshal(envelope)
	if err != nil {
		return
	}

	for _, rec := range recs {
		var hook WebhookSubscription
		if err := json.Unmarshal(rec.Payload, &hook); err != nil {
			continue
		}
		if !hook.Active || hook.URL == "" {
			continue
		}
		if !webhookTopicMatches(hook.Topics, topic) {
			continue
		}
		secret := hook.Secret
		if secret == "" {
			secret = DefaultOAuthClientSecret
		}
		sig := "sha1=" + saasutil.HMACSHA1Hex(secret, payload)
		headers := map[string]string{
			"X-Hub-Signature":  sig,
			"X-Intercom-Topic": topic,
			"User-Agent":       "Intercom-Webhook/2.0",
		}
		t.webhooks.DispatchAsync(hook.ID, topic, hook.URL, payload, headers)
	}
}

func webhookTopicMatches(subscribed []string, topic string) bool {
	if len(subscribed) == 0 {
		return true
	}
	for _, s := range subscribed {
		s = strings.TrimSpace(s)
		if s == "" || s == "*" || strings.EqualFold(s, topic) {
			return true
		}
		if strings.HasSuffix(s, ".*") {
			prefix := strings.TrimSuffix(s, "*")
			if strings.HasPrefix(strings.ToLower(topic), strings.ToLower(prefix)) {
				return true
			}
		}
	}
	return false
}

func (t *Twin) getWorkspaceApp(ctx context.Context) WorkspaceApp {
	var app WorkspaceApp
	if err := t.repo.Get(ctx, kindApp, "default", &app); err == nil && app.IDCode != "" {
		return app
	}
	return defaultWorkspaceApp()
}

func (t *Twin) listAdmins(ctx context.Context) []Admin {
	recs, err := t.repo.List(ctx, kindAdmin)
	if err != nil || len(recs) == 0 {
		return []Admin{defaultAdmin()}
	}
	out := make([]Admin, 0, len(recs))
	hasDefault := false
	for _, rec := range recs {
		var a Admin
		if err := json.Unmarshal(rec.Payload, &a); err == nil {
			if a.ID == DefaultAdminID {
				hasDefault = true
			}
			if a.TeamIDs == nil {
				a.TeamIDs = []string{}
			}
			out = append(out, a)
		}
	}
	if !hasDefault {
		out = append([]Admin{defaultAdmin()}, out...)
	}
	return out
}

func (t *Twin) resolveAdminForCredential(ctx context.Context, cred saasutil.Credential) Admin {
	admins := t.listAdmins(ctx)
	for _, a := range admins {
		if cred.Owner != "" && a.ID == cred.Owner {
			return a
		}
		if cred.Email != "" && strings.EqualFold(a.Email, cred.Email) {
			return a
		}
	}
	return admins[0]
}

// buildPages produces Intercom's standard pagination metadata block.
func buildPages(page, perPage, total int, hasMore bool, nextCursor string) map[string]any {
	totalPages := 1
	if total > 0 && perPage > 0 {
		totalPages = (total + perPage - 1) / perPage
	}
	pages := map[string]any{
		"type":        "pages",
		"page":        page,
		"per_page":    perPage,
		"total_pages": totalPages,
	}
	if hasMore && nextCursor != "" {
		pages["next"] = map[string]any{
			"page":           page + 1,
			"starting_after": nextCursor,
		}
	}
	return pages
}

func parseListPagination(r *http.Request) (offset, page, perPage int) {
	perPage = saasutil.IntQuery(r, "per_page", 50, 150)
	if perPage <= 0 {
		perPage = 50
	}
	if sa := strings.TrimSpace(r.URL.Query().Get("starting_after")); sa != "" {
		if v, err := strconv.Atoi(sa); err == nil && v >= 0 {
			offset = v
			page = (offset / perPage) + 1
			return offset, page, perPage
		}
	}
	page = saasutil.IntQuery(r, "page", 1, 10000)
	if page < 1 {
		page = 1
	}
	offset = (page - 1) * perPage
	return offset, page, perPage
}

func parseSearchPagination(p *SearchPagination) (offset, page, perPage int) {
	perPage = 50
	page = 1
	if p == nil {
		return 0, 1, 50
	}
	if p.PerPage > 0 {
		perPage = p.PerPage
		if perPage > 150 {
			perPage = 150
		}
	}
	if sa := strings.TrimSpace(p.StartingAfter); sa != "" {
		if v, err := strconv.Atoi(sa); err == nil && v >= 0 {
			offset = v
			page = (offset / perPage) + 1
		}
	}
	return offset, page, perPage
}

func cleanPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func splitPath(p string) []string {
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func cloneMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func mergeMaps(base, patch map[string]any) map[string]any {
	out := cloneMap(base)
	for k, v := range patch {
		out[k] = v
	}
	return out
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func removeString(list []string, target string) []string {
	out := make([]string, 0, len(list))
	for _, item := range list {
		if item != target {
			out = append(out, item)
		}
	}
	return out
}

func isNotFound(err error) bool {
	return errors.Is(err, store.ErrNotFound)
}

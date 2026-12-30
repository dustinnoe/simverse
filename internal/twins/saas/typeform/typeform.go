package typeform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// Compile-time verification that Twin satisfies core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

const (
	// DefaultPersonalToken is the built-in Typeform Personal Token accepted by the twin.
	DefaultPersonalToken = "tfp_simverse_typeform_token"
	// DefaultOAuthClientID is the built-in OAuth 2.0 client_id.
	DefaultOAuthClientID = "simverse-typeform-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 client_secret.
	DefaultOAuthClientSecret = "simverse-typeform-secret"

	// DefaultUserID is the built-in Typeform user identifier returned by GET /me.
	DefaultUserID = "01SIMVERSEUSER000000000001"
	// DefaultUserAlias is the built-in Typeform user display alias.
	DefaultUserAlias = "Simverse User"
	// DefaultUserEmail is the built-in Typeform user email.
	DefaultUserEmail = "simverse@example.com"
	// DefaultAccountID is the built-in Typeform account identifier.
	DefaultAccountID = "acc_simverse_01"
	// DefaultWorkspaceID is the built-in default workspace identifier.
	DefaultWorkspaceID = "ws_default"
	// DefaultWorkspaceName is the built-in default workspace display name.
	DefaultWorkspaceName = "My workspace"
)

const (
	kindUser      = "user"
	kindWorkspace = "workspace"
	kindForm      = "form"
	kindResponse  = "response"
	kindWebhook   = "webhook"
)

// Twin implements the Typeform Create, Responses, and Webhooks APIs SaaS twin
// (typeform.<tld>, api.typeform.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

func defaultCredentials() []saasutil.Credential {
	return []saasutil.Credential{
		{
			ID:       "default-typeform-personal-token",
			Kind:     saasutil.AuthKindBearer,
			Token:    DefaultPersonalToken,
			Owner:    DefaultUserID,
			Email:    DefaultUserEmail,
			TenantID: DefaultAccountID,
			Metadata: map[string]string{
				"user_id":  DefaultUserID,
				"alias":    DefaultUserAlias,
				"language": "en",
			},
		},
		{
			ID:           "default-typeform-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        DefaultUserID,
			Email:        DefaultUserEmail,
			TenantID:     DefaultAccountID,
			Metadata: map[string]string{
				"user_id":  DefaultUserID,
				"alias":    DefaultUserAlias,
				"language": "en",
			},
		},
	}
}

// New creates a new Typeform SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("typeform")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin name.
func (t *Twin) Name() string { return "typeform" }

// Hostnames returns the virtual hostnames routed to the Typeform twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"typeform." + t.tld,
		"api.typeform." + t.tld,
	}
}

// Handler returns the HTTP handler for the Typeform twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset wipes all persisted Typeform records, returning the twin to built-in defaults.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

func (t *Twin) apiBase() string {
	return "https://api.typeform." + t.tld
}

func (t *Twin) webBase() string {
	return "https://typeform." + t.tld
}

func (t *Twin) defaultUser() User {
	return User{
		UserID:   DefaultUserID,
		Alias:    DefaultUserAlias,
		Email:    DefaultUserEmail,
		Language: "en",
	}
}

func (t *Twin) defaultWorkspace() Workspace {
	return Workspace{
		ID:        DefaultWorkspaceID,
		Name:      DefaultWorkspaceName,
		Default:   true,
		Shared:    false,
		AccountID: DefaultAccountID,
		Forms: WorkspaceFormsSummary{
			Count: 0,
			Href:  fmt.Sprintf("%s/forms?workspace_id=%s", t.apiBase(), DefaultWorkspaceID),
		},
		Self: HrefLink{
			Href: fmt.Sprintf("%s/workspaces/%s", t.apiBase(), DefaultWorkspaceID),
		},
		Members: []WorkspaceMember{
			{
				Email: DefaultUserEmail,
				Name:  DefaultUserAlias,
				Role:  "owner",
			},
		},
		CreatedAt: "2026-01-01T00:00:00Z",
	}
}

// Seed populates initial Typeform credentials, users, workspaces, forms, responses, and webhooks.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed typeform auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedUser struct {
		UserID   string `json:"user_id"`
		ID       string `json:"id"`
		Alias    string `json:"alias"`
		Name     string `json:"name"`
		Email    string `json:"email"`
		Language string `json:"language"`
	}
	type seedWorkspace struct {
		ID        string            `json:"id"`
		Name      string            `json:"name"`
		Default   bool              `json:"default"`
		Shared    bool              `json:"shared"`
		AccountID string            `json:"account_id"`
		Members   []WorkspaceMember `json:"members"`
		CreatedAt string            `json:"created_at"`
	}
	type seedWebhook struct {
		ID         string          `json:"id"`
		FormID     string          `json:"form_id"`
		Tag        string          `json:"tag"`
		URL        string          `json:"url"`
		Enabled    *bool           `json:"enabled"`
		VerifySSL  *bool           `json:"verify_ssl"`
		Secret     string          `json:"secret"`
		EventTypes map[string]bool `json:"event_types"`
		CreatedAt  string          `json:"created_at"`
		UpdatedAt  string          `json:"updated_at"`
	}
	type seedResponse struct {
		FormID      string            `json:"form_id"`
		Token       string            `json:"token"`
		LandingID   string            `json:"landing_id"`
		ResponseID  string            `json:"response_id"`
		LandedAt    string            `json:"landed_at"`
		SubmittedAt string            `json:"submitted_at"`
		Completed   *bool             `json:"completed"`
		Metadata    *ResponseMetadata `json:"metadata"`
		Hidden      map[string]string `json:"hidden"`
		Calculated  *Calculated       `json:"calculated"`
		Variables   []map[string]any  `json:"variables"`
		Answers     []ResponseAnswer  `json:"answers"`
	}
	type seedForm struct {
		ID              string           `json:"id"`
		Type            string           `json:"type"`
		Title           string           `json:"title"`
		WorkspaceID     string           `json:"workspace_id"`
		Workspace       *HrefLink        `json:"workspace"`
		Theme           *HrefLink        `json:"theme"`
		Settings        map[string]any   `json:"settings"`
		WelcomeScreens  []map[string]any `json:"welcome_screens"`
		ThankYouScreens []map[string]any `json:"thankyou_screens"`
		Fields          []FormField      `json:"fields"`
		Hidden          []string         `json:"hidden"`
		Variables       map[string]any   `json:"variables"`
		Logic           []map[string]any `json:"logic"`
		CreatedAt       string           `json:"created_at"`
		LastUpdatedAt   string           `json:"last_updated_at"`
		Responses       []seedResponse   `json:"responses"`
		Webhooks        []seedWebhook    `json:"webhooks"`
	}

	var seed struct {
		Users      []seedUser      `json:"users"`
		Workspaces []seedWorkspace `json:"workspaces"`
		Forms      []seedForm      `json:"forms"`
		Responses  []seedResponse  `json:"responses"`
		Webhooks   []seedWebhook   `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode typeform seed: %w", err)
	}

	now := store.NowUTC()

	// 1. Users
	for _, su := range seed.Users {
		uid := firstNonEmpty(su.UserID, su.ID, store.NewUUIDv7())
		u := User{
			UserID:   uid,
			Alias:    firstNonEmpty(su.Alias, su.Name, uid),
			Email:    firstNonEmpty(su.Email, DefaultUserEmail),
			Language: firstNonEmpty(su.Language, "en"),
		}
		if err := t.repo.Put(ctx, kindUser, uid, u); err != nil {
			return err
		}
	}

	// 2. Workspaces
	for _, sw := range seed.Workspaces {
		wsID := firstNonEmpty(sw.ID, saasutil.RandomID("ws_", 4))
		members := sw.Members
		if len(members) == 0 {
			members = []WorkspaceMember{
				{Email: DefaultUserEmail, Name: DefaultUserAlias, Role: "owner"},
			}
		}
		ws := Workspace{
			ID:        wsID,
			Name:      firstNonEmpty(sw.Name, "Workspace "+wsID),
			Default:   sw.Default || wsID == DefaultWorkspaceID,
			Shared:    sw.Shared,
			AccountID: firstNonEmpty(sw.AccountID, DefaultAccountID),
			Forms: WorkspaceFormsSummary{
				Count: 0,
				Href:  fmt.Sprintf("%s/forms?workspace_id=%s", t.apiBase(), wsID),
			},
			Self: HrefLink{
				Href: fmt.Sprintf("%s/workspaces/%s", t.apiBase(), wsID),
			},
			Members:   members,
			CreatedAt: firstNonEmpty(sw.CreatedAt, now),
		}
		if err := t.repo.Put(ctx, kindWorkspace, wsID, ws); err != nil {
			return err
		}
	}

	saveResponse := func(form *Form, sr seedResponse) error {
		formID := firstNonEmpty(sr.FormID)
		if form != nil {
			formID = form.ID
		}
		if formID == "" {
			return nil
		}
		tok := firstNonEmpty(sr.Token, sr.ResponseID, sr.LandingID, saasutil.RandomID("", 16))
		completed := true
		if sr.Completed != nil {
			completed = *sr.Completed
		}
		submittedAt := strings.TrimSpace(sr.SubmittedAt)
		if completed && submittedAt == "" {
			submittedAt = now
		}
		if !completed {
			submittedAt = ""
		}
		landedAt := firstNonEmpty(sr.LandedAt, submittedAt, now)
		answers := sr.Answers
		if answers == nil {
			answers = []ResponseAnswer{}
		}
		if form != nil {
			enrichAnswersFromForm(form, answers)
		}
		meta := sr.Metadata
		if meta == nil {
			meta = &ResponseMetadata{
				UserAgent: "Simverse/1.0",
				Platform:  "other",
				Referer:   fmt.Sprintf("%s/to/%s", t.webBase(), formID),
				NetworkID: "simverse-net",
				Browser:   "default",
			}
		}
		resp := FormResponse{
			FormID:      formID,
			Completed:   completed,
			LandingID:   firstNonEmpty(sr.LandingID, tok),
			Token:       tok,
			ResponseID:  firstNonEmpty(sr.ResponseID, tok),
			LandedAt:    landedAt,
			SubmittedAt: submittedAt,
			Metadata:    meta,
			Hidden:      sr.Hidden,
			Calculated:  sr.Calculated,
			Variables:   sr.Variables,
			Answers:     answers,
		}
		return t.repo.Put(ctx, kindResponse, responseRecordKey(formID, tok), storedFormResponse{
			FormID:    formID,
			Completed: completed,
			Response:  resp,
		})
	}

	saveWebhook := func(formID string, sw seedWebhook) error {
		if formID == "" || strings.TrimSpace(sw.URL) == "" {
			return nil
		}
		tag := firstNonEmpty(sw.Tag, "default")
		enabled := true
		if sw.Enabled != nil {
			enabled = *sw.Enabled
		}
		verifySSL := true
		if sw.VerifySSL != nil {
			verifySSL = *sw.VerifySSL
		}
		evTypes := sw.EventTypes
		if len(evTypes) == 0 {
			evTypes = map[string]bool{"form_response": true}
		}
		ct := firstNonEmpty(sw.CreatedAt, now)
		ut := firstNonEmpty(sw.UpdatedAt, ct)
		wh := Webhook{
			ID:         firstNonEmpty(sw.ID, saasutil.RandomID("wh_", 6)),
			FormID:     formID,
			Tag:        tag,
			URL:        strings.TrimSpace(sw.URL),
			Enabled:    enabled,
			VerifySSL:  verifySSL,
			Secret:     sw.Secret,
			CreatedAt:  ct,
			UpdatedAt:  ut,
			EventTypes: evTypes,
		}
		return t.repo.Put(ctx, kindWebhook, webhookRecordKey(formID, tag), wh)
	}

	// 3. Forms (with optional nested responses and webhooks)
	seededForms := make(map[string]*Form)
	for _, sf := range seed.Forms {
		formID := firstNonEmpty(sf.ID, saasutil.RandomID("tf", 4))
		wsHref := fmt.Sprintf("%s/workspaces/%s", t.apiBase(), DefaultWorkspaceID)
		if sf.Workspace != nil && strings.TrimSpace(sf.Workspace.Href) != "" {
			wsHref = t.normalizeWorkspaceHref(sf.Workspace.Href)
		} else if strings.TrimSpace(sf.WorkspaceID) != "" {
			wsHref = fmt.Sprintf("%s/workspaces/%s", t.apiBase(), strings.TrimSpace(sf.WorkspaceID))
		}
		themeHref := fmt.Sprintf("%s/themes/default", t.apiBase())
		if sf.Theme != nil && strings.TrimSpace(sf.Theme.Href) != "" {
			themeHref = strings.TrimSpace(sf.Theme.Href)
		}
		settings := normalizeFormSettings(sf.Settings)
		fields := normalizeFormFields(sf.Fields)
		ct := firstNonEmpty(sf.CreatedAt, now)
		ut := firstNonEmpty(sf.LastUpdatedAt, ct)

		f := Form{
			ID:              formID,
			Type:            firstNonEmpty(sf.Type, "form"),
			Title:           firstNonEmpty(sf.Title, "Untitled Form"),
			Workspace:       HrefLink{Href: wsHref},
			Theme:           HrefLink{Href: themeHref},
			Settings:        settings,
			WelcomeScreens:  sf.WelcomeScreens,
			ThankYouScreens: sf.ThankYouScreens,
			Fields:          fields,
			Hidden:          sf.Hidden,
			Variables:       sf.Variables,
			Logic:           sf.Logic,
			CreatedAt:       ct,
			LastUpdatedAt:   ut,
			Self:            HrefLink{Href: fmt.Sprintf("%s/forms/%s", t.apiBase(), formID)},
			Links: FormLinks{
				Display:   fmt.Sprintf("%s/to/%s", t.webBase(), formID),
				Responses: fmt.Sprintf("%s/forms/%s/responses", t.apiBase(), formID),
			},
		}
		if err := t.repo.Put(ctx, kindForm, formID, f); err != nil {
			return err
		}
		fCopy := f
		seededForms[formID] = &fCopy

		for _, sr := range sf.Responses {
			if err := saveResponse(&fCopy, sr); err != nil {
				return err
			}
		}
		for _, sw := range sf.Webhooks {
			if err := saveWebhook(formID, sw); err != nil {
				return err
			}
		}
	}

	// 4. Top-level responses
	for _, sr := range seed.Responses {
		var form *Form
		if f, ok := seededForms[sr.FormID]; ok {
			form = f
		} else if sr.FormID != "" {
			var existing Form
			if err := t.repo.Get(ctx, kindForm, sr.FormID, &existing); err == nil {
				form = &existing
			}
		}
		if err := saveResponse(form, sr); err != nil {
			return err
		}
	}

	// 5. Top-level webhooks
	for _, sw := range seed.Webhooks {
		if err := saveWebhook(sw.FormID, sw); err != nil {
			return err
		}
	}

	return nil
}

// -----------------------------------------------------------------------------
// HTTP Routing & Error Helpers
// -----------------------------------------------------------------------------

func writeTypeformError(w http.ResponseWriter, status int, code, description string) {
	saasutil.WriteJSON(w, status, ErrorResponse{
		Code:        code,
		Description: description,
	})
}

func writeAuthFailed(w http.ResponseWriter) {
	writeTypeformError(w, http.StatusUnauthorized, "AUTHENTICATION_FAILED", "Authentication failed")
}

func writeNotFound(w http.ResponseWriter, desc string) {
	if desc == "" {
		desc = "Resource not found"
	}
	writeTypeformError(w, http.StatusNotFound, "NOT_FOUND", desc)
}

func writeBadRequest(w http.ResponseWriter, desc string) {
	if desc == "" {
		desc = "Invalid request payload"
	}
	writeTypeformError(w, http.StatusBadRequest, "BAD_REQUEST", desc)
}

func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, bool) {
	tok, ok := saasutil.ExtractBearer(r)
	if !ok {
		return saasutil.Credential{}, false
	}
	return t.auth.ValidateToken(r.Context(), tok, saasutil.AuthKindBearer, saasutil.AuthKindOAuthAccess)
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "" {
		if r.Method == http.MethodGet {
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{
				"service": "simverse-typeform",
				"status":  "ok",
			})
			return
		}
		writeTypeformError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}

	// OAuth 2.0 endpoints (unauthenticated / client-authenticated)
	switch path {
	case "/oauth/token":
		t.handleOAuthToken(w, r)
		return
	case "/oauth/revoke":
		t.handleOAuthRevoke(w, r)
		return
	}

	// All Typeform Create, Responses, Webhooks, Identity & Workspace endpoints require Bearer auth.
	cred, ok := t.authenticate(r)
	if !ok {
		writeAuthFailed(w)
		return
	}

	segs := strings.Split(strings.TrimPrefix(path, "/"), "/")
	switch segs[0] {
	case "me":
		if len(segs) == 1 && r.Method == http.MethodGet {
			t.handleGetMe(w, r, cred)
			return
		}
		if len(segs) == 1 {
			writeTypeformError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
			return
		}
		writeNotFound(w, "Resource not found")
	case "workspaces":
		t.routeWorkspaces(w, r, cred, segs[1:])
	case "forms":
		t.routeForms(w, r, cred, segs[1:])
	default:
		writeNotFound(w, "Resource not found")
	}
}

// -----------------------------------------------------------------------------
// OAuth 2.0 & Identity
// -----------------------------------------------------------------------------

func (t *Twin) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
		TokenPrefix:   "tfp_oauth_",
		RefreshPrefix: "tfr_oauth_",
		DefaultScope:  "accounts:read forms:read forms:write responses:read webhooks:read webhooks:write workspaces:read workspaces:write",
		ExpiresIn:     3600,
		AllowedGrants: []string{"authorization_code", "refresh_token", "client_credentials"},
	})
}

func (t *Twin) handleOAuthRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeTypeformError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "malformed revoke request body",
		})
		return
	}
	clientID := saasutil.StringParam(params, "client_id")
	clientSecret := saasutil.StringParam(params, "client_secret")
	if basicUser, basicPass, ok := saasutil.ExtractBasic(r); ok {
		if clientID == "" {
			clientID = basicUser
		}
		if clientSecret == "" {
			clientSecret = basicPass
		}
	}
	if clientID != "" || clientSecret != "" {
		creds, err := t.auth.ListEffective(r.Context())
		if err != nil {
			saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
			return
		}
		validClient := false
		for _, c := range creds {
			if c.Kind == saasutil.AuthKindOAuthClient && !c.Revoked && !c.IsExpired() &&
				c.ClientID == clientID && (c.ClientSecret == "" || c.ClientSecret == clientSecret) {
				validClient = true
				break
			}
		}
		if !validClient {
			saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
				"error":             "invalid_client",
				"error_description": "invalid client credentials",
			})
			return
		}
	}
	tok := saasutil.StringParam(params, "token")
	if tok == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "token is required",
		})
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	_, _ = t.auth.RevokeByToken(r.Context(), tok)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{})
}

func (t *Twin) handleGetMe(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	ctx := r.Context()
	user := t.resolveUser(ctx, cred)
	saasutil.WriteJSON(w, http.StatusOK, user)
}

func (t *Twin) resolveUser(ctx context.Context, cred saasutil.Credential) User {
	uid := firstNonEmpty(cred.Metadata["user_id"], cred.Owner, DefaultUserID)
	var stored User
	if err := t.repo.Get(ctx, kindUser, uid, &stored); err == nil {
		return stored
	}
	// If the user is a custom owner/email from a seeded token, build a clean User view.
	if uid != DefaultUserID && uid != "simverse-user" {
		return User{
			UserID:   uid,
			Alias:    firstNonEmpty(cred.Metadata["alias"], uid),
			Email:    firstNonEmpty(cred.Email, DefaultUserEmail),
			Language: firstNonEmpty(cred.Metadata["language"], "en"),
		}
	}
	// Check if default user was overridden via seed.
	if err := t.repo.Get(ctx, kindUser, DefaultUserID, &stored); err == nil {
		return stored
	}
	return t.defaultUser()
}

// -----------------------------------------------------------------------------
// Workspaces API
// -----------------------------------------------------------------------------

func (t *Twin) routeWorkspaces(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListWorkspaces(w, r)
		case http.MethodPost:
			t.handleCreateWorkspace(w, r, cred)
		default:
			writeTypeformError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
	case 1:
		wsID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetWorkspace(w, r, wsID)
		case http.MethodPatch:
			t.handlePatchWorkspace(w, r, wsID)
		case http.MethodDelete:
			t.handleDeleteWorkspace(w, r, wsID)
		default:
			writeTypeformError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
	default:
		writeNotFound(w, "Resource not found")
	}
}

func (t *Twin) listWorkspacesEffective(ctx context.Context) ([]Workspace, error) {
	recs, err := t.repo.List(ctx, kindWorkspace)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]Workspace, len(recs)+1)
	for _, rec := range recs {
		var ws Workspace
		if err := json.Unmarshal(rec.Payload, &ws); err == nil {
			if ws.CreatedAt == "" {
				ws.CreatedAt = rec.CreatedAt
			}
			byID[ws.ID] = ws
		}
	}
	if _, ok := byID[DefaultWorkspaceID]; !ok {
		byID[DefaultWorkspaceID] = t.defaultWorkspace()
	}

	// Count forms per workspace dynamically.
	formCounts := make(map[string]int)
	if formRecs, err := t.repo.List(ctx, kindForm); err == nil {
		for _, fr := range formRecs {
			var f Form
			if err := json.Unmarshal(fr.Payload, &f); err == nil {
				wsID := extractWorkspaceID(f.Workspace.Href)
				if wsID == "" {
					wsID = DefaultWorkspaceID
				}
				formCounts[wsID]++
			}
		}
	}

	out := make([]Workspace, 0, len(byID))
	for _, ws := range byID {
		ws.Forms = WorkspaceFormsSummary{
			Count: formCounts[ws.ID],
			Href:  fmt.Sprintf("%s/forms?workspace_id=%s", t.apiBase(), ws.ID),
		}
		ws.Self = HrefLink{Href: fmt.Sprintf("%s/workspaces/%s", t.apiBase(), ws.ID)}
		if ws.Members == nil {
			ws.Members = []WorkspaceMember{}
		}
		out = append(out, ws)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Default != out[j].Default {
			return out[i].Default
		}
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (t *Twin) getWorkspaceEffective(ctx context.Context, wsID string) (Workspace, bool) {
	all, err := t.listWorkspacesEffective(ctx)
	if err != nil {
		return Workspace{}, false
	}
	for _, ws := range all {
		if ws.ID == wsID {
			return ws, true
		}
	}
	return Workspace{}, false
}

func (t *Twin) handleListWorkspaces(w http.ResponseWriter, r *http.Request) {
	all, err := t.listWorkspacesEffective(r.Context())
	if err != nil {
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list workspaces")
		return
	}
	search := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("search")))
	filtered := make([]Workspace, 0, len(all))
	for _, ws := range all {
		if search != "" && !strings.Contains(strings.ToLower(ws.Name), search) {
			continue
		}
		filtered = append(filtered, ws)
	}

	page := saasutil.IntQuery(r, "page", 1, 10000)
	if page < 1 {
		page = 1
	}
	pageSize := saasutil.IntQuery(r, "page_size", 10, 200)
	if pageSize < 1 {
		pageSize = 10
	}
	total := len(filtered)
	pageCount := 0
	if total > 0 {
		pageCount = (total + pageSize - 1) / pageSize
	}
	offset := (page - 1) * pageSize
	items, _ := saasutil.PaginateSlice(filtered, offset, pageSize)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"total_items": total,
		"page_count":  pageCount,
		"items":       items,
	})
}

func (t *Twin) handleCreateWorkspace(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var req struct {
		Name      string `json:"name"`
		Shared    bool   `json:"shared"`
		AccountID string `json:"account_id"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeBadRequest(w, "Invalid JSON payload")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeBadRequest(w, "Workspace name is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	user := t.resolveUser(r.Context(), cred)
	wsID := saasutil.RandomID("ws_", 5)
	ws := Workspace{
		ID:        wsID,
		Name:      name,
		Default:   false,
		Shared:    req.Shared,
		AccountID: firstNonEmpty(req.AccountID, cred.TenantID, DefaultAccountID),
		Forms: WorkspaceFormsSummary{
			Count: 0,
			Href:  fmt.Sprintf("%s/forms?workspace_id=%s", t.apiBase(), wsID),
		},
		Self: HrefLink{
			Href: fmt.Sprintf("%s/workspaces/%s", t.apiBase(), wsID),
		},
		Members: []WorkspaceMember{
			{
				Email: user.Email,
				Name:  user.Alias,
				Role:  "owner",
			},
		},
		CreatedAt: store.NowUTC(),
	}
	if err := t.repo.Put(r.Context(), kindWorkspace, wsID, ws); err != nil {
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to create workspace")
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, ws)
}

func (t *Twin) handleGetWorkspace(w http.ResponseWriter, r *http.Request, wsID string) {
	ws, ok := t.getWorkspaceEffective(r.Context(), wsID)
	if !ok {
		writeNotFound(w, "Workspace not found")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ws)
}

func (t *Twin) handlePatchWorkspace(w http.ResponseWriter, r *http.Request, wsID string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeBadRequest(w, "Failed to read request body")
		return
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		writeBadRequest(w, "Patch payload is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ws, ok := t.getWorkspaceEffective(r.Context(), wsID)
	if !ok {
		writeNotFound(w, "Workspace not found")
		return
	}

	if strings.HasPrefix(trimmed, "[") {
		var ops []JSONPatchOp
		if err := json.Unmarshal(body, &ops); err != nil {
			writeBadRequest(w, "Invalid JSON Patch payload")
			return
		}
		for _, op := range ops {
			switch strings.ToLower(op.Op) {
			case "replace":
				if op.Path == "/name" {
					if s, ok := op.Value.(string); ok && strings.TrimSpace(s) != "" {
						ws.Name = strings.TrimSpace(s)
					} else {
						writeBadRequest(w, "Workspace name must be a non-empty string")
						return
					}
				}
			case "add":
				if op.Path == "/members" {
					if m, ok := op.Value.(map[string]any); ok {
						email := saasutil.StringParam(m, "email")
						if email != "" {
							ws.Members = append(ws.Members, WorkspaceMember{
								Email: email,
								Name:  firstNonEmpty(saasutil.StringParam(m, "name"), email),
								Role:  firstNonEmpty(saasutil.StringParam(m, "role"), "member"),
							})
							ws.Shared = true
						}
					}
				}
			case "remove":
				if op.Path == "/members" {
					if m, ok := op.Value.(map[string]any); ok {
						email := strings.ToLower(saasutil.StringParam(m, "email"))
						kept := make([]WorkspaceMember, 0, len(ws.Members))
						for _, mem := range ws.Members {
							if strings.ToLower(mem.Email) != email {
								kept = append(kept, mem)
							}
						}
						ws.Members = kept
					}
				}
			default:
				writeBadRequest(w, "Unsupported patch operation: "+op.Op)
				return
			}
		}
	} else {
		var obj map[string]any
		if err := json.Unmarshal(body, &obj); err != nil {
			writeBadRequest(w, "Invalid JSON payload")
			return
		}
		if name := saasutil.StringParam(obj, "name"); name != "" {
			ws.Name = name
		}
	}

	if err := t.repo.Put(r.Context(), kindWorkspace, ws.ID, ws); err != nil {
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to update workspace")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleDeleteWorkspace(w http.ResponseWriter, r *http.Request, wsID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ws, ok := t.getWorkspaceEffective(r.Context(), wsID)
	if !ok {
		writeNotFound(w, "Workspace not found")
		return
	}
	if ws.Default {
		writeBadRequest(w, "Cannot delete default workspace")
		return
	}
	if _, err := t.repo.Delete(r.Context(), kindWorkspace, wsID); err != nil {
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to delete workspace")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Forms (Create API)
// -----------------------------------------------------------------------------

func (t *Twin) routeForms(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListForms(w, r)
		case http.MethodPost:
			t.handleCreateForm(w, r)
		default:
			writeTypeformError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
	case 1:
		formID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetForm(w, r, formID)
		case http.MethodPut:
			t.handleUpdateForm(w, r, formID)
		case http.MethodPatch:
			t.handlePatchForm(w, r, formID)
		case http.MethodDelete:
			t.handleDeleteForm(w, r, formID)
		default:
			writeTypeformError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
	case 2:
		formID := rest[0]
		sub := rest[1]
		switch sub {
		case "responses":
			switch r.Method {
			case http.MethodGet:
				t.handleListResponses(w, r, formID)
			case http.MethodPost:
				t.handleCreateResponse(w, r, formID)
			case http.MethodDelete:
				t.handleDeleteResponses(w, r, formID)
			default:
				writeTypeformError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
			}
		case "webhooks":
			if r.Method == http.MethodGet {
				t.handleListWebhooks(w, r, formID)
				return
			}
			writeTypeformError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		default:
			writeNotFound(w, "Resource not found")
		}
	case 3:
		formID := rest[0]
		if rest[1] == "webhooks" {
			tag := rest[2]
			switch r.Method {
			case http.MethodGet:
				t.handleGetWebhook(w, r, formID, tag)
			case http.MethodPut:
				t.handlePutWebhook(w, r, formID, tag)
			case http.MethodDelete:
				t.handleDeleteWebhook(w, r, formID, tag)
			default:
				writeTypeformError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
			}
			return
		}
		writeNotFound(w, "Resource not found")
	default:
		writeNotFound(w, "Resource not found")
	}
}

func (t *Twin) listForms(ctx context.Context) ([]Form, error) {
	recs, err := t.repo.List(ctx, kindForm)
	if err != nil {
		return nil, err
	}
	forms := make([]Form, 0, len(recs))
	for _, rec := range recs {
		var f Form
		if err := json.Unmarshal(rec.Payload, &f); err == nil {
			forms = append(forms, f)
		}
	}
	return forms, nil
}

func (t *Twin) handleListForms(w http.ResponseWriter, r *http.Request) {
	forms, err := t.listForms(r.Context())
	if err != nil {
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list forms")
		return
	}

	q := r.URL.Query()
	search := strings.ToLower(strings.TrimSpace(q.Get("search")))
	workspaceID := strings.TrimSpace(q.Get("workspace_id"))
	sortBy := strings.ToLower(strings.TrimSpace(q.Get("sort_by")))
	if sortBy == "" {
		sortBy = "created_at"
	}
	orderBy := strings.ToLower(strings.TrimSpace(q.Get("order_by")))
	if orderBy == "" {
		orderBy = "desc"
	}

	filtered := make([]Form, 0, len(forms))
	for _, f := range forms {
		if search != "" && !strings.Contains(strings.ToLower(f.Title), search) {
			continue
		}
		if workspaceID != "" && extractWorkspaceID(f.Workspace.Href) != workspaceID {
			continue
		}
		filtered = append(filtered, f)
	}

	sort.Slice(filtered, func(i, j int) bool {
		var a, b string
		if sortBy == "last_updated_at" {
			a, b = filtered[i].LastUpdatedAt, filtered[j].LastUpdatedAt
		} else {
			a, b = filtered[i].CreatedAt, filtered[j].CreatedAt
		}
		if a == b {
			return filtered[i].ID < filtered[j].ID
		}
		if orderBy == "asc" {
			return a < b
		}
		return a > b
	})

	page := saasutil.IntQuery(r, "page", 1, 10000)
	if page < 1 {
		page = 1
	}
	pageSize := saasutil.IntQuery(r, "page_size", 10, 200)
	if pageSize < 1 {
		pageSize = 10
	}
	total := len(filtered)
	pageCount := 0
	if total > 0 {
		pageCount = (total + pageSize - 1) / pageSize
	}
	offset := (page - 1) * pageSize
	pageForms, _ := saasutil.PaginateSlice(filtered, offset, pageSize)

	summaries := make([]FormSummary, 0, len(pageForms))
	for _, f := range pageForms {
		summaries = append(summaries, FormSummary{
			ID:            f.ID,
			Type:          f.Type,
			Title:         f.Title,
			LastUpdatedAt: f.LastUpdatedAt,
			CreatedAt:     f.CreatedAt,
			Settings:      f.Settings,
			Self:          f.Self,
			Theme:         f.Theme,
			Links:         f.Links,
		})
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"total_items": total,
		"page_count":  pageCount,
		"items":       summaries,
	})
}

type formWriteRequest struct {
	Title           string           `json:"title"`
	Type            string           `json:"type"`
	Workspace       *HrefLink        `json:"workspace"`
	WorkspaceID     string           `json:"workspace_id"`
	Theme           *HrefLink        `json:"theme"`
	Settings        map[string]any   `json:"settings"`
	WelcomeScreens  []map[string]any `json:"welcome_screens"`
	ThankYouScreens []map[string]any `json:"thankyou_screens"`
	Fields          []FormField      `json:"fields"`
	Hidden          []string         `json:"hidden"`
	Variables       map[string]any   `json:"variables"`
	Logic           []map[string]any `json:"logic"`
}

func (t *Twin) handleCreateForm(w http.ResponseWriter, r *http.Request) {
	var req formWriteRequest
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeBadRequest(w, "Invalid JSON payload")
		return
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		writeTypeformError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Field 'title' is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	wsHref := fmt.Sprintf("%s/workspaces/%s", t.apiBase(), DefaultWorkspaceID)
	if req.Workspace != nil && strings.TrimSpace(req.Workspace.Href) != "" {
		wsHref = t.normalizeWorkspaceHref(req.Workspace.Href)
	} else if strings.TrimSpace(req.WorkspaceID) != "" {
		wsHref = fmt.Sprintf("%s/workspaces/%s", t.apiBase(), strings.TrimSpace(req.WorkspaceID))
	}

	themeHref := fmt.Sprintf("%s/themes/default", t.apiBase())
	if req.Theme != nil && strings.TrimSpace(req.Theme.Href) != "" {
		themeHref = strings.TrimSpace(req.Theme.Href)
	}

	now := store.NowUTC()
	formID := saasutil.RandomID("tf", 4)
	f := Form{
		ID:              formID,
		Type:            firstNonEmpty(req.Type, "form"),
		Title:           title,
		Workspace:       HrefLink{Href: wsHref},
		Theme:           HrefLink{Href: themeHref},
		Settings:        normalizeFormSettings(req.Settings),
		WelcomeScreens:  req.WelcomeScreens,
		ThankYouScreens: req.ThankYouScreens,
		Fields:          normalizeFormFields(req.Fields),
		Hidden:          req.Hidden,
		Variables:       req.Variables,
		Logic:           req.Logic,
		CreatedAt:       now,
		LastUpdatedAt:   now,
		Self:            HrefLink{Href: fmt.Sprintf("%s/forms/%s", t.apiBase(), formID)},
		Links: FormLinks{
			Display:   fmt.Sprintf("%s/to/%s", t.webBase(), formID),
			Responses: fmt.Sprintf("%s/forms/%s/responses", t.apiBase(), formID),
		},
	}

	if err := t.repo.Put(r.Context(), kindForm, formID, f); err != nil {
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to create form")
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, f)
}

func (t *Twin) handleGetForm(w http.ResponseWriter, r *http.Request, formID string) {
	var f Form
	if err := t.repo.Get(r.Context(), kindForm, formID, &f); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w, "Form not found")
			return
		}
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to fetch form")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, f)
}

func (t *Twin) handleUpdateForm(w http.ResponseWriter, r *http.Request, formID string) {
	var req formWriteRequest
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeBadRequest(w, "Invalid JSON payload")
		return
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		writeTypeformError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Field 'title' is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var existing Form
	if err := t.repo.Get(r.Context(), kindForm, formID, &existing); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w, "Form not found")
			return
		}
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to fetch form")
		return
	}

	wsHref := existing.Workspace.Href
	if req.Workspace != nil && strings.TrimSpace(req.Workspace.Href) != "" {
		wsHref = t.normalizeWorkspaceHref(req.Workspace.Href)
	} else if strings.TrimSpace(req.WorkspaceID) != "" {
		wsHref = fmt.Sprintf("%s/workspaces/%s", t.apiBase(), strings.TrimSpace(req.WorkspaceID))
	}

	themeHref := existing.Theme.Href
	if req.Theme != nil && strings.TrimSpace(req.Theme.Href) != "" {
		themeHref = strings.TrimSpace(req.Theme.Href)
	}

	updated := Form{
		ID:              existing.ID,
		Type:            firstNonEmpty(req.Type, existing.Type, "form"),
		Title:           title,
		Workspace:       HrefLink{Href: wsHref},
		Theme:           HrefLink{Href: themeHref},
		Settings:        normalizeFormSettings(req.Settings),
		WelcomeScreens:  req.WelcomeScreens,
		ThankYouScreens: req.ThankYouScreens,
		Fields:          normalizeFormFields(req.Fields),
		Hidden:          req.Hidden,
		Variables:       req.Variables,
		Logic:           req.Logic,
		CreatedAt:       existing.CreatedAt,
		LastUpdatedAt:   store.NowUTC(),
		Self:            existing.Self,
		Links:           existing.Links,
	}

	if err := t.repo.Put(r.Context(), kindForm, formID, updated); err != nil {
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to update form")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, updated)
}

func (t *Twin) handlePatchForm(w http.ResponseWriter, r *http.Request, formID string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeBadRequest(w, "Failed to read request body")
		return
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		writeBadRequest(w, "Patch payload is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var f Form
	if err := t.repo.Get(r.Context(), kindForm, formID, &f); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w, "Form not found")
			return
		}
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to fetch form")
		return
	}
	if f.Settings == nil {
		f.Settings = map[string]any{}
	}

	if strings.HasPrefix(trimmed, "[") {
		var ops []JSONPatchOp
		if err := json.Unmarshal(body, &ops); err != nil {
			writeBadRequest(w, "Invalid JSON Patch payload")
			return
		}
		for _, op := range ops {
			if err := t.applyFormPatchOp(&f, op); err != nil {
				writeBadRequest(w, err.Error())
				return
			}
		}
	} else {
		var patch map[string]any
		if err := json.Unmarshal(body, &patch); err != nil {
			writeBadRequest(w, "Invalid JSON payload")
			return
		}
		if v, ok := patch["title"].(string); ok && strings.TrimSpace(v) != "" {
			f.Title = strings.TrimSpace(v)
		}
		if v, ok := patch["type"].(string); ok && strings.TrimSpace(v) != "" {
			f.Type = strings.TrimSpace(v)
		}
		if settings, ok := patch["settings"].(map[string]any); ok {
			for k, v := range settings {
				f.Settings[k] = v
			}
		}
		if theme, ok := patch["theme"].(map[string]any); ok {
			if href := saasutil.StringParam(theme, "href"); href != "" {
				f.Theme = HrefLink{Href: href}
			}
		}
		if ws, ok := patch["workspace"].(map[string]any); ok {
			if href := saasutil.StringParam(ws, "href"); href != "" {
				f.Workspace = HrefLink{Href: t.normalizeWorkspaceHref(href)}
			}
		}
		if hiddenRaw, ok := patch["hidden"]; ok {
			if b, err := json.Marshal(hiddenRaw); err == nil {
				var hidden []string
				if err := json.Unmarshal(b, &hidden); err == nil {
					f.Hidden = hidden
				}
			}
		}
		if fieldsRaw, ok := patch["fields"]; ok {
			if b, err := json.Marshal(fieldsRaw); err == nil {
				var fields []FormField
				if err := json.Unmarshal(b, &fields); err == nil {
					f.Fields = normalizeFormFields(fields)
				}
			}
		}
	}

	f.LastUpdatedAt = store.NowUTC()
	if err := t.repo.Put(r.Context(), kindForm, formID, f); err != nil {
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to save form patch")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) applyFormPatchOp(f *Form, op JSONPatchOp) error {
	action := strings.ToLower(strings.TrimSpace(op.Op))
	path := strings.TrimSpace(op.Path)
	if action == "" || path == "" {
		return errors.New("patch op and path are required")
	}

	switch {
	case path == "/title":
		if action != "replace" && action != "add" {
			return fmt.Errorf("unsupported op %q for /title", op.Op)
		}
		s, ok := op.Value.(string)
		if !ok || strings.TrimSpace(s) == "" {
			return errors.New("/title must be a non-empty string")
		}
		f.Title = strings.TrimSpace(s)
	case path == "/type":
		if action != "replace" && action != "add" {
			return fmt.Errorf("unsupported op %q for /type", op.Op)
		}
		s, ok := op.Value.(string)
		if !ok || strings.TrimSpace(s) == "" {
			return errors.New("/type must be a non-empty string")
		}
		f.Type = strings.TrimSpace(s)
	case path == "/theme" || path == "/theme/href":
		if action != "replace" && action != "add" {
			return fmt.Errorf("unsupported op %q for %s", op.Op, path)
		}
		if s, ok := op.Value.(string); ok && strings.TrimSpace(s) != "" {
			f.Theme = HrefLink{Href: strings.TrimSpace(s)}
		} else if m, ok := op.Value.(map[string]any); ok {
			if href := saasutil.StringParam(m, "href"); href != "" {
				f.Theme = HrefLink{Href: href}
			}
		} else {
			return errors.New("invalid theme value")
		}
	case path == "/workspace" || path == "/workspace/href":
		if action != "replace" && action != "add" {
			return fmt.Errorf("unsupported op %q for %s", op.Op, path)
		}
		if s, ok := op.Value.(string); ok && strings.TrimSpace(s) != "" {
			f.Workspace = HrefLink{Href: t.normalizeWorkspaceHref(s)}
		} else if m, ok := op.Value.(map[string]any); ok {
			if href := saasutil.StringParam(m, "href"); href != "" {
				f.Workspace = HrefLink{Href: t.normalizeWorkspaceHref(href)}
			}
		} else {
			return errors.New("invalid workspace value")
		}
	case path == "/settings":
		if action != "replace" && action != "add" {
			return fmt.Errorf("unsupported op %q for /settings", op.Op)
		}
		m, ok := op.Value.(map[string]any)
		if !ok {
			return errors.New("/settings must be an object")
		}
		f.Settings = normalizeFormSettings(m)
	case strings.HasPrefix(path, "/settings/"):
		key := strings.TrimPrefix(path, "/settings/")
		if key == "" {
			return errors.New("empty settings key")
		}
		switch action {
		case "replace", "add":
			f.Settings[key] = op.Value
		case "remove":
			delete(f.Settings, key)
		default:
			return fmt.Errorf("unsupported op %q for %s", op.Op, path)
		}
	case path == "/hidden":
		switch action {
		case "replace", "add":
			b, err := json.Marshal(op.Value)
			if err != nil {
				return errors.New("invalid /hidden value")
			}
			var hidden []string
			if err := json.Unmarshal(b, &hidden); err != nil {
				return errors.New("/hidden must be an array of strings")
			}
			f.Hidden = hidden
		case "remove":
			f.Hidden = nil
		default:
			return fmt.Errorf("unsupported op %q for /hidden", op.Op)
		}
	case path == "/hidden/-":
		if action != "add" {
			return fmt.Errorf("unsupported op %q for /hidden/-", op.Op)
		}
		s, ok := op.Value.(string)
		if !ok || strings.TrimSpace(s) == "" {
			return errors.New("hidden field name must be a non-empty string")
		}
		f.Hidden = append(f.Hidden, strings.TrimSpace(s))
	case strings.HasPrefix(path, "/hidden/"):
		idxStr := strings.TrimPrefix(path, "/hidden/")
		idx, err := strconv.Atoi(idxStr)
		if err != nil || idx < 0 || idx >= len(f.Hidden) {
			return fmt.Errorf("invalid hidden index %q", idxStr)
		}
		switch action {
		case "replace":
			s, ok := op.Value.(string)
			if !ok {
				return errors.New("hidden field name must be a string")
			}
			f.Hidden[idx] = strings.TrimSpace(s)
		case "remove":
			f.Hidden = append(f.Hidden[:idx], f.Hidden[idx+1:]...)
		default:
			return fmt.Errorf("unsupported op %q for %s", op.Op, path)
		}
	case path == "/fields":
		if action != "replace" && action != "add" {
			return fmt.Errorf("unsupported op %q for /fields", op.Op)
		}
		b, err := json.Marshal(op.Value)
		if err != nil {
			return errors.New("invalid /fields value")
		}
		var fields []FormField
		if err := json.Unmarshal(b, &fields); err != nil {
			return errors.New("/fields must be an array of field objects")
		}
		f.Fields = normalizeFormFields(fields)
	case path == "/fields/-":
		if action != "add" {
			return fmt.Errorf("unsupported op %q for /fields/-", op.Op)
		}
		b, err := json.Marshal(op.Value)
		if err != nil {
			return errors.New("invalid field value")
		}
		var fld FormField
		if err := json.Unmarshal(b, &fld); err != nil {
			return errors.New("invalid field object")
		}
		f.Fields = append(f.Fields, normalizeFormFields([]FormField{fld})...)
	case strings.HasPrefix(path, "/fields/"):
		idxStr := strings.TrimPrefix(path, "/fields/")
		idx, err := strconv.Atoi(idxStr)
		if err != nil || idx < 0 || idx >= len(f.Fields) {
			return fmt.Errorf("invalid field index %q", idxStr)
		}
		switch action {
		case "replace":
			b, err := json.Marshal(op.Value)
			if err != nil {
				return errors.New("invalid field value")
			}
			var fld FormField
			if err := json.Unmarshal(b, &fld); err != nil {
				return errors.New("invalid field object")
			}
			f.Fields[idx] = normalizeFormFields([]FormField{fld})[0]
		case "remove":
			f.Fields = append(f.Fields[:idx], f.Fields[idx+1:]...)
		default:
			return fmt.Errorf("unsupported op %q for %s", op.Op, path)
		}
	default:
		return fmt.Errorf("unsupported patch path %q", path)
	}
	return nil
}

func (t *Twin) handleDeleteForm(w http.ResponseWriter, r *http.Request, formID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	deleted, err := t.repo.Delete(r.Context(), kindForm, formID)
	if err != nil {
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to delete form")
		return
	}
	if !deleted {
		writeNotFound(w, "Form not found")
		return
	}

	// Clean up responses and webhooks belonging to the deleted form.
	prefix := formID + ":"
	if recs, err := t.repo.List(r.Context(), kindResponse); err == nil {
		for _, rec := range recs {
			if strings.HasPrefix(rec.Key, prefix) {
				_, _ = t.repo.Delete(r.Context(), kindResponse, rec.Key)
			}
		}
	}
	if recs, err := t.repo.List(r.Context(), kindWebhook); err == nil {
		for _, rec := range recs {
			if strings.HasPrefix(rec.Key, prefix) {
				_, _ = t.repo.Delete(r.Context(), kindWebhook, rec.Key)
			}
		}
	}

	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Responses API
// -----------------------------------------------------------------------------

func (t *Twin) listResponsesForForm(ctx context.Context, formID string) ([]storedFormResponse, error) {
	recs, err := t.repo.List(ctx, kindResponse)
	if err != nil {
		return nil, err
	}
	prefix := formID + ":"
	out := make([]storedFormResponse, 0)
	for _, rec := range recs {
		if !strings.HasPrefix(rec.Key, prefix) {
			continue
		}
		var sr storedFormResponse
		if err := json.Unmarshal(rec.Payload, &sr); err == nil {
			sr.Response.FormID = sr.FormID
			sr.Response.Completed = sr.Completed
			out = append(out, sr)
		}
	}
	return out, nil
}

func (t *Twin) handleListResponses(w http.ResponseWriter, r *http.Request, formID string) {
	var form Form
	if err := t.repo.Get(r.Context(), kindForm, formID, &form); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w, "Form not found")
			return
		}
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load form")
		return
	}

	all, err := t.listResponsesForForm(r.Context(), formID)
	if err != nil {
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list responses")
		return
	}

	q := r.URL.Query()
	var sinceTime, untilTime *time.Time
	if s := strings.TrimSpace(q.Get("since")); s != "" {
		parsed, err := parseTimestamp(s)
		if err != nil {
			writeBadRequest(w, "Invalid 'since' timestamp; expected RFC3339/ISO8601")
			return
		}
		sinceTime = &parsed
	}
	if u := strings.TrimSpace(q.Get("until")); u != "" {
		parsed, err := parseTimestamp(u)
		if err != nil {
			writeBadRequest(w, "Invalid 'until' timestamp; expected RFC3339/ISO8601")
			return
		}
		untilTime = &parsed
	}

	var completedFilter *bool
	if rawComp := strings.TrimSpace(q.Get("completed")); rawComp != "" {
		b, err := strconv.ParseBool(rawComp)
		if err != nil {
			writeBadRequest(w, "Invalid 'completed' boolean parameter")
			return
		}
		completedFilter = &b
	}

	queryStr := strings.ToLower(strings.TrimSpace(q.Get("query")))
	includeIDs := parseCSVSet(q.Get("included_response_ids"))
	excludeIDs := parseCSVSet(q.Get("excluded_response_ids"))
	fieldIDs := parseCSVSet(q.Get("fields"))
	afterToken := strings.TrimSpace(q.Get("after"))
	beforeToken := strings.TrimSpace(q.Get("before"))

	sortField := "submitted_at"
	sortOrder := "desc"
	if rawSort := strings.TrimSpace(q.Get("sort")); rawSort != "" {
		parts := strings.Split(rawSort, ",")
		if parts[0] != "" {
			sortField = strings.ToLower(strings.TrimSpace(parts[0]))
		}
		if len(parts) > 1 && parts[1] != "" {
			sortOrder = strings.ToLower(strings.TrimSpace(parts[1]))
		}
	}

	// Filter responses
	filtered := make([]FormResponse, 0, len(all))
	for _, sr := range all {
		resp := sr.Response
		if completedFilter != nil && sr.Completed != *completedFilter {
			continue
		}
		if len(includeIDs) > 0 && !includeIDs[resp.Token] {
			continue
		}
		if len(excludeIDs) > 0 && excludeIDs[resp.Token] {
			continue
		}

		tsStr := firstNonEmpty(resp.SubmittedAt, resp.LandedAt)
		if sinceTime != nil || untilTime != nil {
			ts, err := parseTimestamp(tsStr)
			if err != nil {
				continue
			}
			if sinceTime != nil && ts.Before(*sinceTime) {
				continue
			}
			if untilTime != nil && ts.After(*untilTime) {
				continue
			}
		}

		if queryStr != "" && !responseMatchesQuery(resp, queryStr) {
			continue
		}

		if len(fieldIDs) > 0 {
			kept := make([]ResponseAnswer, 0, len(resp.Answers))
			for _, ans := range resp.Answers {
				if fieldIDs[ans.Field.ID] || (ans.Field.Ref != "" && fieldIDs[ans.Field.Ref]) {
					kept = append(kept, ans)
				}
			}
			resp.Answers = kept
		}
		if resp.Answers == nil {
			resp.Answers = []ResponseAnswer{}
		}
		filtered = append(filtered, resp)
	}

	// Sort deterministically
	sort.Slice(filtered, func(i, j int) bool {
		var a, b string
		if sortField == "landed_at" {
			a, b = filtered[i].LandedAt, filtered[j].LandedAt
		} else {
			a = firstNonEmpty(filtered[i].SubmittedAt, filtered[i].LandedAt)
			b = firstNonEmpty(filtered[j].SubmittedAt, filtered[j].LandedAt)
		}
		if a == b {
			return filtered[i].Token < filtered[j].Token
		}
		if sortOrder == "asc" {
			return a < b
		}
		return a > b
	})

	totalItems := len(filtered)
	pageSize := saasutil.IntQuery(r, "page_size", 25, 1000)
	if pageSize < 1 {
		pageSize = 25
	}
	pageCount := 0
	if totalItems > 0 {
		pageCount = (totalItems + pageSize - 1) / pageSize
	}

	// Apply cursor slicing (after / before) if supplied
	window := filtered
	if afterToken != "" {
		for idx, item := range window {
			if item.Token == afterToken {
				window = window[idx+1:]
				break
			}
		}
	}
	if beforeToken != "" {
		for idx, item := range window {
			if item.Token == beforeToken {
				window = window[:idx]
				break
			}
		}
	}
	if len(window) > pageSize {
		window = window[:pageSize]
	}
	if window == nil {
		window = []FormResponse{}
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"total_items": totalItems,
		"page_count":  pageCount,
		"items":       window,
	})
}

func (t *Twin) handleCreateResponse(w http.ResponseWriter, r *http.Request, formID string) {
	var req struct {
		Token       string            `json:"token"`
		LandingID   string            `json:"landing_id"`
		ResponseID  string            `json:"response_id"`
		LandedAt    string            `json:"landed_at"`
		SubmittedAt string            `json:"submitted_at"`
		Completed   *bool             `json:"completed"`
		Metadata    *ResponseMetadata `json:"metadata"`
		Hidden      map[string]string `json:"hidden"`
		Calculated  *Calculated       `json:"calculated"`
		Variables   []map[string]any  `json:"variables"`
		Answers     []ResponseAnswer  `json:"answers"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeBadRequest(w, "Invalid JSON payload")
		return
	}

	t.mu.Lock()

	var form Form
	if err := t.repo.Get(r.Context(), kindForm, formID, &form); err != nil {
		t.mu.Unlock()
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w, "Form not found")
			return
		}
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load form")
		return
	}

	now := store.NowUTC()
	tok := firstNonEmpty(req.Token, req.ResponseID, req.LandingID, saasutil.RandomID("", 16))
	completed := true
	if req.Completed != nil {
		completed = *req.Completed
	}
	submittedAt := strings.TrimSpace(req.SubmittedAt)
	if completed && submittedAt == "" {
		submittedAt = now
	}
	if !completed {
		submittedAt = ""
	}
	landedAt := firstNonEmpty(req.LandedAt, submittedAt, now)

	answers := req.Answers
	if answers == nil {
		answers = []ResponseAnswer{}
	}
	enrichAnswersFromForm(&form, answers)

	meta := req.Metadata
	if meta == nil {
		meta = &ResponseMetadata{
			UserAgent: firstNonEmpty(r.UserAgent(), "Simverse/1.0"),
			Platform:  "other",
			Referer:   fmt.Sprintf("%s/to/%s", t.webBase(), formID),
			NetworkID: "simverse-net",
			Browser:   "default",
		}
	}

	resp := FormResponse{
		FormID:      formID,
		Completed:   completed,
		LandingID:   firstNonEmpty(req.LandingID, tok),
		Token:       tok,
		ResponseID:  firstNonEmpty(req.ResponseID, tok),
		LandedAt:    landedAt,
		SubmittedAt: submittedAt,
		Metadata:    meta,
		Hidden:      req.Hidden,
		Calculated:  req.Calculated,
		Variables:   req.Variables,
		Answers:     answers,
	}

	if err := t.repo.Put(r.Context(), kindResponse, responseRecordKey(formID, tok), storedFormResponse{
		FormID:    formID,
		Completed: completed,
		Response:  resp,
	}); err != nil {
		t.mu.Unlock()
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to record response")
		return
	}

	// Collect matching enabled webhooks while holding the lock, then dispatch outside lock.
	var hooks []Webhook
	if completed {
		hooks, _ = t.listWebhooksForForm(r.Context(), formID)
	}
	t.mu.Unlock()

	if completed && len(hooks) > 0 {
		t.dispatchFormResponseWebhooks(form, resp, hooks)
	}

	saasutil.WriteJSON(w, http.StatusCreated, resp)
}

func (t *Twin) handleDeleteResponses(w http.ResponseWriter, r *http.Request, formID string) {
	rawIDs := strings.TrimSpace(r.URL.Query().Get("included_response_ids"))
	if rawIDs == "" {
		writeBadRequest(w, "Query parameter 'included_response_ids' is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var form Form
	if err := t.repo.Get(r.Context(), kindForm, formID, &form); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w, "Form not found")
			return
		}
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load form")
		return
	}

	for id := range parseCSVSet(rawIDs) {
		_, _ = t.repo.Delete(r.Context(), kindResponse, responseRecordKey(formID, id))
	}
	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Webhooks API & Signed Outbound Delivery
// -----------------------------------------------------------------------------

func (t *Twin) listWebhooksForForm(ctx context.Context, formID string) ([]Webhook, error) {
	recs, err := t.repo.List(ctx, kindWebhook)
	if err != nil {
		return nil, err
	}
	prefix := formID + ":"
	out := make([]Webhook, 0)
	for _, rec := range recs {
		if !strings.HasPrefix(rec.Key, prefix) {
			continue
		}
		var wh Webhook
		if err := json.Unmarshal(rec.Payload, &wh); err == nil {
			out = append(out, wh)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Tag < out[j].Tag
	})
	return out, nil
}

func (t *Twin) handleListWebhooks(w http.ResponseWriter, r *http.Request, formID string) {
	var form Form
	if err := t.repo.Get(r.Context(), kindForm, formID, &form); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w, "Form not found")
			return
		}
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load form")
		return
	}

	hooks, err := t.listWebhooksForForm(r.Context(), formID)
	if err != nil {
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list webhooks")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"items": hooks,
	})
}

func (t *Twin) handleGetWebhook(w http.ResponseWriter, r *http.Request, formID, tag string) {
	var form Form
	if err := t.repo.Get(r.Context(), kindForm, formID, &form); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w, "Form not found")
			return
		}
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load form")
		return
	}

	var wh Webhook
	if err := t.repo.Get(r.Context(), kindWebhook, webhookRecordKey(formID, tag), &wh); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w, "Webhook not found")
			return
		}
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load webhook")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, wh)
}

func (t *Twin) handlePutWebhook(w http.ResponseWriter, r *http.Request, formID, tag string) {
	var req struct {
		URL        string          `json:"url"`
		Enabled    *bool           `json:"enabled"`
		Secret     *string         `json:"secret"`
		VerifySSL  *bool           `json:"verify_ssl"`
		EventTypes map[string]bool `json:"event_types"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeBadRequest(w, "Invalid JSON payload")
		return
	}
	targetURL := strings.TrimSpace(req.URL)
	if targetURL == "" {
		writeTypeformError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Field 'url' is required")
		return
	}
	parsedURL, err := url.Parse(targetURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		writeTypeformError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Field 'url' must be a valid HTTP(S) URL")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var form Form
	if err := t.repo.Get(r.Context(), kindForm, formID, &form); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w, "Form not found")
			return
		}
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load form")
		return
	}

	now := store.NowUTC()
	var existing Webhook
	hasExisting := t.repo.Get(r.Context(), kindWebhook, webhookRecordKey(formID, tag), &existing) == nil

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	} else if hasExisting {
		enabled = existing.Enabled
	}

	verifySSL := true
	if req.VerifySSL != nil {
		verifySSL = *req.VerifySSL
	} else if hasExisting {
		verifySSL = existing.VerifySSL
	}

	secret := ""
	if req.Secret != nil {
		secret = *req.Secret
	} else if hasExisting {
		secret = existing.Secret
	}

	evTypes := req.EventTypes
	if len(evTypes) == 0 {
		if hasExisting && len(existing.EventTypes) > 0 {
			evTypes = existing.EventTypes
		} else {
			evTypes = map[string]bool{"form_response": true}
		}
	}

	whID := saasutil.RandomID("wh_", 6)
	createdAt := now
	if hasExisting {
		whID = existing.ID
		createdAt = existing.CreatedAt
	}

	wh := Webhook{
		ID:         whID,
		FormID:     formID,
		Tag:        tag,
		URL:        targetURL,
		Enabled:    enabled,
		VerifySSL:  verifySSL,
		Secret:     secret,
		CreatedAt:  createdAt,
		UpdatedAt:  now,
		EventTypes: evTypes,
	}

	if err := t.repo.Put(r.Context(), kindWebhook, webhookRecordKey(formID, tag), wh); err != nil {
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to save webhook")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, wh)
}

func (t *Twin) handleDeleteWebhook(w http.ResponseWriter, r *http.Request, formID, tag string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var form Form
	if err := t.repo.Get(r.Context(), kindForm, formID, &form); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w, "Form not found")
			return
		}
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load form")
		return
	}

	deleted, err := t.repo.Delete(r.Context(), kindWebhook, webhookRecordKey(formID, tag))
	if err != nil {
		writeTypeformError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to delete webhook")
		return
	}
	if !deleted {
		writeNotFound(w, "Webhook not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) dispatchFormResponseWebhooks(form Form, resp FormResponse, hooks []Webhook) {
	defFields := make([]WebhookDefinitionField, 0, len(form.Fields))
	for _, f := range form.Fields {
		defFields = append(defFields, WebhookDefinitionField{
			ID:         f.ID,
			Title:      f.Title,
			Type:       f.Type,
			Ref:        f.Ref,
			Properties: f.Properties,
		})
	}

	eventPayload := WebhookEventPayload{
		EventID:   store.NewUUIDv7(),
		EventType: "form_response",
		FormResponse: WebhookFormResponseBody{
			FormID:      form.ID,
			Token:       resp.Token,
			LandedAt:    resp.LandedAt,
			SubmittedAt: resp.SubmittedAt,
			Hidden:      resp.Hidden,
			Calculated:  resp.Calculated,
			Definition: WebhookFormDefinition{
				ID:     form.ID,
				Title:  form.Title,
				Fields: defFields,
			},
			Answers: resp.Answers,
		},
	}

	payloadBytes, err := json.Marshal(eventPayload)
	if err != nil {
		return
	}

	for _, hook := range hooks {
		if !hook.Enabled || strings.TrimSpace(hook.URL) == "" {
			continue
		}
		if len(hook.EventTypes) > 0 {
			if allow, exists := hook.EventTypes["form_response"]; exists && !allow {
				continue
			}
		}
		headers := map[string]string{
			"User-Agent": "Typeform Webhooks",
		}
		if hook.Secret != "" {
			headers["Typeform-Signature"] = "sha256=" + saasutil.HMACSHA256Base64(hook.Secret, payloadBytes)
		}
		t.webhooks.DispatchAsync(hook.ID, "form_response", hook.URL, payloadBytes, headers)
	}
}

// -----------------------------------------------------------------------------
// Internal Helpers
// -----------------------------------------------------------------------------

func responseRecordKey(formID, token string) string {
	return formID + ":" + token
}

func webhookRecordKey(formID, tag string) string {
	return formID + ":" + tag
}

func (t *Twin) normalizeWorkspaceHref(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Sprintf("%s/workspaces/%s", t.apiBase(), DefaultWorkspaceID)
	}
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		return raw
	}
	return fmt.Sprintf("%s/workspaces/%s", t.apiBase(), strings.TrimPrefix(raw, "/workspaces/"))
}

func extractWorkspaceID(href string) string {
	href = strings.TrimSuffix(strings.TrimSpace(href), "/")
	if href == "" {
		return ""
	}
	idx := strings.LastIndex(href, "/")
	if idx < 0 {
		return href
	}
	return href[idx+1:]
}

func normalizeFormSettings(in map[string]any) map[string]any {
	out := map[string]any{
		"language":                "en",
		"is_public":               true,
		"progress_bar":            "proportion",
		"show_progress_bar":       true,
		"show_typeform_branding":  true,
		"are_uploads_public":      false,
		"show_time_to_complete":   true,
		"show_number_of_submissions": false,
	}
	for k, v := range in {
		out[k] = v
	}
	return out
}

func normalizeFormFields(fields []FormField) []FormField {
	if len(fields) == 0 {
		return []FormField{}
	}
	out := make([]FormField, len(fields))
	for i, f := range fields {
		if strings.TrimSpace(f.ID) == "" {
			f.ID = saasutil.RandomID("fld_", 4)
		}
		if strings.TrimSpace(f.Ref) == "" {
			f.Ref = f.ID
		}
		if strings.TrimSpace(f.Type) == "" {
			f.Type = "short_text"
		}
		out[i] = f
	}
	return out
}

func enrichAnswersFromForm(form *Form, answers []ResponseAnswer) {
	if form == nil || len(answers) == 0 {
		return
	}
	byID := make(map[string]FormField, len(form.Fields))
	byRef := make(map[string]FormField, len(form.Fields))
	for _, f := range form.Fields {
		byID[f.ID] = f
		if f.Ref != "" {
			byRef[f.Ref] = f
		}
	}
	for i := range answers {
		var matched FormField
		var ok bool
		if answers[i].Field.ID != "" {
			matched, ok = byID[answers[i].Field.ID]
		}
		if !ok && answers[i].Field.Ref != "" {
			matched, ok = byRef[answers[i].Field.Ref]
		}
		if ok {
			if answers[i].Field.ID == "" {
				answers[i].Field.ID = matched.ID
			}
			if answers[i].Field.Ref == "" {
				answers[i].Field.Ref = matched.Ref
			}
			if answers[i].Field.Type == "" {
				answers[i].Field.Type = matched.Type
			}
		}
	}
}

func responseMatchesQuery(resp FormResponse, queryLower string) bool {
	if strings.Contains(strings.ToLower(resp.Token), queryLower) {
		return true
	}
	for k, v := range resp.Hidden {
		if strings.Contains(strings.ToLower(k), queryLower) || strings.Contains(strings.ToLower(v), queryLower) {
			return true
		}
	}
	for _, ans := range resp.Answers {
		candidates := []string{
			ans.Text,
			ans.Email,
			ans.URL,
			ans.FileURL,
			ans.Date,
			ans.PhoneNumber,
		}
		if ans.Number != nil {
			candidates = append(candidates, strconv.FormatFloat(*ans.Number, 'f', -1, 64))
		}
		if ans.Boolean != nil {
			candidates = append(candidates, strconv.FormatBool(*ans.Boolean))
		}
		if ans.Choice != nil {
			candidates = append(candidates, ans.Choice.Label, ans.Choice.Other, ans.Choice.Ref)
		}
		if ans.Choices != nil {
			candidates = append(candidates, ans.Choices.Labels...)
			candidates = append(candidates, ans.Choices.Other)
			candidates = append(candidates, ans.Choices.Refs...)
		}
		for _, c := range candidates {
			if c != "" && strings.Contains(strings.ToLower(c), queryLower) {
				return true
			}
		}
	}
	return false
}

func parseTimestamp(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid timestamp %q", raw)
}

func parseCSVSet(raw string) map[string]bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	out := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out[part] = true
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

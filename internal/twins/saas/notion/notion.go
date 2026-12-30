package notion

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

var _ core.SaaSTwin = (*Twin)(nil)

const (
	DefaultBearerToken       = "ntn_simverse_notion_token"
	DefaultLegacyBearerToken = "secret_simverse_notion_token"
	DefaultOAuthClientID     = "simverse-notion-client"
	DefaultOAuthClientSecret = "simverse-notion-secret"
)

// Twin implements the Notion SaaS twin (notion.<tld>, api.notion.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

func defaultCredentials() []saasutil.Credential {
	meta := map[string]string{
		"bot_id":         defaultBotID,
		"workspace_id":   defaultWorkspaceID,
		"workspace_name": defaultWorkspaceName,
	}
	return []saasutil.Credential{
		{
			ID:       "default-notion-token",
			Kind:     saasutil.AuthKindBearer,
			Token:    DefaultBearerToken,
			Owner:    "Simverse Integration",
			Metadata: meta,
		},
		{
			ID:       "default-notion-legacy-token",
			Kind:     saasutil.AuthKindBearer,
			Token:    DefaultLegacyBearerToken,
			Owner:    "Simverse Integration",
			Metadata: meta,
		},
		{
			ID:           "default-notion-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        "Simverse Notion App",
			Metadata:     meta,
		},
	}
}

// New creates a new Notion SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("notion")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

func (t *Twin) Name() string { return "notion" }

func (t *Twin) Hostnames() []string {
	return []string{
		"notion." + t.tld,
		"api.notion." + t.tld,
	}
}

func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed notion auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	type seedWebhook struct {
		ID                string   `json:"id"`
		URL               string   `json:"url"`
		VerificationToken string   `json:"verification_token"`
		Secret            string   `json:"secret"`
		Events            []string `json:"events"`
		Active            *bool    `json:"active"`
		CreatedTime       string   `json:"created_time"`
	}
	var seed struct {
		Users     []User           `json:"users"`
		Databases []Database       `json:"databases"`
		Pages     []Page           `json:"pages"`
		Blocks    []map[string]any `json:"blocks"`
		Comments  []Comment        `json:"comments"`
		Webhooks  []seedWebhook    `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode notion seed: %w", err)
	}

	now := store.NowUTC()
	botRef := PartialUser{Object: "user", ID: defaultBotID}

	for _, u := range seed.Users {
		u.Object = "user"
		if u.ID == "" {
			u.ID = store.NewUUIDv7()
		} else {
			u.ID = normalizeID(u.ID)
		}
		if u.Type == "" {
			if u.Bot != nil {
				u.Type = "bot"
			} else {
				u.Type = "person"
			}
		}
		if err := t.repo.Put(ctx, "user", u.ID, u); err != nil {
			return err
		}
	}

	dbSchemas := make(map[string]map[string]any, len(seed.Databases))
	for _, db := range seed.Databases {
		db.Object = "database"
		if db.ID == "" {
			db.ID = store.NewUUIDv7()
		} else {
			db.ID = normalizeID(db.ID)
		}
		if db.CreatedTime == "" {
			db.CreatedTime = now
		}
		if db.LastEditedTime == "" {
			db.LastEditedTime = db.CreatedTime
		}
		if db.CreatedBy.ID == "" {
			db.CreatedBy = botRef
		} else {
			db.CreatedBy.Object = "user"
		}
		if db.LastEditedBy.ID == "" {
			db.LastEditedBy = db.CreatedBy
		} else {
			db.LastEditedBy.Object = "user"
		}
		db.Title = normalizeRichTextSlice(db.Title)
		db.Description = normalizeRichTextSlice(db.Description)
		db.Properties = normalizeDatabaseProperties(db.Properties)
		db.Parent = normalizeParent(db.Parent)
		if db.Parent.Type == "" {
			db.Parent = Parent{Type: "workspace", Workspace: true}
		}
		if db.URL == "" {
			db.URL = notionURL(t.tld, db.ID)
		}
		if db.Archived || db.InTrash {
			db.Archived = true
			db.InTrash = true
		}
		dbSchemas[db.ID] = db.Properties
		if err := t.repo.Put(ctx, "database", db.ID, db); err != nil {
			return err
		}
	}

	for _, p := range seed.Pages {
		p.Object = "page"
		if p.ID == "" {
			p.ID = store.NewUUIDv7()
		} else {
			p.ID = normalizeID(p.ID)
		}
		if p.CreatedTime == "" {
			p.CreatedTime = now
		}
		if p.LastEditedTime == "" {
			p.LastEditedTime = p.CreatedTime
		}
		if p.CreatedBy.ID == "" {
			p.CreatedBy = botRef
		} else {
			p.CreatedBy.Object = "user"
		}
		if p.LastEditedBy.ID == "" {
			p.LastEditedBy = p.CreatedBy
		} else {
			p.LastEditedBy.Object = "user"
		}
		p.Parent = normalizeParent(p.Parent)
		if p.Parent.Type == "" {
			p.Parent = Parent{Type: "workspace", Workspace: true}
		}
		var schema map[string]any
		if p.Parent.DatabaseID != "" {
			schema = dbSchemas[p.Parent.DatabaseID]
		}
		p.Properties = normalizePageProperties(p.Properties, schema)
		if p.URL == "" {
			p.URL = notionURL(t.tld, p.ID)
		}
		if p.Archived || p.InTrash {
			p.Archived = true
			p.InTrash = true
		}
		if err := t.repo.Put(ctx, "page", p.ID, p); err != nil {
			return err
		}
	}

	orderCounters := make(map[string]int)
	for _, rawBlk := range seed.Blocks {
		var parent Parent
		if pm, ok := rawBlk["parent"].(map[string]any); ok {
			b, _ := json.Marshal(pm)
			_ = json.Unmarshal(b, &parent)
		}
		if pid, ok := rawBlk["parent_id"].(string); ok && pid != "" && parentTargetID(parent) == "" {
			parent = Parent{Type: "page_id", PageID: pid}
		}
		parent = normalizeParent(parent)
		parentID := parentTargetID(parent)
		if parentID == "" {
			continue
		}
		orderCounters[parentID]++
		if _, err := t.createBlockLocked(ctx, parent, rawBlk, orderCounters[parentID], botRef); err != nil {
			return err
		}
	}

	for _, c := range seed.Comments {
		c.Object = "comment"
		if c.ID == "" {
			c.ID = store.NewUUIDv7()
		} else {
			c.ID = normalizeID(c.ID)
		}
		c.Parent = normalizeParent(c.Parent)
		if c.DiscussionID == "" {
			c.DiscussionID = store.NewUUIDv7()
		} else {
			c.DiscussionID = normalizeID(c.DiscussionID)
		}
		if c.CreatedTime == "" {
			c.CreatedTime = now
		}
		if c.LastEditedTime == "" {
			c.LastEditedTime = c.CreatedTime
		}
		if c.CreatedBy.ID == "" {
			c.CreatedBy = botRef
		} else {
			c.CreatedBy.Object = "user"
		}
		c.RichText = normalizeRichTextSlice(c.RichText)
		if err := t.repo.Put(ctx, "comment", c.ID, c); err != nil {
			return err
		}
	}

	for _, shk := range seed.Webhooks {
		active := true
		if shk.Active != nil {
			active = *shk.Active
		}
		hk := Webhook{
			ID:                shk.ID,
			URL:               shk.URL,
			VerificationToken: shk.VerificationToken,
			Secret:            shk.Secret,
			Events:            shk.Events,
			Active:            active,
			CreatedTime:       shk.CreatedTime,
		}
		if hk.ID == "" {
			hk.ID = store.NewUUIDv7()
		}
		if len(hk.Events) == 0 {
			hk.Events = []string{"*"}
		}
		if hk.CreatedTime == "" {
			hk.CreatedTime = now
		}
		if err := t.repo.Put(ctx, "webhook", hk.ID, hk); err != nil {
			return err
		}
	}

	return nil
}

// writeError writes an exact Notion REST API v1 JSON error envelope.
func writeError(w http.ResponseWriter, status int, code, message string) {
	saasutil.WriteJSON(w, status, map[string]any{
		"object":  "error",
		"status":  status,
		"code":    code,
		"message": message,
	})
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "" {
		if r.Method == http.MethodGet {
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{
				"object":      "service",
				"service":     "simverse-notion",
				"status":      "ok",
				"api_version": defaultAPIVersion,
			})
			return
		}
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed.")
		return
	}

	// OAuth 2.0 endpoints use HTTP Basic client_id:client_secret and do not require Notion-Version.
	switch path {
	case "/v1/oauth/token":
		t.handleOAuthToken(w, r)
		return
	case "/v1/oauth/revoke":
		t.handleOAuthRevoke(w, r)
		return
	}

	if !strings.HasPrefix(path, "/v1/") && path != "/v1" {
		writeError(w, http.StatusNotFound, "invalid_request_url", "Invalid request URL.")
		return
	}

	// Enforce Bearer authentication on all /v1/* non-oauth endpoints.
	cred, ok := t.authenticateBearer(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "API token is invalid.")
		return
	}

	// Enforce required Notion-Version header on all /v1/* non-oauth endpoints.
	if strings.TrimSpace(r.Header.Get("Notion-Version")) == "" {
		writeError(w, http.StatusBadRequest, "missing_version", "Notion-Version header is required.")
		return
	}

	parts := strings.Split(strings.TrimPrefix(path, "/v1/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeError(w, http.StatusNotFound, "invalid_request_url", "Invalid request URL.")
		return
	}

	switch parts[0] {
	case "users":
		t.handleUsers(w, r, parts[1:], cred)
	case "pages":
		t.handlePages(w, r, parts[1:], cred)
	case "blocks":
		t.handleBlocks(w, r, parts[1:], cred)
	case "databases":
		t.handleDatabases(w, r, parts[1:], cred)
	case "search":
		t.handleSearch(w, r)
	case "comments":
		t.handleComments(w, r, cred)
	case "webhooks":
		t.handleWebhooks(w, r, parts[1:])
	default:
		writeError(w, http.StatusNotFound, "invalid_request_url", "Invalid request URL.")
	}
}

func (t *Twin) authenticateBearer(r *http.Request) (saasutil.Credential, bool) {
	tok, ok := saasutil.ExtractBearer(r)
	if !ok {
		return saasutil.Credential{}, false
	}
	return t.auth.ValidateToken(r.Context(), tok)
}

func actorFromCred(cred saasutil.Credential) PartialUser {
	if cred.Metadata != nil && cred.Metadata["bot_id"] != "" {
		return PartialUser{Object: "user", ID: normalizeID(cred.Metadata["bot_id"])}
	}
	return PartialUser{Object: "user", ID: defaultBotID}
}

// -----------------------------------------------------------------------------
// OAuth 2.0 Endpoints (POST /v1/oauth/token, POST /v1/oauth/revoke)
// -----------------------------------------------------------------------------

func (t *Twin) validateOAuthClientBasic(r *http.Request) (saasutil.Credential, bool) {
	clientID, clientSecret, ok := saasutil.ExtractBasic(r)
	if !ok || strings.TrimSpace(clientID) == "" || strings.TrimSpace(clientSecret) == "" {
		return saasutil.Credential{}, false
	}
	creds, err := t.auth.ListEffective(r.Context())
	if err != nil {
		return saasutil.Credential{}, false
	}
	for _, c := range creds {
		if c.Kind == saasutil.AuthKindOAuthClient && c.ClientID == clientID && c.ClientSecret == clientSecret {
			if c.Revoked || c.IsExpired() {
				return c, false
			}
			return c, true
		}
	}
	return saasutil.Credential{}, false
}

func (t *Twin) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed.")
		return
	}

	clientCred, ok := t.validateOAuthClientBasic(r)
	if !ok {
		saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
			"error":             "invalid_client",
			"error_description": "Invalid client credentials. HTTP Basic client_id:client_secret is required.",
		})
		return
	}

	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "Malformed JSON or form body.",
		})
		return
	}

	grantType := saasutil.StringParam(params, "grant_type")
	if grantType == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "grant_type is required.",
		})
		return
	}

	ctx := r.Context()
	switch grantType {
	case "authorization_code":
		if saasutil.StringParam(params, "code") == "" {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"error":             "invalid_grant",
				"error_description": "Authorization code is required.",
			})
			return
		}
	case "refresh_token":
		rt := saasutil.StringParam(params, "refresh_token")
		if _, valid := t.auth.ValidateToken(ctx, rt, saasutil.AuthKindOAuthRefresh); !valid {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"error":             "invalid_grant",
				"error_description": "Invalid or revoked refresh_token.",
			})
			return
		}
	default:
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "unsupported_grant_type",
			"error_description": "Unsupported grant_type: " + grantType,
		})
		return
	}

	botID := defaultBotID
	workspaceID := defaultWorkspaceID
	workspaceName := defaultWorkspaceName
	if clientCred.Metadata != nil {
		if v := clientCred.Metadata["bot_id"]; v != "" {
			botID = normalizeID(v)
		}
		if v := clientCred.Metadata["workspace_id"]; v != "" {
			workspaceID = normalizeID(v)
		}
		if v := clientCred.Metadata["workspace_name"]; v != "" {
			workspaceName = v
		}
	}

	accessTok := saasutil.RandomID("ntn_", 16)
	refreshTok := saasutil.RandomID("nrt_", 16)
	expAt := time.Now().UTC().Add(365 * 24 * time.Hour).Format(time.RFC3339)

	meta := map[string]string{
		"bot_id":         botID,
		"workspace_id":   workspaceID,
		"workspace_name": workspaceName,
		"client_id":      clientCred.ClientID,
	}

	t.mu.Lock()
	_ = t.auth.Put(ctx, saasutil.Credential{
		ID:        store.NewUUIDv7(),
		Kind:      saasutil.AuthKindOAuthAccess,
		Token:     accessTok,
		Owner:     clientCred.Owner,
		ExpiresAt: expAt,
		Metadata:  meta,
	})
	_ = t.auth.Put(ctx, saasutil.Credential{
		ID:       store.NewUUIDv7(),
		Kind:     saasutil.AuthKindOAuthRefresh,
		Token:    refreshTok,
		Owner:    clientCred.Owner,
		Metadata: meta,
	})
	t.mu.Unlock()

	adminUser := defaultUsers()[1]
	if users, err := t.listEffectiveUsers(ctx); err == nil {
		for _, u := range users {
			if u.Type == "person" {
				adminUser = u
				break
			}
		}
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"access_token":           accessTok,
		"token_type":             "bearer",
		"refresh_token":          refreshTok,
		"bot_id":                 botID,
		"workspace_id":           workspaceID,
		"workspace_name":         workspaceName,
		"workspace_icon":         nil,
		"duplicated_template_id": nil,
		"owner": map[string]any{
			"type": "user",
			"user": adminUser,
		},
	})
}

func (t *Twin) handleOAuthRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed.")
		return
	}
	if _, ok := t.validateOAuthClientBasic(r); !ok {
		saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
			"error":             "invalid_client",
			"error_description": "Invalid client credentials.",
		})
		return
	}
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "Malformed request body.",
		})
		return
	}
	tok := saasutil.StringParam(params, "token")
	if tok == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "token is required.",
		})
		return
	}
	t.mu.Lock()
	_, _ = t.auth.RevokeByToken(r.Context(), tok)
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{})
}

// -----------------------------------------------------------------------------
// Users: GET /v1/users, GET /v1/users/me, GET /v1/users/{user_id}
// -----------------------------------------------------------------------------

func (t *Twin) listEffectiveUsers(ctx context.Context) ([]User, error) {
	recs, err := t.repo.List(ctx, "user")
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(recs))
	out := make([]User, 0, len(recs)+2)
	for _, rec := range recs {
		var u User
		if err := json.Unmarshal(rec.Payload, &u); err == nil {
			seen[u.ID] = true
			out = append(out, u)
		}
	}
	for _, def := range defaultUsers() {
		if !seen[def.ID] {
			out = append(out, def)
		}
	}
	return out, nil
}

func (t *Twin) handleUsers(w http.ResponseWriter, r *http.Request, rest []string, cred saasutil.Credential) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed.")
		return
	}
	ctx := r.Context()

	if len(rest) == 0 {
		users, err := t.listEffectiveUsers(ctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
		pageSize := saasutil.IntQuery(r, "page_size", 100, 100)
		startCursor := r.URL.Query().Get("start_cursor")
		page, nextCursor, hasMore := paginateByCursor(users, func(u User) string { return u.ID }, startCursor, pageSize)
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"object":      "list",
			"results":     page,
			"next_cursor": nextCursor,
			"has_more":    hasMore,
			"type":        "user",
			"user":        map[string]any{},
		})
		return
	}

	if len(rest) == 1 {
		targetID := rest[0]
		if targetID == "me" {
			botID := actorFromCred(cred).ID
			users, err := t.listEffectiveUsers(ctx)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
				return
			}
			for _, u := range users {
				if u.ID == botID {
					saasutil.WriteJSON(w, http.StatusOK, u)
					return
				}
			}
			saasutil.WriteJSON(w, http.StatusOK, defaultUsers()[0])
			return
		}

		normID := normalizeID(targetID)
		users, err := t.listEffectiveUsers(ctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
		for _, u := range users {
			if u.ID == normID || u.ID == targetID {
				saasutil.WriteJSON(w, http.StatusOK, u)
				return
			}
		}
		writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find user with ID: %s.", targetID))
		return
	}

	writeError(w, http.StatusNotFound, "invalid_request_url", "Invalid request URL.")
}

// -----------------------------------------------------------------------------
// Pages: POST /v1/pages, GET/PATCH /v1/pages/{id}, GET /v1/pages/{id}/properties/{prop_id}
// -----------------------------------------------------------------------------

func (t *Twin) handlePages(w http.ResponseWriter, r *http.Request, rest []string, cred saasutil.Credential) {
	switch len(rest) {
	case 0:
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed.")
			return
		}
		t.handleCreatePage(w, r, cred)
	case 1:
		pageID := normalizeID(rest[0])
		switch r.Method {
		case http.MethodGet:
			t.handleGetPage(w, r, pageID)
		case http.MethodPatch:
			t.handleUpdatePage(w, r, pageID, cred)
		default:
			writeError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed.")
		}
	case 3:
		if rest[1] == "properties" && r.Method == http.MethodGet {
			pageID := normalizeID(rest[0])
			propID, err := url.PathUnescape(rest[2])
			if err != nil {
				propID = rest[2]
			}
			t.handleGetPageProperty(w, r, pageID, propID)
			return
		}
		writeError(w, http.StatusNotFound, "invalid_request_url", "Invalid request URL.")
	default:
		writeError(w, http.StatusNotFound, "invalid_request_url", "Invalid request URL.")
	}
}

func (t *Twin) handleCreatePage(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var req struct {
		Parent     Parent           `json:"parent"`
		Properties map[string]any   `json:"properties"`
		Children   []map[string]any `json:"children"`
		Icon       map[string]any   `json:"icon"`
		Cover      map[string]any   `json:"cover"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Error parsing JSON body.")
		return
	}

	parent := normalizeParent(req.Parent)
	if parent.Type == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "body failed validation: body.parent should be defined.")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	var dbSchema map[string]any
	switch parent.Type {
	case "database_id":
		if parent.DatabaseID == "" {
			t.mu.Unlock()
			writeError(w, http.StatusBadRequest, "validation_error", "parent.database_id is required.")
			return
		}
		var db Database
		if err := t.repo.Get(ctx, "database", parent.DatabaseID, &db); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find database with ID: %s.", parent.DatabaseID))
			return
		} else if err != nil {
			t.mu.Unlock()
			writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
		dbSchema = db.Properties
	case "page_id":
		if parent.PageID == "" {
			t.mu.Unlock()
			writeError(w, http.StatusBadRequest, "validation_error", "parent.page_id is required.")
			return
		}
		var existing Page
		if err := t.repo.Get(ctx, "page", parent.PageID, &existing); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find page with ID: %s.", parent.PageID))
			return
		} else if err != nil {
			t.mu.Unlock()
			writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
	case "workspace":
		parent.Workspace = true
	default:
		t.mu.Unlock()
		writeError(w, http.StatusBadRequest, "validation_error", "Unsupported parent.type: "+parent.Type)
		return
	}

	now := store.NowUTC()
	actor := actorFromCred(cred)
	pageID := store.NewUUIDv7()
	page := Page{
		Object:         "page",
		ID:             pageID,
		CreatedTime:    now,
		LastEditedTime: now,
		CreatedBy:      actor,
		LastEditedBy:   actor,
		Cover:          req.Cover,
		Icon:           req.Icon,
		Parent:         parent,
		Archived:       false,
		InTrash:        false,
		Properties:     normalizePageProperties(req.Properties, dbSchema),
		URL:            notionURL(t.tld, pageID),
	}

	if err := t.repo.Put(ctx, "page", page.ID, page); err != nil {
		t.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}

	childParent := Parent{Type: "page_id", PageID: page.ID}
	for idx, rawBlk := range req.Children {
		if _, err := t.createBlockLocked(ctx, childParent, rawBlk, idx+1, actor); err != nil {
			t.mu.Unlock()
			writeError(w, http.StatusBadRequest, "validation_error", err.Error())
			return
		}
	}
	t.mu.Unlock()

	t.dispatchWebhook(ctx, "page.created", actor.ID, "page", page.ID, map[string]any{
		"parent": page.Parent,
	})
	saasutil.WriteJSON(w, http.StatusOK, page)
}

func (t *Twin) handleGetPage(w http.ResponseWriter, r *http.Request, pageID string) {
	var page Page
	if err := t.repo.Get(r.Context(), "page", pageID, &page); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find page with ID: %s.", pageID))
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, page)
}

func (t *Twin) handleUpdatePage(w http.ResponseWriter, r *http.Request, pageID string, cred saasutil.Credential) {
	var req struct {
		Properties map[string]any `json:"properties"`
		Archived   *bool          `json:"archived"`
		InTrash    *bool          `json:"in_trash"`
		Icon       map[string]any `json:"icon"`
		Cover      map[string]any `json:"cover"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Error parsing JSON body.")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	var page Page
	if err := t.repo.Get(ctx, "page", pageID, &page); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find page with ID: %s.", pageID))
		return
	} else if err != nil {
		t.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}

	var dbSchema map[string]any
	if page.Parent.DatabaseID != "" {
		var db Database
		if err := t.repo.Get(ctx, "database", page.Parent.DatabaseID, &db); err == nil {
			dbSchema = db.Properties
		}
	}

	wasArchived := page.Archived || page.InTrash
	if len(req.Properties) > 0 {
		if page.Properties == nil {
			page.Properties = map[string]any{}
		}
		norm := normalizePageProperties(req.Properties, dbSchema)
		for k, v := range norm {
			page.Properties[k] = v
		}
	}
	if req.Archived != nil {
		page.Archived = *req.Archived
		page.InTrash = *req.Archived
	}
	if req.InTrash != nil {
		page.InTrash = *req.InTrash
		page.Archived = *req.InTrash
	}
	if req.Icon != nil {
		page.Icon = req.Icon
	}
	if req.Cover != nil {
		page.Cover = req.Cover
	}

	actor := actorFromCred(cred)
	page.LastEditedTime = store.NowUTC()
	page.LastEditedBy = actor

	if err := t.repo.Put(ctx, "page", page.ID, page); err != nil {
		t.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}
	t.mu.Unlock()

	eventType := "page.properties_updated"
	if !wasArchived && (page.Archived || page.InTrash) {
		eventType = "page.deleted"
	}
	t.dispatchWebhook(ctx, eventType, actor.ID, "page", page.ID, map[string]any{
		"parent":   page.Parent,
		"archived": page.Archived,
		"in_trash": page.InTrash,
	})
	saasutil.WriteJSON(w, http.StatusOK, page)
}

func (t *Twin) handleGetPageProperty(w http.ResponseWriter, r *http.Request, pageID, propID string) {
	var page Page
	if err := t.repo.Get(r.Context(), "page", pageID, &page); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find page with ID: %s.", pageID))
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}

	var found map[string]any
	for name, raw := range page.Properties {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if id, _ := m["id"].(string); id == propID || name == propID {
			found = m
			break
		}
	}
	if found == nil {
		writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find property with ID: %s.", propID))
		return
	}

	ptype := inferPropertyType(found)
	pid, _ := found["id"].(string)

	// Paginated Notion property item types: title, rich_text, relation, people.
	switch ptype {
	case "title", "rich_text", "relation", "people":
		arr, _ := found[ptype].([]any)
		items := make([]map[string]any, 0, len(arr))
		for _, elem := range arr {
			items = append(items, map[string]any{
				"object": "property_item",
				"id":     pid,
				"type":   ptype,
				ptype:    elem,
			})
		}
		pageSize := saasutil.IntQuery(r, "page_size", 100, 100)
		startCursor := r.URL.Query().Get("start_cursor")
		sliced, nextCursor, hasMore := paginateByCursor(items, nil, startCursor, pageSize)
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"object":      "list",
			"results":     sliced,
			"next_cursor": nextCursor,
			"has_more":    hasMore,
			"type":        "property_item",
			"property_item": map[string]any{
				"id":       pid,
				"next_url": nil,
				"type":     ptype,
				ptype:      map[string]any{},
			},
		})
		return
	default:
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"object": "property_item",
			"id":     pid,
			"type":   ptype,
			ptype:    found[ptype],
		})
	}
}

// -----------------------------------------------------------------------------
// Blocks: GET/PATCH/DELETE /v1/blocks/{id}, GET/PATCH /v1/blocks/{id}/children
// -----------------------------------------------------------------------------

func (t *Twin) handleBlocks(w http.ResponseWriter, r *http.Request, rest []string, cred saasutil.Credential) {
	switch len(rest) {
	case 1:
		blockID := normalizeID(rest[0])
		switch r.Method {
		case http.MethodGet:
			t.handleGetBlock(w, r, blockID)
		case http.MethodPatch:
			t.handleUpdateBlock(w, r, blockID, cred)
		case http.MethodDelete:
			t.handleDeleteBlock(w, r, blockID, cred)
		default:
			writeError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed.")
		}
	case 2:
		if rest[1] != "children" {
			writeError(w, http.StatusNotFound, "invalid_request_url", "Invalid request URL.")
			return
		}
		blockID := normalizeID(rest[0])
		switch r.Method {
		case http.MethodGet:
			t.handleGetBlockChildren(w, r, blockID)
		case http.MethodPatch:
			t.handleAppendBlockChildren(w, r, blockID, cred)
		default:
			writeError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed.")
		}
	default:
		writeError(w, http.StatusNotFound, "invalid_request_url", "Invalid request URL.")
	}
}

func (t *Twin) createBlockLocked(ctx context.Context, parent Parent, raw map[string]any, order int, actor PartialUser) (BlockRecord, error) {
	blockType, _ := raw["type"].(string)
	if blockType == "" {
		for k := range raw {
			switch k {
			case "object", "id", "parent", "parent_id", "created_time", "last_edited_time",
				"created_by", "last_edited_by", "has_children", "archived", "in_trash", "type":
				continue
			default:
				if _, ok := raw[k].(map[string]any); ok {
					blockType = k
					break
				}
			}
			if blockType != "" {
				break
			}
		}
	}
	if blockType == "" {
		return BlockRecord{}, fmt.Errorf("block type is required")
	}

	rawData, _ := raw[blockType].(map[string]any)
	var nestedChildren []any
	if rawData != nil {
		if ch, ok := rawData["children"].([]any); ok {
			nestedChildren = ch
		}
	}

	id, _ := raw["id"].(string)
	if id == "" {
		id = store.NewUUIDv7()
	} else {
		id = normalizeID(id)
	}
	now := store.NowUTC()
	parent = normalizeParent(parent)
	blk := BlockRecord{
		ID:             id,
		Parent:         parent,
		ParentID:       parentTargetID(parent),
		Order:          order,
		CreatedTime:    now,
		LastEditedTime: now,
		CreatedBy:      actor,
		LastEditedBy:   actor,
		HasChildren:    len(nestedChildren) > 0,
		Archived:       false,
		InTrash:        false,
		Type:           blockType,
		Data:           normalizeBlockPayload(blockType, rawData),
	}
	if err := t.repo.Put(ctx, "block", blk.ID, blk); err != nil {
		return BlockRecord{}, err
	}

	if len(nestedChildren) > 0 {
		childParent := Parent{Type: "block_id", BlockID: blk.ID}
		for i, ch := range nestedChildren {
			if cm, ok := ch.(map[string]any); ok {
				if _, err := t.createBlockLocked(ctx, childParent, cm, i+1, actor); err != nil {
					return BlockRecord{}, err
				}
			}
		}
	}
	return blk, nil
}

func (t *Twin) listChildBlocksLocked(ctx context.Context, parentID string, includeArchived bool) ([]BlockRecord, error) {
	recs, err := t.repo.List(ctx, "block")
	if err != nil {
		return nil, err
	}
	out := make([]BlockRecord, 0)
	for _, rec := range recs {
		var blk BlockRecord
		if err := json.Unmarshal(rec.Payload, &blk); err != nil {
			continue
		}
		if blk.ParentID != parentID {
			continue
		}
		if !includeArchived && (blk.Archived || blk.InTrash) {
			continue
		}
		out = append(out, blk)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Order != out[j].Order {
			return out[i].Order < out[j].Order
		}
		return out[i].CreatedTime < out[j].CreatedTime
	})
	return out, nil
}

func (t *Twin) blockParentExistsLocked(ctx context.Context, id string) (Parent, bool) {
	var blk BlockRecord
	if err := t.repo.Get(ctx, "block", id, &blk); err == nil {
		return Parent{Type: "block_id", BlockID: id}, true
	}
	var page Page
	if err := t.repo.Get(ctx, "page", id, &page); err == nil {
		return Parent{Type: "page_id", PageID: id}, true
	}
	var db Database
	if err := t.repo.Get(ctx, "database", id, &db); err == nil {
		return Parent{Type: "database_id", DatabaseID: id}, true
	}
	return Parent{}, false
}

func (t *Twin) handleGetBlock(w http.ResponseWriter, r *http.Request, blockID string) {
	ctx := r.Context()
	var blk BlockRecord
	if err := t.repo.Get(ctx, "block", blockID, &blk); err == nil {
		saasutil.WriteJSON(w, http.StatusOK, blk.ToAPI())
		return
	}
	// In Notion, pages can also be retrieved as child_page blocks.
	var page Page
	if err := t.repo.Get(ctx, "page", blockID, &page); err == nil {
		children, _ := t.listChildBlocksLocked(ctx, page.ID, false)
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"object":           "block",
			"id":               page.ID,
			"parent":           page.Parent,
			"created_time":     page.CreatedTime,
			"last_edited_time": page.LastEditedTime,
			"created_by":       page.CreatedBy,
			"last_edited_by":   page.LastEditedBy,
			"has_children":     len(children) > 0,
			"archived":         page.Archived,
			"in_trash":         page.InTrash,
			"type":             "child_page",
			"child_page": map[string]any{
				"title": extractPageTitle(page),
			},
		})
		return
	}
	writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find block with ID: %s.", blockID))
}

func (t *Twin) handleUpdateBlock(w http.ResponseWriter, r *http.Request, blockID string, cred saasutil.Credential) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Error parsing JSON body.")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	var blk BlockRecord
	if err := t.repo.Get(ctx, "block", blockID, &blk); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find block with ID: %s.", blockID))
		return
	} else if err != nil {
		t.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}

	if archived, ok := body["archived"].(bool); ok {
		blk.Archived = archived
		blk.InTrash = archived
	}
	if inTrash, ok := body["in_trash"].(bool); ok {
		blk.InTrash = inTrash
		blk.Archived = inTrash
	}
	if updatedPayload, ok := body[blk.Type].(map[string]any); ok {
		if blk.Data == nil {
			blk.Data = map[string]any{}
		}
		for k, v := range updatedPayload {
			blk.Data[k] = v
		}
		blk.Data = normalizeBlockPayload(blk.Type, blk.Data)
	}

	actor := actorFromCred(cred)
	blk.LastEditedTime = store.NowUTC()
	blk.LastEditedBy = actor

	if err := t.repo.Put(ctx, "block", blk.ID, blk); err != nil {
		t.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}
	t.mu.Unlock()

	t.dispatchWebhook(ctx, "page.content_updated", actor.ID, "page", blk.ParentID, map[string]any{
		"block_id": blk.ID,
	})
	saasutil.WriteJSON(w, http.StatusOK, blk.ToAPI())
}

func (t *Twin) handleDeleteBlock(w http.ResponseWriter, r *http.Request, blockID string, cred saasutil.Credential) {
	ctx := r.Context()
	actor := actorFromCred(cred)
	now := store.NowUTC()

	t.mu.Lock()
	var blk BlockRecord
	if err := t.repo.Get(ctx, "block", blockID, &blk); err == nil {
		blk.Archived = true
		blk.InTrash = true
		blk.LastEditedTime = now
		blk.LastEditedBy = actor
		if err := t.repo.Put(ctx, "block", blk.ID, blk); err != nil {
			t.mu.Unlock()
			writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
		t.mu.Unlock()
		t.dispatchWebhook(ctx, "page.content_updated", actor.ID, "page", blk.ParentID, map[string]any{
			"deleted_block_id": blk.ID,
		})
		saasutil.WriteJSON(w, http.StatusOK, blk.ToAPI())
		return
	}

	// Deleting a page via DELETE /v1/blocks/{page_id} archives the page.
	var page Page
	if err := t.repo.Get(ctx, "page", blockID, &page); err == nil {
		page.Archived = true
		page.InTrash = true
		page.LastEditedTime = now
		page.LastEditedBy = actor
		if err := t.repo.Put(ctx, "page", page.ID, page); err != nil {
			t.mu.Unlock()
			writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
		t.mu.Unlock()
		t.dispatchWebhook(ctx, "page.deleted", actor.ID, "page", page.ID, map[string]any{
			"archived": true,
			"in_trash": true,
		})
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"object":           "block",
			"id":               page.ID,
			"parent":           page.Parent,
			"created_time":     page.CreatedTime,
			"last_edited_time": page.LastEditedTime,
			"created_by":       page.CreatedBy,
			"last_edited_by":   page.LastEditedBy,
			"has_children":     false,
			"archived":         true,
			"in_trash":         true,
			"type":             "child_page",
			"child_page": map[string]any{
				"title": extractPageTitle(page),
			},
		})
		return
	}
	t.mu.Unlock()

	writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find block with ID: %s.", blockID))
}

func (t *Twin) handleGetBlockChildren(w http.ResponseWriter, r *http.Request, blockID string) {
	ctx := r.Context()
	t.mu.Lock()
	if _, ok := t.blockParentExistsLocked(ctx, blockID); !ok {
		t.mu.Unlock()
		writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find block with ID: %s.", blockID))
		return
	}
	children, err := t.listChildBlocksLocked(ctx, blockID, false)
	t.mu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}

	pageSize := saasutil.IntQuery(r, "page_size", 100, 100)
	startCursor := r.URL.Query().Get("start_cursor")
	sliced, nextCursor, hasMore := paginateByCursor(children, func(b BlockRecord) string { return b.ID }, startCursor, pageSize)

	results := make([]map[string]any, 0, len(sliced))
	for _, b := range sliced {
		results = append(results, b.ToAPI())
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"object":      "list",
		"results":     results,
		"next_cursor": nextCursor,
		"has_more":    hasMore,
		"type":        "block",
		"block":       map[string]any{},
	})
}

func (t *Twin) handleAppendBlockChildren(w http.ResponseWriter, r *http.Request, blockID string, cred saasutil.Credential) {
	var req struct {
		Children []map[string]any `json:"children"`
		After    string           `json:"after"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Error parsing JSON body.")
		return
	}
	if len(req.Children) == 0 {
		writeError(w, http.StatusBadRequest, "validation_error", "body failed validation: body.children should be a non-empty array.")
		return
	}

	ctx := r.Context()
	actor := actorFromCred(cred)

	t.mu.Lock()
	parent, ok := t.blockParentExistsLocked(ctx, blockID)
	if !ok {
		t.mu.Unlock()
		writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find block with ID: %s.", blockID))
		return
	}

	existing, err := t.listChildBlocksLocked(ctx, blockID, true)
	if err != nil {
		t.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}

	insertAfterIdx := len(existing) - 1
	if strings.TrimSpace(req.After) != "" {
		afterID := normalizeID(req.After)
		found := false
		for i, b := range existing {
			if b.ID == afterID {
				insertAfterIdx = i
				found = true
				break
			}
		}
		if !found {
			t.mu.Unlock()
			writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find after block with ID: %s.", req.After))
			return
		}
	}

	// Shift subsequent siblings if inserting in the middle via "after".
	if insertAfterIdx < len(existing)-1 {
		shift := len(req.Children)
		for i := insertAfterIdx + 1; i < len(existing); i++ {
			existing[i].Order += shift
			if err := t.repo.Put(ctx, "block", existing[i].ID, existing[i]); err != nil {
				t.mu.Unlock()
				writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
				return
			}
		}
	}

	baseOrder := 0
	if insertAfterIdx >= 0 && insertAfterIdx < len(existing) {
		baseOrder = existing[insertAfterIdx].Order
	}

	created := make([]map[string]any, 0, len(req.Children))
	for i, rawBlk := range req.Children {
		blk, err := t.createBlockLocked(ctx, parent, rawBlk, baseOrder+i+1, actor)
		if err != nil {
			t.mu.Unlock()
			writeError(w, http.StatusBadRequest, "validation_error", err.Error())
			return
		}
		created = append(created, blk.ToAPI())
	}

	// Mark parent block as has_children=true if it is a block.
	if parent.Type == "block_id" {
		var parentBlk BlockRecord
		if err := t.repo.Get(ctx, "block", blockID, &parentBlk); err == nil && !parentBlk.HasChildren {
			parentBlk.HasChildren = true
			parentBlk.LastEditedTime = store.NowUTC()
			parentBlk.LastEditedBy = actor
			_ = t.repo.Put(ctx, "block", parentBlk.ID, parentBlk)
		}
	}
	t.mu.Unlock()

	t.dispatchWebhook(ctx, "page.content_updated", actor.ID, "page", blockID, map[string]any{
		"appended_count": len(created),
	})
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"object":      "list",
		"results":     created,
		"next_cursor": nil,
		"has_more":    false,
		"type":        "block",
		"block":       map[string]any{},
	})
}

// -----------------------------------------------------------------------------
// Databases: POST /v1/databases, GET/PATCH /v1/databases/{id}, POST /v1/databases/{id}/query
// -----------------------------------------------------------------------------

func (t *Twin) handleDatabases(w http.ResponseWriter, r *http.Request, rest []string, cred saasutil.Credential) {
	switch len(rest) {
	case 0:
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed.")
			return
		}
		t.handleCreateDatabase(w, r, cred)
	case 1:
		dbID := normalizeID(rest[0])
		switch r.Method {
		case http.MethodGet:
			t.handleGetDatabase(w, r, dbID)
		case http.MethodPatch:
			t.handleUpdateDatabase(w, r, dbID, cred)
		default:
			writeError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed.")
		}
	case 2:
		if rest[1] == "query" {
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed.")
				return
			}
			dbID := normalizeID(rest[0])
			t.handleQueryDatabase(w, r, dbID)
			return
		}
		writeError(w, http.StatusNotFound, "invalid_request_url", "Invalid request URL.")
	default:
		writeError(w, http.StatusNotFound, "invalid_request_url", "Invalid request URL.")
	}
}

func (t *Twin) handleCreateDatabase(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var req struct {
		Parent      Parent         `json:"parent"`
		Title       []RichText     `json:"title"`
		Description []RichText     `json:"description"`
		Properties  map[string]any `json:"properties"`
		Icon        map[string]any `json:"icon"`
		Cover       map[string]any `json:"cover"`
		IsInline    bool           `json:"is_inline"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Error parsing JSON body.")
		return
	}
	parent := normalizeParent(req.Parent)
	if parent.Type == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "body failed validation: body.parent should be defined.")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	if parent.Type == "page_id" {
		if parent.PageID == "" {
			t.mu.Unlock()
			writeError(w, http.StatusBadRequest, "validation_error", "parent.page_id is required.")
			return
		}
		var page Page
		if err := t.repo.Get(ctx, "page", parent.PageID, &page); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find page with ID: %s.", parent.PageID))
			return
		} else if err != nil {
			t.mu.Unlock()
			writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
	}

	now := store.NowUTC()
	actor := actorFromCred(cred)
	dbID := store.NewUUIDv7()
	db := Database{
		Object:         "database",
		ID:             dbID,
		CreatedTime:    now,
		LastEditedTime: now,
		CreatedBy:      actor,
		LastEditedBy:   actor,
		Title:          normalizeRichTextSlice(req.Title),
		Description:    normalizeRichTextSlice(req.Description),
		Icon:           req.Icon,
		Cover:          req.Cover,
		Properties:     normalizeDatabaseProperties(req.Properties),
		Parent:         parent,
		URL:            notionURL(t.tld, dbID),
		Archived:       false,
		InTrash:        false,
		IsInline:       req.IsInline,
	}

	if err := t.repo.Put(ctx, "database", db.ID, db); err != nil {
		t.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}
	t.mu.Unlock()

	t.dispatchWebhook(ctx, "database.created", actor.ID, "database", db.ID, map[string]any{
		"parent": db.Parent,
	})
	saasutil.WriteJSON(w, http.StatusOK, db)
}

func (t *Twin) handleGetDatabase(w http.ResponseWriter, r *http.Request, dbID string) {
	var db Database
	if err := t.repo.Get(r.Context(), "database", dbID, &db); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find database with ID: %s.", dbID))
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, db)
}

func (t *Twin) handleUpdateDatabase(w http.ResponseWriter, r *http.Request, dbID string, cred saasutil.Credential) {
	var req struct {
		Title       []RichText     `json:"title"`
		Description []RichText     `json:"description"`
		Properties  map[string]any `json:"properties"`
		Archived    *bool          `json:"archived"`
		InTrash     *bool          `json:"in_trash"`
		IsInline    *bool          `json:"is_inline"`
		Icon        map[string]any `json:"icon"`
		Cover       map[string]any `json:"cover"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Error parsing JSON body.")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	var db Database
	if err := t.repo.Get(ctx, "database", dbID, &db); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find database with ID: %s.", dbID))
		return
	} else if err != nil {
		t.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}

	if req.Title != nil {
		db.Title = normalizeRichTextSlice(req.Title)
	}
	if req.Description != nil {
		db.Description = normalizeRichTextSlice(req.Description)
	}
	if req.Properties != nil {
		if db.Properties == nil {
			db.Properties = map[string]any{}
		}
		for k, v := range req.Properties {
			if v == nil {
				delete(db.Properties, k)
				continue
			}
			norm := normalizeDatabaseProperties(map[string]any{k: v})
			if updated, ok := norm[k]; ok {
				db.Properties[k] = updated
			}
		}
	}
	if req.Archived != nil {
		db.Archived = *req.Archived
		db.InTrash = *req.Archived
	}
	if req.InTrash != nil {
		db.InTrash = *req.InTrash
		db.Archived = *req.InTrash
	}
	if req.IsInline != nil {
		db.IsInline = *req.IsInline
	}
	if req.Icon != nil {
		db.Icon = req.Icon
	}
	if req.Cover != nil {
		db.Cover = req.Cover
	}

	actor := actorFromCred(cred)
	db.LastEditedTime = store.NowUTC()
	db.LastEditedBy = actor

	if err := t.repo.Put(ctx, "database", db.ID, db); err != nil {
		t.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}
	t.mu.Unlock()

	t.dispatchWebhook(ctx, "database.schema_updated", actor.ID, "database", db.ID, map[string]any{
		"archived": db.Archived,
	})
	saasutil.WriteJSON(w, http.StatusOK, db)
}

func (t *Twin) handleQueryDatabase(w http.ResponseWriter, r *http.Request, dbID string) {
	ctx := r.Context()
	var db Database
	if err := t.repo.Get(ctx, "database", dbID, &db); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find database with ID: %s.", dbID))
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}

	var req struct {
		Filter      map[string]any   `json:"filter"`
		Sorts       []map[string]any `json:"sorts"`
		StartCursor string           `json:"start_cursor"`
		PageSize    int              `json:"page_size"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := saasutil.DecodeJSON(r, &req); err != nil && !errors.Is(err, http.ErrBodyReadAfterClose) && err.Error() != "EOF" {
			writeError(w, http.StatusBadRequest, "invalid_json", "Error parsing JSON body.")
			return
		}
	}

	recs, err := t.repo.List(ctx, "page")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}

	matched := make([]Page, 0)
	for _, rec := range recs {
		var p Page
		if err := json.Unmarshal(rec.Payload, &p); err != nil {
			continue
		}
		if p.Archived || p.InTrash {
			continue
		}
		if p.Parent.Type != "database_id" || normalizeID(p.Parent.DatabaseID) != db.ID {
			continue
		}
		if !matchFilter(p, req.Filter) {
			continue
		}
		matched = append(matched, p)
	}

	if len(req.Sorts) > 0 {
		sortPages(matched, req.Sorts)
	}

	pageSize := req.PageSize
	if pageSize <= 0 {
		pageSize = 100
	}
	sliced, nextCursor, hasMore := paginateByCursor(matched, func(p Page) string { return p.ID }, req.StartCursor, pageSize)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"object":           "list",
		"results":          sliced,
		"next_cursor":      nextCursor,
		"has_more":         hasMore,
		"type":             "page_or_database",
		"page_or_database": map[string]any{},
	})
}

// -----------------------------------------------------------------------------
// Search: POST /v1/search
// -----------------------------------------------------------------------------

type searchEntry struct {
	ID             string
	LastEditedTime string
	Payload        any
}

func (t *Twin) handleSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed.")
		return
	}

	var req struct {
		Query  string `json:"query"`
		Filter *struct {
			Value    string `json:"value"`
			Property string `json:"property"`
		} `json:"filter"`
		Sort *struct {
			Direction string `json:"direction"`
			Timestamp string `json:"timestamp"`
		} `json:"sort"`
		StartCursor string `json:"start_cursor"`
		PageSize    int    `json:"page_size"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := saasutil.DecodeJSON(r, &req); err != nil && err.Error() != "EOF" {
			writeError(w, http.StatusBadRequest, "invalid_json", "Error parsing JSON body.")
			return
		}
	}

	wantPages := true
	wantDatabases := true
	if req.Filter != nil && strings.TrimSpace(req.Filter.Value) != "" {
		switch req.Filter.Value {
		case "page":
			wantDatabases = false
		case "database":
			wantPages = false
		default:
			writeError(w, http.StatusBadRequest, "validation_error", "body.filter.value must be 'page' or 'database'.")
			return
		}
	}

	ctx := r.Context()
	queryLower := strings.ToLower(strings.TrimSpace(req.Query))
	entries := make([]searchEntry, 0)

	if wantPages {
		recs, err := t.repo.List(ctx, "page")
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
		for _, rec := range recs {
			var p Page
			if err := json.Unmarshal(rec.Payload, &p); err != nil {
				continue
			}
			if p.Archived || p.InTrash {
				continue
			}
			if queryLower != "" && !strings.Contains(strings.ToLower(extractPageTitle(p)), queryLower) {
				continue
			}
			entries = append(entries, searchEntry{ID: p.ID, LastEditedTime: p.LastEditedTime, Payload: p})
		}
	}

	if wantDatabases {
		recs, err := t.repo.List(ctx, "database")
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
		for _, rec := range recs {
			var db Database
			if err := json.Unmarshal(rec.Payload, &db); err != nil {
				continue
			}
			if db.Archived || db.InTrash {
				continue
			}
			if queryLower != "" && !strings.Contains(strings.ToLower(plainTextFromRichText(db.Title)), queryLower) {
				continue
			}
			entries = append(entries, searchEntry{ID: db.ID, LastEditedTime: db.LastEditedTime, Payload: db})
		}
	}

	desc := true
	if req.Sort != nil && strings.EqualFold(req.Sort.Direction, "ascending") {
		desc = false
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if desc {
			return entries[i].LastEditedTime > entries[j].LastEditedTime
		}
		return entries[i].LastEditedTime < entries[j].LastEditedTime
	})

	pageSize := req.PageSize
	if pageSize <= 0 {
		pageSize = 100
	}
	sliced, nextCursor, hasMore := paginateByCursor(entries, func(e searchEntry) string { return e.ID }, req.StartCursor, pageSize)

	results := make([]any, 0, len(sliced))
	for _, e := range sliced {
		results = append(results, e.Payload)
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"object":           "list",
		"results":          results,
		"next_cursor":      nextCursor,
		"has_more":         hasMore,
		"type":             "page_or_database",
		"page_or_database": map[string]any{},
	})
}

// -----------------------------------------------------------------------------
// Comments: GET /v1/comments?block_id=..., POST /v1/comments
// -----------------------------------------------------------------------------

func (t *Twin) handleComments(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	switch r.Method {
	case http.MethodGet:
		t.handleListComments(w, r)
	case http.MethodPost:
		t.handleCreateComment(w, r, cred)
	default:
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed.")
	}
}

func (t *Twin) handleListComments(w http.ResponseWriter, r *http.Request) {
	rawBlockID := strings.TrimSpace(r.URL.Query().Get("block_id"))
	if rawBlockID == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "query failed validation: query.block_id should be defined.")
		return
	}
	blockID := normalizeID(rawBlockID)
	ctx := r.Context()

	t.mu.Lock()
	_, exists := t.blockParentExistsLocked(ctx, blockID)
	t.mu.Unlock()
	if !exists {
		writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find block with ID: %s.", rawBlockID))
		return
	}

	recs, err := t.repo.List(ctx, "comment")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}

	matched := make([]Comment, 0)
	for _, rec := range recs {
		var c Comment
		if err := json.Unmarshal(rec.Payload, &c); err != nil {
			continue
		}
		if normalizeID(parentTargetID(c.Parent)) == blockID {
			matched = append(matched, c)
		}
	}

	pageSize := saasutil.IntQuery(r, "page_size", 100, 100)
	startCursor := r.URL.Query().Get("start_cursor")
	sliced, nextCursor, hasMore := paginateByCursor(matched, func(c Comment) string { return c.ID }, startCursor, pageSize)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"object":      "list",
		"results":     sliced,
		"next_cursor": nextCursor,
		"has_more":    hasMore,
		"type":        "comment",
		"comment":     map[string]any{},
	})
}

func (t *Twin) handleCreateComment(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var req struct {
		Parent       Parent     `json:"parent"`
		DiscussionID string     `json:"discussion_id"`
		RichText     []RichText `json:"rich_text"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Error parsing JSON body.")
		return
	}
	if len(req.RichText) == 0 {
		writeError(w, http.StatusBadRequest, "validation_error", "body failed validation: body.rich_text should be a non-empty array.")
		return
	}

	parent := normalizeParent(req.Parent)
	discussionID := normalizeID(req.DiscussionID)
	if parentTargetID(parent) == "" && discussionID == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "Either parent.page_id/parent.block_id or discussion_id is required.")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	if parentTargetID(parent) != "" {
		targetID := parentTargetID(parent)
		if _, ok := t.blockParentExistsLocked(ctx, targetID); !ok {
			t.mu.Unlock()
			writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find page or block with ID: %s.", targetID))
			return
		}
		if discussionID == "" {
			discussionID = store.NewUUIDv7()
		}
	} else {
		// Look up existing discussion thread to inherit parent.
		recs, err := t.repo.List(ctx, "comment")
		if err != nil {
			t.mu.Unlock()
			writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
		foundParent := false
		for _, rec := range recs {
			var existing Comment
			if err := json.Unmarshal(rec.Payload, &existing); err == nil && normalizeID(existing.DiscussionID) == discussionID {
				parent = existing.Parent
				foundParent = true
				break
			}
		}
		if !foundParent {
			t.mu.Unlock()
			writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find discussion with ID: %s.", req.DiscussionID))
			return
		}
	}

	now := store.NowUTC()
	actor := actorFromCred(cred)
	comment := Comment{
		Object:         "comment",
		ID:             store.NewUUIDv7(),
		Parent:         parent,
		DiscussionID:   discussionID,
		CreatedTime:    now,
		LastEditedTime: now,
		CreatedBy:      actor,
		RichText:       normalizeRichTextSlice(req.RichText),
	}
	if err := t.repo.Put(ctx, "comment", comment.ID, comment); err != nil {
		t.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}
	t.mu.Unlock()

	t.dispatchWebhook(ctx, "comment.created", actor.ID, "comment", comment.ID, map[string]any{
		"parent":        comment.Parent,
		"discussion_id": comment.DiscussionID,
	})
	saasutil.WriteJSON(w, http.StatusOK, comment)
}

// -----------------------------------------------------------------------------
// Webhooks: GET/POST /v1/webhooks, DELETE /v1/webhooks/{id}, GET /v1/webhooks/deliveries
// -----------------------------------------------------------------------------

func (t *Twin) handleWebhooks(w http.ResponseWriter, r *http.Request, rest []string) {
	ctx := r.Context()
	if len(rest) == 1 && rest[0] == "deliveries" {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed.")
			return
		}
		deliveries, err := t.webhooks.ListDeliveries(ctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"object":   "list",
			"results":  deliveries,
			"has_more": false,
		})
		return
	}

	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			recs, err := t.repo.List(ctx, "webhook")
			if err != nil {
				writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
				return
			}
			hooks := make([]Webhook, 0, len(recs))
			for _, rec := range recs {
				var hk Webhook
				if err := json.Unmarshal(rec.Payload, &hk); err == nil {
					hooks = append(hooks, hk)
				}
			}
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{
				"object":   "list",
				"results":  hooks,
				"has_more": false,
			})
		case http.MethodPost:
			var req struct {
				URL               string   `json:"url"`
				VerificationToken string   `json:"verification_token"`
				Secret            string   `json:"secret"`
				Events            []string `json:"events"`
			}
			if err := saasutil.DecodeJSON(r, &req); err != nil {
				writeError(w, http.StatusBadRequest, "invalid_json", "Error parsing JSON body.")
				return
			}
			if strings.TrimSpace(req.URL) == "" {
				writeError(w, http.StatusBadRequest, "validation_error", "url is required.")
				return
			}
			if len(req.Events) == 0 {
				req.Events = []string{"*"}
			}
			sec := req.VerificationToken
			if sec == "" {
				sec = req.Secret
			}
			if sec == "" {
				sec = saasutil.RandomID("secret_", 16)
			}
			hk := Webhook{
				ID:                store.NewUUIDv7(),
				URL:               strings.TrimSpace(req.URL),
				VerificationToken: sec,
				Events:            req.Events,
				Active:            true,
				CreatedTime:       store.NowUTC(),
			}
			t.mu.Lock()
			err := t.repo.Put(ctx, "webhook", hk.ID, hk)
			t.mu.Unlock()
			if err != nil {
				writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
				return
			}
			saasutil.WriteJSON(w, http.StatusOK, hk)
		default:
			writeError(w, http.StatusMethodNotAllowed, "invalid_request", "Method not allowed.")
		}
		return
	}

	if len(rest) == 1 && r.Method == http.MethodDelete {
		t.mu.Lock()
		deleted, err := t.repo.Delete(ctx, "webhook", rest[0])
		t.mu.Unlock()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
		if !deleted {
			writeError(w, http.StatusNotFound, "object_not_found", fmt.Sprintf("Could not find webhook with ID: %s.", rest[0]))
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"id": rest[0], "deleted": true})
		return
	}

	writeError(w, http.StatusNotFound, "invalid_request_url", "Invalid request URL.")
}

func (t *Twin) dispatchWebhook(ctx context.Context, eventType, actorID, entityType, entityID string, data map[string]any) {
	recs, err := t.repo.List(ctx, "webhook")
	if err != nil || len(recs) == 0 {
		return
	}
	for _, rec := range recs {
		var hk Webhook
		if err := json.Unmarshal(rec.Payload, &hk); err != nil || !hk.Active || hk.URL == "" {
			continue
		}
		if !webhookMatchesEvent(hk.Events, eventType) {
			continue
		}
		payloadObj := map[string]any{
			"id":              store.NewUUIDv7(),
			"timestamp":       store.NowUTC(),
			"workspace_id":    defaultWorkspaceID,
			"workspace_name":  defaultWorkspaceName,
			"subscription_id": hk.ID,
			"integration_id":  defaultBotID,
			"type":            eventType,
			"authors": []map[string]any{
				{"id": actorID, "type": "bot"},
			},
			"entity": map[string]any{
				"id":   entityID,
				"type": entityType,
			},
			"data": data,
		}
		raw, err := json.Marshal(payloadObj)
		if err != nil {
			continue
		}
		headers := map[string]string{
			"X-Notion-Event": eventType,
		}
		if sec := hk.signingSecret(); sec != "" {
			headers["X-Notion-Signature"] = "sha256=" + saasutil.HMACSHA256Hex(sec, raw)
		}
		t.webhooks.DispatchAsync(hk.ID, eventType, hk.URL, raw, headers)
	}
}

func webhookMatchesEvent(events []string, eventType string) bool {
	for _, e := range events {
		if e == "*" || e == eventType {
			return true
		}
	}
	return false
}

package todoist

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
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

var _ core.SaaSTwin = (*Twin)(nil)

const (
	DefaultBearerToken       = "simverse_todoist_api_token"
	DefaultOAuthClientID     = "simverse-todoist-client"
	DefaultOAuthClientSecret = "simverse-todoist-secret"

	defaultUserID    = "2671355"
	defaultInboxID   = "2200000001"
	defaultColor     = "charcoal"
	defaultViewStyle = "list"

	kindProject     = "project"
	kindSection     = "section"
	kindTask        = "task"
	kindLabel       = "label"
	kindComment     = "comment"
	kindWebhook     = "webhook"
	kindIdempotency = "idempotency"
)

// Twin implements the Todoist SaaS twin (todoist.<tld>, api.todoist.<tld>).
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
			ID:    "default-todoist-api-token",
			Kind:  saasutil.AuthKindBearer,
			Token: DefaultBearerToken,
			Owner: "simverse-user",
			Metadata: map[string]string{
				"user_id": defaultUserID,
			},
		},
		{
			ID:           "default-todoist-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        "Simverse Todoist App",
			Metadata: map[string]string{
				"user_id": defaultUserID,
			},
		},
	}
}

// New creates a new Todoist SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("todoist")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

func (t *Twin) Name() string { return "todoist" }

func (t *Twin) Hostnames() []string {
	return []string{
		"todoist." + t.tld,
		"api.todoist." + t.tld,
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

// Auth returns the twin's AuthStore for credential inspection or revocation in tests.
func (t *Twin) Auth() *saasutil.AuthStore {
	return t.auth
}

func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed todoist auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedTask struct {
		ID          string    `json:"id"`
		ProjectID   string    `json:"project_id"`
		SectionID   *string   `json:"section_id"`
		Content     string    `json:"content"`
		Description string    `json:"description"`
		IsCompleted bool      `json:"is_completed"`
		Labels      []string  `json:"labels"`
		ParentID    *string   `json:"parent_id"`
		Order       int       `json:"order"`
		Priority    int       `json:"priority"`
		Due         *Due      `json:"due"`
		DueString   string    `json:"due_string"`
		DueDate     string    `json:"due_date"`
		DueDatetime string    `json:"due_datetime"`
		DueLang     string    `json:"due_lang"`
		URL         string    `json:"url"`
		CreatedAt   string    `json:"created_at"`
		CreatorID   string    `json:"creator_id"`
		AssigneeID  *string   `json:"assignee_id"`
		AssignerID  *string   `json:"assigner_id"`
		Duration    *Duration `json:"duration"`
	}
	type seedWebhook struct {
		ID        string   `json:"id"`
		URL       string   `json:"url"`
		Secret    string   `json:"secret"`
		Events    []string `json:"events"`
		Active    *bool    `json:"active"`
		CreatedAt string   `json:"created_at"`
	}
	var seed struct {
		Projects []Project     `json:"projects"`
		Sections []Section     `json:"sections"`
		Labels   []Label       `json:"labels"`
		Tasks    []seedTask    `json:"tasks"`
		Comments []Comment     `json:"comments"`
		Webhooks []seedWebhook `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode todoist seed: %w", err)
	}

	for i, p := range seed.Projects {
		if strings.TrimSpace(p.ID) == "" {
			p.ID = newNumericID()
		}
		if p.Color == "" {
			p.Color = defaultColor
		}
		if p.ViewStyle == "" {
			p.ViewStyle = defaultViewStyle
		}
		if p.Order == 0 {
			p.Order = i + 1
		}
		if p.URL == "" {
			p.URL = t.projectURL(p.ID)
		}
		if err := t.repo.Put(ctx, kindProject, p.ID, p); err != nil {
			return err
		}
	}

	for i, s := range seed.Sections {
		if strings.TrimSpace(s.ID) == "" {
			s.ID = newNumericID()
		}
		if s.Order == 0 {
			s.Order = i + 1
		}
		if err := t.repo.Put(ctx, kindSection, s.ID, s); err != nil {
			return err
		}
	}

	for i, l := range seed.Labels {
		if strings.TrimSpace(l.ID) == "" {
			l.ID = newNumericID()
		}
		if l.Color == "" {
			l.Color = defaultColor
		}
		if l.Order == 0 {
			l.Order = i + 1
		}
		if err := t.repo.Put(ctx, kindLabel, l.ID, l); err != nil {
			return err
		}
	}

	now := store.NowUTC()
	for i, st := range seed.Tasks {
		id := strings.TrimSpace(st.ID)
		if id == "" {
			id = newNumericID()
		}
		projID := strings.TrimSpace(st.ProjectID)
		if projID == "" {
			inbox, err := t.ensureInboxLocked(ctx)
			if err != nil {
				return err
			}
			projID = inbox.ID
		}
		priority := st.Priority
		if priority < 1 || priority > 4 {
			priority = 1
		}
		labels := st.Labels
		if labels == nil {
			labels = []string{}
		}
		due := st.Due
		if due == nil && (st.DueString != "" || st.DueDate != "" || st.DueDatetime != "") {
			parsed, err := parseDue(st.DueString, st.DueDate, st.DueDatetime, st.DueLang)
			if err != nil {
				return fmt.Errorf("seed task %q due: %w", id, err)
			}
			due = parsed
		}
		createdAt := st.CreatedAt
		if createdAt == "" {
			createdAt = now
		}
		creatorID := st.CreatorID
		if creatorID == "" {
			creatorID = defaultUserID
		}
		urlStr := st.URL
		if urlStr == "" {
			urlStr = t.taskURL(id)
		}
		order := st.Order
		if order == 0 {
			order = i + 1
		}
		task := Task{
			ID:          id,
			ProjectID:   projID,
			SectionID:   st.SectionID,
			Content:     st.Content,
			Description: st.Description,
			IsCompleted: st.IsCompleted,
			Labels:      labels,
			ParentID:    st.ParentID,
			Order:       order,
			Priority:    priority,
			Due:         due,
			URL:         urlStr,
			CreatedAt:   createdAt,
			CreatorID:   creatorID,
			AssigneeID:  st.AssigneeID,
			AssignerID:  st.AssignerID,
			Duration:    st.Duration,
		}
		if err := t.repo.Put(ctx, kindTask, task.ID, task); err != nil {
			return err
		}
	}

	for _, c := range seed.Comments {
		if strings.TrimSpace(c.ID) == "" {
			c.ID = newNumericID()
		}
		if c.PostedAt == "" {
			c.PostedAt = now
		}
		if err := t.repo.Put(ctx, kindComment, c.ID, c); err != nil {
			return err
		}
	}

	for _, wh := range seed.Webhooks {
		if strings.TrimSpace(wh.URL) == "" {
			continue
		}
		id := strings.TrimSpace(wh.ID)
		if id == "" {
			id = store.NewUUIDv7()
		}
		active := true
		if wh.Active != nil {
			active = *wh.Active
		}
		secret := wh.Secret
		if secret == "" {
			secret = DefaultOAuthClientSecret
		}
		events := wh.Events
		if len(events) == 0 {
			events = []string{"*"}
		}
		createdAt := wh.CreatedAt
		if createdAt == "" {
			createdAt = now
		}
		hook := Webhook{
			ID:        id,
			URL:       wh.URL,
			Secret:    secret,
			Events:    events,
			Active:    active,
			CreatedAt: createdAt,
		}
		if err := t.repo.Put(ctx, kindWebhook, hook.ID, hook); err != nil {
			return err
		}
	}

	return nil
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	trimmed := strings.TrimSuffix(path, "/")
	if trimmed == "" {
		trimmed = "/"
	}

	// Unauthenticated root health check.
	if trimmed == "/" && r.Method == http.MethodGet {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"service": "todoist",
			"status":  "ok",
			"api":     "rest/v2",
		})
		return
	}

	// OAuth 2.0 endpoints (authenticated by client_id + client_secret, not Bearer token).
	switch trimmed {
	case "/oauth/access_token":
		t.handleOAuthAccessToken(w, r)
		return
	case "/oauth/revoke", "/sync/v9/access_tokens/revoke":
		t.handleOAuthRevoke(w, r)
		return
	}

	// All REST API v2 routes require Bearer authentication.
	if !strings.HasPrefix(trimmed, "/rest/v2/") && trimmed != "/rest/v2" {
		writeError(w, http.StatusNotFound, "Not found")
		return
	}

	cred, ok := t.authenticateBearer(r)
	if !ok {
		writeUnauthorized(w)
		return
	}

	// Idempotency via X-Request-Id header on POST requests per Todoist REST v2 docs.
	reqID := strings.TrimSpace(r.Header.Get("X-Request-Id"))
	if r.Method == http.MethodPost && reqID != "" {
		t.mu.Lock()
		var cached idempotencyEntry
		err := t.repo.Get(r.Context(), kindIdempotency, reqID, &cached)
		t.mu.Unlock()
		if err == nil {
			if cached.ContentType != "" {
				w.Header().Set("Content-Type", cached.ContentType)
			}
			w.Header().Set("X-Request-Id", reqID)
			w.WriteHeader(cached.Status)
			if cached.Body != "" {
				_, _ = w.Write([]byte(cached.Body))
			}
			return
		}
		rec := newResponseCapture()
		t.dispatchRESTv2(rec, r, trimmed, cred)
		rec.writeTo(w, reqID)
		if rec.status >= 200 && rec.status < 300 {
			entry := idempotencyEntry{
				RequestID:   reqID,
				Method:      r.Method,
				Path:        trimmed,
				Status:      rec.status,
				ContentType: rec.headers.Get("Content-Type"),
				Body:        rec.buf.String(),
				CreatedAt:   store.NowUTC(),
			}
			t.mu.Lock()
			_ = t.repo.Put(r.Context(), kindIdempotency, reqID, entry)
			t.mu.Unlock()
		}
		return
	}

	t.dispatchRESTv2(w, r, trimmed, cred)
}

func (t *Twin) dispatchRESTv2(w http.ResponseWriter, r *http.Request, trimmed string, cred saasutil.Credential) {
	rel := strings.TrimPrefix(trimmed, "/rest/v2/")
	parts := strings.Split(rel, "/")

	switch parts[0] {
	case "projects":
		switch len(parts) {
		case 1:
			switch r.Method {
			case http.MethodGet:
				t.handleListProjects(w, r)
			case http.MethodPost:
				t.handleCreateProject(w, r, cred)
			default:
				writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			}
		case 2:
			id := parts[1]
			switch r.Method {
			case http.MethodGet:
				t.handleGetProject(w, r, id)
			case http.MethodPost:
				t.handleUpdateProject(w, r, id, cred)
			case http.MethodDelete:
				t.handleDeleteProject(w, r, id, cred)
			default:
				writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			}
		case 3:
			if parts[2] == "collaborators" && r.Method == http.MethodGet {
				t.handleListCollaborators(w, r, parts[1])
				return
			}
			writeError(w, http.StatusNotFound, "Not found")
		default:
			writeError(w, http.StatusNotFound, "Not found")
		}

	case "sections":
		switch len(parts) {
		case 1:
			switch r.Method {
			case http.MethodGet:
				t.handleListSections(w, r)
			case http.MethodPost:
				t.handleCreateSection(w, r, cred)
			default:
				writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			}
		case 2:
			id := parts[1]
			switch r.Method {
			case http.MethodGet:
				t.handleGetSection(w, r, id)
			case http.MethodPost:
				t.handleUpdateSection(w, r, id, cred)
			case http.MethodDelete:
				t.handleDeleteSection(w, r, id, cred)
			default:
				writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			}
		default:
			writeError(w, http.StatusNotFound, "Not found")
		}

	case "tasks":
		switch len(parts) {
		case 1:
			switch r.Method {
			case http.MethodGet:
				t.handleListTasks(w, r)
			case http.MethodPost:
				t.handleCreateTask(w, r, cred)
			default:
				writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			}
		case 2:
			id := parts[1]
			switch r.Method {
			case http.MethodGet:
				t.handleGetTask(w, r, id)
			case http.MethodPost:
				t.handleUpdateTask(w, r, id, cred)
			case http.MethodDelete:
				t.handleDeleteTask(w, r, id, cred)
			default:
				writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			}
		case 3:
			id := parts[1]
			action := parts[2]
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
				return
			}
			switch action {
			case "close":
				t.handleCloseTask(w, r, id, cred)
			case "reopen":
				t.handleReopenTask(w, r, id, cred)
			default:
				writeError(w, http.StatusNotFound, "Not found")
			}
		default:
			writeError(w, http.StatusNotFound, "Not found")
		}

	case "labels":
		switch len(parts) {
		case 1:
			switch r.Method {
			case http.MethodGet:
				t.handleListLabels(w, r)
			case http.MethodPost:
				t.handleCreateLabel(w, r, cred)
			default:
				writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			}
		case 2:
			id := parts[1]
			if id == "shared" && r.Method == http.MethodGet {
				t.handleListSharedLabels(w, r)
				return
			}
			switch r.Method {
			case http.MethodGet:
				t.handleGetLabel(w, r, id)
			case http.MethodPost:
				t.handleUpdateLabel(w, r, id, cred)
			case http.MethodDelete:
				t.handleDeleteLabel(w, r, id, cred)
			default:
				writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			}
		default:
			writeError(w, http.StatusNotFound, "Not found")
		}

	case "comments":
		switch len(parts) {
		case 1:
			switch r.Method {
			case http.MethodGet:
				t.handleListComments(w, r)
			case http.MethodPost:
				t.handleCreateComment(w, r, cred)
			default:
				writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			}
		case 2:
			id := parts[1]
			switch r.Method {
			case http.MethodGet:
				t.handleGetComment(w, r, id)
			case http.MethodPost:
				t.handleUpdateComment(w, r, id, cred)
			case http.MethodDelete:
				t.handleDeleteComment(w, r, id, cred)
			default:
				writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			}
		default:
			writeError(w, http.StatusNotFound, "Not found")
		}

	case "webhooks":
		switch len(parts) {
		case 1:
			switch r.Method {
			case http.MethodGet:
				t.handleListWebhooks(w, r)
			case http.MethodPost:
				t.handleCreateWebhook(w, r)
			default:
				writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			}
		case 2:
			if parts[1] == "deliveries" && r.Method == http.MethodGet {
				t.handleListWebhookDeliveries(w, r)
				return
			}
			id := parts[1]
			switch r.Method {
			case http.MethodGet:
				t.handleGetWebhook(w, r, id)
			case http.MethodDelete:
				t.handleDeleteWebhook(w, r, id)
			default:
				writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			}
		default:
			writeError(w, http.StatusNotFound, "Not found")
		}

	default:
		writeError(w, http.StatusNotFound, "Not found")
	}
}

// --- Authentication & OAuth 2.0 ---

func (t *Twin) authenticateBearer(r *http.Request) (saasutil.Credential, bool) {
	tok, ok := saasutil.ExtractBearer(r)
	if !ok {
		return saasutil.Credential{}, false
	}
	return t.auth.ValidateToken(r.Context(), tok, saasutil.AuthKindBearer, saasutil.AuthKindOAuthAccess, saasutil.AuthKindAPIKey)
}

func writeUnauthorized(w http.ResponseWriter) {
	saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
		"error":   "Forbidden",
		"message": "Invalid token",
	})
}

func writeError(w http.ResponseWriter, status int, msg string) {
	saasutil.WriteJSON(w, status, map[string]any{
		"error": msg,
	})
}

func (t *Twin) handleOAuthAccessToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error": "invalid_request",
		})
		return
	}
	for k, vals := range r.URL.Query() {
		if _, exists := params[k]; !exists && len(vals) > 0 {
			params[k] = vals[0]
		}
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

	if clientID == "" || clientSecret == "" {
		saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
			"error":             "invalid_client",
			"error_description": "client_id and client_secret are required",
		})
		return
	}

	ctx := r.Context()
	creds, err := t.auth.ListEffective(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Internal server error")
		return
	}
	var matched *saasutil.Credential
	for i := range creds {
		c := &creds[i]
		if c.Kind == saasutil.AuthKindOAuthClient && c.ClientID == clientID && c.ClientSecret == clientSecret {
			matched = c
			break
		}
	}
	if matched == nil || matched.Revoked || matched.IsExpired() {
		saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
			"error":             "invalid_client",
			"error_description": "invalid client credentials",
		})
		return
	}

	grantType := saasutil.StringParam(params, "grant_type")
	if grantType != "" && grantType != "authorization_code" && grantType != "client_credentials" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "unsupported_grant_type",
			"error_description": "unsupported grant_type: " + grantType,
		})
		return
	}

	code := saasutil.StringParam(params, "code")
	if grantType != "client_credentials" && code == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "bad_authorization_code",
			"error_description": "authorization code is required",
		})
		return
	}

	accessTok := saasutil.RandomID("td_at_", 20)
	owner := matched.Owner
	if owner == "" {
		owner = "simverse-oauth"
	}
	meta := map[string]string{"user_id": defaultUserID}
	if matched.Metadata != nil && matched.Metadata["user_id"] != "" {
		meta["user_id"] = matched.Metadata["user_id"]
	}

	t.mu.Lock()
	err = t.auth.Put(ctx, saasutil.Credential{
		ID:       store.NewUUIDv7(),
		Kind:     saasutil.AuthKindOAuthAccess,
		Token:    accessTok,
		Owner:    owner,
		TenantID: matched.TenantID,
		Metadata: meta,
	})
	t.mu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to persist token")
		return
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"access_token": accessTok,
		"token_type":   "Bearer",
	})
}

func (t *Twin) handleOAuthRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Malformed request body")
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
	if clientID == "" || clientSecret == "" {
		saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
			"error": "invalid_client",
		})
		return
	}
	ctx := r.Context()
	creds, err := t.auth.ListEffective(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Internal server error")
		return
	}
	validClient := false
	for _, c := range creds {
		if c.Kind == saasutil.AuthKindOAuthClient && c.ClientID == clientID && c.ClientSecret == clientSecret && !c.Revoked && !c.IsExpired() {
			validClient = true
			break
		}
	}
	if !validClient {
		saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
			"error": "invalid_client",
		})
		return
	}

	tok := saasutil.StringParam(params, "access_token")
	if tok == "" {
		tok = saasutil.StringParam(params, "token")
	}
	if tok == "" {
		writeError(w, http.StatusBadRequest, "access_token is required")
		return
	}

	t.mu.Lock()
	_, err = t.auth.RevokeByToken(ctx, tok)
	t.mu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to revoke token")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- Projects ---

func (t *Twin) handleListProjects(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	projects, err := t.listProjectsLocked(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to list projects")
		return
	}
	counts, err := t.projectCommentCountsLocked(r.Context())
	if err == nil {
		for i := range projects {
			projects[i].CommentCount = counts[projects[i].ID]
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, projects)
}

func (t *Twin) handleCreateProject(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var req struct {
		Name       string  `json:"name"`
		ParentID   *string `json:"parent_id"`
		Color      string  `json:"color"`
		IsFavorite bool    `json:"is_favorite"`
		ViewStyle  string  `json:"view_style"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "Name must be provided for the project creation")
		return
	}
	viewStyle := strings.TrimSpace(req.ViewStyle)
	if viewStyle == "" {
		viewStyle = defaultViewStyle
	}
	if viewStyle != "list" && viewStyle != "board" {
		writeError(w, http.StatusBadRequest, "Invalid view_style: must be 'list' or 'board'")
		return
	}
	color := strings.TrimSpace(req.Color)
	if color == "" {
		color = defaultColor
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var parentID *string
	if req.ParentID != nil && strings.TrimSpace(*req.ParentID) != "" {
		pid := strings.TrimSpace(*req.ParentID)
		var parent Project
		if err := t.repo.Get(ctx, kindProject, pid, &parent); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "Parent project not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "Failed to verify parent project")
			return
		}
		parentID = &pid
	}

	existing, _ := t.listProjectsLocked(ctx)
	nextOrder := 1
	for _, p := range existing {
		if p.Order >= nextOrder {
			nextOrder = p.Order + 1
		}
	}

	id := newNumericID()
	proj := Project{
		ID:             id,
		Name:           name,
		CommentCount:   0,
		Order:          nextOrder,
		Color:          color,
		IsShared:       false,
		IsFavorite:     req.IsFavorite,
		ParentID:       parentID,
		IsInboxProject: false,
		IsTeamInbox:    false,
		ViewStyle:      viewStyle,
		URL:            t.projectURL(id),
	}
	if err := t.repo.Put(ctx, kindProject, proj.ID, proj); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to save project")
		return
	}

	t.emitWebhookLocked(ctx, "project:added", credUserID(cred), proj)
	saasutil.WriteJSON(w, http.StatusOK, proj)
}

func (t *Twin) handleGetProject(w http.ResponseWriter, r *http.Request, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var proj Project
	if err := t.repo.Get(r.Context(), kindProject, id, &proj); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Project not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to load project")
		return
	}
	counts, err := t.projectCommentCountsLocked(r.Context())
	if err == nil {
		proj.CommentCount = counts[proj.ID]
	}
	saasutil.WriteJSON(w, http.StatusOK, proj)
}

func (t *Twin) handleUpdateProject(w http.ResponseWriter, r *http.Request, id string, cred saasutil.Credential) {
	var req struct {
		Name       *string `json:"name"`
		Color      *string `json:"color"`
		IsFavorite *bool   `json:"is_favorite"`
		ViewStyle  *string `json:"view_style"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var proj Project
	if err := t.repo.Get(ctx, kindProject, id, &proj); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Project not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to load project")
		return
	}

	if req.Name != nil {
		n := strings.TrimSpace(*req.Name)
		if n == "" {
			writeError(w, http.StatusBadRequest, "Project name cannot be empty")
			return
		}
		proj.Name = n
	}
	if req.Color != nil {
		c := strings.TrimSpace(*req.Color)
		if c != "" {
			proj.Color = c
		}
	}
	if req.IsFavorite != nil {
		proj.IsFavorite = *req.IsFavorite
	}
	if req.ViewStyle != nil {
		vs := strings.TrimSpace(*req.ViewStyle)
		if vs != "list" && vs != "board" {
			writeError(w, http.StatusBadRequest, "Invalid view_style: must be 'list' or 'board'")
			return
		}
		proj.ViewStyle = vs
	}

	if err := t.repo.Put(ctx, kindProject, proj.ID, proj); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to update project")
		return
	}
	counts, err := t.projectCommentCountsLocked(ctx)
	if err == nil {
		proj.CommentCount = counts[proj.ID]
	}

	t.emitWebhookLocked(ctx, "project:updated", credUserID(cred), proj)
	saasutil.WriteJSON(w, http.StatusOK, proj)
}

func (t *Twin) handleDeleteProject(w http.ResponseWriter, r *http.Request, id string, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var proj Project
	if err := t.repo.Get(ctx, kindProject, id, &proj); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Project not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to load project")
		return
	}
	if proj.IsInboxProject {
		writeError(w, http.StatusForbidden, "Cannot delete inbox project")
		return
	}

	if _, err := t.repo.Delete(ctx, kindProject, id); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to delete project")
		return
	}

	// Cascade delete sections, tasks, and comments belonging to the project.
	sections, _ := t.listSectionsLocked(ctx)
	for _, s := range sections {
		if s.ProjectID == id {
			_, _ = t.repo.Delete(ctx, kindSection, s.ID)
		}
	}
	tasks, _ := t.listTasksLocked(ctx)
	deletedTaskIDs := make(map[string]bool)
	for _, task := range tasks {
		if task.ProjectID == id {
			deletedTaskIDs[task.ID] = true
			_, _ = t.repo.Delete(ctx, kindTask, task.ID)
		}
	}
	comments, _ := t.listCommentsLocked(ctx)
	for _, c := range comments {
		if (c.ProjectID != nil && *c.ProjectID == id) || (c.TaskID != nil && deletedTaskIDs[*c.TaskID]) {
			_, _ = t.repo.Delete(ctx, kindComment, c.ID)
		}
	}

	t.emitWebhookLocked(ctx, "project:deleted", credUserID(cred), proj)
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleListCollaborators(w http.ResponseWriter, r *http.Request, projectID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var proj Project
	if err := t.repo.Get(r.Context(), kindProject, projectID, &proj); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Project not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to load project")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, []Collaborator{})
}

// --- Sections ---

func (t *Twin) handleListSections(w http.ResponseWriter, r *http.Request) {
	projectID := strings.TrimSpace(r.URL.Query().Get("project_id"))

	t.mu.Lock()
	defer t.mu.Unlock()

	sections, err := t.listSectionsLocked(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to list sections")
		return
	}
	if projectID != "" {
		filtered := make([]Section, 0)
		for _, s := range sections {
			if s.ProjectID == projectID {
				filtered = append(filtered, s)
			}
		}
		sections = filtered
	}
	saasutil.WriteJSON(w, http.StatusOK, sections)
}

func (t *Twin) handleCreateSection(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var req struct {
		Name      string `json:"name"`
		ProjectID string `json:"project_id"`
		Order     *int   `json:"order"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body")
		return
	}
	name := strings.TrimSpace(req.Name)
	projectID := strings.TrimSpace(req.ProjectID)
	if name == "" {
		writeError(w, http.StatusBadRequest, "Section name is required")
		return
	}
	if projectID == "" {
		writeError(w, http.StatusBadRequest, "project_id is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var proj Project
	if err := t.repo.Get(ctx, kindProject, projectID, &proj); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Project not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to verify project")
		return
	}

	order := 1
	if req.Order != nil {
		order = *req.Order
	} else {
		existing, _ := t.listSectionsLocked(ctx)
		for _, s := range existing {
			if s.ProjectID == projectID && s.Order >= order {
				order = s.Order + 1
			}
		}
	}

	sec := Section{
		ID:        newNumericID(),
		ProjectID: projectID,
		Order:     order,
		Name:      name,
	}
	if err := t.repo.Put(ctx, kindSection, sec.ID, sec); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to save section")
		return
	}

	t.emitWebhookLocked(ctx, "section:added", credUserID(cred), sec)
	saasutil.WriteJSON(w, http.StatusOK, sec)
}

func (t *Twin) handleGetSection(w http.ResponseWriter, r *http.Request, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var sec Section
	if err := t.repo.Get(r.Context(), kindSection, id, &sec); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Section not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to load section")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, sec)
}

func (t *Twin) handleUpdateSection(w http.ResponseWriter, r *http.Request, id string, cred saasutil.Credential) {
	var req struct {
		Name string `json:"name"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "Section name is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var sec Section
	if err := t.repo.Get(ctx, kindSection, id, &sec); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Section not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to load section")
		return
	}
	sec.Name = name
	if err := t.repo.Put(ctx, kindSection, sec.ID, sec); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to update section")
		return
	}

	t.emitWebhookLocked(ctx, "section:updated", credUserID(cred), sec)
	saasutil.WriteJSON(w, http.StatusOK, sec)
}

func (t *Twin) handleDeleteSection(w http.ResponseWriter, r *http.Request, id string, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var sec Section
	if err := t.repo.Get(ctx, kindSection, id, &sec); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Section not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to load section")
		return
	}
	if _, err := t.repo.Delete(ctx, kindSection, id); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to delete section")
		return
	}

	// Delete tasks in this section and their comments per Todoist behavior.
	tasks, _ := t.listTasksLocked(ctx)
	deletedTasks := make(map[string]bool)
	for _, task := range tasks {
		if task.SectionID != nil && *task.SectionID == id {
			deletedTasks[task.ID] = true
			_, _ = t.repo.Delete(ctx, kindTask, task.ID)
		}
	}
	if len(deletedTasks) > 0 {
		comments, _ := t.listCommentsLocked(ctx)
		for _, c := range comments {
			if c.TaskID != nil && deletedTasks[*c.TaskID] {
				_, _ = t.repo.Delete(ctx, kindComment, c.ID)
			}
		}
	}

	t.emitWebhookLocked(ctx, "section:deleted", credUserID(cred), sec)
	w.WriteHeader(http.StatusNoContent)
}

// --- Tasks ---

func (t *Twin) handleListTasks(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	projectID := strings.TrimSpace(q.Get("project_id"))
	sectionID := strings.TrimSpace(q.Get("section_id"))
	label := strings.TrimSpace(q.Get("label"))
	idsRaw := strings.TrimSpace(q.Get("ids"))
	filterExpr := strings.TrimSpace(q.Get("filter"))

	var idSet map[string]bool
	if idsRaw != "" {
		idSet = make(map[string]bool)
		for _, part := range strings.Split(idsRaw, ",") {
			p := strings.TrimSpace(part)
			if p != "" {
				idSet[p] = true
			}
		}
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	tasks, err := t.listTasksLocked(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to list tasks")
		return
	}
	counts, _ := t.taskCommentCountsLocked(ctx)
	projectsByID := map[string]Project{}
	if filterExpr != "" {
		if projs, err := t.listProjectsLocked(ctx); err == nil {
			for _, p := range projs {
				projectsByID[p.ID] = p
			}
		}
	}

	out := make([]Task, 0)
	for _, task := range tasks {
		// Todoist REST v2 GET /tasks only returns active (non-completed) tasks.
		if task.IsCompleted {
			continue
		}
		if projectID != "" && task.ProjectID != projectID {
			continue
		}
		if sectionID != "" && (task.SectionID == nil || *task.SectionID != sectionID) {
			continue
		}
		if label != "" && !hasLabel(task.Labels, label) {
			continue
		}
		if idSet != nil && !idSet[task.ID] {
			continue
		}
		if filterExpr != "" && !matchesTaskFilter(task, filterExpr, projectsByID) {
			continue
		}
		task.CommentCount = counts[task.ID]
		if task.Labels == nil {
			task.Labels = []string{}
		}
		out = append(out, task)
	}
	saasutil.WriteJSON(w, http.StatusOK, out)
}

func (t *Twin) handleCreateTask(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var req struct {
		Content      string   `json:"content"`
		Description  string   `json:"description"`
		ProjectID    string   `json:"project_id"`
		SectionID    *string  `json:"section_id"`
		ParentID     *string  `json:"parent_id"`
		Order        *int     `json:"order"`
		Labels       []string `json:"labels"`
		Priority     *int     `json:"priority"`
		DueString    string   `json:"due_string"`
		DueDate      string   `json:"due_date"`
		DueDatetime  string   `json:"due_datetime"`
		DueLang      string   `json:"due_lang"`
		AssigneeID   *string  `json:"assignee_id"`
		Duration     *int     `json:"duration"`
		DurationUnit string   `json:"duration_unit"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body")
		return
	}
	content := strings.TrimSpace(req.Content)
	if content == "" {
		writeError(w, http.StatusBadRequest, "Task content is required")
		return
	}

	priority := 1
	if req.Priority != nil {
		if *req.Priority < 1 || *req.Priority > 4 {
			writeError(w, http.StatusBadRequest, "priority must be between 1 and 4")
			return
		}
		priority = *req.Priority
	}

	var due *Due
	if req.DueString != "" || req.DueDate != "" || req.DueDatetime != "" {
		var err error
		due, err = parseDue(req.DueString, req.DueDate, req.DueDatetime, req.DueLang)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	var dur *Duration
	if req.Duration != nil || req.DurationUnit != "" {
		if req.Duration == nil || *req.Duration <= 0 {
			writeError(w, http.StatusBadRequest, "duration must be a positive integer")
			return
		}
		unit := strings.TrimSpace(req.DurationUnit)
		if unit != "minute" && unit != "day" {
			writeError(w, http.StatusBadRequest, "duration_unit must be 'minute' or 'day'")
			return
		}
		dur = &Duration{Amount: *req.Duration, Unit: unit}
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	projectID := strings.TrimSpace(req.ProjectID)
	var sectionID *string
	var parentID *string

	if req.SectionID != nil && strings.TrimSpace(*req.SectionID) != "" {
		sid := strings.TrimSpace(*req.SectionID)
		var sec Section
		if err := t.repo.Get(ctx, kindSection, sid, &sec); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "Section not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "Failed to verify section")
			return
		}
		if projectID != "" && projectID != sec.ProjectID {
			writeError(w, http.StatusBadRequest, "section_id does not belong to project_id")
			return
		}
		projectID = sec.ProjectID
		sectionID = &sid
	}

	if req.ParentID != nil && strings.TrimSpace(*req.ParentID) != "" {
		pid := strings.TrimSpace(*req.ParentID)
		var parent Task
		if err := t.repo.Get(ctx, kindTask, pid, &parent); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "Parent task not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "Failed to verify parent task")
			return
		}
		if projectID == "" {
			projectID = parent.ProjectID
		}
		parentID = &pid
	}

	if projectID != "" {
		var proj Project
		if err := t.repo.Get(ctx, kindProject, projectID, &proj); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "Project not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "Failed to verify project")
			return
		}
	} else {
		inbox, err := t.ensureInboxLocked(ctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Failed to resolve inbox project")
			return
		}
		projectID = inbox.ID
	}

	order := 1
	if req.Order != nil {
		order = *req.Order
	} else {
		existing, _ := t.listTasksLocked(ctx)
		for _, tk := range existing {
			if tk.ProjectID == projectID && tk.Order >= order {
				order = tk.Order + 1
			}
		}
	}

	labels := req.Labels
	if labels == nil {
		labels = []string{}
	}

	userID := credUserID(cred)
	var assignerID *string
	var assigneeID *string
	if req.AssigneeID != nil && strings.TrimSpace(*req.AssigneeID) != "" {
		aid := strings.TrimSpace(*req.AssigneeID)
		assigneeID = &aid
		assigner := userID
		assignerID = &assigner
	}

	id := newNumericID()
	task := Task{
		ID:           id,
		ProjectID:    projectID,
		SectionID:    sectionID,
		Content:      content,
		Description:  req.Description,
		IsCompleted:  false,
		Labels:       labels,
		ParentID:     parentID,
		Order:        order,
		Priority:     priority,
		Due:          due,
		URL:          t.taskURL(id),
		CommentCount: 0,
		CreatedAt:    store.NowUTC(),
		CreatorID:    userID,
		AssigneeID:   assigneeID,
		AssignerID:   assignerID,
		Duration:     dur,
	}
	if err := t.repo.Put(ctx, kindTask, task.ID, task); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to save task")
		return
	}

	t.emitWebhookLocked(ctx, "item:added", userID, task)
	saasutil.WriteJSON(w, http.StatusOK, task)
}

func (t *Twin) handleGetTask(w http.ResponseWriter, r *http.Request, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var task Task
	if err := t.repo.Get(ctx, kindTask, id, &task); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Task not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to load task")
		return
	}
	counts, _ := t.taskCommentCountsLocked(ctx)
	task.CommentCount = counts[task.ID]
	if task.Labels == nil {
		task.Labels = []string{}
	}
	saasutil.WriteJSON(w, http.StatusOK, task)
}

func (t *Twin) handleUpdateTask(w http.ResponseWriter, r *http.Request, id string, cred saasutil.Credential) {
	var raw map[string]json.RawMessage
	if err := saasutil.DecodeJSON(r, &raw); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var task Task
	if err := t.repo.Get(ctx, kindTask, id, &task); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Task not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to load task")
		return
	}

	if v, ok := raw["content"]; ok {
		var s string
		if err := json.Unmarshal(v, &s); err != nil || strings.TrimSpace(s) == "" {
			writeError(w, http.StatusBadRequest, "Task content must be a non-empty string")
			return
		}
		task.Content = strings.TrimSpace(s)
	}
	if v, ok := raw["description"]; ok {
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid description")
			return
		}
		task.Description = s
	}
	if v, ok := raw["labels"]; ok {
		var labels []string
		if err := json.Unmarshal(v, &labels); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid labels")
			return
		}
		if labels == nil {
			labels = []string{}
		}
		task.Labels = labels
	}
	if v, ok := raw["priority"]; ok {
		var p int
		if err := json.Unmarshal(v, &p); err != nil || p < 1 || p > 4 {
			writeError(w, http.StatusBadRequest, "priority must be between 1 and 4")
			return
		}
		task.Priority = p
	}
	if v, ok := raw["assignee_id"]; ok {
		if string(bytes.TrimSpace(v)) == "null" {
			task.AssigneeID = nil
			task.AssignerID = nil
		} else {
			var aid string
			if err := json.Unmarshal(v, &aid); err != nil {
				writeError(w, http.StatusBadRequest, "Invalid assignee_id")
				return
			}
			aid = strings.TrimSpace(aid)
			if aid == "" {
				task.AssigneeID = nil
				task.AssignerID = nil
			} else {
				task.AssigneeID = &aid
				assigner := credUserID(cred)
				task.AssignerID = &assigner
			}
		}
	}

	// Due updates: due_string, due_date, due_datetime, due_lang.
	_, hasDueStr := raw["due_string"]
	_, hasDueDate := raw["due_date"]
	_, hasDueDT := raw["due_datetime"]
	if hasDueStr || hasDueDate || hasDueDT {
		var dueStr, dueDate, dueDT, dueLang string
		if hasDueStr && string(bytes.TrimSpace(raw["due_string"])) != "null" {
			if err := json.Unmarshal(raw["due_string"], &dueStr); err != nil {
				writeError(w, http.StatusBadRequest, "Invalid due_string")
				return
			}
		}
		if hasDueDate && string(bytes.TrimSpace(raw["due_date"])) != "null" {
			if err := json.Unmarshal(raw["due_date"], &dueDate); err != nil {
				writeError(w, http.StatusBadRequest, "Invalid due_date")
				return
			}
		}
		if hasDueDT && string(bytes.TrimSpace(raw["due_datetime"])) != "null" {
			if err := json.Unmarshal(raw["due_datetime"], &dueDT); err != nil {
				writeError(w, http.StatusBadRequest, "Invalid due_datetime")
				return
			}
		}
		if v, ok := raw["due_lang"]; ok && string(bytes.TrimSpace(v)) != "null" {
			_ = json.Unmarshal(v, &dueLang)
		}
		if dueStr == "" && dueDate == "" && dueDT == "" {
			task.Due = nil
		} else {
			parsed, err := parseDue(dueStr, dueDate, dueDT, dueLang)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			task.Due = parsed
		}
	}

	// Duration updates.
	_, hasDur := raw["duration"]
	_, hasDurUnit := raw["duration_unit"]
	if hasDur || hasDurUnit {
		if hasDur && string(bytes.TrimSpace(raw["duration"])) == "null" {
			task.Duration = nil
		} else {
			var amt int
			var unit string
			if hasDur {
				if err := json.Unmarshal(raw["duration"], &amt); err != nil || amt <= 0 {
					writeError(w, http.StatusBadRequest, "duration must be a positive integer")
					return
				}
			}
			if hasDurUnit {
				if err := json.Unmarshal(raw["duration_unit"], &unit); err != nil {
					writeError(w, http.StatusBadRequest, "Invalid duration_unit")
					return
				}
			}
			if unit != "minute" && unit != "day" {
				writeError(w, http.StatusBadRequest, "duration_unit must be 'minute' or 'day'")
				return
			}
			task.Duration = &Duration{Amount: amt, Unit: unit}
		}
	}

	if err := t.repo.Put(ctx, kindTask, task.ID, task); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to update task")
		return
	}
	counts, _ := t.taskCommentCountsLocked(ctx)
	task.CommentCount = counts[task.ID]
	if task.Labels == nil {
		task.Labels = []string{}
	}

	t.emitWebhookLocked(ctx, "item:updated", credUserID(cred), task)
	saasutil.WriteJSON(w, http.StatusOK, task)
}

func (t *Twin) handleCloseTask(w http.ResponseWriter, r *http.Request, id string, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var task Task
	if err := t.repo.Get(ctx, kindTask, id, &task); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Task not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to load task")
		return
	}

	task.IsCompleted = true
	if err := t.repo.Put(ctx, kindTask, task.ID, task); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to close task")
		return
	}

	t.emitWebhookLocked(ctx, "item:completed", credUserID(cred), task)
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleReopenTask(w http.ResponseWriter, r *http.Request, id string, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var task Task
	if err := t.repo.Get(ctx, kindTask, id, &task); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Task not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to load task")
		return
	}

	task.IsCompleted = false
	if err := t.repo.Put(ctx, kindTask, task.ID, task); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to reopen task")
		return
	}

	t.emitWebhookLocked(ctx, "item:uncompleted", credUserID(cred), task)
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleDeleteTask(w http.ResponseWriter, r *http.Request, id string, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var task Task
	if err := t.repo.Get(ctx, kindTask, id, &task); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Task not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to load task")
		return
	}

	// Collect this task and any descendant subtasks.
	allTasks, _ := t.listTasksLocked(ctx)
	toDelete := map[string]bool{id: true}
	changed := true
	for changed {
		changed = false
		for _, tk := range allTasks {
			if tk.ParentID != nil && toDelete[*tk.ParentID] && !toDelete[tk.ID] {
				toDelete[tk.ID] = true
				changed = true
			}
		}
	}
	for tid := range toDelete {
		_, _ = t.repo.Delete(ctx, kindTask, tid)
	}
	comments, _ := t.listCommentsLocked(ctx)
	for _, c := range comments {
		if c.TaskID != nil && toDelete[*c.TaskID] {
			_, _ = t.repo.Delete(ctx, kindComment, c.ID)
		}
	}

	t.emitWebhookLocked(ctx, "item:deleted", credUserID(cred), task)
	w.WriteHeader(http.StatusNoContent)
}

// --- Labels ---

func (t *Twin) handleListLabels(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	labels, err := t.listLabelsLocked(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to list labels")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, labels)
}

func (t *Twin) handleListSharedLabels(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	personal, _ := t.listLabelsLocked(ctx)
	personalNames := make(map[string]bool, len(personal))
	for _, l := range personal {
		personalNames[l.Name] = true
	}
	tasks, _ := t.listTasksLocked(ctx)
	seen := map[string]bool{}
	shared := make([]string, 0)
	for _, tk := range tasks {
		for _, name := range tk.Labels {
			if !personalNames[name] && !seen[name] {
				seen[name] = true
				shared = append(shared, name)
			}
		}
	}
	sort.Strings(shared)
	saasutil.WriteJSON(w, http.StatusOK, shared)
}

func (t *Twin) handleCreateLabel(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var req struct {
		Name       string `json:"name"`
		Order      *int   `json:"order"`
		Color      string `json:"color"`
		IsFavorite bool   `json:"is_favorite"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "Label name is required")
		return
	}
	color := strings.TrimSpace(req.Color)
	if color == "" {
		color = defaultColor
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	existing, _ := t.listLabelsLocked(ctx)
	nextOrder := 1
	for _, l := range existing {
		if strings.EqualFold(l.Name, name) {
			writeError(w, http.StatusBadRequest, "Label with this name already exists")
			return
		}
		if l.Order >= nextOrder {
			nextOrder = l.Order + 1
		}
	}
	order := nextOrder
	if req.Order != nil {
		order = *req.Order
	}

	lbl := Label{
		ID:         newNumericID(),
		Name:       name,
		Color:      color,
		Order:      order,
		IsFavorite: req.IsFavorite,
	}
	if err := t.repo.Put(ctx, kindLabel, lbl.ID, lbl); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to save label")
		return
	}

	t.emitWebhookLocked(ctx, "label:added", credUserID(cred), lbl)
	saasutil.WriteJSON(w, http.StatusOK, lbl)
}

func (t *Twin) handleGetLabel(w http.ResponseWriter, r *http.Request, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var lbl Label
	if err := t.repo.Get(r.Context(), kindLabel, id, &lbl); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Label not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to load label")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, lbl)
}

func (t *Twin) handleUpdateLabel(w http.ResponseWriter, r *http.Request, id string, cred saasutil.Credential) {
	var req struct {
		Name       *string `json:"name"`
		Order      *int    `json:"order"`
		Color      *string `json:"color"`
		IsFavorite *bool   `json:"is_favorite"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var lbl Label
	if err := t.repo.Get(ctx, kindLabel, id, &lbl); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Label not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to load label")
		return
	}

	oldName := lbl.Name
	if req.Name != nil {
		n := strings.TrimSpace(*req.Name)
		if n == "" {
			writeError(w, http.StatusBadRequest, "Label name cannot be empty")
			return
		}
		existing, _ := t.listLabelsLocked(ctx)
		for _, other := range existing {
			if other.ID != lbl.ID && strings.EqualFold(other.Name, n) {
				writeError(w, http.StatusBadRequest, "Label with this name already exists")
				return
			}
		}
		lbl.Name = n
	}
	if req.Order != nil {
		lbl.Order = *req.Order
	}
	if req.Color != nil && strings.TrimSpace(*req.Color) != "" {
		lbl.Color = strings.TrimSpace(*req.Color)
	}
	if req.IsFavorite != nil {
		lbl.IsFavorite = *req.IsFavorite
	}

	if err := t.repo.Put(ctx, kindLabel, lbl.ID, lbl); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to update label")
		return
	}

	// Propagate label rename to tasks carrying the old label name.
	if lbl.Name != oldName {
		tasks, _ := t.listTasksLocked(ctx)
		for _, task := range tasks {
			updated := false
			for i, name := range task.Labels {
				if name == oldName {
					task.Labels[i] = lbl.Name
					updated = true
				}
			}
			if updated {
				_ = t.repo.Put(ctx, kindTask, task.ID, task)
			}
		}
	}

	t.emitWebhookLocked(ctx, "label:updated", credUserID(cred), lbl)
	saasutil.WriteJSON(w, http.StatusOK, lbl)
}

func (t *Twin) handleDeleteLabel(w http.ResponseWriter, r *http.Request, id string, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var lbl Label
	if err := t.repo.Get(ctx, kindLabel, id, &lbl); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Label not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to load label")
		return
	}
	if _, err := t.repo.Delete(ctx, kindLabel, id); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to delete label")
		return
	}

	// Remove the deleted label name from any tasks.
	tasks, _ := t.listTasksLocked(ctx)
	for _, task := range tasks {
		if hasLabel(task.Labels, lbl.Name) {
			next := make([]string, 0, len(task.Labels))
			for _, name := range task.Labels {
				if name != lbl.Name {
					next = append(next, name)
				}
			}
			task.Labels = next
			_ = t.repo.Put(ctx, kindTask, task.ID, task)
		}
	}

	t.emitWebhookLocked(ctx, "label:deleted", credUserID(cred), lbl)
	w.WriteHeader(http.StatusNoContent)
}

// --- Comments ---

func (t *Twin) handleListComments(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	taskID := strings.TrimSpace(q.Get("task_id"))
	projectID := strings.TrimSpace(q.Get("project_id"))

	if taskID == "" && projectID == "" {
		writeError(w, http.StatusBadRequest, "Either task_id or project_id query parameter is required")
		return
	}
	if taskID != "" && projectID != "" {
		writeError(w, http.StatusBadRequest, "Specify either task_id or project_id, not both")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	comments, err := t.listCommentsLocked(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to list comments")
		return
	}
	out := make([]Comment, 0)
	for _, c := range comments {
		if taskID != "" && c.TaskID != nil && *c.TaskID == taskID {
			out = append(out, c)
		}
		if projectID != "" && c.ProjectID != nil && *c.ProjectID == projectID {
			out = append(out, c)
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, out)
}

func (t *Twin) handleCreateComment(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var req struct {
		TaskID     *string     `json:"task_id"`
		ProjectID  *string     `json:"project_id"`
		Content    string      `json:"content"`
		Attachment *Attachment `json:"attachment"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body")
		return
	}
	content := strings.TrimSpace(req.Content)
	if content == "" {
		writeError(w, http.StatusBadRequest, "Comment content is required")
		return
	}

	var taskID, projectID *string
	if req.TaskID != nil && strings.TrimSpace(*req.TaskID) != "" {
		s := strings.TrimSpace(*req.TaskID)
		taskID = &s
	}
	if req.ProjectID != nil && strings.TrimSpace(*req.ProjectID) != "" {
		s := strings.TrimSpace(*req.ProjectID)
		projectID = &s
	}
	if (taskID == nil && projectID == nil) || (taskID != nil && projectID != nil) {
		writeError(w, http.StatusBadRequest, "Exactly one of task_id or project_id is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if taskID != nil {
		var task Task
		if err := t.repo.Get(ctx, kindTask, *taskID, &task); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "Task not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "Failed to verify task")
			return
		}
	}
	if projectID != nil {
		var proj Project
		if err := t.repo.Get(ctx, kindProject, *projectID, &proj); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "Project not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "Failed to verify project")
			return
		}
	}

	c := Comment{
		ID:         newNumericID(),
		TaskID:     taskID,
		ProjectID:  projectID,
		PostedAt:   store.NowUTC(),
		Content:    content,
		Attachment: req.Attachment,
	}
	if err := t.repo.Put(ctx, kindComment, c.ID, c); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to save comment")
		return
	}

	t.emitWebhookLocked(ctx, "note:added", credUserID(cred), c)
	saasutil.WriteJSON(w, http.StatusOK, c)
}

func (t *Twin) handleGetComment(w http.ResponseWriter, r *http.Request, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var c Comment
	if err := t.repo.Get(r.Context(), kindComment, id, &c); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Comment not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to load comment")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, c)
}

func (t *Twin) handleUpdateComment(w http.ResponseWriter, r *http.Request, id string, cred saasutil.Credential) {
	var req struct {
		Content string `json:"content"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body")
		return
	}
	content := strings.TrimSpace(req.Content)
	if content == "" {
		writeError(w, http.StatusBadRequest, "Comment content is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var c Comment
	if err := t.repo.Get(ctx, kindComment, id, &c); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Comment not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to load comment")
		return
	}
	c.Content = content
	if err := t.repo.Put(ctx, kindComment, c.ID, c); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to update comment")
		return
	}

	t.emitWebhookLocked(ctx, "note:updated", credUserID(cred), c)
	saasutil.WriteJSON(w, http.StatusOK, c)
}

func (t *Twin) handleDeleteComment(w http.ResponseWriter, r *http.Request, id string, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var c Comment
	if err := t.repo.Get(ctx, kindComment, id, &c); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Comment not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to load comment")
		return
	}
	if _, err := t.repo.Delete(ctx, kindComment, id); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to delete comment")
		return
	}

	t.emitWebhookLocked(ctx, "note:deleted", credUserID(cred), c)
	w.WriteHeader(http.StatusNoContent)
}

// --- Webhooks ---

func (t *Twin) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	hooks, err := t.listWebhooksLocked(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to list webhooks")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, hooks)
}

func (t *Twin) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL    string   `json:"url"`
		Secret string   `json:"secret"`
		Events []string `json:"events"`
		Active *bool    `json:"active"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON request body")
		return
	}
	target := strings.TrimSpace(req.URL)
	if target == "" {
		writeError(w, http.StatusBadRequest, "Webhook url is required")
		return
	}
	active := true
	if req.Active != nil {
		active = *req.Active
	}
	secret := strings.TrimSpace(req.Secret)
	if secret == "" {
		secret = DefaultOAuthClientSecret
	}
	events := req.Events
	if len(events) == 0 {
		events = []string{"*"}
	}

	hook := Webhook{
		ID:        store.NewUUIDv7(),
		URL:       target,
		Secret:    secret,
		Events:    events,
		Active:    active,
		CreatedAt: store.NowUTC(),
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.repo.Put(r.Context(), kindWebhook, hook.ID, hook); err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to save webhook")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, hook)
}

func (t *Twin) handleGetWebhook(w http.ResponseWriter, r *http.Request, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var hook Webhook
	if err := t.repo.Get(r.Context(), kindWebhook, id, &hook); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Webhook not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Failed to load webhook")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, hook)
}

func (t *Twin) handleDeleteWebhook(w http.ResponseWriter, r *http.Request, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	deleted, err := t.repo.Delete(r.Context(), kindWebhook, id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to delete webhook")
		return
	}
	if !deleted {
		writeError(w, http.StatusNotFound, "Webhook not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleListWebhookDeliveries(w http.ResponseWriter, r *http.Request) {
	deliveries, err := t.webhooks.ListDeliveries(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Failed to list webhook deliveries")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, deliveries)
}

func (t *Twin) emitWebhookLocked(ctx context.Context, eventName, userID string, eventData any) {
	hooks, err := t.listWebhooksLocked(ctx)
	if err != nil || len(hooks) == 0 {
		return
	}
	envelope := map[string]any{
		"event_name":   eventName,
		"user_id":      userID,
		"event_data":   eventData,
		"version":      "9",
		"triggered_at": store.NowUTC(),
	}
	payload, err := json.Marshal(envelope)
	if err != nil {
		return
	}
	for _, hook := range hooks {
		if !hook.Active || hook.URL == "" {
			continue
		}
		if !webhookMatchesEvent(hook.Events, eventName) {
			continue
		}
		secret := hook.Secret
		if secret == "" {
			secret = DefaultOAuthClientSecret
		}
		sig := saasutil.HMACSHA256Base64(secret, payload)
		headers := map[string]string{
			"X-Todoist-Hmac-SHA256": sig,
			"X-Todoist-Delivery-ID": store.NewUUIDv7(),
			"User-Agent":            "Todoist-Webhooks",
		}
		t.webhooks.DispatchAsync(hook.ID, eventName, hook.URL, payload, headers)
	}
}

func webhookMatchesEvent(events []string, eventName string) bool {
	if len(events) == 0 {
		return true
	}
	for _, e := range events {
		if e == "*" || strings.EqualFold(e, eventName) {
			return true
		}
	}
	return false
}

// --- Storage Helpers ---

func (t *Twin) ensureInboxLocked(ctx context.Context) (Project, error) {
	projects, err := t.listProjectsLocked(ctx)
	if err != nil {
		return Project{}, err
	}
	for _, p := range projects {
		if p.IsInboxProject {
			return p, nil
		}
	}
	inbox := Project{
		ID:             defaultInboxID,
		Name:           "Inbox",
		CommentCount:   0,
		Order:          0,
		Color:          defaultColor,
		IsShared:       false,
		IsFavorite:     false,
		ParentID:       nil,
		IsInboxProject: true,
		IsTeamInbox:    false,
		ViewStyle:      defaultViewStyle,
		URL:            t.projectURL(defaultInboxID),
	}
	if err := t.repo.Put(ctx, kindProject, inbox.ID, inbox); err != nil {
		return Project{}, err
	}
	return inbox, nil
}

func (t *Twin) listProjectsLocked(ctx context.Context) ([]Project, error) {
	recs, err := t.repo.List(ctx, kindProject)
	if err != nil {
		return nil, err
	}
	out := make([]Project, 0, len(recs))
	for _, rec := range recs {
		var p Project
		if err := json.Unmarshal(rec.Payload, &p); err == nil {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsInboxProject != out[j].IsInboxProject {
			return out[i].IsInboxProject
		}
		if out[i].Order != out[j].Order {
			return out[i].Order < out[j].Order
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (t *Twin) listSectionsLocked(ctx context.Context) ([]Section, error) {
	recs, err := t.repo.List(ctx, kindSection)
	if err != nil {
		return nil, err
	}
	out := make([]Section, 0, len(recs))
	for _, rec := range recs {
		var s Section
		if err := json.Unmarshal(rec.Payload, &s); err == nil {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Order != out[j].Order {
			return out[i].Order < out[j].Order
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (t *Twin) listTasksLocked(ctx context.Context) ([]Task, error) {
	recs, err := t.repo.List(ctx, kindTask)
	if err != nil {
		return nil, err
	}
	out := make([]Task, 0, len(recs))
	for _, rec := range recs {
		var tk Task
		if err := json.Unmarshal(rec.Payload, &tk); err == nil {
			if tk.Labels == nil {
				tk.Labels = []string{}
			}
			out = append(out, tk)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Order != out[j].Order {
			return out[i].Order < out[j].Order
		}
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (t *Twin) listLabelsLocked(ctx context.Context) ([]Label, error) {
	recs, err := t.repo.List(ctx, kindLabel)
	if err != nil {
		return nil, err
	}
	out := make([]Label, 0, len(recs))
	for _, rec := range recs {
		var l Label
		if err := json.Unmarshal(rec.Payload, &l); err == nil {
			out = append(out, l)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Order != out[j].Order {
			return out[i].Order < out[j].Order
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (t *Twin) listCommentsLocked(ctx context.Context) ([]Comment, error) {
	recs, err := t.repo.List(ctx, kindComment)
	if err != nil {
		return nil, err
	}
	out := make([]Comment, 0, len(recs))
	for _, rec := range recs {
		var c Comment
		if err := json.Unmarshal(rec.Payload, &c); err == nil {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PostedAt != out[j].PostedAt {
			return out[i].PostedAt < out[j].PostedAt
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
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
	return out, nil
}

func (t *Twin) projectCommentCountsLocked(ctx context.Context) (map[string]int, error) {
	comments, err := t.listCommentsLocked(ctx)
	if err != nil {
		return nil, err
	}
	counts := make(map[string]int)
	for _, c := range comments {
		if c.ProjectID != nil {
			counts[*c.ProjectID]++
		}
	}
	return counts, nil
}

func (t *Twin) taskCommentCountsLocked(ctx context.Context) (map[string]int, error) {
	comments, err := t.listCommentsLocked(ctx)
	if err != nil {
		return nil, err
	}
	counts := make(map[string]int)
	for _, c := range comments {
		if c.TaskID != nil {
			counts[*c.TaskID]++
		}
	}
	return counts, nil
}

// --- Domain Helpers ---

func (t *Twin) projectURL(id string) string {
	return fmt.Sprintf("https://todoist.%s/showProject?id=%s", t.tld, id)
}

func (t *Twin) taskURL(id string) string {
	return fmt.Sprintf("https://todoist.%s/showTask?id=%s", t.tld, id)
}

func credUserID(cred saasutil.Credential) string {
	if cred.Metadata != nil && cred.Metadata["user_id"] != "" {
		return cred.Metadata["user_id"]
	}
	return defaultUserID
}

func newNumericID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	// 10-digit numeric string (between 1_000_000_000 and 9_999_999_999) matching Todoist REST v2 style.
	v := binary.BigEndian.Uint64(b[:])%9_000_000_000 + 1_000_000_000
	return strconv.FormatUint(v, 10)
}

func hasLabel(labels []string, want string) bool {
	for _, l := range labels {
		if l == want {
			return true
		}
	}
	return false
}

func parseDue(dueString, dueDate, dueDatetime, dueLang string) (*Due, error) {
	dueString = strings.TrimSpace(dueString)
	dueDate = strings.TrimSpace(dueDate)
	dueDatetime = strings.TrimSpace(dueDatetime)
	lang := strings.TrimSpace(dueLang)
	if lang == "" {
		lang = "en"
	}

	lower := strings.ToLower(dueString)
	if lower == "no date" || lower == "no due date" {
		return nil, nil
	}

	if dueDatetime != "" {
		parsed, err := time.Parse(time.RFC3339, dueDatetime)
		if err != nil {
			parsed, err = time.Parse(time.RFC3339Nano, dueDatetime)
			if err != nil {
				return nil, fmt.Errorf("invalid due_datetime: must be RFC3339")
			}
		}
		dtStr := dueDatetime
		str := dueString
		if str == "" {
			str = parsed.Format("Jan 2 15:04")
		}
		return &Due{
			String:      str,
			Date:        parsed.Format("2006-01-02"),
			IsRecurring: isRecurringDueString(dueString),
			Datetime:    &dtStr,
			Lang:        lang,
		}, nil
	}

	if dueDate != "" {
		if _, err := time.Parse("2006-01-02", dueDate); err != nil {
			return nil, fmt.Errorf("invalid due_date: must be YYYY-MM-DD")
		}
		str := dueString
		if str == "" {
			str = dueDate
		}
		return &Due{
			String:      str,
			Date:        dueDate,
			IsRecurring: isRecurringDueString(dueString),
			Lang:        lang,
		}, nil
	}

	if dueString != "" {
		now := time.Now().UTC()
		dateStr := now.Format("2006-01-02")
		var dtPtr *string

		switch {
		case lower == "today":
			dateStr = now.Format("2006-01-02")
		case lower == "tomorrow" || strings.HasPrefix(lower, "tomorrow "):
			dateStr = now.AddDate(0, 0, 1).Format("2006-01-02")
		case lower == "yesterday":
			dateStr = now.AddDate(0, 0, -1).Format("2006-01-02")
		case lower == "next week":
			dateStr = now.AddDate(0, 0, 7).Format("2006-01-02")
		default:
			if tDate, err := time.Parse("2006-01-02", dueString); err == nil {
				dateStr = tDate.Format("2006-01-02")
			} else if tDT, err := time.Parse(time.RFC3339, dueString); err == nil {
				dateStr = tDT.Format("2006-01-02")
				dt := dueString
				dtPtr = &dt
			}
		}

		return &Due{
			String:      dueString,
			Date:        dateStr,
			IsRecurring: isRecurringDueString(dueString),
			Datetime:    dtPtr,
			Lang:        lang,
		}, nil
	}

	return nil, nil
}

func isRecurringDueString(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(lower, "every ") ||
		lower == "daily" ||
		lower == "weekly" ||
		lower == "monthly" ||
		lower == "yearly" ||
		lower == "ev day"
}

func matchesTaskFilter(task Task, expr string, projects map[string]Project) bool {
	// Support OR ('|') of AND ('&') filter clauses.
	orClauses := strings.Split(expr, "|")
	for _, orClause := range orClauses {
		andClauses := strings.Split(orClause, "&")
		allMatch := true
		for _, rawTerm := range andClauses {
			term := strings.TrimSpace(rawTerm)
			if term == "" {
				continue
			}
			negate := false
			if strings.HasPrefix(term, "!") {
				negate = true
				term = strings.TrimSpace(strings.TrimPrefix(term, "!"))
			}
			matched := evalFilterTerm(task, term, projects)
			if negate {
				matched = !matched
			}
			if !matched {
				allMatch = false
				break
			}
		}
		if allMatch {
			return true
		}
	}
	return false
}

func evalFilterTerm(task Task, term string, projects map[string]Project) bool {
	lower := strings.ToLower(term)
	today := time.Now().UTC().Format("2006-01-02")

	switch lower {
	case "p1":
		// In Todoist UI/filters, p1 is the highest priority (API priority 4).
		return task.Priority == 4
	case "p2":
		return task.Priority == 3
	case "p3":
		return task.Priority == 2
	case "p4":
		return task.Priority == 1
	case "today":
		return task.Due != nil && task.Due.Date == today
	case "overdue":
		return task.Due != nil && task.Due.Date != "" && task.Due.Date < today
	case "no date":
		return task.Due == nil
	}

	if strings.HasPrefix(term, "@") {
		want := strings.TrimPrefix(term, "@")
		return hasLabel(task.Labels, want)
	}
	if strings.HasPrefix(term, "#") {
		want := strings.TrimPrefix(term, "#")
		if proj, ok := projects[task.ProjectID]; ok {
			return strings.EqualFold(proj.Name, want)
		}
		return false
	}
	if strings.HasPrefix(lower, "search:") {
		needle := strings.ToLower(strings.TrimSpace(term[len("search:"):]))
		return strings.Contains(strings.ToLower(task.Content), needle) ||
			strings.Contains(strings.ToLower(task.Description), needle)
	}
	return strings.Contains(strings.ToLower(task.Content), lower) ||
		strings.Contains(strings.ToLower(task.Description), lower)
}

// --- Response Capture for Idempotency ---

type responseCapture struct {
	headers http.Header
	status  int
	buf     bytes.Buffer
}

func newResponseCapture() *responseCapture {
	return &responseCapture{
		headers: make(http.Header),
		status:  http.StatusOK,
	}
}

func (c *responseCapture) Header() http.Header {
	return c.headers
}

func (c *responseCapture) WriteHeader(code int) {
	c.status = code
}

func (c *responseCapture) Write(b []byte) (int, error) {
	return c.buf.Write(b)
}

func (c *responseCapture) writeTo(w http.ResponseWriter, reqID string) {
	for k, vals := range c.headers {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	if reqID != "" {
		w.Header().Set("X-Request-Id", reqID)
	}
	w.WriteHeader(c.status)
	if c.buf.Len() > 0 {
		_, _ = w.Write(c.buf.Bytes())
	}
}

package gitlab

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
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
	// DefaultPAT is the built-in GitLab Personal Access Token accepted by the twin.
	DefaultPAT = "glpat-simverse-gitlab-token"
	// DefaultOAuthClientID is the built-in OAuth 2.0 application client_id.
	DefaultOAuthClientID = "simverse-gitlab-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 application client_secret.
	DefaultOAuthClientSecret = "simverse-gitlab-secret"

	// DefaultUserID is the built-in administrator user ID.
	DefaultUserID = 1
	// DefaultUsername is the built-in administrator username.
	DefaultUsername = "root"
	// DefaultUserName is the built-in administrator display name.
	DefaultUserName = "Administrator"

	kindMeta     = "meta"
	kindUser     = "user"
	kindPAT      = "pat"
	kindProject  = "project"
	kindIssue    = "issue"
	kindMR       = "mr"
	kindNote     = "note"
	kindPipeline = "pipeline"
	kindJob      = "job"
	kindHook     = "hook"
)

// Twin implements the GitLab REST API v4 and OAuth 2.0 SaaS twin (gitlab.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

func defaultCredentials(tld string) []saasutil.Credential {
	email := "admin@gitlab." + tld
	return []saasutil.Credential{
		{
			ID:     "default-gitlab-pat",
			Kind:   saasutil.AuthKindPrivateToken,
			Token:  DefaultPAT,
			Owner:  DefaultUsername,
			Email:  email,
			Scopes: []string{"api", "read_user", "read_repository", "write_repository"},
			Metadata: map[string]string{
				"user_id": strconv.Itoa(DefaultUserID),
				"pat_id":  "1",
			},
		},
		{
			ID:           "default-gitlab-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        DefaultUsername,
			Email:        email,
			Metadata: map[string]string{
				"user_id": strconv.Itoa(DefaultUserID),
			},
		},
	}
}

// New creates a new GitLab SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	if strings.TrimSpace(tld) == "" {
		tld = "simverse"
	}
	repo := st.NewRepository("gitlab")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials(tld)),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin name.
func (t *Twin) Name() string { return "gitlab" }

// Hostnames returns the virtual hostnames routed to the GitLab twin.
func (t *Twin) Hostnames() []string {
	return []string{"gitlab." + t.tld}
}

// Handler returns the HTTP handler for the GitLab twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset wipes all persisted GitLab records so the twin returns to its clean default state.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

func (t *Twin) baseURL() string {
	return "https://gitlab." + t.tld
}

// ensureBootstrapped populates the built-in administrator user and default PAT record once
// after initialization or Reset(). Must be called with t.mu held.
func (t *Twin) ensureBootstrapped(ctx context.Context) error {
	var flag struct {
		Bootstrapped bool `json:"bootstrapped"`
	}
	if err := t.repo.Get(ctx, kindMeta, "bootstrapped", &flag); err == nil && flag.Bootstrapped {
		return nil
	}
	now := store.NowUTC()
	defaultUser := User{
		ID:               DefaultUserID,
		Username:         DefaultUsername,
		Name:             DefaultUserName,
		Email:            "admin@gitlab." + t.tld,
		State:            "active",
		WebURL:           t.baseURL() + "/" + DefaultUsername,
		IsAdmin:          true,
		CanCreateGroup:   true,
		CanCreateProject: true,
		CreatedAt:        now,
	}
	if err := t.repo.Put(ctx, kindUser, strconv.Itoa(defaultUser.ID), defaultUser); err != nil {
		return err
	}
	defaultPAT := PersonalAccessToken{
		ID:          1,
		Name:        "simverse-default-pat",
		Description: "Built-in Simverse default Personal Access Token",
		Revoked:     false,
		CreatedAt:   now,
		Scopes:      []string{"api", "read_user", "read_repository", "write_repository"},
		UserID:      DefaultUserID,
		Active:      true,
		Token:       DefaultPAT,
	}
	if err := t.repo.Put(ctx, kindPAT, strconv.Itoa(defaultPAT.ID), defaultPAT); err != nil {
		return err
	}
	c := counters{
		NextUserID:     2,
		NextPATID:      2,
		NextProjectID:  1,
		NextIssueID:    1,
		NextMRID:       1,
		NextNoteID:     1,
		NextPipelineID: 1,
		NextJobID:      1,
		NextHookID:     1,
	}
	if err := t.repo.Put(ctx, kindMeta, "counters", c); err != nil {
		return err
	}
	flag.Bootstrapped = true
	return t.repo.Put(ctx, kindMeta, "bootstrapped", flag)
}

func (t *Twin) loadCounters(ctx context.Context) counters {
	var c counters
	if err := t.repo.Get(ctx, kindMeta, "counters", &c); err != nil {
		c = counters{
			NextUserID:     2,
			NextPATID:      2,
			NextProjectID:  1,
			NextIssueID:    1,
			NextMRID:       1,
			NextNoteID:     1,
			NextPipelineID: 1,
			NextJobID:      1,
			NextHookID:     1,
		}
	}
	if c.NextUserID < 1 {
		c.NextUserID = 1
	}
	if c.NextPATID < 1 {
		c.NextPATID = 1
	}
	if c.NextProjectID < 1 {
		c.NextProjectID = 1
	}
	if c.NextIssueID < 1 {
		c.NextIssueID = 1
	}
	if c.NextMRID < 1 {
		c.NextMRID = 1
	}
	if c.NextNoteID < 1 {
		c.NextNoteID = 1
	}
	if c.NextPipelineID < 1 {
		c.NextPipelineID = 1
	}
	if c.NextJobID < 1 {
		c.NextJobID = 1
	}
	if c.NextHookID < 1 {
		c.NextHookID = 1
	}
	return c
}

func (t *Twin) saveCounters(ctx context.Context, c counters) error {
	return t.repo.Put(ctx, kindMeta, "counters", c)
}

func (t *Twin) allocUserID(ctx context.Context) int {
	c := t.loadCounters(ctx)
	id := c.NextUserID
	c.NextUserID++
	_ = t.saveCounters(ctx, c)
	return id
}

func (t *Twin) allocPATID(ctx context.Context) int {
	c := t.loadCounters(ctx)
	id := c.NextPATID
	c.NextPATID++
	_ = t.saveCounters(ctx, c)
	return id
}

func (t *Twin) allocProjectID(ctx context.Context) int {
	c := t.loadCounters(ctx)
	id := c.NextProjectID
	c.NextProjectID++
	_ = t.saveCounters(ctx, c)
	return id
}

func (t *Twin) allocIssueID(ctx context.Context) int {
	c := t.loadCounters(ctx)
	id := c.NextIssueID
	c.NextIssueID++
	_ = t.saveCounters(ctx, c)
	return id
}

func (t *Twin) allocMRID(ctx context.Context) int {
	c := t.loadCounters(ctx)
	id := c.NextMRID
	c.NextMRID++
	_ = t.saveCounters(ctx, c)
	return id
}

func (t *Twin) allocNoteID(ctx context.Context) int {
	c := t.loadCounters(ctx)
	id := c.NextNoteID
	c.NextNoteID++
	_ = t.saveCounters(ctx, c)
	return id
}

func (t *Twin) allocPipelineID(ctx context.Context) int {
	c := t.loadCounters(ctx)
	id := c.NextPipelineID
	c.NextPipelineID++
	_ = t.saveCounters(ctx, c)
	return id
}

func (t *Twin) allocJobID(ctx context.Context) int {
	c := t.loadCounters(ctx)
	id := c.NextJobID
	c.NextJobID++
	_ = t.saveCounters(ctx, c)
	return id
}

func (t *Twin) allocHookID(ctx context.Context) int {
	c := t.loadCounters(ctx)
	id := c.NextHookID
	c.NextHookID++
	_ = t.saveCounters(ctx, c)
	return id
}

func writeGitLabError(w http.ResponseWriter, status int, msg string) {
	saasutil.WriteJSON(w, status, map[string]any{"message": msg})
}

func writeUnauthorized(w http.ResponseWriter) {
	saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{"message": "401 Unauthorized"})
}

func writePaginatedJSON[T any](w http.ResponseWriter, r *http.Request, items []T) {
	total := len(items)
	perPage := saasutil.IntQuery(r, "per_page", 20, 100)
	if perPage <= 0 {
		perPage = 20
	}
	page := saasutil.IntQuery(r, "page", 1, 0)
	if page <= 0 {
		page = 1
	}
	totalPages := int(math.Ceil(float64(total) / float64(perPage)))
	if totalPages == 0 {
		totalPages = 1
	}
	offset := (page - 1) * perPage
	sliced, _ := saasutil.PaginateSlice(items, offset, perPage)

	w.Header().Set("X-Total", strconv.Itoa(total))
	w.Header().Set("X-Total-Pages", strconv.Itoa(totalPages))
	w.Header().Set("X-Per-Page", strconv.Itoa(perPage))
	w.Header().Set("X-Page", strconv.Itoa(page))
	if page < totalPages && offset+perPage < total {
		w.Header().Set("X-Next-Page", strconv.Itoa(page+1))
	} else {
		w.Header().Set("X-Next-Page", "")
	}
	if page > 1 {
		w.Header().Set("X-Prev-Page", strconv.Itoa(page-1))
	} else {
		w.Header().Set("X-Prev-Page", "")
	}
	saasutil.WriteJSON(w, http.StatusOK, sliced)
}

// authContext holds the verified credential and resolved GitLab user for an authenticated request.
type authContext struct {
	Cred  saasutil.Credential
	Token string
	Via   string // "private_token" or "bearer"
	User  User
}

// authenticate validates GitLab's documented auth headers:
//  1. PRIVATE-TOKEN: <glpat-...>
//  2. Authorization: Bearer <glpat_or_oauth_token>
func (t *Twin) authenticate(r *http.Request) (authContext, bool) {
	ctx := r.Context()

	privTok := strings.TrimSpace(r.Header.Get("PRIVATE-TOKEN"))
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))

	var (
		tok  string
		cred saasutil.Credential
		via  string
		ok   bool
	)

	switch {
	case privTok != "":
		// GitLab PRIVATE-TOKEN header accepts Personal/Project/Group Access Tokens (not OAuth2 access tokens).
		cred, ok = t.auth.ValidateToken(ctx, privTok,
			saasutil.AuthKindPrivateToken,
			saasutil.AuthKindBearer,
			saasutil.AuthKindToken,
			saasutil.AuthKindAPIKey,
		)
		tok = privTok
		via = "private_token"
	case authHeader != "":
		bearerTok, bearerOK := saasutil.ExtractBearer(r)
		if !bearerOK {
			return authContext{}, false
		}
		// Authorization: Bearer accepts BOTH OAuth 2.0 access tokens and PATs.
		cred, ok = t.auth.ValidateToken(ctx, bearerTok,
			saasutil.AuthKindOAuthAccess,
			saasutil.AuthKindPrivateToken,
			saasutil.AuthKindBearer,
			saasutil.AuthKindToken,
			saasutil.AuthKindAPIKey,
		)
		tok = bearerTok
		via = "bearer"
	default:
		return authContext{}, false
	}

	if !ok {
		return authContext{}, false
	}

	user := t.resolveUserForCred(ctx, cred)
	if strings.EqualFold(user.State, "blocked") {
		return authContext{}, false
	}
	return authContext{
		Cred:  cred,
		Token: tok,
		Via:   via,
		User:  user,
	}, true
}

func (t *Twin) resolveUserForCred(ctx context.Context, cred saasutil.Credential) User {
	if cred.Metadata != nil {
		if rawID := strings.TrimSpace(cred.Metadata["user_id"]); rawID != "" {
			if uid, err := strconv.Atoi(rawID); err == nil {
				if u, err := t.getUser(ctx, uid); err == nil {
					return u
				}
			}
		}
	}
	users, _ := t.listUsers(ctx)
	if cred.Owner != "" {
		for _, u := range users {
			if strings.EqualFold(u.Username, cred.Owner) || strings.EqualFold(u.Email, cred.Owner) {
				return u
			}
		}
	}
	if cred.Email != "" {
		for _, u := range users {
			if strings.EqualFold(u.Email, cred.Email) {
				return u
			}
		}
	}
	if u, err := t.getUser(ctx, DefaultUserID); err == nil {
		return u
	}
	if len(users) > 0 {
		return users[0]
	}
	return User{
		ID:       DefaultUserID,
		Username: DefaultUsername,
		Name:     DefaultUserName,
		Email:    "admin@gitlab." + t.tld,
		State:    "active",
		WebURL:   t.baseURL() + "/" + DefaultUsername,
		IsAdmin:  true,
	}
}

// serveHTTP dispatches OAuth 2.0 endpoints and authenticated GitLab REST API v4 routes.
func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	escapedPath := r.URL.EscapedPath()
	cleanPath := strings.Trim(escapedPath, "/")

	// OAuth 2.0 endpoints (unauthenticated by Bearer/PAT; use client credentials or token param).
	switch cleanPath {
	case "oauth/token":
		t.handleOAuthToken(w, r)
		return
	case "oauth/revoke":
		t.handleOAuthRevoke(w, r)
		return
	}

	if !strings.HasPrefix(cleanPath, "api/v4") {
		writeGitLabError(w, http.StatusNotFound, "404 Not Found")
		return
	}

	t.mu.Lock()
	_ = t.ensureBootstrapped(r.Context())
	authCtx, ok := t.authenticate(r)
	t.mu.Unlock()
	if !ok {
		writeUnauthorized(w)
		return
	}

	rel := strings.TrimPrefix(cleanPath, "api/v4")
	rel = strings.Trim(rel, "/")
	if rel == "" {
		writeGitLabError(w, http.StatusNotFound, "404 Not Found")
		return
	}

	rawSegs := strings.Split(rel, "/")
	segs := make([]string, len(rawSegs))
	for i, s := range rawSegs {
		decoded, err := url.PathUnescape(s)
		if err != nil {
			segs[i] = s
		} else {
			segs[i] = decoded
		}
	}

	switch segs[0] {
	case "user":
		if len(segs) == 1 {
			t.handleCurrentUser(w, r, authCtx)
			return
		}
	case "users":
		t.routeUsers(w, r, authCtx, segs[1:])
		return
	case "personal_access_tokens":
		t.routePATs(w, r, authCtx, segs[1:])
		return
	case "projects":
		t.routeProjects(w, r, authCtx, segs[1:])
		return
	}

	writeGitLabError(w, http.StatusNotFound, "404 Not Found")
}

func (t *Twin) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()
	_ = t.ensureBootstrapped(r.Context())
	t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
		TokenPrefix:   "glat-",
		RefreshPrefix: "glrt-",
		DefaultScope:  "api",
		ExpiresIn:     7200,
		AllowedGrants: []string{"client_credentials", "authorization_code", "refresh_token"},
		ExtraFields: func(_ map[string]any, _, _ string) map[string]any {
			return map[string]any{
				"created_at": time.Now().UTC().Unix(),
			}
		},
	})
}

func (t *Twin) handleOAuthRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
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

	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()
	_ = t.ensureBootstrapped(ctx)

	// If client_id is supplied, verify it matches a valid OAuth client.
	if clientID != "" {
		creds, _ := t.auth.ListEffective(ctx)
		var matched *saasutil.Credential
		for i := range creds {
			c := &creds[i]
			if c.Kind == saasutil.AuthKindOAuthClient && c.ClientID == clientID && (c.ClientSecret == "" || c.ClientSecret == clientSecret) {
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
	}

	tok := saasutil.StringParam(params, "token")
	if tok == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "token is required",
		})
		return
	}

	_, _ = t.auth.RevokeByToken(ctx, tok)

	// Also mark any matching PAT record as revoked so PAT state stays consistent.
	pats, _ := t.listPATs(ctx)
	for _, pat := range pats {
		if pat.Token == tok {
			pat.Revoked = true
			pat.Active = false
			_ = t.repo.Put(ctx, kindPAT, strconv.Itoa(pat.ID), pat)
		}
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{})
}

// Seed populates GitLab credentials, users, PATs, projects, issues, merge requests,
// notes, pipelines, jobs, and project webhooks from a scenario configuration map.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if err := t.ensureBootstrapped(ctx); err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}

	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindPrivateToken); err != nil {
		return fmt.Errorf("seed gitlab auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("marshal gitlab seed: %w", err)
	}

	type userSeed struct {
		ID           int    `json:"id"`
		Username     string `json:"username"`
		Name         string `json:"name"`
		Email        string `json:"email"`
		State        string `json:"state"`
		IsAdmin      bool   `json:"is_admin"`
		Admin        bool   `json:"admin"`
		Bio          string `json:"bio"`
		Organization string `json:"organization"`
	}
	type patSeed struct {
		ID          int             `json:"id"`
		Name        string          `json:"name"`
		Description string          `json:"description"`
		UserID      int             `json:"user_id"`
		Username    string          `json:"username"`
		Token       string          `json:"token"`
		Scopes      FlexibleStrings `json:"scopes"`
		ExpiresAt   string          `json:"expires_at"`
		Revoked     bool            `json:"revoked"`
	}
	type projectSeed struct {
		ID                int             `json:"id"`
		Name              string          `json:"name"`
		Path              string          `json:"path"`
		Namespace         string          `json:"namespace"`
		PathWithNamespace string          `json:"path_with_namespace"`
		Description       string          `json:"description"`
		Visibility        string          `json:"visibility"`
		DefaultBranch     string          `json:"default_branch"`
		Topics            FlexibleStrings `json:"topics"`
		Archived          bool            `json:"archived"`
	}
	type noteSeed struct {
		ID           int    `json:"id"`
		ProjectID    int    `json:"project_id"`
		Project      string `json:"project"`
		NoteableType string `json:"noteable_type"`
		NoteableIID  int    `json:"noteable_iid"`
		Body         string `json:"body"`
		AuthorID     int    `json:"author_id"`
		Author       string `json:"author"`
		Confidential bool   `json:"confidential"`
	}
	type issueSeed struct {
		ID           int             `json:"id"`
		IID          int             `json:"iid"`
		ProjectID    int             `json:"project_id"`
		Project      string          `json:"project"`
		Title        string          `json:"title"`
		Description  string          `json:"description"`
		State        string          `json:"state"`
		Labels       FlexibleStrings `json:"labels"`
		AuthorID     int             `json:"author_id"`
		Author       string          `json:"author"`
		AssigneeIDs  []int           `json:"assignee_ids"`
		Confidential bool            `json:"confidential"`
		DueDate      string          `json:"due_date"`
		Weight       *int            `json:"weight"`
		Notes        []noteSeed      `json:"notes"`
	}
	type mrSeed struct {
		ID           int             `json:"id"`
		IID          int             `json:"iid"`
		ProjectID    int             `json:"project_id"`
		Project      string          `json:"project"`
		Title        string          `json:"title"`
		Description  string          `json:"description"`
		State        string          `json:"state"`
		SourceBranch string          `json:"source_branch"`
		TargetBranch string          `json:"target_branch"`
		Labels       FlexibleStrings `json:"labels"`
		AuthorID     int             `json:"author_id"`
		Author       string          `json:"author"`
		AssigneeIDs  []int           `json:"assignee_ids"`
		Draft        bool            `json:"draft"`
		Squash       bool            `json:"squash"`
		ApprovedBy   []string        `json:"approved_by"`
		Notes        []noteSeed      `json:"notes"`
	}
	type jobSeed struct {
		ID           int    `json:"id"`
		PipelineID   int    `json:"pipeline_id"`
		ProjectID    int    `json:"project_id"`
		Project      string `json:"project"`
		Name         string `json:"name"`
		Stage        string `json:"stage"`
		Status       string `json:"status"`
		Ref          string `json:"ref"`
		AllowFailure bool   `json:"allow_failure"`
	}
	type pipelineSeed struct {
		ID        int                `json:"id"`
		IID       int                `json:"iid"`
		ProjectID int                `json:"project_id"`
		Project   string             `json:"project"`
		Ref       string             `json:"ref"`
		SHA       string             `json:"sha"`
		Status    string             `json:"status"`
		Source    string             `json:"source"`
		Variables []PipelineVariable `json:"variables"`
		Jobs      []jobSeed          `json:"jobs"`
	}
	type hookSeed struct {
		ID                       int    `json:"id"`
		ProjectID                int    `json:"project_id"`
		Project                  string `json:"project"`
		URL                      string `json:"url"`
		Name                     string `json:"name"`
		Description              string `json:"description"`
		Token                    string `json:"token"`
		PushEvents               *bool  `json:"push_events"`
		IssuesEvents             bool   `json:"issues_events"`
		ConfidentialIssuesEvents bool   `json:"confidential_issues_events"`
		MergeRequestsEvents      bool   `json:"merge_requests_events"`
		TagPushEvents            bool   `json:"tag_push_events"`
		NoteEvents               bool   `json:"note_events"`
		JobEvents                bool   `json:"job_events"`
		PipelineEvents           bool   `json:"pipeline_events"`
		EnableSSLVerification    *bool  `json:"enable_ssl_verification"`
	}

	var payload struct {
		Users                []userSeed     `json:"users"`
		PersonalAccessTokens []patSeed      `json:"personal_access_tokens"`
		Projects             []projectSeed  `json:"projects"`
		Issues               []issueSeed    `json:"issues"`
		MergeRequests        []mrSeed       `json:"merge_requests"`
		Notes                []noteSeed     `json:"notes"`
		Pipelines            []pipelineSeed `json:"pipelines"`
		Jobs                 []jobSeed      `json:"jobs"`
		Hooks                []hookSeed     `json:"hooks"`
		Webhooks             []hookSeed     `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("decode gitlab seed: %w", err)
	}

	now := store.NowUTC()
	c := t.loadCounters(ctx)

	// 1. Users
	for _, us := range payload.Users {
		id := us.ID
		if id <= 0 {
			id = c.NextUserID
			c.NextUserID++
		} else if id >= c.NextUserID {
			c.NextUserID = id + 1
		}
		state := strings.TrimSpace(us.State)
		if state == "" {
			state = "active"
		}
		name := strings.TrimSpace(us.Name)
		if name == "" {
			name = us.Username
		}
		email := strings.TrimSpace(us.Email)
		if email == "" {
			email = us.Username + "@gitlab." + t.tld
		}
		u := User{
			ID:               id,
			Username:         us.Username,
			Name:             name,
			Email:            email,
			State:            state,
			WebURL:           t.baseURL() + "/" + us.Username,
			IsAdmin:          us.IsAdmin || us.Admin,
			CanCreateGroup:   true,
			CanCreateProject: true,
			Bio:              us.Bio,
			Organization:     us.Organization,
			CreatedAt:        now,
		}
		if err := t.repo.Put(ctx, kindUser, strconv.Itoa(u.ID), u); err != nil {
			return err
		}
	}

	// 2. Personal Access Tokens
	for _, ps := range payload.PersonalAccessTokens {
		id := ps.ID
		if id <= 0 {
			id = c.NextPATID
			c.NextPATID++
		} else if id >= c.NextPATID {
			c.NextPATID = id + 1
		}
		userID := ps.UserID
		if userID <= 0 && ps.Username != "" {
			if u, ok := t.findUserByUsername(ctx, ps.Username); ok {
				userID = u.ID
			}
		}
		if userID <= 0 {
			userID = DefaultUserID
		}
		tok := strings.TrimSpace(ps.Token)
		if tok == "" {
			tok = saasutil.RandomID("glpat-", 12)
		}
		scopes := []string(ps.Scopes)
		if len(scopes) == 0 {
			scopes = []string{"api"}
		}
		var expPtr *string
		var rfcExp string
		if s := strings.TrimSpace(ps.ExpiresAt); s != "" {
			expPtr = &s
			rfcExp = normalizeExpiryRFC3339(s)
		}
		pat := PersonalAccessToken{
			ID:          id,
			Name:        ps.Name,
			Description: ps.Description,
			Revoked:     ps.Revoked,
			CreatedAt:   now,
			Scopes:      scopes,
			UserID:      userID,
			Active:      !ps.Revoked,
			ExpiresAt:   expPtr,
			Token:       tok,
		}
		if err := t.repo.Put(ctx, kindPAT, strconv.Itoa(pat.ID), pat); err != nil {
			return err
		}
		owner := DefaultUsername
		email := ""
		if u, err := t.getUser(ctx, userID); err == nil {
			owner = u.Username
			email = u.Email
		}
		if err := t.auth.Put(ctx, saasutil.Credential{
			ID:        fmt.Sprintf("pat-%d", pat.ID),
			Kind:      saasutil.AuthKindPrivateToken,
			Token:     tok,
			Owner:     owner,
			Email:     email,
			Scopes:    scopes,
			ExpiresAt: rfcExp,
			Revoked:   ps.Revoked,
			Metadata: map[string]string{
				"user_id": strconv.Itoa(userID),
				"pat_id":  strconv.Itoa(pat.ID),
			},
		}); err != nil {
			return err
		}
	}

	// 3. Projects
	for _, prs := range payload.Projects {
		id := prs.ID
		if id <= 0 {
			id = c.NextProjectID
			c.NextProjectID++
		} else if id >= c.NextProjectID {
			c.NextProjectID = id + 1
		}
		proj := t.buildProject(id, prs.Name, prs.Path, prs.Namespace, prs.PathWithNamespace, prs.Description, prs.Visibility, prs.DefaultBranch, []string(prs.Topics), prs.Archived, DefaultUserID, now)
		if err := t.repo.Put(ctx, kindProject, strconv.Itoa(proj.ID), proj); err != nil {
			return err
		}
	}

	resolveSeedProject := func(projID int, projRef string) (Project, error) {
		if projID > 0 {
			return t.getProjectByID(ctx, projID)
		}
		if strings.TrimSpace(projRef) != "" {
			return t.resolveProject(ctx, projRef)
		}
		return Project{}, store.ErrNotFound
	}

	resolveSeedAuthor := func(authorID int, authorName string) UserBasic {
		if authorID > 0 {
			if u, err := t.getUser(ctx, authorID); err == nil {
				return u.Basic()
			}
		}
		if authorName != "" {
			if u, ok := t.findUserByUsername(ctx, authorName); ok {
				return u.Basic()
			}
		}
		if u, err := t.getUser(ctx, DefaultUserID); err == nil {
			return u.Basic()
		}
		return UserBasic{ID: DefaultUserID, Username: DefaultUsername, Name: DefaultUserName, State: "active"}
	}

	// 4. Issues (and nested notes)
	for _, is := range payload.Issues {
		proj, err := resolveSeedProject(is.ProjectID, is.Project)
		if err != nil {
			return fmt.Errorf("seed issue %q: project not found", is.Title)
		}
		id := is.ID
		if id <= 0 {
			id = c.NextIssueID
			c.NextIssueID++
		} else if id >= c.NextIssueID {
			c.NextIssueID = id + 1
		}
		iid := is.IID
		if iid <= 0 {
			if proj.NextIssueIID < 1 {
				proj.NextIssueIID = 1
			}
			iid = proj.NextIssueIID
			proj.NextIssueIID++
		} else if iid >= proj.NextIssueIID {
			proj.NextIssueIID = iid + 1
		}
		_ = t.repo.Put(ctx, kindProject, strconv.Itoa(proj.ID), proj)

		state := strings.TrimSpace(is.State)
		if state == "" {
			state = "opened"
		}
		var closedAt *string
		if state == "closed" {
			ts := now
			closedAt = &ts
		}
		var dueDate *string
		if s := strings.TrimSpace(is.DueDate); s != "" {
			dueDate = &s
		}
		assignees := t.resolveUsersBasic(ctx, is.AssigneeIDs)
		var firstAssignee *UserBasic
		if len(assignees) > 0 {
			cp := assignees[0]
			firstAssignee = &cp
		}
		labels := []string(is.Labels)
		if labels == nil {
			labels = []string{}
		}
		issue := Issue{
			ID:           id,
			IID:          iid,
			ProjectID:    proj.ID,
			Title:        is.Title,
			Description:  is.Description,
			State:        state,
			Labels:       labels,
			Author:       resolveSeedAuthor(is.AuthorID, is.Author),
			Assignees:    assignees,
			Assignee:     firstAssignee,
			Confidential: is.Confidential,
			DueDate:      dueDate,
			Weight:       is.Weight,
			WebURL:       fmt.Sprintf("%s/-/issues/%d", proj.WebURL, iid),
			CreatedAt:    now,
			UpdatedAt:    now,
			ClosedAt:     closedAt,
		}
		if err := t.repo.Put(ctx, kindIssue, strconv.Itoa(issue.ID), issue); err != nil {
			return err
		}
		for _, ns := range is.Notes {
			nid := ns.ID
			if nid <= 0 {
				nid = c.NextNoteID
				c.NextNoteID++
			} else if nid >= c.NextNoteID {
				c.NextNoteID = nid + 1
			}
			note := Note{
				ID:           nid,
				Body:         ns.Body,
				Author:       resolveSeedAuthor(ns.AuthorID, ns.Author),
				CreatedAt:    now,
				UpdatedAt:    now,
				NoteableID:   issue.ID,
				NoteableIID:  issue.IID,
				NoteableType: "Issue",
				ProjectID:    proj.ID,
				Confidential: ns.Confidential,
			}
			if err := t.repo.Put(ctx, kindNote, strconv.Itoa(note.ID), note); err != nil {
				return err
			}
		}
	}

	// 5. Merge Requests (and nested notes)
	for _, ms := range payload.MergeRequests {
		proj, err := resolveSeedProject(ms.ProjectID, ms.Project)
		if err != nil {
			return fmt.Errorf("seed merge request %q: project not found", ms.Title)
		}
		id := ms.ID
		if id <= 0 {
			id = c.NextMRID
			c.NextMRID++
		} else if id >= c.NextMRID {
			c.NextMRID = id + 1
		}
		iid := ms.IID
		if iid <= 0 {
			if proj.NextMRIID < 1 {
				proj.NextMRIID = 1
			}
			iid = proj.NextMRIID
			proj.NextMRIID++
		} else if iid >= proj.NextMRIID {
			proj.NextMRIID = iid + 1
		}
		_ = t.repo.Put(ctx, kindProject, strconv.Itoa(proj.ID), proj)

		state := strings.TrimSpace(ms.State)
		if state == "" {
			state = "opened"
		}
		targetBranch := strings.TrimSpace(ms.TargetBranch)
		if targetBranch == "" {
			targetBranch = proj.DefaultBranch
		}
		sourceBranch := strings.TrimSpace(ms.SourceBranch)
		if sourceBranch == "" {
			sourceBranch = fmt.Sprintf("feature/mr-%d", iid)
		}
		assignees := t.resolveUsersBasic(ctx, ms.AssigneeIDs)
		var firstAssignee *UserBasic
		if len(assignees) > 0 {
			cp := assignees[0]
			firstAssignee = &cp
		}
		approvals := make([]MRApproval, 0, len(ms.ApprovedBy))
		for _, uname := range ms.ApprovedBy {
			approvals = append(approvals, MRApproval{User: resolveSeedAuthor(0, uname)})
		}
		labels := []string(ms.Labels)
		if labels == nil {
			labels = []string{}
		}
		author := resolveSeedAuthor(ms.AuthorID, ms.Author)
		mr := MergeRequest{
			ID:                  id,
			IID:                 iid,
			ProjectID:           proj.ID,
			Title:               ms.Title,
			Description:         ms.Description,
			State:               state,
			SourceBranch:        sourceBranch,
			TargetBranch:        targetBranch,
			Author:              author,
			Assignee:            firstAssignee,
			Assignees:           assignees,
			Reviewers:           []UserBasic{},
			Labels:              labels,
			Draft:               ms.Draft || isDraftTitle(ms.Title),
			WorkInProgress:      ms.Draft || isDraftTitle(ms.Title),
			MergeStatus:         "can_be_merged",
			DetailedMergeStatus: "mergeable",
			SHA:                 saasutil.RandomID("", 20),
			Squash:              ms.Squash,
			Approved:            len(approvals) > 0,
			ApprovedBy:          approvals,
			WebURL:              fmt.Sprintf("%s/-/merge_requests/%d", proj.WebURL, iid),
			CreatedAt:           now,
			UpdatedAt:           now,
		}
		if state == "merged" {
			ts := now
			sha := saasutil.RandomID("", 20)
			mr.MergedAt = &ts
			mr.MergedBy = &author
			mr.MergeCommitSHA = &sha
			mr.DetailedMergeStatus = "not_open"
		} else if state == "closed" {
			ts := now
			mr.ClosedAt = &ts
			mr.ClosedBy = &author
			mr.DetailedMergeStatus = "not_open"
		} else if mr.Draft {
			mr.DetailedMergeStatus = "draft_status"
		}
		if err := t.repo.Put(ctx, kindMR, strconv.Itoa(mr.ID), mr); err != nil {
			return err
		}
		for _, ns := range ms.Notes {
			nid := ns.ID
			if nid <= 0 {
				nid = c.NextNoteID
				c.NextNoteID++
			} else if nid >= c.NextNoteID {
				c.NextNoteID = nid + 1
			}
			note := Note{
				ID:           nid,
				Body:         ns.Body,
				Author:       resolveSeedAuthor(ns.AuthorID, ns.Author),
				CreatedAt:    now,
				UpdatedAt:    now,
				NoteableID:   mr.ID,
				NoteableIID:  mr.IID,
				NoteableType: "MergeRequest",
				ProjectID:    proj.ID,
				Confidential: ns.Confidential,
			}
			if err := t.repo.Put(ctx, kindNote, strconv.Itoa(note.ID), note); err != nil {
				return err
			}
		}
	}

	// 6. Top-level Notes
	for _, ns := range payload.Notes {
		proj, err := resolveSeedProject(ns.ProjectID, ns.Project)
		if err != nil {
			continue
		}
		nid := ns.ID
		if nid <= 0 {
			nid = c.NextNoteID
			c.NextNoteID++
		} else if nid >= c.NextNoteID {
			c.NextNoteID = nid + 1
		}
		noteableType := ns.NoteableType
		if noteableType == "" {
			noteableType = "Issue"
		}
		noteableID := ns.NoteableIID
		if strings.EqualFold(noteableType, "Issue") {
			noteableType = "Issue"
			if iss, err := t.findIssueByIID(ctx, proj.ID, ns.NoteableIID); err == nil {
				noteableID = iss.ID
			}
		} else if strings.EqualFold(noteableType, "MergeRequest") {
			noteableType = "MergeRequest"
			if mr, err := t.findMRByIID(ctx, proj.ID, ns.NoteableIID); err == nil {
				noteableID = mr.ID
			}
		}
		note := Note{
			ID:           nid,
			Body:         ns.Body,
			Author:       resolveSeedAuthor(ns.AuthorID, ns.Author),
			CreatedAt:    now,
			UpdatedAt:    now,
			NoteableID:   noteableID,
			NoteableIID:  ns.NoteableIID,
			NoteableType: noteableType,
			ProjectID:    proj.ID,
			Confidential: ns.Confidential,
		}
		if err := t.repo.Put(ctx, kindNote, strconv.Itoa(note.ID), note); err != nil {
			return err
		}
	}

	// 7. Pipelines (and nested jobs)
	for _, pls := range payload.Pipelines {
		proj, err := resolveSeedProject(pls.ProjectID, pls.Project)
		if err != nil {
			return fmt.Errorf("seed pipeline: project not found")
		}
		id := pls.ID
		if id <= 0 {
			id = c.NextPipelineID
			c.NextPipelineID++
		} else if id >= c.NextPipelineID {
			c.NextPipelineID = id + 1
		}
		iid := pls.IID
		if iid <= 0 {
			if proj.NextPipelineIID < 1 {
				proj.NextPipelineIID = 1
			}
			iid = proj.NextPipelineIID
			proj.NextPipelineIID++
		} else if iid >= proj.NextPipelineIID {
			proj.NextPipelineIID = iid + 1
		}
		_ = t.repo.Put(ctx, kindProject, strconv.Itoa(proj.ID), proj)

		ref := strings.TrimSpace(pls.Ref)
		if ref == "" {
			ref = proj.DefaultBranch
		}
		sha := strings.TrimSpace(pls.SHA)
		if sha == "" {
			sha = saasutil.RandomID("", 20)
		}
		status := strings.TrimSpace(pls.Status)
		if status == "" {
			status = "success"
		}
		source := strings.TrimSpace(pls.Source)
		if source == "" {
			source = "push"
		}
		author := resolveSeedAuthor(DefaultUserID, "")
		started := now
		var finished *string
		if isTerminalPipelineStatus(status) {
			ts := now
			finished = &ts
		}
		pl := Pipeline{
			ID:         id,
			IID:        iid,
			ProjectID:  proj.ID,
			SHA:        sha,
			Ref:        ref,
			Status:     status,
			Source:     source,
			Variables:  pls.Variables,
			User:       &author,
			WebURL:     fmt.Sprintf("%s/-/pipelines/%d", proj.WebURL, id),
			CreatedAt:  now,
			UpdatedAt:  now,
			StartedAt:  &started,
			FinishedAt: finished,
		}
		if err := t.repo.Put(ctx, kindPipeline, strconv.Itoa(pl.ID), pl); err != nil {
			return err
		}
		for _, js := range pls.Jobs {
			jid := js.ID
			if jid <= 0 {
				jid = c.NextJobID
				c.NextJobID++
			} else if jid >= c.NextJobID {
				c.NextJobID = jid + 1
			}
			jobStatus := strings.TrimSpace(js.Status)
			if jobStatus == "" {
				jobStatus = pl.Status
			}
			stage := strings.TrimSpace(js.Stage)
			if stage == "" {
				stage = "test"
			}
			jRef := strings.TrimSpace(js.Ref)
			if jRef == "" {
				jRef = pl.Ref
			}
			job := makeJob(jid, proj, pl, js.Name, stage, jobStatus, jRef, js.AllowFailure, &author, now)
			if err := t.repo.Put(ctx, kindJob, strconv.Itoa(job.ID), job); err != nil {
				return err
			}
		}
	}

	// 8. Top-level Jobs
	for _, js := range payload.Jobs {
		pl, err := t.getPipeline(ctx, js.PipelineID)
		if err != nil {
			continue
		}
		proj, err := t.getProjectByID(ctx, pl.ProjectID)
		if err != nil {
			continue
		}
		jid := js.ID
		if jid <= 0 {
			jid = c.NextJobID
			c.NextJobID++
		} else if jid >= c.NextJobID {
			c.NextJobID = jid + 1
		}
		jobStatus := strings.TrimSpace(js.Status)
		if jobStatus == "" {
			jobStatus = pl.Status
		}
		stage := strings.TrimSpace(js.Stage)
		if stage == "" {
			stage = "test"
		}
		jRef := strings.TrimSpace(js.Ref)
		if jRef == "" {
			jRef = pl.Ref
		}
		author := resolveSeedAuthor(DefaultUserID, "")
		job := makeJob(jid, proj, pl, js.Name, stage, jobStatus, jRef, js.AllowFailure, &author, now)
		if err := t.repo.Put(ctx, kindJob, strconv.Itoa(job.ID), job); err != nil {
			return err
		}
	}

	// 9. Project Webhooks (supports both "hooks" and "webhooks" seed keys)
	allHooks := append(payload.Hooks, payload.Webhooks...)
	for _, hs := range allHooks {
		proj, err := resolveSeedProject(hs.ProjectID, hs.Project)
		if err != nil {
			return fmt.Errorf("seed hook %q: project not found", hs.URL)
		}
		hid := hs.ID
		if hid <= 0 {
			hid = c.NextHookID
			c.NextHookID++
		} else if hid >= c.NextHookID {
			c.NextHookID = hid + 1
		}
		pushEvents := true
		if hs.PushEvents != nil {
			pushEvents = *hs.PushEvents
		}
		sslVerify := true
		if hs.EnableSSLVerification != nil {
			sslVerify = *hs.EnableSSLVerification
		}
		hook := ProjectHook{
			ID:                       hid,
			ProjectID:                proj.ID,
			URL:                      hs.URL,
			Name:                     hs.Name,
			Description:              hs.Description,
			PushEvents:               pushEvents,
			IssuesEvents:             hs.IssuesEvents,
			ConfidentialIssuesEvents: hs.ConfidentialIssuesEvents,
			MergeRequestsEvents:      hs.MergeRequestsEvents,
			TagPushEvents:            hs.TagPushEvents,
			NoteEvents:               hs.NoteEvents,
			JobEvents:                hs.JobEvents,
			PipelineEvents:           hs.PipelineEvents,
			EnableSSLVerification:    sslVerify,
			Token:                    hs.Token,
			CreatedAt:                now,
		}
		if err := t.repo.Put(ctx, kindHook, strconv.Itoa(hook.ID), hook); err != nil {
			return err
		}
	}

	return t.saveCounters(ctx, c)
}

func normalizeExpiryRFC3339(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if _, err := time.Parse(time.RFC3339, raw); err == nil {
		return raw
	}
	if d, err := time.Parse("2006-01-02", raw); err == nil {
		return d.Add(24*time.Hour - time.Second).UTC().Format(time.RFC3339)
	}
	return ""
}

func isDraftTitle(title string) bool {
	lower := strings.ToLower(strings.TrimSpace(title))
	return strings.HasPrefix(lower, "draft:") || strings.HasPrefix(lower, "wip:")
}

func isTerminalPipelineStatus(status string) bool {
	switch status {
	case "success", "failed", "canceled", "skipped":
		return true
	default:
		return false
	}
}

func parseBoolQuery(r *http.Request, key string) (bool, bool) {
	v := strings.TrimSpace(r.URL.Query().Get(key))
	if v == "" {
		return false, false
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, false
	}
	return b, true
}

func isNotFound(err error) bool {
	return errors.Is(err, store.ErrNotFound)
}

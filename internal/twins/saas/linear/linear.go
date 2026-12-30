package linear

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

var _ core.SaaSTwin = (*Twin)(nil)

const (
	DefaultAPIKey            = "lin_api_simverse_linear_key"
	DefaultOAuthClientID     = "simverse-linear-client"
	DefaultOAuthClientSecret = "simverse-linear-secret"
)

// Twin implements the Linear SaaS twin (linear.<tld>, api.linear.<tld>).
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
			ID:    "default-linear-api-key",
			Kind:  saasutil.AuthKindAPIKey,
			Token: DefaultAPIKey,
			Owner: "Simverse Admin",
			Email: "admin@simverse.local",
		},
		{
			ID:           "default-linear-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        "Simverse Linear App",
			Email:        "admin@simverse.local",
			Scopes:       []string{"read", "write", "issues:create", "comments:create"},
		},
	}
}

// New creates a new Linear SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("linear")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

func (t *Twin) Name() string { return "linear" }

func (t *Twin) Hostnames() []string {
	return []string{
		"linear." + t.tld,
		"api.linear." + t.tld,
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

// Seed populates credentials and domain records for the Linear twin.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindAPIKey); err != nil {
		return fmt.Errorf("seed linear auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedTeam struct {
		Team
		States []WorkflowState `json:"states"`
	}
	type seedIssue struct {
		Issue
		TeamKey   string   `json:"teamKey"`
		StateName string   `json:"stateName"`
		Labels    []string `json:"labels"`
	}
	type seedWebhook struct {
		ID             string   `json:"id"`
		Label          string   `json:"label"`
		URL            string   `json:"url"`
		Enabled        *bool    `json:"enabled"`
		Secret         string   `json:"secret"`
		TeamID         string   `json:"teamId"`
		AllPublicTeams bool     `json:"allPublicTeams"`
		ResourceTypes  []string `json:"resourceTypes"`
		CreatorID      string   `json:"creatorId"`
		CreatedAt      string   `json:"createdAt"`
	}
	var seed struct {
		Organization   *Organization   `json:"organization"`
		Users          []User          `json:"users"`
		Teams          []seedTeam      `json:"teams"`
		WorkflowStates []WorkflowState `json:"workflowStates"`
		Labels         []IssueLabel    `json:"labels"`
		Projects       []Project       `json:"projects"`
		Cycles         []Cycle         `json:"cycles"`
		Issues         []seedIssue     `json:"issues"`
		Comments       []Comment       `json:"comments"`
		Webhooks       []seedWebhook   `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode linear seed: %w", err)
	}

	now := store.NowUTC()

	// Organization
	orgKey := defaultOrgKey
	if seed.Organization != nil {
		org := *seed.Organization
		if org.ID == "" {
			org.ID = defaultOrgID
		}
		if org.Name == "" {
			org.Name = defaultOrgName
		}
		if org.URLKey == "" {
			org.URLKey = slugify(org.Name)
		}
		if org.CreatedAt == "" {
			org.CreatedAt = now
		}
		if org.UpdatedAt == "" {
			org.UpdatedAt = org.CreatedAt
		}
		orgKey = org.URLKey
		if err := t.repo.Put(ctx, "organization", "default", org); err != nil {
			return err
		}
	} else {
		var existingOrg Organization
		if err := t.repo.Get(ctx, "organization", "default", &existingOrg); err == nil && existingOrg.URLKey != "" {
			orgKey = existingOrg.URLKey
		}
	}

	// Users
	for _, u := range seed.Users {
		if u.ID == "" {
			u.ID = store.NewUUIDv7()
		}
		if u.DisplayName == "" {
			u.DisplayName = slugify(u.Name)
		}
		if u.CreatedAt == "" {
			u.CreatedAt = now
		}
		if u.UpdatedAt == "" {
			u.UpdatedAt = u.CreatedAt
		}
		if u.URL == "" {
			u.URL = userURL(t.tld, orgKey, u.DisplayName)
		}
		if !u.Active && !u.Guest {
			u.Active = true
		}
		if err := t.repo.Put(ctx, "user", u.ID, u); err != nil {
			return err
		}
	}

	// Teams and inline states
	seededStatesByTeam := make(map[string]bool)
	teamsByKey := make(map[string]Team)
	teamsByID := make(map[string]Team)
	for _, st := range seed.Teams {
		tm := st.Team
		if tm.ID == "" {
			tm.ID = store.NewUUIDv7()
		}
		if tm.Key == "" {
			tm.Key = strings.ToUpper(slugify(tm.Name))
			if len(tm.Key) > 5 {
				tm.Key = tm.Key[:5]
			}
			if tm.Key == "" {
				tm.Key = "ENG"
			}
		} else {
			tm.Key = strings.ToUpper(tm.Key)
		}
		if tm.CreatedAt == "" {
			tm.CreatedAt = now
		}
		if tm.UpdatedAt == "" {
			tm.UpdatedAt = tm.CreatedAt
		}
		if err := t.repo.Put(ctx, "team", tm.ID, tm); err != nil {
			return err
		}
		teamsByID[tm.ID] = tm
		teamsByKey[strings.ToUpper(tm.Key)] = tm

		for idx, ws := range st.States {
			if ws.ID == "" {
				ws.ID = store.NewUUIDv7()
			}
			ws.TeamID = tm.ID
			if ws.Color == "" {
				ws.Color = "#5e6ad2"
			}
			if ws.Position == 0 && idx > 0 {
				ws.Position = float64(idx)
			}
			if ws.CreatedAt == "" {
				ws.CreatedAt = now
			}
			if ws.UpdatedAt == "" {
				ws.UpdatedAt = ws.CreatedAt
			}
			seededStatesByTeam[tm.ID] = true
			if err := t.repo.Put(ctx, "workflow_state", ws.ID, ws); err != nil {
				return err
			}
		}
	}

	for _, ws := range seed.WorkflowStates {
		if ws.ID == "" {
			ws.ID = store.NewUUIDv7()
		}
		if ws.Color == "" {
			ws.Color = "#5e6ad2"
		}
		if ws.CreatedAt == "" {
			ws.CreatedAt = now
		}
		if ws.UpdatedAt == "" {
			ws.UpdatedAt = ws.CreatedAt
		}
		if ws.TeamID != "" {
			seededStatesByTeam[ws.TeamID] = true
		}
		if err := t.repo.Put(ctx, "workflow_state", ws.ID, ws); err != nil {
			return err
		}
	}

	// Ensure every seeded team has workflow states.
	for _, tm := range teamsByID {
		if !seededStatesByTeam[tm.ID] {
			for _, ws := range defaultWorkflowStatesForTeam(tm.ID, now) {
				if err := t.repo.Put(ctx, "workflow_state", ws.ID, ws); err != nil {
					return err
				}
			}
		}
	}

	// Labels
	labelsByName := make(map[string]IssueLabel)
	for _, lbl := range seed.Labels {
		if lbl.ID == "" {
			lbl.ID = store.NewUUIDv7()
		}
		if lbl.Color == "" {
			lbl.Color = "#5e6ad2"
		}
		if lbl.CreatedAt == "" {
			lbl.CreatedAt = now
		}
		if lbl.UpdatedAt == "" {
			lbl.UpdatedAt = lbl.CreatedAt
		}
		labelsByName[strings.ToLower(lbl.Name)] = lbl
		if err := t.repo.Put(ctx, "label", lbl.ID, lbl); err != nil {
			return err
		}
	}

	// Projects
	for _, p := range seed.Projects {
		if p.ID == "" {
			p.ID = store.NewUUIDv7()
		}
		if p.SlugID == "" {
			p.SlugID = slugify(p.Name)
			if p.SlugID == "" {
				p.SlugID = saasutil.RandomID("", 6)
			}
		}
		if p.State == "" {
			p.State = "planned"
		}
		if p.CreatedAt == "" {
			p.CreatedAt = now
		}
		if p.UpdatedAt == "" {
			p.UpdatedAt = p.CreatedAt
		}
		if p.URL == "" {
			p.URL = projectURL(t.tld, orgKey, p.SlugID)
		}
		if err := t.repo.Put(ctx, "project", p.ID, p); err != nil {
			return err
		}
	}

	// Cycles
	for _, c := range seed.Cycles {
		if c.ID == "" {
			c.ID = store.NewUUIDv7()
		}
		if c.CreatedAt == "" {
			c.CreatedAt = now
		}
		if c.UpdatedAt == "" {
			c.UpdatedAt = c.CreatedAt
		}
		if err := t.repo.Put(ctx, "cycle", c.ID, c); err != nil {
			return err
		}
	}

	// If issues are seeded without explicit teams, bootstrap defaults so ENG exists.
	if len(seed.Issues) > 0 && len(teamsByID) == 0 {
		if err := t.ensureDefaultsLocked(ctx); err != nil {
			return err
		}
	}

	// Load snapshot to resolve team/state/label references when seeding issues.
	snap, err := t.loadSnapshot(ctx)
	if err != nil {
		return err
	}

	for _, si := range seed.Issues {
		iss := si.Issue
		if iss.ID == "" {
			iss.ID = store.NewUUIDv7()
		}
		// Resolve team
		var tm Team
		foundTeam := false
		if iss.TeamID != "" {
			if existing, ok := snap.teamsByID[iss.TeamID]; ok {
				tm = existing
				foundTeam = true
			} else if existing, ok := snap.teamsByKey[strings.ToUpper(iss.TeamID)]; ok {
				tm = existing
				iss.TeamID = tm.ID
				foundTeam = true
			}
		}
		if !foundTeam && si.TeamKey != "" {
			if existing, ok := snap.teamsByKey[strings.ToUpper(si.TeamKey)]; ok {
				tm = existing
				iss.TeamID = tm.ID
				foundTeam = true
			}
		}
		if !foundTeam && len(snap.teams) > 0 {
			tm = snap.teams[0]
			iss.TeamID = tm.ID
			foundTeam = true
		}

		// Issue number & identifier
		if iss.Number <= 0 && iss.Identifier != "" {
			if parts := strings.SplitN(iss.Identifier, "-", 2); len(parts) == 2 {
				if n, err := strconv.Atoi(parts[1]); err == nil && n > 0 {
					iss.Number = n
				}
			}
		}
		if foundTeam {
			if iss.Number <= 0 {
				tm.NextIssueNumber++
				iss.Number = tm.NextIssueNumber
			} else if iss.Number > tm.NextIssueNumber {
				tm.NextIssueNumber = iss.Number
			}
			if iss.Identifier == "" {
				iss.Identifier = fmt.Sprintf("%s-%d", tm.Key, iss.Number)
			}
			snap.teamsByID[tm.ID] = tm
			snap.teamsByKey[strings.ToUpper(tm.Key)] = tm
			if err := t.repo.Put(ctx, "team", tm.ID, tm); err != nil {
				return err
			}
		}

		// Resolve workflow state
		if iss.StateID == "" && si.StateName != "" {
			for _, ws := range snap.states {
				if ws.TeamID == iss.TeamID && strings.EqualFold(ws.Name, si.StateName) {
					iss.StateID = ws.ID
					break
				}
			}
		}
		if iss.StateID == "" {
			iss.StateID = snap.defaultStateForTeam(iss.TeamID)
		}

		// Resolve label names if provided
		for _, lname := range si.Labels {
			if lbl, ok := labelsByName[strings.ToLower(lname)]; ok {
				iss.LabelIDs = appendUnique(iss.LabelIDs, lbl.ID)
			} else {
				newLbl := IssueLabel{
					ID:        store.NewUUIDv7(),
					Name:      lname,
					Color:     "#5e6ad2",
					CreatedAt: now,
					UpdatedAt: now,
				}
				labelsByName[strings.ToLower(lname)] = newLbl
				snap.labelsByID[newLbl.ID] = newLbl
				if err := t.repo.Put(ctx, "label", newLbl.ID, newLbl); err != nil {
					return err
				}
				iss.LabelIDs = appendUnique(iss.LabelIDs, newLbl.ID)
			}
		}

		if iss.CreatedAt == "" {
			iss.CreatedAt = now
		}
		if iss.UpdatedAt == "" {
			iss.UpdatedAt = iss.CreatedAt
		}
		if iss.URL == "" {
			iss.URL = issueURL(t.tld, orgKey, iss.Identifier)
		}
		if iss.BranchName == "" {
			iss.BranchName = issueBranchName(iss.Identifier, iss.Title)
		}
		if err := t.repo.Put(ctx, "issue", iss.ID, iss); err != nil {
			return err
		}
	}

	// Comments
	for _, c := range seed.Comments {
		if c.ID == "" {
			c.ID = store.NewUUIDv7()
		}
		if c.CreatedAt == "" {
			c.CreatedAt = now
		}
		if c.UpdatedAt == "" {
			c.UpdatedAt = c.CreatedAt
		}
		if err := t.repo.Put(ctx, "comment", c.ID, c); err != nil {
			return err
		}
	}

	// Webhooks
	for _, sw := range seed.Webhooks {
		enabled := true
		if sw.Enabled != nil {
			enabled = *sw.Enabled
		}
		wh := Webhook{
			ID:             sw.ID,
			Label:          sw.Label,
			URL:            sw.URL,
			Enabled:        enabled,
			Secret:         sw.Secret,
			TeamID:         sw.TeamID,
			AllPublicTeams: sw.AllPublicTeams,
			ResourceTypes:  sw.ResourceTypes,
			CreatorID:      sw.CreatorID,
			CreatedAt:      sw.CreatedAt,
		}
		if wh.ID == "" {
			wh.ID = store.NewUUIDv7()
		}
		if wh.Secret == "" {
			wh.Secret = saasutil.RandomID("lin_wh_", 16)
		}
		if len(wh.ResourceTypes) == 0 {
			wh.ResourceTypes = []string{"Issue", "Comment"}
		}
		if wh.CreatedAt == "" {
			wh.CreatedAt = now
		}
		wh.UpdatedAt = wh.CreatedAt
		if err := t.repo.Put(ctx, "webhook", wh.ID, wh); err != nil {
			return err
		}
	}

	return nil
}

func appendUnique(list []string, item string) []string {
	for _, s := range list {
		if s == item {
			return list
		}
	}
	return append(list, item)
}

func (t *Twin) ensureDefaultsLocked(ctx context.Context) error {
	now := store.NowUTC()

	var org Organization
	if err := t.repo.Get(ctx, "organization", "default", &org); err != nil {
		org = Organization{
			ID:        defaultOrgID,
			Name:      defaultOrgName,
			URLKey:    defaultOrgKey,
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := t.repo.Put(ctx, "organization", "default", org); err != nil {
			return err
		}
	}

	userRecs, err := t.repo.List(ctx, "user")
	if err != nil {
		return err
	}
	if len(userRecs) == 0 {
		u := User{
			ID:          defaultUserID,
			Name:        "Simverse Admin",
			DisplayName: "simverse",
			Email:       "admin@simverse.local",
			Active:      true,
			Admin:       true,
			URL:         userURL(t.tld, org.URLKey, "simverse"),
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if err := t.repo.Put(ctx, "user", u.ID, u); err != nil {
			return err
		}
	}

	teamRecs, err := t.repo.List(ctx, "team")
	if err != nil {
		return err
	}
	if len(teamRecs) == 0 {
		tm := Team{
			ID:          defaultTeamID,
			Key:         "ENG",
			Name:        "Engineering",
			Description: "Default Engineering team",
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if err := t.repo.Put(ctx, "team", tm.ID, tm); err != nil {
			return err
		}
		for _, ws := range defaultWorkflowStatesForTeam(tm.ID, now) {
			if err := t.repo.Put(ctx, "workflow_state", ws.ID, ws); err != nil {
				return err
			}
		}
	}
	return nil
}

// --- HTTP Routing & Auth ---

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "" {
		path = "/"
	}

	switch path {
	case "/", "/health":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeAuthError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"service": "linear",
		})
		return

	case "/oauth/token":
		t.handleOAuthToken(w, r)
		return

	case "/oauth/revoke":
		t.handleOAuthRevoke(w, r)
		return

	case "/graphql":
		t.handleGraphQL(w, r)
		return

	default:
		saasutil.WriteJSON(w, http.StatusNotFound, map[string]any{
			"errors": []GraphQLError{{
				Message:    "Not found",
				Extensions: map[string]any{"code": "NOT_FOUND"},
			}},
		})
	}
}

func writeAuthError(w http.ResponseWriter, status int, code, msg string) {
	saasutil.WriteJSON(w, status, GraphQLResponse{
		Errors: []GraphQLError{{
			Message:    msg,
			Extensions: map[string]any{"code": code},
		}},
	})
}

// authenticateGraphQL enforces Linear's exact auth schemes:
// 1. Personal API key: raw `Authorization: <lin_api_key>` (WITHOUT Bearer prefix)
// 2. OAuth 2.0 access token: `Authorization: Bearer <oauth_access_token>`
func (t *Twin) authenticateGraphQL(r *http.Request) (saasutil.Credential, bool) {
	ctx := r.Context()
	rawHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if rawHeader == "" {
		return saasutil.Credential{}, false
	}

	// Check Bearer token (OAuth 2.0 access token / bearer token only — NEVER accept raw API keys with Bearer!)
	if bearer, ok := saasutil.ExtractBearer(r); ok {
		return t.auth.ValidateToken(ctx, bearer, saasutil.AuthKindOAuthAccess, saasutil.AuthKindBearer)
	}

	// Check raw personal API key (no space/scheme prefix — NEVER accept OAuth access tokens without Bearer!)
	if rawKey, ok := saasutil.ExtractRawAuth(r); ok {
		return t.auth.ValidateToken(ctx, rawKey, saasutil.AuthKindAPIKey)
	}

	// Any other scheme (Basic, Token, etc.) is rejected.
	return saasutil.Credential{}, false
}

func (t *Twin) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
		TokenPrefix:   "lin_oauth_",
		RefreshPrefix: "lin_refresh_",
		DefaultScope:  "read write issues:create comments:create",
		ExpiresIn:     86400,
		AllowedGrants: []string{"authorization_code", "client_credentials", "refresh_token"},
	})
}

func (t *Twin) handleOAuthRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		saasutil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"error":             "invalid_request",
			"error_description": "revoke endpoint requires POST",
		})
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

	ctx := r.Context()
	targetToken := saasutil.StringParam(params, "access_token")
	if targetToken == "" {
		targetToken = saasutil.StringParam(params, "refresh_token")
	}
	if targetToken == "" {
		targetToken = saasutil.StringParam(params, "token")
	}

	// Authenticate the revocation request:
	// Accept either valid Bearer token, valid raw API key, or valid OAuth client credentials (Basic or body).
	authenticated := false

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

	if clientID != "" {
		creds, err := t.auth.ListEffective(ctx)
		if err != nil {
			saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
			return
		}
		for _, c := range creds {
			if c.Kind == saasutil.AuthKindOAuthClient && c.ClientID == clientID && (c.ClientSecret == "" || c.ClientSecret == clientSecret) && !c.Revoked && !c.IsExpired() {
				authenticated = true
				break
			}
		}
		if !authenticated {
			saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
				"error":             "invalid_client",
				"error_description": "invalid client credentials",
			})
			return
		}
	} else if bearer, ok := saasutil.ExtractBearer(r); ok {
		if _, valid := t.auth.ValidateToken(ctx, bearer, saasutil.AuthKindOAuthAccess, saasutil.AuthKindBearer); valid {
			authenticated = true
			if targetToken == "" {
				targetToken = bearer
			}
		}
	} else if rawKey, ok := saasutil.ExtractRawAuth(r); ok {
		if _, valid := t.auth.ValidateToken(ctx, rawKey, saasutil.AuthKindAPIKey); valid {
			authenticated = true
			if targetToken == "" {
				targetToken = rawKey
			}
		}
	}

	if !authenticated {
		writeAuthError(w, http.StatusUnauthorized, "AUTHENTICATION_ERROR", "Authentication required")
		return
	}
	if targetToken == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "access_token, refresh_token, or token is required",
		})
		return
	}

	_, _ = t.auth.RevokeByToken(ctx, targetToken)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"success": true})
}

func (t *Twin) handleGraphQL(w http.ResponseWriter, r *http.Request) {
	cred, ok := t.authenticateGraphQL(r)
	if !ok {
		writeAuthError(w, http.StatusUnauthorized, "AUTHENTICATION_ERROR", "Authentication required")
		return
	}

	if r.Method != http.MethodPost {
		writeAuthError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "GraphQL endpoint requires POST")
		return
	}

	var req GraphQLRequest
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeAuthError(w, http.StatusBadRequest, "BAD_USER_INPUT", "Invalid JSON request body")
		return
	}
	if isWhitespaceOnly(req.Query) {
		writeAuthError(w, http.StatusBadRequest, "BAD_USER_INPUT", "GraphQL query is required")
		return
	}

	doc, err := parseGraphQL(req.Query)
	if err != nil {
		writeAuthError(w, http.StatusBadRequest, "GRAPHQL_PARSE_FAILED", err.Error())
		return
	}

	op, err := selectOperation(doc, req.OperationName)
	if err != nil {
		writeAuthError(w, http.StatusBadRequest, "GRAPHQL_VALIDATION_FAILED", err.Error())
		return
	}

	vars := make(map[string]any, len(op.varDefaults)+len(req.Variables))
	for k, v := range op.varDefaults {
		vars[k] = v
	}
	for k, v := range req.Variables {
		vars[k] = v
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if err := t.ensureDefaultsLocked(ctx); err != nil {
		writeAuthError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}
	snap, err := t.loadSnapshot(ctx)
	if err != nil {
		writeAuthError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	viewer := resolveViewer(snap, cred)
	ec := &execCtx{
		ctx:    ctx,
		twin:   t,
		doc:    doc,
		vars:   vars,
		cred:   cred,
		viewer: viewer,
		snap:   snap,
	}

	var root gqlObject
	switch op.kind {
	case "query":
		root = &queryRoot{}
	case "mutation":
		root = &mutationRoot{}
	default:
		writeAuthError(w, http.StatusBadRequest, "GRAPHQL_VALIDATION_FAILED", "unsupported operation type: "+op.kind)
		return
	}

	fields := collectFields(doc, op.selectionSet, root.typeName(), vars, map[string]bool{})
	data := make(map[string]any, len(fields))
	var gqlErrors []GraphQLError
	hasValidationErr := false

	for _, f := range fields {
		if f.name == "__typename" {
			data[f.outputName()] = root.typeName()
			continue
		}
		args := resolveArgs(f.args, vars)
		val, rerr := root.resolveField(ec, f, args)
		if rerr != nil {
			code := "INTERNAL_SERVER_ERROR"
			if ge, ok := rerr.(*gqlErr); ok {
				code = ge.code
				if code == "GRAPHQL_VALIDATION_FAILED" {
					hasValidationErr = true
				}
			}
			gqlErrors = append(gqlErrors, GraphQLError{
				Message:    rerr.Error(),
				Extensions: map[string]any{"code": code},
			})
			data[f.outputName()] = nil
			continue
		}
		proj, perr := projectValue(ec, val, f.selectionSet)
		if perr != nil {
			code := "INTERNAL_SERVER_ERROR"
			if ge, ok := perr.(*gqlErr); ok {
				code = ge.code
			}
			gqlErrors = append(gqlErrors, GraphQLError{
				Message:    perr.Error(),
				Extensions: map[string]any{"code": code},
			})
			data[f.outputName()] = nil
			continue
		}
		data[f.outputName()] = proj
	}

	if hasValidationErr {
		saasutil.WriteJSON(w, http.StatusBadRequest, GraphQLResponse{Errors: gqlErrors})
		return
	}

	resp := GraphQLResponse{Data: data, Errors: gqlErrors}
	if len(gqlErrors) > 0 && len(fields) == len(gqlErrors) {
		resp.Data = nil
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func selectOperation(doc *gqlDocument, opName string) (*gqlOperation, error) {
	if opName == "" {
		if len(doc.operations) == 1 {
			return doc.operations[0], nil
		}
		return nil, fmt.Errorf("operationName is required when document contains multiple operations")
	}
	for _, op := range doc.operations {
		if op.name == opName {
			return op, nil
		}
	}
	return nil, fmt.Errorf("unknown operation %q", opName)
}

// --- Workspace Snapshot ---

type workspaceSnapshot struct {
	org          Organization
	users        []User
	usersByID    map[string]User
	teams        []Team
	teamsByID    map[string]Team
	teamsByKey   map[string]Team
	states       []WorkflowState
	statesByID   map[string]WorkflowState
	labels       []IssueLabel
	labelsByID   map[string]IssueLabel
	projects     []Project
	projectsByID map[string]Project
	cycles       []Cycle
	cyclesByID   map[string]Cycle
	issues       []Issue
	issuesByID   map[string]Issue
	issuesByIdent map[string]Issue
	comments     []Comment
	commentsByID map[string]Comment
	webhooks     []Webhook
	webhooksByID map[string]Webhook
}

func (s *workspaceSnapshot) defaultStateForTeam(teamID string) string {
	var fallback string
	for _, ws := range s.states {
		if ws.TeamID != teamID {
			continue
		}
		if ws.Type == "unstarted" {
			return ws.ID
		}
		if ws.Type == "backlog" && fallback == "" {
			fallback = ws.ID
		}
		if fallback == "" {
			fallback = ws.ID
		}
	}
	return fallback
}

func (s *workspaceSnapshot) findIssue(idOrIdent string) (Issue, bool) {
	if iss, ok := s.issuesByID[idOrIdent]; ok {
		return iss, true
	}
	if iss, ok := s.issuesByIdent[strings.ToUpper(idOrIdent)]; ok {
		return iss, true
	}
	return Issue{}, false
}

func (s *workspaceSnapshot) findTeam(idOrKey string) (Team, bool) {
	if tm, ok := s.teamsByID[idOrKey]; ok {
		return tm, true
	}
	if tm, ok := s.teamsByKey[strings.ToUpper(idOrKey)]; ok {
		return tm, true
	}
	return Team{}, false
}

func (t *Twin) loadSnapshot(ctx context.Context) (*workspaceSnapshot, error) {
	snap := &workspaceSnapshot{
		usersByID:     map[string]User{},
		teamsByID:     map[string]Team{},
		teamsByKey:    map[string]Team{},
		statesByID:    map[string]WorkflowState{},
		labelsByID:    map[string]IssueLabel{},
		projectsByID:  map[string]Project{},
		cyclesByID:    map[string]Cycle{},
		issuesByID:    map[string]Issue{},
		issuesByIdent: map[string]Issue{},
		commentsByID:  map[string]Comment{},
		webhooksByID:  map[string]Webhook{},
	}

	_ = t.repo.Get(ctx, "organization", "default", &snap.org)

	if err := loadKind(ctx, t.repo, "user", &snap.users); err != nil {
		return nil, err
	}
	for _, u := range snap.users {
		snap.usersByID[u.ID] = u
	}

	if err := loadKind(ctx, t.repo, "team", &snap.teams); err != nil {
		return nil, err
	}
	for _, tm := range snap.teams {
		snap.teamsByID[tm.ID] = tm
		snap.teamsByKey[strings.ToUpper(tm.Key)] = tm
	}

	if err := loadKind(ctx, t.repo, "workflow_state", &snap.states); err != nil {
		return nil, err
	}
	sort.Slice(snap.states, func(i, j int) bool {
		if snap.states[i].TeamID != snap.states[j].TeamID {
			return snap.states[i].TeamID < snap.states[j].TeamID
		}
		return snap.states[i].Position < snap.states[j].Position
	})
	for _, ws := range snap.states {
		snap.statesByID[ws.ID] = ws
	}

	if err := loadKind(ctx, t.repo, "label", &snap.labels); err != nil {
		return nil, err
	}
	for _, lbl := range snap.labels {
		snap.labelsByID[lbl.ID] = lbl
	}

	if err := loadKind(ctx, t.repo, "project", &snap.projects); err != nil {
		return nil, err
	}
	for _, p := range snap.projects {
		snap.projectsByID[p.ID] = p
	}

	if err := loadKind(ctx, t.repo, "cycle", &snap.cycles); err != nil {
		return nil, err
	}
	for _, c := range snap.cycles {
		snap.cyclesByID[c.ID] = c
	}

	if err := loadKind(ctx, t.repo, "issue", &snap.issues); err != nil {
		return nil, err
	}
	for _, iss := range snap.issues {
		snap.issuesByID[iss.ID] = iss
		snap.issuesByIdent[strings.ToUpper(iss.Identifier)] = iss
	}

	if err := loadKind(ctx, t.repo, "comment", &snap.comments); err != nil {
		return nil, err
	}
	for _, c := range snap.comments {
		snap.commentsByID[c.ID] = c
	}

	if err := loadKind(ctx, t.repo, "webhook", &snap.webhooks); err != nil {
		return nil, err
	}
	for _, wh := range snap.webhooks {
		snap.webhooksByID[wh.ID] = wh
	}

	return snap, nil
}

func loadKind[T any](ctx context.Context, repo *store.RecordRepository, kind string, out *[]T) error {
	recs, err := repo.List(ctx, kind)
	if err != nil {
		return err
	}
	items := make([]T, 0, len(recs))
	for _, rec := range recs {
		var item T
		if err := json.Unmarshal(rec.Payload, &item); err == nil {
			items = append(items, item)
		}
	}
	*out = items
	return nil
}

func resolveViewer(snap *workspaceSnapshot, cred saasutil.Credential) User {
	if cred.Email != "" {
		for _, u := range snap.users {
			if strings.EqualFold(u.Email, cred.Email) {
				return u
			}
		}
	}
	if cred.Owner != "" {
		for _, u := range snap.users {
			if strings.EqualFold(u.Name, cred.Owner) || strings.EqualFold(u.DisplayName, cred.Owner) {
				return u
			}
		}
	}
	if len(snap.users) > 0 {
		return snap.users[0]
	}
	return User{
		ID:          defaultUserID,
		Name:        "Simverse Admin",
		DisplayName: "simverse",
		Email:       "admin@simverse.local",
		Active:      true,
		Admin:       true,
	}
}

// --- Execution Context ---

type execCtx struct {
	ctx    context.Context
	twin   *Twin
	doc    *gqlDocument
	vars   map[string]any
	cred   saasutil.Credential
	viewer User
	snap   *workspaceSnapshot
}

func (ec *execCtx) reloadSnapshot() error {
	snap, err := ec.twin.loadSnapshot(ec.ctx)
	if err != nil {
		return err
	}
	ec.snap = snap
	return nil
}

// --- GraphQL Pagination Connection ---

type identifiable interface {
	gqlObject
	cursorID() string
}

type connectionObj struct {
	tName    string
	nodes    []gqlObject
	edges    []gqlObject
	pageInfo pageInfoObj
}

func (c connectionObj) typeName() string { return c.tName }

func (c connectionObj) resolveField(_ *execCtx, f *gqlField, _ map[string]any) (any, error) {
	switch f.name {
	case "nodes":
		return c.nodes, nil
	case "edges":
		return c.edges, nil
	case "pageInfo":
		return c.pageInfo, nil
	default:
		return nil, nil
	}
}

type edgeObj struct {
	node   gqlObject
	cursor string
}

func (e edgeObj) typeName() string { return "Edge" }

func (e edgeObj) resolveField(_ *execCtx, f *gqlField, _ map[string]any) (any, error) {
	switch f.name {
	case "node":
		return e.node, nil
	case "cursor":
		return e.cursor, nil
	default:
		return nil, nil
	}
}

type pageInfoObj struct {
	hasNextPage     bool
	hasPreviousPage bool
	startCursor     any
	endCursor       any
}

func (p pageInfoObj) typeName() string { return "PageInfo" }

func (p pageInfoObj) resolveField(_ *execCtx, f *gqlField, _ map[string]any) (any, error) {
	switch f.name {
	case "hasNextPage":
		return p.hasNextPage, nil
	case "hasPreviousPage":
		return p.hasPreviousPage, nil
	case "startCursor":
		return p.startCursor, nil
	case "endCursor":
		return p.endCursor, nil
	default:
		return nil, nil
	}
}

func paginateConnection(connType string, items []identifiable, args map[string]any) connectionObj {
	first := 50
	if n, ok := argInt(args, "first"); ok && n >= 0 {
		first = n
		if first > 250 {
			first = 250
		}
	}
	startIdx := 0
	if after, ok := argString(args, "after"); ok && after != "" {
		found := false
		for i, item := range items {
			if item.cursorID() == after {
				startIdx = i + 1
				found = true
				break
			}
		}
		if !found {
			startIdx = len(items)
		}
	}
	if startIdx > len(items) {
		startIdx = len(items)
	}
	endIdx := startIdx + first
	hasNext := endIdx < len(items)
	if endIdx > len(items) {
		endIdx = len(items)
	}
	hasPrev := startIdx > 0

	slice := items[startIdx:endIdx]
	nodes := make([]gqlObject, 0, len(slice))
	edges := make([]gqlObject, 0, len(slice))
	for _, it := range slice {
		nodes = append(nodes, it)
		edges = append(edges, edgeObj{node: it, cursor: it.cursorID()})
	}
	var startCur, endCur any
	if len(slice) > 0 {
		startCur = slice[0].cursorID()
		endCur = slice[len(slice)-1].cursorID()
	}
	return connectionObj{
		tName: connType,
		nodes: nodes,
		edges: edges,
		pageInfo: pageInfoObj{
			hasNextPage:     hasNext,
			hasPreviousPage: hasPrev,
			startCursor:     startCur,
			endCursor:       endCur,
		},
	}
}

// --- GraphQL Root Query ---

type queryRoot struct{}

func (q *queryRoot) typeName() string { return "Query" }

func (q *queryRoot) resolveField(ec *execCtx, f *gqlField, args map[string]any) (any, error) {
	switch f.name {
	case "viewer":
		return userObj{u: ec.viewer}, nil

	case "organization":
		return orgObj{org: ec.snap.org}, nil

	case "teams":
		filter, _ := argMap(args, "filter")
		var items []identifiable
		for _, tm := range ec.snap.teams {
			if matchesTeamFilter(tm, filter) {
				items = append(items, teamObj{tm: tm})
			}
		}
		return paginateConnection("TeamConnection", items, args), nil

	case "team":
		id, ok := argString(args, "id")
		if !ok || id == "" {
			return nil, newGQLErr("BAD_USER_INPUT", "id is required")
		}
		tm, exists := ec.snap.findTeam(id)
		if !exists {
			return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: Team")
		}
		return teamObj{tm: tm}, nil

	case "workflowStates":
		filter, _ := argMap(args, "filter")
		var items []identifiable
		for _, ws := range ec.snap.states {
			if matchesWorkflowStateFilter(ws, filter, ec.snap) {
				items = append(items, workflowStateObj{ws: ws})
			}
		}
		return paginateConnection("WorkflowStateConnection", items, args), nil

	case "workflowState":
		id, _ := argString(args, "id")
		ws, exists := ec.snap.statesByID[id]
		if !exists {
			return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: WorkflowState")
		}
		return workflowStateObj{ws: ws}, nil

	case "issues":
		filter, _ := argMap(args, "filter")
		includeArchived, _ := argBool(args, "includeArchived")
		var items []identifiable
		for _, iss := range ec.snap.issues {
			if !includeArchived && (iss.ArchivedAt != "" || iss.Trashed) {
				continue
			}
			if matchesIssueFilter(iss, filter, ec.snap, ec.viewer.ID) {
				items = append(items, issueObj{iss: iss})
			}
		}
		return paginateConnection("IssueConnection", items, args), nil

	case "issue":
		id, ok := argString(args, "id")
		if !ok || id == "" {
			return nil, newGQLErr("BAD_USER_INPUT", "id is required")
		}
		iss, exists := ec.snap.findIssue(id)
		if !exists {
			return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: Issue")
		}
		return issueObj{iss: iss}, nil

	case "projects":
		filter, _ := argMap(args, "filter")
		includeArchived, _ := argBool(args, "includeArchived")
		var items []identifiable
		for _, p := range ec.snap.projects {
			if !includeArchived && p.ArchivedAt != "" {
				continue
			}
			projCopy := p
			if matchesProjectFilter(&projCopy, filter, ec.snap, ec.viewer.ID) {
				items = append(items, projectObj{p: p})
			}
		}
		return paginateConnection("ProjectConnection", items, args), nil

	case "project":
		id, _ := argString(args, "id")
		p, exists := ec.snap.projectsByID[id]
		if !exists {
			return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: Project")
		}
		return projectObj{p: p}, nil

	case "cycles":
		filter, _ := argMap(args, "filter")
		var items []identifiable
		for _, c := range ec.snap.cycles {
			cCopy := c
			if matchesCycleFilter(&cCopy, filter, ec.snap) {
				items = append(items, cycleObj{c: c})
			}
		}
		return paginateConnection("CycleConnection", items, args), nil

	case "cycle":
		id, _ := argString(args, "id")
		c, exists := ec.snap.cyclesByID[id]
		if !exists {
			return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: Cycle")
		}
		return cycleObj{c: c}, nil

	case "users":
		filter, _ := argMap(args, "filter")
		var items []identifiable
		for _, u := range ec.snap.users {
			uCopy := u
			if matchesUserFilter(&uCopy, filter, ec.viewer.ID) {
				items = append(items, userObj{u: u})
			}
		}
		return paginateConnection("UserConnection", items, args), nil

	case "user":
		id, _ := argString(args, "id")
		u, exists := ec.snap.usersByID[id]
		if !exists {
			return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: User")
		}
		return userObj{u: u}, nil

	case "webhooks":
		var items []identifiable
		for _, wh := range ec.snap.webhooks {
			items = append(items, webhookObj{wh: wh})
		}
		return paginateConnection("WebhookConnection", items, args), nil

	case "webhook":
		id, _ := argString(args, "id")
		wh, exists := ec.snap.webhooksByID[id]
		if !exists {
			return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: Webhook")
		}
		return webhookObj{wh: wh}, nil

	case "issueLabels":
		filter, _ := argMap(args, "filter")
		var items []identifiable
		for _, lbl := range ec.snap.labels {
			if matchesLabelFilter(lbl, filter) {
				items = append(items, labelObj{lbl: lbl})
			}
		}
		return paginateConnection("IssueLabelConnection", items, args), nil

	case "comments":
		var items []identifiable
		for _, c := range ec.snap.comments {
			items = append(items, commentObj{c: c})
		}
		return paginateConnection("CommentConnection", items, args), nil

	default:
		return nil, newGQLErr("GRAPHQL_VALIDATION_FAILED", "Cannot query field %q on type \"Query\"", f.name)
	}
}

// --- GraphQL Root Mutation ---

type mutationRoot struct{}

func (m *mutationRoot) typeName() string { return "Mutation" }

func (m *mutationRoot) resolveField(ec *execCtx, f *gqlField, args map[string]any) (any, error) {
	switch f.name {
	case "issueCreate":
		return m.issueCreate(ec, args)
	case "issueUpdate":
		return m.issueUpdate(ec, args)
	case "issueDelete":
		return m.issueDelete(ec, args)
	case "issueArchive":
		return m.issueArchive(ec, args)
	case "issueUnarchive":
		return m.issueUnarchive(ec, args)
	case "commentCreate":
		return m.commentCreate(ec, args)
	case "commentUpdate":
		return m.commentUpdate(ec, args)
	case "commentDelete":
		return m.commentDelete(ec, args)
	case "projectCreate":
		return m.projectCreate(ec, args)
	case "projectUpdate":
		return m.projectUpdate(ec, args)
	case "webhookCreate":
		return m.webhookCreate(ec, args)
	case "webhookUpdate":
		return m.webhookUpdate(ec, args)
	case "webhookDelete":
		return m.webhookDelete(ec, args)
	default:
		return nil, newGQLErr("GRAPHQL_VALIDATION_FAILED", "Cannot query field %q on type \"Mutation\"", f.name)
	}
}

func (m *mutationRoot) issueCreate(ec *execCtx, args map[string]any) (any, error) {
	input, ok := argMap(args, "input")
	if !ok {
		return nil, newGQLErr("BAD_USER_INPUT", "input is required")
	}
	teamRef, _ := argString(input, "teamId")
	if strings.TrimSpace(teamRef) == "" {
		return nil, newGQLErr("INVALID_INPUT", "teamId is required")
	}
	title, _ := argString(input, "title")
	if strings.TrimSpace(title) == "" {
		return nil, newGQLErr("INVALID_INPUT", "title is required")
	}

	tm, exists := ec.snap.findTeam(teamRef)
	if !exists {
		return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: Team")
	}

	stateID, _ := argString(input, "stateId")
	if stateID != "" {
		if _, ok := ec.snap.statesByID[stateID]; !ok {
			return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: WorkflowState")
		}
	} else {
		stateID = ec.snap.defaultStateForTeam(tm.ID)
	}

	now := store.NowUTC()
	tm.NextIssueNumber++
	tm.UpdatedAt = now
	if err := ec.twin.repo.Put(ec.ctx, "team", tm.ID, tm); err != nil {
		return nil, err
	}

	identifier := fmt.Sprintf("%s-%d", tm.Key, tm.NextIssueNumber)
	desc, _ := argString(input, "description")
	priority, _ := argInt(input, "priority")
	assigneeID, _ := argString(input, "assigneeId")
	projectID, _ := argString(input, "projectId")
	cycleID, _ := argString(input, "cycleId")
	parentID, _ := argString(input, "parentId")
	dueDate, _ := argString(input, "dueDate")
	labelIDs, _ := argStringSlice(input, "labelIds")
	var est *float64
	if f, ok := argFloat(input, "estimate"); ok {
		est = &f
	}

	iss := Issue{
		ID:          store.NewUUIDv7(),
		Identifier:  identifier,
		Number:      tm.NextIssueNumber,
		Title:       title,
		Description: desc,
		Priority:    priority,
		Estimate:    est,
		DueDate:     dueDate,
		URL:         issueURL(ec.twin.tld, ec.snap.org.URLKey, identifier),
		BranchName:  issueBranchName(identifier, title),
		TeamID:      tm.ID,
		StateID:     stateID,
		AssigneeID:  assigneeID,
		CreatorID:   ec.viewer.ID,
		ProjectID:   projectID,
		CycleID:     cycleID,
		ParentID:    parentID,
		LabelIDs:    labelIDs,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if st, ok := ec.snap.statesByID[stateID]; ok {
		applyStateTimestamps(&iss, st.Type, now)
	}

	if err := ec.twin.repo.Put(ec.ctx, "issue", iss.ID, iss); err != nil {
		return nil, err
	}
	if err := ec.reloadSnapshot(); err != nil {
		return nil, err
	}

	ec.twin.dispatchWebhooks(ec.snap, ec.viewer, "Issue", "create", iss.TeamID, iss.URL, issueWebhookData(iss, ec.snap), nil)

	return payloadObj{
		tName: "IssuePayload",
		fields: map[string]any{
			"success":    true,
			"issue":      issueObj{iss: iss},
			"lastSyncId": time.Now().UnixMilli(),
		},
	}, nil
}

func (m *mutationRoot) issueUpdate(ec *execCtx, args map[string]any) (any, error) {
	id, ok := argString(args, "id")
	if !ok || id == "" {
		return nil, newGQLErr("BAD_USER_INPUT", "id is required")
	}
	input, ok := argMap(args, "input")
	if !ok {
		return nil, newGQLErr("BAD_USER_INPUT", "input is required")
	}

	iss, exists := ec.snap.findIssue(id)
	if !exists {
		return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: Issue")
	}

	updatedFrom := map[string]any{}
	now := store.NowUTC()

	if v, has := input["title"]; has && v != nil {
		newVal := fmt.Sprint(v)
		if newVal != iss.Title {
			updatedFrom["title"] = iss.Title
			iss.Title = newVal
		}
	}
	if v, has := input["description"]; has {
		newVal := ""
		if v != nil {
			newVal = fmt.Sprint(v)
		}
		if newVal != iss.Description {
			updatedFrom["description"] = iss.Description
			iss.Description = newVal
		}
	}
	if _, has := input["priority"]; has {
		if p, ok := argInt(input, "priority"); ok && p != iss.Priority {
			updatedFrom["priority"] = iss.Priority
			iss.Priority = p
		}
	}
	if v, has := input["stateId"]; has && v != nil {
		newStateID := fmt.Sprint(v)
		st, ok := ec.snap.statesByID[newStateID]
		if !ok {
			return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: WorkflowState")
		}
		if newStateID != iss.StateID {
			updatedFrom["stateId"] = iss.StateID
			iss.StateID = newStateID
			applyStateTimestamps(&iss, st.Type, now)
		}
	}
	if v, has := input["assigneeId"]; has {
		newVal := ""
		if v != nil {
			newVal = fmt.Sprint(v)
		}
		if newVal != iss.AssigneeID {
			updatedFrom["assigneeId"] = nullableStr(iss.AssigneeID)
			iss.AssigneeID = newVal
		}
	}
	if v, has := input["projectId"]; has {
		newVal := ""
		if v != nil {
			newVal = fmt.Sprint(v)
		}
		if newVal != iss.ProjectID {
			updatedFrom["projectId"] = nullableStr(iss.ProjectID)
			iss.ProjectID = newVal
		}
	}
	if v, has := input["cycleId"]; has {
		newVal := ""
		if v != nil {
			newVal = fmt.Sprint(v)
		}
		if newVal != iss.CycleID {
			updatedFrom["cycleId"] = nullableStr(iss.CycleID)
			iss.CycleID = newVal
		}
	}
	if v, has := input["parentId"]; has {
		newVal := ""
		if v != nil {
			newVal = fmt.Sprint(v)
		}
		if newVal != iss.ParentID {
			updatedFrom["parentId"] = nullableStr(iss.ParentID)
			iss.ParentID = newVal
		}
	}
	if v, has := input["dueDate"]; has {
		newVal := ""
		if v != nil {
			newVal = fmt.Sprint(v)
		}
		if newVal != iss.DueDate {
			updatedFrom["dueDate"] = nullableStr(iss.DueDate)
			iss.DueDate = newVal
		}
	}
	if _, has := input["estimate"]; has {
		if input["estimate"] == nil {
			iss.Estimate = nil
		} else if f, ok := argFloat(input, "estimate"); ok {
			iss.Estimate = &f
		}
	}
	if labels, ok := argStringSlice(input, "labelIds"); ok {
		updatedFrom["labelIds"] = iss.LabelIDs
		iss.LabelIDs = labels
	}
	if added, ok := argStringSlice(input, "addedLabelIds"); ok {
		for _, lid := range added {
			iss.LabelIDs = appendUnique(iss.LabelIDs, lid)
		}
	}
	if removed, ok := argStringSlice(input, "removedLabelIds"); ok {
		remSet := map[string]bool{}
		for _, lid := range removed {
			remSet[lid] = true
		}
		filtered := make([]string, 0, len(iss.LabelIDs))
		for _, lid := range iss.LabelIDs {
			if !remSet[lid] {
				filtered = append(filtered, lid)
			}
		}
		iss.LabelIDs = filtered
	}

	iss.UpdatedAt = now
	if err := ec.twin.repo.Put(ec.ctx, "issue", iss.ID, iss); err != nil {
		return nil, err
	}
	if err := ec.reloadSnapshot(); err != nil {
		return nil, err
	}

	ec.twin.dispatchWebhooks(ec.snap, ec.viewer, "Issue", "update", iss.TeamID, iss.URL, issueWebhookData(iss, ec.snap), updatedFrom)

	return payloadObj{
		tName: "IssuePayload",
		fields: map[string]any{
			"success":    true,
			"issue":      issueObj{iss: iss},
			"lastSyncId": time.Now().UnixMilli(),
		},
	}, nil
}

func (m *mutationRoot) issueDelete(ec *execCtx, args map[string]any) (any, error) {
	id, ok := argString(args, "id")
	if !ok || id == "" {
		return nil, newGQLErr("BAD_USER_INPUT", "id is required")
	}
	iss, exists := ec.snap.findIssue(id)
	if !exists {
		return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: Issue")
	}
	whData := issueWebhookData(iss, ec.snap)

	if _, err := ec.twin.repo.Delete(ec.ctx, "issue", iss.ID); err != nil {
		return nil, err
	}
	for _, c := range ec.snap.comments {
		if c.IssueID == iss.ID {
			_, _ = ec.twin.repo.Delete(ec.ctx, "comment", c.ID)
		}
	}
	if err := ec.reloadSnapshot(); err != nil {
		return nil, err
	}

	ec.twin.dispatchWebhooks(ec.snap, ec.viewer, "Issue", "remove", iss.TeamID, iss.URL, whData, nil)

	return payloadObj{
		tName: "DeletePayload",
		fields: map[string]any{
			"success":    true,
			"entityId":   iss.ID,
			"lastSyncId": time.Now().UnixMilli(),
		},
	}, nil
}

func (m *mutationRoot) issueArchive(ec *execCtx, args map[string]any) (any, error) {
	id, ok := argString(args, "id")
	if !ok || id == "" {
		return nil, newGQLErr("BAD_USER_INPUT", "id is required")
	}
	iss, exists := ec.snap.findIssue(id)
	if !exists {
		return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: Issue")
	}
	now := store.NowUTC()
	iss.ArchivedAt = now
	iss.UpdatedAt = now
	if err := ec.twin.repo.Put(ec.ctx, "issue", iss.ID, iss); err != nil {
		return nil, err
	}
	if err := ec.reloadSnapshot(); err != nil {
		return nil, err
	}

	ec.twin.dispatchWebhooks(ec.snap, ec.viewer, "Issue", "update", iss.TeamID, iss.URL, issueWebhookData(iss, ec.snap), map[string]any{"archivedAt": nil})

	return payloadObj{
		tName: "IssueArchivePayload",
		fields: map[string]any{
			"success":    true,
			"entity":     issueObj{iss: iss},
			"issue":      issueObj{iss: iss},
			"lastSyncId": time.Now().UnixMilli(),
		},
	}, nil
}

func (m *mutationRoot) issueUnarchive(ec *execCtx, args map[string]any) (any, error) {
	id, ok := argString(args, "id")
	if !ok || id == "" {
		return nil, newGQLErr("BAD_USER_INPUT", "id is required")
	}
	iss, exists := ec.snap.findIssue(id)
	if !exists {
		return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: Issue")
	}
	iss.ArchivedAt = ""
	iss.UpdatedAt = store.NowUTC()
	if err := ec.twin.repo.Put(ec.ctx, "issue", iss.ID, iss); err != nil {
		return nil, err
	}
	if err := ec.reloadSnapshot(); err != nil {
		return nil, err
	}
	return payloadObj{
		tName: "IssueArchivePayload",
		fields: map[string]any{
			"success":    true,
			"entity":     issueObj{iss: iss},
			"issue":      issueObj{iss: iss},
			"lastSyncId": time.Now().UnixMilli(),
		},
	}, nil
}

func (m *mutationRoot) commentCreate(ec *execCtx, args map[string]any) (any, error) {
	input, ok := argMap(args, "input")
	if !ok {
		return nil, newGQLErr("BAD_USER_INPUT", "input is required")
	}
	issueRef, _ := argString(input, "issueId")
	if strings.TrimSpace(issueRef) == "" {
		return nil, newGQLErr("INVALID_INPUT", "issueId is required")
	}
	body, _ := argString(input, "body")
	if strings.TrimSpace(body) == "" {
		return nil, newGQLErr("INVALID_INPUT", "body is required")
	}

	iss, exists := ec.snap.findIssue(issueRef)
	if !exists {
		return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: Issue")
	}

	now := store.NowUTC()
	parentID, _ := argString(input, "parentId")
	comment := Comment{
		ID:        store.NewUUIDv7(),
		Body:      body,
		IssueID:   iss.ID,
		UserID:    ec.viewer.ID,
		ParentID:  parentID,
		URL:       iss.URL + "#comment-" + saasutil.RandomID("", 4),
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := ec.twin.repo.Put(ec.ctx, "comment", comment.ID, comment); err != nil {
		return nil, err
	}
	if err := ec.reloadSnapshot(); err != nil {
		return nil, err
	}

	ec.twin.dispatchWebhooks(ec.snap, ec.viewer, "Comment", "create", iss.TeamID, comment.URL, commentWebhookData(comment, iss), nil)

	return payloadObj{
		tName: "CommentPayload",
		fields: map[string]any{
			"success":    true,
			"comment":    commentObj{c: comment},
			"lastSyncId": time.Now().UnixMilli(),
		},
	}, nil
}

func (m *mutationRoot) commentUpdate(ec *execCtx, args map[string]any) (any, error) {
	id, _ := argString(args, "id")
	input, ok := argMap(args, "input")
	if id == "" || !ok {
		return nil, newGQLErr("BAD_USER_INPUT", "id and input are required")
	}
	comment, exists := ec.snap.commentsByID[id]
	if !exists {
		return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: Comment")
	}
	updatedFrom := map[string]any{}
	if body, ok := argString(input, "body"); ok && body != comment.Body {
		updatedFrom["body"] = comment.Body
		comment.Body = body
	}
	comment.UpdatedAt = store.NowUTC()
	if err := ec.twin.repo.Put(ec.ctx, "comment", comment.ID, comment); err != nil {
		return nil, err
	}
	if err := ec.reloadSnapshot(); err != nil {
		return nil, err
	}
	iss := ec.snap.issuesByID[comment.IssueID]
	ec.twin.dispatchWebhooks(ec.snap, ec.viewer, "Comment", "update", iss.TeamID, comment.URL, commentWebhookData(comment, iss), updatedFrom)

	return payloadObj{
		tName: "CommentPayload",
		fields: map[string]any{
			"success":    true,
			"comment":    commentObj{c: comment},
			"lastSyncId": time.Now().UnixMilli(),
		},
	}, nil
}

func (m *mutationRoot) commentDelete(ec *execCtx, args map[string]any) (any, error) {
	id, _ := argString(args, "id")
	if id == "" {
		return nil, newGQLErr("BAD_USER_INPUT", "id is required")
	}
	comment, exists := ec.snap.commentsByID[id]
	if !exists {
		return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: Comment")
	}
	iss := ec.snap.issuesByID[comment.IssueID]
	if _, err := ec.twin.repo.Delete(ec.ctx, "comment", comment.ID); err != nil {
		return nil, err
	}
	if err := ec.reloadSnapshot(); err != nil {
		return nil, err
	}
	ec.twin.dispatchWebhooks(ec.snap, ec.viewer, "Comment", "remove", iss.TeamID, comment.URL, commentWebhookData(comment, iss), nil)

	return payloadObj{
		tName: "DeletePayload",
		fields: map[string]any{
			"success":    true,
			"entityId":   comment.ID,
			"lastSyncId": time.Now().UnixMilli(),
		},
	}, nil
}

func (m *mutationRoot) projectCreate(ec *execCtx, args map[string]any) (any, error) {
	input, ok := argMap(args, "input")
	if !ok {
		return nil, newGQLErr("BAD_USER_INPUT", "input is required")
	}
	name, _ := argString(input, "name")
	if strings.TrimSpace(name) == "" {
		return nil, newGQLErr("INVALID_INPUT", "name is required")
	}

	now := store.NowUTC()
	desc, _ := argString(input, "description")
	state, _ := argString(input, "state")
	if state == "" {
		state = "planned"
	}
	leadID, _ := argString(input, "leadId")
	startDate, _ := argString(input, "startDate")
	targetDate, _ := argString(input, "targetDate")
	teamIDs, _ := argStringSlice(input, "teamIds")
	resolvedTeamIDs := make([]string, 0, len(teamIDs))
	for _, ref := range teamIDs {
		if tm, ok := ec.snap.findTeam(ref); ok {
			resolvedTeamIDs = append(resolvedTeamIDs, tm.ID)
		} else {
			resolvedTeamIDs = append(resolvedTeamIDs, ref)
		}
	}

	slug := slugify(name)
	if slug == "" {
		slug = saasutil.RandomID("", 6)
	}
	proj := Project{
		ID:          store.NewUUIDv7(),
		Name:        name,
		Description: desc,
		SlugID:      slug,
		State:       state,
		StartDate:   startDate,
		TargetDate:  targetDate,
		LeadID:      leadID,
		TeamIDs:     resolvedTeamIDs,
		URL:         projectURL(ec.twin.tld, ec.snap.org.URLKey, slug),
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := ec.twin.repo.Put(ec.ctx, "project", proj.ID, proj); err != nil {
		return nil, err
	}
	if err := ec.reloadSnapshot(); err != nil {
		return nil, err
	}
	teamScope := ""
	if len(proj.TeamIDs) == 1 {
		teamScope = proj.TeamIDs[0]
	}
	ec.twin.dispatchWebhooks(ec.snap, ec.viewer, "Project", "create", teamScope, proj.URL, map[string]any{
		"id":          proj.ID,
		"name":        proj.Name,
		"description": proj.Description,
		"state":       proj.State,
		"slugId":      proj.SlugID,
	}, nil)

	return payloadObj{
		tName: "ProjectPayload",
		fields: map[string]any{
			"success":    true,
			"project":    projectObj{p: proj},
			"lastSyncId": time.Now().UnixMilli(),
		},
	}, nil
}

func (m *mutationRoot) projectUpdate(ec *execCtx, args map[string]any) (any, error) {
	id, _ := argString(args, "id")
	input, ok := argMap(args, "input")
	if id == "" || !ok {
		return nil, newGQLErr("BAD_USER_INPUT", "id and input are required")
	}
	proj, exists := ec.snap.projectsByID[id]
	if !exists {
		return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: Project")
	}
	if v, ok := argString(input, "name"); ok && v != "" {
		proj.Name = v
	}
	if _, has := input["description"]; has {
		v, _ := argString(input, "description")
		proj.Description = v
	}
	if v, ok := argString(input, "state"); ok && v != "" {
		proj.State = v
	}
	if _, has := input["leadId"]; has {
		v, _ := argString(input, "leadId")
		proj.LeadID = v
	}
	if v, ok := argString(input, "targetDate"); ok {
		proj.TargetDate = v
	}
	if f, ok := argFloat(input, "progress"); ok {
		proj.Progress = f
	}
	proj.UpdatedAt = store.NowUTC()
	if err := ec.twin.repo.Put(ec.ctx, "project", proj.ID, proj); err != nil {
		return nil, err
	}
	if err := ec.reloadSnapshot(); err != nil {
		return nil, err
	}
	return payloadObj{
		tName: "ProjectPayload",
		fields: map[string]any{
			"success":    true,
			"project":    projectObj{p: proj},
			"lastSyncId": time.Now().UnixMilli(),
		},
	}, nil
}

func (m *mutationRoot) webhookCreate(ec *execCtx, args map[string]any) (any, error) {
	input, ok := argMap(args, "input")
	if !ok {
		return nil, newGQLErr("BAD_USER_INPUT", "input is required")
	}
	urlStr, _ := argString(input, "url")
	if strings.TrimSpace(urlStr) == "" {
		return nil, newGQLErr("INVALID_INPUT", "url is required")
	}
	teamRef, _ := argString(input, "teamId")
	if teamRef != "" {
		if tm, ok := ec.snap.findTeam(teamRef); ok {
			teamRef = tm.ID
		} else {
			return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: Team")
		}
	}
	resourceTypes, _ := argStringSlice(input, "resourceTypes")
	if len(resourceTypes) == 0 {
		resourceTypes = []string{"Issue", "Comment"}
	}
	secret, _ := argString(input, "secret")
	if secret == "" {
		secret = saasutil.RandomID("lin_wh_", 16)
	}
	enabled := true
	if b, ok := argBool(input, "enabled"); ok {
		enabled = b
	}
	allPublic, _ := argBool(input, "allPublicTeams")
	label, _ := argString(input, "label")

	now := store.NowUTC()
	wh := Webhook{
		ID:             store.NewUUIDv7(),
		Label:          label,
		URL:            urlStr,
		Enabled:        enabled,
		Secret:         secret,
		TeamID:         teamRef,
		AllPublicTeams: allPublic,
		ResourceTypes:  resourceTypes,
		CreatorID:      ec.viewer.ID,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := ec.twin.repo.Put(ec.ctx, "webhook", wh.ID, wh); err != nil {
		return nil, err
	}
	if err := ec.reloadSnapshot(); err != nil {
		return nil, err
	}
	return payloadObj{
		tName: "WebhookPayload",
		fields: map[string]any{
			"success":    true,
			"webhook":    webhookObj{wh: wh},
			"lastSyncId": time.Now().UnixMilli(),
		},
	}, nil
}

func (m *mutationRoot) webhookUpdate(ec *execCtx, args map[string]any) (any, error) {
	id, _ := argString(args, "id")
	input, ok := argMap(args, "input")
	if id == "" || !ok {
		return nil, newGQLErr("BAD_USER_INPUT", "id and input are required")
	}
	wh, exists := ec.snap.webhooksByID[id]
	if !exists {
		return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: Webhook")
	}
	if v, ok := argString(input, "url"); ok && v != "" {
		wh.URL = v
	}
	if v, ok := argString(input, "label"); ok {
		wh.Label = v
	}
	if v, ok := argString(input, "secret"); ok && v != "" {
		wh.Secret = v
	}
	if b, ok := argBool(input, "enabled"); ok {
		wh.Enabled = b
	}
	if rts, ok := argStringSlice(input, "resourceTypes"); ok {
		wh.ResourceTypes = rts
	}
	wh.UpdatedAt = store.NowUTC()
	if err := ec.twin.repo.Put(ec.ctx, "webhook", wh.ID, wh); err != nil {
		return nil, err
	}
	if err := ec.reloadSnapshot(); err != nil {
		return nil, err
	}
	return payloadObj{
		tName: "WebhookPayload",
		fields: map[string]any{
			"success":    true,
			"webhook":    webhookObj{wh: wh},
			"lastSyncId": time.Now().UnixMilli(),
		},
	}, nil
}

func (m *mutationRoot) webhookDelete(ec *execCtx, args map[string]any) (any, error) {
	id, ok := argString(args, "id")
	if !ok || id == "" {
		return nil, newGQLErr("BAD_USER_INPUT", "id is required")
	}
	if _, exists := ec.snap.webhooksByID[id]; !exists {
		return nil, newGQLErr("ENTITY_NOT_FOUND", "Entity not found: Webhook")
	}
	if _, err := ec.twin.repo.Delete(ec.ctx, "webhook", id); err != nil {
		return nil, err
	}
	if err := ec.reloadSnapshot(); err != nil {
		return nil, err
	}
	return payloadObj{
		tName: "DeletePayload",
		fields: map[string]any{
			"success":    true,
			"entityId":   id,
			"lastSyncId": time.Now().UnixMilli(),
		},
	}, nil
}

func applyStateTimestamps(iss *Issue, stateType, now string) {
	switch stateType {
	case "started":
		if iss.StartedAt == "" {
			iss.StartedAt = now
		}
		iss.CompletedAt = ""
		iss.CanceledAt = ""
	case "completed":
		if iss.CompletedAt == "" {
			iss.CompletedAt = now
		}
		iss.CanceledAt = ""
	case "canceled":
		if iss.CanceledAt == "" {
			iss.CanceledAt = now
		}
		iss.CompletedAt = ""
	}
}

func nullableStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// --- Outbound Webhook Dispatch ---

func (t *Twin) dispatchWebhooks(snap *workspaceSnapshot, actor User, resourceType, action, teamID, entityURL string, data, updatedFrom map[string]any) {
	if snap == nil {
		return
	}
	now := store.NowUTC()
	ts := time.Now().UnixMilli()
	for _, wh := range snap.webhooks {
		if !wh.Enabled || strings.TrimSpace(wh.URL) == "" {
			continue
		}
		if wh.TeamID != "" && teamID != "" && wh.TeamID != teamID {
			continue
		}
		if !webhookMatchesResource(wh.ResourceTypes, resourceType) {
			continue
		}
		body := map[string]any{
			"action":    action,
			"type":      resourceType,
			"createdAt": now,
			"actor": map[string]any{
				"id":    actor.ID,
				"name":  actor.Name,
				"email": actor.Email,
				"type":  "user",
			},
			"data":             data,
			"url":              entityURL,
			"organizationId":   snap.org.ID,
			"webhookTimestamp": ts,
			"webhookId":        wh.ID,
		}
		if len(updatedFrom) > 0 {
			body["updatedFrom"] = updatedFrom
		}
		payloadBytes, err := json.Marshal(body)
		if err != nil {
			continue
		}
		sig := saasutil.HMACSHA256Hex(wh.Secret, payloadBytes)
		headers := map[string]string{
			"Linear-Event":     resourceType,
			"Linear-Delivery":  store.NewUUIDv7(),
			"Linear-Signature": sig,
			"User-Agent":       "Linear-Webhook",
		}
		t.webhooks.DispatchAsync(wh.ID, resourceType+"."+action, wh.URL, payloadBytes, headers)
	}
}

func webhookMatchesResource(resourceTypes []string, resourceType string) bool {
	if len(resourceTypes) == 0 {
		return true
	}
	for _, rt := range resourceTypes {
		if rt == "*" || strings.EqualFold(rt, resourceType) {
			return true
		}
	}
	return false
}

func issueWebhookData(iss Issue, snap *workspaceSnapshot) map[string]any {
	data := map[string]any{
		"id":            iss.ID,
		"identifier":    iss.Identifier,
		"number":        iss.Number,
		"title":         iss.Title,
		"description":   iss.Description,
		"priority":      iss.Priority,
		"priorityLabel": priorityLabel(iss.Priority),
		"teamId":        iss.TeamID,
		"stateId":       iss.StateID,
		"assigneeId":    nullableStr(iss.AssigneeID),
		"creatorId":     nullableStr(iss.CreatorID),
		"projectId":     nullableStr(iss.ProjectID),
		"labelIds":      iss.LabelIDs,
		"archivedAt":    nullableStr(iss.ArchivedAt),
		"createdAt":     iss.CreatedAt,
		"updatedAt":     iss.UpdatedAt,
	}
	if tm, ok := snap.teamsByID[iss.TeamID]; ok {
		data["team"] = map[string]any{"id": tm.ID, "key": tm.Key, "name": tm.Name}
	}
	if st, ok := snap.statesByID[iss.StateID]; ok {
		data["state"] = map[string]any{"id": st.ID, "name": st.Name, "type": st.Type, "color": st.Color}
	}
	return data
}

func commentWebhookData(c Comment, iss Issue) map[string]any {
	return map[string]any{
		"id":        c.ID,
		"body":      c.Body,
		"issueId":   c.IssueID,
		"userId":    nullableStr(c.UserID),
		"createdAt": c.CreatedAt,
		"updatedAt": c.UpdatedAt,
		"issue": map[string]any{
			"id":         iss.ID,
			"identifier": iss.Identifier,
			"title":      iss.Title,
			"teamId":     iss.TeamID,
		},
	}
}

// --- GraphQL Domain Object Wrappers ---

type payloadObj struct {
	tName  string
	fields map[string]any
}

func (p payloadObj) typeName() string { return p.tName }

func (p payloadObj) resolveField(_ *execCtx, f *gqlField, _ map[string]any) (any, error) {
	return p.fields[f.name], nil
}

type orgObj struct{ org Organization }

func (o orgObj) typeName() string { return "Organization" }

func (o orgObj) resolveField(ec *execCtx, f *gqlField, args map[string]any) (any, error) {
	switch f.name {
	case "id":
		return o.org.ID, nil
	case "name":
		return o.org.Name, nil
	case "urlKey":
		return o.org.URLKey, nil
	case "logoUrl":
		return nullableStr(o.org.LogoURL), nil
	case "userCount":
		return len(ec.snap.users), nil
	case "createdAt":
		return o.org.CreatedAt, nil
	case "updatedAt":
		return o.org.UpdatedAt, nil
	case "users":
		var items []identifiable
		for _, u := range ec.snap.users {
			items = append(items, userObj{u: u})
		}
		return paginateConnection("UserConnection", items, args), nil
	case "teams":
		var items []identifiable
		for _, tm := range ec.snap.teams {
			items = append(items, teamObj{tm: tm})
		}
		return paginateConnection("TeamConnection", items, args), nil
	default:
		return nil, nil
	}
}

type userObj struct{ u User }

func (u userObj) typeName() string { return "User" }
func (u userObj) cursorID() string { return u.u.ID }

func (u userObj) resolveField(ec *execCtx, f *gqlField, args map[string]any) (any, error) {
	switch f.name {
	case "id":
		return u.u.ID, nil
	case "name":
		return u.u.Name, nil
	case "displayName":
		return u.u.DisplayName, nil
	case "email":
		return u.u.Email, nil
	case "active":
		return u.u.Active, nil
	case "admin":
		return u.u.Admin, nil
	case "guest":
		return u.u.Guest, nil
	case "avatarUrl":
		return nullableStr(u.u.AvatarURL), nil
	case "url":
		return u.u.URL, nil
	case "isMe":
		return u.u.ID == ec.viewer.ID, nil
	case "createdAt":
		return u.u.CreatedAt, nil
	case "updatedAt":
		return u.u.UpdatedAt, nil
	case "organization":
		return orgObj{org: ec.snap.org}, nil
	case "assignedIssues":
		var items []identifiable
		for _, iss := range ec.snap.issues {
			if iss.AssigneeID == u.u.ID && iss.ArchivedAt == "" {
				items = append(items, issueObj{iss: iss})
			}
		}
		return paginateConnection("IssueConnection", items, args), nil
	default:
		return nil, nil
	}
}

type teamObj struct{ tm Team }

func (t teamObj) typeName() string { return "Team" }
func (t teamObj) cursorID() string { return t.tm.ID }

func (t teamObj) resolveField(ec *execCtx, f *gqlField, args map[string]any) (any, error) {
	switch f.name {
	case "id":
		return t.tm.ID, nil
	case "key":
		return t.tm.Key, nil
	case "name":
		return t.tm.Name, nil
	case "description":
		return nullableStr(t.tm.Description), nil
	case "private":
		return t.tm.Private, nil
	case "issueCount":
		count := 0
		for _, iss := range ec.snap.issues {
			if iss.TeamID == t.tm.ID && iss.ArchivedAt == "" {
				count++
			}
		}
		return count, nil
	case "createdAt":
		return t.tm.CreatedAt, nil
	case "updatedAt":
		return t.tm.UpdatedAt, nil
	case "organization":
		return orgObj{org: ec.snap.org}, nil
	case "states":
		var items []identifiable
		for _, ws := range ec.snap.states {
			if ws.TeamID == t.tm.ID {
				items = append(items, workflowStateObj{ws: ws})
			}
		}
		return paginateConnection("WorkflowStateConnection", items, args), nil
	case "issues":
		filter, _ := argMap(args, "filter")
		includeArchived, _ := argBool(args, "includeArchived")
		var items []identifiable
		for _, iss := range ec.snap.issues {
			if iss.TeamID != t.tm.ID {
				continue
			}
			if !includeArchived && iss.ArchivedAt != "" {
				continue
			}
			if matchesIssueFilter(iss, filter, ec.snap, ec.viewer.ID) {
				items = append(items, issueObj{iss: iss})
			}
		}
		return paginateConnection("IssueConnection", items, args), nil
	case "projects":
		var items []identifiable
		for _, p := range ec.snap.projects {
			for _, tid := range p.TeamIDs {
				if tid == t.tm.ID {
					items = append(items, projectObj{p: p})
					break
				}
			}
		}
		return paginateConnection("ProjectConnection", items, args), nil
	case "cycles":
		var items []identifiable
		for _, c := range ec.snap.cycles {
			if c.TeamID == t.tm.ID {
				items = append(items, cycleObj{c: c})
			}
		}
		return paginateConnection("CycleConnection", items, args), nil
	case "labels":
		var items []identifiable
		for _, lbl := range ec.snap.labels {
			if lbl.TeamID == "" || lbl.TeamID == t.tm.ID {
				items = append(items, labelObj{lbl: lbl})
			}
		}
		return paginateConnection("IssueLabelConnection", items, args), nil
	case "members":
		var items []identifiable
		for _, u := range ec.snap.users {
			items = append(items, userObj{u: u})
		}
		return paginateConnection("UserConnection", items, args), nil
	case "webhooks":
		var items []identifiable
		for _, wh := range ec.snap.webhooks {
			if wh.TeamID == "" || wh.TeamID == t.tm.ID {
				items = append(items, webhookObj{wh: wh})
			}
		}
		return paginateConnection("WebhookConnection", items, args), nil
	default:
		return nil, nil
	}
}

type workflowStateObj struct{ ws WorkflowState }

func (w workflowStateObj) typeName() string { return "WorkflowState" }
func (w workflowStateObj) cursorID() string { return w.ws.ID }

func (w workflowStateObj) resolveField(ec *execCtx, f *gqlField, args map[string]any) (any, error) {
	switch f.name {
	case "id":
		return w.ws.ID, nil
	case "name":
		return w.ws.Name, nil
	case "type":
		return w.ws.Type, nil
	case "color":
		return w.ws.Color, nil
	case "description":
		return nullableStr(w.ws.Description), nil
	case "position":
		return w.ws.Position, nil
	case "createdAt":
		return w.ws.CreatedAt, nil
	case "updatedAt":
		return w.ws.UpdatedAt, nil
	case "team":
		if tm, ok := ec.snap.teamsByID[w.ws.TeamID]; ok {
			return teamObj{tm: tm}, nil
		}
		return nil, nil
	case "issues":
		var items []identifiable
		for _, iss := range ec.snap.issues {
			if iss.StateID == w.ws.ID && iss.ArchivedAt == "" {
				items = append(items, issueObj{iss: iss})
			}
		}
		return paginateConnection("IssueConnection", items, args), nil
	default:
		return nil, nil
	}
}

type labelObj struct{ lbl IssueLabel }

func (l labelObj) typeName() string { return "IssueLabel" }
func (l labelObj) cursorID() string { return l.lbl.ID }

func (l labelObj) resolveField(ec *execCtx, f *gqlField, _ map[string]any) (any, error) {
	switch f.name {
	case "id":
		return l.lbl.ID, nil
	case "name":
		return l.lbl.Name, nil
	case "color":
		return l.lbl.Color, nil
	case "description":
		return nullableStr(l.lbl.Description), nil
	case "createdAt":
		return l.lbl.CreatedAt, nil
	case "updatedAt":
		return l.lbl.UpdatedAt, nil
	case "team":
		if l.lbl.TeamID != "" {
			if tm, ok := ec.snap.teamsByID[l.lbl.TeamID]; ok {
				return teamObj{tm: tm}, nil
			}
		}
		return nil, nil
	default:
		return nil, nil
	}
}

type projectObj struct{ p Project }

func (p projectObj) typeName() string { return "Project" }
func (p projectObj) cursorID() string { return p.p.ID }

func (p projectObj) resolveField(ec *execCtx, f *gqlField, args map[string]any) (any, error) {
	switch f.name {
	case "id":
		return p.p.ID, nil
	case "name":
		return p.p.Name, nil
	case "description":
		return p.p.Description, nil
	case "slugId":
		return p.p.SlugID, nil
	case "state":
		return p.p.State, nil
	case "progress":
		return p.p.Progress, nil
	case "startDate":
		return nullableStr(p.p.StartDate), nil
	case "targetDate":
		return nullableStr(p.p.TargetDate), nil
	case "url":
		return p.p.URL, nil
	case "archivedAt":
		return nullableStr(p.p.ArchivedAt), nil
	case "createdAt":
		return p.p.CreatedAt, nil
	case "updatedAt":
		return p.p.UpdatedAt, nil
	case "lead":
		if p.p.LeadID != "" {
			if u, ok := ec.snap.usersByID[p.p.LeadID]; ok {
				return userObj{u: u}, nil
			}
		}
		return nil, nil
	case "teams":
		var items []identifiable
		for _, tid := range p.p.TeamIDs {
			if tm, ok := ec.snap.teamsByID[tid]; ok {
				items = append(items, teamObj{tm: tm})
			}
		}
		return paginateConnection("TeamConnection", items, args), nil
	case "issues":
		var items []identifiable
		for _, iss := range ec.snap.issues {
			if iss.ProjectID == p.p.ID && iss.ArchivedAt == "" {
				items = append(items, issueObj{iss: iss})
			}
		}
		return paginateConnection("IssueConnection", items, args), nil
	default:
		return nil, nil
	}
}

type cycleObj struct{ c Cycle }

func (c cycleObj) typeName() string { return "Cycle" }
func (c cycleObj) cursorID() string { return c.c.ID }

func (c cycleObj) resolveField(ec *execCtx, f *gqlField, args map[string]any) (any, error) {
	switch f.name {
	case "id":
		return c.c.ID, nil
	case "number":
		return c.c.Number, nil
	case "name":
		return nullableStr(c.c.Name), nil
	case "description":
		return nullableStr(c.c.Description), nil
	case "startsAt":
		return c.c.StartsAt, nil
	case "endsAt":
		return c.c.EndsAt, nil
	case "progress":
		return c.c.Progress, nil
	case "createdAt":
		return c.c.CreatedAt, nil
	case "updatedAt":
		return c.c.UpdatedAt, nil
	case "team":
		if tm, ok := ec.snap.teamsByID[c.c.TeamID]; ok {
			return teamObj{tm: tm}, nil
		}
		return nil, nil
	case "issues":
		var items []identifiable
		for _, iss := range ec.snap.issues {
			if iss.CycleID == c.c.ID && iss.ArchivedAt == "" {
				items = append(items, issueObj{iss: iss})
			}
		}
		return paginateConnection("IssueConnection", items, args), nil
	default:
		return nil, nil
	}
}

type issueObj struct{ iss Issue }

func (i issueObj) typeName() string { return "Issue" }
func (i issueObj) cursorID() string { return i.iss.ID }

func (i issueObj) resolveField(ec *execCtx, f *gqlField, args map[string]any) (any, error) {
	switch f.name {
	case "id":
		return i.iss.ID, nil
	case "identifier":
		return i.iss.Identifier, nil
	case "number":
		return i.iss.Number, nil
	case "title":
		return i.iss.Title, nil
	case "description":
		return nullableStr(i.iss.Description), nil
	case "priority":
		return i.iss.Priority, nil
	case "priorityLabel":
		return priorityLabel(i.iss.Priority), nil
	case "estimate":
		if i.iss.Estimate == nil {
			return nil, nil
		}
		return *i.iss.Estimate, nil
	case "dueDate":
		return nullableStr(i.iss.DueDate), nil
	case "url":
		return i.iss.URL, nil
	case "branchName":
		return i.iss.BranchName, nil
	case "archivedAt":
		return nullableStr(i.iss.ArchivedAt), nil
	case "trashed":
		return i.iss.Trashed, nil
	case "startedAt":
		return nullableStr(i.iss.StartedAt), nil
	case "completedAt":
		return nullableStr(i.iss.CompletedAt), nil
	case "canceledAt":
		return nullableStr(i.iss.CanceledAt), nil
	case "createdAt":
		return i.iss.CreatedAt, nil
	case "updatedAt":
		return i.iss.UpdatedAt, nil
	case "team":
		if tm, ok := ec.snap.teamsByID[i.iss.TeamID]; ok {
			return teamObj{tm: tm}, nil
		}
		return nil, nil
	case "state":
		if ws, ok := ec.snap.statesByID[i.iss.StateID]; ok {
			return workflowStateObj{ws: ws}, nil
		}
		return nil, nil
	case "assignee":
		if i.iss.AssigneeID != "" {
			if u, ok := ec.snap.usersByID[i.iss.AssigneeID]; ok {
				return userObj{u: u}, nil
			}
		}
		return nil, nil
	case "creator":
		if i.iss.CreatorID != "" {
			if u, ok := ec.snap.usersByID[i.iss.CreatorID]; ok {
				return userObj{u: u}, nil
			}
		}
		return nil, nil
	case "project":
		if i.iss.ProjectID != "" {
			if p, ok := ec.snap.projectsByID[i.iss.ProjectID]; ok {
				return projectObj{p: p}, nil
			}
		}
		return nil, nil
	case "cycle":
		if i.iss.CycleID != "" {
			if c, ok := ec.snap.cyclesByID[i.iss.CycleID]; ok {
				return cycleObj{c: c}, nil
			}
		}
		return nil, nil
	case "parent":
		if i.iss.ParentID != "" {
			if parent, ok := ec.snap.issuesByID[i.iss.ParentID]; ok {
				return issueObj{iss: parent}, nil
			}
		}
		return nil, nil
	case "children":
		var items []identifiable
		for _, child := range ec.snap.issues {
			if child.ParentID == i.iss.ID && child.ArchivedAt == "" {
				items = append(items, issueObj{iss: child})
			}
		}
		return paginateConnection("IssueConnection", items, args), nil
	case "labels":
		var items []identifiable
		for _, lid := range i.iss.LabelIDs {
			if lbl, ok := ec.snap.labelsByID[lid]; ok {
				items = append(items, labelObj{lbl: lbl})
			}
		}
		return paginateConnection("IssueLabelConnection", items, args), nil
	case "comments":
		var items []identifiable
		for _, c := range ec.snap.comments {
			if c.IssueID == i.iss.ID {
				items = append(items, commentObj{c: c})
			}
		}
		return paginateConnection("CommentConnection", items, args), nil
	default:
		return nil, nil
	}
}

type commentObj struct{ c Comment }

func (c commentObj) typeName() string { return "Comment" }
func (c commentObj) cursorID() string { return c.c.ID }

func (c commentObj) resolveField(ec *execCtx, f *gqlField, _ map[string]any) (any, error) {
	switch f.name {
	case "id":
		return c.c.ID, nil
	case "body":
		return c.c.Body, nil
	case "url":
		return c.c.URL, nil
	case "createdAt":
		return c.c.CreatedAt, nil
	case "updatedAt":
		return c.c.UpdatedAt, nil
	case "issue":
		if iss, ok := ec.snap.issuesByID[c.c.IssueID]; ok {
			return issueObj{iss: iss}, nil
		}
		return nil, nil
	case "user":
		if c.c.UserID != "" {
			if u, ok := ec.snap.usersByID[c.c.UserID]; ok {
				return userObj{u: u}, nil
			}
		}
		return nil, nil
	default:
		return nil, nil
	}
}

type webhookObj struct{ wh Webhook }

func (w webhookObj) typeName() string { return "Webhook" }
func (w webhookObj) cursorID() string { return w.wh.ID }

func (w webhookObj) resolveField(ec *execCtx, f *gqlField, _ map[string]any) (any, error) {
	switch f.name {
	case "id":
		return w.wh.ID, nil
	case "label":
		return nullableStr(w.wh.Label), nil
	case "url":
		return w.wh.URL, nil
	case "enabled":
		return w.wh.Enabled, nil
	case "secret":
		return w.wh.Secret, nil
	case "allPublicTeams":
		return w.wh.AllPublicTeams, nil
	case "resourceTypes":
		return w.wh.ResourceTypes, nil
	case "createdAt":
		return w.wh.CreatedAt, nil
	case "updatedAt":
		return w.wh.UpdatedAt, nil
	case "team":
		if w.wh.TeamID != "" {
			if tm, ok := ec.snap.teamsByID[w.wh.TeamID]; ok {
				return teamObj{tm: tm}, nil
			}
		}
		return nil, nil
	case "creator":
		if w.wh.CreatorID != "" {
			if u, ok := ec.snap.usersByID[w.wh.CreatorID]; ok {
				return userObj{u: u}, nil
			}
		}
		return nil, nil
	default:
		return nil, nil
	}
}

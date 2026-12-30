package monday

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

const (
	// DefaultAPIToken is the built-in Monday.com API token accepted via raw or Bearer Authorization headers.
	DefaultAPIToken = "eyJhbGci.simverse_monday_token"
	// DefaultOAuthClientID is the built-in OAuth 2.0 client_id for POST /oauth2/token.
	DefaultOAuthClientID = "simverse-monday-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 client_secret for POST /oauth2/token.
	DefaultOAuthClientSecret = "simverse-monday-secret"
	// DefaultAccountID is the default numeric account_id returned in Monday.com GraphQL responses.
	DefaultAccountID int64 = 100001
	// DefaultUserID is the default authenticated user ID returned by the me query.
	DefaultUserID = "1001"
	// DefaultUserName is the default authenticated user display name.
	DefaultUserName = "Simverse Admin"
	// DefaultUserEmail is the default authenticated user email address.
	DefaultUserEmail = "admin@simverse.local"
	// DefaultAPIVersion is the default Monday.com API-Version echoed when the header is omitted.
	DefaultAPIVersion = "2025-01"
	// DefaultWebhookSigningSecret is the default signing secret used for outbound webhook signatures.
	DefaultWebhookSigningSecret = "simverse-monday-signing-secret"

	kindWorkspace = "workspace"
	kindBoard     = "board"
	kindItem      = "item"
	kindUpdate    = "update"
	kindWebhook   = "webhook"
	kindMeta      = "meta"
	seqKey        = "seq"

	defaultPageLimit = 25
	maxPageLimit     = 500
	seqStart         = int64(1000000)
)

var defaultOAuthScopes = []string{
	"me:read",
	"workspaces:read",
	"workspaces:write",
	"boards:read",
	"boards:write",
	"updates:read",
	"updates:write",
	"webhooks:read",
	"webhooks:write",
}

// Compile-time check that Twin satisfies core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

// Twin emulates the Monday.com GraphQL API v2, OAuth 2.0 token issuance, and board webhooks.
type Twin struct {
	tld             string
	repo            *store.RecordRepository
	auth            *saasutil.AuthStore
	webhooks        *saasutil.WebhookDispatcher
	challengeClient *http.Client

	mu sync.Mutex
}

// New constructs a persistent Monday.com SaaS twin backed by st.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("monday")
	defaults := []saasutil.Credential{
		{
			ID:       "default-monday-api-token",
			Kind:     saasutil.AuthKindAPIKey,
			Token:    DefaultAPIToken,
			Owner:    DefaultUserName,
			Email:    DefaultUserEmail,
			TenantID: strconv.FormatInt(DefaultAccountID, 10),
			Scopes:   append([]string(nil), defaultOAuthScopes...),
			Metadata: map[string]string{
				"user_id": DefaultUserID,
				"title":   "Platform Administrator",
			},
		},
		{
			ID:           "default-monday-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        DefaultUserName,
			Email:        DefaultUserEmail,
			TenantID:     strconv.FormatInt(DefaultAccountID, 10),
			Scopes:       append([]string(nil), defaultOAuthScopes...),
		},
	}
	return &Twin{
		tld:      strings.TrimPrefix(strings.TrimSpace(tld), "."),
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaults),
		webhooks: saasutil.NewWebhookDispatcher(repo),
		challengeClient: &http.Client{
			Timeout: 3 * time.Second,
		},
	}
}

// Name returns the canonical Simverse SaaS twin identifier.
func (t *Twin) Name() string { return "monday" }

// Hostnames returns the virtual hostnames routed to the Monday.com twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"monday." + t.tld,
		"api.monday." + t.tld,
	}
}

// Handler returns the HTTP handler serving /v2, /oauth2/token, and /health.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset clears all persisted Monday.com domain records, credentials, and webhook logs.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// Seed populates initial Monday.com credentials, workspaces, boards, items, updates, and webhooks.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindAPIKey); err != nil {
		return fmt.Errorf("seed monday auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedUpdate struct {
		ID        string `json:"id"`
		ItemID    string `json:"item_id"`
		Body      string `json:"body"`
		TextBody  string `json:"text_body"`
		CreatorID string `json:"creator_id"`
		CreatedAt string `json:"created_at"`
	}
	type seedItem struct {
		ID           string         `json:"id"`
		BoardID      string         `json:"board_id"`
		GroupID      string         `json:"group_id"`
		Name         string         `json:"name"`
		State        string         `json:"state"`
		ColumnValues map[string]any `json:"column_values"`
		CreatorID    string         `json:"creator_id"`
		CreatedAt    string         `json:"created_at"`
		Updates      []seedUpdate   `json:"updates"`
	}
	type seedBoard struct {
		ID              string     `json:"id"`
		Name            string     `json:"name"`
		Description     string     `json:"description"`
		BoardKind       string     `json:"board_kind"`
		State           string     `json:"state"`
		WorkspaceID     string     `json:"workspace_id"`
		ItemTerminology string     `json:"item_terminology"`
		Columns         []Column   `json:"columns"`
		Groups          []Group    `json:"groups"`
		Items           []seedItem `json:"items"`
	}
	type seedWebhook struct {
		ID            string `json:"id"`
		BoardID       string `json:"board_id"`
		Event         string `json:"event"`
		URL           string `json:"url"`
		Config        string `json:"config"`
		SigningSecret string `json:"signing_secret"`
	}

	var seed struct {
		Workspaces []Workspace   `json:"workspaces"`
		Boards     []seedBoard   `json:"boards"`
		Items      []seedItem    `json:"items"`
		Updates    []seedUpdate  `json:"updates"`
		Webhooks   []seedWebhook `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode monday seed: %w", err)
	}

	now := store.NowUTC()
	var maxSeenID int64

	trackID := func(id string) {
		if n, err := strconv.ParseInt(strings.TrimSpace(id), 10, 64); err == nil && n > maxSeenID {
			maxSeenID = n
		}
	}

	for _, ws := range seed.Workspaces {
		if ws.ID == "" {
			ws.ID = t.nextIDLocked(ctx)
		}
		trackID(ws.ID)
		if ws.Kind == "" {
			ws.Kind = "open"
		}
		if ws.State == "" {
			ws.State = "active"
		}
		if ws.CreatedAt == "" {
			ws.CreatedAt = now
		}
		if err := t.repo.Put(ctx, kindWorkspace, ws.ID, ws); err != nil {
			return err
		}
	}

	boardsByID := make(map[string]Board)
	putItem := func(boardID string, si seedItem) error {
		if si.BoardID == "" {
			si.BoardID = boardID
		}
		if si.ID == "" {
			si.ID = t.nextIDLocked(ctx)
		}
		trackID(si.ID)
		b, ok := boardsByID[si.BoardID]
		if !ok {
			if err := t.repo.Get(ctx, kindBoard, si.BoardID, &b); err == nil {
				boardsByID[b.ID] = b
				ok = true
			}
		}
		groupID := si.GroupID
		if groupID == "" && ok && len(b.Groups) > 0 {
			groupID = b.Groups[0].ID
		}
		if groupID == "" {
			groupID = "topics"
		}
		state := si.State
		if state == "" {
			state = "active"
		}
		createdAt := si.CreatedAt
		if createdAt == "" {
			createdAt = now
		}
		creatorID := si.CreatorID
		if creatorID == "" {
			creatorID = DefaultUserID
		}
		colVals := make(map[string]ColumnValue)
		for colID, rawVal := range si.ColumnValues {
			col := findBoardColumn(b, colID)
			if col.ID == "" {
				col = Column{ID: colID, Title: colID, Type: "text"}
			}
			colVals[colID] = normalizeColumnValue(col, rawVal)
		}
		item := Item{
			ID:           si.ID,
			Name:         si.Name,
			BoardID:      si.BoardID,
			GroupID:      groupID,
			State:        state,
			ColumnValues: colVals,
			CreatorID:    creatorID,
			CreatedAt:    createdAt,
			UpdatedAt:    createdAt,
		}
		if err := t.repo.Put(ctx, kindItem, item.ID, item); err != nil {
			return err
		}
		for _, su := range si.Updates {
			if su.ItemID == "" {
				su.ItemID = item.ID
			}
			if su.ID == "" {
				su.ID = t.nextIDLocked(ctx)
			}
			trackID(su.ID)
			uCreated := su.CreatedAt
			if uCreated == "" {
				uCreated = now
			}
			uCreator := su.CreatorID
			if uCreator == "" {
				uCreator = DefaultUserID
			}
			tb := su.TextBody
			if tb == "" {
				tb = stripHTML(su.Body)
			}
			upd := Update{
				ID:        su.ID,
				ItemID:    su.ItemID,
				Body:      su.Body,
				TextBody:  tb,
				CreatorID: uCreator,
				CreatedAt: uCreated,
				UpdatedAt: uCreated,
			}
			if err := t.repo.Put(ctx, kindUpdate, upd.ID, upd); err != nil {
				return err
			}
		}
		return nil
	}

	for _, sb := range seed.Boards {
		if sb.ID == "" {
			sb.ID = t.nextIDLocked(ctx)
		}
		trackID(sb.ID)
		kind := sb.BoardKind
		if kind == "" {
			kind = "public"
		}
		state := sb.State
		if state == "" {
			state = "active"
		}
		term := sb.ItemTerminology
		if term == "" {
			term = "items"
		}
		cols := sb.Columns
		if len(cols) == 0 {
			cols = defaultBoardColumns()
		} else {
			for i := range cols {
				if cols[i].SettingsStr == "" {
					cols[i].SettingsStr = "{}"
				}
			}
		}
		groups := sb.Groups
		if len(groups) == 0 {
			groups = defaultBoardGroups()
		} else {
			for i := range groups {
				if groups[i].Color == "" {
					groups[i].Color = "#579bfc"
				}
				if groups[i].Position == "" {
					groups[i].Position = strconv.Itoa(i + 1)
				}
			}
		}
		b := Board{
			ID:              sb.ID,
			Name:            sb.Name,
			Description:     sb.Description,
			BoardKind:       kind,
			State:           state,
			WorkspaceID:     sb.WorkspaceID,
			ItemTerminology: term,
			Columns:         cols,
			Groups:          groups,
			UpdatedAt:       now,
		}
		if err := t.repo.Put(ctx, kindBoard, b.ID, b); err != nil {
			return err
		}
		boardsByID[b.ID] = b
		for _, si := range sb.Items {
			if err := putItem(b.ID, si); err != nil {
				return err
			}
		}
	}

	for _, si := range seed.Items {
		if err := putItem(si.BoardID, si); err != nil {
			return err
		}
	}

	for _, su := range seed.Updates {
		if su.ID == "" {
			su.ID = t.nextIDLocked(ctx)
		}
		trackID(su.ID)
		uCreated := su.CreatedAt
		if uCreated == "" {
			uCreated = now
		}
		uCreator := su.CreatorID
		if uCreator == "" {
			uCreator = DefaultUserID
		}
		tb := su.TextBody
		if tb == "" {
			tb = stripHTML(su.Body)
		}
		upd := Update{
			ID:        su.ID,
			ItemID:    su.ItemID,
			Body:      su.Body,
			TextBody:  tb,
			CreatorID: uCreator,
			CreatedAt: uCreated,
			UpdatedAt: uCreated,
		}
		if err := t.repo.Put(ctx, kindUpdate, upd.ID, upd); err != nil {
			return err
		}
	}

	for _, sw := range seed.Webhooks {
		if sw.ID == "" {
			sw.ID = t.nextIDLocked(ctx)
		}
		trackID(sw.ID)
		secret := sw.SigningSecret
		if secret == "" {
			secret = DefaultWebhookSigningSecret
		}
		wh := Webhook{
			ID:            sw.ID,
			BoardID:       sw.BoardID,
			Event:         sw.Event,
			URL:           sw.URL,
			Config:        sw.Config,
			SigningSecret: secret,
			CreatedAt:     now,
		}
		if err := t.repo.Put(ctx, kindWebhook, wh.ID, wh); err != nil {
			return err
		}
	}

	if maxSeenID > 0 {
		t.bumpSeqLocked(ctx, maxSeenID+1)
	}
	return nil
}

// HTTP Routing & Authentication

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimRight(r.URL.Path, "/")
	if path == "" {
		path = "/"
	}

	switch path {
	case "/health":
		if r.Method != http.MethodGet {
			saasutil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{
				"errors": []map[string]any{{"message": "Method not allowed"}},
			})
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"service": "monday",
		})
		return

	case "/oauth2/token":
		t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
			TokenPrefix:   "eyJhbGci.simverse_monday_oauth_",
			RefreshPrefix: "mon_rt_",
			DefaultScope:  strings.Join(defaultOAuthScopes, " "),
			ExpiresIn:     3600,
		})
		return

	case "/v2":
		cred, ok := t.authenticate(r)
		if !ok {
			writeMondayAuthError(w)
			return
		}
		if r.Method != http.MethodPost {
			saasutil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{
				"errors": []map[string]any{{"message": "Method not allowed"}},
			})
			return
		}
		t.handleGraphQL(w, r, cred)
		return

	default:
		// Any other /v2/* path must still require auth first.
		if strings.HasPrefix(path, "/v2/") {
			if _, ok := t.authenticate(r); !ok {
				writeMondayAuthError(w)
				return
			}
		}
		saasutil.WriteJSON(w, http.StatusNotFound, map[string]any{
			"errors": []map[string]any{{"message": "Not found"}},
		})
	}
}

// authenticate validates Monday.com's documented Authorization header formats:
//   - Authorization: <api_token>          (raw token, primary documented scheme)
//   - Authorization: Bearer <token>       (OAuth2 / Bearer token)
//
// Any other scheme (such as Basic or Token) or missing/unknown/revoked/expired token fails.
func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, bool) {
	scheme, val := saasutil.ParseAuthHeader(r)
	if val == "" {
		return saasutil.Credential{}, false
	}
	var token string
	switch {
	case scheme == "":
		token = val
	case strings.EqualFold(scheme, "Bearer"):
		token = val
	default:
		return saasutil.Credential{}, false
	}
	return t.auth.ValidateToken(r.Context(), token)
}

func writeMondayAuthError(w http.ResponseWriter) {
	saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
		"errors": []string{"Not Authenticated"},
	})
}

func accountIDFromCred(cred saasutil.Credential) int64 {
	if cred.TenantID != "" {
		if n, err := strconv.ParseInt(strings.TrimSpace(cred.TenantID), 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return DefaultAccountID
}

func userFromCred(cred saasutil.Credential) User {
	uid := DefaultUserID
	title := "Platform Administrator"
	if cred.Metadata != nil {
		if v := strings.TrimSpace(cred.Metadata["user_id"]); v != "" {
			uid = v
		}
		if v := strings.TrimSpace(cred.Metadata["title"]); v != "" {
			title = v
		}
	}
	name := strings.TrimSpace(cred.Owner)
	if name == "" {
		name = DefaultUserName
	}
	email := strings.TrimSpace(cred.Email)
	if email == "" {
		email = DefaultUserEmail
	}
	accID := accountIDFromCred(cred)
	createdAt := cred.CreatedAt
	if createdAt == "" {
		createdAt = "2025-01-01T00:00:00Z"
	}
	return User{
		ID:      uid,
		Name:    name,
		Email:   email,
		Title:   title,
		IsAdmin: true,
		Enabled: true,
		Account: Account{
			ID:   strconv.FormatInt(accID, 10),
			Name: "Simverse Workspace",
			Slug: "simverse",
		},
		CreatedAt: createdAt,
	}
}

// GraphQL HTTP Handler & Execution

type gqlHTTPRequest struct {
	Query         string          `json:"query"`
	Variables     json.RawMessage `json:"variables"`
	OperationName string          `json:"operationName"`
}

type gqlError struct {
	Message    string         `json:"message"`
	Extensions map[string]any `json:"extensions,omitempty"`
}

func newGQLError(code, msg string) *gqlError {
	e := &gqlError{Message: msg}
	if code != "" {
		e.Extensions = map[string]any{"code": code}
	}
	return e
}

func (e *gqlError) Error() string { return e.Message }

type execContext struct {
	ctx       context.Context
	cred      saasutil.Credential
	user      User
	accountID int64
	frags     map[string]*gqlFragment
	vars      map[string]any
}

func (t *Twin) handleGraphQL(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	apiVersion := strings.TrimSpace(r.Header.Get("API-Version"))
	if apiVersion == "" {
		apiVersion = DefaultAPIVersion
	}
	w.Header().Set("API-Version", apiVersion)

	accountID := accountIDFromCred(cred)

	var req gqlHTTPRequest
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"errors": []gqlError{{Message: "Malformed JSON request body"}},
		})
		return
	}
	if strings.TrimSpace(req.Query) == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"errors": []gqlError{{Message: "No query string was present"}},
		})
		return
	}

	vars := make(map[string]any)
	trimmedVars := strings.TrimSpace(string(req.Variables))
	if trimmedVars != "" && trimmedVars != "null" {
		if strings.HasPrefix(trimmedVars, `"`) {
			var encoded string
			if err := json.Unmarshal(req.Variables, &encoded); err != nil {
				saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
					"errors": []gqlError{{Message: "Variables must be a valid JSON object"}},
				})
				return
			}
			if strings.TrimSpace(encoded) != "" {
				if err := json.Unmarshal([]byte(encoded), &vars); err != nil {
					saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
						"errors": []gqlError{{Message: "Variables must be a valid JSON object"}},
					})
					return
				}
			}
		} else {
			if err := json.Unmarshal(req.Variables, &vars); err != nil {
				saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
					"errors": []gqlError{{Message: "Variables must be a valid JSON object"}},
				})
				return
			}
		}
	}

	doc, err := parseGraphQL(req.Query)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"errors":     []gqlError{*newGQLError("ParseError", fmt.Sprintf("Parse error: %v", err))},
			"account_id": accountID,
		})
		return
	}

	op, err := selectOperation(doc, req.OperationName)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"errors":     []gqlError{*newGQLError("InvalidOperation", err.Error())},
			"account_id": accountID,
		})
		return
	}

	// Apply variable default values from operation signature.
	for _, vd := range op.VarDefs {
		if _, exists := vars[vd.Name]; !exists && vd.DefaultValue != nil {
			if val, ok := vd.DefaultValue.Resolve(vars); ok {
				vars[vd.Name] = val
			}
		}
	}

	ec := &execContext{
		ctx:       r.Context(),
		cred:      cred,
		user:      userFromCred(cred),
		accountID: accountID,
		frags:     doc.Fragments,
		vars:      vars,
	}

	rootType := "Query"
	if op.Type == "mutation" {
		rootType = "Mutation"
	}
	rootFields := expandSelections(op.SelectionSet, doc.Fragments, vars, rootType)
	data := make(map[string]any, len(rootFields))
	var gqlErrs []gqlError

	for _, sel := range rootFields {
		key := selectionKey(sel)
		var val any
		var execErr error
		if op.Type == "mutation" {
			val, execErr = t.execMutationField(ec, sel)
		} else {
			val, execErr = t.execQueryField(ec, sel)
		}
		if execErr != nil {
			var ge *gqlError
			if errors.As(execErr, &ge) {
				gqlErrs = append(gqlErrs, *ge)
			} else {
				gqlErrs = append(gqlErrs, *newGQLError("InternalError", execErr.Error()))
			}
			data[key] = nil
			continue
		}
		data[key] = val
	}

	if len(gqlErrs) > 0 {
		resp := map[string]any{
			"errors":     gqlErrs,
			"account_id": accountID,
		}
		if len(rootFields) > len(gqlErrs) {
			resp["data"] = data
		}
		saasutil.WriteJSON(w, http.StatusOK, resp)
		return
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"data":       data,
		"account_id": accountID,
	})
}

func selectOperation(doc *gqlDocument, opName string) (*gqlOperation, error) {
	opName = strings.TrimSpace(opName)
	if opName != "" {
		for _, op := range doc.Operations {
			if op.Name == opName {
				return op, nil
			}
		}
		return nil, fmt.Errorf("unknown operation named %q", opName)
	}
	if len(doc.Operations) == 1 {
		return doc.Operations[0], nil
	}
	return nil, fmt.Errorf("must provide operationName if query contains multiple operations")
}

// Root Query Resolvers

func (t *Twin) execQueryField(ec *execContext, sel *gqlSelection) (any, error) {
	args := resolveArgs(sel.Arguments, ec.vars)
	switch sel.Name {
	case "__typename":
		return "Query", nil

	case "me":
		return t.projectUser(ec, ec.user, sel.SelectionSet), nil

	case "workspaces":
		t.mu.Lock()
		all, err := t.listWorkspacesLocked(ec.ctx)
		t.mu.Unlock()
		if err != nil {
			return nil, err
		}
		idSet := toIDSet(argIDList(args, "ids"))
		wantKind := strings.ToLower(argString(args, "kind"))
		wantState := strings.ToLower(argString(args, "state"))
		if wantState == "" {
			wantState = "active"
		}
		filtered := make([]Workspace, 0, len(all))
		for _, ws := range all {
			if len(idSet) > 0 && !idSet[ws.ID] {
				continue
			}
			if wantKind != "" && !strings.EqualFold(ws.Kind, wantKind) {
				continue
			}
			if wantState != "all" && !strings.EqualFold(ws.State, wantState) {
				continue
			}
			filtered = append(filtered, ws)
		}
		filtered = slicePage(filtered, argInt(args, "page", 1), argInt(args, "limit", defaultPageLimit))
		out := make([]any, 0, len(filtered))
		for _, ws := range filtered {
			out = append(out, projectWorkspace(ec, ws, sel.SelectionSet))
		}
		return out, nil

	case "boards":
		t.mu.Lock()
		all, err := t.listBoardsLocked(ec.ctx)
		t.mu.Unlock()
		if err != nil {
			return nil, err
		}
		idSet := toIDSet(argIDList(args, "ids"))
		wsSet := toIDSet(argIDList(args, "workspace_ids"))
		wantKind := strings.ToLower(argString(args, "board_kind"))
		wantState := strings.ToLower(argString(args, "state"))
		if wantState == "" {
			wantState = "active"
		}
		filtered := make([]Board, 0, len(all))
		for _, b := range all {
			if len(idSet) > 0 && !idSet[b.ID] {
				continue
			}
			if len(wsSet) > 0 && !wsSet[b.WorkspaceID] {
				continue
			}
			if wantKind != "" && !strings.EqualFold(b.BoardKind, wantKind) {
				continue
			}
			if wantState != "all" && !strings.EqualFold(b.State, wantState) {
				continue
			}
			filtered = append(filtered, b)
		}
		filtered = slicePage(filtered, argInt(args, "page", 1), argInt(args, "limit", defaultPageLimit))
		out := make([]any, 0, len(filtered))
		for _, b := range filtered {
			proj, err := t.projectBoard(ec, b, sel.SelectionSet)
			if err != nil {
				return nil, err
			}
			out = append(out, proj)
		}
		return out, nil

	case "items":
		t.mu.Lock()
		all, err := t.listItemsLocked(ec.ctx)
		t.mu.Unlock()
		if err != nil {
			return nil, err
		}
		idSet := toIDSet(argIDList(args, "ids"))
		excludeNonActive := argBool(args, "exclude_nonactive", false)
		filtered := make([]Item, 0, len(all))
		for _, it := range all {
			if it.State == "deleted" {
				continue
			}
			if excludeNonActive && it.State != "active" {
				continue
			}
			if len(idSet) > 0 && !idSet[it.ID] {
				continue
			}
			filtered = append(filtered, it)
		}
		if argBool(args, "newest_first", false) {
			for i, j := 0, len(filtered)-1; i < j; i, j = i+1, j-1 {
				filtered[i], filtered[j] = filtered[j], filtered[i]
			}
		}
		filtered = slicePage(filtered, argInt(args, "page", 1), argInt(args, "limit", defaultPageLimit))
		out := make([]any, 0, len(filtered))
		for _, it := range filtered {
			proj, err := t.projectItem(ec, it, nil, sel.SelectionSet)
			if err != nil {
				return nil, err
			}
			out = append(out, proj)
		}
		return out, nil

	case "items_page_by_column_values":
		return t.resolveItemsPageByColumnValues(ec, args, sel.SelectionSet)

	case "next_items_page":
		return t.resolveNextItemsPage(ec, args, sel.SelectionSet)

	case "webhooks":
		boardID := argID(args, "board_id")
		if boardID == "" {
			return nil, newGQLError("InvalidArgumentException", "board_id is required")
		}
		t.mu.Lock()
		all, err := t.listWebhooksLocked(ec.ctx)
		t.mu.Unlock()
		if err != nil {
			return nil, err
		}
		out := make([]any, 0)
		for _, wh := range all {
			if wh.BoardID == boardID {
				out = append(out, projectWebhook(ec, wh, sel.SelectionSet))
			}
		}
		return out, nil

	case "updates":
		t.mu.Lock()
		all, err := t.listUpdatesLocked(ec.ctx)
		t.mu.Unlock()
		if err != nil {
			return nil, err
		}
		paged := slicePage(all, argInt(args, "page", 1), argInt(args, "limit", defaultPageLimit))
		out := make([]any, 0, len(paged))
		for _, u := range paged {
			out = append(out, projectUpdate(ec, u, sel.SelectionSet))
		}
		return out, nil

	default:
		return nil, newGQLError("InvalidField", fmt.Sprintf("Field '%s' doesn't exist on type 'Query'", sel.Name))
	}
}

// Root Mutation Resolvers

func (t *Twin) execMutationField(ec *execContext, sel *gqlSelection) (any, error) {
	args := resolveArgs(sel.Arguments, ec.vars)
	switch sel.Name {
	case "__typename":
		return "Mutation", nil

	case "create_workspace":
		name := strings.TrimSpace(argString(args, "name"))
		if name == "" {
			return nil, newGQLError("InvalidArgumentException", "name is required")
		}
		kind := strings.ToLower(strings.TrimSpace(argString(args, "kind")))
		if kind == "" {
			kind = "open"
		}
		if kind != "open" && kind != "closed" {
			return nil, newGQLError("InvalidArgumentException", fmt.Sprintf("invalid workspace kind %q", kind))
		}
		t.mu.Lock()
		ws := Workspace{
			ID:          t.nextIDLocked(ec.ctx),
			Name:        name,
			Kind:        kind,
			Description: argString(args, "description"),
			State:       "active",
			CreatedAt:   store.NowUTC(),
		}
		err := t.repo.Put(ec.ctx, kindWorkspace, ws.ID, ws)
		t.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return projectWorkspace(ec, ws, sel.SelectionSet), nil

	case "create_board":
		boardName := strings.TrimSpace(argString(args, "board_name"))
		if boardName == "" {
			return nil, newGQLError("InvalidArgumentException", "board_name is required")
		}
		boardKind := strings.ToLower(strings.TrimSpace(argString(args, "board_kind")))
		if boardKind == "" {
			boardKind = "public"
		}
		if boardKind != "public" && boardKind != "private" && boardKind != "share" {
			return nil, newGQLError("InvalidArgumentException", fmt.Sprintf("invalid board_kind %q", boardKind))
		}
		workspaceID := argID(args, "workspace_id")
		t.mu.Lock()
		if workspaceID != "" {
			var ws Workspace
			if err := t.repo.Get(ec.ctx, kindWorkspace, workspaceID, &ws); errors.Is(err, store.ErrNotFound) {
				t.mu.Unlock()
				return nil, newGQLError("ResourceNotFoundException", fmt.Sprintf("Workspace %s not found", workspaceID))
			} else if err != nil {
				t.mu.Unlock()
				return nil, err
			}
		}
		b := Board{
			ID:              t.nextIDLocked(ec.ctx),
			Name:            boardName,
			Description:     argString(args, "description"),
			BoardKind:       boardKind,
			State:           "active",
			WorkspaceID:     workspaceID,
			ItemTerminology: "items",
			Columns:         defaultBoardColumns(),
			Groups:          defaultBoardGroups(),
			UpdatedAt:       store.NowUTC(),
		}
		err := t.repo.Put(ec.ctx, kindBoard, b.ID, b)
		t.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return t.projectBoard(ec, b, sel.SelectionSet)

	case "create_group":
		boardID := argID(args, "board_id")
		groupName := strings.TrimSpace(argString(args, "group_name"))
		if boardID == "" || groupName == "" {
			return nil, newGQLError("InvalidArgumentException", "board_id and group_name are required")
		}
		color := strings.TrimSpace(argString(args, "group_color"))
		if color == "" {
			color = "#579bfc"
		}
		t.mu.Lock()
		var b Board
		if err := t.repo.Get(ec.ctx, kindBoard, boardID, &b); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			return nil, newGQLError("ResourceNotFoundException", fmt.Sprintf("Board %s not found", boardID))
		} else if err != nil {
			t.mu.Unlock()
			return nil, err
		}
		gid := uniqueGroupID(b.Groups, groupName)
		grp := Group{
			ID:       gid,
			Title:    groupName,
			Color:    color,
			Position: strconv.Itoa(len(b.Groups) + 1),
		}
		b.Groups = append(b.Groups, grp)
		b.UpdatedAt = store.NowUTC()
		err := t.repo.Put(ec.ctx, kindBoard, b.ID, b)
		t.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return t.projectGroup(ec, b, grp, sel.SelectionSet)

	case "create_column":
		boardID := argID(args, "board_id")
		title := strings.TrimSpace(argString(args, "title"))
		colType := strings.ToLower(strings.TrimSpace(argString(args, "column_type")))
		if boardID == "" || title == "" || colType == "" {
			return nil, newGQLError("InvalidArgumentException", "board_id, title, and column_type are required")
		}
		explicitID := strings.TrimSpace(argString(args, "id"))
		settingsStr := "{}"
		if defs, ok := args["defaults"]; ok && defs != nil {
			if s, ok := defs.(string); ok && strings.TrimSpace(s) != "" {
				settingsStr = s
			} else if b, err := json.Marshal(defs); err == nil {
				settingsStr = string(b)
			}
		}
		t.mu.Lock()
		var b Board
		if err := t.repo.Get(ec.ctx, kindBoard, boardID, &b); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			return nil, newGQLError("ResourceNotFoundException", fmt.Sprintf("Board %s not found", boardID))
		} else if err != nil {
			t.mu.Unlock()
			return nil, err
		}
		colID := explicitID
		if colID != "" {
			for _, existing := range b.Columns {
				if existing.ID == colID {
					t.mu.Unlock()
					return nil, newGQLError("ColumnAlreadyExistsException", fmt.Sprintf("Column %q already exists on board %s", colID, boardID))
				}
			}
		} else {
			colID = uniqueColumnID(b.Columns, title, colType)
		}
		col := Column{
			ID:          colID,
			Title:       title,
			Type:        colType,
			Description: argString(args, "description"),
			SettingsStr: settingsStr,
		}
		b.Columns = append(b.Columns, col)
		b.UpdatedAt = store.NowUTC()
		err := t.repo.Put(ec.ctx, kindBoard, b.ID, b)
		t.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return projectColumn(ec, col, sel.SelectionSet), nil

	case "create_item":
		boardID := argID(args, "board_id")
		itemName := strings.TrimSpace(argString(args, "item_name"))
		if boardID == "" || itemName == "" {
			return nil, newGQLError("InvalidArgumentException", "board_id and item_name are required")
		}
		groupID := strings.TrimSpace(argString(args, "group_id"))
		colValsInput, err := parseColumnValuesArg(args["column_values"])
		if err != nil {
			return nil, newGQLError("InvalidArgumentException", fmt.Sprintf("invalid column_values: %v", err))
		}

		t.mu.Lock()
		var b Board
		if err := t.repo.Get(ec.ctx, kindBoard, boardID, &b); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			return nil, newGQLError("ResourceNotFoundException", fmt.Sprintf("Board %s not found", boardID))
		} else if err != nil {
			t.mu.Unlock()
			return nil, err
		}
		var targetGroup Group
		if groupID == "" {
			if len(b.Groups) == 0 {
				b.Groups = defaultBoardGroups()
				_ = t.repo.Put(ec.ctx, kindBoard, b.ID, b)
			}
			targetGroup = b.Groups[0]
			groupID = targetGroup.ID
		} else {
			var found bool
			for _, g := range b.Groups {
				if g.ID == groupID && !g.Deleted {
					targetGroup = g
					found = true
					break
				}
			}
			if !found {
				t.mu.Unlock()
				return nil, newGQLError("ResourceNotFoundException", fmt.Sprintf("Group %q not found on board %s", groupID, boardID))
			}
		}

		colVals := make(map[string]ColumnValue)
		for colID, rawVal := range colValsInput {
			col := findBoardColumn(b, colID)
			if col.ID == "" {
				col = Column{ID: colID, Title: colID, Type: "text"}
			}
			colVals[colID] = normalizeColumnValue(col, rawVal)
		}
		now := store.NowUTC()
		item := Item{
			ID:           t.nextIDLocked(ec.ctx),
			Name:         itemName,
			BoardID:      b.ID,
			GroupID:      groupID,
			State:        "active",
			ColumnValues: colVals,
			CreatorID:    ec.user.ID,
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		if err := t.repo.Put(ec.ctx, kindItem, item.ID, item); err != nil {
			t.mu.Unlock()
			return nil, err
		}
		hooks, _ := t.listBoardWebhooksLocked(ec.ctx, b.ID)
		t.mu.Unlock()

		t.dispatchWebhooks(hooks, ec, b, "create_item", "create_pulse", "", map[string]any{
			"pulseId":   tryInt64(item.ID),
			"pulseName": item.Name,
			"groupId":   targetGroup.ID,
			"groupName": targetGroup.Title,
		})
		return t.projectItem(ec, item, &b, sel.SelectionSet)

	case "change_simple_column_value", "change_column_value":
		boardID := argID(args, "board_id")
		itemID := argID(args, "item_id")
		columnID := strings.TrimSpace(argString(args, "column_id"))
		if boardID == "" || itemID == "" || columnID == "" {
			return nil, newGQLError("InvalidArgumentException", "board_id, item_id, and column_id are required")
		}
		rawVal := args["value"]

		t.mu.Lock()
		var b Board
		if err := t.repo.Get(ec.ctx, kindBoard, boardID, &b); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			return nil, newGQLError("ResourceNotFoundException", fmt.Sprintf("Board %s not found", boardID))
		} else if err != nil {
			t.mu.Unlock()
			return nil, err
		}
		var item Item
		if err := t.repo.Get(ec.ctx, kindItem, itemID, &item); errors.Is(err, store.ErrNotFound) || item.State == "deleted" {
			t.mu.Unlock()
			return nil, newGQLError("ResourceNotFoundException", fmt.Sprintf("Item %s not found", itemID))
		} else if err != nil {
			t.mu.Unlock()
			return nil, err
		}
		if item.BoardID != b.ID {
			t.mu.Unlock()
			return nil, newGQLError("InvalidArgumentException", fmt.Sprintf("Item %s does not belong to board %s", itemID, boardID))
		}
		if columnID == "name" {
			prevName := item.Name
			item.Name = scalarToString(rawVal)
			item.UpdatedAt = store.NowUTC()
			if err := t.repo.Put(ec.ctx, kindItem, item.ID, item); err != nil {
				t.mu.Unlock()
				return nil, err
			}
			hooks, _ := t.listBoardWebhooksLocked(ec.ctx, b.ID)
			t.mu.Unlock()
			t.dispatchWebhooks(hooks, ec, b, "change_name", "update_name", "name", map[string]any{
				"pulseId":       tryInt64(item.ID),
				"pulseName":     item.Name,
				"value":         map[string]any{"name": item.Name},
				"previousValue": map[string]any{"name": prevName},
			})
			return t.projectItem(ec, item, &b, sel.SelectionSet)
		}

		col := findBoardColumn(b, columnID)
		if col.ID == "" {
			t.mu.Unlock()
			return nil, newGQLError("InvalidColumnIdException", fmt.Sprintf("Column %q not found on board %s", columnID, boardID))
		}
		if item.ColumnValues == nil {
			item.ColumnValues = make(map[string]ColumnValue)
		}
		prevCV := item.ColumnValues[col.ID]
		newCV := normalizeColumnValue(col, rawVal)
		item.ColumnValues[col.ID] = newCV
		item.UpdatedAt = store.NowUTC()
		if err := t.repo.Put(ec.ctx, kindItem, item.ID, item); err != nil {
			t.mu.Unlock()
			return nil, err
		}
		hooks, _ := t.listBoardWebhooksLocked(ec.ctx, b.ID)
		t.mu.Unlock()

		t.dispatchColumnChangeWebhooks(hooks, ec, b, item, col, prevCV, newCV)
		return t.projectItem(ec, item, &b, sel.SelectionSet)

	case "change_multiple_column_values":
		boardID := argID(args, "board_id")
		itemID := argID(args, "item_id")
		if boardID == "" || itemID == "" {
			return nil, newGQLError("InvalidArgumentException", "board_id and item_id are required")
		}
		colValsInput, err := parseColumnValuesArg(args["column_values"])
		if err != nil || len(colValsInput) == 0 {
			return nil, newGQLError("InvalidArgumentException", "column_values must be a valid non-empty JSON object")
		}

		t.mu.Lock()
		var b Board
		if err := t.repo.Get(ec.ctx, kindBoard, boardID, &b); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			return nil, newGQLError("ResourceNotFoundException", fmt.Sprintf("Board %s not found", boardID))
		} else if err != nil {
			t.mu.Unlock()
			return nil, err
		}
		var item Item
		if err := t.repo.Get(ec.ctx, kindItem, itemID, &item); errors.Is(err, store.ErrNotFound) || item.State == "deleted" {
			t.mu.Unlock()
			return nil, newGQLError("ResourceNotFoundException", fmt.Sprintf("Item %s not found", itemID))
		} else if err != nil {
			t.mu.Unlock()
			return nil, err
		}
		if item.BoardID != b.ID {
			t.mu.Unlock()
			return nil, newGQLError("InvalidArgumentException", fmt.Sprintf("Item %s does not belong to board %s", itemID, boardID))
		}
		if item.ColumnValues == nil {
			item.ColumnValues = make(map[string]ColumnValue)
		}

		type colChange struct {
			col  Column
			prev ColumnValue
			next ColumnValue
		}
		var changes []colChange

		// Validate all column IDs before applying any writes.
		keys := make([]string, 0, len(colValsInput))
		for k := range colValsInput {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, colID := range keys {
			if colID == "name" {
				continue
			}
			if findBoardColumn(b, colID).ID == "" {
				t.mu.Unlock()
				return nil, newGQLError("InvalidColumnIdException", fmt.Sprintf("Column %q not found on board %s", colID, boardID))
			}
		}

		for _, colID := range keys {
			rawVal := colValsInput[colID]
			if colID == "name" {
				item.Name = scalarToString(rawVal)
				continue
			}
			col := findBoardColumn(b, colID)
			prevCV := item.ColumnValues[col.ID]
			newCV := normalizeColumnValue(col, rawVal)
			item.ColumnValues[col.ID] = newCV
			changes = append(changes, colChange{col: col, prev: prevCV, next: newCV})
		}

		item.UpdatedAt = store.NowUTC()
		if err := t.repo.Put(ec.ctx, kindItem, item.ID, item); err != nil {
			t.mu.Unlock()
			return nil, err
		}
		hooks, _ := t.listBoardWebhooksLocked(ec.ctx, b.ID)
		t.mu.Unlock()

		for _, ch := range changes {
			t.dispatchColumnChangeWebhooks(hooks, ec, b, item, ch.col, ch.prev, ch.next)
		}
		return t.projectItem(ec, item, &b, sel.SelectionSet)

	case "move_item_to_group":
		itemID := argID(args, "item_id")
		groupID := strings.TrimSpace(argString(args, "group_id"))
		if itemID == "" || groupID == "" {
			return nil, newGQLError("InvalidArgumentException", "item_id and group_id are required")
		}
		t.mu.Lock()
		var item Item
		if err := t.repo.Get(ec.ctx, kindItem, itemID, &item); errors.Is(err, store.ErrNotFound) || item.State == "deleted" {
			t.mu.Unlock()
			return nil, newGQLError("ResourceNotFoundException", fmt.Sprintf("Item %s not found", itemID))
		} else if err != nil {
			t.mu.Unlock()
			return nil, err
		}
		var b Board
		if err := t.repo.Get(ec.ctx, kindBoard, item.BoardID, &b); err != nil {
			t.mu.Unlock()
			return nil, newGQLError("ResourceNotFoundException", fmt.Sprintf("Board %s not found", item.BoardID))
		}
		var destGroup Group
		found := false
		for _, g := range b.Groups {
			if g.ID == groupID && !g.Deleted {
				destGroup = g
				found = true
				break
			}
		}
		if !found {
			t.mu.Unlock()
			return nil, newGQLError("ResourceNotFoundException", fmt.Sprintf("Group %q not found on board %s", groupID, b.ID))
		}
		prevGroupID := item.GroupID
		item.GroupID = groupID
		item.UpdatedAt = store.NowUTC()
		if err := t.repo.Put(ec.ctx, kindItem, item.ID, item); err != nil {
			t.mu.Unlock()
			return nil, err
		}
		hooks, _ := t.listBoardWebhooksLocked(ec.ctx, b.ID)
		t.mu.Unlock()

		t.dispatchWebhooks(hooks, ec, b, "move_item_to_group", "move_pulse_into_group", "", map[string]any{
			"pulseId":         tryInt64(item.ID),
			"pulseName":       item.Name,
			"sourceGroupId":   prevGroupID,
			"destGroupId":     destGroup.ID,
			"destGroup":       map[string]any{"id": destGroup.ID, "title": destGroup.Title},
			"groupId":         destGroup.ID,
			"groupName":       destGroup.Title,
		})
		return t.projectItem(ec, item, &b, sel.SelectionSet)

	case "archive_item":
		itemID := argID(args, "item_id")
		if itemID == "" {
			return nil, newGQLError("InvalidArgumentException", "item_id is required")
		}
		t.mu.Lock()
		var item Item
		if err := t.repo.Get(ec.ctx, kindItem, itemID, &item); errors.Is(err, store.ErrNotFound) || item.State == "deleted" {
			t.mu.Unlock()
			return nil, newGQLError("ResourceNotFoundException", fmt.Sprintf("Item %s not found", itemID))
		} else if err != nil {
			t.mu.Unlock()
			return nil, err
		}
		item.State = "archived"
		item.UpdatedAt = store.NowUTC()
		if err := t.repo.Put(ec.ctx, kindItem, item.ID, item); err != nil {
			t.mu.Unlock()
			return nil, err
		}
		var b Board
		_ = t.repo.Get(ec.ctx, kindBoard, item.BoardID, &b)
		hooks, _ := t.listBoardWebhooksLocked(ec.ctx, item.BoardID)
		t.mu.Unlock()

		t.dispatchWebhooks(hooks, ec, b, "item_archived", "archive_pulse", "", map[string]any{
			"pulseId":   tryInt64(item.ID),
			"pulseName": item.Name,
			"groupId":   item.GroupID,
		})
		return t.projectItem(ec, item, &b, sel.SelectionSet)

	case "delete_item":
		itemID := argID(args, "item_id")
		if itemID == "" {
			return nil, newGQLError("InvalidArgumentException", "item_id is required")
		}
		t.mu.Lock()
		var item Item
		if err := t.repo.Get(ec.ctx, kindItem, itemID, &item); errors.Is(err, store.ErrNotFound) || item.State == "deleted" {
			t.mu.Unlock()
			return nil, newGQLError("ResourceNotFoundException", fmt.Sprintf("Item %s not found", itemID))
		} else if err != nil {
			t.mu.Unlock()
			return nil, err
		}
		var b Board
		_ = t.repo.Get(ec.ctx, kindBoard, item.BoardID, &b)
		hooks, _ := t.listBoardWebhooksLocked(ec.ctx, item.BoardID)
		if _, err := t.repo.Delete(ec.ctx, kindItem, item.ID); err != nil {
			t.mu.Unlock()
			return nil, err
		}
		t.mu.Unlock()

		item.State = "deleted"
		t.dispatchWebhooks(hooks, ec, b, "item_deleted", "delete_pulse", "", map[string]any{
			"pulseId":   tryInt64(item.ID),
			"pulseName": item.Name,
			"groupId":   item.GroupID,
		})
		return t.projectItem(ec, item, &b, sel.SelectionSet)

	case "create_update":
		itemID := argID(args, "item_id")
		body := argString(args, "body")
		if itemID == "" || strings.TrimSpace(body) == "" {
			return nil, newGQLError("InvalidArgumentException", "item_id and body are required")
		}
		t.mu.Lock()
		var item Item
		if err := t.repo.Get(ec.ctx, kindItem, itemID, &item); errors.Is(err, store.ErrNotFound) || item.State == "deleted" {
			t.mu.Unlock()
			return nil, newGQLError("ResourceNotFoundException", fmt.Sprintf("Item %s not found", itemID))
		} else if err != nil {
			t.mu.Unlock()
			return nil, err
		}
		now := store.NowUTC()
		upd := Update{
			ID:        t.nextIDLocked(ec.ctx),
			ItemID:    item.ID,
			Body:      body,
			TextBody:  stripHTML(body),
			CreatorID: ec.user.ID,
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := t.repo.Put(ec.ctx, kindUpdate, upd.ID, upd); err != nil {
			t.mu.Unlock()
			return nil, err
		}
		var b Board
		_ = t.repo.Get(ec.ctx, kindBoard, item.BoardID, &b)
		hooks, _ := t.listBoardWebhooksLocked(ec.ctx, item.BoardID)
		t.mu.Unlock()

		t.dispatchWebhooks(hooks, ec, b, "create_update", "create_update", "", map[string]any{
			"pulseId":  tryInt64(item.ID),
			"updateId": tryInt64(upd.ID),
			"body":     upd.Body,
			"textBody": upd.TextBody,
			"groupId":  item.GroupID,
		})
		return projectUpdate(ec, upd, sel.SelectionSet), nil

	case "create_webhook":
		boardID := argID(args, "board_id")
		targetURL := strings.TrimSpace(argString(args, "url"))
		event := strings.TrimSpace(argString(args, "event"))
		if boardID == "" || targetURL == "" || event == "" {
			return nil, newGQLError("InvalidArgumentException", "board_id, url, and event are required")
		}
		parsedURL, err := url.Parse(targetURL)
		if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
			return nil, newGQLError("InvalidArgumentException", "url must be a valid http or https URL")
		}
		configStr := ""
		if cfg, ok := args["config"]; ok && cfg != nil {
			if s, ok := cfg.(string); ok {
				configStr = s
			} else if rawCfg, err := json.Marshal(cfg); err == nil {
				configStr = string(rawCfg)
			}
		}

		// Verify board exists before performing network challenge (without holding lock during HTTP).
		t.mu.Lock()
		var b Board
		if err := t.repo.Get(ec.ctx, kindBoard, boardID, &b); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			return nil, newGQLError("ResourceNotFoundException", fmt.Sprintf("Board %s not found", boardID))
		} else if err != nil {
			t.mu.Unlock()
			return nil, err
		}
		t.mu.Unlock()

		// Monday.com challenge handshake: POST {"challenge":"..."} and expect {"challenge":"..."} back.
		if err := t.performWebhookChallenge(ec.ctx, targetURL); err != nil {
			return nil, newGQLError("WebhookValidationException", fmt.Sprintf("Failed to communicate with URL provided: %v", err))
		}

		t.mu.Lock()
		wh := Webhook{
			ID:            t.nextIDLocked(ec.ctx),
			BoardID:       boardID,
			Event:         event,
			URL:           targetURL,
			Config:        configStr,
			SigningSecret: DefaultWebhookSigningSecret,
			CreatedAt:     store.NowUTC(),
		}
		err = t.repo.Put(ec.ctx, kindWebhook, wh.ID, wh)
		t.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return projectWebhook(ec, wh, sel.SelectionSet), nil

	case "delete_webhook":
		id := argID(args, "id")
		if id == "" {
			return nil, newGQLError("InvalidArgumentException", "id is required")
		}
		t.mu.Lock()
		var wh Webhook
		if err := t.repo.Get(ec.ctx, kindWebhook, id, &wh); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			return nil, newGQLError("ResourceNotFoundException", fmt.Sprintf("Webhook %s not found", id))
		} else if err != nil {
			t.mu.Unlock()
			return nil, err
		}
		if _, err := t.repo.Delete(ec.ctx, kindWebhook, id); err != nil {
			t.mu.Unlock()
			return nil, err
		}
		t.mu.Unlock()
		return projectWebhook(ec, wh, sel.SelectionSet), nil

	default:
		return nil, newGQLError("InvalidField", fmt.Sprintf("Field '%s' doesn't exist on type 'Mutation'", sel.Name))
	}
}

// Pagination & Filtering for items_page, items_page_by_column_values, and next_items_page

type colFilterSpec struct {
	ColumnID     string   `json:"c"`
	ColumnValues []string `json:"v"`
}

type pageCursor struct {
	BoardID string          `json:"b"`
	GroupID string          `json:"g,omitempty"`
	Offset  int             `json:"o"`
	Filters []colFilterSpec `json:"f,omitempty"`
}

func encodeCursor(pc pageCursor) string {
	b, _ := json.Marshal(pc)
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(raw string) (pageCursor, error) {
	var pc pageCursor
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return pc, fmt.Errorf("invalid cursor")
	}
	if err := json.Unmarshal(b, &pc); err != nil || pc.BoardID == "" {
		return pc, fmt.Errorf("invalid cursor")
	}
	return pc, nil
}

func (t *Twin) resolveItemsPageByColumnValues(ec *execContext, args map[string]any, sels []*gqlSelection) (any, error) {
	boardID := argID(args, "board_id")
	cursorStr := strings.TrimSpace(argString(args, "cursor"))
	limit := clampLimit(argInt(args, "limit", defaultPageLimit))

	var offset int
	var filters []colFilterSpec
	if cursorStr != "" {
		pc, err := decodeCursor(cursorStr)
		if err != nil {
			return nil, newGQLError("InvalidArgumentException", err.Error())
		}
		if boardID == "" {
			boardID = pc.BoardID
		}
		offset = pc.Offset
		filters = pc.Filters
	} else {
		if boardID == "" {
			return nil, newGQLError("InvalidArgumentException", "board_id is required")
		}
		var err error
		filters, err = parseColumnFilters(args["columns"])
		if err != nil {
			return nil, newGQLError("InvalidArgumentException", err.Error())
		}
	}

	return t.buildItemsPage(ec, boardID, "", filters, offset, limit, sels)
}

func (t *Twin) resolveNextItemsPage(ec *execContext, args map[string]any, sels []*gqlSelection) (any, error) {
	cursorStr := strings.TrimSpace(argString(args, "cursor"))
	if cursorStr == "" {
		return nil, newGQLError("InvalidArgumentException", "cursor is required")
	}
	pc, err := decodeCursor(cursorStr)
	if err != nil {
		return nil, newGQLError("InvalidArgumentException", err.Error())
	}
	limit := clampLimit(argInt(args, "limit", defaultPageLimit))
	return t.buildItemsPage(ec, pc.BoardID, pc.GroupID, pc.Filters, pc.Offset, limit, sels)
}

func (t *Twin) buildItemsPage(ec *execContext, boardID, groupID string, filters []colFilterSpec, offset, limit int, sels []*gqlSelection) (any, error) {
	t.mu.Lock()
	var b Board
	if err := t.repo.Get(ec.ctx, kindBoard, boardID, &b); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		return nil, newGQLError("ResourceNotFoundException", fmt.Sprintf("Board %s not found", boardID))
	} else if err != nil {
		t.mu.Unlock()
		return nil, err
	}
	allItems, err := t.listItemsLocked(ec.ctx)
	t.mu.Unlock()
	if err != nil {
		return nil, err
	}

	matched := make([]Item, 0)
	for _, it := range allItems {
		if it.BoardID != boardID || it.State != "active" {
			continue
		}
		if groupID != "" && it.GroupID != groupID {
			continue
		}
		if !itemMatchesFilters(it, filters) {
			continue
		}
		matched = append(matched, it)
	}

	page, hasMore := saasutil.PaginateSlice(matched, offset, limit)
	var nextCursor any = nil
	if hasMore {
		nextCursor = encodeCursor(pageCursor{
			BoardID: boardID,
			GroupID: groupID,
			Offset:  offset + len(page),
			Filters: filters,
		})
	}

	fields := expandSelections(sels, ec.frags, ec.vars, "ItemsResponse")
	out := make(map[string]any, len(fields))
	for _, f := range fields {
		key := selectionKey(f)
		switch f.Name {
		case "__typename":
			out[key] = "ItemsResponse"
		case "cursor":
			out[key] = nextCursor
		case "items":
			itemsOut := make([]any, 0, len(page))
			for _, it := range page {
				proj, err := t.projectItem(ec, it, &b, f.SelectionSet)
				if err != nil {
					return nil, err
				}
				itemsOut = append(itemsOut, proj)
			}
			out[key] = itemsOut
		default:
			out[key] = nil
		}
	}
	return out, nil
}

func parseColumnFilters(raw any) ([]colFilterSpec, error) {
	if raw == nil {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		if single, ok2 := raw.(map[string]any); ok2 {
			list = []any{single}
		} else {
			return nil, fmt.Errorf("columns must be a list of column filter objects")
		}
	}
	out := make([]colFilterSpec, 0, len(list))
	for _, elem := range list {
		m, ok := elem.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("each column filter must be an object")
		}
		cid := strings.TrimSpace(argString(m, "column_id"))
		if cid == "" {
			return nil, fmt.Errorf("column filter missing column_id")
		}
		var vals []string
		if rawVals, exists := m["column_values"]; exists && rawVals != nil {
			switch v := rawVals.(type) {
			case []any:
				for _, x := range v {
					if x == nil {
						vals = append(vals, "")
					} else {
						vals = append(vals, scalarToString(x))
					}
				}
			default:
				vals = append(vals, scalarToString(v))
			}
		} else if singleVal, exists := m["column_value"]; exists {
			if singleVal == nil {
				vals = append(vals, "")
			} else {
				vals = append(vals, scalarToString(singleVal))
			}
		}
		out = append(out, colFilterSpec{
			ColumnID:     cid,
			ColumnValues: vals,
		})
	}
	return out, nil
}

func itemMatchesFilters(it Item, filters []colFilterSpec) bool {
	for _, f := range filters {
		if len(f.ColumnValues) == 0 {
			continue
		}
		var actualText, actualVal string
		if f.ColumnID == "name" {
			actualText = it.Name
		} else if cv, ok := it.ColumnValues[f.ColumnID]; ok {
			actualText = cv.Text
			actualVal = cv.Value
		}
		matchedAny := false
		for _, want := range f.ColumnValues {
			if actualText == want {
				matchedAny = true
				break
			}
			if want != "" && actualVal != "" {
				// Also match raw JSON-encoded value or checkbox "true"/"false" convenience.
				if actualVal == want || (strings.EqualFold(want, "true") && actualText == "v") {
					matchedAny = true
					break
				}
			}
		}
		if !matchedAny {
			return false
		}
	}
	return true
}

// Selection Projectors

func (t *Twin) projectUser(ec *execContext, u User, sels []*gqlSelection) map[string]any {
	fields := expandSelections(sels, ec.frags, ec.vars, "User")
	out := make(map[string]any, len(fields))
	for _, f := range fields {
		key := selectionKey(f)
		switch f.Name {
		case "__typename":
			out[key] = "User"
		case "id":
			out[key] = u.ID
		case "name":
			out[key] = u.Name
		case "email":
			out[key] = u.Email
		case "title":
			out[key] = u.Title
		case "is_admin":
			out[key] = u.IsAdmin
		case "enabled":
			out[key] = u.Enabled
		case "created_at":
			out[key] = u.CreatedAt
		case "account":
			accFields := expandSelections(f.SelectionSet, ec.frags, ec.vars, "Account")
			am := make(map[string]any, len(accFields))
			for _, af := range accFields {
				ak := selectionKey(af)
				switch af.Name {
				case "__typename":
					am[ak] = "Account"
				case "id":
					am[ak] = u.Account.ID
				case "name":
					am[ak] = u.Account.Name
				case "slug":
					am[ak] = u.Account.Slug
				default:
					am[ak] = nil
				}
			}
			out[key] = am
		default:
			out[key] = nil
		}
	}
	return out
}

func projectWorkspace(ec *execContext, ws Workspace, sels []*gqlSelection) map[string]any {
	fields := expandSelections(sels, ec.frags, ec.vars, "Workspace")
	out := make(map[string]any, len(fields))
	for _, f := range fields {
		key := selectionKey(f)
		switch f.Name {
		case "__typename":
			out[key] = "Workspace"
		case "id":
			out[key] = ws.ID
		case "name":
			out[key] = ws.Name
		case "kind":
			out[key] = ws.Kind
		case "description":
			out[key] = ws.Description
		case "state":
			out[key] = ws.State
		case "created_at":
			out[key] = ws.CreatedAt
		default:
			out[key] = nil
		}
	}
	return out
}

func projectColumn(ec *execContext, c Column, sels []*gqlSelection) map[string]any {
	fields := expandSelections(sels, ec.frags, ec.vars, "Column")
	out := make(map[string]any, len(fields))
	for _, f := range fields {
		key := selectionKey(f)
		switch f.Name {
		case "__typename":
			out[key] = "Column"
		case "id":
			out[key] = c.ID
		case "title":
			out[key] = c.Title
		case "type":
			out[key] = c.Type
		case "description":
			out[key] = c.Description
		case "settings_str":
			out[key] = c.SettingsStr
		case "archived":
			out[key] = c.Archived
		case "width":
			if c.Width > 0 {
				out[key] = c.Width
			} else {
				out[key] = nil
			}
		default:
			out[key] = nil
		}
	}
	return out
}

func (t *Twin) projectGroup(ec *execContext, b Board, g Group, sels []*gqlSelection) (map[string]any, error) {
	fields := expandSelections(sels, ec.frags, ec.vars, "Group")
	out := make(map[string]any, len(fields))
	for _, f := range fields {
		key := selectionKey(f)
		switch f.Name {
		case "__typename":
			out[key] = "Group"
		case "id":
			out[key] = g.ID
		case "title":
			out[key] = g.Title
		case "color":
			out[key] = g.Color
		case "position":
			out[key] = g.Position
		case "archived":
			out[key] = g.Archived
		case "deleted":
			out[key] = g.Deleted
		case "items_page":
			fArgs := resolveArgs(f.Arguments, ec.vars)
			limit := clampLimit(argInt(fArgs, "limit", defaultPageLimit))
			offset := 0
			if cur := strings.TrimSpace(argString(fArgs, "cursor")); cur != "" {
				pc, err := decodeCursor(cur)
				if err != nil {
					return nil, newGQLError("InvalidArgumentException", err.Error())
				}
				offset = pc.Offset
			}
			page, err := t.buildItemsPage(ec, b.ID, g.ID, nil, offset, limit, f.SelectionSet)
			if err != nil {
				return nil, err
			}
			out[key] = page
		default:
			out[key] = nil
		}
	}
	return out, nil
}

func (t *Twin) projectBoard(ec *execContext, b Board, sels []*gqlSelection) (map[string]any, error) {
	fields := expandSelections(sels, ec.frags, ec.vars, "Board")
	out := make(map[string]any, len(fields))
	for _, f := range fields {
		key := selectionKey(f)
		switch f.Name {
		case "__typename":
			out[key] = "Board"
		case "id":
			out[key] = b.ID
		case "name":
			out[key] = b.Name
		case "description":
			out[key] = b.Description
		case "board_kind":
			out[key] = b.BoardKind
		case "state":
			out[key] = b.State
		case "workspace_id":
			if b.WorkspaceID == "" {
				out[key] = nil
			} else {
				out[key] = b.WorkspaceID
			}
		case "workspace":
			if b.WorkspaceID == "" {
				out[key] = nil
			} else {
				t.mu.Lock()
				var ws Workspace
				err := t.repo.Get(ec.ctx, kindWorkspace, b.WorkspaceID, &ws)
				t.mu.Unlock()
				if err == nil {
					out[key] = projectWorkspace(ec, ws, f.SelectionSet)
				} else {
					out[key] = nil
				}
			}
		case "item_terminology":
			out[key] = b.ItemTerminology
		case "updated_at":
			out[key] = b.UpdatedAt
		case "items_count":
			t.mu.Lock()
			all, _ := t.listItemsLocked(ec.ctx)
			t.mu.Unlock()
			cnt := 0
			for _, it := range all {
				if it.BoardID == b.ID && it.State == "active" {
					cnt++
				}
			}
			out[key] = cnt
		case "columns":
			fArgs := resolveArgs(f.Arguments, ec.vars)
			idSet := toIDSet(argIDList(fArgs, "ids"))
			typeSet := toLowerSet(argIDList(fArgs, "types"))
			colsOut := make([]any, 0, len(b.Columns))
			for _, c := range b.Columns {
				if len(idSet) > 0 && !idSet[c.ID] {
					continue
				}
				if len(typeSet) > 0 && !typeSet[strings.ToLower(c.Type)] {
					continue
				}
				colsOut = append(colsOut, projectColumn(ec, c, f.SelectionSet))
			}
			out[key] = colsOut
		case "groups":
			fArgs := resolveArgs(f.Arguments, ec.vars)
			idSet := toIDSet(argIDList(fArgs, "ids"))
			groupsOut := make([]any, 0, len(b.Groups))
			for _, g := range b.Groups {
				if g.Deleted {
					continue
				}
				if len(idSet) > 0 && !idSet[g.ID] {
					continue
				}
				pg, err := t.projectGroup(ec, b, g, f.SelectionSet)
				if err != nil {
					return nil, err
				}
				groupsOut = append(groupsOut, pg)
			}
			out[key] = groupsOut
		case "items_page":
			fArgs := resolveArgs(f.Arguments, ec.vars)
			limit := clampLimit(argInt(fArgs, "limit", defaultPageLimit))
			offset := 0
			var filters []colFilterSpec
			if cur := strings.TrimSpace(argString(fArgs, "cursor")); cur != "" {
				pc, err := decodeCursor(cur)
				if err != nil {
					return nil, newGQLError("InvalidArgumentException", err.Error())
				}
				offset = pc.Offset
				filters = pc.Filters
			} else if qp, ok := fArgs["query_params"].(map[string]any); ok {
				if rules, ok := qp["rules"].([]any); ok {
					for _, rr := range rules {
						if rm, ok := rr.(map[string]any); ok {
							cid := strings.TrimSpace(argString(rm, "column_id"))
							if cid == "" {
								continue
							}
							var vals []string
							if cv, ok := rm["compare_value"].([]any); ok {
								for _, v := range cv {
									vals = append(vals, scalarToString(v))
								}
							} else if v, exists := rm["compare_value"]; exists && v != nil {
								vals = append(vals, scalarToString(v))
							}
							filters = append(filters, colFilterSpec{ColumnID: cid, ColumnValues: vals})
						}
					}
				}
			}
			page, err := t.buildItemsPage(ec, b.ID, "", filters, offset, limit, f.SelectionSet)
			if err != nil {
				return nil, err
			}
			out[key] = page
		default:
			out[key] = nil
		}
	}
	return out, nil
}

func (t *Twin) projectItem(ec *execContext, it Item, cachedBoard *Board, sels []*gqlSelection) (map[string]any, error) {
	fields := expandSelections(sels, ec.frags, ec.vars, "Item")
	out := make(map[string]any, len(fields))

	loadBoard := func() Board {
		if cachedBoard != nil && cachedBoard.ID == it.BoardID {
			return *cachedBoard
		}
		t.mu.Lock()
		var b Board
		_ = t.repo.Get(ec.ctx, kindBoard, it.BoardID, &b)
		t.mu.Unlock()
		cachedBoard = &b
		return b
	}

	for _, f := range fields {
		key := selectionKey(f)
		switch f.Name {
		case "__typename":
			out[key] = "Item"
		case "id":
			out[key] = it.ID
		case "name":
			out[key] = it.Name
		case "state":
			out[key] = it.State
		case "creator_id":
			out[key] = it.CreatorID
		case "created_at":
			out[key] = it.CreatedAt
		case "updated_at":
			out[key] = it.UpdatedAt
		case "board":
			b := loadBoard()
			if b.ID == "" {
				out[key] = nil
			} else {
				pb, err := t.projectBoard(ec, b, f.SelectionSet)
				if err != nil {
					return nil, err
				}
				out[key] = pb
			}
		case "group":
			b := loadBoard()
			grp := Group{ID: it.GroupID, Title: it.GroupID, Color: "#579bfc", Position: "1"}
			for _, g := range b.Groups {
				if g.ID == it.GroupID {
					grp = g
					break
				}
			}
			pg, err := t.projectGroup(ec, b, grp, f.SelectionSet)
			if err != nil {
				return nil, err
			}
			out[key] = pg
		case "column_values":
			b := loadBoard()
			fArgs := resolveArgs(f.Arguments, ec.vars)
			idSet := toIDSet(argIDList(fArgs, "ids"))
			typeSet := toLowerSet(argIDList(fArgs, "types"))

			seen := make(map[string]bool)
			var cvs []ColumnValue
			for _, col := range b.Columns {
				if col.ID == "name" && !idSet["name"] {
					continue
				}
				seen[col.ID] = true
				if existing, ok := it.ColumnValues[col.ID]; ok {
					if existing.Type == "" {
						existing.Type = col.Type
					}
					cvs = append(cvs, existing)
				} else {
					cvs = append(cvs, ColumnValue{
						ID:   col.ID,
						Type: col.Type,
					})
				}
			}
			var extraKeys []string
			for k := range it.ColumnValues {
				if !seen[k] {
					extraKeys = append(extraKeys, k)
				}
			}
			sort.Strings(extraKeys)
			for _, k := range extraKeys {
				cvs = append(cvs, it.ColumnValues[k])
			}

			cvOut := make([]any, 0, len(cvs))
			for _, cv := range cvs {
				if len(idSet) > 0 && !idSet[cv.ID] {
					continue
				}
				if len(typeSet) > 0 && !typeSet[strings.ToLower(cv.Type)] {
					continue
				}
				cvOut = append(cvOut, projectColumnValue(ec, b, cv, f.SelectionSet))
			}
			out[key] = cvOut
		case "updates":
			fArgs := resolveArgs(f.Arguments, ec.vars)
			t.mu.Lock()
			allUpds, _ := t.listUpdatesLocked(ec.ctx)
			t.mu.Unlock()
			var matched []Update
			for _, u := range allUpds {
				if u.ItemID == it.ID {
					matched = append(matched, u)
				}
			}
			matched = slicePage(matched, argInt(fArgs, "page", 1), argInt(fArgs, "limit", defaultPageLimit))
			updsOut := make([]any, 0, len(matched))
			for _, u := range matched {
				updsOut = append(updsOut, projectUpdate(ec, u, f.SelectionSet))
			}
			out[key] = updsOut
		default:
			out[key] = nil
		}
	}
	return out, nil
}

func projectColumnValue(ec *execContext, b Board, cv ColumnValue, sels []*gqlSelection) map[string]any {
	fields := expandSelections(sels, ec.frags, ec.vars, "ColumnValue")
	out := make(map[string]any, len(fields))
	for _, f := range fields {
		key := selectionKey(f)
		switch f.Name {
		case "__typename":
			out[key] = "ColumnValue"
		case "id":
			out[key] = cv.ID
		case "type":
			out[key] = cv.Type
		case "text":
			out[key] = cv.Text
		case "value":
			if cv.Value == "" {
				out[key] = nil
			} else {
				out[key] = cv.Value
			}
		case "column":
			col := findBoardColumn(b, cv.ID)
			if col.ID == "" {
				col = Column{ID: cv.ID, Title: cv.ID, Type: cv.Type, SettingsStr: "{}"}
			}
			out[key] = projectColumn(ec, col, f.SelectionSet)
		default:
			out[key] = nil
		}
	}
	return out
}

func projectUpdate(ec *execContext, u Update, sels []*gqlSelection) map[string]any {
	fields := expandSelections(sels, ec.frags, ec.vars, "Update")
	out := make(map[string]any, len(fields))
	for _, f := range fields {
		key := selectionKey(f)
		switch f.Name {
		case "__typename":
			out[key] = "Update"
		case "id":
			out[key] = u.ID
		case "item_id":
			out[key] = u.ItemID
		case "body":
			out[key] = u.Body
		case "text_body":
			out[key] = u.TextBody
		case "creator_id":
			out[key] = u.CreatorID
		case "created_at":
			out[key] = u.CreatedAt
		case "updated_at":
			out[key] = u.UpdatedAt
		default:
			out[key] = nil
		}
	}
	return out
}

func projectWebhook(ec *execContext, wh Webhook, sels []*gqlSelection) map[string]any {
	fields := expandSelections(sels, ec.frags, ec.vars, "Webhook")
	out := make(map[string]any, len(fields))
	for _, f := range fields {
		key := selectionKey(f)
		switch f.Name {
		case "__typename":
			out[key] = "Webhook"
		case "id":
			out[key] = wh.ID
		case "board_id":
			out[key] = wh.BoardID
		case "event":
			out[key] = wh.Event
		case "config":
			if wh.Config == "" {
				out[key] = nil
			} else {
				out[key] = wh.Config
			}
		case "url":
			out[key] = wh.URL
		default:
			out[key] = nil
		}
	}
	return out
}

// Webhooks: Challenge Handshake & Signed Event Delivery

func (t *Twin) performWebhookChallenge(ctx context.Context, targetURL string) error {
	challenge := saasutil.RandomID("chal_", 16)
	body, _ := json.Marshal(map[string]string{"challenge": challenge})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "monday.com-webhooks/2.0")

	resp, err := t.challengeClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read challenge response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("endpoint returned status %d", resp.StatusCode)
	}
	var echoed struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(respBytes, &echoed); err != nil {
		return fmt.Errorf("invalid challenge response JSON")
	}
	if echoed.Challenge != challenge {
		return fmt.Errorf("challenge mismatch")
	}
	return nil
}

func (t *Twin) dispatchColumnChangeWebhooks(hooks []Webhook, ec *execContext, b Board, item Item, col Column, prevCV, newCV ColumnValue) {
	var valObj, prevObj any
	if newCV.Value != "" {
		_ = json.Unmarshal([]byte(newCV.Value), &valObj)
	}
	if prevCV.Value != "" {
		_ = json.Unmarshal([]byte(prevCV.Value), &prevObj)
	}
	extra := map[string]any{
		"pulseId":       tryInt64(item.ID),
		"pulseName":     item.Name,
		"groupId":       item.GroupID,
		"columnId":      col.ID,
		"columnType":    col.Type,
		"columnTitle":   col.Title,
		"value":         valObj,
		"previousValue": prevObj,
	}
	eventName := "change_column_value"
	if strings.EqualFold(col.Type, "status") || strings.EqualFold(col.Type, "color") {
		t.dispatchWebhooks(hooks, ec, b, "change_status_column_value", "update_column_value", col.ID, extra)
	}
	t.dispatchWebhooks(hooks, ec, b, eventName, "update_column_value", col.ID, extra)
}

func (t *Twin) dispatchWebhooks(hooks []Webhook, ec *execContext, b Board, eventName, mondayType, columnID string, extra map[string]any) {
	if len(hooks) == 0 {
		return
	}
	now := store.NowUTC()
	for _, wh := range hooks {
		if !webhookMatchesEvent(wh, eventName, columnID) {
			continue
		}
		ev := map[string]any{
			"app":            "monday",
			"type":           mondayType,
			"triggerTime":    now,
			"subscriptionId": tryInt64(wh.ID),
			"userId":         tryInt64(ec.user.ID),
			"boardId":        tryInt64(b.ID),
			"triggerUuid":    store.NewUUIDv7(),
		}
		for k, v := range extra {
			ev[k] = v
		}
		payloadBytes, err := json.Marshal(map[string]any{"event": ev})
		if err != nil {
			continue
		}
		secret := wh.SigningSecret
		if secret == "" {
			secret = DefaultWebhookSigningSecret
		}
		jwtToken := signMondayWebhookJWT(secret, ec.accountID, ec.user.ID)
		headers := map[string]string{
			"Authorization":      jwtToken,
			"X-Monday-Signature": "sha256=" + saasutil.HMACSHA256Hex(secret, payloadBytes),
			"User-Agent":         "monday.com-webhooks/2.0",
		}
		t.webhooks.DispatchAsync(wh.ID, eventName, wh.URL, payloadBytes, headers)
	}
}

func webhookMatchesEvent(wh Webhook, eventName, columnID string) bool {
	if wh.Event == "*" || strings.EqualFold(wh.Event, eventName) {
		return true
	}
	if eventName == "create_item" && strings.EqualFold(wh.Event, "create_pulse") {
		return true
	}
	if eventName == "change_column_value" && strings.EqualFold(wh.Event, "change_specific_column_value") && columnID != "" {
		if wh.Config == "" {
			return true
		}
		var cfg map[string]any
		if err := json.Unmarshal([]byte(wh.Config), &cfg); err == nil {
			if cid := strings.TrimSpace(argString(cfg, "columnId")); cid == "" || cid == columnID {
				return true
			}
		}
	}
	return false
}

// signMondayWebhookJWT builds a standard HS256 JWT signed with the webhook signing secret.
func signMondayWebhookJWT(secret string, accountID int64, userID string) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	now := time.Now().UTC().Unix()
	claims, _ := json.Marshal(map[string]any{
		"iat": now,
		"exp": now + 300,
		"dat": map[string]any{
			"client_id":  DefaultOAuthClientID,
			"user_id":    tryInt64(userID),
			"account_id": accountID,
		},
	})
	body := base64.RawURLEncoding.EncodeToString(claims)
	signingInput := hdr + "." + body
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig
}

// Persistence & Sequence Helpers

func (t *Twin) nextIDLocked(ctx context.Context) string {
	var st seqState
	if err := t.repo.Get(ctx, kindMeta, seqKey, &st); err != nil || st.Next < seqStart {
		st.Next = seqStart
	}
	id := st.Next
	st.Next++
	_ = t.repo.Put(ctx, kindMeta, seqKey, st)
	return strconv.FormatInt(id, 10)
}

func (t *Twin) bumpSeqLocked(ctx context.Context, minNext int64) {
	var st seqState
	if err := t.repo.Get(ctx, kindMeta, seqKey, &st); err != nil || st.Next < seqStart {
		st.Next = seqStart
	}
	if minNext > st.Next {
		st.Next = minNext
		_ = t.repo.Put(ctx, kindMeta, seqKey, st)
	}
}

func (t *Twin) listWorkspacesLocked(ctx context.Context) ([]Workspace, error) {
	recs, err := t.repo.List(ctx, kindWorkspace)
	if err != nil {
		return nil, err
	}
	out := make([]Workspace, 0, len(recs))
	for _, rec := range recs {
		var ws Workspace
		if err := json.Unmarshal(rec.Payload, &ws); err == nil {
			out = append(out, ws)
		}
	}
	return out, nil
}

func (t *Twin) listBoardsLocked(ctx context.Context) ([]Board, error) {
	recs, err := t.repo.List(ctx, kindBoard)
	if err != nil {
		return nil, err
	}
	out := make([]Board, 0, len(recs))
	for _, rec := range recs {
		var b Board
		if err := json.Unmarshal(rec.Payload, &b); err == nil {
			out = append(out, b)
		}
	}
	return out, nil
}

func (t *Twin) listItemsLocked(ctx context.Context) ([]Item, error) {
	recs, err := t.repo.List(ctx, kindItem)
	if err != nil {
		return nil, err
	}
	out := make([]Item, 0, len(recs))
	for _, rec := range recs {
		var it Item
		if err := json.Unmarshal(rec.Payload, &it); err == nil {
			out = append(out, it)
		}
	}
	return out, nil
}

func (t *Twin) listUpdatesLocked(ctx context.Context) ([]Update, error) {
	recs, err := t.repo.List(ctx, kindUpdate)
	if err != nil {
		return nil, err
	}
	out := make([]Update, 0, len(recs))
	for _, rec := range recs {
		var u Update
		if err := json.Unmarshal(rec.Payload, &u); err == nil {
			out = append(out, u)
		}
	}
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

func (t *Twin) listBoardWebhooksLocked(ctx context.Context, boardID string) ([]Webhook, error) {
	all, err := t.listWebhooksLocked(ctx)
	if err != nil {
		return nil, err
	}
	var out []Webhook
	for _, wh := range all {
		if wh.BoardID == boardID {
			out = append(out, wh)
		}
	}
	return out, nil
}

// Column Values & Domain Helpers

func defaultBoardColumns() []Column {
	return []Column{
		{ID: "name", Title: "Name", Type: "name", SettingsStr: "{}"},
		{ID: "person", Title: "Person", Type: "people", SettingsStr: "{}"},
		{ID: "status", Title: "Status", Type: "status", SettingsStr: `{"labels":{"0":"Working on it","1":"Done","2":"Stuck"}}`},
		{ID: "date4", Title: "Date", Type: "date", SettingsStr: "{}"},
	}
}

func defaultBoardGroups() []Group {
	return []Group{
		{ID: "topics", Title: "Topics", Color: "#579bfc", Position: "1"},
	}
}

func findBoardColumn(b Board, colID string) Column {
	for _, c := range b.Columns {
		if c.ID == colID {
			return c
		}
	}
	return Column{}
}

func uniqueGroupID(existing []Group, title string) string {
	base := slugifyID(title)
	if base == "" {
		base = "group"
	}
	used := make(map[string]bool, len(existing))
	for _, g := range existing {
		used[g.ID] = true
	}
	if !used[base] {
		return base
	}
	for i := 1; ; i++ {
		cand := fmt.Sprintf("%s_%d", base, i)
		if !used[cand] {
			return cand
		}
	}
}

func uniqueColumnID(existing []Column, title, colType string) string {
	base := slugifyID(title)
	if base == "" {
		base = slugifyID(colType)
	}
	if base == "" {
		base = "col"
	}
	used := make(map[string]bool, len(existing))
	for _, c := range existing {
		used[c.ID] = true
	}
	if !used[base] {
		return base
	}
	for i := 1; ; i++ {
		cand := fmt.Sprintf("%s_%d", base, i)
		if !used[cand] {
			return cand
		}
	}
}

func parseColumnValuesArg(raw any) (map[string]any, error) {
	if raw == nil {
		return nil, nil
	}
	switch v := raw.(type) {
	case map[string]any:
		return v, nil
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return nil, nil
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
			return nil, err
		}
		return out, nil
	default:
		return nil, fmt.Errorf("expected JSON string or object")
	}
}

func normalizeColumnValue(col Column, raw any) ColumnValue {
	cv := ColumnValue{
		ID:   col.ID,
		Type: col.Type,
	}
	if raw == nil {
		return cv
	}

	// If caller passed a pre-shaped {text, value} map from seed data, honor it directly.
	if m, ok := raw.(map[string]any); ok {
		if tStr, hasText := m["text"].(string); hasText {
			if vStr, hasVal := m["value"].(string); hasVal && len(m) <= 4 {
				cv.Text = tStr
				cv.Value = vStr
				return cv
			}
		}
	}

	// If raw is a JSON-encoded object string, decode into map for structured handling.
	parsed := raw
	if s, ok := raw.(string); ok {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			return cv
		}
		if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
			var m map[string]any
			if err := json.Unmarshal([]byte(trimmed), &m); err == nil {
				parsed = m
			}
		}
	}

	colType := strings.ToLower(col.Type)
	switch colType {
	case "status", "color":
		switch v := parsed.(type) {
		case map[string]any:
			lbl := argString(v, "label")
			if lbl == "" {
				lbl = argString(v, "index")
			}
			cv.Text = lbl
			b, _ := json.Marshal(v)
			cv.Value = string(b)
		default:
			lbl := scalarToString(v)
			cv.Text = lbl
			b, _ := json.Marshal(map[string]any{"label": lbl})
			cv.Value = string(b)
		}

	case "date":
		switch v := parsed.(type) {
		case map[string]any:
			d := argString(v, "date")
			tm := argString(v, "time")
			if tm != "" {
				cv.Text = strings.TrimSpace(d + " " + tm)
			} else {
				cv.Text = d
			}
			b, _ := json.Marshal(v)
			cv.Value = string(b)
		default:
			d := scalarToString(v)
			cv.Text = d
			b, _ := json.Marshal(map[string]any{"date": d})
			cv.Value = string(b)
		}

	case "checkbox":
		checked := false
		switch v := parsed.(type) {
		case bool:
			checked = v
		case map[string]any:
			c := strings.ToLower(argString(v, "checked"))
			checked = c == "true" || c == "1" || c == "v"
		default:
			c := strings.ToLower(scalarToString(v))
			checked = c == "true" || c == "1" || c == "v"
		}
		if checked {
			cv.Text = "v"
			cv.Value = `{"checked":"true"}`
		}

	case "numbers", "numeric":
		s := scalarToString(parsed)
		cv.Text = s
		b, _ := json.Marshal(s)
		cv.Value = string(b)

	default:
		switch v := parsed.(type) {
		case map[string]any:
			b, _ := json.Marshal(v)
			cv.Value = string(b)
			for _, k := range []string{"text", "label", "email", "url", "date"} {
				if val := argString(v, k); val != "" {
					cv.Text = val
					break
				}
			}
			if cv.Text == "" {
				if labels, ok := v["labels"].([]any); ok {
					parts := make([]string, 0, len(labels))
					for _, l := range labels {
						parts = append(parts, scalarToString(l))
					}
					cv.Text = strings.Join(parts, ", ")
				}
			}
			if cv.Text == "" {
				cv.Text = cv.Value
			}
		default:
			s := scalarToString(v)
			cv.Text = s
			b, _ := json.Marshal(s)
			cv.Value = string(b)
		}
	}
	return cv
}

var htmlTagRe = regexp.MustCompile(`<[^>]*>`)

func stripHTML(s string) string {
	return strings.TrimSpace(htmlTagRe.ReplaceAllString(s, ""))
}

// Argument Coercion Helpers

func scalarToString(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	default:
		b, err := json.Marshal(x)
		if err == nil {
			return string(b)
		}
		return fmt.Sprint(x)
	}
}

func argString(args map[string]any, key string) string {
	if args == nil {
		return ""
	}
	v, ok := args[key]
	if !ok || v == nil {
		return ""
	}
	return scalarToString(v)
}

func argID(args map[string]any, key string) string {
	return strings.TrimSpace(argString(args, key))
}

func argIDList(args map[string]any, key string) []string {
	if args == nil {
		return nil
	}
	raw, ok := args[key]
	if !ok || raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case []any:
		out := make([]string, 0, len(v))
		for _, elem := range v {
			if s := strings.TrimSpace(scalarToString(elem)); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		if s := strings.TrimSpace(scalarToString(v)); s != "" {
			return []string{s}
		}
		return nil
	}
}

func argInt(args map[string]any, key string, def int) int {
	if args == nil {
		return def
	}
	raw, ok := args[key]
	if !ok || raw == nil {
		return def
	}
	switch v := raw.(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n
		}
	}
	return def
}

func argBool(args map[string]any, key string, def bool) bool {
	if args == nil {
		return def
	}
	raw, ok := args[key]
	if !ok || raw == nil {
		return def
	}
	switch v := raw.(type) {
	case bool:
		return v
	case string:
		if b, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
			return b
		}
	}
	return def
}

func clampLimit(limit int) int {
	if limit <= 0 {
		return defaultPageLimit
	}
	if limit > maxPageLimit {
		return maxPageLimit
	}
	return limit
}

func slicePage[T any](items []T, page, limit int) []T {
	if page < 1 {
		page = 1
	}
	limit = clampLimit(limit)
	offset := (page - 1) * limit
	paged, _ := saasutil.PaginateSlice(items, offset, limit)
	return paged
}

func toIDSet(ids []string) map[string]bool {
	if len(ids) == 0 {
		return nil
	}
	m := make(map[string]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

func toLowerSet(vals []string) map[string]bool {
	if len(vals) == 0 {
		return nil
	}
	m := make(map[string]bool, len(vals))
	for _, v := range vals {
		m[strings.ToLower(v)] = true
	}
	return m
}

func tryInt64(s string) any {
	if n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
		return n
	}
	return s
}

package miro

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time verification that Twin satisfies core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

const (
	// DefaultAccessToken is the built-in Miro OAuth 2.0 Bearer access token.
	DefaultAccessToken = "simverse-miro-access-token"
	// DefaultOAuthClientID is the built-in Miro OAuth 2.0 client_id.
	DefaultOAuthClientID = "simverse-miro-client"
	// DefaultOAuthClientSecret is the built-in Miro OAuth 2.0 client_secret.
	DefaultOAuthClientSecret = "simverse-miro-secret"

	// DefaultTeamID is the default Miro team ID.
	DefaultTeamID = "3458764500000000100"
	// DefaultTeamName is the default Miro team display name.
	DefaultTeamName = "Simverse Team"
	// DefaultUserID is the default authenticated Miro user ID.
	DefaultUserID = "3458764500000000001"
	// DefaultUserName is the default authenticated Miro user display name.
	DefaultUserName = "Simverse User"
	// DefaultUserEmail is the default authenticated Miro user email.
	DefaultUserEmail = "simverse@example.com"
)

const (
	recordKindBoard     = "board"
	recordKindItem      = "item"
	recordKindConnector = "connector"
	recordKindMember    = "member"
	recordKindWebhook   = "webhook"
)

var validMemberRoles = map[string]bool{
	"viewer":    true,
	"commenter": true,
	"editor":    true,
	"coowner":   true,
	"owner":     true,
}

var validStickyShapes = map[string]bool{
	"square":    true,
	"rectangle": true,
}

var validConnectorShapes = map[string]bool{
	"straight": true,
	"elbowed":  true,
	"curved":   true,
}

var validSnapToValues = map[string]bool{
	"auto":   true,
	"top":    true,
	"right":  true,
	"bottom": true,
	"left":   true,
}

// Twin implements the Miro REST API v2 SaaS twin (miro.<tld>, api.miro.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
	seq      int64
}

func defaultCredentials() []saasutil.Credential {
	meta := map[string]string{
		"user_id":   DefaultUserID,
		"user_name": DefaultUserName,
		"team_id":   DefaultTeamID,
		"team_name": DefaultTeamName,
	}
	return []saasutil.Credential{
		{
			ID:       "default-miro-access-token",
			Kind:     saasutil.AuthKindBearer,
			Token:    DefaultAccessToken,
			Owner:    DefaultUserName,
			Email:    DefaultUserEmail,
			TenantID: DefaultTeamID,
			Scopes:   []string{"boards:read", "boards:write", "team:read"},
			Metadata: meta,
		},
		{
			ID:           "default-miro-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        DefaultUserName,
			Email:        DefaultUserEmail,
			TenantID:     DefaultTeamID,
			Scopes:       []string{"boards:read", "boards:write", "team:read"},
			Metadata:     meta,
		},
	}
}

// New creates a new Miro SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("miro")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin name.
func (t *Twin) Name() string { return "miro" }

// Hostnames returns the virtual hostnames routed to the Miro twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"miro." + t.tld,
		"api.miro." + t.tld,
	}
}

// Handler returns the HTTP handler for the Miro twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset wipes all persisted Miro records and resets sequence state.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seq = 0
	return t.repo.ClearTwin(ctx)
}

// Seed populates initial Miro credentials, boards, items, connectors, board members, and webhooks.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed miro auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedItem struct {
		ID         string         `json:"id"`
		BoardID    string         `json:"board_id"`
		BoardIDAlt string         `json:"boardId"`
		Type       string         `json:"type"`
		Data       map[string]any `json:"data"`
		Style      map[string]any `json:"style"`
		Position   *Position      `json:"position"`
		Geometry   *Geometry      `json:"geometry"`
		Parent     *ParentRef     `json:"parent"`
		CreatedAt  string         `json:"createdAt"`
		ModifiedAt string         `json:"modifiedAt"`
	}
	type seedConnector struct {
		ID          string             `json:"id"`
		BoardID     string             `json:"board_id"`
		BoardIDAlt  string             `json:"boardId"`
		StartItem   *ConnectorEnd      `json:"startItem"`
		EndItem     *ConnectorEnd      `json:"endItem"`
		Shape       string             `json:"shape"`
		Captions    []ConnectorCaption `json:"captions"`
		Style       map[string]any     `json:"style"`
		IsSupported *bool              `json:"isSupported"`
		CreatedAt   string             `json:"createdAt"`
		ModifiedAt  string             `json:"modifiedAt"`
	}
	type seedMember struct {
		ID         string `json:"id"`
		BoardID    string `json:"board_id"`
		BoardIDAlt string `json:"boardId"`
		Name       string `json:"name"`
		Email      string `json:"email"`
		Role       string `json:"role"`
	}
	type seedBoard struct {
		ID          string          `json:"id"`
		Name        string          `json:"name"`
		Description string          `json:"description"`
		TeamID      string          `json:"team_id"`
		TeamIDAlt   string          `json:"teamId"`
		TeamName    string          `json:"team_name"`
		Team        *TeamRef        `json:"team"`
		Owner       *UserRef        `json:"owner"`
		Policy      *BoardPolicy    `json:"policy"`
		CreatedAt   string          `json:"createdAt"`
		ModifiedAt  string          `json:"modifiedAt"`
		Items       []seedItem      `json:"items"`
		Connectors  []seedConnector `json:"connectors"`
		Members     []seedMember    `json:"members"`
	}
	type seedWebhook struct {
		ID          string   `json:"id"`
		BoardID     string   `json:"board_id"`
		BoardIDAlt  string   `json:"boardId"`
		CallbackURL string   `json:"callback_url"`
		CallbackAlt string   `json:"callbackUrl"`
		URL         string   `json:"url"`
		Secret      string   `json:"secret"`
		Status      string   `json:"status"`
		Events      []string `json:"events"`
	}

	var seed struct {
		Boards     []seedBoard     `json:"boards"`
		Items      []seedItem      `json:"items"`
		Connectors []seedConnector `json:"connectors"`
		Members    []seedMember    `json:"members"`
		Webhooks   []seedWebhook   `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode miro seed: %w", err)
	}

	now := store.NowUTC()
	defaultActor := &UserRef{ID: DefaultUserID, Name: DefaultUserName, Type: "user"}

	putItem := func(boardID string, si seedItem) error {
		if boardID == "" {
			return nil
		}
		itemType := strings.TrimSpace(si.Type)
		if itemType == "" {
			itemType = "sticky_note"
		}
		id := strings.TrimSpace(si.ID)
		if id == "" {
			id = newNumericID()
		}
		ct := si.CreatedAt
		if ct == "" {
			ct = now
		}
		mt := si.ModifiedAt
		if mt == "" {
			mt = ct
		}
		pos := normalizePosition(si.Position, si.Parent != nil && si.Parent.ID != "")
		var parent *ParentRef
		if si.Parent != nil && strings.TrimSpace(si.Parent.ID) != "" {
			pid := strings.TrimSpace(si.Parent.ID)
			parent = &ParentRef{
				ID:    pid,
				Links: &Links{Self: t.itemSelfURL(boardID, "items", pid)},
			}
		}
		t.seq++
		item := Item{
			ID:         id,
			Type:       itemType,
			Data:       cloneMap(si.Data),
			Style:      cloneMap(si.Style),
			Position:   pos,
			Geometry:   si.Geometry,
			Parent:     parent,
			CreatedAt:  ct,
			ModifiedAt: mt,
			CreatedBy:  &UserRef{ID: defaultActor.ID, Type: "user"},
			ModifiedBy: &UserRef{ID: defaultActor.ID, Type: "user"},
			Links:      &Links{Self: t.itemSelfURL(boardID, itemPathSegment(itemType), id)},
		}
		return t.repo.Put(ctx, recordKindItem, compositeKey(boardID, id), storedItem{
			BoardID: boardID,
			Item:    item,
			Order:   t.seq,
		})
	}

	putConnector := func(boardID string, sc seedConnector) error {
		if boardID == "" {
			return nil
		}
		id := strings.TrimSpace(sc.ID)
		if id == "" {
			id = newNumericID()
		}
		shape := strings.TrimSpace(sc.Shape)
		if shape == "" {
			shape = "curved"
		}
		supported := true
		if sc.IsSupported != nil {
			supported = *sc.IsSupported
		}
		ct := sc.CreatedAt
		if ct == "" {
			ct = now
		}
		mt := sc.ModifiedAt
		if mt == "" {
			mt = ct
		}
		startItem := normalizeConnectorEnd(t, boardID, sc.StartItem)
		endItem := normalizeConnectorEnd(t, boardID, sc.EndItem)
		t.seq++
		conn := Connector{
			ID:          id,
			Type:        "connector",
			StartItem:   startItem,
			EndItem:     endItem,
			Shape:       shape,
			Captions:    sc.Captions,
			Style:       cloneMap(sc.Style),
			IsSupported: supported,
			CreatedAt:   ct,
			ModifiedAt:  mt,
			CreatedBy:   &UserRef{ID: defaultActor.ID, Type: "user"},
			ModifiedBy:  &UserRef{ID: defaultActor.ID, Type: "user"},
			Links:       &Links{Self: t.connectorSelfURL(boardID, id)},
		}
		return t.repo.Put(ctx, recordKindConnector, compositeKey(boardID, id), storedConnector{
			BoardID:   boardID,
			Connector: conn,
			Order:     t.seq,
		})
	}

	putMember := func(boardID string, sm seedMember) error {
		if boardID == "" {
			return nil
		}
		id := strings.TrimSpace(sm.ID)
		if id == "" {
			id = newNumericID()
		}
		role := strings.TrimSpace(sm.Role)
		if role == "" {
			role = "editor"
		}
		name := strings.TrimSpace(sm.Name)
		if name == "" && sm.Email != "" {
			name = displayNameFromEmail(sm.Email)
		}
		if name == "" {
			name = "User " + id
		}
		t.seq++
		member := BoardMember{
			ID:    id,
			Name:  name,
			Email: strings.TrimSpace(sm.Email),
			Role:  role,
			Type:  "board_member",
			Links: &Links{Self: t.memberSelfURL(boardID, id)},
		}
		return t.repo.Put(ctx, recordKindMember, compositeKey(boardID, id), storedMember{
			BoardID: boardID,
			Member:  member,
			Order:   t.seq,
		})
	}

	// 1. Seed boards (and any nested items, connectors, members).
	for _, sb := range seed.Boards {
		boardID := strings.TrimSpace(sb.ID)
		if boardID == "" {
			boardID = newBoardID()
		}
		name := strings.TrimSpace(sb.Name)
		if name == "" {
			name = "Untitled"
		}
		team := sb.Team
		if team == nil {
			tid := firstNonEmpty(sb.TeamID, sb.TeamIDAlt, DefaultTeamID)
			tname := firstNonEmpty(sb.TeamName, DefaultTeamName)
			team = &TeamRef{ID: tid, Name: tname, Type: "team"}
		} else {
			if team.ID == "" {
				team.ID = DefaultTeamID
			}
			if team.Name == "" {
				team.Name = DefaultTeamName
			}
			team.Type = "team"
		}
		owner := sb.Owner
		if owner == nil {
			owner = &UserRef{ID: DefaultUserID, Name: DefaultUserName, Type: "user"}
		} else {
			if owner.ID == "" {
				owner.ID = DefaultUserID
			}
			if owner.Name == "" {
				owner.Name = DefaultUserName
			}
			owner.Type = "user"
		}
		ct := firstNonEmpty(sb.CreatedAt, now)
		mt := firstNonEmpty(sb.ModifiedAt, ct)
		policy := normalizeBoardPolicy(sb.Policy)

		ownerMembership := &BoardMember{
			ID:    owner.ID,
			Name:  owner.Name,
			Role:  "owner",
			Type:  "board_member",
			Links: &Links{Self: t.memberSelfURL(boardID, owner.ID)},
		}
		t.seq++
		board := Board{
			ID:                    boardID,
			Type:                  "board",
			Name:                  name,
			Description:           sb.Description,
			Team:                  team,
			Owner:                 owner,
			CurrentUserMembership: ownerMembership,
			Policy:                policy,
			ViewLink:              t.boardViewURL(boardID),
			CreatedAt:             ct,
			ModifiedAt:            mt,
			CreatedBy:             &UserRef{ID: owner.ID, Name: owner.Name, Type: "user"},
			ModifiedBy:            &UserRef{ID: owner.ID, Name: owner.Name, Type: "user"},
			Links:                 &Links{Self: t.boardSelfURL(boardID)},
		}
		if err := t.repo.Put(ctx, recordKindBoard, boardID, storedBoard{Board: board, Order: t.seq}); err != nil {
			return err
		}

		// Ensure owner is present in members table unless explicitly overridden below.
		hasOwnerMember := false
		for _, sm := range sb.Members {
			if strings.TrimSpace(sm.ID) == owner.ID {
				hasOwnerMember = true
			}
			if err := putMember(boardID, sm); err != nil {
				return err
			}
		}
		if !hasOwnerMember {
			t.seq++
			if err := t.repo.Put(ctx, recordKindMember, compositeKey(boardID, owner.ID), storedMember{
				BoardID: boardID,
				Member:  *ownerMembership,
				Order:   t.seq,
			}); err != nil {
				return err
			}
		}

		for _, si := range sb.Items {
			if err := putItem(boardID, si); err != nil {
				return err
			}
		}
		for _, sc := range sb.Connectors {
			if err := putConnector(boardID, sc); err != nil {
				return err
			}
		}
	}

	// 2. Top-level items, connectors, members.
	for _, si := range seed.Items {
		bid := firstNonEmpty(si.BoardID, si.BoardIDAlt)
		if err := putItem(bid, si); err != nil {
			return err
		}
	}
	for _, sc := range seed.Connectors {
		bid := firstNonEmpty(sc.BoardID, sc.BoardIDAlt)
		if err := putConnector(bid, sc); err != nil {
			return err
		}
	}
	for _, sm := range seed.Members {
		bid := firstNonEmpty(sm.BoardID, sm.BoardIDAlt)
		if err := putMember(bid, sm); err != nil {
			return err
		}
	}

	// 3. Seed webhooks.
	for _, sw := range seed.Webhooks {
		cb := firstNonEmpty(sw.CallbackURL, sw.CallbackAlt, sw.URL)
		if cb == "" {
			continue
		}
		id := strings.TrimSpace(sw.ID)
		if id == "" {
			id = newNumericID()
		}
		status := strings.TrimSpace(sw.Status)
		if status == "" {
			status = "enabled"
		}
		events := sw.Events
		if len(events) == 0 {
			events = []string{"*"}
		}
		sub := WebhookSubscription{
			ID:          id,
			BoardID:     firstNonEmpty(sw.BoardID, sw.BoardIDAlt),
			CallbackURL: cb,
			Secret:      firstNonEmpty(sw.Secret, DefaultOAuthClientSecret),
			Status:      status,
			Events:      events,
			Type:        "webhook_subscription",
			CreatedAt:   now,
			ModifiedAt:  now,
		}
		if err := t.repo.Put(ctx, recordKindWebhook, sub.ID, sub); err != nil {
			return err
		}
	}

	return nil
}

// -----------------------------------------------------------------------------
// HTTP Routing & Error Helpers
// -----------------------------------------------------------------------------

func writeMiroError(w http.ResponseWriter, status int, code, message string) {
	saasutil.WriteJSON(w, status, ErrorResponse{
		Status:  status,
		Code:    code,
		Message: message,
		Type:    "error",
	})
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "" {
		if r.Method == http.MethodGet {
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{
				"service":     "simverse-miro",
				"status":      "ok",
				"api_version": "v2",
			})
			return
		}
		writeMiroError(w, http.StatusMethodNotAllowed, "methodNotAllowed", "Method not allowed")
		return
	}

	// OAuth 2.0 endpoints (unauthenticated client-auth or token revocation).
	switch path {
	case "/v1/oauth/token":
		t.handleOAuthToken(w, r)
		return
	case "/v1/oauth/revoke":
		t.handleOAuthRevoke(w, r)
		return
	case "/v1/oauth-token":
		cred, ok := t.authenticate(w, r)
		if !ok {
			return
		}
		t.handleGetOAuthTokenInfo(w, r, cred)
		return
	}

	// Optional experimental webhooks management surface.
	if path == "/v2-experimental/webhooks/board_subscriptions" || strings.HasPrefix(path, "/v2-experimental/webhooks/board_subscriptions/") {
		cred, ok := t.authenticate(w, r)
		if !ok {
			return
		}
		rest := splitPathRemainder(path, "/v2-experimental/webhooks/board_subscriptions")
		t.handleWebhooks(w, r, rest, cred)
		return
	}

	if !strings.HasPrefix(path, "/v2/") && path != "/v2" {
		writeMiroError(w, http.StatusNotFound, "notFound", "Endpoint not found")
		return
	}

	// All /v2/* endpoints require valid Miro OAuth 2.0 Bearer authentication.
	cred, ok := t.authenticate(w, r)
	if !ok {
		return
	}

	if path == "/v2" {
		writeMiroError(w, http.StatusNotFound, "notFound", "Endpoint not found")
		return
	}

	parts := splitAndUnescape(strings.TrimPrefix(path, "/v2/"))
	if len(parts) == 0 || parts[0] == "" {
		writeMiroError(w, http.StatusNotFound, "notFound", "Endpoint not found")
		return
	}

	switch parts[0] {
	case "boards":
		t.handleBoards(w, r, parts[1:], cred)
	default:
		writeMiroError(w, http.StatusNotFound, "notFound", "Endpoint not found")
	}
}

// authenticate validates "Authorization: Bearer <access_token>" and writes exact Miro 401 error JSON on failure.
func (t *Twin) authenticate(w http.ResponseWriter, r *http.Request) (saasutil.Credential, bool) {
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if raw == "" {
		writeMiroError(w, http.StatusUnauthorized, "tokenNotProvided", "Token not provided")
		return saasutil.Credential{}, false
	}

	tok, ok := saasutil.ExtractBearer(r)
	if !ok {
		writeMiroError(w, http.StatusUnauthorized, "invalidToken", "Invalid authorization header; expected Bearer access token")
		return saasutil.Credential{}, false
	}

	cred, valid := t.auth.ValidateToken(r.Context(), tok, saasutil.AuthKindBearer, saasutil.AuthKindOAuthAccess)
	if !valid {
		writeMiroError(w, http.StatusUnauthorized, "tokenNotValid", "Token is invalid, expired, or revoked")
		return saasutil.Credential{}, false
	}
	return cred, true
}

func actorFromCred(cred saasutil.Credential) *UserRef {
	id := DefaultUserID
	name := DefaultUserName
	if cred.Metadata != nil {
		if v := strings.TrimSpace(cred.Metadata["user_id"]); v != "" {
			id = v
		}
		if v := strings.TrimSpace(cred.Metadata["user_name"]); v != "" {
			name = v
		}
	}
	if name == DefaultUserName && strings.TrimSpace(cred.Owner) != "" {
		name = strings.TrimSpace(cred.Owner)
	}
	return &UserRef{ID: id, Name: name, Type: "user"}
}

func teamFromCred(cred saasutil.Credential) *TeamRef {
	id := firstNonEmpty(cred.TenantID, DefaultTeamID)
	name := DefaultTeamName
	if cred.Metadata != nil {
		if v := strings.TrimSpace(cred.Metadata["team_id"]); v != "" {
			id = v
		}
		if v := strings.TrimSpace(cred.Metadata["team_name"]); v != "" {
			name = v
		}
	}
	return &TeamRef{ID: id, Name: name, Type: "team"}
}

// -----------------------------------------------------------------------------
// OAuth 2.0 Endpoints (/v1/oauth/token, /v1/oauth/revoke, /v1/oauth-token)
// -----------------------------------------------------------------------------

func (t *Twin) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
		TokenPrefix:   "miro_at_",
		RefreshPrefix: "miro_rt_",
		DefaultScope:  "boards:read boards:write",
		ExpiresIn:     3599,
		AllowedGrants: []string{"authorization_code", "refresh_token", "client_credentials"},
		ExtraFields: func(req map[string]any, access, refresh string) map[string]any {
			teamID := firstNonEmpty(saasutil.StringParam(req, "team_id"), DefaultTeamID)
			userID := firstNonEmpty(saasutil.StringParam(req, "user_id"), DefaultUserID)
			return map[string]any{
				"token_type": "bearer",
				"team_id":    teamID,
				"user_id":    userID,
			}
		},
	})
}

func (t *Twin) handleOAuthRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMiroError(w, http.StatusMethodNotAllowed, "methodNotAllowed", "Method not allowed")
		return
	}
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeMiroError(w, http.StatusBadRequest, "invalidParameters", "Malformed request body")
		return
	}
	tok := firstNonEmpty(
		saasutil.StringParam(params, "access_token"),
		saasutil.StringParam(params, "token"),
		strings.TrimSpace(r.URL.Query().Get("access_token")),
		strings.TrimSpace(r.URL.Query().Get("token")),
	)
	if tok == "" {
		if bearer, ok := saasutil.ExtractBearer(r); ok {
			tok = bearer
		}
	}
	if tok == "" {
		writeMiroError(w, http.StatusBadRequest, "invalidParameters", "access_token is required")
		return
	}

	t.mu.Lock()
	_, err = t.auth.RevokeByToken(r.Context(), tok)
	t.mu.Unlock()
	if err != nil {
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleGetOAuthTokenInfo(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	if r.Method != http.MethodGet {
		writeMiroError(w, http.StatusMethodNotAllowed, "methodNotAllowed", "Method not allowed")
		return
	}
	actor := actorFromCred(cred)
	team := teamFromCred(cred)
	scopes := cred.Scopes
	if len(scopes) == 0 {
		scopes = []string{"boards:read", "boards:write"}
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"type":      "oAuthToken",
		"team":      team,
		"user":      actor,
		"createdBy": actor,
		"scopes":    scopes,
	})
}

// -----------------------------------------------------------------------------
// Boards: /v2/boards, /v2/boards/{board_id}, and nested sub-resources
// -----------------------------------------------------------------------------

func (t *Twin) handleBoards(w http.ResponseWriter, r *http.Request, rest []string, cred saasutil.Credential) {
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListBoards(w, r)
		case http.MethodPost:
			t.handleCreateBoard(w, r, cred)
		default:
			writeMiroError(w, http.StatusMethodNotAllowed, "methodNotAllowed", "Method not allowed")
		}
		return
	}

	boardID := rest[0]
	if len(rest) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.handleGetBoard(w, r, boardID)
		case http.MethodPatch:
			t.handleUpdateBoard(w, r, boardID, cred)
		case http.MethodDelete:
			t.handleDeleteBoard(w, r, boardID)
		default:
			writeMiroError(w, http.StatusMethodNotAllowed, "methodNotAllowed", "Method not allowed")
		}
		return
	}

	sub := rest[1]
	subRest := rest[2:]
	switch sub {
	case "items":
		t.handleBoardItems(w, r, boardID, subRest, cred)
	case "sticky_notes":
		t.handleTypedItems(w, r, boardID, "sticky_note", "sticky_notes", subRest, cred)
	case "cards":
		t.handleTypedItems(w, r, boardID, "card", "cards", subRest, cred)
	case "shapes":
		t.handleTypedItems(w, r, boardID, "shape", "shapes", subRest, cred)
	case "frames":
		t.handleFrames(w, r, boardID, subRest, cred)
	case "connectors":
		t.handleConnectors(w, r, boardID, subRest, cred)
	case "members":
		t.handleBoardMembers(w, r, boardID, subRest, cred)
	default:
		writeMiroError(w, http.StatusNotFound, "notFound", "Endpoint not found")
	}
}

func (t *Twin) handleListBoards(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	queryStr := strings.ToLower(strings.TrimSpace(q.Get("query")))
	teamID := strings.TrimSpace(q.Get("team_id"))
	ownerID := strings.TrimSpace(q.Get("owner"))
	sortBy := strings.ToLower(strings.TrimSpace(q.Get("sort")))
	limit := saasutil.IntQuery(r, "limit", 20, 50)
	if limit <= 0 {
		limit = 20
	}
	offset := saasutil.IntQuery(r, "offset", 0, 0)

	t.mu.Lock()
	boards, err := t.listBoardsLocked(ctx)
	t.mu.Unlock()
	if err != nil {
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}

	filtered := make([]storedBoard, 0, len(boards))
	for _, sb := range boards {
		if queryStr != "" {
			inName := strings.Contains(strings.ToLower(sb.Board.Name), queryStr)
			inDesc := strings.Contains(strings.ToLower(sb.Board.Description), queryStr)
			if !inName && !inDesc {
				continue
			}
		}
		if teamID != "" && (sb.Board.Team == nil || sb.Board.Team.ID != teamID) {
			continue
		}
		if ownerID != "" && (sb.Board.Owner == nil || sb.Board.Owner.ID != ownerID) {
			continue
		}
		filtered = append(filtered, sb)
	}

	switch sortBy {
	case "alphabetically":
		sort.Slice(filtered, func(i, j int) bool {
			return strings.ToLower(filtered[i].Board.Name) < strings.ToLower(filtered[j].Board.Name)
		})
	case "last_modified":
		sort.Slice(filtered, func(i, j int) bool {
			if filtered[i].Board.ModifiedAt == filtered[j].Board.ModifiedAt {
				return filtered[i].Order > filtered[j].Order
			}
			return filtered[i].Board.ModifiedAt > filtered[j].Board.ModifiedAt
		})
	case "last_created":
		sort.Slice(filtered, func(i, j int) bool {
			if filtered[i].Board.CreatedAt == filtered[j].Board.CreatedAt {
				return filtered[i].Order > filtered[j].Order
			}
			return filtered[i].Board.CreatedAt > filtered[j].Board.CreatedAt
		})
	default:
		sort.Slice(filtered, func(i, j int) bool {
			return filtered[i].Order < filtered[j].Order
		})
	}

	all := make([]Board, 0, len(filtered))
	for _, sb := range filtered {
		all = append(all, sb.Board)
	}
	page, hasMore := saasutil.PaginateSlice(all, offset, limit)

	links := &Links{
		Self: t.buildListURL(r, map[string]string{
			"limit":  strconv.Itoa(limit),
			"offset": strconv.Itoa(offset),
		}),
	}
	if hasMore {
		links.Next = t.buildListURL(r, map[string]string{
			"limit":  strconv.Itoa(limit),
			"offset": strconv.Itoa(offset + len(page)),
		})
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"type":   "list",
		"size":   len(page),
		"offset": offset,
		"limit":  limit,
		"total":  len(all),
		"data":   page,
		"links":  links,
	})
}

func (t *Twin) handleCreateBoard(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var req struct {
		Name        string       `json:"name"`
		Description string       `json:"description"`
		TeamID      string       `json:"teamId"`
		Policy      *BoardPolicy `json:"policy"`
	}
	if r.ContentLength != 0 {
		if err := saasutil.DecodeJSON(r, &req); err != nil {
			writeMiroError(w, http.StatusBadRequest, "invalidJson", "Invalid JSON request body")
			return
		}
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Untitled"
	}

	actor := actorFromCred(cred)
	team := teamFromCred(cred)
	if tid := strings.TrimSpace(req.TeamID); tid != "" {
		team.ID = tid
	}

	boardID := newBoardID()
	now := store.NowUTC()
	ownerMember := BoardMember{
		ID:    actor.ID,
		Name:  actor.Name,
		Email: cred.Email,
		Role:  "owner",
		Type:  "board_member",
		Links: &Links{Self: t.memberSelfURL(boardID, actor.ID)},
	}
	board := Board{
		ID:                    boardID,
		Type:                  "board",
		Name:                  name,
		Description:           req.Description,
		Team:                  team,
		Owner:                 actor,
		CurrentUserMembership: &ownerMember,
		Policy:                normalizeBoardPolicy(req.Policy),
		ViewLink:              t.boardViewURL(boardID),
		CreatedAt:             now,
		ModifiedAt:            now,
		CreatedBy:             &UserRef{ID: actor.ID, Name: actor.Name, Type: "user"},
		ModifiedBy:            &UserRef{ID: actor.ID, Name: actor.Name, Type: "user"},
		Links:                 &Links{Self: t.boardSelfURL(boardID)},
	}

	ctx := r.Context()
	t.mu.Lock()
	t.seq++
	if err := t.repo.Put(ctx, recordKindBoard, boardID, storedBoard{Board: board, Order: t.seq}); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	t.seq++
	if err := t.repo.Put(ctx, recordKindMember, compositeKey(boardID, ownerMember.ID), storedMember{
		BoardID: boardID,
		Member:  ownerMember,
		Order:   t.seq,
	}); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	subs := t.matchingWebhooksLocked(ctx, boardID, "board.created")
	t.mu.Unlock()

	t.dispatchWebhookEvent(subs, boardID, "board.created", board)
	saasutil.WriteJSON(w, http.StatusCreated, board)
}

func (t *Twin) handleGetBoard(w http.ResponseWriter, r *http.Request, boardID string) {
	ctx := r.Context()
	t.mu.Lock()
	sb, ok, err := t.getBoardLocked(ctx, boardID)
	t.mu.Unlock()
	if err != nil {
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	if !ok {
		writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", boardID))
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, sb.Board)
}

func (t *Twin) handleUpdateBoard(w http.ResponseWriter, r *http.Request, boardID string, cred saasutil.Credential) {
	var raw map[string]json.RawMessage
	if err := saasutil.DecodeJSON(r, &raw); err != nil {
		writeMiroError(w, http.StatusBadRequest, "invalidJson", "Invalid JSON request body")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	sb, ok, err := t.getBoardLocked(ctx, boardID)
	if err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", boardID))
		return
	}

	if v, exists := raw["name"]; exists {
		var name string
		if err := json.Unmarshal(v, &name); err != nil {
			t.mu.Unlock()
			writeMiroError(w, http.StatusBadRequest, "invalidParameters", "Field 'name' must be a string")
			return
		}
		if strings.TrimSpace(name) == "" {
			t.mu.Unlock()
			writeMiroError(w, http.StatusBadRequest, "invalidParameters", "Field 'name' must not be empty")
			return
		}
		sb.Board.Name = strings.TrimSpace(name)
	}
	if v, exists := raw["description"]; exists {
		var desc string
		if err := json.Unmarshal(v, &desc); err != nil {
			t.mu.Unlock()
			writeMiroError(w, http.StatusBadRequest, "invalidParameters", "Field 'description' must be a string")
			return
		}
		sb.Board.Description = desc
	}
	if v, exists := raw["policy"]; exists {
		var pol BoardPolicy
		if err := json.Unmarshal(v, &pol); err != nil {
			t.mu.Unlock()
			writeMiroError(w, http.StatusBadRequest, "invalidParameters", "Field 'policy' is invalid")
			return
		}
		sb.Board.Policy = mergeBoardPolicy(sb.Board.Policy, &pol)
	}

	actor := actorFromCred(cred)
	sb.Board.ModifiedAt = store.NowUTC()
	sb.Board.ModifiedBy = &UserRef{ID: actor.ID, Name: actor.Name, Type: "user"}

	if err := t.repo.Put(ctx, recordKindBoard, boardID, sb); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	subs := t.matchingWebhooksLocked(ctx, boardID, "board.updated")
	t.mu.Unlock()

	t.dispatchWebhookEvent(subs, boardID, "board.updated", sb.Board)
	saasutil.WriteJSON(w, http.StatusOK, sb.Board)
}

func (t *Twin) handleDeleteBoard(w http.ResponseWriter, r *http.Request, boardID string) {
	ctx := r.Context()
	t.mu.Lock()
	sb, ok, err := t.getBoardLocked(ctx, boardID)
	if err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", boardID))
		return
	}

	if _, err := t.repo.Delete(ctx, recordKindBoard, boardID); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}

	// Cascade delete board items, connectors, and members.
	if items, err := t.listBoardItemsLocked(ctx, boardID); err == nil {
		for _, si := range items {
			_, _ = t.repo.Delete(ctx, recordKindItem, compositeKey(boardID, si.Item.ID))
		}
	}
	if conns, err := t.listBoardConnectorsLocked(ctx, boardID); err == nil {
		for _, sc := range conns {
			_, _ = t.repo.Delete(ctx, recordKindConnector, compositeKey(boardID, sc.Connector.ID))
		}
	}
	if members, err := t.listBoardMembersLocked(ctx, boardID); err == nil {
		for _, sm := range members {
			_, _ = t.repo.Delete(ctx, recordKindMember, compositeKey(boardID, sm.Member.ID))
		}
	}

	subs := t.matchingWebhooksLocked(ctx, boardID, "board.deleted")
	t.mu.Unlock()

	t.dispatchWebhookEvent(subs, boardID, "board.deleted", sb.Board)
	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Generic Board Items: /v2/boards/{board_id}/items & /items/{item_id}
// -----------------------------------------------------------------------------

func (t *Twin) handleBoardItems(w http.ResponseWriter, r *http.Request, boardID string, rest []string, cred saasutil.Credential) {
	switch len(rest) {
	case 0:
		if r.Method != http.MethodGet {
			writeMiroError(w, http.StatusMethodNotAllowed, "methodNotAllowed", "Method not allowed")
			return
		}
		t.handleListItems(w, r, boardID, "", "")
	case 1:
		itemID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetItem(w, r, boardID, itemID, "")
		case http.MethodPatch:
			t.handleUpdateGenericItem(w, r, boardID, itemID, cred)
		case http.MethodDelete:
			t.handleDeleteItem(w, r, boardID, itemID, "")
		default:
			writeMiroError(w, http.StatusMethodNotAllowed, "methodNotAllowed", "Method not allowed")
		}
	default:
		writeMiroError(w, http.StatusNotFound, "notFound", "Endpoint not found")
	}
}

func (t *Twin) handleListItems(w http.ResponseWriter, r *http.Request, boardID, forcedType, forcedParentID string) {
	ctx := r.Context()
	t.mu.Lock()
	if _, ok, err := t.getBoardLocked(ctx, boardID); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	} else if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", boardID))
		return
	}
	items, err := t.listBoardItemsLocked(ctx, boardID)
	t.mu.Unlock()
	if err != nil {
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}

	// Build allowed type filter set.
	allowedTypes := make(map[string]bool)
	if forcedType != "" {
		allowedTypes[forcedType] = true
	} else {
		for _, rawType := range r.URL.Query()["type"] {
			for _, part := range strings.Split(rawType, ",") {
				pt := strings.TrimSpace(part)
				if pt != "" {
					allowedTypes[pt] = true
				}
			}
		}
	}

	parentFilter := forcedParentID
	if parentFilter == "" {
		parentFilter = strings.TrimSpace(r.URL.Query().Get("parent_item_id"))
	}

	filtered := make([]Item, 0, len(items))
	for _, si := range items {
		if len(allowedTypes) > 0 && !allowedTypes[si.Item.Type] {
			continue
		}
		if parentFilter != "" {
			if si.Item.Parent == nil || si.Item.Parent.ID != parentFilter {
				continue
			}
		}
		filtered = append(filtered, si.Item)
	}

	writeCursorList(w, r, t, filtered)
}

func (t *Twin) handleGetItem(w http.ResponseWriter, r *http.Request, boardID, itemID, expectedType string) {
	ctx := r.Context()
	t.mu.Lock()
	if _, ok, err := t.getBoardLocked(ctx, boardID); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	} else if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", boardID))
		return
	}
	si, ok, err := t.getItemLocked(ctx, boardID, itemID)
	t.mu.Unlock()
	if err != nil {
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	if !ok || (expectedType != "" && si.Item.Type != expectedType) {
		writeMiroError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("Item %s not found", itemID))
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, si.Item)
}

func (t *Twin) handleUpdateGenericItem(w http.ResponseWriter, r *http.Request, boardID, itemID string, cred saasutil.Credential) {
	var req struct {
		Position *Position  `json:"position"`
		Parent   *ParentRef `json:"parent"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeMiroError(w, http.StatusBadRequest, "invalidJson", "Invalid JSON request body")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	if _, ok, err := t.getBoardLocked(ctx, boardID); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	} else if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", boardID))
		return
	}
	si, ok, err := t.getItemLocked(ctx, boardID, itemID)
	if err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("Item %s not found", itemID))
		return
	}

	if req.Parent != nil {
		if strings.TrimSpace(req.Parent.ID) == "" {
			si.Item.Parent = nil
		} else {
			pid := strings.TrimSpace(req.Parent.ID)
			if pid == itemID {
				t.mu.Unlock()
				writeMiroError(w, http.StatusBadRequest, "invalidParameters", "Item cannot be its own parent")
				return
			}
			parentItem, found, err := t.getItemLocked(ctx, boardID, pid)
			if err != nil {
				t.mu.Unlock()
				writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
				return
			}
			if !found || parentItem.Item.Type != "frame" {
				t.mu.Unlock()
				writeMiroError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("Parent frame %s not found", pid))
				return
			}
			si.Item.Parent = &ParentRef{
				ID:    pid,
				Links: &Links{Self: t.itemSelfURL(boardID, "frames", pid)},
			}
		}
	}
	if req.Position != nil {
		si.Item.Position = normalizePosition(req.Position, si.Item.Parent != nil)
	}
	actor := actorFromCred(cred)
	si.Item.ModifiedAt = store.NowUTC()
	si.Item.ModifiedBy = &UserRef{ID: actor.ID, Type: "user"}

	if err := t.repo.Put(ctx, recordKindItem, compositeKey(boardID, itemID), si); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	subs := t.matchingWebhooksLocked(ctx, boardID, "item.updated")
	t.mu.Unlock()

	t.dispatchWebhookEvent(subs, boardID, "item.updated", si.Item)
	saasutil.WriteJSON(w, http.StatusOK, si.Item)
}

func (t *Twin) handleDeleteItem(w http.ResponseWriter, r *http.Request, boardID, itemID, expectedType string) {
	ctx := r.Context()
	t.mu.Lock()
	if _, ok, err := t.getBoardLocked(ctx, boardID); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	} else if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", boardID))
		return
	}
	si, ok, err := t.getItemLocked(ctx, boardID, itemID)
	if err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	if !ok || (expectedType != "" && si.Item.Type != expectedType) {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("Item %s not found", itemID))
		return
	}

	if _, err := t.repo.Delete(ctx, recordKindItem, compositeKey(boardID, itemID)); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}

	// If deleting a frame, detach children so they do not hold dangling parent IDs.
	if si.Item.Type == "frame" {
		if allItems, err := t.listBoardItemsLocked(ctx, boardID); err == nil {
			for _, child := range allItems {
				if child.Item.Parent != nil && child.Item.Parent.ID == itemID {
					child.Item.Parent = nil
					if child.Item.Position != nil {
						child.Item.Position.RelativeTo = "canvas_center"
					}
					_ = t.repo.Put(ctx, recordKindItem, compositeKey(boardID, child.Item.ID), child)
				}
			}
		}
	}

	subs := t.matchingWebhooksLocked(ctx, boardID, "item.deleted")
	t.mu.Unlock()

	t.dispatchWebhookEvent(subs, boardID, "item.deleted", si.Item)
	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Typed Items: sticky_notes, cards, shapes, frames
// -----------------------------------------------------------------------------

func (t *Twin) handleFrames(w http.ResponseWriter, r *http.Request, boardID string, rest []string, cred saasutil.Credential) {
	if len(rest) == 2 && rest[1] == "items" {
		if r.Method != http.MethodGet {
			writeMiroError(w, http.StatusMethodNotAllowed, "methodNotAllowed", "Method not allowed")
			return
		}
		frameID := rest[0]
		ctx := r.Context()
		t.mu.Lock()
		if _, ok, err := t.getBoardLocked(ctx, boardID); err != nil {
			t.mu.Unlock()
			writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
			return
		} else if !ok {
			t.mu.Unlock()
			writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", boardID))
			return
		}
		frame, ok, err := t.getItemLocked(ctx, boardID, frameID)
		t.mu.Unlock()
		if err != nil {
			writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
			return
		}
		if !ok || frame.Item.Type != "frame" {
			writeMiroError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("Frame %s not found", frameID))
			return
		}
		t.handleListItems(w, r, boardID, "", frameID)
		return
	}
	t.handleTypedItems(w, r, boardID, "frame", "frames", rest, cred)
}

func (t *Twin) handleTypedItems(w http.ResponseWriter, r *http.Request, boardID, itemType, pathSeg string, rest []string, cred saasutil.Credential) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListItems(w, r, boardID, itemType, "")
		case http.MethodPost:
			t.handleCreateTypedItem(w, r, boardID, itemType, pathSeg, cred)
		default:
			writeMiroError(w, http.StatusMethodNotAllowed, "methodNotAllowed", "Method not allowed")
		}
	case 1:
		itemID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetItem(w, r, boardID, itemID, itemType)
		case http.MethodPatch:
			t.handleUpdateTypedItem(w, r, boardID, itemID, itemType, cred)
		case http.MethodDelete:
			t.handleDeleteItem(w, r, boardID, itemID, itemType)
		default:
			writeMiroError(w, http.StatusMethodNotAllowed, "methodNotAllowed", "Method not allowed")
		}
	default:
		writeMiroError(w, http.StatusNotFound, "notFound", "Endpoint not found")
	}
}

func (t *Twin) handleCreateTypedItem(w http.ResponseWriter, r *http.Request, boardID, itemType, pathSeg string, cred saasutil.Credential) {
	var req struct {
		Data     map[string]any `json:"data"`
		Style    map[string]any `json:"style"`
		Position *Position      `json:"position"`
		Geometry *Geometry      `json:"geometry"`
		Parent   *ParentRef     `json:"parent"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeMiroError(w, http.StatusBadRequest, "invalidJson", "Invalid JSON request body")
		return
	}

	itemData, itemStyle, geom, errMsg := validateAndNormalizeItemCreate(itemType, req.Data, req.Style, req.Geometry)
	if errMsg != "" {
		writeMiroError(w, http.StatusBadRequest, "invalidParameters", errMsg)
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	if _, ok, err := t.getBoardLocked(ctx, boardID); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	} else if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", boardID))
		return
	}

	var parent *ParentRef
	if req.Parent != nil && strings.TrimSpace(req.Parent.ID) != "" {
		if itemType == "frame" {
			t.mu.Unlock()
			writeMiroError(w, http.StatusBadRequest, "invalidParameters", "Frames cannot be nested inside another parent item")
			return
		}
		pid := strings.TrimSpace(req.Parent.ID)
		pItem, found, err := t.getItemLocked(ctx, boardID, pid)
		if err != nil {
			t.mu.Unlock()
			writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
			return
		}
		if !found || pItem.Item.Type != "frame" {
			t.mu.Unlock()
			writeMiroError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("Parent frame %s not found", pid))
			return
		}
		parent = &ParentRef{
			ID:    pid,
			Links: &Links{Self: t.itemSelfURL(boardID, "frames", pid)},
		}
	}

	id := newNumericID()
	now := store.NowUTC()
	actor := actorFromCred(cred)
	item := Item{
		ID:         id,
		Type:       itemType,
		Data:       itemData,
		Style:      itemStyle,
		Position:   normalizePosition(req.Position, parent != nil),
		Geometry:   geom,
		Parent:     parent,
		CreatedAt:  now,
		ModifiedAt: now,
		CreatedBy:  &UserRef{ID: actor.ID, Type: "user"},
		ModifiedBy: &UserRef{ID: actor.ID, Type: "user"},
		Links:      &Links{Self: t.itemSelfURL(boardID, pathSeg, id)},
	}

	t.seq++
	if err := t.repo.Put(ctx, recordKindItem, compositeKey(boardID, id), storedItem{
		BoardID: boardID,
		Item:    item,
		Order:   t.seq,
	}); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	subs := t.matchingWebhooksLocked(ctx, boardID, "item.created")
	t.mu.Unlock()

	t.dispatchWebhookEvent(subs, boardID, "item.created", item)
	saasutil.WriteJSON(w, http.StatusCreated, item)
}

func (t *Twin) handleUpdateTypedItem(w http.ResponseWriter, r *http.Request, boardID, itemID, itemType string, cred saasutil.Credential) {
	var req struct {
		Data     map[string]any `json:"data"`
		Style    map[string]any `json:"style"`
		Position *Position      `json:"position"`
		Geometry *Geometry      `json:"geometry"`
		Parent   *ParentRef     `json:"parent"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeMiroError(w, http.StatusBadRequest, "invalidJson", "Invalid JSON request body")
		return
	}

	if errMsg := validateItemUpdateData(itemType, req.Data); errMsg != "" {
		writeMiroError(w, http.StatusBadRequest, "invalidParameters", errMsg)
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	if _, ok, err := t.getBoardLocked(ctx, boardID); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	} else if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", boardID))
		return
	}

	si, ok, err := t.getItemLocked(ctx, boardID, itemID)
	if err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	if !ok || si.Item.Type != itemType {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("Item %s not found", itemID))
		return
	}

	if len(req.Data) > 0 {
		if si.Item.Data == nil {
			si.Item.Data = make(map[string]any, len(req.Data))
		}
		for k, v := range req.Data {
			si.Item.Data[k] = v
		}
	}
	if len(req.Style) > 0 {
		if si.Item.Style == nil {
			si.Item.Style = make(map[string]any, len(req.Style))
		}
		for k, v := range req.Style {
			si.Item.Style[k] = v
		}
	}
	if req.Geometry != nil {
		if si.Item.Geometry == nil {
			si.Item.Geometry = &Geometry{}
		}
		if req.Geometry.Width != 0 {
			si.Item.Geometry.Width = req.Geometry.Width
		}
		if req.Geometry.Height != 0 {
			si.Item.Geometry.Height = req.Geometry.Height
		}
		if req.Geometry.Rotation != 0 {
			si.Item.Geometry.Rotation = req.Geometry.Rotation
		}
	}
	if req.Parent != nil {
		if strings.TrimSpace(req.Parent.ID) == "" {
			si.Item.Parent = nil
		} else {
			if itemType == "frame" {
				t.mu.Unlock()
				writeMiroError(w, http.StatusBadRequest, "invalidParameters", "Frames cannot be nested inside another parent item")
				return
			}
			pid := strings.TrimSpace(req.Parent.ID)
			pItem, found, err := t.getItemLocked(ctx, boardID, pid)
			if err != nil {
				t.mu.Unlock()
				writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
				return
			}
			if !found || pItem.Item.Type != "frame" {
				t.mu.Unlock()
				writeMiroError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("Parent frame %s not found", pid))
				return
			}
			si.Item.Parent = &ParentRef{
				ID:    pid,
				Links: &Links{Self: t.itemSelfURL(boardID, "frames", pid)},
			}
		}
	}
	if req.Position != nil {
		si.Item.Position = normalizePosition(req.Position, si.Item.Parent != nil)
	}

	actor := actorFromCred(cred)
	si.Item.ModifiedAt = store.NowUTC()
	si.Item.ModifiedBy = &UserRef{ID: actor.ID, Type: "user"}

	if err := t.repo.Put(ctx, recordKindItem, compositeKey(boardID, itemID), si); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	subs := t.matchingWebhooksLocked(ctx, boardID, "item.updated")
	t.mu.Unlock()

	t.dispatchWebhookEvent(subs, boardID, "item.updated", si.Item)
	saasutil.WriteJSON(w, http.StatusOK, si.Item)
}

func validateAndNormalizeItemCreate(itemType string, data, style map[string]any, geom *Geometry) (map[string]any, map[string]any, *Geometry, string) {
	d := cloneMap(data)
	if d == nil {
		d = map[string]any{}
	}
	s := cloneMap(style)
	if s == nil {
		s = map[string]any{}
	}
	var g *Geometry
	if geom != nil {
		cp := *geom
		g = &cp
	}

	switch itemType {
	case "sticky_note":
		if _, ok := d["content"]; !ok {
			d["content"] = ""
		}
		if rawShape, ok := d["shape"]; ok {
			shape := strings.TrimSpace(fmt.Sprint(rawShape))
			if !validStickyShapes[shape] {
				return nil, nil, nil, "Field 'data.shape' must be 'square' or 'rectangle'"
			}
			d["shape"] = shape
		} else {
			d["shape"] = "square"
		}
		if _, ok := s["fillColor"]; !ok {
			s["fillColor"] = "light_yellow"
		}
	case "card":
		title := strings.TrimSpace(saasutil.StringParam(d, "title"))
		if title == "" {
			return nil, nil, nil, "Field 'data.title' is required for card items"
		}
		d["title"] = title
		if _, ok := s["cardTheme"]; !ok {
			s["cardTheme"] = "#2d9bf0"
		}
	case "shape":
		if _, ok := d["content"]; !ok {
			d["content"] = ""
		}
		if rawShape, ok := d["shape"]; !ok || strings.TrimSpace(fmt.Sprint(rawShape)) == "" {
			d["shape"] = "rectangle"
		}
		if g == nil {
			g = &Geometry{Width: 100, Height: 100}
		}
	case "frame":
		if _, ok := d["title"]; !ok {
			d["title"] = ""
		}
		if rawFmt, ok := d["format"]; !ok || strings.TrimSpace(fmt.Sprint(rawFmt)) == "" {
			d["format"] = "custom"
		}
		if rawType, ok := d["type"]; !ok || strings.TrimSpace(fmt.Sprint(rawType)) == "" {
			d["type"] = "freeform"
		}
		if _, ok := d["showContent"]; !ok {
			d["showContent"] = true
		}
		if _, ok := s["fillColor"]; !ok {
			s["fillColor"] = "#ffffff"
		}
		if g == nil {
			g = &Geometry{Width: 800, Height: 600}
		}
	}
	return d, s, g, ""
}

func validateItemUpdateData(itemType string, data map[string]any) string {
	if len(data) == 0 {
		return ""
	}
	switch itemType {
	case "sticky_note":
		if rawShape, ok := data["shape"]; ok {
			shape := strings.TrimSpace(fmt.Sprint(rawShape))
			if !validStickyShapes[shape] {
				return "Field 'data.shape' must be 'square' or 'rectangle'"
			}
		}
	case "card":
		if _, ok := data["title"]; ok {
			if strings.TrimSpace(saasutil.StringParam(data, "title")) == "" {
				return "Field 'data.title' must not be empty"
			}
		}
	}
	return ""
}

// -----------------------------------------------------------------------------
// Connectors: /v2/boards/{board_id}/connectors & /connectors/{connector_id}
// -----------------------------------------------------------------------------

func (t *Twin) handleConnectors(w http.ResponseWriter, r *http.Request, boardID string, rest []string, cred saasutil.Credential) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListConnectors(w, r, boardID)
		case http.MethodPost:
			t.handleCreateConnector(w, r, boardID, cred)
		default:
			writeMiroError(w, http.StatusMethodNotAllowed, "methodNotAllowed", "Method not allowed")
		}
	case 1:
		connID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetConnector(w, r, boardID, connID)
		case http.MethodPatch:
			t.handleUpdateConnector(w, r, boardID, connID, cred)
		case http.MethodDelete:
			t.handleDeleteConnector(w, r, boardID, connID)
		default:
			writeMiroError(w, http.StatusMethodNotAllowed, "methodNotAllowed", "Method not allowed")
		}
	default:
		writeMiroError(w, http.StatusNotFound, "notFound", "Endpoint not found")
	}
}

func (t *Twin) handleListConnectors(w http.ResponseWriter, r *http.Request, boardID string) {
	ctx := r.Context()
	t.mu.Lock()
	if _, ok, err := t.getBoardLocked(ctx, boardID); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	} else if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", boardID))
		return
	}
	conns, err := t.listBoardConnectorsLocked(ctx, boardID)
	t.mu.Unlock()
	if err != nil {
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	out := make([]Connector, 0, len(conns))
	for _, sc := range conns {
		out = append(out, sc.Connector)
	}
	writeCursorList(w, r, t, out)
}

func (t *Twin) handleCreateConnector(w http.ResponseWriter, r *http.Request, boardID string, cred saasutil.Credential) {
	var req struct {
		StartItem *ConnectorEnd      `json:"startItem"`
		EndItem   *ConnectorEnd      `json:"endItem"`
		Shape     string             `json:"shape"`
		Captions  []ConnectorCaption `json:"captions"`
		Style     map[string]any     `json:"style"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeMiroError(w, http.StatusBadRequest, "invalidJson", "Invalid JSON request body")
		return
	}

	if req.StartItem == nil || strings.TrimSpace(req.StartItem.ID) == "" || req.EndItem == nil || strings.TrimSpace(req.EndItem.ID) == "" {
		writeMiroError(w, http.StatusBadRequest, "invalidParameters", "Both 'startItem.id' and 'endItem.id' are required")
		return
	}
	startID := strings.TrimSpace(req.StartItem.ID)
	endID := strings.TrimSpace(req.EndItem.ID)
	if startID == endID {
		writeMiroError(w, http.StatusBadRequest, "invalidParameters", "startItem.id and endItem.id must be different items")
		return
	}
	shape := strings.TrimSpace(req.Shape)
	if shape == "" {
		shape = "curved"
	} else if !validConnectorShapes[shape] {
		writeMiroError(w, http.StatusBadRequest, "invalidParameters", "Field 'shape' must be 'straight', 'elbowed', or 'curved'")
		return
	}
	if req.StartItem.SnapTo != "" && !validSnapToValues[req.StartItem.SnapTo] {
		writeMiroError(w, http.StatusBadRequest, "invalidParameters", "Invalid startItem.snapTo value")
		return
	}
	if req.EndItem.SnapTo != "" && !validSnapToValues[req.EndItem.SnapTo] {
		writeMiroError(w, http.StatusBadRequest, "invalidParameters", "Invalid endItem.snapTo value")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	if _, ok, err := t.getBoardLocked(ctx, boardID); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	} else if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", boardID))
		return
	}
	if _, ok, err := t.getItemLocked(ctx, boardID, startID); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	} else if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("Start item %s not found on board", startID))
		return
	}
	if _, ok, err := t.getItemLocked(ctx, boardID, endID); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	} else if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("End item %s not found on board", endID))
		return
	}

	id := newNumericID()
	now := store.NowUTC()
	actor := actorFromCred(cred)
	style := cloneMap(req.Style)
	if style == nil {
		style = map[string]any{
			"endStrokeCap":   "stealth",
			"startStrokeCap": "none",
			"strokeColor":    "#1a1a1a",
			"strokeStyle":    "normal",
			"strokeWidth":    "2.0",
		}
	}
	conn := Connector{
		ID:          id,
		Type:        "connector",
		StartItem:   normalizeConnectorEnd(t, boardID, req.StartItem),
		EndItem:     normalizeConnectorEnd(t, boardID, req.EndItem),
		Shape:       shape,
		Captions:    req.Captions,
		Style:       style,
		IsSupported: true,
		CreatedAt:   now,
		ModifiedAt:  now,
		CreatedBy:   &UserRef{ID: actor.ID, Type: "user"},
		ModifiedBy:  &UserRef{ID: actor.ID, Type: "user"},
		Links:       &Links{Self: t.connectorSelfURL(boardID, id)},
	}

	t.seq++
	if err := t.repo.Put(ctx, recordKindConnector, compositeKey(boardID, id), storedConnector{
		BoardID:   boardID,
		Connector: conn,
		Order:     t.seq,
	}); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	subs := t.matchingWebhooksLocked(ctx, boardID, "connector.created")
	t.mu.Unlock()

	t.dispatchWebhookEvent(subs, boardID, "connector.created", conn)
	saasutil.WriteJSON(w, http.StatusCreated, conn)
}

func (t *Twin) handleGetConnector(w http.ResponseWriter, r *http.Request, boardID, connID string) {
	ctx := r.Context()
	t.mu.Lock()
	if _, ok, err := t.getBoardLocked(ctx, boardID); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	} else if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", boardID))
		return
	}
	sc, ok, err := t.getConnectorLocked(ctx, boardID, connID)
	t.mu.Unlock()
	if err != nil {
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	if !ok {
		writeMiroError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("Connector %s not found", connID))
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, sc.Connector)
}

func (t *Twin) handleUpdateConnector(w http.ResponseWriter, r *http.Request, boardID, connID string, cred saasutil.Credential) {
	var req struct {
		StartItem *ConnectorEnd      `json:"startItem"`
		EndItem   *ConnectorEnd      `json:"endItem"`
		Shape     string             `json:"shape"`
		Captions  []ConnectorCaption `json:"captions"`
		Style     map[string]any     `json:"style"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeMiroError(w, http.StatusBadRequest, "invalidJson", "Invalid JSON request body")
		return
	}

	if req.Shape != "" && !validConnectorShapes[strings.TrimSpace(req.Shape)] {
		writeMiroError(w, http.StatusBadRequest, "invalidParameters", "Field 'shape' must be 'straight', 'elbowed', or 'curved'")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	if _, ok, err := t.getBoardLocked(ctx, boardID); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	} else if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", boardID))
		return
	}
	sc, ok, err := t.getConnectorLocked(ctx, boardID, connID)
	if err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("Connector %s not found", connID))
		return
	}

	if req.StartItem != nil && strings.TrimSpace(req.StartItem.ID) != "" {
		sid := strings.TrimSpace(req.StartItem.ID)
		if _, found, err := t.getItemLocked(ctx, boardID, sid); err != nil {
			t.mu.Unlock()
			writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
			return
		} else if !found {
			t.mu.Unlock()
			writeMiroError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("Start item %s not found on board", sid))
			return
		}
		sc.Connector.StartItem = normalizeConnectorEnd(t, boardID, req.StartItem)
	}
	if req.EndItem != nil && strings.TrimSpace(req.EndItem.ID) != "" {
		eid := strings.TrimSpace(req.EndItem.ID)
		if _, found, err := t.getItemLocked(ctx, boardID, eid); err != nil {
			t.mu.Unlock()
			writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
			return
		} else if !found {
			t.mu.Unlock()
			writeMiroError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("End item %s not found on board", eid))
			return
		}
		sc.Connector.EndItem = normalizeConnectorEnd(t, boardID, req.EndItem)
	}
	if sc.Connector.StartItem != nil && sc.Connector.EndItem != nil && sc.Connector.StartItem.ID == sc.Connector.EndItem.ID {
		t.mu.Unlock()
		writeMiroError(w, http.StatusBadRequest, "invalidParameters", "startItem.id and endItem.id must be different items")
		return
	}
	if req.Shape != "" {
		sc.Connector.Shape = strings.TrimSpace(req.Shape)
	}
	if req.Captions != nil {
		sc.Connector.Captions = req.Captions
	}
	if len(req.Style) > 0 {
		if sc.Connector.Style == nil {
			sc.Connector.Style = make(map[string]any, len(req.Style))
		}
		for k, v := range req.Style {
			sc.Connector.Style[k] = v
		}
	}

	actor := actorFromCred(cred)
	sc.Connector.ModifiedAt = store.NowUTC()
	sc.Connector.ModifiedBy = &UserRef{ID: actor.ID, Type: "user"}

	if err := t.repo.Put(ctx, recordKindConnector, compositeKey(boardID, connID), sc); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	subs := t.matchingWebhooksLocked(ctx, boardID, "connector.updated")
	t.mu.Unlock()

	t.dispatchWebhookEvent(subs, boardID, "connector.updated", sc.Connector)
	saasutil.WriteJSON(w, http.StatusOK, sc.Connector)
}

func (t *Twin) handleDeleteConnector(w http.ResponseWriter, r *http.Request, boardID, connID string) {
	ctx := r.Context()
	t.mu.Lock()
	if _, ok, err := t.getBoardLocked(ctx, boardID); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	} else if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", boardID))
		return
	}
	sc, ok, err := t.getConnectorLocked(ctx, boardID, connID)
	if err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("Connector %s not found", connID))
		return
	}
	if _, err := t.repo.Delete(ctx, recordKindConnector, compositeKey(boardID, connID)); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	subs := t.matchingWebhooksLocked(ctx, boardID, "connector.deleted")
	t.mu.Unlock()

	t.dispatchWebhookEvent(subs, boardID, "connector.deleted", sc.Connector)
	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Board Members: /v2/boards/{board_id}/members & /members/{member_id}
// -----------------------------------------------------------------------------

func (t *Twin) handleBoardMembers(w http.ResponseWriter, r *http.Request, boardID string, rest []string, cred saasutil.Credential) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListBoardMembers(w, r, boardID)
		case http.MethodPost:
			t.handleShareBoardMembers(w, r, boardID)
		default:
			writeMiroError(w, http.StatusMethodNotAllowed, "methodNotAllowed", "Method not allowed")
		}
	case 1:
		memberID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetBoardMember(w, r, boardID, memberID)
		case http.MethodPatch:
			t.handleUpdateBoardMember(w, r, boardID, memberID)
		case http.MethodDelete:
			t.handleDeleteBoardMember(w, r, boardID, memberID)
		default:
			writeMiroError(w, http.StatusMethodNotAllowed, "methodNotAllowed", "Method not allowed")
		}
	default:
		writeMiroError(w, http.StatusNotFound, "notFound", "Endpoint not found")
	}
}

func (t *Twin) handleListBoardMembers(w http.ResponseWriter, r *http.Request, boardID string) {
	ctx := r.Context()
	limit := saasutil.IntQuery(r, "limit", 20, 50)
	if limit <= 0 {
		limit = 20
	}
	offset := saasutil.IntQuery(r, "offset", 0, 0)

	t.mu.Lock()
	if _, ok, err := t.getBoardLocked(ctx, boardID); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	} else if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", boardID))
		return
	}
	members, err := t.listBoardMembersLocked(ctx, boardID)
	t.mu.Unlock()
	if err != nil {
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}

	all := make([]BoardMember, 0, len(members))
	for _, sm := range members {
		all = append(all, sm.Member)
	}
	page, hasMore := saasutil.PaginateSlice(all, offset, limit)
	links := &Links{
		Self: t.buildListURL(r, map[string]string{
			"limit":  strconv.Itoa(limit),
			"offset": strconv.Itoa(offset),
		}),
	}
	if hasMore {
		links.Next = t.buildListURL(r, map[string]string{
			"limit":  strconv.Itoa(limit),
			"offset": strconv.Itoa(offset + len(page)),
		})
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"type":   "list",
		"size":   len(page),
		"offset": offset,
		"limit":  limit,
		"total":  len(all),
		"data":   page,
		"links":  links,
	})
}

func (t *Twin) handleShareBoardMembers(w http.ResponseWriter, r *http.Request, boardID string) {
	var req struct {
		Emails  []string `json:"emails"`
		Email   string   `json:"email"`
		Name    string   `json:"name"`
		Role    string   `json:"role"`
		Message string   `json:"message"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeMiroError(w, http.StatusBadRequest, "invalidJson", "Invalid JSON request body")
		return
	}

	emails := make([]string, 0, len(req.Emails)+1)
	for _, e := range req.Emails {
		emails = append(emails, strings.TrimSpace(e))
	}
	if single := strings.TrimSpace(req.Email); single != "" {
		emails = append(emails, single)
	}
	if len(emails) == 0 {
		writeMiroError(w, http.StatusBadRequest, "invalidParameters", "Field 'emails' must contain at least one email address")
		return
	}

	role := strings.TrimSpace(req.Role)
	if role == "" {
		role = "commenter"
	}
	if !validMemberRoles[role] {
		writeMiroError(w, http.StatusBadRequest, "invalidParameters", "Invalid role; must be one of viewer, commenter, editor, coowner, owner")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	if _, ok, err := t.getBoardLocked(ctx, boardID); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	} else if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", boardID))
		return
	}

	existingMembers, err := t.listBoardMembersLocked(ctx, boardID)
	if err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	byEmail := make(map[string]storedMember, len(existingMembers))
	for _, sm := range existingMembers {
		if sm.Member.Email != "" {
			byEmail[strings.ToLower(sm.Member.Email)] = sm
		}
	}

	res := InvitationResult{
		Successful: []string{},
		Failed:     []InvitationError{},
		Members:    []BoardMember{},
	}

	for _, email := range emails {
		if email == "" || !strings.Contains(email, "@") {
			res.Failed = append(res.Failed, InvitationError{
				Email:  email,
				Reason: "Invalid email address",
			})
			continue
		}
		lower := strings.ToLower(email)
		if existing, found := byEmail[lower]; found {
			existing.Member.Role = role
			if strings.TrimSpace(req.Name) != "" {
				existing.Member.Name = strings.TrimSpace(req.Name)
			}
			if err := t.repo.Put(ctx, recordKindMember, compositeKey(boardID, existing.Member.ID), existing); err != nil {
				t.mu.Unlock()
				writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
				return
			}
			res.Successful = append(res.Successful, existing.Member.ID)
			res.Members = append(res.Members, existing.Member)
			continue
		}

		memberID := newNumericID()
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = displayNameFromEmail(email)
		}
		member := BoardMember{
			ID:    memberID,
			Name:  name,
			Email: email,
			Role:  role,
			Type:  "board_member",
			Links: &Links{Self: t.memberSelfURL(boardID, memberID)},
		}
		t.seq++
		sm := storedMember{BoardID: boardID, Member: member, Order: t.seq}
		if err := t.repo.Put(ctx, recordKindMember, compositeKey(boardID, memberID), sm); err != nil {
			t.mu.Unlock()
			writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
			return
		}
		byEmail[lower] = sm
		res.Successful = append(res.Successful, memberID)
		res.Members = append(res.Members, member)
	}

	subs := t.matchingWebhooksLocked(ctx, boardID, "board_member.created")
	t.mu.Unlock()

	if len(res.Members) > 0 {
		t.dispatchWebhookEvent(subs, boardID, "board_member.created", res.Members)
	}
	saasutil.WriteJSON(w, http.StatusCreated, res)
}

func (t *Twin) handleGetBoardMember(w http.ResponseWriter, r *http.Request, boardID, memberID string) {
	ctx := r.Context()
	t.mu.Lock()
	if _, ok, err := t.getBoardLocked(ctx, boardID); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	} else if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", boardID))
		return
	}
	sm, ok, err := t.getMemberLocked(ctx, boardID, memberID)
	t.mu.Unlock()
	if err != nil {
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	if !ok {
		writeMiroError(w, http.StatusNotFound, "memberNotFound", fmt.Sprintf("Board member %s not found", memberID))
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, sm.Member)
}

func (t *Twin) handleUpdateBoardMember(w http.ResponseWriter, r *http.Request, boardID, memberID string) {
	var req struct {
		Role string `json:"role"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeMiroError(w, http.StatusBadRequest, "invalidJson", "Invalid JSON request body")
		return
	}
	role := strings.TrimSpace(req.Role)
	if !validMemberRoles[role] {
		writeMiroError(w, http.StatusBadRequest, "invalidParameters", "Invalid role; must be one of viewer, commenter, editor, coowner, owner")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	if _, ok, err := t.getBoardLocked(ctx, boardID); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	} else if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", boardID))
		return
	}
	sm, ok, err := t.getMemberLocked(ctx, boardID, memberID)
	if err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "memberNotFound", fmt.Sprintf("Board member %s not found", memberID))
		return
	}

	sm.Member.Role = role
	if err := t.repo.Put(ctx, recordKindMember, compositeKey(boardID, memberID), sm); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	subs := t.matchingWebhooksLocked(ctx, boardID, "board_member.updated")
	t.mu.Unlock()

	t.dispatchWebhookEvent(subs, boardID, "board_member.updated", sm.Member)
	saasutil.WriteJSON(w, http.StatusOK, sm.Member)
}

func (t *Twin) handleDeleteBoardMember(w http.ResponseWriter, r *http.Request, boardID, memberID string) {
	ctx := r.Context()
	t.mu.Lock()
	if _, ok, err := t.getBoardLocked(ctx, boardID); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	} else if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", boardID))
		return
	}
	sm, ok, err := t.getMemberLocked(ctx, boardID, memberID)
	if err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	if !ok {
		t.mu.Unlock()
		writeMiroError(w, http.StatusNotFound, "memberNotFound", fmt.Sprintf("Board member %s not found", memberID))
		return
	}
	if _, err := t.repo.Delete(ctx, recordKindMember, compositeKey(boardID, memberID)); err != nil {
		t.mu.Unlock()
		writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
		return
	}
	subs := t.matchingWebhooksLocked(ctx, boardID, "board_member.deleted")
	t.mu.Unlock()

	t.dispatchWebhookEvent(subs, boardID, "board_member.deleted", sm.Member)
	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Webhooks: /v2-experimental/webhooks/board_subscriptions
// -----------------------------------------------------------------------------

func (t *Twin) handleWebhooks(w http.ResponseWriter, r *http.Request, rest []string, _ saasutil.Credential) {
	ctx := r.Context()
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.mu.Lock()
			subs, err := t.listWebhooksLocked(ctx)
			t.mu.Unlock()
			if err != nil {
				writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
				return
			}
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{
				"type":  "list",
				"size":  len(subs),
				"total": len(subs),
				"data":  subs,
			})
		case http.MethodPost:
			var req struct {
				BoardID     string   `json:"boardId"`
				CallbackURL string   `json:"callbackUrl"`
				Status      string   `json:"status"`
				Secret      string   `json:"secret"`
				Events      []string `json:"events"`
			}
			if err := saasutil.DecodeJSON(r, &req); err != nil {
				writeMiroError(w, http.StatusBadRequest, "invalidJson", "Invalid JSON request body")
				return
			}
			cb := strings.TrimSpace(req.CallbackURL)
			if cb == "" {
				writeMiroError(w, http.StatusBadRequest, "invalidParameters", "Field 'callbackUrl' is required")
				return
			}
			status := strings.TrimSpace(req.Status)
			if status == "" {
				status = "enabled"
			}
			events := req.Events
			if len(events) == 0 {
				events = []string{"*"}
			}
			now := store.NowUTC()
			sub := WebhookSubscription{
				ID:          newNumericID(),
				BoardID:     strings.TrimSpace(req.BoardID),
				CallbackURL: cb,
				Secret:      firstNonEmpty(strings.TrimSpace(req.Secret), DefaultOAuthClientSecret),
				Status:      status,
				Events:      events,
				Type:        "webhook_subscription",
				CreatedAt:   now,
				ModifiedAt:  now,
			}
			t.mu.Lock()
			if sub.BoardID != "" {
				if _, ok, err := t.getBoardLocked(ctx, sub.BoardID); err != nil {
					t.mu.Unlock()
					writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
					return
				} else if !ok {
					t.mu.Unlock()
					writeMiroError(w, http.StatusNotFound, "boardNotFound", fmt.Sprintf("Board %s not found", sub.BoardID))
					return
				}
			}
			if err := t.repo.Put(ctx, recordKindWebhook, sub.ID, sub); err != nil {
				t.mu.Unlock()
				writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
				return
			}
			t.mu.Unlock()
			saasutil.WriteJSON(w, http.StatusCreated, sub)
		default:
			writeMiroError(w, http.StatusMethodNotAllowed, "methodNotAllowed", "Method not allowed")
		}
	case 1:
		subID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.mu.Lock()
			var sub WebhookSubscription
			err := t.repo.Get(ctx, recordKindWebhook, subID, &sub)
			t.mu.Unlock()
			if errors.Is(err, store.ErrNotFound) {
				writeMiroError(w, http.StatusNotFound, "notFound", fmt.Sprintf("Webhook subscription %s not found", subID))
				return
			}
			if err != nil {
				writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
				return
			}
			saasutil.WriteJSON(w, http.StatusOK, sub)
		case http.MethodPatch:
			var req struct {
				CallbackURL string   `json:"callbackUrl"`
				Status      string   `json:"status"`
				Secret      string   `json:"secret"`
				Events      []string `json:"events"`
			}
			if err := saasutil.DecodeJSON(r, &req); err != nil {
				writeMiroError(w, http.StatusBadRequest, "invalidJson", "Invalid JSON request body")
				return
			}
			t.mu.Lock()
			var sub WebhookSubscription
			err := t.repo.Get(ctx, recordKindWebhook, subID, &sub)
			if errors.Is(err, store.ErrNotFound) {
				t.mu.Unlock()
				writeMiroError(w, http.StatusNotFound, "notFound", fmt.Sprintf("Webhook subscription %s not found", subID))
				return
			}
			if err != nil {
				t.mu.Unlock()
				writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
				return
			}
			if strings.TrimSpace(req.CallbackURL) != "" {
				sub.CallbackURL = strings.TrimSpace(req.CallbackURL)
			}
			if strings.TrimSpace(req.Status) != "" {
				sub.Status = strings.TrimSpace(req.Status)
			}
			if strings.TrimSpace(req.Secret) != "" {
				sub.Secret = strings.TrimSpace(req.Secret)
			}
			if req.Events != nil {
				sub.Events = req.Events
			}
			sub.ModifiedAt = store.NowUTC()
			if err := t.repo.Put(ctx, recordKindWebhook, sub.ID, sub); err != nil {
				t.mu.Unlock()
				writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
				return
			}
			t.mu.Unlock()
			saasutil.WriteJSON(w, http.StatusOK, sub)
		case http.MethodDelete:
			t.mu.Lock()
			deleted, err := t.repo.Delete(ctx, recordKindWebhook, subID)
			t.mu.Unlock()
			if err != nil {
				writeMiroError(w, http.StatusInternalServerError, "internalError", err.Error())
				return
			}
			if !deleted {
				writeMiroError(w, http.StatusNotFound, "notFound", fmt.Sprintf("Webhook subscription %s not found", subID))
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			writeMiroError(w, http.StatusMethodNotAllowed, "methodNotAllowed", "Method not allowed")
		}
	default:
		writeMiroError(w, http.StatusNotFound, "notFound", "Endpoint not found")
	}
}

func (t *Twin) matchingWebhooksLocked(ctx context.Context, boardID, eventType string) []WebhookSubscription {
	subs, err := t.listWebhooksLocked(ctx)
	if err != nil || len(subs) == 0 {
		return nil
	}
	matched := make([]WebhookSubscription, 0)
	for _, sub := range subs {
		if !strings.EqualFold(sub.Status, "enabled") || strings.TrimSpace(sub.CallbackURL) == "" {
			continue
		}
		if sub.BoardID != "" && sub.BoardID != boardID {
			continue
		}
		if webhookEventMatches(sub.Events, eventType) {
			matched = append(matched, sub)
		}
	}
	return matched
}

func (t *Twin) dispatchWebhookEvent(subs []WebhookSubscription, boardID, eventType string, payloadObj any) {
	if len(subs) == 0 || t.webhooks == nil {
		return
	}
	envelope := map[string]any{
		"eventId":   store.NewUUIDv7(),
		"eventTime": store.NowUTC(),
		"event": map[string]any{
			"boardId": boardID,
			"type":    eventType,
			"item":    payloadObj,
		},
	}
	body, err := json.Marshal(envelope)
	if err != nil {
		return
	}
	for _, sub := range subs {
		secret := firstNonEmpty(sub.Secret, DefaultOAuthClientSecret)
		sig := saasutil.HMACSHA256Base64(secret, body)
		headers := map[string]string{
			"X-Miro-Signature": sig,
			"X-Miro-Event":     eventType,
		}
		t.webhooks.DispatchAsync(sub.ID, eventType, sub.CallbackURL, body, headers)
	}
}

func webhookEventMatches(events []string, eventType string) bool {
	if len(events) == 0 {
		return true
	}
	for _, ev := range events {
		ev = strings.TrimSpace(ev)
		if ev == "*" || strings.EqualFold(ev, eventType) {
			return true
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// Repository Helpers
// -----------------------------------------------------------------------------

func (t *Twin) getBoardLocked(ctx context.Context, boardID string) (storedBoard, bool, error) {
	var sb storedBoard
	err := t.repo.Get(ctx, recordKindBoard, boardID, &sb)
	if errors.Is(err, store.ErrNotFound) {
		return storedBoard{}, false, nil
	}
	if err != nil {
		return storedBoard{}, false, err
	}
	return sb, true, nil
}

func (t *Twin) listBoardsLocked(ctx context.Context) ([]storedBoard, error) {
	recs, err := t.repo.List(ctx, recordKindBoard)
	if err != nil {
		return nil, err
	}
	out := make([]storedBoard, 0, len(recs))
	for _, rec := range recs {
		var sb storedBoard
		if err := json.Unmarshal(rec.Payload, &sb); err == nil {
			out = append(out, sb)
		}
	}
	return out, nil
}

func (t *Twin) getItemLocked(ctx context.Context, boardID, itemID string) (storedItem, bool, error) {
	var si storedItem
	err := t.repo.Get(ctx, recordKindItem, compositeKey(boardID, itemID), &si)
	if errors.Is(err, store.ErrNotFound) {
		return storedItem{}, false, nil
	}
	if err != nil {
		return storedItem{}, false, err
	}
	return si, true, nil
}

func (t *Twin) listBoardItemsLocked(ctx context.Context, boardID string) ([]storedItem, error) {
	recs, err := t.repo.List(ctx, recordKindItem)
	if err != nil {
		return nil, err
	}
	out := make([]storedItem, 0)
	for _, rec := range recs {
		var si storedItem
		if err := json.Unmarshal(rec.Payload, &si); err == nil && si.BoardID == boardID {
			out = append(out, si)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Order < out[j].Order
	})
	return out, nil
}

func (t *Twin) getConnectorLocked(ctx context.Context, boardID, connID string) (storedConnector, bool, error) {
	var sc storedConnector
	err := t.repo.Get(ctx, recordKindConnector, compositeKey(boardID, connID), &sc)
	if errors.Is(err, store.ErrNotFound) {
		return storedConnector{}, false, nil
	}
	if err != nil {
		return storedConnector{}, false, err
	}
	return sc, true, nil
}

func (t *Twin) listBoardConnectorsLocked(ctx context.Context, boardID string) ([]storedConnector, error) {
	recs, err := t.repo.List(ctx, recordKindConnector)
	if err != nil {
		return nil, err
	}
	out := make([]storedConnector, 0)
	for _, rec := range recs {
		var sc storedConnector
		if err := json.Unmarshal(rec.Payload, &sc); err == nil && sc.BoardID == boardID {
			out = append(out, sc)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Order < out[j].Order
	})
	return out, nil
}

func (t *Twin) getMemberLocked(ctx context.Context, boardID, memberID string) (storedMember, bool, error) {
	var sm storedMember
	err := t.repo.Get(ctx, recordKindMember, compositeKey(boardID, memberID), &sm)
	if errors.Is(err, store.ErrNotFound) {
		return storedMember{}, false, nil
	}
	if err != nil {
		return storedMember{}, false, err
	}
	return sm, true, nil
}

func (t *Twin) listBoardMembersLocked(ctx context.Context, boardID string) ([]storedMember, error) {
	recs, err := t.repo.List(ctx, recordKindMember)
	if err != nil {
		return nil, err
	}
	out := make([]storedMember, 0)
	for _, rec := range recs {
		var sm storedMember
		if err := json.Unmarshal(rec.Payload, &sm); err == nil && sm.BoardID == boardID {
			out = append(out, sm)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Order < out[j].Order
	})
	return out, nil
}

func (t *Twin) listWebhooksLocked(ctx context.Context) ([]WebhookSubscription, error) {
	recs, err := t.repo.List(ctx, recordKindWebhook)
	if err != nil {
		return nil, err
	}
	out := make([]WebhookSubscription, 0, len(recs))
	for _, rec := range recs {
		var sub WebhookSubscription
		if err := json.Unmarshal(rec.Payload, &sub); err == nil {
			out = append(out, sub)
		}
	}
	return out, nil
}

// -----------------------------------------------------------------------------
// URL, Cursor, Normalization & ID Utilities
// -----------------------------------------------------------------------------

func writeCursorList[T any](w http.ResponseWriter, r *http.Request, t *Twin, items []T) {
	if items == nil {
		items = []T{}
	}
	limit := saasutil.IntQuery(r, "limit", 10, 50)
	if limit <= 0 {
		limit = 10
	}
	offset := decodeCursor(r.URL.Query().Get("cursor"))
	if offset == 0 && strings.TrimSpace(r.URL.Query().Get("offset")) != "" {
		offset = saasutil.IntQuery(r, "offset", 0, 0)
	}

	page, hasMore := saasutil.PaginateSlice(items, offset, limit)
	resp := map[string]any{
		"type":  "cursor-list",
		"size":  len(page),
		"limit": limit,
		"total": len(items),
		"data":  page,
	}
	links := &Links{
		Self: t.buildListURL(r, map[string]string{
			"limit": strconv.Itoa(limit),
		}),
	}
	if hasMore {
		nextCursor := encodeCursor(offset + len(page))
		resp["cursor"] = nextCursor
		links.Next = t.buildListURL(r, map[string]string{
			"limit":  strconv.Itoa(limit),
			"cursor": nextCursor,
		})
	}
	resp["links"] = links
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func encodeCursor(offset int) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(offset)))
}

func decodeCursor(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
		return n
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(string(b))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func (t *Twin) apiBaseURL() string {
	return "https://api.miro." + t.tld
}

func (t *Twin) boardSelfURL(boardID string) string {
	return fmt.Sprintf("%s/v2/boards/%s", t.apiBaseURL(), url.PathEscape(boardID))
}

func (t *Twin) boardViewURL(boardID string) string {
	return fmt.Sprintf("https://miro.%s/app/board/%s/", t.tld, url.PathEscape(boardID))
}

func (t *Twin) itemSelfURL(boardID, segment, itemID string) string {
	return fmt.Sprintf("%s/v2/boards/%s/%s/%s", t.apiBaseURL(), url.PathEscape(boardID), segment, url.PathEscape(itemID))
}

func (t *Twin) connectorSelfURL(boardID, connID string) string {
	return fmt.Sprintf("%s/v2/boards/%s/connectors/%s", t.apiBaseURL(), url.PathEscape(boardID), url.PathEscape(connID))
}

func (t *Twin) memberSelfURL(boardID, memberID string) string {
	return fmt.Sprintf("%s/v2/boards/%s/members/%s", t.apiBaseURL(), url.PathEscape(boardID), url.PathEscape(memberID))
}

func (t *Twin) buildListURL(r *http.Request, overrides map[string]string) string {
	q := r.URL.Query()
	for k, v := range overrides {
		q.Set(k, v)
	}
	encoded := q.Encode()
	if encoded == "" {
		return t.apiBaseURL() + r.URL.Path
	}
	return t.apiBaseURL() + r.URL.Path + "?" + encoded
}

func itemPathSegment(itemType string) string {
	switch itemType {
	case "sticky_note":
		return "sticky_notes"
	case "card":
		return "cards"
	case "shape":
		return "shapes"
	case "frame":
		return "frames"
	default:
		return "items"
	}
}

func normalizeBoardPolicy(pol *BoardPolicy) *BoardPolicy {
	out := &BoardPolicy{
		PermissionsPolicy: &PermissionsPolicy{
			CollaborationToolsStartAccess: "all_editors",
			CopyAccess:                    "anyone",
			SharingAccess:                 "team_members_with_editing_rights",
		},
		SharingPolicy: &SharingPolicy{
			Access:                            "private",
			InviteToAccountAndBoardLinkAccess: "no_access",
			OrganizationAccess:                "private",
			TeamAccess:                        "private",
		},
	}
	return mergeBoardPolicy(out, pol)
}

func mergeBoardPolicy(base, patch *BoardPolicy) *BoardPolicy {
	if base == nil {
		base = &BoardPolicy{}
	}
	if patch == nil {
		return base
	}
	if patch.PermissionsPolicy != nil {
		if base.PermissionsPolicy == nil {
			base.PermissionsPolicy = &PermissionsPolicy{}
		}
		if patch.PermissionsPolicy.CollaborationToolsStartAccess != "" {
			base.PermissionsPolicy.CollaborationToolsStartAccess = patch.PermissionsPolicy.CollaborationToolsStartAccess
		}
		if patch.PermissionsPolicy.CopyAccess != "" {
			base.PermissionsPolicy.CopyAccess = patch.PermissionsPolicy.CopyAccess
		}
		if patch.PermissionsPolicy.SharingAccess != "" {
			base.PermissionsPolicy.SharingAccess = patch.PermissionsPolicy.SharingAccess
		}
	}
	if patch.SharingPolicy != nil {
		if base.SharingPolicy == nil {
			base.SharingPolicy = &SharingPolicy{}
		}
		if patch.SharingPolicy.Access != "" {
			base.SharingPolicy.Access = patch.SharingPolicy.Access
		}
		if patch.SharingPolicy.InviteToAccountAndBoardLinkAccess != "" {
			base.SharingPolicy.InviteToAccountAndBoardLinkAccess = patch.SharingPolicy.InviteToAccountAndBoardLinkAccess
		}
		if patch.SharingPolicy.OrganizationAccess != "" {
			base.SharingPolicy.OrganizationAccess = patch.SharingPolicy.OrganizationAccess
		}
		if patch.SharingPolicy.TeamAccess != "" {
			base.SharingPolicy.TeamAccess = patch.SharingPolicy.TeamAccess
		}
	}
	return base
}

func normalizePosition(pos *Position, hasParent bool) *Position {
	out := &Position{
		Origin:     "center",
		RelativeTo: "canvas_center",
	}
	if hasParent {
		out.RelativeTo = "parent_top_left"
	}
	if pos != nil {
		out.X = pos.X
		out.Y = pos.Y
		if strings.TrimSpace(pos.Origin) != "" {
			out.Origin = strings.TrimSpace(pos.Origin)
		}
		if strings.TrimSpace(pos.RelativeTo) != "" {
			out.RelativeTo = strings.TrimSpace(pos.RelativeTo)
		}
	}
	return out
}

func normalizeConnectorEnd(t *Twin, boardID string, end *ConnectorEnd) *ConnectorEnd {
	if end == nil {
		return nil
	}
	cp := *end
	cp.ID = strings.TrimSpace(cp.ID)
	if cp.SnapTo == "" {
		cp.SnapTo = "auto"
	}
	if cp.ID != "" {
		cp.Links = &Links{Self: t.itemSelfURL(boardID, "items", cp.ID)}
	}
	return &cp
}

func compositeKey(boardID, id string) string {
	return boardID + ":" + id
}

func newBoardID() string {
	buf := make([]byte, 9)
	_, _ = rand.Read(buf)
	return "uXjV" + base64.RawURLEncoding.EncodeToString(buf) + "="
}

func newNumericID() string {
	var buf [8]byte
	_, _ = rand.Read(buf[:])
	v := binary.BigEndian.Uint64(buf[:]) % 1_000_000_000_000
	return fmt.Sprintf("3458764%012d", v)
}

func displayNameFromEmail(email string) string {
	local := email
	if idx := strings.Index(email, "@"); idx > 0 {
		local = email[:idx]
	}
	parts := strings.FieldsFunc(local, func(r rune) bool {
		return r == '.' || r == '_' || r == '-'
	})
	for i, p := range parts {
		if len(p) > 0 {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	if len(parts) == 0 {
		return email
	}
	return strings.Join(parts, " ")
}

func splitAndUnescape(s string) []string {
	if s == "" {
		return nil
	}
	raw := strings.Split(s, "/")
	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		if unesc, err := url.PathUnescape(seg); err == nil {
			out = append(out, unesc)
		} else {
			out = append(out, seg)
		}
	}
	return out
}

func splitPathRemainder(path, prefix string) []string {
	if path == prefix {
		return nil
	}
	rem := strings.TrimPrefix(path, prefix+"/")
	return splitAndUnescape(rem)
}

func cloneMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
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

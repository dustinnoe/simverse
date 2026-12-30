package smartsheet

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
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
	// DefaultAccessToken is the built-in Smartsheet API access token accepted by the twin.
	DefaultAccessToken = "simverse-smartsheet-token"
	// DefaultOAuthClientID is the built-in OAuth 2.0 client_id.
	DefaultOAuthClientID = "simverse-smartsheet-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 client_secret.
	DefaultOAuthClientSecret = "simverse-smartsheet-secret"

	// DefaultAccountID is the built-in Smartsheet account ID.
	DefaultAccountID int64 = 1000000000000000
	// DefaultAccountName is the built-in Smartsheet account name.
	DefaultAccountName = "Simverse Organization"
	// DefaultUserID is the built-in authenticated user ID.
	DefaultUserID int64 = 1000000000000001
	// DefaultUserEmail is the built-in authenticated user email.
	DefaultUserEmail = "simverse@example.com"
	// DefaultUserFirstName is the built-in authenticated user first name.
	DefaultUserFirstName = "Simverse"
	// DefaultUserLastName is the built-in authenticated user last name.
	DefaultUserLastName = "User"

	defaultPageSize = 100
	maxPageSize     = 1000
)

// Smartsheet API 2.0 error codes.
const (
	errCodeInvalidToken   = 1002
	errCodeNotAuthorized  = 1004
	errCodeMethodNotAllow = 1005
	errCodeNotFound       = 1006
	errCodeUnableToParse  = 1008
	errCodeMissingAttr    = 1012
	errCodeInvalidParam   = 1018
	errCodeColumnNotFound = 1036
	errCodePrimaryColumn  = 1054
)

// Twin implements the Smartsheet REST API 2.0 SaaS twin (smartsheet.<tld>, api.smartsheet.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	client   *http.Client
	mu       sync.Mutex
	seq      int64
}

func defaultCredentials() []saasutil.Credential {
	return []saasutil.Credential{
		{
			ID:    "default-smartsheet-token",
			Kind:  saasutil.AuthKindBearer,
			Token: DefaultAccessToken,
			Owner: strconv.FormatInt(DefaultUserID, 10),
			Email: DefaultUserEmail,
			Metadata: map[string]string{
				"first_name": DefaultUserFirstName,
				"last_name":  DefaultUserLastName,
			},
		},
		{
			ID:           "default-smartsheet-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        strconv.FormatInt(DefaultUserID, 10),
			Email:        DefaultUserEmail,
		},
	}
}

func defaultUserProfile() UserProfile {
	return UserProfile{
		ID:                   DefaultUserID,
		Email:                DefaultUserEmail,
		FirstName:            DefaultUserFirstName,
		LastName:             DefaultUserLastName,
		Admin:                true,
		LicensedSheetCreator: true,
		GroupAdmin:           true,
		ResourceViewer:       true,
		Locale:               "en_US",
		TimeZone:             "US/Pacific",
		Account: &Account{
			ID:   DefaultAccountID,
			Name: DefaultAccountName,
		},
	}
}

// New creates a new Smartsheet SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("smartsheet")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
		client: &http.Client{
			Timeout: 2 * time.Second,
		},
	}
}

// Name returns the canonical Simverse twin name.
func (t *Twin) Name() string { return "smartsheet" }

// Hostnames returns the virtual hostnames routed to the Smartsheet twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"smartsheet." + t.tld,
		"api.smartsheet." + t.tld,
	}
}

// Handler returns the HTTP handler for the Smartsheet twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset wipes all persisted Smartsheet records and resets internal sequence state.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seq = 0
	return t.repo.ClearTwin(ctx)
}

// Seed populates initial Smartsheet credentials, users, workspaces, sheets, rows, discussions, and webhooks.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed smartsheet auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedComment struct {
		ID         int64    `json:"id"`
		Text       string   `json:"text"`
		CreatedBy  *UserRef `json:"createdBy"`
		CreatedAt  string   `json:"createdAt"`
		ModifiedAt string   `json:"modifiedAt"`
	}
	type seedDiscussion struct {
		ID         int64         `json:"id"`
		SheetID    int64         `json:"sheetId"`
		ParentID   int64         `json:"parentId"`
		ParentType string        `json:"parentType"`
		Title      string        `json:"title"`
		Comment    *seedComment  `json:"comment"`
		Comments   []seedComment `json:"comments"`
		CreatedBy  *UserRef      `json:"createdBy"`
	}
	type seedRow struct {
		ID         int64  `json:"id"`
		SheetID    int64  `json:"sheetId"`
		RowNumber  int    `json:"rowNumber"`
		ParentID   int64  `json:"parentId"`
		Expanded   *bool  `json:"expanded"`
		Locked     bool   `json:"locked"`
		Cells      []Cell `json:"cells"`
		CreatedAt  string `json:"createdAt"`
		ModifiedAt string `json:"modifiedAt"`
	}
	type seedSheet struct {
		ID          int64            `json:"id"`
		Name        string           `json:"name"`
		WorkspaceID int64            `json:"workspaceId"`
		Version     int              `json:"version"`
		Columns     []Column         `json:"columns"`
		Rows        []seedRow        `json:"rows"`
		Discussions []seedDiscussion `json:"discussions"`
		CreatedAt   string           `json:"createdAt"`
		ModifiedAt  string           `json:"modifiedAt"`
	}
	type seedWorkspace struct {
		ID          int64       `json:"id"`
		Name        string      `json:"name"`
		AccessLevel string      `json:"accessLevel"`
		Sheets      []seedSheet `json:"sheets"`
	}
	type seedWebhook struct {
		ID            int64            `json:"id"`
		Name          string           `json:"name"`
		CallbackURL   string           `json:"callbackUrl"`
		Scope         string           `json:"scope"`
		ScopeObjectID int64            `json:"scopeObjectId"`
		Subscope      *WebhookSubscope `json:"subscope"`
		Events        []string         `json:"events"`
		Version       int              `json:"version"`
		Enabled       *bool            `json:"enabled"`
		Status        string           `json:"status"`
		SharedSecret  string           `json:"sharedSecret"`
	}

	var seed struct {
		Users       []UserProfile    `json:"users"`
		Workspaces  []seedWorkspace  `json:"workspaces"`
		Sheets      []seedSheet      `json:"sheets"`
		Rows        []seedRow        `json:"rows"`
		Discussions []seedDiscussion `json:"discussions"`
		Webhooks    []seedWebhook    `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode smartsheet seed: %w", err)
	}

	now := store.NowUTC()
	defAuthor := UserRef{
		Email: DefaultUserEmail,
		Name:  DefaultUserFirstName + " " + DefaultUserLastName,
	}

	// 1. Users
	for _, u := range seed.Users {
		if u.ID == 0 {
			u.ID = newSmartsheetID()
		}
		if u.Locale == "" {
			u.Locale = "en_US"
		}
		if u.TimeZone == "" {
			u.TimeZone = "US/Pacific"
		}
		if u.Account == nil {
			u.Account = &Account{ID: DefaultAccountID, Name: DefaultAccountName}
		}
		if err := t.repo.Put(ctx, "user", idKey(u.ID), u); err != nil {
			return err
		}
	}

	seedSheetFn := func(ss seedSheet, fallbackWS int64) error {
		sheetID := ss.ID
		if sheetID == 0 {
			sheetID = newSmartsheetID()
		}
		wsID := ss.WorkspaceID
		if wsID == 0 {
			wsID = fallbackWS
		}
		cols := normalizeColumns(ss.Columns)
		ct := ss.CreatedAt
		if ct == "" {
			ct = now
		}
		mt := ss.ModifiedAt
		if mt == "" {
			mt = ct
		}
		ver := ss.Version
		if ver <= 0 {
			ver = 1
		}
		sh := Sheet{
			ID:                      sheetID,
			Name:                    ss.Name,
			WorkspaceID:             wsID,
			Version:                 ver,
			TotalRowCount:           len(ss.Rows),
			AccessLevel:             "OWNER",
			EffectiveAttachmentOpts: []string{"FILE", "LINK"},
			Permalink:               fmt.Sprintf("https://smartsheet.%s/sheets/%d", t.tld, sheetID),
			CreatedAt:               ct,
			ModifiedAt:              mt,
			Columns:                 cols,
		}
		if err := t.repo.Put(ctx, "sheet", idKey(sh.ID), storedSheet{Sheet: sh}); err != nil {
			return err
		}
		for i, sr := range ss.Rows {
			rowID := sr.ID
			if rowID == 0 {
				rowID = newSmartsheetID()
			}
			rn := sr.RowNumber
			if rn <= 0 {
				rn = i + 1
			}
			exp := true
			if sr.Expanded != nil {
				exp = *sr.Expanded
			}
			rct := sr.CreatedAt
			if rct == "" {
				rct = ct
			}
			rmt := sr.ModifiedAt
			if rmt == "" {
				rmt = rct
			}
			row := Row{
				ID:          rowID,
				SheetID:     sh.ID,
				RowNumber:   rn,
				ParentID:    sr.ParentID,
				Expanded:    exp,
				Locked:      sr.Locked,
				AccessLevel: "OWNER",
				CreatedAt:   rct,
				ModifiedAt:  rmt,
				Cells:       normalizeCells(cols, sr.Cells),
			}
			if err := t.repo.Put(ctx, "row", rowKey(sh.ID, row.ID), storedRow{SheetID: sh.ID, Row: row}); err != nil {
				return err
			}
		}
		for _, sd := range ss.Discussions {
			if err := t.putSeedDiscussionLocked(ctx, sh.ID, sd.ID, sd.ParentID, sd.ParentType, sd.Title, sd.CreatedBy, sd.Comment, sd.Comments, defAuthor, now); err != nil {
				return err
			}
		}
		return nil
	}

	// 2. Workspaces (with optional nested sheets)
	for _, sw := range seed.Workspaces {
		wsID := sw.ID
		if wsID == 0 {
			wsID = newSmartsheetID()
		}
		access := sw.AccessLevel
		if access == "" {
			access = "OWNER"
		}
		ws := Workspace{
			ID:          wsID,
			Name:        sw.Name,
			AccessLevel: access,
			Permalink:   fmt.Sprintf("https://smartsheet.%s/workspaces/%d", t.tld, wsID),
		}
		if err := t.repo.Put(ctx, "workspace", idKey(ws.ID), ws); err != nil {
			return err
		}
		for _, ss := range sw.Sheets {
			if err := seedSheetFn(ss, ws.ID); err != nil {
				return err
			}
		}
	}

	// 3. Top-level sheets
	for _, ss := range seed.Sheets {
		if err := seedSheetFn(ss, 0); err != nil {
			return err
		}
	}

	// 4. Top-level rows
	touchedSheets := make(map[int64]bool)
	for _, sr := range seed.Rows {
		if sr.SheetID == 0 {
			continue
		}
		sh, ok := t.getSheetLocked(ctx, sr.SheetID)
		if !ok {
			continue
		}
		existingRows := t.listRowsLocked(ctx, sh.ID)
		rowID := sr.ID
		if rowID == 0 {
			rowID = newSmartsheetID()
		}
		rn := sr.RowNumber
		if rn <= 0 {
			rn = len(existingRows) + 1
		}
		exp := true
		if sr.Expanded != nil {
			exp = *sr.Expanded
		}
		rct := sr.CreatedAt
		if rct == "" {
			rct = now
		}
		rmt := sr.ModifiedAt
		if rmt == "" {
			rmt = rct
		}
		row := Row{
			ID:          rowID,
			SheetID:     sh.ID,
			RowNumber:   rn,
			ParentID:    sr.ParentID,
			Expanded:    exp,
			Locked:      sr.Locked,
			AccessLevel: "OWNER",
			CreatedAt:   rct,
			ModifiedAt:  rmt,
			Cells:       normalizeCells(sh.Columns, sr.Cells),
		}
		if err := t.repo.Put(ctx, "row", rowKey(sh.ID, row.ID), storedRow{SheetID: sh.ID, Row: row}); err != nil {
			return err
		}
		touchedSheets[sh.ID] = true
	}
	for sheetID := range touchedSheets {
		if sh, ok := t.getSheetLocked(ctx, sheetID); ok {
			rows := t.listRowsLocked(ctx, sheetID)
			sh.TotalRowCount = len(rows)
			_ = t.repo.Put(ctx, "sheet", idKey(sh.ID), storedSheet{Sheet: sh})
		}
	}

	// 5. Top-level discussions
	for _, sd := range seed.Discussions {
		if sd.SheetID == 0 {
			continue
		}
		if err := t.putSeedDiscussionLocked(ctx, sd.SheetID, sd.ID, sd.ParentID, sd.ParentType, sd.Title, sd.CreatedBy, sd.Comment, sd.Comments, defAuthor, now); err != nil {
			return err
		}
	}

	// 6. Webhooks (persisted directly without live HTTP challenge handshake at seed time)
	for _, swh := range seed.Webhooks {
		if strings.TrimSpace(swh.CallbackURL) == "" || swh.ScopeObjectID == 0 {
			continue
		}
		whID := swh.ID
		if whID == 0 {
			whID = newSmartsheetID()
		}
		scope := swh.Scope
		if scope == "" {
			scope = "sheet"
		}
		events := swh.Events
		if len(events) == 0 {
			events = []string{"*.*"}
		}
		ver := swh.Version
		if ver <= 0 {
			ver = 1
		}
		enabled := true
		if swh.Enabled != nil {
			enabled = *swh.Enabled
		}
		status := swh.Status
		if status == "" {
			if enabled {
				status = "ENABLED"
			} else {
				status = "NEW_NOT_VERIFIED"
			}
		}
		secret := swh.SharedSecret
		if secret == "" {
			secret = saasutil.RandomID("", 32)
		}
		wh := Webhook{
			ID:            whID,
			Name:          swh.Name,
			CallbackURL:   strings.TrimSpace(swh.CallbackURL),
			Scope:         scope,
			ScopeObjectID: swh.ScopeObjectID,
			Subscope:      swh.Subscope,
			Events:        events,
			Version:       ver,
			Enabled:       enabled,
			Status:        status,
			SharedSecret:  secret,
			CreatedAt:     now,
			ModifiedAt:    now,
		}
		if err := t.repo.Put(ctx, "webhook", idKey(wh.ID), wh); err != nil {
			return err
		}
	}

	return nil
}

func (t *Twin) putSeedDiscussionLocked(
	ctx context.Context,
	sheetID, discID, parentID int64,
	parentType, title string,
	createdBy *UserRef,
	firstComment any,
	commentsList any,
	defAuthor UserRef,
	now string,
) error {
	if discID == 0 {
		discID = newSmartsheetID()
	}
	if parentID == 0 {
		parentID = sheetID
	}
	if parentType == "" {
		if parentID != sheetID {
			parentType = "ROW"
		} else {
			parentType = "SHEET"
		}
	}
	author := defAuthor
	if createdBy != nil {
		if createdBy.Email != "" {
			author.Email = createdBy.Email
		}
		if createdBy.Name != "" {
			author.Name = createdBy.Name
		}
	}

	type rawComment struct {
		ID         int64    `json:"id"`
		Text       string   `json:"text"`
		CreatedBy  *UserRef `json:"createdBy"`
		CreatedAt  string   `json:"createdAt"`
		ModifiedAt string   `json:"modifiedAt"`
	}
	var allRaw []rawComment
	if b, err := json.Marshal(firstComment); err == nil && string(b) != "null" {
		var rc rawComment
		if err := json.Unmarshal(b, &rc); err == nil && strings.TrimSpace(rc.Text) != "" {
			allRaw = append(allRaw, rc)
		}
	}
	if b, err := json.Marshal(commentsList); err == nil && string(b) != "null" {
		var list []rawComment
		if err := json.Unmarshal(b, &list); err == nil {
			for _, rc := range list {
				if strings.TrimSpace(rc.Text) != "" {
					allRaw = append(allRaw, rc)
				}
			}
		}
	}

	comments := make([]Comment, 0, len(allRaw))
	for _, rc := range allRaw {
		cid := rc.ID
		if cid == 0 {
			cid = newSmartsheetID()
		}
		ca := author
		if rc.CreatedBy != nil {
			if rc.CreatedBy.Email != "" {
				ca.Email = rc.CreatedBy.Email
			}
			if rc.CreatedBy.Name != "" {
				ca.Name = rc.CreatedBy.Name
			}
		}
		ct := rc.CreatedAt
		if ct == "" {
			ct = now
		}
		mt := rc.ModifiedAt
		if mt == "" {
			mt = ct
		}
		comments = append(comments, Comment{
			ID:           cid,
			Text:         rc.Text,
			CreatedBy:    ca,
			CreatedAt:    ct,
			ModifiedAt:   mt,
			DiscussionID: discID,
		})
	}

	lastAt := now
	lastUser := author
	if len(comments) > 0 {
		last := comments[len(comments)-1]
		lastAt = last.CreatedAt
		lastUser = last.CreatedBy
	}
	t.seq++
	d := Discussion{
		ID:                discID,
		Title:             title,
		ParentID:          parentID,
		ParentType:        parentType,
		AccessLevel:       "OWNER",
		CreatedBy:         author,
		LastCommentedAt:   lastAt,
		LastCommentedUser: &lastUser,
		CommentCount:      len(comments),
		Comments:          comments,
	}
	return t.repo.Put(ctx, "discussion", discussionKey(sheetID, d.ID), storedDiscussion{
		SheetID:    sheetID,
		Order:      t.seq,
		Discussion: d,
	})
}

// --- HTTP Routing & Auth ---

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	parts := splitPathSegments(r.URL)

	// OAuth 2.0 token endpoint: POST /2.0/token (unauthenticated; validates client credentials / hash / refresh_token).
	if len(parts) == 2 && parts[0] == "2.0" && parts[1] == "token" && r.Method == http.MethodPost {
		t.handleOAuthToken(w, r)
		return
	}

	// All other endpoints strictly require a valid Bearer access token.
	cred, tok, ok := t.authenticate(r)
	if !ok {
		writeSmartsheetError(w, http.StatusUnauthorized, errCodeInvalidToken, "Your Access Token is invalid.")
		return
	}

	if len(parts) < 2 || parts[0] != "2.0" {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}

	rest := parts[1:]
	switch rest[0] {
	case "token":
		if len(rest) == 1 && r.Method == http.MethodDelete {
			t.handleRevokeToken(w, r, tok)
			return
		}
		writeSmartsheetError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllow, "Method not allowed.")

	case "users":
		if len(rest) == 2 && rest[1] == "me" {
			if r.Method != http.MethodGet {
				writeSmartsheetError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllow, "Method not allowed.")
				return
			}
			t.handleGetCurrentUser(w, r, cred)
			return
		}
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")

	case "workspaces":
		t.routeWorkspaces(w, r, rest[1:], cred)

	case "sheets":
		t.routeSheets(w, r, rest[1:], cred)

	case "webhooks":
		t.routeWebhooks(w, r, rest[1:], cred)

	default:
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
	}
}

func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, string, bool) {
	tok, ok := saasutil.ExtractBearer(r)
	if !ok {
		return saasutil.Credential{}, "", false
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
		return saasutil.Credential{}, "", false
	}
	return cred, tok, true
}

func (t *Twin) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	// Support Smartsheet's native `hash` parameter (SHA-256 of "<client_secret>|<code>" or "<client_secret>|<refresh_token>")
	// in addition to standard OAuth 2.0 `client_secret` and HTTP Basic Auth.
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "unable to read request body",
		})
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(rawBody))

	// Inspect params to check if Smartsheet `hash` is supplied without `client_secret`.
	params := parseBodyParams(r.Header.Get("Content-Type"), rawBody, r.URL.Query())
	_, basicPass, hasBasic := saasutil.ExtractBasic(r)
	if saasutil.StringParam(params, "client_secret") == "" && (!hasBasic || basicPass == "") {
		hashVal := strings.ToLower(saasutil.StringParam(params, "hash"))
		clientID := saasutil.StringParam(params, "client_id")
		grantType := saasutil.StringParam(params, "grant_type")
		if hashVal != "" && clientID != "" {
			var subject string
			switch grantType {
			case "authorization_code":
				subject = saasutil.StringParam(params, "code")
			case "refresh_token":
				subject = saasutil.StringParam(params, "refresh_token")
			}
			if subject != "" {
				if secret, matched := t.matchClientByHash(r.Context(), clientID, subject, hashVal); matched {
					// Inject resolved client_secret into a clean JSON body for HandleOAuth2Token.
					params["client_secret"] = secret
					rewritten, _ := json.Marshal(params)
					r.Body = io.NopCloser(bytes.NewReader(rewritten))
					r.Header.Set("Content-Type", "application/json")
				}
			}
		}
	}

	t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
		TokenPrefix:   "ss_at_",
		RefreshPrefix: "ss_rt_",
		ExpiresIn:     604799,
		AllowedGrants: []string{"authorization_code", "refresh_token", "client_credentials"},
	})
}

func (t *Twin) matchClientByHash(ctx context.Context, clientID, subject, hashHex string) (string, bool) {
	creds, err := t.auth.ListEffective(ctx)
	if err != nil {
		return "", false
	}
	for _, c := range creds {
		if c.Kind != saasutil.AuthKindOAuthClient || c.ClientID != clientID || c.Revoked || c.IsExpired() {
			continue
		}
		sum := sha256.Sum256([]byte(c.ClientSecret + "|" + subject))
		if hex.EncodeToString(sum[:]) == hashHex {
			return c.ClientSecret, true
		}
	}
	return "", false
}

func (t *Twin) handleRevokeToken(w http.ResponseWriter, r *http.Request, tok string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, _ = t.auth.RevokeByToken(r.Context(), tok)
	writeResult(w, nil, 0)
}

func (t *Twin) handleGetCurrentUser(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()
	user := t.resolveCurrentUserLocked(r.Context(), cred)
	saasutil.WriteJSON(w, http.StatusOK, user)
}

func (t *Twin) resolveCurrentUserLocked(ctx context.Context, cred saasutil.Credential) UserProfile {
	// Check persisted users matching by ID, Owner, or Email.
	recs, err := t.repo.List(ctx, "user")
	if err == nil {
		for _, rec := range recs {
			var u UserProfile
			if json.Unmarshal(rec.Payload, &u) != nil {
				continue
			}
			if cred.Email != "" && strings.EqualFold(u.Email, cred.Email) {
				return u
			}
			if cred.Owner != "" && strconv.FormatInt(u.ID, 10) == cred.Owner {
				return u
			}
		}
	}

	u := defaultUserProfile()
	if cred.Email != "" {
		u.Email = cred.Email
	}
	if cred.Owner != "" {
		if id, err := strconv.ParseInt(cred.Owner, 10, 64); err == nil && id > 0 {
			u.ID = id
		}
	}
	if fn := strings.TrimSpace(cred.Metadata["first_name"]); fn != "" {
		u.FirstName = fn
	}
	if ln := strings.TrimSpace(cred.Metadata["last_name"]); ln != "" {
		u.LastName = ln
	}
	return u
}

func userRefFromProfile(u UserProfile) UserRef {
	name := strings.TrimSpace(u.FirstName + " " + u.LastName)
	if name == "" {
		name = u.Email
	}
	return UserRef{
		Email: u.Email,
		Name:  name,
	}
}

// --- Workspaces Handlers ---

func (t *Twin) routeWorkspaces(w http.ResponseWriter, r *http.Request, rest []string, cred saasutil.Credential) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListWorkspaces(w, r)
		case http.MethodPost:
			t.handleCreateWorkspace(w, r)
		default:
			writeSmartsheetError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllow, "Method not allowed.")
		}

	case 1:
		wsID, ok := parseID(rest[0])
		if !ok {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeInvalidParam, "Invalid workspaceId parameter.")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleGetWorkspace(w, r, wsID)
		case http.MethodPut:
			t.handleUpdateWorkspace(w, r, wsID)
		case http.MethodDelete:
			t.handleDeleteWorkspace(w, r, wsID)
		default:
			writeSmartsheetError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllow, "Method not allowed.")
		}

	case 2:
		wsID, ok := parseID(rest[0])
		if !ok {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeInvalidParam, "Invalid workspaceId parameter.")
			return
		}
		if rest[1] == "sheets" && r.Method == http.MethodPost {
			t.handleCreateSheet(w, r, wsID, cred)
			return
		}
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")

	default:
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
	}
}

func (t *Twin) handleListWorkspaces(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	all := t.listWorkspacesLocked(r.Context())
	summaries := make([]WorkspaceSummary, 0, len(all))
	for _, ws := range all {
		summaries = append(summaries, WorkspaceSummary{
			ID:          ws.ID,
			Name:        ws.Name,
			AccessLevel: ws.AccessLevel,
			Permalink:   ws.Permalink,
		})
	}
	writeIndexResult(w, r, summaries)
}

func (t *Twin) handleCreateWorkspace(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Unable to parse request: "+err.Error())
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, "A required attribute is missing from your request: name.")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	wsID := newSmartsheetID()
	ws := Workspace{
		ID:          wsID,
		Name:        name,
		AccessLevel: "OWNER",
		Permalink:   fmt.Sprintf("https://smartsheet.%s/workspaces/%d", t.tld, wsID),
	}
	if err := t.repo.Put(r.Context(), "workspace", idKey(ws.ID), ws); err != nil {
		writeSmartsheetError(w, http.StatusInternalServerError, 4000, "Failed to persist workspace.")
		return
	}
	writeResult(w, WorkspaceSummary{
		ID:          ws.ID,
		Name:        ws.Name,
		AccessLevel: ws.AccessLevel,
		Permalink:   ws.Permalink,
	}, 0)
}

func (t *Twin) handleGetWorkspace(w http.ResponseWriter, r *http.Request, wsID int64) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ws, ok := t.getWorkspaceLocked(r.Context(), wsID)
	if !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	sheets := t.listSheetsLocked(r.Context())
	wsSheets := make([]SheetSummary, 0)
	for _, sh := range sheets {
		if sh.WorkspaceID == wsID {
			wsSheets = append(wsSheets, sheetSummary(sh))
		}
	}
	ws.Sheets = wsSheets
	ws.Folders = []any{}
	ws.Reports = []any{}
	ws.Sights = []any{}
	ws.Templates = []any{}
	saasutil.WriteJSON(w, http.StatusOK, ws)
}

func (t *Twin) handleUpdateWorkspace(w http.ResponseWriter, r *http.Request, wsID int64) {
	var body struct {
		Name string `json:"name"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Unable to parse request: "+err.Error())
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, "A required attribute is missing from your request: name.")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ws, ok := t.getWorkspaceLocked(r.Context(), wsID)
	if !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	ws.Name = name
	if err := t.repo.Put(r.Context(), "workspace", idKey(ws.ID), ws); err != nil {
		writeSmartsheetError(w, http.StatusInternalServerError, 4000, "Failed to update workspace.")
		return
	}
	writeResult(w, WorkspaceSummary{
		ID:          ws.ID,
		Name:        ws.Name,
		AccessLevel: ws.AccessLevel,
		Permalink:   ws.Permalink,
	}, 0)
}

func (t *Twin) handleDeleteWorkspace(w http.ResponseWriter, r *http.Request, wsID int64) {
	t.mu.Lock()
	defer t.mu.Unlock()

	deleted, err := t.repo.Delete(r.Context(), "workspace", idKey(wsID))
	if err != nil || !deleted {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	writeResult(w, nil, 0)
}

// --- Sheets, Columns, Rows, Discussions Handlers ---

func (t *Twin) routeSheets(w http.ResponseWriter, r *http.Request, rest []string, cred saasutil.Credential) {
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListSheets(w, r)
		case http.MethodPost:
			t.handleCreateSheet(w, r, 0, cred)
		default:
			writeSmartsheetError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllow, "Method not allowed.")
		}
		return
	}

	sheetID, ok := parseID(rest[0])
	if !ok {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeInvalidParam, "Invalid sheetId parameter.")
		return
	}

	if len(rest) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.handleGetSheet(w, r, sheetID)
		case http.MethodPut:
			t.handleUpdateSheet(w, r, sheetID, cred)
		case http.MethodDelete:
			t.handleDeleteSheet(w, r, sheetID, cred)
		default:
			writeSmartsheetError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllow, "Method not allowed.")
		}
		return
	}

	switch rest[1] {
	case "columns":
		t.routeColumns(w, r, sheetID, rest[2:], cred)
	case "rows":
		t.routeRows(w, r, sheetID, rest[2:], cred)
	case "discussions":
		t.routeDiscussions(w, r, sheetID, rest[2:], cred)
	default:
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
	}
}

func (t *Twin) handleListSheets(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var modSince time.Time
	hasModSince := false
	if raw := strings.TrimSpace(r.URL.Query().Get("modifiedSince")); raw != "" {
		if ts, err := time.Parse(time.RFC3339, raw); err == nil {
			modSince = ts
			hasModSince = true
		} else {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeInvalidParam, "Invalid modifiedSince timestamp; expected RFC3339.")
			return
		}
	}

	sheets := t.listSheetsLocked(r.Context())
	out := make([]SheetSummary, 0, len(sheets))
	for _, sh := range sheets {
		if hasModSince {
			ts, err := time.Parse(time.RFC3339, sh.ModifiedAt)
			if err == nil && ts.Before(modSince) {
				continue
			}
		}
		out = append(out, sheetSummary(sh))
	}
	writeIndexResult(w, r, out)
}

func (t *Twin) handleCreateSheet(w http.ResponseWriter, r *http.Request, wsID int64, cred saasutil.Credential) {
	var body struct {
		Name        string   `json:"name"`
		WorkspaceID int64    `json:"workspaceId"`
		Columns     []Column `json:"columns"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Unable to parse request: "+err.Error())
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, "A required attribute is missing from your request: name.")
		return
	}
	if len(body.Columns) == 0 {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, "A required attribute is missing from your request: columns.")
		return
	}

	primaryCount := 0
	for i, c := range body.Columns {
		if strings.TrimSpace(c.Title) == "" {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, fmt.Sprintf("A required attribute is missing from your request: columns[%d].title.", i))
			return
		}
		if c.Primary {
			primaryCount++
		}
	}
	if primaryCount > 1 {
		writeSmartsheetError(w, http.StatusBadRequest, errCodePrimaryColumn, "The new sheet must contain exactly one primary column.")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if wsID == 0 {
		wsID = body.WorkspaceID
	}
	if wsID > 0 {
		if _, ok := t.getWorkspaceLocked(r.Context(), wsID); !ok {
			writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
			return
		}
	}

	now := store.NowUTC()
	sheetID := newSmartsheetID()
	cols := normalizeColumns(body.Columns)
	sh := Sheet{
		ID:                      sheetID,
		Name:                    name,
		WorkspaceID:             wsID,
		Version:                 1,
		TotalRowCount:           0,
		AccessLevel:             "OWNER",
		EffectiveAttachmentOpts: []string{"FILE", "LINK"},
		Permalink:               fmt.Sprintf("https://smartsheet.%s/sheets/%d", t.tld, sheetID),
		CreatedAt:               now,
		ModifiedAt:              now,
		Columns:                 cols,
		Rows:                    []Row{},
	}
	if err := t.repo.Put(r.Context(), "sheet", idKey(sh.ID), storedSheet{Sheet: sh}); err != nil {
		writeSmartsheetError(w, http.StatusInternalServerError, 4000, "Failed to persist sheet.")
		return
	}
	_ = cred
	writeResult(w, sh, 0)
}

func (t *Twin) handleGetSheet(w http.ResponseWriter, r *http.Request, sheetID int64) {
	t.mu.Lock()
	defer t.mu.Unlock()

	sh, ok := t.getSheetLocked(r.Context(), sheetID)
	if !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}

	rows := t.listRowsLocked(r.Context(), sheetID)
	sh.TotalRowCount = len(rows)

	q := r.URL.Query()
	if rawRowIDs := strings.TrimSpace(q.Get("rowIds")); rawRowIDs != "" {
		want, err := parseIDList(rawRowIDs)
		if err != nil {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeInvalidParam, "Invalid rowIds parameter.")
			return
		}
		wantSet := make(map[int64]bool, len(want))
		for _, id := range want {
			wantSet[id] = true
		}
		filtered := make([]Row, 0)
		for _, row := range rows {
			if wantSet[row.ID] {
				filtered = append(filtered, row)
			}
		}
		rows = filtered
	}
	if rawRowNums := strings.TrimSpace(q.Get("rowNumbers")); rawRowNums != "" {
		wantSet := make(map[int]bool)
		for _, part := range strings.Split(rawRowNums, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			n, err := strconv.Atoi(part)
			if err != nil || n <= 0 {
				writeSmartsheetError(w, http.StatusBadRequest, errCodeInvalidParam, "Invalid rowNumbers parameter.")
				return
			}
			wantSet[n] = true
		}
		filtered := make([]Row, 0)
		for _, row := range rows {
			if wantSet[row.RowNumber] {
				filtered = append(filtered, row)
			}
		}
		rows = filtered
	}
	if rawColIDs := strings.TrimSpace(q.Get("columnIds")); rawColIDs != "" {
		want, err := parseIDList(rawColIDs)
		if err != nil {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeInvalidParam, "Invalid columnIds parameter.")
			return
		}
		wantSet := make(map[int64]bool, len(want))
		for _, id := range want {
			wantSet[id] = true
		}
		filteredCols := make([]Column, 0)
		for _, col := range sh.Columns {
			if wantSet[col.ID] {
				filteredCols = append(filteredCols, col)
			}
		}
		sh.Columns = filteredCols
		for i := range rows {
			filteredCells := make([]Cell, 0)
			for _, cell := range rows[i].Cells {
				if wantSet[cell.ColumnID] {
					filteredCells = append(filteredCells, cell)
				}
			}
			rows[i].Cells = filteredCells
		}
	}

	// Optional row pagination on GET /2.0/sheets/{sheetId}
	if q.Get("page") != "" || q.Get("pageSize") != "" {
		page := saasutil.IntQuery(r, "page", 1, 0)
		if page < 1 {
			page = 1
		}
		pageSize := saasutil.IntQuery(r, "pageSize", defaultPageSize, maxPageSize)
		if pageSize < 1 {
			pageSize = defaultPageSize
		}
		offset := (page - 1) * pageSize
		rows, _ = saasutil.PaginateSlice(rows, offset, pageSize)
	}

	if rows == nil {
		rows = []Row{}
	}
	sh.Rows = rows

	if includesToken(q.Get("include"), "discussions") {
		sh.Discussions = t.listDiscussionsLocked(r.Context(), sheetID)
	}

	saasutil.WriteJSON(w, http.StatusOK, sh)
}

func (t *Twin) handleUpdateSheet(w http.ResponseWriter, r *http.Request, sheetID int64, cred saasutil.Credential) {
	var body struct {
		Name            *string        `json:"name"`
		UserSettings    map[string]any `json:"userSettings"`
		ProjectSettings map[string]any `json:"projectSettings"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Unable to parse request: "+err.Error())
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	sh, ok := t.getSheetLocked(r.Context(), sheetID)
	if !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	if body.Name != nil {
		trimmed := strings.TrimSpace(*body.Name)
		if trimmed == "" {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, "Sheet name must not be empty.")
			return
		}
		sh.Name = trimmed
	}
	if body.UserSettings != nil {
		sh.UserSettings = body.UserSettings
	}
	if body.ProjectSettings != nil {
		sh.ProjectSettings = body.ProjectSettings
	}
	now := store.NowUTC()
	sh.Version++
	sh.ModifiedAt = now
	if err := t.repo.Put(r.Context(), "sheet", idKey(sh.ID), storedSheet{Sheet: sh}); err != nil {
		writeSmartsheetError(w, http.StatusInternalServerError, 4000, "Failed to update sheet.")
		return
	}

	user := t.resolveCurrentUserLocked(r.Context(), cred)
	t.dispatchSheetEventsLocked(r.Context(), sh.ID, []WebhookEvent{
		{
			ObjectType: "sheet",
			EventType:  "updated",
			ID:         sh.ID,
			UserID:     user.ID,
			Timestamp:  now,
		},
	})
	writeResult(w, sh, sh.Version)
}

func (t *Twin) handleDeleteSheet(w http.ResponseWriter, r *http.Request, sheetID int64, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	sh, ok := t.getSheetLocked(r.Context(), sheetID)
	if !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}

	now := store.NowUTC()
	user := t.resolveCurrentUserLocked(r.Context(), cred)
	t.dispatchSheetEventsLocked(r.Context(), sh.ID, []WebhookEvent{
		{
			ObjectType: "sheet",
			EventType:  "deleted",
			ID:         sh.ID,
			UserID:     user.ID,
			Timestamp:  now,
		},
	})

	// Delete sheet, rows, and discussions.
	_, _ = t.repo.Delete(r.Context(), "sheet", idKey(sheetID))
	for _, row := range t.listRowsLocked(r.Context(), sheetID) {
		_, _ = t.repo.Delete(r.Context(), "row", rowKey(sheetID, row.ID))
	}
	for _, d := range t.listDiscussionsLocked(r.Context(), sheetID) {
		_, _ = t.repo.Delete(r.Context(), "discussion", discussionKey(sheetID, d.ID))
	}

	writeResult(w, nil, 0)
}

// --- Columns Handlers ---

func (t *Twin) routeColumns(w http.ResponseWriter, r *http.Request, sheetID int64, rest []string, cred saasutil.Credential) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListColumns(w, r, sheetID)
		case http.MethodPost:
			t.handleAddColumns(w, r, sheetID, cred)
		default:
			writeSmartsheetError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllow, "Method not allowed.")
		}
	case 1:
		colID, ok := parseID(rest[0])
		if !ok {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeInvalidParam, "Invalid columnId parameter.")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleGetColumn(w, r, sheetID, colID)
		case http.MethodPut:
			t.handleUpdateColumn(w, r, sheetID, colID, cred)
		case http.MethodDelete:
			t.handleDeleteColumn(w, r, sheetID, colID, cred)
		default:
			writeSmartsheetError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllow, "Method not allowed.")
		}
	default:
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
	}
}

func (t *Twin) handleListColumns(w http.ResponseWriter, r *http.Request, sheetID int64) {
	t.mu.Lock()
	defer t.mu.Unlock()

	sh, ok := t.getSheetLocked(r.Context(), sheetID)
	if !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	writeIndexResult(w, r, sh.Columns)
}

func (t *Twin) handleAddColumns(w http.ResponseWriter, r *http.Request, sheetID int64, cred saasutil.Credential) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Unable to read request body.")
		return
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Empty request body.")
		return
	}

	type colInput struct {
		Title       string   `json:"title"`
		Type        string   `json:"type"`
		Index       *int     `json:"index"`
		Primary     bool     `json:"primary"`
		Options     []string `json:"options"`
		Symbol      string   `json:"symbol"`
		Description string   `json:"description"`
		Width       int      `json:"width"`
		Validation  bool     `json:"validation"`
	}

	var inputs []colInput
	isArray := trimmed[0] == '['
	if isArray {
		if err := json.Unmarshal(trimmed, &inputs); err != nil {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Unable to parse request: "+err.Error())
			return
		}
	} else {
		var single colInput
		if err := json.Unmarshal(trimmed, &single); err != nil {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Unable to parse request: "+err.Error())
			return
		}
		inputs = []colInput{single}
	}
	if len(inputs) == 0 {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, "At least one column is required.")
		return
	}
	for i, in := range inputs {
		if strings.TrimSpace(in.Title) == "" {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, fmt.Sprintf("A required attribute is missing from your request: columns[%d].title.", i))
			return
		}
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	sh, ok := t.getSheetLocked(r.Context(), sheetID)
	if !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}

	now := store.NowUTC()
	user := t.resolveCurrentUserLocked(r.Context(), cred)
	created := make([]Column, 0, len(inputs))
	events := make([]WebhookEvent, 0, len(inputs))

	for _, in := range inputs {
		colType := strings.TrimSpace(in.Type)
		if colType == "" {
			colType = "TEXT_NUMBER"
		}
		width := in.Width
		if width <= 0 {
			width = 150
		}
		col := Column{
			ID:          newSmartsheetID(),
			Title:       strings.TrimSpace(in.Title),
			Type:        colType,
			Options:     in.Options,
			Symbol:      in.Symbol,
			Description: in.Description,
			Width:       width,
			Validation:  in.Validation,
			Version:     0,
		}
		insertAt := len(sh.Columns)
		if in.Index != nil && *in.Index >= 0 && *in.Index < len(sh.Columns) {
			insertAt = *in.Index
		}
		sh.Columns = append(sh.Columns, Column{})
		copy(sh.Columns[insertAt+1:], sh.Columns[insertAt:])
		sh.Columns[insertAt] = col
		created = append(created, col)
		events = append(events, WebhookEvent{
			ObjectType: "column",
			EventType:  "created",
			ID:         col.ID,
			ColumnID:   col.ID,
			UserID:     user.ID,
			Timestamp:  now,
		})
	}

	for i := range sh.Columns {
		sh.Columns[i].Index = i
	}
	// Refresh index on returned created columns.
	colIndexByID := make(map[int64]int, len(sh.Columns))
	for _, c := range sh.Columns {
		colIndexByID[c.ID] = c.Index
	}
	for i := range created {
		created[i].Index = colIndexByID[created[i].ID]
	}

	sh.Version++
	sh.ModifiedAt = now
	if err := t.repo.Put(r.Context(), "sheet", idKey(sh.ID), storedSheet{Sheet: sh}); err != nil {
		writeSmartsheetError(w, http.StatusInternalServerError, 4000, "Failed to save columns.")
		return
	}

	// Ensure existing rows have cells matching the updated column list.
	for _, row := range t.listRowsLocked(r.Context(), sh.ID) {
		row.Cells = normalizeCells(sh.Columns, row.Cells)
		_ = t.repo.Put(r.Context(), "row", rowKey(sh.ID, row.ID), storedRow{SheetID: sh.ID, Row: row})
	}

	t.dispatchSheetEventsLocked(r.Context(), sh.ID, events)
	if isArray {
		writeResult(w, created, sh.Version)
	} else {
		writeResult(w, created[0], sh.Version)
	}
}

func (t *Twin) handleGetColumn(w http.ResponseWriter, r *http.Request, sheetID, colID int64) {
	t.mu.Lock()
	defer t.mu.Unlock()

	sh, ok := t.getSheetLocked(r.Context(), sheetID)
	if !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	for _, c := range sh.Columns {
		if c.ID == colID {
			saasutil.WriteJSON(w, http.StatusOK, c)
			return
		}
	}
	writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
}

func (t *Twin) handleUpdateColumn(w http.ResponseWriter, r *http.Request, sheetID, colID int64, cred saasutil.Credential) {
	var body struct {
		Title       *string  `json:"title"`
		Type        *string  `json:"type"`
		Index       *int     `json:"index"`
		Options     []string `json:"options"`
		Description *string  `json:"description"`
		Width       *int     `json:"width"`
		Validation  *bool    `json:"validation"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Unable to parse request: "+err.Error())
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	sh, ok := t.getSheetLocked(r.Context(), sheetID)
	if !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	idx := -1
	for i, c := range sh.Columns {
		if c.ID == colID {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}

	col := sh.Columns[idx]
	if body.Title != nil {
		trimmed := strings.TrimSpace(*body.Title)
		if trimmed == "" {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, "Column title must not be empty.")
			return
		}
		col.Title = trimmed
	}
	if body.Type != nil && strings.TrimSpace(*body.Type) != "" {
		col.Type = strings.TrimSpace(*body.Type)
	}
	if body.Options != nil {
		col.Options = body.Options
	}
	if body.Description != nil {
		col.Description = *body.Description
	}
	if body.Width != nil && *body.Width > 0 {
		col.Width = *body.Width
	}
	if body.Validation != nil {
		col.Validation = *body.Validation
	}
	col.Version++
	sh.Columns[idx] = col

	if body.Index != nil {
		target := *body.Index
		if target < 0 {
			target = 0
		}
		if target >= len(sh.Columns) {
			target = len(sh.Columns) - 1
		}
		if target != idx {
			sh.Columns = append(sh.Columns[:idx], sh.Columns[idx+1:]...)
			sh.Columns = append(sh.Columns, Column{})
			copy(sh.Columns[target+1:], sh.Columns[target:])
			sh.Columns[target] = col
		}
	}
	for i := range sh.Columns {
		sh.Columns[i].Index = i
		if sh.Columns[i].ID == colID {
			col = sh.Columns[i]
		}
	}

	now := store.NowUTC()
	sh.Version++
	sh.ModifiedAt = now
	if err := t.repo.Put(r.Context(), "sheet", idKey(sh.ID), storedSheet{Sheet: sh}); err != nil {
		writeSmartsheetError(w, http.StatusInternalServerError, 4000, "Failed to update column.")
		return
	}

	user := t.resolveCurrentUserLocked(r.Context(), cred)
	t.dispatchSheetEventsLocked(r.Context(), sh.ID, []WebhookEvent{
		{
			ObjectType: "column",
			EventType:  "updated",
			ID:         col.ID,
			ColumnID:   col.ID,
			UserID:     user.ID,
			Timestamp:  now,
		},
	})
	writeResult(w, col, sh.Version)
}

func (t *Twin) handleDeleteColumn(w http.ResponseWriter, r *http.Request, sheetID, colID int64, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	sh, ok := t.getSheetLocked(r.Context(), sheetID)
	if !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	idx := -1
	for i, c := range sh.Columns {
		if c.ID == colID {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	if sh.Columns[idx].Primary {
		writeSmartsheetError(w, http.StatusBadRequest, errCodePrimaryColumn, "Cannot delete the primary column.")
		return
	}

	sh.Columns = append(sh.Columns[:idx], sh.Columns[idx+1:]...)
	for i := range sh.Columns {
		sh.Columns[i].Index = i
	}
	now := store.NowUTC()
	sh.Version++
	sh.ModifiedAt = now
	if err := t.repo.Put(r.Context(), "sheet", idKey(sh.ID), storedSheet{Sheet: sh}); err != nil {
		writeSmartsheetError(w, http.StatusInternalServerError, 4000, "Failed to delete column.")
		return
	}
	for _, row := range t.listRowsLocked(r.Context(), sh.ID) {
		row.Cells = normalizeCells(sh.Columns, row.Cells)
		_ = t.repo.Put(r.Context(), "row", rowKey(sh.ID, row.ID), storedRow{SheetID: sh.ID, Row: row})
	}

	user := t.resolveCurrentUserLocked(r.Context(), cred)
	t.dispatchSheetEventsLocked(r.Context(), sh.ID, []WebhookEvent{
		{
			ObjectType: "column",
			EventType:  "deleted",
			ID:         colID,
			ColumnID:   colID,
			UserID:     user.ID,
			Timestamp:  now,
		},
	})
	writeResult(w, nil, sh.Version)
}

// --- Rows & Cells Handlers ---

type rowMutationInput struct {
	ID        int64  `json:"id"`
	ToTop     bool   `json:"toTop"`
	ToBottom  bool   `json:"toBottom"`
	ParentID  int64  `json:"parentId"`
	SiblingID int64  `json:"siblingId"`
	Above     bool   `json:"above"`
	Expanded  *bool  `json:"expanded"`
	Locked    *bool  `json:"locked"`
	Cells     []Cell `json:"cells"`
}

func (t *Twin) routeRows(w http.ResponseWriter, r *http.Request, sheetID int64, rest []string, cred saasutil.Credential) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodPost:
			t.handleAddRows(w, r, sheetID, cred)
		case http.MethodPut:
			t.handleUpdateRows(w, r, sheetID, 0, cred)
		case http.MethodDelete:
			t.handleDeleteRowsBatch(w, r, sheetID, cred)
		default:
			writeSmartsheetError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllow, "Method not allowed.")
		}

	case 1:
		rowID, ok := parseID(rest[0])
		if !ok {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeInvalidParam, "Invalid rowId parameter.")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleGetRow(w, r, sheetID, rowID)
		case http.MethodPut:
			t.handleUpdateRows(w, r, sheetID, rowID, cred)
		case http.MethodDelete:
			t.handleDeleteSingleRow(w, r, sheetID, rowID, cred)
		default:
			writeSmartsheetError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllow, "Method not allowed.")
		}

	case 2:
		rowID, ok := parseID(rest[0])
		if !ok {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeInvalidParam, "Invalid rowId parameter.")
			return
		}
		if rest[1] == "discussions" {
			switch r.Method {
			case http.MethodGet:
				t.handleListDiscussions(w, r, sheetID, rowID)
			case http.MethodPost:
				t.handleCreateDiscussion(w, r, sheetID, rowID, cred)
			default:
				writeSmartsheetError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllow, "Method not allowed.")
			}
			return
		}
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")

	default:
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
	}
}

func (t *Twin) handleAddRows(w http.ResponseWriter, r *http.Request, sheetID int64, cred saasutil.Credential) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Unable to read request body.")
		return
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Empty request body.")
		return
	}

	var inputs []rowMutationInput
	isArray := trimmed[0] == '['
	if isArray {
		if err := json.Unmarshal(trimmed, &inputs); err != nil {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Unable to parse request: "+err.Error())
			return
		}
	} else {
		var single rowMutationInput
		if err := json.Unmarshal(trimmed, &single); err != nil {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Unable to parse request: "+err.Error())
			return
		}
		inputs = []rowMutationInput{single}
	}
	if len(inputs) == 0 {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, "At least one row is required.")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	sh, ok := t.getSheetLocked(r.Context(), sheetID)
	if !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}

	colSet := make(map[int64]bool, len(sh.Columns))
	for _, c := range sh.Columns {
		colSet[c.ID] = true
	}
	for _, in := range inputs {
		for _, cell := range in.Cells {
			if !colSet[cell.ColumnID] {
				writeSmartsheetError(w, http.StatusBadRequest, errCodeColumnNotFound, fmt.Sprintf("Column ID %d does not exist on sheet %d.", cell.ColumnID, sheetID))
				return
			}
		}
	}

	existing := t.listRowsLocked(r.Context(), sheetID)
	now := store.NowUTC()
	user := t.resolveCurrentUserLocked(r.Context(), cred)

	created := make([]Row, 0, len(inputs))
	topRows := make([]Row, 0)
	bottomRows := make([]Row, 0)
	siblingInserts := make([]struct {
		row       Row
		siblingID int64
		above     bool
	}, 0)
	events := make([]WebhookEvent, 0, len(inputs)*2)

	for _, in := range inputs {
		exp := true
		if in.Expanded != nil {
			exp = *in.Expanded
		}
		locked := false
		if in.Locked != nil {
			locked = *in.Locked
		}
		row := Row{
			ID:          newSmartsheetID(),
			SheetID:     sheetID,
			ParentID:    in.ParentID,
			SiblingID:   in.SiblingID,
			Expanded:    exp,
			Locked:      locked,
			AccessLevel: "OWNER",
			CreatedAt:   now,
			ModifiedAt:  now,
			Cells:       normalizeCells(sh.Columns, in.Cells),
		}
		created = append(created, row)
		switch {
		case in.ToTop:
			topRows = append(topRows, row)
		case in.SiblingID > 0:
			siblingInserts = append(siblingInserts, struct {
				row       Row
				siblingID int64
				above     bool
			}{row: row, siblingID: in.SiblingID, above: in.Above})
		default:
			bottomRows = append(bottomRows, row)
		}

		events = append(events, WebhookEvent{
			ObjectType: "row",
			EventType:  "created",
			ID:         row.ID,
			RowID:      row.ID,
			UserID:     user.ID,
			Timestamp:  now,
		})
		for _, c := range in.Cells {
			if c.Value != nil || c.Formula != "" {
				events = append(events, WebhookEvent{
					ObjectType: "cell",
					EventType:  "created",
					ID:         row.ID,
					RowID:      row.ID,
					ColumnID:   c.ColumnID,
					UserID:     user.ID,
					Timestamp:  now,
				})
			}
		}
	}

	// Build final row order: topRows + existing (with sibling inserts) + bottomRows.
	ordered := make([]Row, 0, len(topRows)+len(existing)+len(siblingInserts)+len(bottomRows))
	ordered = append(ordered, topRows...)
	ordered = append(ordered, existing...)
	for _, ins := range siblingInserts {
		pos := len(ordered)
		for i, r := range ordered {
			if r.ID == ins.siblingID {
				if ins.above {
					pos = i
				} else {
					pos = i + 1
				}
				break
			}
		}
		ordered = append(ordered, Row{})
		copy(ordered[pos+1:], ordered[pos:])
		ordered[pos] = ins.row
	}
	ordered = append(ordered, bottomRows...)

	rowNumByID := make(map[int64]int, len(ordered))
	for i := range ordered {
		ordered[i].RowNumber = i + 1
		rowNumByID[ordered[i].ID] = ordered[i].RowNumber
		if err := t.repo.Put(r.Context(), "row", rowKey(sheetID, ordered[i].ID), storedRow{SheetID: sheetID, Row: ordered[i]}); err != nil {
			writeSmartsheetError(w, http.StatusInternalServerError, 4000, "Failed to persist rows.")
			return
		}
	}
	for i := range created {
		created[i].RowNumber = rowNumByID[created[i].ID]
	}

	sh.TotalRowCount = len(ordered)
	sh.Version++
	sh.ModifiedAt = now
	if err := t.repo.Put(r.Context(), "sheet", idKey(sh.ID), storedSheet{Sheet: sh}); err != nil {
		writeSmartsheetError(w, http.StatusInternalServerError, 4000, "Failed to update sheet.")
		return
	}

	t.dispatchSheetEventsLocked(r.Context(), sh.ID, events)
	if isArray {
		writeResult(w, created, sh.Version)
	} else {
		writeResult(w, created[0], sh.Version)
	}
}

func (t *Twin) handleGetRow(w http.ResponseWriter, r *http.Request, sheetID, rowID int64) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, ok := t.getSheetLocked(r.Context(), sheetID); !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	var sr storedRow
	if err := t.repo.Get(r.Context(), "row", rowKey(sheetID, rowID), &sr); err != nil {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, sr.Row)
}

func (t *Twin) handleUpdateRows(w http.ResponseWriter, r *http.Request, sheetID, pathRowID int64, cred saasutil.Credential) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Unable to read request body.")
		return
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Empty request body.")
		return
	}

	var inputs []rowMutationInput
	isArray := trimmed[0] == '['
	if isArray {
		if pathRowID > 0 {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Expected a single row object for row update.")
			return
		}
		if err := json.Unmarshal(trimmed, &inputs); err != nil {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Unable to parse request: "+err.Error())
			return
		}
	} else {
		var single rowMutationInput
		if err := json.Unmarshal(trimmed, &single); err != nil {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Unable to parse request: "+err.Error())
			return
		}
		if pathRowID > 0 {
			if single.ID != 0 && single.ID != pathRowID {
				writeSmartsheetError(w, http.StatusBadRequest, errCodeInvalidParam, "Row ID in body does not match URL path.")
				return
			}
			single.ID = pathRowID
		}
		inputs = []rowMutationInput{single}
	}
	if len(inputs) == 0 {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, "At least one row is required.")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	sh, ok := t.getSheetLocked(r.Context(), sheetID)
	if !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	colSet := make(map[int64]bool, len(sh.Columns))
	for _, c := range sh.Columns {
		colSet[c.ID] = true
	}

	ordered := t.listRowsLocked(r.Context(), sheetID)
	rowIdxByID := make(map[int64]int, len(ordered))
	for i, row := range ordered {
		rowIdxByID[row.ID] = i
	}

	for _, in := range inputs {
		if in.ID == 0 {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, "A required attribute is missing from your request: id.")
			return
		}
		if _, exists := rowIdxByID[in.ID]; !exists {
			writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
			return
		}
		for _, cell := range in.Cells {
			if !colSet[cell.ColumnID] {
				writeSmartsheetError(w, http.StatusBadRequest, errCodeColumnNotFound, fmt.Sprintf("Column ID %d does not exist on sheet %d.", cell.ColumnID, sheetID))
				return
			}
		}
	}

	now := store.NowUTC()
	user := t.resolveCurrentUserLocked(r.Context(), cred)
	updatedIDs := make([]int64, 0, len(inputs))
	events := make([]WebhookEvent, 0, len(inputs)*2)

	for _, in := range inputs {
		idx := rowIdxByID[in.ID]
		row := ordered[idx]
		if in.Expanded != nil {
			row.Expanded = *in.Expanded
		}
		if in.Locked != nil {
			row.Locked = *in.Locked
		}
		if in.ParentID > 0 {
			row.ParentID = in.ParentID
		}
		if len(in.Cells) > 0 {
			row.Cells = mergeCells(sh.Columns, row.Cells, in.Cells)
		}
		row.ModifiedAt = now
		ordered[idx] = row
		updatedIDs = append(updatedIDs, row.ID)

		// Optional repositioning on update.
		if in.ToTop || in.ToBottom || in.SiblingID > 0 {
			ordered = append(ordered[:idx], ordered[idx+1:]...)
			var pos int
			switch {
			case in.ToTop:
				pos = 0
			case in.ToBottom:
				pos = len(ordered)
			default:
				pos = len(ordered)
				for i, candidate := range ordered {
					if candidate.ID == in.SiblingID {
						if in.Above {
							pos = i
						} else {
							pos = i + 1
						}
						break
					}
				}
			}
			ordered = append(ordered, Row{})
			copy(ordered[pos+1:], ordered[pos:])
			ordered[pos] = row
			// Rebuild index map after move.
			rowIdxByID = make(map[int64]int, len(ordered))
			for i, r := range ordered {
				rowIdxByID[r.ID] = i
			}
		}

		events = append(events, WebhookEvent{
			ObjectType: "row",
			EventType:  "updated",
			ID:         row.ID,
			RowID:      row.ID,
			UserID:     user.ID,
			Timestamp:  now,
		})
		for _, c := range in.Cells {
			events = append(events, WebhookEvent{
				ObjectType: "cell",
				EventType:  "updated",
				ID:         row.ID,
				RowID:      row.ID,
				ColumnID:   c.ColumnID,
				UserID:     user.ID,
				Timestamp:  now,
			})
		}
	}

	byID := make(map[int64]Row, len(ordered))
	for i := range ordered {
		ordered[i].RowNumber = i + 1
		byID[ordered[i].ID] = ordered[i]
		if err := t.repo.Put(r.Context(), "row", rowKey(sheetID, ordered[i].ID), storedRow{SheetID: sheetID, Row: ordered[i]}); err != nil {
			writeSmartsheetError(w, http.StatusInternalServerError, 4000, "Failed to update rows.")
			return
		}
	}

	sh.Version++
	sh.ModifiedAt = now
	if err := t.repo.Put(r.Context(), "sheet", idKey(sh.ID), storedSheet{Sheet: sh}); err != nil {
		writeSmartsheetError(w, http.StatusInternalServerError, 4000, "Failed to update sheet.")
		return
	}

	updated := make([]Row, 0, len(updatedIDs))
	for _, id := range updatedIDs {
		updated = append(updated, byID[id])
	}

	t.dispatchSheetEventsLocked(r.Context(), sh.ID, events)
	if isArray {
		writeResult(w, updated, sh.Version)
	} else {
		writeResult(w, updated[0], sh.Version)
	}
}

func (t *Twin) handleDeleteSingleRow(w http.ResponseWriter, r *http.Request, sheetID, rowID int64, cred saasutil.Credential) {
	t.deleteRows(w, r, sheetID, []int64{rowID}, false, cred)
}

func (t *Twin) handleDeleteRowsBatch(w http.ResponseWriter, r *http.Request, sheetID int64, cred saasutil.Credential) {
	rawIDs := strings.TrimSpace(r.URL.Query().Get("ids"))
	if rawIDs == "" {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, "A required query parameter is missing: ids.")
		return
	}
	ids, err := parseIDList(rawIDs)
	if err != nil || len(ids) == 0 {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeInvalidParam, "Invalid ids query parameter.")
		return
	}
	ignoreMissing := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("ignoreRowsNotFound")), "true")
	t.deleteRows(w, r, sheetID, ids, ignoreMissing, cred)
}

func (t *Twin) deleteRows(w http.ResponseWriter, r *http.Request, sheetID int64, ids []int64, ignoreMissing bool, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	sh, ok := t.getSheetLocked(r.Context(), sheetID)
	if !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}

	existing := t.listRowsLocked(r.Context(), sheetID)
	existsSet := make(map[int64]bool, len(existing))
	for _, row := range existing {
		existsSet[row.ID] = true
	}

	toDelete := make(map[int64]bool, len(ids))
	deletedOrder := make([]int64, 0, len(ids))
	for _, id := range ids {
		if !existsSet[id] {
			if !ignoreMissing {
				writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
				return
			}
			continue
		}
		if !toDelete[id] {
			toDelete[id] = true
			deletedOrder = append(deletedOrder, id)
		}
	}

	now := store.NowUTC()
	user := t.resolveCurrentUserLocked(r.Context(), cred)
	events := make([]WebhookEvent, 0, len(deletedOrder))
	for _, id := range deletedOrder {
		_, _ = t.repo.Delete(r.Context(), "row", rowKey(sheetID, id))
		events = append(events, WebhookEvent{
			ObjectType: "row",
			EventType:  "deleted",
			ID:         id,
			RowID:      id,
			UserID:     user.ID,
			Timestamp:  now,
		})
	}

	remaining := make([]Row, 0, len(existing)-len(deletedOrder))
	for _, row := range existing {
		if !toDelete[row.ID] {
			remaining = append(remaining, row)
		}
	}
	for i := range remaining {
		remaining[i].RowNumber = i + 1
		_ = t.repo.Put(r.Context(), "row", rowKey(sheetID, remaining[i].ID), storedRow{SheetID: sheetID, Row: remaining[i]})
	}

	sh.TotalRowCount = len(remaining)
	sh.Version++
	sh.ModifiedAt = now
	_ = t.repo.Put(r.Context(), "sheet", idKey(sh.ID), storedSheet{Sheet: sh})

	if len(events) > 0 {
		t.dispatchSheetEventsLocked(r.Context(), sh.ID, events)
	}
	writeResult(w, deletedOrder, sh.Version)
}

// --- Discussions & Comments Handlers ---

func (t *Twin) routeDiscussions(w http.ResponseWriter, r *http.Request, sheetID int64, rest []string, cred saasutil.Credential) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListDiscussions(w, r, sheetID, 0)
		case http.MethodPost:
			t.handleCreateDiscussion(w, r, sheetID, 0, cred)
		default:
			writeSmartsheetError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllow, "Method not allowed.")
		}

	case 1:
		discID, ok := parseID(rest[0])
		if !ok {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeInvalidParam, "Invalid discussionId parameter.")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleGetDiscussion(w, r, sheetID, discID)
		case http.MethodDelete:
			t.handleDeleteDiscussion(w, r, sheetID, discID, cred)
		default:
			writeSmartsheetError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllow, "Method not allowed.")
		}

	case 2:
		discID, ok := parseID(rest[0])
		if !ok {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeInvalidParam, "Invalid discussionId parameter.")
			return
		}
		if rest[1] == "comments" && r.Method == http.MethodPost {
			t.handleAddComment(w, r, sheetID, discID, cred)
			return
		}
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")

	default:
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
	}
}

func (t *Twin) handleListDiscussions(w http.ResponseWriter, r *http.Request, sheetID, rowID int64) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, ok := t.getSheetLocked(r.Context(), sheetID); !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	if rowID > 0 {
		var sr storedRow
		if err := t.repo.Get(r.Context(), "row", rowKey(sheetID, rowID), &sr); err != nil {
			writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
			return
		}
	}

	all := t.listDiscussionsLocked(r.Context(), sheetID)
	if rowID > 0 {
		filtered := make([]Discussion, 0)
		for _, d := range all {
			if d.ParentType == "ROW" && d.ParentID == rowID {
				filtered = append(filtered, d)
			}
		}
		all = filtered
	}
	writeIndexResult(w, r, all)
}

func (t *Twin) handleCreateDiscussion(w http.ResponseWriter, r *http.Request, sheetID, rowID int64, cred saasutil.Credential) {
	var body struct {
		Title   string `json:"title"`
		Text    string `json:"text"`
		Comment *struct {
			Text string `json:"text"`
		} `json:"comment"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Unable to parse request: "+err.Error())
		return
	}
	commentText := strings.TrimSpace(body.Text)
	if body.Comment != nil && strings.TrimSpace(body.Comment.Text) != "" {
		commentText = strings.TrimSpace(body.Comment.Text)
	}
	if commentText == "" {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, "A required attribute is missing from your request: comment.text.")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if _, ok := t.getSheetLocked(r.Context(), sheetID); !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	parentID := sheetID
	parentType := "SHEET"
	if rowID > 0 {
		var sr storedRow
		if err := t.repo.Get(r.Context(), "row", rowKey(sheetID, rowID), &sr); err != nil {
			writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
			return
		}
		parentID = rowID
		parentType = "ROW"
	}

	now := store.NowUTC()
	user := t.resolveCurrentUserLocked(r.Context(), cred)
	author := userRefFromProfile(user)

	discID := newSmartsheetID()
	commentID := newSmartsheetID()
	comment := Comment{
		ID:           commentID,
		Text:         commentText,
		CreatedBy:    author,
		CreatedAt:    now,
		ModifiedAt:   now,
		DiscussionID: discID,
	}
	t.seq++
	disc := Discussion{
		ID:                discID,
		Title:             strings.TrimSpace(body.Title),
		ParentID:          parentID,
		ParentType:        parentType,
		AccessLevel:       "OWNER",
		CreatedBy:         author,
		LastCommentedAt:   now,
		LastCommentedUser: &author,
		CommentCount:      1,
		Comments:          []Comment{comment},
	}
	if err := t.repo.Put(r.Context(), "discussion", discussionKey(sheetID, disc.ID), storedDiscussion{
		SheetID:    sheetID,
		Order:      t.seq,
		Discussion: disc,
	}); err != nil {
		writeSmartsheetError(w, http.StatusInternalServerError, 4000, "Failed to persist discussion.")
		return
	}

	t.dispatchSheetEventsLocked(r.Context(), sheetID, []WebhookEvent{
		{
			ObjectType: "discussion",
			EventType:  "created",
			ID:         disc.ID,
			UserID:     user.ID,
			Timestamp:  now,
		},
		{
			ObjectType: "comment",
			EventType:  "created",
			ID:         comment.ID,
			UserID:     user.ID,
			Timestamp:  now,
		},
	})
	writeResult(w, disc, 0)
}

func (t *Twin) handleGetDiscussion(w http.ResponseWriter, r *http.Request, sheetID, discID int64) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, ok := t.getSheetLocked(r.Context(), sheetID); !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	var sd storedDiscussion
	if err := t.repo.Get(r.Context(), "discussion", discussionKey(sheetID, discID), &sd); err != nil {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, sd.Discussion)
}

func (t *Twin) handleDeleteDiscussion(w http.ResponseWriter, r *http.Request, sheetID, discID int64, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, ok := t.getSheetLocked(r.Context(), sheetID); !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	deleted, err := t.repo.Delete(r.Context(), "discussion", discussionKey(sheetID, discID))
	if err != nil || !deleted {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}

	now := store.NowUTC()
	user := t.resolveCurrentUserLocked(r.Context(), cred)
	t.dispatchSheetEventsLocked(r.Context(), sheetID, []WebhookEvent{
		{
			ObjectType: "discussion",
			EventType:  "deleted",
			ID:         discID,
			UserID:     user.ID,
			Timestamp:  now,
		},
	})
	writeResult(w, nil, 0)
}

func (t *Twin) handleAddComment(w http.ResponseWriter, r *http.Request, sheetID, discID int64, cred saasutil.Credential) {
	var body struct {
		Text string `json:"text"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Unable to parse request: "+err.Error())
		return
	}
	text := strings.TrimSpace(body.Text)
	if text == "" {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, "A required attribute is missing from your request: text.")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if _, ok := t.getSheetLocked(r.Context(), sheetID); !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	var sd storedDiscussion
	if err := t.repo.Get(r.Context(), "discussion", discussionKey(sheetID, discID), &sd); err != nil {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}

	now := store.NowUTC()
	user := t.resolveCurrentUserLocked(r.Context(), cred)
	author := userRefFromProfile(user)

	comment := Comment{
		ID:           newSmartsheetID(),
		Text:         text,
		CreatedBy:    author,
		CreatedAt:    now,
		ModifiedAt:   now,
		DiscussionID: discID,
	}
	sd.Discussion.Comments = append(sd.Discussion.Comments, comment)
	sd.Discussion.CommentCount = len(sd.Discussion.Comments)
	sd.Discussion.LastCommentedAt = now
	sd.Discussion.LastCommentedUser = &author

	if err := t.repo.Put(r.Context(), "discussion", discussionKey(sheetID, discID), sd); err != nil {
		writeSmartsheetError(w, http.StatusInternalServerError, 4000, "Failed to persist comment.")
		return
	}

	t.dispatchSheetEventsLocked(r.Context(), sheetID, []WebhookEvent{
		{
			ObjectType: "comment",
			EventType:  "created",
			ID:         comment.ID,
			UserID:     user.ID,
			Timestamp:  now,
		},
	})
	writeResult(w, comment, 0)
}

// --- Webhooks Handlers ---

func (t *Twin) routeWebhooks(w http.ResponseWriter, r *http.Request, rest []string, _ saasutil.Credential) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListWebhooks(w, r)
		case http.MethodPost:
			t.handleCreateWebhook(w, r)
		default:
			writeSmartsheetError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllow, "Method not allowed.")
		}

	case 1:
		whID, ok := parseID(rest[0])
		if !ok {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeInvalidParam, "Invalid webhookId parameter.")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleGetWebhook(w, r, whID)
		case http.MethodPut:
			t.handleUpdateWebhook(w, r, whID)
		case http.MethodDelete:
			t.handleDeleteWebhook(w, r, whID)
		default:
			writeSmartsheetError(w, http.StatusMethodNotAllowed, errCodeMethodNotAllow, "Method not allowed.")
		}

	case 2:
		whID, ok := parseID(rest[0])
		if !ok {
			writeSmartsheetError(w, http.StatusBadRequest, errCodeInvalidParam, "Invalid webhookId parameter.")
			return
		}
		if rest[1] == "resetsharedsecret" && r.Method == http.MethodPost {
			t.handleResetWebhookSecret(w, r, whID)
			return
		}
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")

	default:
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
	}
}

func (t *Twin) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	hooks := t.listWebhooksLocked(r.Context())
	writeIndexResult(w, r, hooks)
}

func (t *Twin) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name          string           `json:"name"`
		CallbackURL   string           `json:"callbackUrl"`
		Scope         string           `json:"scope"`
		ScopeObjectID int64            `json:"scopeObjectId"`
		Subscope      *WebhookSubscope `json:"subscope"`
		Events        []string         `json:"events"`
		Version       int              `json:"version"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Unable to parse request: "+err.Error())
		return
	}
	name := strings.TrimSpace(body.Name)
	cbURL := strings.TrimSpace(body.CallbackURL)
	scope := strings.ToLower(strings.TrimSpace(body.Scope))
	if name == "" {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, "A required attribute is missing from your request: name.")
		return
	}
	if cbURL == "" {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, "A required attribute is missing from your request: callbackUrl.")
		return
	}
	if parsed, err := url.Parse(cbURL); err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeInvalidParam, "callbackUrl must be a valid HTTP or HTTPS URL.")
		return
	}
	if scope == "" {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, "A required attribute is missing from your request: scope.")
		return
	}
	if scope != "sheet" {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeInvalidParam, "Unsupported webhook scope: "+scope)
		return
	}
	if body.ScopeObjectID <= 0 {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, "A required attribute is missing from your request: scopeObjectId.")
		return
	}
	if len(body.Events) == 0 {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, "A required attribute is missing from your request: events.")
		return
	}
	ver := body.Version
	if ver <= 0 {
		ver = 1
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if _, ok := t.getSheetLocked(r.Context(), body.ScopeObjectID); !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}

	now := store.NowUTC()
	wh := Webhook{
		ID:            newSmartsheetID(),
		Name:          name,
		CallbackURL:   cbURL,
		Scope:         scope,
		ScopeObjectID: body.ScopeObjectID,
		Subscope:      body.Subscope,
		Events:        body.Events,
		Version:       ver,
		Enabled:       false,
		Status:        "NEW_NOT_VERIFIED",
		SharedSecret:  saasutil.RandomID("", 32),
		CreatedAt:     now,
		ModifiedAt:    now,
	}
	if err := t.repo.Put(r.Context(), "webhook", idKey(wh.ID), wh); err != nil {
		writeSmartsheetError(w, http.StatusInternalServerError, 4000, "Failed to persist webhook.")
		return
	}
	writeResult(w, wh, 0)
}

func (t *Twin) handleGetWebhook(w http.ResponseWriter, r *http.Request, whID int64) {
	t.mu.Lock()
	defer t.mu.Unlock()

	wh, ok := t.getWebhookLocked(r.Context(), whID)
	if !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, wh)
}

func (t *Twin) handleUpdateWebhook(w http.ResponseWriter, r *http.Request, whID int64) {
	var body struct {
		Name        *string          `json:"name"`
		Enabled     *bool            `json:"enabled"`
		Events      []string         `json:"events"`
		CallbackURL *string          `json:"callbackUrl"`
		Subscope    *WebhookSubscope `json:"subscope"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeSmartsheetError(w, http.StatusBadRequest, errCodeUnableToParse, "Unable to parse request: "+err.Error())
		return
	}

	t.mu.Lock()
	wh, ok := t.getWebhookLocked(r.Context(), whID)
	if !ok {
		t.mu.Unlock()
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}

	if body.Name != nil {
		trimmed := strings.TrimSpace(*body.Name)
		if trimmed == "" {
			t.mu.Unlock()
			writeSmartsheetError(w, http.StatusBadRequest, errCodeMissingAttr, "Webhook name must not be empty.")
			return
		}
		wh.Name = trimmed
	}
	if len(body.Events) > 0 {
		wh.Events = body.Events
	}
	if body.Subscope != nil {
		wh.Subscope = body.Subscope
	}
	urlChanged := false
	if body.CallbackURL != nil {
		cbURL := strings.TrimSpace(*body.CallbackURL)
		if parsed, err := url.Parse(cbURL); err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			t.mu.Unlock()
			writeSmartsheetError(w, http.StatusBadRequest, errCodeInvalidParam, "callbackUrl must be a valid HTTP or HTTPS URL.")
			return
		}
		if cbURL != wh.CallbackURL {
			wh.CallbackURL = cbURL
			urlChanged = true
		}
	}

	needsVerify := false
	if body.Enabled != nil {
		if *body.Enabled {
			if !wh.Enabled || wh.Status != "ENABLED" || urlChanged {
				needsVerify = true
			}
		} else {
			wh.Enabled = false
			wh.Status = "DISABLED_BY_OWNER"
			wh.DisabledDetails = ""
		}
	} else if urlChanged && wh.Enabled {
		needsVerify = true
	}

	callbackURL := wh.CallbackURL
	t.mu.Unlock()

	var verifyErr error
	if needsVerify {
		verifyErr = t.verifyWebhookChallenge(r.Context(), wh.ID, callbackURL)
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if needsVerify {
		if verifyErr != nil {
			wh.Enabled = false
			wh.Status = "DISABLED_VERIFICATION_FAILED"
			wh.DisabledDetails = verifyErr.Error()
		} else {
			wh.Enabled = true
			wh.Status = "ENABLED"
			wh.DisabledDetails = ""
		}
	}
	wh.ModifiedAt = store.NowUTC()
	if err := t.repo.Put(r.Context(), "webhook", idKey(wh.ID), wh); err != nil {
		writeSmartsheetError(w, http.StatusInternalServerError, 4000, "Failed to update webhook.")
		return
	}
	writeResult(w, wh, 0)
}

func (t *Twin) verifyWebhookChallenge(ctx context.Context, webhookID int64, callbackURL string) error {
	challenge := saasutil.RandomID("", 16)
	payload, _ := json.Marshal(map[string]any{
		"challenge": challenge,
		"webhookId": webhookID,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, callbackURL, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build challenge request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Smartsheet-Hook-Challenge", challenge)
	req.Header.Set("User-Agent", "Smartsheet-Webhook")

	resp, err := t.client.Do(req)
	if err != nil {
		return fmt.Errorf("challenge request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("callback returned HTTP %d", resp.StatusCode)
	}

	// Official Smartsheet verification accepts either:
	// 1) Smartsheet-Hook-Response header matching the challenge, OR
	// 2) JSON body {"smartsheetHookResponse": "<challenge>"}.
	if strings.TrimSpace(resp.Header.Get("Smartsheet-Hook-Response")) == challenge {
		return nil
	}
	var bodyResp struct {
		SmartsheetHookResponse string `json:"smartsheetHookResponse"`
	}
	if err := json.Unmarshal(respBody, &bodyResp); err == nil && strings.TrimSpace(bodyResp.SmartsheetHookResponse) == challenge {
		return nil
	}
	return errors.New("callback did not echo matching Smartsheet-Hook-Response challenge")
}

func (t *Twin) handleResetWebhookSecret(w http.ResponseWriter, r *http.Request, whID int64) {
	t.mu.Lock()
	defer t.mu.Unlock()

	wh, ok := t.getWebhookLocked(r.Context(), whID)
	if !ok {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	wh.SharedSecret = saasutil.RandomID("", 32)
	wh.ModifiedAt = store.NowUTC()
	if err := t.repo.Put(r.Context(), "webhook", idKey(wh.ID), wh); err != nil {
		writeSmartsheetError(w, http.StatusInternalServerError, 4000, "Failed to rotate webhook secret.")
		return
	}
	writeResult(w, map[string]any{"sharedSecret": wh.SharedSecret}, 0)
}

func (t *Twin) handleDeleteWebhook(w http.ResponseWriter, r *http.Request, whID int64) {
	t.mu.Lock()
	defer t.mu.Unlock()

	deleted, err := t.repo.Delete(r.Context(), "webhook", idKey(whID))
	if err != nil || !deleted {
		writeSmartsheetError(w, http.StatusNotFound, errCodeNotFound, "Not Found")
		return
	}
	writeResult(w, nil, 0)
}

func (t *Twin) dispatchSheetEventsLocked(ctx context.Context, sheetID int64, events []WebhookEvent) {
	if len(events) == 0 {
		return
	}
	hooks := t.listWebhooksLocked(ctx)
	now := store.NowUTC()

	for _, wh := range hooks {
		if !wh.Enabled || wh.Status != "ENABLED" {
			continue
		}
		if !strings.EqualFold(wh.Scope, "sheet") || wh.ScopeObjectID != sheetID {
			continue
		}
		matched := filterWebhookEvents(wh, events)
		if len(matched) == 0 {
			continue
		}
		payloadObj := WebhookCallbackPayload{
			Nonce:         store.NewUUIDv7(),
			Timestamp:     now,
			WebhookID:     wh.ID,
			Scope:         wh.Scope,
			ScopeObjectID: wh.ScopeObjectID,
			Events:        matched,
		}
		payloadBytes, err := json.Marshal(payloadObj)
		if err != nil {
			continue
		}
		sig := saasutil.HMACSHA256Hex(wh.SharedSecret, payloadBytes)
		eventLabel := matched[0].ObjectType + "." + matched[0].EventType
		t.webhooks.DispatchAsync(
			strconv.FormatInt(wh.ID, 10),
			eventLabel,
			wh.CallbackURL,
			payloadBytes,
			map[string]string{
				"Smartsheet-Hmac-SHA256": sig,
				"User-Agent":             "Smartsheet-Webhook",
			},
		)
	}
}

func filterWebhookEvents(wh Webhook, events []WebhookEvent) []WebhookEvent {
	var subCols map[int64]bool
	if wh.Subscope != nil && len(wh.Subscope.ColumnIDs) > 0 {
		subCols = make(map[int64]bool, len(wh.Subscope.ColumnIDs))
		for _, id := range wh.Subscope.ColumnIDs {
			subCols[id] = true
		}
	}
	out := make([]WebhookEvent, 0, len(events))
	for _, ev := range events {
		if !matchesWebhookPattern(wh.Events, ev.ObjectType, ev.EventType) {
			continue
		}
		if subCols != nil && (ev.ObjectType == "cell" || ev.ObjectType == "column") {
			if !subCols[ev.ColumnID] {
				continue
			}
		}
		out = append(out, ev)
	}
	return out
}

func matchesWebhookPattern(patterns []string, objType, evtType string) bool {
	if len(patterns) == 0 {
		return true
	}
	objType = strings.ToLower(objType)
	evtType = strings.ToLower(evtType)
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "*.*" || p == "*" {
			return true
		}
		parts := strings.SplitN(p, ".", 2)
		if len(parts) != 2 {
			continue
		}
		objOK := parts[0] == "*" || parts[0] == objType
		evtOK := parts[1] == "*" || parts[1] == evtType
		if objOK && evtOK {
			return true
		}
	}
	return false
}

// --- Storage Helpers ---

func (t *Twin) getWorkspaceLocked(ctx context.Context, wsID int64) (Workspace, bool) {
	var ws Workspace
	if err := t.repo.Get(ctx, "workspace", idKey(wsID), &ws); err != nil {
		return Workspace{}, false
	}
	return ws, true
}

func (t *Twin) listWorkspacesLocked(ctx context.Context) []Workspace {
	recs, err := t.repo.List(ctx, "workspace")
	if err != nil {
		return []Workspace{}
	}
	out := make([]Workspace, 0, len(recs))
	for _, rec := range recs {
		var ws Workspace
		if json.Unmarshal(rec.Payload, &ws) == nil {
			out = append(out, ws)
		}
	}
	return out
}

func (t *Twin) getSheetLocked(ctx context.Context, sheetID int64) (Sheet, bool) {
	var ss storedSheet
	if err := t.repo.Get(ctx, "sheet", idKey(sheetID), &ss); err != nil {
		return Sheet{}, false
	}
	sort.Slice(ss.Sheet.Columns, func(i, j int) bool {
		return ss.Sheet.Columns[i].Index < ss.Sheet.Columns[j].Index
	})
	return ss.Sheet, true
}

func (t *Twin) listSheetsLocked(ctx context.Context) []Sheet {
	recs, err := t.repo.List(ctx, "sheet")
	if err != nil {
		return []Sheet{}
	}
	out := make([]Sheet, 0, len(recs))
	for _, rec := range recs {
		var ss storedSheet
		if json.Unmarshal(rec.Payload, &ss) == nil {
			out = append(out, ss.Sheet)
		}
	}
	return out
}

func (t *Twin) listRowsLocked(ctx context.Context, sheetID int64) []Row {
	recs, err := t.repo.List(ctx, "row")
	if err != nil {
		return []Row{}
	}
	out := make([]Row, 0)
	for _, rec := range recs {
		var sr storedRow
		if json.Unmarshal(rec.Payload, &sr) == nil && sr.SheetID == sheetID {
			out = append(out, sr.Row)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RowNumber != out[j].RowNumber {
			return out[i].RowNumber < out[j].RowNumber
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (t *Twin) listDiscussionsLocked(ctx context.Context, sheetID int64) []Discussion {
	recs, err := t.repo.List(ctx, "discussion")
	if err != nil {
		return []Discussion{}
	}
	type orderedDisc struct {
		order int64
		disc  Discussion
	}
	items := make([]orderedDisc, 0)
	for _, rec := range recs {
		var sd storedDiscussion
		if json.Unmarshal(rec.Payload, &sd) == nil && sd.SheetID == sheetID {
			items = append(items, orderedDisc{order: sd.Order, disc: sd.Discussion})
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].order != items[j].order {
			return items[i].order < items[j].order
		}
		return items[i].disc.ID < items[j].disc.ID
	})
	out := make([]Discussion, 0, len(items))
	for _, it := range items {
		out = append(out, it.disc)
	}
	return out
}

func (t *Twin) getWebhookLocked(ctx context.Context, whID int64) (Webhook, bool) {
	var wh Webhook
	if err := t.repo.Get(ctx, "webhook", idKey(whID), &wh); err != nil {
		return Webhook{}, false
	}
	return wh, true
}

func (t *Twin) listWebhooksLocked(ctx context.Context) []Webhook {
	recs, err := t.repo.List(ctx, "webhook")
	if err != nil {
		return []Webhook{}
	}
	out := make([]Webhook, 0, len(recs))
	for _, rec := range recs {
		var wh Webhook
		if json.Unmarshal(rec.Payload, &wh) == nil {
			out = append(out, wh)
		}
	}
	return out
}

// --- Domain & Encoding Helpers ---

func normalizeColumns(cols []Column) []Column {
	out := make([]Column, len(cols))
	hasPrimary := false
	for i, c := range cols {
		if c.ID == 0 {
			c.ID = newSmartsheetID()
		}
		c.Title = strings.TrimSpace(c.Title)
		if strings.TrimSpace(c.Type) == "" {
			c.Type = "TEXT_NUMBER"
		}
		if c.Width <= 0 {
			c.Width = 150
		}
		c.Index = i
		if c.Primary {
			hasPrimary = true
		}
		out[i] = c
	}
	if !hasPrimary && len(out) > 0 {
		out[0].Primary = true
	}
	return out
}

func normalizeCells(cols []Column, input []Cell) []Cell {
	byCol := make(map[int64]Cell, len(input))
	for _, c := range input {
		if c.DisplayValue == "" && c.Value != nil {
			c.DisplayValue = formatDisplayValue(c.Value)
		}
		byCol[c.ColumnID] = c
	}
	out := make([]Cell, 0, len(cols))
	for _, col := range cols {
		if cell, ok := byCol[col.ID]; ok {
			out = append(out, cell)
		} else {
			out = append(out, Cell{ColumnID: col.ID})
		}
	}
	return out
}

func mergeCells(cols []Column, existing, updates []Cell) []Cell {
	byCol := make(map[int64]Cell, len(existing))
	for _, c := range existing {
		byCol[c.ColumnID] = c
	}
	for _, u := range updates {
		if u.DisplayValue == "" && u.Value != nil {
			u.DisplayValue = formatDisplayValue(u.Value)
		}
		byCol[u.ColumnID] = u
	}
	out := make([]Cell, 0, len(cols))
	for _, col := range cols {
		if cell, ok := byCol[col.ID]; ok {
			out = append(out, cell)
		} else {
			out = append(out, Cell{ColumnID: col.ID})
		}
	}
	return out
}

func formatDisplayValue(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		return strconv.FormatBool(x)
	default:
		return fmt.Sprint(x)
	}
}

func sheetSummary(sh Sheet) SheetSummary {
	return SheetSummary{
		ID:          sh.ID,
		Name:        sh.Name,
		AccessLevel: sh.AccessLevel,
		Permalink:   sh.Permalink,
		CreatedAt:   sh.CreatedAt,
		ModifiedAt:  sh.ModifiedAt,
		Version:     sh.Version,
		WorkspaceID: sh.WorkspaceID,
	}
}

func writeSmartsheetError(w http.ResponseWriter, status, errorCode int, msg string) {
	saasutil.WriteJSON(w, status, ErrorResponse{
		ErrorCode: errorCode,
		Message:   msg,
		RefID:     saasutil.RandomID("simref_", 6),
	})
}

func writeResult(w http.ResponseWriter, result any, version int) {
	saasutil.WriteJSON(w, http.StatusOK, Result{
		Message:    "SUCCESS",
		ResultCode: 0,
		Result:     result,
		Version:    version,
	})
}

func writeIndexResult[T any](w http.ResponseWriter, r *http.Request, items []T) {
	if items == nil {
		items = []T{}
	}
	totalCount := len(items)
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("includeAll")), "true") {
		pageSize := totalCount
		if pageSize == 0 {
			pageSize = defaultPageSize
		}
		saasutil.WriteJSON(w, http.StatusOK, IndexResult{
			PageNumber: 1,
			PageSize:   pageSize,
			TotalPages: 1,
			TotalCount: totalCount,
			Data:       items,
		})
		return
	}

	page := saasutil.IntQuery(r, "page", 1, 0)
	if page < 1 {
		page = 1
	}
	pageSize := saasutil.IntQuery(r, "pageSize", defaultPageSize, maxPageSize)
	if pageSize < 1 {
		pageSize = defaultPageSize
	}

	totalPages := 1
	if totalCount > 0 {
		totalPages = (totalCount + pageSize - 1) / pageSize
	}
	offset := (page - 1) * pageSize
	pageItems, _ := saasutil.PaginateSlice(items, offset, pageSize)
	saasutil.WriteJSON(w, http.StatusOK, IndexResult{
		PageNumber: page,
		PageSize:   pageSize,
		TotalPages: totalPages,
		TotalCount: totalCount,
		Data:       pageItems,
	})
}

// newSmartsheetID returns a random 16-digit positive int64 safely within JS Number.MAX_SAFE_INTEGER.
func newSmartsheetID() int64 {
	var buf [8]byte
	_, _ = rand.Read(buf[:])
	v := binary.BigEndian.Uint64(buf[:])
	// Range: [1_000_000_000_000_000, 8_999_999_999_999_999]
	return int64(1_000_000_000_000_000 + (v % 8_000_000_000_000_000))
}

func idKey(id int64) string {
	return strconv.FormatInt(id, 10)
}

func rowKey(sheetID, rowID int64) string {
	return strconv.FormatInt(sheetID, 10) + ":" + strconv.FormatInt(rowID, 10)
}

func discussionKey(sheetID, discID int64) string {
	return strconv.FormatInt(sheetID, 10) + ":" + strconv.FormatInt(discID, 10)
}

func parseID(raw string) (int64, bool) {
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	return v, true
}

func parseIDList(raw string) ([]int64, error) {
	parts := strings.Split(raw, ",")
	out := make([]int64, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		v, err := strconv.ParseInt(p, 10, 64)
		if err != nil || v <= 0 {
			return nil, fmt.Errorf("invalid id %q", p)
		}
		out = append(out, v)
	}
	return out, nil
}

func includesToken(csv, target string) bool {
	for _, part := range strings.Split(csv, ",") {
		if strings.EqualFold(strings.TrimSpace(part), target) {
			return true
		}
	}
	return false
}

func splitPathSegments(u *url.URL) []string {
	raw := strings.Trim(u.Path, "/")
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, "/")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseBodyParams(contentType string, rawBody []byte, query url.Values) map[string]any {
	out := make(map[string]any)
	trimmed := strings.TrimSpace(string(rawBody))
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if trimmed != "" {
		if strings.Contains(ct, "application/json") || strings.HasPrefix(trimmed, "{") {
			_ = json.Unmarshal(rawBody, &out)
		} else if vals, err := url.ParseQuery(trimmed); err == nil {
			for k, v := range vals {
				if len(v) == 1 {
					out[k] = v[0]
				} else if len(v) > 1 {
					out[k] = v
				}
			}
		}
	}
	for k, v := range query {
		if _, exists := out[k]; !exists && len(v) > 0 {
			out[k] = v[0]
		}
	}
	return out
}

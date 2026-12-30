package airtable

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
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
	// DefaultPAT is the built-in Personal Access Token accepted by the Airtable twin.
	DefaultPAT = "patSimverseAirtableToken"
	// DefaultOAuthClientID is the built-in OAuth 2.0 client_id.
	DefaultOAuthClientID = "simverse-airtable-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 client_secret.
	DefaultOAuthClientSecret = "simverse-airtable-secret"
	// DefaultUserID is the default Airtable user ID returned by /v0/meta/whoami.
	DefaultUserID = "usrSimverseUser01"
	// DefaultUserEmail is the default email associated with built-in credentials.
	DefaultUserEmail = "simverse@example.com"

	maxBatchRecords = 10
	defaultPageSize = 100
	maxPageSize     = 100
)

var defaultScopes = []string{
	"data.records:read",
	"data.records:write",
	"data.recordComments:read",
	"data.recordComments:write",
	"schema.bases:read",
	"schema.bases:write",
	"webhook:manage",
}

// Compile-time verification that Twin satisfies core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

// Base represents an Airtable base.
type Base struct {
	ID              string `json:"id" yaml:"id"`
	Name            string `json:"name" yaml:"name"`
	PermissionLevel string `json:"permissionLevel" yaml:"permissionLevel"`
	WorkspaceID     string `json:"workspaceId,omitempty" yaml:"workspaceId,omitempty"`
}

// Field represents a column schema definition inside an Airtable table.
type Field struct {
	ID          string         `json:"id" yaml:"id"`
	Name        string         `json:"name" yaml:"name"`
	Type        string         `json:"type" yaml:"type"`
	Description string         `json:"description,omitempty" yaml:"description,omitempty"`
	Options     map[string]any `json:"options,omitempty" yaml:"options,omitempty"`
}

// View represents a saved view on an Airtable table.
type View struct {
	ID   string `json:"id" yaml:"id"`
	Name string `json:"name" yaml:"name"`
	Type string `json:"type" yaml:"type"`
}

// Table represents an Airtable table schema.
type Table struct {
	ID             string  `json:"id" yaml:"id"`
	Name           string  `json:"name" yaml:"name"`
	Description    string  `json:"description,omitempty" yaml:"description,omitempty"`
	PrimaryFieldID string  `json:"primaryFieldId" yaml:"primaryFieldId"`
	Fields         []Field `json:"fields" yaml:"fields"`
	Views          []View  `json:"views" yaml:"views"`
}

type storedTable struct {
	BaseID string `json:"baseId"`
	Seq    int64  `json:"seq"`
	Table  Table  `json:"table"`
}

// Record represents an Airtable record returned by the Records API.
type Record struct {
	ID          string         `json:"id" yaml:"id"`
	CreatedTime string         `json:"createdTime" yaml:"createdTime"`
	Fields      map[string]any `json:"fields" yaml:"fields"`
}

type storedRecord struct {
	BaseID  string `json:"baseId"`
	TableID string `json:"tableId"`
	Seq     int64  `json:"seq"`
	Record  Record `json:"record"`
}

// CommentAuthor identifies the author of a record comment.
type CommentAuthor struct {
	ID    string `json:"id" yaml:"id"`
	Email string `json:"email" yaml:"email"`
	Name  string `json:"name" yaml:"name"`
}

// Comment represents an Airtable record comment.
type Comment struct {
	ID              string        `json:"id" yaml:"id"`
	Author          CommentAuthor `json:"author" yaml:"author"`
	Text            string        `json:"text" yaml:"text"`
	CreatedTime     string        `json:"createdTime" yaml:"createdTime"`
	LastUpdatedTime *string       `json:"lastUpdatedTime" yaml:"lastUpdatedTime"`
	ParentCommentID string        `json:"parentCommentId,omitempty" yaml:"parentCommentId,omitempty"`
}

type storedComment struct {
	BaseID   string  `json:"baseId"`
	TableID  string  `json:"tableId"`
	RecordID string  `json:"recordId"`
	Seq      int64   `json:"seq"`
	Comment  Comment `json:"comment"`
}

// Webhook represents a base-level Airtable webhook subscription.
type Webhook struct {
	ID                             string         `json:"id" yaml:"id"`
	AreNotificationsEnabled        bool           `json:"areNotificationsEnabled" yaml:"areNotificationsEnabled"`
	CursorForNextPayload           int            `json:"cursorForNextPayload" yaml:"cursorForNextPayload"`
	IsHookEnabled                  bool           `json:"isHookEnabled" yaml:"isHookEnabled"`
	LastSuccessfulNotificationTime string         `json:"lastSuccessfulNotificationTime,omitempty" yaml:"lastSuccessfulNotificationTime,omitempty"`
	NotificationURL                string         `json:"notificationUrl,omitempty" yaml:"notificationUrl,omitempty"`
	Specification                  map[string]any `json:"specification,omitempty" yaml:"specification,omitempty"`
	ExpirationTime                 string         `json:"expirationTime,omitempty" yaml:"expirationTime,omitempty"`
}

type storedWebhook struct {
	BaseID          string  `json:"baseId"`
	MACSecretBase64 string  `json:"macSecretBase64"`
	Webhook         Webhook `json:"webhook"`
}

// WebhookPayload represents a single transaction entry returned by GET /v0/bases/{baseId}/webhooks/{webhookId}/payloads.
type WebhookPayload struct {
	Timestamp             string         `json:"timestamp"`
	BaseTransactionNumber int            `json:"baseTransactionNumber"`
	ActionMetadata        map[string]any `json:"actionMetadata"`
	PayloadFormat         string         `json:"payloadFormat"`
	ChangedTablesByID     map[string]any `json:"changedTablesById"`
}

type storedWebhookPayload struct {
	BaseID    string         `json:"baseId"`
	WebhookID string         `json:"webhookId"`
	Payload   WebhookPayload `json:"payload"`
}

// Twin implements the Airtable Web API SaaS twin (airtable.<tld>, api.airtable.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
	seq      int64
}

// New creates a new Airtable SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("airtable")
	defaults := []saasutil.Credential{
		{
			ID:     "default-airtable-pat",
			Kind:   saasutil.AuthKindBearer,
			Token:  DefaultPAT,
			Owner:  DefaultUserID,
			Email:  DefaultUserEmail,
			Scopes: append([]string(nil), defaultScopes...),
		},
		{
			ID:           "default-airtable-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        DefaultUserID,
			Email:        DefaultUserEmail,
			Scopes:       append([]string(nil), defaultScopes...),
		},
	}
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaults),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin name.
func (t *Twin) Name() string { return "airtable" }

// Hostnames returns the virtual hostnames routed to the Airtable twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"airtable." + t.tld,
		"api.airtable." + t.tld,
	}
}

// Handler returns the HTTP handler for the Airtable twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset wipes all persisted Airtable twin records and resets internal state.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seq = 0
	return t.repo.ClearTwin(ctx)
}

// Seed populates initial Airtable credentials, bases, tables, records, comments, and webhooks.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed airtable auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedComment struct {
		ID              string         `json:"id"`
		BaseID          string         `json:"baseId"`
		TableID         string         `json:"tableId"`
		Table           string         `json:"table"`
		RecordID        string         `json:"recordId"`
		Author          *CommentAuthor `json:"author"`
		Text            string         `json:"text"`
		CreatedTime     string         `json:"createdTime"`
		ParentCommentID string         `json:"parentCommentId"`
	}
	type seedRecord struct {
		ID          string         `json:"id"`
		BaseID      string         `json:"baseId"`
		TableID     string         `json:"tableId"`
		Table       string         `json:"table"`
		CreatedTime string         `json:"createdTime"`
		Fields      map[string]any `json:"fields"`
		Comments    []seedComment  `json:"comments"`
	}
	type seedTable struct {
		ID             string       `json:"id"`
		BaseID         string       `json:"baseId"`
		Name           string       `json:"name"`
		Description    string       `json:"description"`
		PrimaryFieldID string       `json:"primaryFieldId"`
		Fields         []Field      `json:"fields"`
		Views          []View       `json:"views"`
		Records        []seedRecord `json:"records"`
	}
	type seedBase struct {
		ID              string      `json:"id"`
		Name            string      `json:"name"`
		PermissionLevel string      `json:"permissionLevel"`
		WorkspaceID     string      `json:"workspaceId"`
		Tables          []seedTable `json:"tables"`
	}
	type seedWebhook struct {
		ID              string         `json:"id"`
		BaseID          string         `json:"baseId"`
		NotificationURL string         `json:"notificationUrl"`
		Specification   map[string]any `json:"specification"`
		MACSecretBase64 string         `json:"macSecretBase64"`
		ExpirationTime  string         `json:"expirationTime"`
		Enabled         *bool          `json:"isHookEnabled"`
	}

	var seed struct {
		Bases    []seedBase    `json:"bases"`
		Tables   []seedTable   `json:"tables"`
		Records  []seedRecord  `json:"records"`
		Comments []seedComment `json:"comments"`
		Webhooks []seedWebhook `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode airtable seed: %w", err)
	}

	now := airtableNow()

	putTable := func(baseID string, st seedTable) (Table, error) {
		tbl := normalizeTable(Table{
			ID:             st.ID,
			Name:           st.Name,
			Description:    st.Description,
			PrimaryFieldID: st.PrimaryFieldID,
			Fields:         st.Fields,
			Views:          st.Views,
		})
		t.seq++
		if err := t.repo.Put(ctx, "table", tableKey(baseID, tbl.ID), storedTable{
			BaseID: baseID,
			Seq:    t.seq,
			Table:  tbl,
		}); err != nil {
			return Table{}, err
		}
		for _, sr := range st.Records {
			recID := sr.ID
			if recID == "" {
				recID = newAirtableID("rec")
			}
			ct := sr.CreatedTime
			if ct == "" {
				ct = now
			}
			fields := sr.Fields
			if fields == nil {
				fields = map[string]any{}
			}
			t.seq++
			rec := Record{ID: recID, CreatedTime: ct, Fields: fields}
			if err := t.repo.Put(ctx, "record", recordKey(baseID, tbl.ID, rec.ID), storedRecord{
				BaseID:  baseID,
				TableID: tbl.ID,
				Seq:     t.seq,
				Record:  rec,
			}); err != nil {
				return Table{}, err
			}
			for _, sc := range sr.Comments {
				if err := t.seedComment(ctx, baseID, tbl.ID, rec.ID, sc.ID, sc.Author, sc.Text, sc.CreatedTime, sc.ParentCommentID, now); err != nil {
					return Table{}, err
				}
			}
		}
		return tbl, nil
	}

	for _, sb := range seed.Bases {
		baseID := sb.ID
		if baseID == "" {
			baseID = newAirtableID("app")
		}
		perm := sb.PermissionLevel
		if perm == "" {
			perm = "create"
		}
		b := Base{
			ID:              baseID,
			Name:            sb.Name,
			PermissionLevel: perm,
			WorkspaceID:     sb.WorkspaceID,
		}
		if err := t.repo.Put(ctx, "base", b.ID, b); err != nil {
			return err
		}
		for _, st := range sb.Tables {
			if _, err := putTable(b.ID, st); err != nil {
				return err
			}
		}
	}

	for _, st := range seed.Tables {
		if st.BaseID == "" {
			continue
		}
		if _, err := putTable(st.BaseID, st); err != nil {
			return err
		}
	}

	for _, sr := range seed.Records {
		if sr.BaseID == "" {
			continue
		}
		tableRef := sr.TableID
		if tableRef == "" {
			tableRef = sr.Table
		}
		tbl, ok, err := t.resolveTableLocked(ctx, sr.BaseID, tableRef)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		recID := sr.ID
		if recID == "" {
			recID = newAirtableID("rec")
		}
		ct := sr.CreatedTime
		if ct == "" {
			ct = now
		}
		fields := sr.Fields
		if fields == nil {
			fields = map[string]any{}
		}
		t.seq++
		rec := Record{ID: recID, CreatedTime: ct, Fields: fields}
		if err := t.repo.Put(ctx, "record", recordKey(sr.BaseID, tbl.ID, rec.ID), storedRecord{
			BaseID:  sr.BaseID,
			TableID: tbl.ID,
			Seq:     t.seq,
			Record:  rec,
		}); err != nil {
			return err
		}
		for _, sc := range sr.Comments {
			if err := t.seedComment(ctx, sr.BaseID, tbl.ID, rec.ID, sc.ID, sc.Author, sc.Text, sc.CreatedTime, sc.ParentCommentID, now); err != nil {
				return err
			}
		}
	}

	for _, sc := range seed.Comments {
		if sc.BaseID == "" || sc.RecordID == "" {
			continue
		}
		tableRef := sc.TableID
		if tableRef == "" {
			tableRef = sc.Table
		}
		tbl, ok, err := t.resolveTableLocked(ctx, sc.BaseID, tableRef)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if err := t.seedComment(ctx, sc.BaseID, tbl.ID, sc.RecordID, sc.ID, sc.Author, sc.Text, sc.CreatedTime, sc.ParentCommentID, now); err != nil {
			return err
		}
	}

	for _, sw := range seed.Webhooks {
		if sw.BaseID == "" {
			continue
		}
		whID := sw.ID
		if whID == "" {
			whID = newAirtableID("ach")
		}
		secret := sw.MACSecretBase64
		if secret == "" {
			secret = randomBase64Secret(32)
		}
		exp := sw.ExpirationTime
		if exp == "" {
			exp = time.Now().UTC().Add(7 * 24 * time.Hour).Format("2006-01-02T15:04:05.000Z")
		}
		enabled := true
		if sw.Enabled != nil {
			enabled = *sw.Enabled
		}
		wh := storedWebhook{
			BaseID:          sw.BaseID,
			MACSecretBase64: secret,
			Webhook: Webhook{
				ID:                      whID,
				AreNotificationsEnabled: enabled,
				CursorForNextPayload:    1,
				IsHookEnabled:           enabled,
				NotificationURL:         sw.NotificationURL,
				Specification:           sw.Specification,
				ExpirationTime:          exp,
			},
		}
		if err := t.repo.Put(ctx, "webhook", webhookKey(sw.BaseID, whID), wh); err != nil {
			return err
		}
	}

	return nil
}

func (t *Twin) seedComment(ctx context.Context, baseID, tableID, recordID, commentID string, author *CommentAuthor, text, createdTime, parentID, fallbackNow string) error {
	if commentID == "" {
		commentID = newAirtableID("com")
	}
	if createdTime == "" {
		createdTime = fallbackNow
	}
	authObj := CommentAuthor{
		ID:    DefaultUserID,
		Email: DefaultUserEmail,
		Name:  "Simverse User",
	}
	if author != nil {
		if author.ID != "" {
			authObj.ID = author.ID
		}
		if author.Email != "" {
			authObj.Email = author.Email
		}
		if author.Name != "" {
			authObj.Name = author.Name
		}
	}
	t.seq++
	c := Comment{
		ID:              commentID,
		Author:          authObj,
		Text:            text,
		CreatedTime:     createdTime,
		LastUpdatedTime: nil,
		ParentCommentID: parentID,
	}
	return t.repo.Put(ctx, "comment", commentKey(baseID, tableID, recordID, c.ID), storedComment{
		BaseID:   baseID,
		TableID:  tableID,
		RecordID: recordID,
		Seq:      t.seq,
		Comment:  c,
	})
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	parts := splitPathSegments(r.URL)

	// 1. OAuth 2.0 token endpoint (authenticates client_id/client_secret via Basic or form/JSON body).
	if len(parts) == 3 && parts[0] == "oauth2" && parts[1] == "v1" && parts[2] == "token" {
		t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
			TokenPrefix:   "airtable_at_",
			RefreshPrefix: "airtable_rt_",
			DefaultScope:  strings.Join(defaultScopes, " "),
			ExpiresIn:     3600,
			ExtraFields: func(_ map[string]any, _, _ string) map[string]any {
				return map[string]any{
					"refresh_expires_in": 5184000,
				}
			},
		})
		return
	}

	// All API routes require Bearer authentication (PAT or OAuth2 access token).
	cred, ok := t.authenticate(r)
	if !ok {
		writeAirtableError(w, http.StatusUnauthorized, "AUTHENTICATION_REQUIRED", "Authentication required")
		return
	}

	if len(parts) < 2 || parts[0] != "v0" {
		writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", "Endpoint not found")
		return
	}

	// 2. Metadata & Whoami endpoints: /v0/meta/...
	if parts[1] == "meta" {
		t.routeMeta(w, r, parts[2:], cred)
		return
	}

	// 3. Base Webhooks endpoints: /v0/bases/{baseId}/webhooks...
	if parts[1] == "bases" && len(parts) >= 4 && parts[3] == "webhooks" {
		t.routeWebhooks(w, r, parts[2], parts[4:])
		return
	}

	// 4. Records & Comments endpoints: /v0/{baseId}/{tableIdOrName}...
	if len(parts) >= 3 {
		t.routeRecords(w, r, parts[1], parts[2], parts[3:], cred)
		return
	}

	writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", "Endpoint not found")
}

func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, bool) {
	tok, ok := saasutil.ExtractBearer(r)
	if !ok {
		return saasutil.Credential{}, false
	}
	return t.auth.ValidateToken(
		r.Context(),
		tok,
		saasutil.AuthKindBearer,
		saasutil.AuthKindOAuthAccess,
		saasutil.AuthKindAPIKey,
		saasutil.AuthKindToken,
	)
}

// --- Metadata & Whoami Handlers ---

func (t *Twin) routeMeta(w http.ResponseWriter, r *http.Request, rest []string, cred saasutil.Credential) {
	switch {
	case len(rest) == 1 && rest[0] == "whoami":
		if r.Method != http.MethodGet {
			writeAirtableError(w, http.StatusMethodNotAllowed, "INVALID_REQUEST_UNKNOWN", "Method not allowed")
			return
		}
		t.handleWhoami(w, cred)

	case len(rest) == 1 && rest[0] == "bases":
		switch r.Method {
		case http.MethodGet:
			t.handleListBases(w, r)
		case http.MethodPost:
			t.handleCreateBase(w, r)
		default:
			writeAirtableError(w, http.StatusMethodNotAllowed, "INVALID_REQUEST_UNKNOWN", "Method not allowed")
		}

	case len(rest) == 3 && rest[0] == "bases" && rest[2] == "tables":
		baseID := rest[1]
		switch r.Method {
		case http.MethodGet:
			t.handleListTables(w, r, baseID)
		case http.MethodPost:
			t.handleCreateTable(w, r, baseID)
		default:
			writeAirtableError(w, http.StatusMethodNotAllowed, "INVALID_REQUEST_UNKNOWN", "Method not allowed")
		}

	case len(rest) == 4 && rest[0] == "bases" && rest[2] == "tables":
		baseID, tableID := rest[1], rest[3]
		if r.Method == http.MethodPatch {
			t.handleUpdateTable(w, r, baseID, tableID)
			return
		}
		writeAirtableError(w, http.StatusMethodNotAllowed, "INVALID_REQUEST_UNKNOWN", "Method not allowed")

	case len(rest) == 5 && rest[0] == "bases" && rest[2] == "tables" && rest[4] == "fields":
		baseID, tableID := rest[1], rest[3]
		if r.Method == http.MethodPost {
			t.handleCreateField(w, r, baseID, tableID)
			return
		}
		writeAirtableError(w, http.StatusMethodNotAllowed, "INVALID_REQUEST_UNKNOWN", "Method not allowed")

	case len(rest) == 6 && rest[0] == "bases" && rest[2] == "tables" && rest[4] == "fields":
		baseID, tableID, fieldID := rest[1], rest[3], rest[5]
		if r.Method == http.MethodPatch {
			t.handleUpdateField(w, r, baseID, tableID, fieldID)
			return
		}
		writeAirtableError(w, http.StatusMethodNotAllowed, "INVALID_REQUEST_UNKNOWN", "Method not allowed")

	default:
		writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", "Metadata endpoint not found")
	}
}

func (t *Twin) handleWhoami(w http.ResponseWriter, cred saasutil.Credential) {
	userID := cred.Owner
	if userID == "" {
		userID = DefaultUserID
	}
	scopes := cred.Scopes
	if len(scopes) == 0 {
		scopes = append([]string(nil), defaultScopes...)
	}
	resp := map[string]any{
		"id":     userID,
		"scopes": scopes,
	}
	if cred.Email != "" {
		resp["email"] = cred.Email
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) handleListBases(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	recs, err := t.repo.List(r.Context(), "base")
	if err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}
	bases := make([]Base, 0, len(recs))
	for _, rec := range recs {
		var b Base
		if err := json.Unmarshal(rec.Payload, &b); err == nil {
			bases = append(bases, b)
		}
	}

	offset := decodeOffset(r.URL.Query().Get("offset"))
	page, hasMore := saasutil.PaginateSlice(bases, offset, defaultPageSize)
	resp := map[string]any{
		"bases": page,
	}
	if hasMore {
		resp["offset"] = encodeOffset(offset + len(page))
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) handleCreateBase(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        string  `json:"name"`
		WorkspaceID string  `json:"workspaceId"`
		Tables      []Table `json:"tables"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeAirtableError(w, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Could not parse request body")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", "Base name is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	base := Base{
		ID:              newAirtableID("app"),
		Name:            body.Name,
		PermissionLevel: "create",
		WorkspaceID:     body.WorkspaceID,
	}
	if err := t.repo.Put(r.Context(), "base", base.ID, base); err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	createdTables := make([]Table, 0, len(body.Tables))
	for _, reqTbl := range body.Tables {
		if strings.TrimSpace(reqTbl.Name) == "" {
			writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", "Each table must have a name")
			return
		}
		tbl := normalizeTable(reqTbl)
		t.seq++
		if err := t.repo.Put(r.Context(), "table", tableKey(base.ID, tbl.ID), storedTable{
			BaseID: base.ID,
			Seq:    t.seq,
			Table:  tbl,
		}); err != nil {
			writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
			return
		}
		createdTables = append(createdTables, tbl)
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"id":              base.ID,
		"name":            base.Name,
		"permissionLevel": base.PermissionLevel,
		"tables":          createdTables,
	})
}

func (t *Twin) handleListTables(w http.ResponseWriter, r *http.Request, baseID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, err := t.getBaseLocked(r.Context(), baseID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Base %q not found", baseID))
			return
		}
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	tables, err := t.listTablesLocked(r.Context(), baseID)
	if err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"tables": tables,
	})
}

func (t *Twin) handleCreateTable(w http.ResponseWriter, r *http.Request, baseID string) {
	var body Table
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeAirtableError(w, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Could not parse request body")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", "Table name is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if _, err := t.getBaseLocked(r.Context(), baseID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Base %q not found", baseID))
			return
		}
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	existing, err := t.listTablesLocked(r.Context(), baseID)
	if err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}
	for _, et := range existing {
		if strings.EqualFold(et.Name, body.Name) {
			writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", fmt.Sprintf("Table %q already exists in base %q", body.Name, baseID))
			return
		}
	}

	tbl := normalizeTable(body)
	t.seq++
	if err := t.repo.Put(r.Context(), "table", tableKey(baseID, tbl.ID), storedTable{
		BaseID: baseID,
		Seq:    t.seq,
		Table:  tbl,
	}); err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	saasutil.WriteJSON(w, http.StatusOK, tbl)
}

func (t *Twin) handleUpdateTable(w http.ResponseWriter, r *http.Request, baseID, tableID string) {
	var body struct {
		Name        *string `json:"name"`
		Description *string `json:"description"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeAirtableError(w, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Could not parse request body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var st storedTable
	if err := t.repo.Get(r.Context(), "table", tableKey(baseID, tableID), &st); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Table %q not found", tableID))
			return
		}
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	if body.Name != nil {
		name := strings.TrimSpace(*body.Name)
		if name == "" {
			writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", "Table name cannot be empty")
			return
		}
		st.Table.Name = name
	}
	if body.Description != nil {
		st.Table.Description = *body.Description
	}
	if err := t.repo.Put(r.Context(), "table", tableKey(baseID, tableID), st); err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, st.Table)
}

func (t *Twin) handleCreateField(w http.ResponseWriter, r *http.Request, baseID, tableID string) {
	var body Field
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeAirtableError(w, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Could not parse request body")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	body.Type = strings.TrimSpace(body.Type)
	if body.Name == "" || body.Type == "" {
		writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", "Field name and type are required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if _, err := t.getBaseLocked(r.Context(), baseID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Base %q not found", baseID))
			return
		}
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	var st storedTable
	if err := t.repo.Get(r.Context(), "table", tableKey(baseID, tableID), &st); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Table %q not found", tableID))
			return
		}
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	for _, existing := range st.Table.Fields {
		if strings.EqualFold(existing.Name, body.Name) {
			writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", fmt.Sprintf("Field %q already exists in table %q", body.Name, tableID))
			return
		}
	}

	if body.ID == "" {
		body.ID = newAirtableID("fld")
	}
	st.Table.Fields = append(st.Table.Fields, body)
	if st.Table.PrimaryFieldID == "" {
		st.Table.PrimaryFieldID = body.ID
	}

	if err := t.repo.Put(r.Context(), "table", tableKey(baseID, tableID), st); err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, body)
}

func (t *Twin) handleUpdateField(w http.ResponseWriter, r *http.Request, baseID, tableID, fieldID string) {
	var body struct {
		Name        *string `json:"name"`
		Description *string `json:"description"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeAirtableError(w, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Could not parse request body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var st storedTable
	if err := t.repo.Get(r.Context(), "table", tableKey(baseID, tableID), &st); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Table %q not found", tableID))
			return
		}
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	idx := -1
	for i, f := range st.Table.Fields {
		if f.ID == fieldID {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Field %q not found", fieldID))
		return
	}
	if body.Name != nil {
		name := strings.TrimSpace(*body.Name)
		if name == "" {
			writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", "Field name cannot be empty")
			return
		}
		st.Table.Fields[idx].Name = name
	}
	if body.Description != nil {
		st.Table.Fields[idx].Description = *body.Description
	}
	if err := t.repo.Put(r.Context(), "table", tableKey(baseID, tableID), st); err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, st.Table.Fields[idx])
}

// --- Records & Comments Handlers ---

func (t *Twin) routeRecords(w http.ResponseWriter, r *http.Request, baseID, tableIdOrName string, rest []string, cred saasutil.Credential) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListRecords(w, r, baseID, tableIdOrName, nil)
		case http.MethodPost:
			t.handleCreateRecords(w, r, baseID, tableIdOrName, cred)
		case http.MethodPatch:
			t.handleBatchUpdateRecords(w, r, baseID, tableIdOrName, false, cred)
		case http.MethodPut:
			t.handleBatchUpdateRecords(w, r, baseID, tableIdOrName, true, cred)
		case http.MethodDelete:
			t.handleBatchDeleteRecords(w, r, baseID, tableIdOrName, cred)
		default:
			writeAirtableError(w, http.StatusMethodNotAllowed, "INVALID_REQUEST_UNKNOWN", "Method not allowed")
		}

	case 1:
		if rest[0] == "listRecords" && r.Method == http.MethodPost {
			var bodyParams map[string]any
			if err := saasutil.DecodeJSON(r, &bodyParams); err != nil {
				writeAirtableError(w, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Could not parse request body")
				return
			}
			t.handleListRecords(w, r, baseID, tableIdOrName, bodyParams)
			return
		}
		recordID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetRecord(w, r, baseID, tableIdOrName, recordID)
		case http.MethodPatch:
			t.handleUpdateSingleRecord(w, r, baseID, tableIdOrName, recordID, false, cred)
		case http.MethodPut:
			t.handleUpdateSingleRecord(w, r, baseID, tableIdOrName, recordID, true, cred)
		case http.MethodDelete:
			t.handleDeleteSingleRecord(w, r, baseID, tableIdOrName, recordID, cred)
		default:
			writeAirtableError(w, http.StatusMethodNotAllowed, "INVALID_REQUEST_UNKNOWN", "Method not allowed")
		}

	case 2:
		if rest[1] != "comments" {
			writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", "Endpoint not found")
			return
		}
		recordID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleListComments(w, r, baseID, tableIdOrName, recordID)
		case http.MethodPost:
			t.handleCreateComment(w, r, baseID, tableIdOrName, recordID, cred)
		default:
			writeAirtableError(w, http.StatusMethodNotAllowed, "INVALID_REQUEST_UNKNOWN", "Method not allowed")
		}

	case 3:
		if rest[1] != "comments" {
			writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", "Endpoint not found")
			return
		}
		recordID, commentID := rest[0], rest[2]
		switch r.Method {
		case http.MethodPatch:
			t.handleUpdateComment(w, r, baseID, tableIdOrName, recordID, commentID)
		case http.MethodDelete:
			t.handleDeleteComment(w, r, baseID, tableIdOrName, recordID, commentID)
		default:
			writeAirtableError(w, http.StatusMethodNotAllowed, "INVALID_REQUEST_UNKNOWN", "Method not allowed")
		}

	default:
		writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", "Endpoint not found")
	}
}

type sortSpec struct {
	index     int
	field     string
	direction string
}

func parseSortQuery(q url.Values, bodyParams map[string]any) []sortSpec {
	byIdx := make(map[int]*sortSpec)
	for key, vals := range q {
		if len(vals) == 0 || !strings.HasPrefix(key, "sort[") {
			continue
		}
		rest := key[len("sort["):]
		closeIdx := strings.IndexByte(rest, ']')
		if closeIdx <= 0 {
			continue
		}
		idx, err := strconv.Atoi(rest[:closeIdx])
		if err != nil || idx < 0 {
			continue
		}
		prop := rest[closeIdx+1:]
		sp, exists := byIdx[idx]
		if !exists {
			sp = &sortSpec{index: idx, direction: "asc"}
			byIdx[idx] = sp
		}
		switch prop {
		case "[field]":
			sp.field = vals[0]
		case "[direction]":
			dir := strings.ToLower(strings.TrimSpace(vals[0]))
			if dir == "desc" {
				sp.direction = "desc"
			} else {
				sp.direction = "asc"
			}
		}
	}

	if bodyParams != nil {
		if rawSort, ok := bodyParams["sort"].([]any); ok {
			for idx, item := range rawSort {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				field := saasutil.StringParam(m, "field")
				if field == "" {
					continue
				}
				dir := strings.ToLower(saasutil.StringParam(m, "direction"))
				if dir != "desc" {
					dir = "asc"
				}
				byIdx[idx] = &sortSpec{index: idx, field: field, direction: dir}
			}
		}
	}

	out := make([]sortSpec, 0, len(byIdx))
	for _, sp := range byIdx {
		if sp.field != "" {
			out = append(out, *sp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].index < out[j].index })
	return out
}

func (t *Twin) handleListRecords(w http.ResponseWriter, r *http.Request, baseID, tableIdOrName string, bodyParams map[string]any) {
	t.mu.Lock()
	defer t.mu.Unlock()

	tbl, err := t.requireTableLocked(r.Context(), baseID, tableIdOrName)
	if err != nil {
		writeLookupError(w, err)
		return
	}

	q := r.URL.Query()
	formulaStr := strings.TrimSpace(q.Get("filterByFormula"))
	if formulaStr == "" && bodyParams != nil {
		formulaStr = saasutil.StringParam(bodyParams, "filterByFormula")
	}

	var parsedFormula formulaExpr
	if formulaStr != "" {
		parsedFormula, err = parseFormula(formulaStr)
		if err != nil {
			writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_FILTER_BY_FORMULA", fmt.Sprintf("The formula for filtering records is invalid: %v", err))
			return
		}
	}

	pageSize := saasutil.IntQuery(r, "pageSize", defaultPageSize, maxPageSize)
	if bodyParams != nil {
		if ps := saasutil.StringParam(bodyParams, "pageSize"); ps != "" {
			if n, err := strconv.Atoi(ps); err == nil && n > 0 {
				if n > maxPageSize {
					n = maxPageSize
				}
				pageSize = n
			}
		}
	}
	if pageSize <= 0 {
		pageSize = defaultPageSize
	}

	maxRecords := 0
	if raw := strings.TrimSpace(q.Get("maxRecords")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			maxRecords = n
		}
	}
	if maxRecords == 0 && bodyParams != nil {
		if mr := saasutil.StringParam(bodyParams, "maxRecords"); mr != "" {
			if n, err := strconv.Atoi(mr); err == nil && n > 0 {
				maxRecords = n
			}
		}
	}

	offsetStr := q.Get("offset")
	if offsetStr == "" && bodyParams != nil {
		offsetStr = saasutil.StringParam(bodyParams, "offset")
	}
	offset := decodeOffset(offsetStr)

	selectedFields := make([]string, 0)
	selectedFields = append(selectedFields, q["fields[]"]...)
	selectedFields = append(selectedFields, q["fields"]...)
	if bodyParams != nil {
		if rawFields, ok := bodyParams["fields"].([]any); ok {
			for _, f := range rawFields {
				if s, ok := f.(string); ok && s != "" {
					selectedFields = append(selectedFields, s)
				}
			}
		}
	}

	returnByFieldID := strings.EqualFold(q.Get("returnFieldsByFieldId"), "true")
	if !returnByFieldID && bodyParams != nil {
		if b, ok := bodyParams["returnFieldsByFieldId"].(bool); ok {
			returnByFieldID = b
		}
	}

	sorts := parseSortQuery(q, bodyParams)

	stored, err := t.listRecordsLocked(r.Context(), baseID, tbl.ID)
	if err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	// Filter records by formula.
	filtered := make([]Record, 0, len(stored))
	for _, sr := range stored {
		if parsedFormula != nil {
			res, evalErr := parsedFormula.eval(sr.Record.Fields)
			if evalErr != nil {
				writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_FILTER_BY_FORMULA", fmt.Sprintf("Formula evaluation error: %v", evalErr))
				return
			}
			if !isTruthy(res) {
				continue
			}
		}
		filtered = append(filtered, sr.Record)
	}

	// Apply multi-key sorting.
	if len(sorts) > 0 {
		sort.SliceStable(filtered, func(i, j int) bool {
			for _, sp := range sorts {
				vi := filtered[i].Fields[sp.field]
				vj := filtered[j].Fields[sp.field]
				cmp := compareValues(vi, vj)
				if cmp == 0 {
					continue
				}
				if sp.direction == "desc" {
					return cmp > 0
				}
				return cmp < 0
			}
			return false
		})
	}

	// Apply maxRecords cap before paginating.
	if maxRecords > 0 && len(filtered) > maxRecords {
		filtered = filtered[:maxRecords]
	}

	page, hasMore := saasutil.PaginateSlice(filtered, offset, pageSize)

	// Project fields / map field IDs cleanly on copies.
	out := make([]Record, 0, len(page))
	for _, rec := range page {
		out = append(out, projectRecord(rec, tbl, selectedFields, returnByFieldID))
	}

	resp := map[string]any{
		"records": out,
	}
	if hasMore {
		resp["offset"] = encodeOffset(offset + len(out))
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) handleCreateRecords(w http.ResponseWriter, r *http.Request, baseID, tableIdOrName string, cred saasutil.Credential) {
	var rawBody map[string]any
	if err := saasutil.DecodeJSON(r, &rawBody); err != nil {
		writeAirtableError(w, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Could not parse request body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	tbl, err := t.requireTableLocked(r.Context(), baseID, tableIdOrName)
	if err != nil {
		writeLookupError(w, err)
		return
	}

	now := airtableNow()

	// Batch creation: {"records": [{"fields": {...}}, ...]}
	if rawRecs, hasRecords := rawBody["records"]; hasRecords {
		b, _ := json.Marshal(rawRecs)
		var items []struct {
			Fields map[string]any `json:"fields"`
		}
		if err := json.Unmarshal(b, &items); err != nil {
			writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", "records must be an array of objects with a fields property")
			return
		}
		if len(items) == 0 || len(items) > maxBatchRecords {
			writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", fmt.Sprintf("You may create between 1 and %d records per request", maxBatchRecords))
			return
		}

		created := make([]Record, 0, len(items))
		createdByID := make(map[string]any, len(items))
		for _, item := range items {
			fields := cloneFields(item.Fields)
			rec := Record{
				ID:          newAirtableID("rec"),
				CreatedTime: now,
				Fields:      fields,
			}
			t.seq++
			if err := t.repo.Put(r.Context(), "record", recordKey(baseID, tbl.ID, rec.ID), storedRecord{
				BaseID:  baseID,
				TableID: tbl.ID,
				Seq:     t.seq,
				Record:  rec,
			}); err != nil {
				writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
				return
			}
			created = append(created, rec)
			createdByID[rec.ID] = map[string]any{
				"createdTime":         rec.CreatedTime,
				"cellValuesByFieldId": mapFieldsToIDs(rec.Fields, tbl),
			}
		}

		t.emitWebhookChangeLocked(r.Context(), baseID, tbl.ID, cred, map[string]any{
			"createdRecordsById": createdByID,
		})

		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"records": created,
		})
		return
	}

	// Single record creation: {"fields": {...}}
	rawFields, hasFields := rawBody["fields"]
	if !hasFields {
		writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", "Request must include either 'records' or 'fields'")
		return
	}
	fieldsMap, ok := rawFields.(map[string]any)
	if !ok {
		writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", "'fields' must be a JSON object")
		return
	}

	rec := Record{
		ID:          newAirtableID("rec"),
		CreatedTime: now,
		Fields:      cloneFields(fieldsMap),
	}
	t.seq++
	if err := t.repo.Put(r.Context(), "record", recordKey(baseID, tbl.ID, rec.ID), storedRecord{
		BaseID:  baseID,
		TableID: tbl.ID,
		Seq:     t.seq,
		Record:  rec,
	}); err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	t.emitWebhookChangeLocked(r.Context(), baseID, tbl.ID, cred, map[string]any{
		"createdRecordsById": map[string]any{
			rec.ID: map[string]any{
				"createdTime":         rec.CreatedTime,
				"cellValuesByFieldId": mapFieldsToIDs(rec.Fields, tbl),
			},
		},
	})

	saasutil.WriteJSON(w, http.StatusOK, rec)
}

func (t *Twin) handleGetRecord(w http.ResponseWriter, r *http.Request, baseID, tableIdOrName, recordID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	tbl, err := t.requireTableLocked(r.Context(), baseID, tableIdOrName)
	if err != nil {
		writeLookupError(w, err)
		return
	}

	var sr storedRecord
	if err := t.repo.Get(r.Context(), "record", recordKey(baseID, tbl.ID, recordID), &sr); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Record %q not found", recordID))
			return
		}
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	returnByFieldID := strings.EqualFold(r.URL.Query().Get("returnFieldsByFieldId"), "true")
	saasutil.WriteJSON(w, http.StatusOK, projectRecord(sr.Record, tbl, nil, returnByFieldID))
}

func (t *Twin) handleUpdateSingleRecord(w http.ResponseWriter, r *http.Request, baseID, tableIdOrName, recordID string, destructive bool, cred saasutil.Credential) {
	var body struct {
		Fields map[string]any `json:"fields"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeAirtableError(w, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Could not parse request body")
		return
	}
	if body.Fields == nil {
		writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", "'fields' object is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	tbl, err := t.requireTableLocked(r.Context(), baseID, tableIdOrName)
	if err != nil {
		writeLookupError(w, err)
		return
	}

	var sr storedRecord
	if err := t.repo.Get(r.Context(), "record", recordKey(baseID, tbl.ID, recordID), &sr); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Record %q not found", recordID))
			return
		}
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	applyFieldUpdate(&sr.Record, body.Fields, destructive)
	if err := t.repo.Put(r.Context(), "record", recordKey(baseID, tbl.ID, recordID), sr); err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	t.emitWebhookChangeLocked(r.Context(), baseID, tbl.ID, cred, map[string]any{
		"changedRecordsById": map[string]any{
			sr.Record.ID: map[string]any{
				"current": map[string]any{
					"cellValuesByFieldId": mapFieldsToIDs(sr.Record.Fields, tbl),
				},
			},
		},
	})

	saasutil.WriteJSON(w, http.StatusOK, sr.Record)
}

func (t *Twin) handleBatchUpdateRecords(w http.ResponseWriter, r *http.Request, baseID, tableIdOrName string, destructive bool, cred saasutil.Credential) {
	var body struct {
		Records []struct {
			ID     string         `json:"id"`
			Fields map[string]any `json:"fields"`
		} `json:"records"`
		PerformUpsert *struct {
			FieldsToMergeOn []string `json:"fieldsToMergeOn"`
		} `json:"performUpsert"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeAirtableError(w, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Could not parse request body")
		return
	}
	if len(body.Records) == 0 || len(body.Records) > maxBatchRecords {
		writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", fmt.Sprintf("You may update between 1 and %d records per request", maxBatchRecords))
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	tbl, err := t.requireTableLocked(r.Context(), baseID, tableIdOrName)
	if err != nil {
		writeLookupError(w, err)
		return
	}

	if body.PerformUpsert != nil {
		mergeFields := body.PerformUpsert.FieldsToMergeOn
		if len(mergeFields) == 0 || len(mergeFields) > 3 {
			writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", "performUpsert.fieldsToMergeOn must contain 1 to 3 field names")
			return
		}

		existing, err := t.listRecordsLocked(r.Context(), baseID, tbl.ID)
		if err != nil {
			writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
			return
		}

		createdIDs := make([]string, 0)
		updatedIDs := make([]string, 0)
		resultRecords := make([]Record, 0, len(body.Records))
		createdByID := make(map[string]any)
		changedByID := make(map[string]any)
		now := airtableNow()

		// Validate all records before mutating so upsert is atomic on ambiguity errors.
		type plannedOp struct {
			create bool
			target *storedRecord
			fields map[string]any
		}
		plan := make([]plannedOp, 0, len(body.Records))

		for _, item := range body.Records {
			if item.ID != "" {
				var found *storedRecord
				for i := range existing {
					if existing[i].Record.ID == item.ID {
						found = &existing[i]
						break
					}
				}
				if found == nil {
					writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Record %q not found", item.ID))
					return
				}
				plan = append(plan, plannedOp{create: false, target: found, fields: item.Fields})
				continue
			}

			var matches []*storedRecord
			for i := range existing {
				if matchesMergeFields(existing[i].Record.Fields, item.Fields, mergeFields) {
					matches = append(matches, &existing[i])
				}
			}
			if len(matches) > 1 {
				writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", "Cannot upsert: multiple existing records match fieldsToMergeOn")
				return
			}
			if len(matches) == 1 {
				plan = append(plan, plannedOp{create: false, target: matches[0], fields: item.Fields})
			} else {
				plan = append(plan, plannedOp{create: true, fields: item.Fields})
			}
		}

		for _, op := range plan {
			if op.create {
				rec := Record{
					ID:          newAirtableID("rec"),
					CreatedTime: now,
					Fields:      cloneFields(op.fields),
				}
				t.seq++
				sr := storedRecord{
					BaseID:  baseID,
					TableID: tbl.ID,
					Seq:     t.seq,
					Record:  rec,
				}
				if err := t.repo.Put(r.Context(), "record", recordKey(baseID, tbl.ID, rec.ID), sr); err != nil {
					writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
					return
				}
				createdIDs = append(createdIDs, rec.ID)
				resultRecords = append(resultRecords, rec)
				createdByID[rec.ID] = map[string]any{
					"createdTime":         rec.CreatedTime,
					"cellValuesByFieldId": mapFieldsToIDs(rec.Fields, tbl),
				}
			} else {
				applyFieldUpdate(&op.target.Record, op.fields, destructive)
				if err := t.repo.Put(r.Context(), "record", recordKey(baseID, tbl.ID, op.target.Record.ID), *op.target); err != nil {
					writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
					return
				}
				updatedIDs = append(updatedIDs, op.target.Record.ID)
				resultRecords = append(resultRecords, op.target.Record)
				changedByID[op.target.Record.ID] = map[string]any{
					"current": map[string]any{
						"cellValuesByFieldId": mapFieldsToIDs(op.target.Record.Fields, tbl),
					},
				}
			}
		}

		change := map[string]any{}
		if len(createdByID) > 0 {
			change["createdRecordsById"] = createdByID
		}
		if len(changedByID) > 0 {
			change["changedRecordsById"] = changedByID
		}
		if len(change) > 0 {
			t.emitWebhookChangeLocked(r.Context(), baseID, tbl.ID, cred, change)
		}

		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"createdRecords": createdIDs,
			"updatedRecords": updatedIDs,
			"records":        resultRecords,
		})
		return
	}

	// Standard batch update (no upsert): every item requires an existing record ID.
	loaded := make([]storedRecord, 0, len(body.Records))
	for _, item := range body.Records {
		if strings.TrimSpace(item.ID) == "" {
			writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", "Each record in a batch update must include an 'id'")
			return
		}
		var sr storedRecord
		if err := t.repo.Get(r.Context(), "record", recordKey(baseID, tbl.ID, item.ID), &sr); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Record %q not found", item.ID))
				return
			}
			writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
			return
		}
		applyFieldUpdate(&sr.Record, item.Fields, destructive)
		loaded = append(loaded, sr)
	}

	updated := make([]Record, 0, len(loaded))
	changedByID := make(map[string]any, len(loaded))
	for _, sr := range loaded {
		if err := t.repo.Put(r.Context(), "record", recordKey(baseID, tbl.ID, sr.Record.ID), sr); err != nil {
			writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
			return
		}
		updated = append(updated, sr.Record)
		changedByID[sr.Record.ID] = map[string]any{
			"current": map[string]any{
				"cellValuesByFieldId": mapFieldsToIDs(sr.Record.Fields, tbl),
			},
		}
	}

	t.emitWebhookChangeLocked(r.Context(), baseID, tbl.ID, cred, map[string]any{
		"changedRecordsById": changedByID,
	})

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"records": updated,
	})
}

func (t *Twin) handleDeleteSingleRecord(w http.ResponseWriter, r *http.Request, baseID, tableIdOrName, recordID string, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	tbl, err := t.requireTableLocked(r.Context(), baseID, tableIdOrName)
	if err != nil {
		writeLookupError(w, err)
		return
	}

	deleted, err := t.repo.Delete(r.Context(), "record", recordKey(baseID, tbl.ID, recordID))
	if err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}
	if !deleted {
		writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Record %q not found", recordID))
		return
	}

	t.emitWebhookChangeLocked(r.Context(), baseID, tbl.ID, cred, map[string]any{
		"destroyedRecordIds": []string{recordID},
	})

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"deleted": true,
		"id":      recordID,
	})
}

func (t *Twin) handleBatchDeleteRecords(w http.ResponseWriter, r *http.Request, baseID, tableIdOrName string, cred saasutil.Credential) {
	q := r.URL.Query()
	ids := make([]string, 0)
	ids = append(ids, q["records[]"]...)
	ids = append(ids, q["records"]...)

	if len(ids) == 0 || len(ids) > maxBatchRecords {
		writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", fmt.Sprintf("You must specify between 1 and %d record IDs in records[]", maxBatchRecords))
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	tbl, err := t.requireTableLocked(r.Context(), baseID, tableIdOrName)
	if err != nil {
		writeLookupError(w, err)
		return
	}

	// Verify all records exist before deleting so batch delete is atomic.
	for _, id := range ids {
		var sr storedRecord
		if err := t.repo.Get(r.Context(), "record", recordKey(baseID, tbl.ID, id), &sr); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Record %q not found", id))
				return
			}
			writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
			return
		}
	}

	results := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		if _, err := t.repo.Delete(r.Context(), "record", recordKey(baseID, tbl.ID, id)); err != nil {
			writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
			return
		}
		results = append(results, map[string]any{
			"deleted": true,
			"id":      id,
		})
	}

	t.emitWebhookChangeLocked(r.Context(), baseID, tbl.ID, cred, map[string]any{
		"destroyedRecordIds": ids,
	})

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"records": results,
	})
}

// --- Comments Handlers ---

func (t *Twin) handleListComments(w http.ResponseWriter, r *http.Request, baseID, tableIdOrName, recordID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	tbl, err := t.requireTableLocked(r.Context(), baseID, tableIdOrName)
	if err != nil {
		writeLookupError(w, err)
		return
	}
	var sr storedRecord
	if err := t.repo.Get(r.Context(), "record", recordKey(baseID, tbl.ID, recordID), &sr); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Record %q not found", recordID))
			return
		}
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	recs, err := t.repo.List(r.Context(), "comment")
	if err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}
	stored := make([]storedComment, 0)
	for _, rec := range recs {
		var sc storedComment
		if err := json.Unmarshal(rec.Payload, &sc); err == nil {
			if sc.BaseID == baseID && sc.TableID == tbl.ID && sc.RecordID == recordID {
				stored = append(stored, sc)
			}
		}
	}
	sort.Slice(stored, func(i, j int) bool { return stored[i].Seq < stored[j].Seq })

	comments := make([]Comment, 0, len(stored))
	for _, sc := range stored {
		comments = append(comments, sc.Comment)
	}

	pageSize := saasutil.IntQuery(r, "pageSize", defaultPageSize, maxPageSize)
	offset := decodeOffset(r.URL.Query().Get("offset"))
	page, hasMore := saasutil.PaginateSlice(comments, offset, pageSize)

	resp := map[string]any{
		"comments": page,
	}
	if hasMore {
		resp["offset"] = encodeOffset(offset + len(page))
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) handleCreateComment(w http.ResponseWriter, r *http.Request, baseID, tableIdOrName, recordID string, cred saasutil.Credential) {
	var body struct {
		Text            string `json:"text"`
		ParentCommentID string `json:"parentCommentId"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeAirtableError(w, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Could not parse request body")
		return
	}
	if strings.TrimSpace(body.Text) == "" {
		writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", "Comment text is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	tbl, err := t.requireTableLocked(r.Context(), baseID, tableIdOrName)
	if err != nil {
		writeLookupError(w, err)
		return
	}
	var sr storedRecord
	if err := t.repo.Get(r.Context(), "record", recordKey(baseID, tbl.ID, recordID), &sr); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Record %q not found", recordID))
			return
		}
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	authorID := cred.Owner
	if authorID == "" {
		authorID = DefaultUserID
	}
	authorEmail := cred.Email
	if authorEmail == "" {
		authorEmail = DefaultUserEmail
	}

	t.seq++
	comment := Comment{
		ID: newAirtableID("com"),
		Author: CommentAuthor{
			ID:    authorID,
			Email: authorEmail,
			Name:  "Simverse User",
		},
		Text:            body.Text,
		CreatedTime:     airtableNow(),
		LastUpdatedTime: nil,
		ParentCommentID: body.ParentCommentID,
	}

	if err := t.repo.Put(r.Context(), "comment", commentKey(baseID, tbl.ID, recordID, comment.ID), storedComment{
		BaseID:   baseID,
		TableID:  tbl.ID,
		RecordID: recordID,
		Seq:      t.seq,
		Comment:  comment,
	}); err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	saasutil.WriteJSON(w, http.StatusOK, comment)
}

func (t *Twin) handleUpdateComment(w http.ResponseWriter, r *http.Request, baseID, tableIdOrName, recordID, commentID string) {
	var body struct {
		Text string `json:"text"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeAirtableError(w, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Could not parse request body")
		return
	}
	if strings.TrimSpace(body.Text) == "" {
		writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", "Comment text is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	tbl, err := t.requireTableLocked(r.Context(), baseID, tableIdOrName)
	if err != nil {
		writeLookupError(w, err)
		return
	}
	var sc storedComment
	if err := t.repo.Get(r.Context(), "comment", commentKey(baseID, tbl.ID, recordID, commentID), &sc); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Comment %q not found", commentID))
			return
		}
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}
	now := airtableNow()
	sc.Comment.Text = body.Text
	sc.Comment.LastUpdatedTime = &now
	if err := t.repo.Put(r.Context(), "comment", commentKey(baseID, tbl.ID, recordID, commentID), sc); err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, sc.Comment)
}

func (t *Twin) handleDeleteComment(w http.ResponseWriter, r *http.Request, baseID, tableIdOrName, recordID, commentID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	tbl, err := t.requireTableLocked(r.Context(), baseID, tableIdOrName)
	if err != nil {
		writeLookupError(w, err)
		return
	}
	deleted, err := t.repo.Delete(r.Context(), "comment", commentKey(baseID, tbl.ID, recordID, commentID))
	if err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}
	if !deleted {
		writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Comment %q not found", commentID))
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"deleted": true,
		"id":      commentID,
	})
}

// --- Webhooks Handlers ---

func (t *Twin) routeWebhooks(w http.ResponseWriter, r *http.Request, baseID string, rest []string) {
	switch {
	case len(rest) == 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListWebhooks(w, r, baseID)
		case http.MethodPost:
			t.handleCreateWebhook(w, r, baseID)
		default:
			writeAirtableError(w, http.StatusMethodNotAllowed, "INVALID_REQUEST_UNKNOWN", "Method not allowed")
		}

	case len(rest) == 1:
		webhookID := rest[0]
		switch r.Method {
		case http.MethodDelete:
			t.handleDeleteWebhook(w, r, baseID, webhookID)
		default:
			writeAirtableError(w, http.StatusMethodNotAllowed, "INVALID_REQUEST_UNKNOWN", "Method not allowed")
		}

	case len(rest) == 2 && rest[1] == "payloads":
		webhookID := rest[0]
		if r.Method == http.MethodGet {
			t.handleListWebhookPayloads(w, r, baseID, webhookID)
			return
		}
		writeAirtableError(w, http.StatusMethodNotAllowed, "INVALID_REQUEST_UNKNOWN", "Method not allowed")

	case len(rest) == 2 && rest[1] == "refresh":
		webhookID := rest[0]
		if r.Method == http.MethodPost {
			t.handleRefreshWebhook(w, r, baseID, webhookID)
			return
		}
		writeAirtableError(w, http.StatusMethodNotAllowed, "INVALID_REQUEST_UNKNOWN", "Method not allowed")

	default:
		writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", "Webhook endpoint not found")
	}
}

func (t *Twin) handleListWebhooks(w http.ResponseWriter, r *http.Request, baseID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, err := t.getBaseLocked(r.Context(), baseID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Base %q not found", baseID))
			return
		}
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	hooks, err := t.listWebhooksLocked(r.Context(), baseID)
	if err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}
	out := make([]Webhook, 0, len(hooks))
	for _, h := range hooks {
		out = append(out, h.Webhook)
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"webhooks": out,
	})
}

func (t *Twin) handleCreateWebhook(w http.ResponseWriter, r *http.Request, baseID string) {
	var body struct {
		NotificationURL string         `json:"notificationUrl"`
		Specification   map[string]any `json:"specification"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeAirtableError(w, http.StatusBadRequest, "INVALID_REQUEST_BODY", "Could not parse request body")
		return
	}
	if body.Specification == nil {
		writeAirtableError(w, http.StatusUnprocessableEntity, "INVALID_REQUEST_BODY", "Webhook specification is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if _, err := t.getBaseLocked(r.Context(), baseID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Base %q not found", baseID))
			return
		}
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	whID := newAirtableID("ach")
	macSecret := randomBase64Secret(32)
	expTime := time.Now().UTC().Add(7 * 24 * time.Hour).Format("2006-01-02T15:04:05.000Z")

	sw := storedWebhook{
		BaseID:          baseID,
		MACSecretBase64: macSecret,
		Webhook: Webhook{
			ID:                      whID,
			AreNotificationsEnabled: true,
			CursorForNextPayload:    1,
			IsHookEnabled:           true,
			NotificationURL:         strings.TrimSpace(body.NotificationURL),
			Specification:           body.Specification,
			ExpirationTime:          expTime,
		},
	}

	if err := t.repo.Put(r.Context(), "webhook", webhookKey(baseID, whID), sw); err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"id":              whID,
		"macSecretBase64": macSecret,
		"expirationTime":  expTime,
	})
}

func (t *Twin) handleListWebhookPayloads(w http.ResponseWriter, r *http.Request, baseID, webhookID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var sw storedWebhook
	if err := t.repo.Get(r.Context(), "webhook", webhookKey(baseID, webhookID), &sw); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Webhook %q not found", webhookID))
			return
		}
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	cursor := saasutil.IntQuery(r, "cursor", 1, 0)
	if cursor < 1 {
		cursor = 1
	}
	limit := saasutil.IntQuery(r, "limit", 50, 50)
	if limit <= 0 {
		limit = 50
	}

	recs, err := t.repo.List(r.Context(), "webhook_payload")
	if err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}
	matched := make([]WebhookPayload, 0)
	for _, rec := range recs {
		var sp storedWebhookPayload
		if err := json.Unmarshal(rec.Payload, &sp); err == nil {
			if sp.BaseID == baseID && sp.WebhookID == webhookID && sp.Payload.BaseTransactionNumber >= cursor {
				matched = append(matched, sp.Payload)
			}
		}
	}
	sort.Slice(matched, func(i, j int) bool {
		return matched[i].BaseTransactionNumber < matched[j].BaseTransactionNumber
	})

	mightHaveMore := false
	if len(matched) > limit {
		matched = matched[:limit]
		mightHaveMore = true
	}

	nextCursor := cursor
	if len(matched) > 0 {
		nextCursor = matched[len(matched)-1].BaseTransactionNumber + 1
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"payloads":      matched,
		"cursor":        nextCursor,
		"mightHaveMore": mightHaveMore,
	})
}

func (t *Twin) handleRefreshWebhook(w http.ResponseWriter, r *http.Request, baseID, webhookID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var sw storedWebhook
	if err := t.repo.Get(r.Context(), "webhook", webhookKey(baseID, webhookID), &sw); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Webhook %q not found", webhookID))
			return
		}
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}
	expTime := time.Now().UTC().Add(7 * 24 * time.Hour).Format("2006-01-02T15:04:05.000Z")
	sw.Webhook.ExpirationTime = expTime
	if err := t.repo.Put(r.Context(), "webhook", webhookKey(baseID, webhookID), sw); err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"expirationTime": expTime,
	})
}

func (t *Twin) handleDeleteWebhook(w http.ResponseWriter, r *http.Request, baseID, webhookID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	deleted, err := t.repo.Delete(r.Context(), "webhook", webhookKey(baseID, webhookID))
	if err != nil {
		writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}
	if !deleted {
		writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Webhook %q not found", webhookID))
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{})
}

func (t *Twin) emitWebhookChangeLocked(ctx context.Context, baseID, tableID string, cred saasutil.Credential, tableChange map[string]any) {
	hooks, err := t.listWebhooksLocked(ctx, baseID)
	if err != nil || len(hooks) == 0 {
		return
	}
	now := airtableNow()
	userID := cred.Owner
	if userID == "" {
		userID = DefaultUserID
	}
	userEmail := cred.Email
	if userEmail == "" {
		userEmail = DefaultUserEmail
	}

	for _, sw := range hooks {
		if !sw.Webhook.IsHookEnabled {
			continue
		}
		if !webhookMatchesTable(sw.Webhook.Specification, tableID) {
			continue
		}

		txNum := sw.Webhook.CursorForNextPayload
		if txNum < 1 {
			txNum = 1
		}
		payload := WebhookPayload{
			Timestamp:             now,
			BaseTransactionNumber: txNum,
			ActionMetadata: map[string]any{
				"source": "publicApi",
				"sourceMetadata": map[string]any{
					"user": map[string]any{
						"id":    userID,
						"email": userEmail,
					},
				},
			},
			PayloadFormat: "v0",
			ChangedTablesByID: map[string]any{
				tableID: tableChange,
			},
		}

		pKey := fmt.Sprintf("%s/%s/%012d", baseID, sw.Webhook.ID, txNum)
		_ = t.repo.Put(ctx, "webhook_payload", pKey, storedWebhookPayload{
			BaseID:    baseID,
			WebhookID: sw.Webhook.ID,
			Payload:   payload,
		})

		sw.Webhook.CursorForNextPayload = txNum + 1
		sw.Webhook.LastSuccessfulNotificationTime = now
		_ = t.repo.Put(ctx, "webhook", webhookKey(baseID, sw.Webhook.ID), sw)

		if sw.Webhook.AreNotificationsEnabled && sw.Webhook.NotificationURL != "" {
			pingBody, _ := json.Marshal(map[string]any{
				"base":      map[string]any{"id": baseID},
				"webhook":   map[string]any{"id": sw.Webhook.ID},
				"timestamp": now,
			})
			sig := computeAirtableMAC(sw.MACSecretBase64, pingBody)
			t.webhooks.DispatchAsync(
				sw.Webhook.ID,
				"tableData",
				sw.Webhook.NotificationURL,
				pingBody,
				map[string]string{
					"X-Airtable-Content-MAC": sig,
				},
			)
		}
	}
}

func webhookMatchesTable(spec map[string]any, tableID string) bool {
	if spec == nil {
		return true
	}
	opts, ok := spec["options"].(map[string]any)
	if !ok {
		return true
	}
	filters, ok := opts["filters"].(map[string]any)
	if !ok {
		return true
	}
	if scope, ok := filters["recordChangeScope"].(string); ok && scope != "" && scope != tableID {
		return false
	}
	return true
}

func computeAirtableMAC(macSecretBase64 string, body []byte) string {
	key, err := base64.StdEncoding.DecodeString(macSecretBase64)
	if err != nil || len(key) == 0 {
		key = []byte(macSecretBase64)
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(body)
	return "hmac-sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// --- Storage Lookup & Helpers ---

type errLookupNotFound struct {
	msg string
}

func (e errLookupNotFound) Error() string { return e.msg }

func writeLookupError(w http.ResponseWriter, err error) {
	var nf errLookupNotFound
	if errors.As(err, &nf) {
		writeAirtableError(w, http.StatusNotFound, "NOT_FOUND", nf.msg)
		return
	}
	writeAirtableError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
}

func (t *Twin) getBaseLocked(ctx context.Context, baseID string) (Base, error) {
	var b Base
	err := t.repo.Get(ctx, "base", baseID, &b)
	return b, err
}

func (t *Twin) listTablesLocked(ctx context.Context, baseID string) ([]Table, error) {
	recs, err := t.repo.List(ctx, "table")
	if err != nil {
		return nil, err
	}
	stored := make([]storedTable, 0)
	for _, rec := range recs {
		var st storedTable
		if err := json.Unmarshal(rec.Payload, &st); err == nil && st.BaseID == baseID {
			stored = append(stored, st)
		}
	}
	sort.Slice(stored, func(i, j int) bool { return stored[i].Seq < stored[j].Seq })
	out := make([]Table, 0, len(stored))
	for _, st := range stored {
		out = append(out, st.Table)
	}
	return out, nil
}

func (t *Twin) resolveTableLocked(ctx context.Context, baseID, tableIdOrName string) (Table, bool, error) {
	var st storedTable
	if err := t.repo.Get(ctx, "table", tableKey(baseID, tableIdOrName), &st); err == nil {
		return st.Table, true, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return Table{}, false, err
	}

	tables, err := t.listTablesLocked(ctx, baseID)
	if err != nil {
		return Table{}, false, err
	}
	for _, tbl := range tables {
		if tbl.ID == tableIdOrName || tbl.Name == tableIdOrName {
			return tbl, true, nil
		}
	}
	return Table{}, false, nil
}

func (t *Twin) requireTableLocked(ctx context.Context, baseID, tableIdOrName string) (Table, error) {
	if _, err := t.getBaseLocked(ctx, baseID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return Table{}, errLookupNotFound{msg: fmt.Sprintf("Base %q not found", baseID)}
		}
		return Table{}, err
	}
	tbl, ok, err := t.resolveTableLocked(ctx, baseID, tableIdOrName)
	if err != nil {
		return Table{}, err
	}
	if !ok {
		return Table{}, errLookupNotFound{msg: fmt.Sprintf("Table %q not found in base %q", tableIdOrName, baseID)}
	}
	return tbl, nil
}

func (t *Twin) listRecordsLocked(ctx context.Context, baseID, tableID string) ([]storedRecord, error) {
	recs, err := t.repo.List(ctx, "record")
	if err != nil {
		return nil, err
	}
	out := make([]storedRecord, 0)
	for _, rec := range recs {
		var sr storedRecord
		if err := json.Unmarshal(rec.Payload, &sr); err == nil {
			if sr.BaseID == baseID && sr.TableID == tableID {
				out = append(out, sr)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return out, nil
}

func (t *Twin) listWebhooksLocked(ctx context.Context, baseID string) ([]storedWebhook, error) {
	recs, err := t.repo.List(ctx, "webhook")
	if err != nil {
		return nil, err
	}
	out := make([]storedWebhook, 0)
	for _, rec := range recs {
		var sw storedWebhook
		if err := json.Unmarshal(rec.Payload, &sw); err == nil && sw.BaseID == baseID {
			out = append(out, sw)
		}
	}
	return out, nil
}

func normalizeTable(tbl Table) Table {
	if tbl.ID == "" {
		tbl.ID = newAirtableID("tbl")
	}
	if len(tbl.Fields) == 0 {
		tbl.Fields = []Field{
			{
				ID:   newAirtableID("fld"),
				Name: "Name",
				Type: "singleLineText",
			},
		}
	} else {
		fields := make([]Field, len(tbl.Fields))
		for i, f := range tbl.Fields {
			if f.ID == "" {
				f.ID = newAirtableID("fld")
			}
			if f.Type == "" {
				f.Type = "singleLineText"
			}
			fields[i] = f
		}
		tbl.Fields = fields
	}
	if tbl.PrimaryFieldID == "" {
		tbl.PrimaryFieldID = tbl.Fields[0].ID
	}
	if len(tbl.Views) == 0 {
		tbl.Views = []View{
			{
				ID:   newAirtableID("viw"),
				Name: "Grid view",
				Type: "grid",
			},
		}
	} else {
		views := make([]View, len(tbl.Views))
		for i, v := range tbl.Views {
			if v.ID == "" {
				v.ID = newAirtableID("viw")
			}
			if v.Type == "" {
				v.Type = "grid"
			}
			views[i] = v
		}
		tbl.Views = views
	}
	return tbl
}

func applyFieldUpdate(rec *Record, incoming map[string]any, destructive bool) {
	if destructive {
		next := make(map[string]any, len(incoming))
		for k, v := range incoming {
			if v != nil {
				next[k] = v
			}
		}
		rec.Fields = next
		return
	}
	if rec.Fields == nil {
		rec.Fields = make(map[string]any)
	}
	for k, v := range incoming {
		if v == nil {
			delete(rec.Fields, k)
		} else {
			rec.Fields[k] = v
		}
	}
}

func matchesMergeFields(existing, incoming map[string]any, mergeFields []string) bool {
	for _, field := range mergeFields {
		ev, eok := existing[field]
		iv, iok := incoming[field]
		if !eok || !iok {
			return false
		}
		if !reflect.DeepEqual(ev, iv) && compareValues(ev, iv) != 0 {
			return false
		}
	}
	return true
}

func projectRecord(rec Record, tbl Table, selectedFields []string, returnByFieldID bool) Record {
	outFields := make(map[string]any)
	if len(selectedFields) > 0 {
		wanted := make(map[string]bool, len(selectedFields))
		for _, sf := range selectedFields {
			wanted[sf] = true
			// Also allow selecting by field ID.
			for _, f := range tbl.Fields {
				if f.ID == sf {
					wanted[f.Name] = true
				}
			}
		}
		for k, v := range rec.Fields {
			if wanted[k] {
				outFields[k] = v
			}
		}
	} else {
		for k, v := range rec.Fields {
			outFields[k] = v
		}
	}

	if returnByFieldID {
		outFields = mapFieldsToIDs(outFields, tbl)
	}
	return Record{
		ID:          rec.ID,
		CreatedTime: rec.CreatedTime,
		Fields:      outFields,
	}
}

func mapFieldsToIDs(fields map[string]any, tbl Table) map[string]any {
	nameToID := make(map[string]string, len(tbl.Fields))
	for _, f := range tbl.Fields {
		nameToID[f.Name] = f.ID
	}
	out := make(map[string]any, len(fields))
	for k, v := range fields {
		if id, ok := nameToID[k]; ok {
			out[id] = v
		} else {
			out[k] = v
		}
	}
	return out
}

func cloneFields(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		if v != nil {
			out[k] = v
		}
	}
	return out
}

func writeAirtableError(w http.ResponseWriter, status int, errType, message string) {
	saasutil.WriteJSON(w, status, map[string]any{
		"error": map[string]any{
			"type":    errType,
			"message": message,
		},
	})
}

func splitPathSegments(u *url.URL) []string {
	escaped := strings.Trim(u.EscapedPath(), "/")
	if escaped == "" {
		return nil
	}
	rawParts := strings.Split(escaped, "/")
	parts := make([]string, 0, len(rawParts))
	for _, p := range rawParts {
		if dec, err := url.PathUnescape(p); err == nil {
			parts = append(parts, dec)
		} else {
			parts = append(parts, p)
		}
	}
	return parts
}

func encodeOffset(n int) string {
	return "itrSim/" + strconv.Itoa(n)
}

func decodeOffset(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	raw = strings.TrimPrefix(raw, "itrSim/")
	if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
		return n
	}
	return 0
}

func newAirtableID(prefix string) string {
	return saasutil.RandomID(prefix, 7)
}

func randomBase64Secret(nBytes int) string {
	buf := make([]byte, nBytes)
	_, _ = rand.Read(buf)
	return base64.StdEncoding.EncodeToString(buf)
}

func airtableNow() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
}

func tableKey(baseID, tableID string) string {
	return baseID + "/" + tableID
}

func recordKey(baseID, tableID, recordID string) string {
	return baseID + "/" + tableID + "/" + recordID
}

func commentKey(baseID, tableID, recordID, commentID string) string {
	return baseID + "/" + tableID + "/" + recordID + "/" + commentID
}

func webhookKey(baseID, webhookID string) string {
	return baseID + "/" + webhookID
}

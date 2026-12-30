package dropbox

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

var _ core.SaaSTwin = (*Twin)(nil)

// Twin implements the Dropbox SaaS twin across dropbox.<tld>,
// api.dropboxapi.<tld>, and content.dropboxapi.<tld>.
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
			ID:     "default-dropbox-access-token",
			Kind:   saasutil.AuthKindBearer,
			Token:  DefaultBearerToken,
			Owner:  "Simverse User",
			Email:  "user@acme.simverse",
			Scopes: strings.Fields(defaultDropboxScopes),
		},
		{
			ID:           "default-dropbox-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        "Simverse Dropbox App",
			Email:        "user@acme.simverse",
			Scopes:       strings.Fields(defaultDropboxScopes),
		},
	}
}

// New creates a new Dropbox SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	if strings.TrimSpace(tld) == "" {
		tld = "simverse"
	}
	repo := st.NewRepository("dropbox")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the unique twin identifier.
func (t *Twin) Name() string { return "dropbox" }

// Hostnames returns all Dropbox hostnames routed to this twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"dropbox." + t.tld,
		"api.dropboxapi." + t.tld,
		"content.dropboxapi." + t.tld,
	}
}

// Handler returns the HTTP handler for Dropbox API v2 RPC, content, and OAuth2 endpoints.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset clears all persisted state for this twin. Built-in default credentials and account
// defaults remain immediately usable after reset.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// Seed populates credentials, account settings, folders, files, shared links, and webhooks.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	if data == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed dropbox auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedFolder struct {
		ID   string `json:"id"`
		Path string `json:"path"`
	}
	type seedFile struct {
		ID             string `json:"id"`
		Path           string `json:"path"`
		Content        string `json:"content"`
		ContentBase64  string `json:"content_base64"`
		Rev            string `json:"rev"`
		ClientModified string `json:"client_modified"`
		ServerModified string `json:"server_modified"`
	}
	type seedSharedLink struct {
		Path       string `json:"path"`
		URL        string `json:"url"`
		Visibility string `json:"visibility"`
	}
	type seedWebhook struct {
		ID        string   `json:"id"`
		URL       string   `json:"url"`
		Secret    string   `json:"secret"`
		AppSecret string   `json:"app_secret"`
		Events    []string `json:"events"`
		Active    *bool    `json:"active"`
	}
	var seed struct {
		Account         *FullAccount     `json:"account"`
		SpaceAllocation int64            `json:"space_allocation"`
		Folders         []seedFolder     `json:"folders"`
		Files           []seedFile       `json:"files"`
		SharedLinks     []seedSharedLink `json:"shared_links"`
		Webhooks        []seedWebhook    `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode dropbox seed: %w", err)
	}

	if seed.Account != nil {
		acct := t.mergeAccountDefaults(*seed.Account)
		if err := t.repo.Put(ctx, recordKindAccount, "current", acct); err != nil {
			return err
		}
	}

	if seed.SpaceAllocation > 0 {
		meta := t.loadMeta(ctx)
		meta.SpaceAllocation = seed.SpaceAllocation
		if err := t.saveMeta(ctx, meta); err != nil {
			return err
		}
	}

	now := store.NowUTC()

	for _, f := range seed.Folders {
		display, lower, ok := normalizePath(f.Path)
		if !ok {
			return fmt.Errorf("seed dropbox folder: invalid path %q", f.Path)
		}
		if err := t.ensureParentsLocked(ctx, display); err != nil {
			return err
		}
		seq := t.nextSeqLocked(ctx)
		id := strings.TrimSpace(f.ID)
		if id == "" {
			id = "id:" + saasutil.RandomID("", 11)
		}
		entry := storedEntry{
			Entry: Entry{
				Tag:         "folder",
				ID:          id,
				Name:        path.Base(display),
				PathLower:   lower,
				PathDisplay: display,
			},
			Seq: seq,
		}
		if err := t.repo.Put(ctx, recordKindEntry, lower, entry); err != nil {
			return err
		}
	}

	for _, f := range seed.Files {
		display, lower, ok := normalizePath(f.Path)
		if !ok {
			return fmt.Errorf("seed dropbox file: invalid path %q", f.Path)
		}
		if err := t.ensureParentsLocked(ctx, display); err != nil {
			return err
		}
		var content []byte
		if f.ContentBase64 != "" {
			decoded, err := base64.StdEncoding.DecodeString(f.ContentBase64)
			if err != nil {
				return fmt.Errorf("seed dropbox file %q content_base64: %w", f.Path, err)
			}
			content = decoded
		} else {
			content = []byte(f.Content)
		}
		seq := t.nextSeqLocked(ctx)
		id := strings.TrimSpace(f.ID)
		if id == "" {
			id = "id:" + saasutil.RandomID("", 11)
		}
		rev := strings.TrimSpace(f.Rev)
		if rev == "" {
			rev = saasutil.RandomID("01", 8)
		}
		cm := f.ClientModified
		if cm == "" {
			cm = now
		}
		sm := f.ServerModified
		if sm == "" {
			sm = now
		}
		entry := storedEntry{
			Entry: Entry{
				Tag:            "file",
				ID:             id,
				Name:           path.Base(display),
				PathLower:      lower,
				PathDisplay:    display,
				ClientModified: cm,
				ServerModified: sm,
				Rev:            rev,
				Size:           int64(len(content)),
				IsDownloadable: boolPtr(true),
				ContentHash:    computeContentHash(content),
			},
			Seq: seq,
		}
		if err := t.repo.Put(ctx, recordKindEntry, lower, entry); err != nil {
			return err
		}
		if err := t.repo.Put(ctx, recordKindBlob, id, fileBlob{ID: id, Data: content}); err != nil {
			return err
		}
	}

	for _, sl := range seed.SharedLinks {
		entry, found, err := t.resolveEntryLocked(ctx, sl.Path)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("seed dropbox shared_link: path %q not found", sl.Path)
		}
		vis := strings.TrimSpace(sl.Visibility)
		if vis == "" {
			vis = "public"
		}
		linkURL := strings.TrimSpace(sl.URL)
		if linkURL == "" {
			linkURL = t.buildSharedLinkURL(entry.Entry)
		}
		meta := buildSharedLinkMetadata(entry.Entry, linkURL, vis, true)
		if err := t.repo.Put(ctx, recordKindSharedLink, meta.URL, meta); err != nil {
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
		secret := strings.TrimSpace(wh.Secret)
		if secret == "" {
			secret = strings.TrimSpace(wh.AppSecret)
		}
		if secret == "" {
			secret = DefaultOAuthClientSecret
		}
		active := true
		if wh.Active != nil {
			active = *wh.Active
		}
		events := wh.Events
		if len(events) == 0 {
			events = []string{"*"}
		}
		cfg := WebhookConfig{
			ID:     id,
			URL:    strings.TrimSpace(wh.URL),
			Secret: secret,
			Events: events,
			Active: active,
		}
		if err := t.repo.Put(ctx, recordKindWebhook, cfg.ID, cfg); err != nil {
			return err
		}
	}

	return nil
}

// ListWebhookDeliveries returns all recorded outbound webhook deliveries for auditing and tests.
func (t *Twin) ListWebhookDeliveries(ctx context.Context) ([]saasutil.WebhookDelivery, error) {
	return t.webhooks.ListDeliveries(ctx)
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	cleanPath := r.URL.Path
	if cleanPath != "/" {
		cleanPath = strings.TrimRight(cleanPath, "/")
	}

	// Unauthenticated health/root endpoints.
	if (cleanPath == "/" || cleanPath == "/health") && r.Method == http.MethodGet {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"service": "dropbox",
		})
		return
	}

	// OAuth 2.0 token endpoint (uses client_id/client_secret or refresh_token, not Bearer).
	if cleanPath == "/oauth2/token" {
		t.handleOAuth2Token(w, r)
		return
	}

	// All /2/* RPC and content endpoints strictly require Bearer authentication.
	if strings.HasPrefix(cleanPath, "/2/") {
		tok, _, ok := t.authenticate(r)
		if !ok {
			writeInvalidAccessToken(w)
			return
		}

		switch cleanPath {
		case "/2/auth/token/revoke":
			if !requirePOST(w, r) {
				return
			}
			t.handleAuthTokenRevoke(w, r, tok)
			return

		case "/2/users/get_current_account":
			if !requirePOST(w, r) {
				return
			}
			t.handleGetCurrentAccount(w, r)
			return

		case "/2/users/get_space_usage":
			if !requirePOST(w, r) {
				return
			}
			t.handleGetSpaceUsage(w, r)
			return

		case "/2/files/create_folder_v2":
			if !requirePOST(w, r) {
				return
			}
			t.handleCreateFolderV2(w, r)
			return

		case "/2/files/list_folder":
			if !requirePOST(w, r) {
				return
			}
			t.handleListFolder(w, r)
			return

		case "/2/files/list_folder/continue":
			if !requirePOST(w, r) {
				return
			}
			t.handleListFolderContinue(w, r)
			return

		case "/2/files/get_metadata":
			if !requirePOST(w, r) {
				return
			}
			t.handleGetMetadata(w, r)
			return

		case "/2/files/move_v2":
			if !requirePOST(w, r) {
				return
			}
			t.handleMoveV2(w, r)
			return

		case "/2/files/copy_v2":
			if !requirePOST(w, r) {
				return
			}
			t.handleCopyV2(w, r)
			return

		case "/2/files/delete_v2":
			if !requirePOST(w, r) {
				return
			}
			t.handleDeleteV2(w, r)
			return

		case "/2/files/search_v2":
			if !requirePOST(w, r) {
				return
			}
			t.handleSearchV2(w, r)
			return

		case "/2/files/search/continue_v2":
			if !requirePOST(w, r) {
				return
			}
			t.handleSearchContinueV2(w, r)
			return

		case "/2/files/upload":
			if !requirePOST(w, r) {
				return
			}
			t.handleUpload(w, r)
			return

		case "/2/files/download":
			if r.Method != http.MethodPost && r.Method != http.MethodGet {
				writeBadRequest(w, "download endpoint requires POST or GET")
				return
			}
			t.handleDownload(w, r)
			return

		case "/2/sharing/create_shared_link_with_settings":
			if !requirePOST(w, r) {
				return
			}
			t.handleCreateSharedLink(w, r)
			return

		case "/2/sharing/list_shared_links":
			if !requirePOST(w, r) {
				return
			}
			t.handleListSharedLinks(w, r)
			return

		case "/2/sharing/revoke_shared_link":
			if !requirePOST(w, r) {
				return
			}
			t.handleRevokeSharedLink(w, r)
			return
		}
	}

	saasutil.WriteJSON(w, http.StatusNotFound, dropboxErrorEnvelope{
		ErrorSummary: "endpoint_not_found/",
		Error:        TaggedValue{Tag: "endpoint_not_found"},
	})
}

func requirePOST(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		saasutil.WriteJSON(w, http.StatusMethodNotAllowed, dropboxErrorEnvelope{
			ErrorSummary: "method_not_allowed/",
			Error:        TaggedValue{Tag: "method_not_allowed"},
		})
		return false
	}
	return true
}

func (t *Twin) authenticate(r *http.Request) (string, saasutil.Credential, bool) {
	tok, ok := saasutil.ExtractBearer(r)
	if !ok {
		return "", saasutil.Credential{}, false
	}
	cred, valid := t.auth.ValidateToken(r.Context(), tok, saasutil.AuthKindBearer, saasutil.AuthKindOAuthAccess)
	if !valid {
		return "", saasutil.Credential{}, false
	}
	return tok, cred, true
}

func writeInvalidAccessToken(w http.ResponseWriter) {
	saasutil.WriteJSON(w, http.StatusUnauthorized, dropboxErrorEnvelope{
		ErrorSummary: "invalid_access_token/",
		Error:        TaggedValue{Tag: "invalid_access_token"},
	})
}

func writeBadRequest(w http.ResponseWriter, msg string) {
	saasutil.WriteJSON(w, http.StatusBadRequest, dropboxErrorEnvelope{
		ErrorSummary: msg,
		Error: map[string]any{
			".tag":    "invalid_request",
			"message": msg,
		},
	})
}

func writeDropboxConflict(w http.ResponseWriter, summary string, errObj any) {
	saasutil.WriteJSON(w, http.StatusConflict, dropboxErrorEnvelope{
		ErrorSummary: summary,
		Error:        errObj,
	})
}

func writePathLookupError(w http.ResponseWriter, field, tag string) {
	writeDropboxConflict(w, field+"/"+tag+"/", map[string]any{
		".tag": field,
		field:  TaggedValue{Tag: tag},
	})
}

func writePathConflictError(w http.ResponseWriter, field, conflictTag string) {
	writeDropboxConflict(w, field+"/conflict/"+conflictTag+"/", map[string]any{
		".tag": field,
		field: map[string]any{
			".tag":     "conflict",
			"conflict": TaggedValue{Tag: conflictTag},
		},
	})
}

func writeUploadPathConflictError(w http.ResponseWriter, conflictTag string) {
	writeDropboxConflict(w, "path/conflict/"+conflictTag+"/", map[string]any{
		".tag": "path",
		"path": map[string]any{
			"reason": map[string]any{
				".tag":     "conflict",
				"conflict": TaggedValue{Tag: conflictTag},
			},
			"upload_session_id": "",
		},
	})
}

func decodeOptionalJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return err
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	return json.Unmarshal(body, dst)
}

func decodeAPIArg(r *http.Request, dst any) error {
	raw := strings.TrimSpace(r.Header.Get("Dropbox-API-Arg"))
	if raw == "" {
		raw = strings.TrimSpace(r.URL.Query().Get("arg"))
	}
	if raw == "" {
		return errors.New("missing Dropbox-API-Arg header")
	}
	if err := json.Unmarshal([]byte(raw), dst); err != nil {
		return fmt.Errorf("invalid Dropbox-API-Arg JSON: %w", err)
	}
	return nil
}

// --- OAuth 2.0 & Auth Endpoints ---

func (t *Twin) handleOAuth2Token(w http.ResponseWriter, r *http.Request) {
	acct := t.loadAccount(r.Context())
	t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
		TokenPrefix:   "sl.",
		RefreshPrefix: "dbr_",
		DefaultScope:  defaultDropboxScopes,
		ExpiresIn:     14400,
		AllowedGrants: []string{"authorization_code", "refresh_token", "client_credentials"},
		ExtraFields: func(req map[string]any, access, refresh string) map[string]any {
			return map[string]any{
				"uid":        strconv.Itoa(defaultUserUID),
				"account_id": acct.AccountID,
			}
		},
	})
}

func (t *Twin) handleAuthTokenRevoke(w http.ResponseWriter, r *http.Request, token string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, err := t.auth.RevokeByToken(r.Context(), token); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("null"))
}

// --- Users RPC Endpoints ---

func (t *Twin) defaultAccount() FullAccount {
	return FullAccount{
		AccountID: defaultAccountID,
		Name: AccountName{
			GivenName:       "Simverse",
			Surname:         "User",
			FamiliarName:    "Simverse",
			DisplayName:     "Simverse User",
			AbbreviatedName: "SU",
		},
		Email:         "user@acme." + t.tld,
		EmailVerified: true,
		Disabled:      false,
		Country:       "US",
		Locale:        "en",
		ReferralLink:  "https://dropbox." + t.tld + "/referrals/simverse",
		IsPaired:      false,
		AccountType:   TaggedValue{Tag: "business"},
		RootInfo: RootInfo{
			Tag:             "user",
			RootNamespaceID: "1000000001",
			HomeNamespaceID: "1000000001",
		},
	}
}

func (t *Twin) mergeAccountDefaults(in FullAccount) FullAccount {
	def := t.defaultAccount()
	if in.AccountID == "" {
		in.AccountID = def.AccountID
	}
	if in.Name.GivenName == "" {
		in.Name.GivenName = def.Name.GivenName
	}
	if in.Name.Surname == "" {
		in.Name.Surname = def.Name.Surname
	}
	if in.Name.FamiliarName == "" {
		in.Name.FamiliarName = in.Name.GivenName
	}
	if in.Name.DisplayName == "" {
		in.Name.DisplayName = strings.TrimSpace(in.Name.GivenName + " " + in.Name.Surname)
	}
	if in.Name.AbbreviatedName == "" {
		in.Name.AbbreviatedName = def.Name.AbbreviatedName
	}
	if in.Email == "" {
		in.Email = def.Email
	}
	if in.Country == "" {
		in.Country = def.Country
	}
	if in.Locale == "" {
		in.Locale = def.Locale
	}
	if in.ReferralLink == "" {
		in.ReferralLink = def.ReferralLink
	}
	if in.AccountType.Tag == "" {
		in.AccountType = def.AccountType
	}
	if in.RootInfo.Tag == "" {
		in.RootInfo = def.RootInfo
	}
	return in
}

func (t *Twin) loadAccount(ctx context.Context) FullAccount {
	var acct FullAccount
	if err := t.repo.Get(ctx, recordKindAccount, "current", &acct); err == nil {
		return t.mergeAccountDefaults(acct)
	}
	return t.defaultAccount()
}

func (t *Twin) handleGetCurrentAccount(w http.ResponseWriter, r *http.Request) {
	acct := t.loadAccount(r.Context())
	saasutil.WriteJSON(w, http.StatusOK, acct)
}

func (t *Twin) handleGetSpaceUsage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	entries, err := t.listAllEntries(ctx)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}
	var used int64
	for _, e := range entries {
		if e.Tag == "file" {
			used += e.Size
		}
	}
	meta := t.loadMeta(ctx)
	allocated := meta.SpaceAllocation
	if allocated <= 0 {
		allocated = defaultSpaceAllocation
	}
	saasutil.WriteJSON(w, http.StatusOK, SpaceUsage{
		Used: used,
		Allocation: SpaceAllocation{
			Tag:       "individual",
			Allocated: allocated,
		},
	})
}

// --- Files RPC Endpoints ---

func (t *Twin) handleCreateFolderV2(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path       string `json:"path"`
		Autorename bool   `json:"autorename"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeBadRequest(w, "malformed JSON request body")
		return
	}
	display, lower, ok := normalizePath(req.Path)
	if !ok {
		writePathLookupError(w, "path", "malformed_path")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if conflict, err := t.checkAncestorsNotFileLocked(ctx, display); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	} else if conflict {
		writePathConflictError(w, "path", "file")
		return
	}

	existing, found, err := t.getEntryByLowerLocked(ctx, lower)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}
	if found {
		if !req.Autorename {
			writePathConflictError(w, "path", existing.Tag)
			return
		}
		display, lower = autorenamePath(display, true, func(candidate string) bool {
			_, ex, _ := t.getEntryByLowerLocked(ctx, candidate)
			return ex
		})
	}

	if err := t.ensureParentsLocked(ctx, display); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}

	seq := t.nextSeqLocked(ctx)
	entry := storedEntry{
		Entry: Entry{
			Tag:         "folder",
			ID:          "id:" + saasutil.RandomID("", 11),
			Name:        path.Base(display),
			PathLower:   lower,
			PathDisplay: display,
		},
		Seq: seq,
	}
	if err := t.repo.Put(ctx, recordKindEntry, lower, entry); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}

	t.dispatchFileMutationWebhookLocked(ctx, "folder.created")
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"metadata": entry.Entry,
	})
}

func (t *Twin) handleListFolder(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path      string `json:"path"`
		Recursive bool   `json:"recursive"`
		Limit     int    `json:"limit"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeBadRequest(w, "malformed JSON request body")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	var targetLower string
	isRoot := false
	rawPath := strings.TrimSpace(req.Path)
	if strings.HasPrefix(rawPath, "id:") {
		entry, found, err := t.resolveEntryLocked(ctx, rawPath)
		if err != nil {
			saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
			return
		}
		if !found {
			writePathLookupError(w, "path", "not_found")
			return
		}
		if entry.Tag != "folder" {
			writePathLookupError(w, "path", "not_folder")
			return
		}
		targetLower = entry.PathLower
	} else {
		_, lower, root, ok := normalizeFolderListPath(rawPath)
		if !ok {
			writePathLookupError(w, "path", "malformed_path")
			return
		}
		isRoot = root
		targetLower = lower
		if !isRoot {
			entry, found, err := t.getEntryByLowerLocked(ctx, targetLower)
			if err != nil {
				saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
				return
			}
			if !found {
				writePathLookupError(w, "path", "not_found")
				return
			}
			if entry.Tag != "folder" {
				writePathLookupError(w, "path", "not_folder")
				return
			}
		}
	}

	allEntries, err := t.listAllEntries(ctx)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}

	matched := filterFolderEntries(allEntries, targetLower, req.Recursive)
	limit := req.Limit
	if limit <= 0 || limit > 2000 {
		limit = 2000
	}

	page, hasMore := saasutil.PaginateSlice(matched, 0, limit)
	cursorID := "AAH" + saasutil.RandomID("", 18)
	meta := t.loadMeta(ctx)

	cur := listCursor{
		Cursor:    cursorID,
		PathLower: targetLower,
		Recursive: req.Recursive,
		Limit:     limit,
		Offset:    len(page),
		LastSeq:   meta.Seq,
	}
	if hasMore {
		cur.Items = matched
	}
	if err := t.repo.Put(ctx, recordKindCursor, cursorID, cur); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"entries":  page,
		"cursor":   cursorID,
		"has_more": hasMore,
	})
}

func (t *Twin) handleListFolderContinue(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Cursor string `json:"cursor"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeBadRequest(w, "malformed JSON request body")
		return
	}
	req.Cursor = strings.TrimSpace(req.Cursor)
	if req.Cursor == "" {
		writeDropboxConflict(w, "reset/", TaggedValue{Tag: "reset"})
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	var cur listCursor
	if err := t.repo.Get(ctx, recordKindCursor, req.Cursor, &cur); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeDropboxConflict(w, "reset/", TaggedValue{Tag: "reset"})
			return
		}
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}

	newCursorID := "AAH" + saasutil.RandomID("", 18)
	limit := cur.Limit
	if limit <= 0 {
		limit = 2000
	}

	// Case 1: Cursor still has remaining paginated snapshot items.
	if len(cur.Items) > 0 && cur.Offset < len(cur.Items) {
		page, hasMore := saasutil.PaginateSlice(cur.Items, cur.Offset, limit)
		nextCur := listCursor{
			Cursor:    newCursorID,
			PathLower: cur.PathLower,
			Recursive: cur.Recursive,
			Limit:     limit,
			Offset:    cur.Offset + len(page),
			LastSeq:   cur.LastSeq,
		}
		if hasMore {
			nextCur.Items = cur.Items
		}
		if err := t.repo.Put(ctx, recordKindCursor, newCursorID, nextCur); err != nil {
			saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"entries":  page,
			"cursor":   newCursorID,
			"has_more": hasMore,
		})
		return
	}

	// Case 2: Incremental delta check for entries created/modified after cur.LastSeq.
	allEntries, err := t.listAllEntries(ctx)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}
	inScope := filterFolderEntries(allEntries, cur.PathLower, cur.Recursive)
	delta := make([]Entry, 0)
	for _, e := range inScope {
		if e.Seq > cur.LastSeq {
			delta = append(delta, e)
		}
	}
	page, hasMore := saasutil.PaginateSlice(delta, 0, limit)
	meta := t.loadMeta(ctx)
	nextCur := listCursor{
		Cursor:    newCursorID,
		PathLower: cur.PathLower,
		Recursive: cur.Recursive,
		Limit:     limit,
		Offset:    len(page),
		LastSeq:   meta.Seq,
	}
	if hasMore {
		nextCur.Items = delta
	}
	if err := t.repo.Put(ctx, recordKindCursor, newCursorID, nextCur); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"entries":  page,
		"cursor":   newCursorID,
		"has_more": hasMore,
	})
}

func (t *Twin) handleGetMetadata(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeBadRequest(w, "malformed JSON request body")
		return
	}
	rawPath := strings.TrimSpace(req.Path)
	if rawPath == "" {
		writePathLookupError(w, "path", "malformed_path")
		return
	}
	if !strings.HasPrefix(rawPath, "id:") {
		if _, _, ok := normalizePath(rawPath); !ok {
			writePathLookupError(w, "path", "malformed_path")
			return
		}
	}

	entry, found, err := t.resolveEntryLocked(r.Context(), rawPath)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}
	if !found {
		writePathLookupError(w, "path", "not_found")
		return
	}

	saasutil.WriteJSON(w, http.StatusOK, entry.Entry)
}

func (t *Twin) handleMoveV2(w http.ResponseWriter, r *http.Request) {
	var req struct {
		FromPath   string `json:"from_path"`
		ToPath     string `json:"to_path"`
		Autorename bool   `json:"autorename"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeBadRequest(w, "malformed JSON request body")
		return
	}
	toDisplay, toLower, ok := normalizePath(req.ToPath)
	if !ok {
		writePathLookupError(w, "to", "malformed_path")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	src, found, err := t.resolveEntryLocked(ctx, req.FromPath)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}
	if !found {
		writePathLookupError(w, "from_lookup", "not_found")
		return
	}

	// Prevent moving a folder into itself or one of its own descendants.
	if src.Tag == "folder" && (toLower == src.PathLower || strings.HasPrefix(toLower, src.PathLower+"/")) {
		writeDropboxConflict(w, "cant_move_folder_into_itself/", TaggedValue{Tag: "cant_move_folder_into_itself"})
		return
	}

	if conflict, err := t.checkAncestorsNotFileLocked(ctx, toDisplay); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	} else if conflict {
		writePathConflictError(w, "to", "file")
		return
	}

	if existing, exFound, err := t.getEntryByLowerLocked(ctx, toLower); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	} else if exFound && toLower != src.PathLower {
		if !req.Autorename {
			writePathConflictError(w, "to", existing.Tag)
			return
		}
		toDisplay, toLower = autorenamePath(toDisplay, src.Tag == "folder", func(candidate string) bool {
			_, ex, _ := t.getEntryByLowerLocked(ctx, candidate)
			return ex
		})
	}

	if err := t.ensureParentsLocked(ctx, toDisplay); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}

	oldDisplay := src.PathDisplay
	oldLower := src.PathLower
	allEntries, err := t.listAllStoredEntries(ctx)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}

	// Delete old key and save moved entry.
	if _, err := t.repo.Delete(ctx, recordKindEntry, oldLower); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}
	src.Name = path.Base(toDisplay)
	src.PathDisplay = toDisplay
	src.PathLower = toLower
	src.Seq = t.nextSeqLocked(ctx)
	if src.Tag == "file" {
		src.ServerModified = store.NowUTC()
	}
	if err := t.repo.Put(ctx, recordKindEntry, toLower, src); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}
	t.updateSharedLinksForMovedEntryLocked(ctx, src.Entry)

	// If moving a folder, recursively relocate all descendants.
	if src.Tag == "folder" {
		prefixLower := oldLower + "/"
		for _, child := range allEntries {
			if !strings.HasPrefix(child.PathLower, prefixLower) {
				continue
			}
			relDisplay := child.PathDisplay[len(oldDisplay):]
			newChildDisplay := toDisplay + relDisplay
			newChildLower := strings.ToLower(newChildDisplay)
			if _, err := t.repo.Delete(ctx, recordKindEntry, child.PathLower); err != nil {
				saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
				return
			}
			child.PathDisplay = newChildDisplay
			child.PathLower = newChildLower
			child.Name = path.Base(newChildDisplay)
			child.Seq = t.nextSeqLocked(ctx)
			if err := t.repo.Put(ctx, recordKindEntry, newChildLower, child); err != nil {
				saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
				return
			}
			t.updateSharedLinksForMovedEntryLocked(ctx, child.Entry)
		}
	}

	t.dispatchFileMutationWebhookLocked(ctx, "file.moved")
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"metadata": src.Entry,
	})
}

func (t *Twin) handleCopyV2(w http.ResponseWriter, r *http.Request) {
	var req struct {
		FromPath   string `json:"from_path"`
		ToPath     string `json:"to_path"`
		Autorename bool   `json:"autorename"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeBadRequest(w, "malformed JSON request body")
		return
	}
	toDisplay, toLower, ok := normalizePath(req.ToPath)
	if !ok {
		writePathLookupError(w, "to", "malformed_path")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	src, found, err := t.resolveEntryLocked(ctx, req.FromPath)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}
	if !found {
		writePathLookupError(w, "from_lookup", "not_found")
		return
	}

	if src.Tag == "folder" && strings.HasPrefix(toLower, src.PathLower+"/") {
		writePathConflictError(w, "to", "folder")
		return
	}

	if conflict, err := t.checkAncestorsNotFileLocked(ctx, toDisplay); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	} else if conflict {
		writePathConflictError(w, "to", "file")
		return
	}

	if existing, exFound, err := t.getEntryByLowerLocked(ctx, toLower); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	} else if exFound {
		if !req.Autorename {
			writePathConflictError(w, "to", existing.Tag)
			return
		}
		toDisplay, toLower = autorenamePath(toDisplay, src.Tag == "folder", func(candidate string) bool {
			_, ex, _ := t.getEntryByLowerLocked(ctx, candidate)
			return ex
		})
	}

	if err := t.ensureParentsLocked(ctx, toDisplay); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}

	now := store.NowUTC()
	copied := src
	copied.ID = "id:" + saasutil.RandomID("", 11)
	copied.Name = path.Base(toDisplay)
	copied.PathDisplay = toDisplay
	copied.PathLower = toLower
	copied.Seq = t.nextSeqLocked(ctx)
	if copied.Tag == "file" {
		copied.Rev = saasutil.RandomID("01", 8)
		copied.ServerModified = now
		if err := t.copyBlobLocked(ctx, src.ID, copied.ID); err != nil {
			saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
			return
		}
	}
	if err := t.repo.Put(ctx, recordKindEntry, toLower, copied); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}

	if src.Tag == "folder" {
		allEntries, err := t.listAllStoredEntries(ctx)
		if err != nil {
			saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
			return
		}
		prefixLower := src.PathLower + "/"
		for _, child := range allEntries {
			if !strings.HasPrefix(child.PathLower, prefixLower) {
				continue
			}
			relDisplay := child.PathDisplay[len(src.PathDisplay):]
			newChildDisplay := toDisplay + relDisplay
			newChildLower := strings.ToLower(newChildDisplay)
			childCopy := child
			childCopy.ID = "id:" + saasutil.RandomID("", 11)
			childCopy.PathDisplay = newChildDisplay
			childCopy.PathLower = newChildLower
			childCopy.Name = path.Base(newChildDisplay)
			childCopy.Seq = t.nextSeqLocked(ctx)
			if childCopy.Tag == "file" {
				childCopy.Rev = saasutil.RandomID("01", 8)
				childCopy.ServerModified = now
				if err := t.copyBlobLocked(ctx, child.ID, childCopy.ID); err != nil {
					saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
					return
				}
			}
			if err := t.repo.Put(ctx, recordKindEntry, newChildLower, childCopy); err != nil {
				saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
				return
			}
		}
	}

	t.dispatchFileMutationWebhookLocked(ctx, "file.copied")
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"metadata": copied.Entry,
	})
}

func (t *Twin) handleDeleteV2(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeBadRequest(w, "malformed JSON request body")
		return
	}
	rawPath := strings.TrimSpace(req.Path)
	if rawPath == "" {
		writePathLookupError(w, "path_lookup", "malformed_path")
		return
	}
	if !strings.HasPrefix(rawPath, "id:") {
		if _, _, ok := normalizePath(rawPath); !ok {
			writePathLookupError(w, "path_lookup", "malformed_path")
			return
		}
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	target, found, err := t.resolveEntryLocked(ctx, rawPath)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}
	if !found {
		writePathLookupError(w, "path_lookup", "not_found")
		return
	}

	if _, err := t.repo.Delete(ctx, recordKindEntry, target.PathLower); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}
	if target.Tag == "file" {
		_, _ = t.repo.Delete(ctx, recordKindBlob, target.ID)
	}

	if target.Tag == "folder" {
		allEntries, err := t.listAllStoredEntries(ctx)
		if err == nil {
			prefixLower := target.PathLower + "/"
			for _, child := range allEntries {
				if strings.HasPrefix(child.PathLower, prefixLower) {
					_, _ = t.repo.Delete(ctx, recordKindEntry, child.PathLower)
					if child.Tag == "file" {
						_, _ = t.repo.Delete(ctx, recordKindBlob, child.ID)
					}
				}
			}
		}
	}

	t.dispatchFileMutationWebhookLocked(ctx, "file.deleted")
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"metadata": target.Entry,
	})
}

func (t *Twin) handleSearchV2(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Query   string `json:"query"`
		Options struct {
			Path           string       `json:"path"`
			MaxResults     int          `json:"max_results"`
			FileStatus     TaggedString `json:"file_status"`
			FilenameOnly   bool         `json:"filename_only"`
			FileExtensions []string     `json:"file_extensions"`
		} `json:"options"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeBadRequest(w, "malformed JSON request body")
		return
	}
	query := strings.ToLower(strings.TrimSpace(req.Query))
	if query == "" {
		writeBadRequest(w, "query is required")
		return
	}

	var scopeLower string
	if strings.TrimSpace(req.Options.Path) != "" {
		_, lower, isRoot, ok := normalizeFolderListPath(req.Options.Path)
		if !ok {
			writePathLookupError(w, "path", "malformed_path")
			return
		}
		if !isRoot {
			scopeLower = lower
		}
	}

	extSet := make(map[string]bool, len(req.Options.FileExtensions))
	for _, ext := range req.Options.FileExtensions {
		ext = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(ext), "."))
		if ext != "" {
			extSet[ext] = true
		}
	}

	ctx := r.Context()
	entries, err := t.listAllEntries(ctx)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}

	matches := make([]SearchMatch, 0)
	for _, e := range entries {
		if scopeLower != "" {
			if e.PathLower != scopeLower && !strings.HasPrefix(e.PathLower, scopeLower+"/") {
				continue
			}
		}
		if len(extSet) > 0 {
			if e.Tag != "file" {
				continue
			}
			ext := strings.ToLower(strings.TrimPrefix(path.Ext(e.Name), "."))
			if !extSet[ext] {
				continue
			}
		}

		matched := strings.Contains(strings.ToLower(e.Name), query)
		if !matched && !req.Options.FilenameOnly {
			if strings.Contains(e.PathLower, query) {
				matched = true
			} else if e.Tag == "file" {
				var blob fileBlob
				if err := t.repo.Get(ctx, recordKindBlob, e.ID, &blob); err == nil {
					if strings.Contains(strings.ToLower(string(blob.Data)), query) {
						matched = true
					}
				}
			}
		}
		if matched {
			matches = append(matches, SearchMatch{
				Metadata: SearchMatchMetadata{
					Tag:      "metadata",
					Metadata: e,
				},
			})
		}
	}

	limit := req.Options.MaxResults
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	page, hasMore := saasutil.PaginateSlice(matches, 0, limit)
	resp := map[string]any{
		"matches":  page,
		"has_more": hasMore,
	}
	if hasMore {
		curID := "AAS" + saasutil.RandomID("", 16)
		cur := searchCursor{
			Cursor:  curID,
			Matches: matches,
			Offset:  len(page),
			Limit:   limit,
		}
		t.mu.Lock()
		_ = t.repo.Put(ctx, recordKindCursor, curID, cur)
		t.mu.Unlock()
		resp["cursor"] = curID
	}

	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) handleSearchContinueV2(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Cursor string `json:"cursor"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeBadRequest(w, "malformed JSON request body")
		return
	}
	req.Cursor = strings.TrimSpace(req.Cursor)
	if req.Cursor == "" {
		writeDropboxConflict(w, "invalid_arg/", TaggedValue{Tag: "invalid_arg"})
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	var cur searchCursor
	if err := t.repo.Get(ctx, recordKindCursor, req.Cursor, &cur); err != nil {
		writeDropboxConflict(w, "invalid_arg/", TaggedValue{Tag: "invalid_arg"})
		return
	}

	page, hasMore := saasutil.PaginateSlice(cur.Matches, cur.Offset, cur.Limit)
	resp := map[string]any{
		"matches":  page,
		"has_more": hasMore,
	}
	if hasMore {
		nextID := "AAS" + saasutil.RandomID("", 16)
		nextCur := searchCursor{
			Cursor:  nextID,
			Matches: cur.Matches,
			Offset:  cur.Offset + len(page),
			Limit:   cur.Limit,
		}
		_ = t.repo.Put(ctx, recordKindCursor, nextID, nextCur)
		resp["cursor"] = nextID
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

// --- Files Content Endpoints ---

func (t *Twin) handleUpload(w http.ResponseWriter, r *http.Request) {
	var arg struct {
		Path           string    `json:"path"`
		Mode           WriteMode `json:"mode"`
		Autorename     bool      `json:"autorename"`
		ClientModified string    `json:"client_modified"`
		Mute           bool      `json:"mute"`
		StrictConflict bool      `json:"strict_conflict"`
	}
	if err := decodeAPIArg(r, &arg); err != nil {
		writeBadRequest(w, err.Error())
		return
	}

	display, lower, ok := normalizePath(arg.Path)
	if !ok {
		writeDropboxConflict(w, "path/malformed_path/", map[string]any{
			".tag": "path",
			"path": map[string]any{
				"reason":            TaggedValue{Tag: "malformed_path"},
				"upload_session_id": "",
			},
		})
		return
	}

	modeTag := strings.ToLower(strings.TrimSpace(arg.Mode.Tag))
	if modeTag == "" {
		modeTag = "add"
	}

	var bodyBytes []byte
	if r.Body != nil {
		var err error
		bodyBytes, err = io.ReadAll(io.LimitReader(r.Body, 50<<20))
		if err != nil {
			writeBadRequest(w, "failed to read upload body")
			return
		}
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if conflict, err := t.checkAncestorsNotFileLocked(ctx, display); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	} else if conflict {
		writeUploadPathConflictError(w, "file")
		return
	}

	existing, found, err := t.getEntryByLowerLocked(ctx, lower)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}

	var fileID string
	if found {
		if existing.Tag == "folder" {
			if arg.Autorename && modeTag != "overwrite" {
				display, lower = autorenamePath(display, false, func(candidate string) bool {
					_, ex, _ := t.getEntryByLowerLocked(ctx, candidate)
					return ex
				})
			} else {
				writeUploadPathConflictError(w, "folder")
				return
			}
		} else {
			switch modeTag {
			case "overwrite":
				fileID = existing.ID
			case "update":
				if arg.Mode.Update != "" && arg.Mode.Update == existing.Rev {
					fileID = existing.ID
				} else if arg.Autorename {
					display, lower = autorenamePath(display, false, func(candidate string) bool {
						_, ex, _ := t.getEntryByLowerLocked(ctx, candidate)
						return ex
					})
				} else {
					writeUploadPathConflictError(w, "file")
					return
				}
			default: // "add"
				if arg.Autorename {
					display, lower = autorenamePath(display, false, func(candidate string) bool {
						_, ex, _ := t.getEntryByLowerLocked(ctx, candidate)
						return ex
					})
				} else {
					writeUploadPathConflictError(w, "file")
					return
				}
			}
		}
	}

	if err := t.ensureParentsLocked(ctx, display); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}

	if fileID == "" {
		fileID = "id:" + saasutil.RandomID("", 11)
	}
	now := store.NowUTC()
	clientMod := strings.TrimSpace(arg.ClientModified)
	if clientMod == "" {
		clientMod = now
	}
	seq := t.nextSeqLocked(ctx)
	entry := storedEntry{
		Entry: Entry{
			Tag:            "file",
			ID:             fileID,
			Name:           path.Base(display),
			PathLower:      lower,
			PathDisplay:    display,
			ClientModified: clientMod,
			ServerModified: now,
			Rev:            saasutil.RandomID("01", 8),
			Size:           int64(len(bodyBytes)),
			IsDownloadable: boolPtr(true),
			ContentHash:    computeContentHash(bodyBytes),
		},
		Seq: seq,
	}

	if err := t.repo.Put(ctx, recordKindEntry, lower, entry); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}
	if err := t.repo.Put(ctx, recordKindBlob, fileID, fileBlob{ID: fileID, Data: bodyBytes}); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}

	t.dispatchFileMutationWebhookLocked(ctx, "file.uploaded")
	saasutil.WriteJSON(w, http.StatusOK, entry.Entry)
}

func (t *Twin) handleDownload(w http.ResponseWriter, r *http.Request) {
	var arg struct {
		Path string `json:"path"`
	}
	if err := decodeAPIArg(r, &arg); err != nil {
		writeBadRequest(w, err.Error())
		return
	}
	rawPath := strings.TrimSpace(arg.Path)
	if rawPath == "" {
		writePathLookupError(w, "path", "malformed_path")
		return
	}
	if !strings.HasPrefix(rawPath, "id:") {
		if _, _, ok := normalizePath(rawPath); !ok {
			writePathLookupError(w, "path", "malformed_path")
			return
		}
	}

	ctx := r.Context()
	entry, found, err := t.resolveEntryLocked(ctx, rawPath)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}
	if !found {
		writePathLookupError(w, "path", "not_found")
		return
	}
	if entry.Tag != "file" {
		writePathLookupError(w, "path", "not_file")
		return
	}

	var blob fileBlob
	if err := t.repo.Get(ctx, recordKindBlob, entry.ID, &blob); err != nil && !errors.Is(err, store.ErrNotFound) {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}

	metaJSON, err := json.Marshal(entry.Entry)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}

	w.Header().Set("Dropbox-API-Result", asciiEscapeJSON(metaJSON))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(blob.Data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(blob.Data)
}

// --- Sharing RPC Endpoints ---

func (t *Twin) handleCreateSharedLink(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path     string `json:"path"`
		Settings struct {
			RequestedVisibility TaggedString `json:"requested_visibility"`
			Audience            TaggedString `json:"audience"`
			Access              TaggedString `json:"access"`
			AllowDownload       *bool        `json:"allow_download"`
		} `json:"settings"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeBadRequest(w, "malformed JSON request body")
		return
	}
	rawPath := strings.TrimSpace(req.Path)
	if rawPath == "" {
		writePathLookupError(w, "path", "malformed_path")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	entry, found, err := t.resolveEntryLocked(ctx, rawPath)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}
	if !found {
		writePathLookupError(w, "path", "not_found")
		return
	}

	existingLinks, err := t.listAllSharedLinks(ctx)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}
	for _, sl := range existingLinks {
		if sl.ID == entry.ID || sl.PathLower == entry.PathLower {
			writeDropboxConflict(w, "shared_link_already_exists/", map[string]any{
				".tag": "shared_link_already_exists",
				"shared_link_already_exists": map[string]any{
					".tag":     "metadata",
					"metadata": sl,
				},
			})
			return
		}
	}

	vis := string(req.Settings.RequestedVisibility)
	if vis == "" {
		vis = string(req.Settings.Audience)
	}
	if vis == "" {
		vis = "public"
	}
	allowDownload := true
	if req.Settings.AllowDownload != nil {
		allowDownload = *req.Settings.AllowDownload
	}

	linkURL := t.buildSharedLinkURL(entry.Entry)
	link := buildSharedLinkMetadata(entry.Entry, linkURL, vis, allowDownload)
	if err := t.repo.Put(ctx, recordKindSharedLink, link.URL, link); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}

	saasutil.WriteJSON(w, http.StatusOK, link)
}

func (t *Twin) handleListSharedLinks(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path       string `json:"path"`
		DirectOnly bool   `json:"direct_only"`
		Cursor     string `json:"cursor"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeBadRequest(w, "malformed JSON request body")
		return
	}

	ctx := r.Context()
	links, err := t.listAllSharedLinks(ctx)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}

	filterPath := strings.TrimSpace(req.Path)
	out := make([]SharedLinkMetadata, 0, len(links))
	if filterPath == "" {
		out = append(out, links...)
	} else {
		var filterLower, filterID string
		if strings.HasPrefix(filterPath, "id:") {
			filterID = filterPath
			if e, found, _ := t.resolveEntryLocked(ctx, filterPath); found {
				filterLower = e.PathLower
			}
		} else {
			_, lower, ok := normalizePath(filterPath)
			if !ok {
				writePathLookupError(w, "path", "malformed_path")
				return
			}
			filterLower = lower
			if e, found, _ := t.getEntryByLowerLocked(ctx, lower); found {
				filterID = e.ID
			}
		}
		for _, l := range links {
			if (filterLower != "" && l.PathLower == filterLower) || (filterID != "" && l.ID == filterID) {
				out = append(out, l)
			}
		}
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"links":    out,
		"has_more": false,
	})
}

func (t *Twin) handleRevokeSharedLink(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL string `json:"url"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeBadRequest(w, "malformed JSON request body")
		return
	}
	req.URL = strings.TrimSpace(req.URL)
	if req.URL == "" {
		writeDropboxConflict(w, "shared_link_not_found/", TaggedValue{Tag: "shared_link_not_found"})
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	deleted, err := t.repo.Delete(ctx, recordKindSharedLink, req.URL)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}
	if !deleted {
		writeDropboxConflict(w, "shared_link_not_found/", TaggedValue{Tag: "shared_link_not_found"})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("null"))
}

// --- Internal Helpers ---

func (t *Twin) loadMeta(ctx context.Context) twinMeta {
	var m twinMeta
	if err := t.repo.Get(ctx, recordKindMeta, "state", &m); err != nil {
		return twinMeta{}
	}
	return m
}

func (t *Twin) saveMeta(ctx context.Context, m twinMeta) error {
	return t.repo.Put(ctx, recordKindMeta, "state", m)
}

func (t *Twin) nextSeqLocked(ctx context.Context) int64 {
	m := t.loadMeta(ctx)
	m.Seq++
	_ = t.saveMeta(ctx, m)
	return m.Seq
}

func (t *Twin) getEntryByLowerLocked(ctx context.Context, lower string) (storedEntry, bool, error) {
	var e storedEntry
	err := t.repo.Get(ctx, recordKindEntry, lower, &e)
	if errors.Is(err, store.ErrNotFound) {
		return storedEntry{}, false, nil
	}
	if err != nil {
		return storedEntry{}, false, err
	}
	e.Entry.Seq = e.Seq
	return e, true, nil
}

func (t *Twin) resolveEntryLocked(ctx context.Context, pathOrID string) (storedEntry, bool, error) {
	raw := strings.TrimSpace(pathOrID)
	if raw == "" {
		return storedEntry{}, false, nil
	}
	if strings.HasPrefix(raw, "id:") {
		entries, err := t.listAllStoredEntries(ctx)
		if err != nil {
			return storedEntry{}, false, err
		}
		for _, e := range entries {
			if e.ID == raw {
				e.Entry.Seq = e.Seq
				return e, true, nil
			}
		}
		return storedEntry{}, false, nil
	}
	_, lower, ok := normalizePath(raw)
	if !ok {
		return storedEntry{}, false, nil
	}
	return t.getEntryByLowerLocked(ctx, lower)
}

func (t *Twin) listAllStoredEntries(ctx context.Context) ([]storedEntry, error) {
	recs, err := t.repo.List(ctx, recordKindEntry)
	if err != nil {
		return nil, err
	}
	out := make([]storedEntry, 0, len(recs))
	for _, rec := range recs {
		var e storedEntry
		if err := json.Unmarshal(rec.Payload, &e); err == nil {
			e.Entry.Seq = e.Seq
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].PathLower < out[j].PathLower
	})
	return out, nil
}

func (t *Twin) listAllEntries(ctx context.Context) ([]Entry, error) {
	stored, err := t.listAllStoredEntries(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(stored))
	for _, s := range stored {
		e := s.Entry
		e.Seq = s.Seq
		out = append(out, e)
	}
	return out, nil
}

func (t *Twin) listAllSharedLinks(ctx context.Context) ([]SharedLinkMetadata, error) {
	recs, err := t.repo.List(ctx, recordKindSharedLink)
	if err != nil {
		return nil, err
	}
	out := make([]SharedLinkMetadata, 0, len(recs))
	for _, rec := range recs {
		var sl SharedLinkMetadata
		if err := json.Unmarshal(rec.Payload, &sl); err == nil {
			out = append(out, sl)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].PathLower < out[j].PathLower
	})
	return out, nil
}

func (t *Twin) checkAncestorsNotFileLocked(ctx context.Context, displayPath string) (bool, error) {
	cur := parentPath(displayPath)
	for cur != "" {
		e, found, err := t.getEntryByLowerLocked(ctx, strings.ToLower(cur))
		if err != nil {
			return false, err
		}
		if found && e.Tag == "file" {
			return true, nil
		}
		cur = parentPath(cur)
	}
	return false, nil
}

func (t *Twin) ensureParentsLocked(ctx context.Context, displayPath string) error {
	var missing []string
	cur := parentPath(displayPath)
	for cur != "" {
		lower := strings.ToLower(cur)
		_, found, err := t.getEntryByLowerLocked(ctx, lower)
		if err != nil {
			return err
		}
		if !found {
			missing = append(missing, cur)
		}
		cur = parentPath(cur)
	}
	// Create ancestors top-down.
	for i := len(missing) - 1; i >= 0; i-- {
		p := missing[i]
		lower := strings.ToLower(p)
		seq := t.nextSeqLocked(ctx)
		folder := storedEntry{
			Entry: Entry{
				Tag:         "folder",
				ID:          "id:" + saasutil.RandomID("", 11),
				Name:        path.Base(p),
				PathLower:   lower,
				PathDisplay: p,
			},
			Seq: seq,
		}
		if err := t.repo.Put(ctx, recordKindEntry, lower, folder); err != nil {
			return err
		}
	}
	return nil
}

func (t *Twin) copyBlobLocked(ctx context.Context, srcID, dstID string) error {
	var blob fileBlob
	err := t.repo.Get(ctx, recordKindBlob, srcID, &blob)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	cp := make([]byte, len(blob.Data))
	copy(cp, blob.Data)
	return t.repo.Put(ctx, recordKindBlob, dstID, fileBlob{ID: dstID, Data: cp})
}

func (t *Twin) updateSharedLinksForMovedEntryLocked(ctx context.Context, entry Entry) {
	links, err := t.listAllSharedLinks(ctx)
	if err != nil {
		return
	}
	for _, sl := range links {
		if sl.ID == entry.ID {
			sl.Name = entry.Name
			sl.PathLower = entry.PathLower
			if entry.Tag == "file" {
				sl.ServerModified = entry.ServerModified
				sl.Rev = entry.Rev
				sl.Size = entry.Size
			}
			_ = t.repo.Put(ctx, recordKindSharedLink, sl.URL, sl)
		}
	}
}

func (t *Twin) buildSharedLinkURL(e Entry) string {
	kindSeg := "fi"
	if e.Tag == "folder" {
		kindSeg = "fo"
	}
	key := saasutil.RandomID("", 10)
	return fmt.Sprintf("https://dropbox.%s/scl/%s/%s/%s?dl=0", t.tld, kindSeg, key, url.PathEscape(e.Name))
}

func buildSharedLinkMetadata(e Entry, linkURL, visibility string, allowDownload bool) SharedLinkMetadata {
	sl := SharedLinkMetadata{
		Tag:       e.Tag,
		URL:       linkURL,
		ID:        e.ID,
		Name:      e.Name,
		PathLower: e.PathLower,
		LinkPermissions: LinkPermissions{
			ResolvedVisibility:  TaggedValue{Tag: visibility},
			RequestedVisibility: TaggedValue{Tag: visibility},
			CanRevoke:           true,
			AllowDownload:       allowDownload,
		},
	}
	if e.Tag == "file" {
		sl.ClientModified = e.ClientModified
		sl.ServerModified = e.ServerModified
		sl.Rev = e.Rev
		sl.Size = e.Size
	}
	return sl
}

func filterFolderEntries(all []Entry, targetLower string, recursive bool) []Entry {
	out := make([]Entry, 0)
	for _, e := range all {
		if targetLower == "" {
			if recursive {
				out = append(out, e)
			} else if parentPath(e.PathLower) == "" {
				out = append(out, e)
			}
			continue
		}
		if !strings.HasPrefix(e.PathLower, targetLower+"/") {
			continue
		}
		if recursive {
			out = append(out, e)
		} else if parentPath(e.PathLower) == targetLower {
			out = append(out, e)
		}
	}
	return out
}

func (t *Twin) dispatchFileMutationWebhookLocked(ctx context.Context, event string) {
	recs, err := t.repo.List(ctx, recordKindWebhook)
	if err != nil || len(recs) == 0 {
		return
	}
	acct := t.loadAccount(ctx)
	payload, err := json.Marshal(map[string]any{
		"list_folder": map[string]any{
			"accounts": []string{acct.AccountID},
		},
		"delta": map[string]any{
			"users": []int{defaultUserUID},
		},
	})
	if err != nil {
		return
	}
	for _, rec := range recs {
		var wh WebhookConfig
		if err := json.Unmarshal(rec.Payload, &wh); err != nil {
			continue
		}
		if !wh.Active || strings.TrimSpace(wh.URL) == "" {
			continue
		}
		if !webhookMatchesEvent(wh.Events, event) {
			continue
		}
		secret := wh.Secret
		if secret == "" {
			secret = DefaultOAuthClientSecret
		}
		sig := saasutil.HMACSHA256Hex(secret, payload)
		t.webhooks.DispatchAsync(wh.ID, event, wh.URL, payload, map[string]string{
			"X-Dropbox-Signature": sig,
		})
	}
}

func webhookMatchesEvent(subscribed []string, event string) bool {
	if len(subscribed) == 0 {
		return true
	}
	for _, s := range subscribed {
		s = strings.TrimSpace(s)
		if s == "*" || s == event || s == "file_change" || s == "list_folder" {
			return true
		}
	}
	return false
}

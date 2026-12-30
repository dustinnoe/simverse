package dropbox

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func newTestTwin(t *testing.T) *Twin {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://:memory:")
	if err != nil {
		t.Fatalf("open memory store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return New("simverse", st)
}

func doRPC(t *testing.T, h http.Handler, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if raw, ok := body.(string); ok {
			buf.WriteString(raw)
		} else {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatalf("encode body: %v", err)
			}
		}
	}
	req := httptest.NewRequest(http.MethodPost, "https://api.dropboxapi.simverse"+path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func doUpload(t *testing.T, h http.Handler, token string, arg any, content []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "https://content.dropboxapi.simverse/2/files/upload", bytes.NewReader(content))
	req.Header.Set("Content-Type", "application/octet-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if arg != nil {
		if raw, ok := arg.(string); ok {
			req.Header.Set("Dropbox-API-Arg", raw)
		} else {
			b, err := json.Marshal(arg)
			if err != nil {
				t.Fatalf("marshal Dropbox-API-Arg: %v", err)
			}
			req.Header.Set("Dropbox-API-Arg", string(b))
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func doDownload(t *testing.T, h http.Handler, token string, arg any) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "https://content.dropboxapi.simverse/2/files/download", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if arg != nil {
		if raw, ok := arg.(string); ok {
			req.Header.Set("Dropbox-API-Arg", raw)
		} else {
			b, err := json.Marshal(arg)
			if err != nil {
				t.Fatalf("marshal Dropbox-API-Arg: %v", err)
			}
			req.Header.Set("Dropbox-API-Arg", string(b))
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON (status %d): %v; body=%s", rec.Code, err, rec.Body.String())
	}
	return out
}

func assertInvalidAccessToken(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401, got %d; body=%s", rec.Code, rec.Body.String())
	}
	body := decodeMap(t, rec)
	if body["error_summary"] != "invalid_access_token/" {
		t.Fatalf("expected error_summary invalid_access_token/, got %v", body["error_summary"])
	}
	errObj, ok := body["error"].(map[string]any)
	if !ok || errObj[".tag"] != "invalid_access_token" {
		t.Fatalf("expected error .tag=invalid_access_token, got %v", body["error"])
	}
}

func TestIdentityAndHealth(t *testing.T) {
	twin := newTestTwin(t)
	if twin.Name() != "dropbox" {
		t.Fatalf("expected name dropbox, got %q", twin.Name())
	}
	hosts := twin.Hostnames()
	wantHosts := []string{"dropbox.simverse", "api.dropboxapi.simverse", "content.dropboxapi.simverse"}
	if len(hosts) != len(wantHosts) {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}
	for i, w := range wantHosts {
		if hosts[i] != w {
			t.Fatalf("hostname[%d]: got %q, want %q", i, hosts[i], w)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "https://dropbox.simverse/health", nil)
	rec := httptest.NewRecorder()
	twin.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /health, got %d", rec.Code)
	}
}

func TestAuthenticationAndOAuth2AndRevoke(t *testing.T) {
	twin := newTestTwin(t)
	h := twin.Handler()

	// 1. Missing Authorization header -> 401
	rec := doRPC(t, h, "/2/users/get_current_account", "", nil)
	assertInvalidAccessToken(t, rec)

	// 2. Wrong auth scheme (Basic instead of Bearer) -> 401
	req := httptest.NewRequest(http.MethodPost, "https://api.dropboxapi.simverse/2/users/get_current_account", nil)
	req.SetBasicAuth(DefaultOAuthClientID, DefaultOAuthClientSecret)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assertInvalidAccessToken(t, rec)

	// 3. Wrong auth scheme (Token) -> 401
	req = httptest.NewRequest(http.MethodPost, "https://api.dropboxapi.simverse/2/users/get_current_account", nil)
	req.Header.Set("Authorization", "Token "+DefaultBearerToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assertInvalidAccessToken(t, rec)

	// 4. Unknown Bearer token -> 401
	rec = doRPC(t, h, "/2/users/get_current_account", "sl.unknown_token", nil)
	assertInvalidAccessToken(t, rec)

	// 5. Valid built-in default Bearer token -> 200
	rec = doRPC(t, h, "/2/users/get_current_account", DefaultBearerToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default token, got %d: %s", rec.Code, rec.Body.String())
	}
	acct := decodeMap(t, rec)
	if acct["account_id"] != defaultAccountID {
		t.Fatalf("unexpected account_id: %v", acct["account_id"])
	}

	// 6. OAuth2 token exchange with invalid client -> 401
	form := url.Values{
		"grant_type": {"authorization_code"},
		"code":       {"auth_code_123"},
	}
	req = httptest.NewRequest(http.MethodPost, "https://api.dropboxapi.simverse/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("bad-client", "bad-secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad oauth client, got %d: %s", rec.Code, rec.Body.String())
	}

	// 7. OAuth2 authorization_code exchange with HTTP Basic -> 200
	req = httptest.NewRequest(http.MethodPost, "https://api.dropboxapi.simverse/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(DefaultOAuthClientID, DefaultOAuthClientSecret)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for oauth authorization_code, got %d: %s", rec.Code, rec.Body.String())
	}
	tokResp := decodeMap(t, rec)
	accessTok, _ := tokResp["access_token"].(string)
	refreshTok, _ := tokResp["refresh_token"].(string)
	if !strings.HasPrefix(accessTok, "sl.") || refreshTok == "" {
		t.Fatalf("unexpected oauth tokens: %+v", tokResp)
	}
	if tokResp["account_id"] != defaultAccountID {
		t.Fatalf("expected account_id in oauth token response, got %v", tokResp["account_id"])
	}

	// Minted token works on protected RPC endpoint.
	rec = doRPC(t, h, "/2/users/get_space_usage", accessTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with minted token, got %d: %s", rec.Code, rec.Body.String())
	}

	// 8. OAuth2 refresh_token exchange -> 200
	refForm := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshTok},
	}
	req = httptest.NewRequest(http.MethodPost, "https://api.dropboxapi.simverse/oauth2/token", strings.NewReader(refForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for refresh_token grant, got %d: %s", rec.Code, rec.Body.String())
	}
	refResp := decodeMap(t, rec)
	refreshedAccess, _ := refResp["access_token"].(string)
	if refreshedAccess == "" || refreshedAccess == accessTok {
		t.Fatalf("expected fresh access token, got %q", refreshedAccess)
	}

	// 9. OAuth2 client_credentials with form client_id/client_secret -> 200
	ccForm := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {DefaultOAuthClientSecret},
	}
	req = httptest.NewRequest(http.MethodPost, "https://api.dropboxapi.simverse/oauth2/token", strings.NewReader(ccForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for client_credentials grant, got %d: %s", rec.Code, rec.Body.String())
	}

	// 10. Revoke minted access token via POST /2/auth/token/revoke -> 200 null, then 401
	rec = doRPC(t, h, "/2/auth/token/revoke", accessTok, nil)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "null" {
		t.Fatalf("expected 200 null on token revoke, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doRPC(t, h, "/2/users/get_current_account", accessTok, nil)
	assertInvalidAccessToken(t, rec)

	// Refreshed token still works.
	rec = doRPC(t, h, "/2/users/get_current_account", refreshedAccess, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected refreshed token to remain valid, got %d", rec.Code)
	}

	// 11. Seeded custom credential works.
	if err := twin.Seed(context.Background(), map[string]any{
		"tokens": []map[string]any{
			{"id": "custom-tok", "token": "sl.custom_seeded_token", "owner": "secops"},
		},
	}); err != nil {
		t.Fatalf("seed custom token: %v", err)
	}
	rec = doRPC(t, h, "/2/users/get_current_account", "sl.custom_seeded_token", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded custom token, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestFilesUploadDownloadAndSpaceUsage(t *testing.T) {
	twin := newTestTwin(t)
	h := twin.Handler()
	tok := DefaultBearerToken

	payload := []byte("Confidential Q4 Incident Report\nLine 2: Rotate credentials.\n")

	// Upload a file (implicitly creates parent folder /Reports)
	rec := doUpload(t, h, tok, map[string]any{
		"path":       "/Reports/Q4-Report.txt",
		"mode":       "add",
		"autorename": false,
	}, payload)
	if rec.Code != http.StatusOK {
		t.Fatalf("upload failed (%d): %s", rec.Code, rec.Body.String())
	}
	var uploaded Entry
	if err := json.Unmarshal(rec.Body.Bytes(), &uploaded); err != nil {
		t.Fatalf("decode FileMetadata: %v", err)
	}
	if uploaded.Tag != "file" || uploaded.Name != "Q4-Report.txt" || uploaded.PathLower != "/reports/q4-report.txt" {
		t.Fatalf("unexpected FileMetadata: %+v", uploaded)
	}
	if uploaded.Size != int64(len(payload)) {
		t.Fatalf("expected size %d, got %d", len(payload), uploaded.Size)
	}
	if uploaded.ContentHash != computeContentHash(payload) {
		t.Fatalf("unexpected content_hash: %q", uploaded.ContentHash)
	}

	// Duplicate upload with mode=add and autorename=false -> 409 path/conflict/file/
	rec = doUpload(t, h, tok, map[string]any{
		"path":       "/Reports/Q4-Report.txt",
		"mode":       "add",
		"autorename": false,
	}, []byte("conflict"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict on duplicate upload, got %d: %s", rec.Code, rec.Body.String())
	}
	errBody := decodeMap(t, rec)
	if errBody["error_summary"] != "path/conflict/file/" {
		t.Fatalf("expected path/conflict/file/, got %v", errBody["error_summary"])
	}

	// Duplicate upload with autorename=true -> /Reports/Q4-Report (1).txt
	rec = doUpload(t, h, tok, map[string]any{
		"path":       "/Reports/Q4-Report.txt",
		"mode":       "add",
		"autorename": true,
	}, []byte("autorename copy"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on autorename upload, got %d: %s", rec.Code, rec.Body.String())
	}
	var renamed Entry
	_ = json.Unmarshal(rec.Body.Bytes(), &renamed)
	if renamed.PathDisplay != "/Reports/Q4-Report (1).txt" {
		t.Fatalf("expected autorename path /Reports/Q4-Report (1).txt, got %q", renamed.PathDisplay)
	}

	// Overwrite with tagged mode object {".tag":"overwrite"}
	updatedPayload := []byte("Updated Q4 Report Content v2")
	rec = doUpload(t, h, tok, map[string]any{
		"path": "/Reports/Q4-Report.txt",
		"mode": map[string]any{".tag": "overwrite"},
	}, updatedPayload)
	if rec.Code != http.StatusOK {
		t.Fatalf("overwrite upload failed (%d): %s", rec.Code, rec.Body.String())
	}
	var overwritten Entry
	_ = json.Unmarshal(rec.Body.Bytes(), &overwritten)
	if overwritten.ID != uploaded.ID {
		t.Fatalf("expected overwrite to preserve ID %q, got %q", uploaded.ID, overwritten.ID)
	}
	if overwritten.Rev == uploaded.Rev {
		t.Fatalf("expected overwrite to generate new rev")
	}

	// Download file and verify Dropbox-API-Result header and raw bytes
	rec = doDownload(t, h, tok, map[string]any{"path": "/reports/q4-report.txt"})
	if rec.Code != http.StatusOK {
		t.Fatalf("download failed (%d): %s", rec.Code, rec.Body.String())
	}
	if !bytes.Equal(rec.Body.Bytes(), updatedPayload) {
		t.Fatalf("download body mismatch: got %q, want %q", rec.Body.String(), string(updatedPayload))
	}
	apiResult := rec.Header().Get("Dropbox-API-Result")
	if apiResult == "" {
		t.Fatalf("missing Dropbox-API-Result response header")
	}
	var dlMeta Entry
	if err := json.Unmarshal([]byte(apiResult), &dlMeta); err != nil {
		t.Fatalf("decode Dropbox-API-Result header: %v", err)
	}
	if dlMeta.ID != uploaded.ID || dlMeta.Size != int64(len(updatedPayload)) {
		t.Fatalf("unexpected download metadata header: %+v", dlMeta)
	}

	// Download folder -> 409 path/not_file/
	rec = doDownload(t, h, tok, map[string]any{"path": "/Reports"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 downloading folder, got %d: %s", rec.Code, rec.Body.String())
	}

	// Download missing file -> 409 path/not_found/
	rec = doDownload(t, h, tok, map[string]any{"path": "/Reports/nope.txt"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 downloading missing file, got %d: %s", rec.Code, rec.Body.String())
	}

	// Missing Dropbox-API-Arg -> 400
	rec = doDownload(t, h, tok, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when Dropbox-API-Arg missing, got %d", rec.Code)
	}

	// Space usage reflects total bytes of stored files
	rec = doRPC(t, h, "/2/users/get_space_usage", tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get_space_usage failed: %d", rec.Code)
	}
	var usage SpaceUsage
	_ = json.Unmarshal(rec.Body.Bytes(), &usage)
	wantUsed := int64(len(updatedPayload) + len("autorename copy"))
	if usage.Used != wantUsed {
		t.Fatalf("expected space usage %d, got %d", wantUsed, usage.Used)
	}
}

func TestFoldersListPaginationContinueMoveCopyDeleteSearch(t *testing.T) {
	twin := newTestTwin(t)
	h := twin.Handler()
	tok := DefaultBearerToken

	// Create folders
	rec := doRPC(t, h, "/2/files/create_folder_v2", tok, map[string]any{"path": "/Workspace/Engineering"})
	if rec.Code != http.StatusOK {
		t.Fatalf("create_folder_v2 failed (%d): %s", rec.Code, rec.Body.String())
	}
	// Duplicate folder without autorename -> 409
	rec = doRPC(t, h, "/2/files/create_folder_v2", tok, map[string]any{"path": "/Workspace/Engineering"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate folder, got %d", rec.Code)
	}
	// Duplicate folder with autorename -> /Workspace/Engineering (1)
	rec = doRPC(t, h, "/2/files/create_folder_v2", tok, map[string]any{"path": "/Workspace/Engineering", "autorename": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on autorename folder, got %d: %s", rec.Code, rec.Body.String())
	}

	// Upload files across nested folders
	_ = doUpload(t, h, tok, map[string]any{"path": "/Workspace/Engineering/design.md"}, []byte("zero-trust architecture spec"))
	_ = doUpload(t, h, tok, map[string]any{"path": "/Workspace/Engineering/runbook.txt"}, []byte("incident containment playbook"))
	_ = doUpload(t, h, tok, map[string]any{"path": "/Workspace/notes.txt"}, []byte("weekly standup notes"))

	// List root non-recursive -> should see /Workspace only
	rec = doRPC(t, h, "/2/files/list_folder", tok, map[string]any{"path": "", "recursive": false})
	if rec.Code != http.StatusOK {
		t.Fatalf("list_folder root failed (%d): %s", rec.Code, rec.Body.String())
	}
	var listRes struct {
		Entries []Entry `json:"entries"`
		Cursor  string  `json:"cursor"`
		HasMore bool    `json:"has_more"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &listRes)
	if len(listRes.Entries) != 1 || listRes.Entries[0].PathLower != "/workspace" {
		t.Fatalf("expected only /workspace at root, got %+v", listRes.Entries)
	}

	// List recursive with limit=2 and paginate via list_folder/continue
	rec = doRPC(t, h, "/2/files/list_folder", tok, map[string]any{"path": "/Workspace", "recursive": true, "limit": 2})
	if rec.Code != http.StatusOK {
		t.Fatalf("list_folder recursive failed (%d): %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &listRes)
	if len(listRes.Entries) != 2 || !listRes.HasMore || listRes.Cursor == "" {
		t.Fatalf("expected first page of 2 with has_more=true, got len=%d has_more=%v", len(listRes.Entries), listRes.HasMore)
	}
	allCollected := append([]Entry(nil), listRes.Entries...)
	cursor := listRes.Cursor
	for listRes.HasMore {
		rec = doRPC(t, h, "/2/files/list_folder/continue", tok, map[string]any{"cursor": cursor})
		if rec.Code != http.StatusOK {
			t.Fatalf("list_folder/continue failed (%d): %s", rec.Code, rec.Body.String())
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &listRes)
		allCollected = append(allCollected, listRes.Entries...)
		cursor = listRes.Cursor
	}
	// Under /Workspace: Engineering, Engineering (1), Engineering/design.md, Engineering/runbook.txt, notes.txt -> 5 items
	if len(allCollected) != 5 {
		t.Fatalf("expected 5 recursive entries under /Workspace, got %d: %+v", len(allCollected), allCollected)
	}

	// Upload a new file and verify list_folder/continue delta picks it up
	_ = doUpload(t, h, tok, map[string]any{"path": "/Workspace/Engineering/postmortem.md"}, []byte("root cause summary"))
	rec = doRPC(t, h, "/2/files/list_folder/continue", tok, map[string]any{"cursor": cursor})
	if rec.Code != http.StatusOK {
		t.Fatalf("list_folder/continue delta failed (%d): %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &listRes)
	if len(listRes.Entries) != 1 || listRes.Entries[0].Name != "postmortem.md" {
		t.Fatalf("expected 1 delta entry postmortem.md, got %+v", listRes.Entries)
	}

	// Invalid cursor -> 409 reset/
	rec = doRPC(t, h, "/2/files/list_folder/continue", tok, map[string]any{"cursor": "AAH_invalid"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 reset on invalid cursor, got %d", rec.Code)
	}

	// get_metadata (case-insensitive)
	rec = doRPC(t, h, "/2/files/get_metadata", tok, map[string]any{"path": "/workspace/engineering/DESIGN.MD"})
	if rec.Code != http.StatusOK {
		t.Fatalf("get_metadata failed (%d): %s", rec.Code, rec.Body.String())
	}
	var meta Entry
	_ = json.Unmarshal(rec.Body.Bytes(), &meta)
	if meta.PathDisplay != "/Workspace/Engineering/design.md" {
		t.Fatalf("unexpected path_display: %q", meta.PathDisplay)
	}

	// copy_v2 (folder recursive copy)
	rec = doRPC(t, h, "/2/files/copy_v2", tok, map[string]any{
		"from_path": "/Workspace/Engineering",
		"to_path":   "/Archive/Engineering-Backup",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("copy_v2 folder failed (%d): %s", rec.Code, rec.Body.String())
	}
	// Verify copied child file can be downloaded with identical content
	dlRec := doDownload(t, h, tok, map[string]any{"path": "/Archive/Engineering-Backup/design.md"})
	if dlRec.Code != http.StatusOK || dlRec.Body.String() != "zero-trust architecture spec" {
		t.Fatalf("copied file download mismatch (%d): %q", dlRec.Code, dlRec.Body.String())
	}

	// move_v2: prevent moving folder into itself -> 409
	rec = doRPC(t, h, "/2/files/move_v2", tok, map[string]any{
		"from_path": "/Workspace/Engineering",
		"to_path":   "/Workspace/Engineering/Nested",
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 moving folder into itself, got %d", rec.Code)
	}

	// move_v2: relocate folder
	rec = doRPC(t, h, "/2/files/move_v2", tok, map[string]any{
		"from_path": "/Workspace/Engineering",
		"to_path":   "/Workspace/Platform",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("move_v2 folder failed (%d): %s", rec.Code, rec.Body.String())
	}
	// Old path is gone, new path has children
	rec = doRPC(t, h, "/2/files/get_metadata", tok, map[string]any{"path": "/Workspace/Engineering/runbook.txt"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for moved old path, got %d", rec.Code)
	}
	dlRec = doDownload(t, h, tok, map[string]any{"path": "/Workspace/Platform/runbook.txt"})
	if dlRec.Code != http.StatusOK || dlRec.Body.String() != "incident containment playbook" {
		t.Fatalf("moved child download failed (%d): %q", dlRec.Code, dlRec.Body.String())
	}

	// search_v2: search content with extension filter and path scope
	rec = doRPC(t, h, "/2/files/search_v2", tok, map[string]any{
		"query": "playbook",
		"options": map[string]any{
			"path":            "/Workspace",
			"file_extensions": []string{"txt"},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("search_v2 failed (%d): %s", rec.Code, rec.Body.String())
	}
	var searchRes struct {
		Matches []SearchMatch `json:"matches"`
		HasMore bool          `json:"has_more"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &searchRes)
	if len(searchRes.Matches) != 1 || searchRes.Matches[0].Metadata.Metadata.Name != "runbook.txt" {
		t.Fatalf("unexpected search_v2 matches: %+v", searchRes.Matches)
	}

	// search_v2 with filename_only=true does not match body-only text
	rec = doRPC(t, h, "/2/files/search_v2", tok, map[string]any{
		"query": "playbook",
		"options": map[string]any{
			"filename_only": true,
		},
	})
	_ = json.Unmarshal(rec.Body.Bytes(), &searchRes)
	if len(searchRes.Matches) != 0 {
		t.Fatalf("expected 0 matches for filename_only content query, got %d", len(searchRes.Matches))
	}

	// delete_v2 removes folder and all children
	rec = doRPC(t, h, "/2/files/delete_v2", tok, map[string]any{"path": "/Workspace/Platform"})
	if rec.Code != http.StatusOK {
		t.Fatalf("delete_v2 failed (%d): %s", rec.Code, rec.Body.String())
	}
	rec = doRPC(t, h, "/2/files/get_metadata", tok, map[string]any{"path": "/Workspace/Platform/runbook.txt"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for deleted descendant, got %d", rec.Code)
	}
}

func TestSharingRPC(t *testing.T) {
	twin := newTestTwin(t)
	h := twin.Handler()
	tok := DefaultBearerToken

	_ = doUpload(t, h, tok, map[string]any{"path": "/Public/guide.pdf"}, []byte("%PDF-1.4 demo"))

	// Create shared link
	rec := doRPC(t, h, "/2/sharing/create_shared_link_with_settings", tok, map[string]any{
		"path": "/Public/guide.pdf",
		"settings": map[string]any{
			"requested_visibility": "public",
			"allow_download":       true,
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create_shared_link failed (%d): %s", rec.Code, rec.Body.String())
	}
	var link SharedLinkMetadata
	if err := json.Unmarshal(rec.Body.Bytes(), &link); err != nil {
		t.Fatalf("decode SharedLinkMetadata: %v", err)
	}
	if link.Tag != "file" || !strings.HasPrefix(link.URL, "https://dropbox.simverse/scl/fi/") {
		t.Fatalf("unexpected shared link: %+v", link)
	}

	// Creating duplicate link -> 409 shared_link_already_exists/
	rec = doRPC(t, h, "/2/sharing/create_shared_link_with_settings", tok, map[string]any{
		"path": "/Public/guide.pdf",
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate shared link, got %d", rec.Code)
	}

	// List shared links (filtered by path)
	rec = doRPC(t, h, "/2/sharing/list_shared_links", tok, map[string]any{"path": "/Public/guide.pdf"})
	if rec.Code != http.StatusOK {
		t.Fatalf("list_shared_links failed (%d): %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Links   []SharedLinkMetadata `json:"links"`
		HasMore bool                 `json:"has_more"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &listResp)
	if len(listResp.Links) != 1 || listResp.Links[0].URL != link.URL {
		t.Fatalf("unexpected shared links list: %+v", listResp.Links)
	}

	// Revoke shared link -> 200 null
	rec = doRPC(t, h, "/2/sharing/revoke_shared_link", tok, map[string]any{"url": link.URL})
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "null" {
		t.Fatalf("revoke_shared_link failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Revoking again -> 409 shared_link_not_found/
	rec = doRPC(t, h, "/2/sharing/revoke_shared_link", tok, map[string]any{"url": link.URL})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 revoking already-revoked link, got %d", rec.Code)
	}

	// List shared links now empty
	rec = doRPC(t, h, "/2/sharing/list_shared_links", tok, map[string]any{})
	_ = json.Unmarshal(rec.Body.Bytes(), &listResp)
	if len(listResp.Links) != 0 {
		t.Fatalf("expected 0 shared links after revoke, got %d", len(listResp.Links))
	}
}

func TestWebhookSignatureDelivery(t *testing.T) {
	twin := newTestTwin(t)
	const secret = "whsec_dropbox_test_secret"

	var (
		mu       sync.Mutex
		gotBody  []byte
		gotSig   string
		received = make(chan struct{}, 2)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotBody = body
		gotSig = r.Header.Get("X-Dropbox-Signature")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		select {
		case received <- struct{}{}:
		default:
		}
	}))
	defer srv.Close()

	if err := twin.Seed(context.Background(), map[string]any{
		"webhooks": []map[string]any{
			{
				"id":     "wh-file-watch",
				"url":    srv.URL,
				"secret": secret,
				"events": []string{"*"},
			},
		},
	}); err != nil {
		t.Fatalf("seed webhook: %v", err)
	}

	rec := doUpload(t, twin.Handler(), DefaultBearerToken, map[string]any{
		"path": "/Triggers/event.txt",
	}, []byte("trigger webhook"))
	if rec.Code != http.StatusOK {
		t.Fatalf("upload failed (%d): %s", rec.Code, rec.Body.String())
	}

	select {
	case <-received:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Dropbox webhook notification")
	}

	mu.Lock()
	body := append([]byte(nil), gotBody...)
	sig := gotSig
	mu.Unlock()

	wantSig := saasutil.HMACSHA256Hex(secret, body)
	if sig != wantSig {
		t.Fatalf("X-Dropbox-Signature mismatch: got %q, want %q", sig, wantSig)
	}

	var parsed struct {
		ListFolder struct {
			Accounts []string `json:"accounts"`
		} `json:"list_folder"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("decode webhook payload: %v", err)
	}
	if len(parsed.ListFolder.Accounts) != 1 || parsed.ListFolder.Accounts[0] != defaultAccountID {
		t.Fatalf("unexpected webhook accounts payload: %+v", parsed)
	}
}

func TestSeedAndReset(t *testing.T) {
	twin := newTestTwin(t)
	h := twin.Handler()
	ctx := context.Background()

	b64Payload := base64.StdEncoding.EncodeToString([]byte("binary-secret-bytes"))
	if err := twin.Seed(ctx, map[string]any{
		"tokens": []string{"sl.scenario_token_99"},
		"account": map[string]any{
			"account_id": "dbid:SCENARIO_ACCOUNT_01",
			"email":      "alice@corp.simverse",
			"name": map[string]any{
				"given_name":   "Alice",
				"surname":      "Chen",
				"display_name": "Alice Chen",
			},
		},
		"space_allocation": int64(10 * 1024 * 1024),
		"folders": []map[string]any{
			{"path": "/Finance/2026"},
		},
		"files": []map[string]any{
			{"path": "/Finance/2026/budget.csv", "content": "dept,amount\nsec,50000\n"},
			{"path": "/Finance/2026/cert.bin", "content_base64": b64Payload},
		},
		"shared_links": []map[string]any{
			{"path": "/Finance/2026/budget.csv", "visibility": "public"},
		},
	}); err != nil {
		t.Fatalf("seed dropbox: %v", err)
	}

	// Verify seeded token & account
	rec := doRPC(t, h, "/2/users/get_current_account", "sl.scenario_token_99", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("seeded token failed (%d): %s", rec.Code, rec.Body.String())
	}
	acct := decodeMap(t, rec)
	if acct["account_id"] != "dbid:SCENARIO_ACCOUNT_01" || acct["email"] != "alice@corp.simverse" {
		t.Fatalf("unexpected seeded account: %+v", acct)
	}

	// Verify seeded base64 file downloads cleanly
	dl := doDownload(t, h, "sl.scenario_token_99", map[string]any{"path": "/Finance/2026/cert.bin"})
	if dl.Code != http.StatusOK || dl.Body.String() != "binary-secret-bytes" {
		t.Fatalf("seeded base64 file mismatch (%d): %q", dl.Code, dl.Body.String())
	}

	// Verify seeded shared link
	rec = doRPC(t, h, "/2/sharing/list_shared_links", "sl.scenario_token_99", map[string]any{})
	var slResp struct {
		Links []SharedLinkMetadata `json:"links"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &slResp)
	if len(slResp.Links) != 1 || slResp.Links[0].PathLower != "/finance/2026/budget.csv" {
		t.Fatalf("unexpected seeded shared links: %+v", slResp.Links)
	}

	// Verify Reset clears all seeded state while preserving built-in default token
	if err := twin.Reset(ctx); err != nil {
		t.Fatalf("reset dropbox: %v", err)
	}
	rec = doRPC(t, h, "/2/users/get_current_account", "sl.scenario_token_99", nil)
	assertInvalidAccessToken(t, rec)

	rec = doRPC(t, h, "/2/users/get_current_account", DefaultBearerToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("default token should work after Reset, got %d", rec.Code)
	}
	acct = decodeMap(t, rec)
	if acct["account_id"] != defaultAccountID {
		t.Fatalf("expected default account after Reset, got %v", acct["account_id"])
	}

	rec = doRPC(t, h, "/2/files/list_folder", DefaultBearerToken, map[string]any{"path": "", "recursive": true})
	var listRes struct {
		Entries []Entry `json:"entries"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &listRes)
	if len(listRes.Entries) != 0 {
		t.Fatalf("expected empty file tree after Reset, got %d entries", len(listRes.Entries))
	}
}

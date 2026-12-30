package box

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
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

func doJSON(t *testing.T, h http.Handler, method, target, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if raw, ok := body.(string); ok {
			buf.WriteString(raw)
		} else {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatalf("encode request body: %v", err)
			}
		}
	}
	req := httptest.NewRequest(method, target, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func doMultipartUpload(t *testing.T, h http.Handler, target, token string, attrs map[string]any, filename string, content []byte) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)

	if attrs != nil {
		b, err := json.Marshal(attrs)
		if err != nil {
			t.Fatalf("marshal attributes: %v", err)
		}
		if err := writer.WriteField("attributes", string(b)); err != nil {
			t.Fatalf("write attributes field: %v", err)
		}
	}
	part, err := writer.CreateFormFile("file", filename)
	if err != nil {
		t.Fatalf("create form file: %v", err)
	}
	if _, err := part.Write(content); err != nil {
		t.Fatalf("write form file bytes: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close multipart writer: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, target, &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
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

func assertBoxError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantCode string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("expected status %d, got %d; body=%s", wantStatus, rec.Code, rec.Body.String())
	}
	body := decodeMap(t, rec)
	if body["type"] != "error" {
		t.Fatalf("expected type=error, got %v", body["type"])
	}
	if int(body["status"].(float64)) != wantStatus {
		t.Fatalf("expected status=%d in JSON body, got %v", wantStatus, body["status"])
	}
	if wantCode != "" && body["code"] != wantCode {
		t.Fatalf("expected code=%q, got %v", wantCode, body["code"])
	}
}

func TestTwinIdentityAndHealth(t *testing.T) {
	tw := newTestTwin(t)
	if tw.Name() != "box" {
		t.Fatalf("expected name box, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	want := []string{"box.simverse", "api.box.simverse", "upload.box.simverse"}
	if len(hosts) != len(want) {
		t.Fatalf("expected %v, got %v", want, hosts)
	}
	for i := range want {
		if hosts[i] != want[i] {
			t.Fatalf("host[%d]: expected %q, got %q", i, want[i], hosts[i])
		}
	}

	rec := doJSON(t, tw.Handler(), http.MethodGet, "https://api.box.simverse/health", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /health, got %d", rec.Code)
	}
	m := decodeMap(t, rec)
	if m["service"] != "box" || m["status"] != "ok" {
		t.Fatalf("unexpected health response: %v", m)
	}
}

func TestAuthenticationAndOAuth2(t *testing.T) {
	tw := newTestTwin(t)
	h := tw.Handler()

	// 1. Missing Authorization header -> 401 Box error JSON.
	rec := doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/users/me", "", nil)
	assertBoxError(t, rec, http.StatusUnauthorized, "unauthorized")

	// 2. Wrong auth scheme (Basic, Token, raw) -> 401.
	for _, hdr := range []string{
		"Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass")),
		"Token " + DefaultBearerToken,
		DefaultBearerToken,
	} {
		req := httptest.NewRequest(http.MethodGet, "https://api.box.simverse/2.0/users/me", nil)
		req.Header.Set("Authorization", hdr)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		assertBoxError(t, rr, http.StatusUnauthorized, "unauthorized")
	}

	// 3. Unknown Bearer token -> 401.
	rec = doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/users/me", "unknown_token_xyz", nil)
	assertBoxError(t, rec, http.StatusUnauthorized, "unauthorized")

	// 4. Built-in default Bearer token -> 200.
	rec = doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/users/me", DefaultBearerToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default token, got %d: %s", rec.Code, rec.Body.String())
	}
	me := decodeMap(t, rec)
	if me["type"] != "user" || me["id"] != DefaultUserID {
		t.Fatalf("unexpected /2.0/users/me response: %v", me)
	}

	// 5. OAuth2 authorization_code exchange -> mints working access & refresh tokens.
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {"sim_auth_code_123"},
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {DefaultOAuthClientSecret},
	}
	req := httptest.NewRequest(http.MethodPost, "https://api.box.simverse/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on oauth2/token, got %d: %s", rec.Code, rec.Body.String())
	}
	tokResp := decodeMap(t, rec)
	accessToken, _ := tokResp["access_token"].(string)
	refreshToken, _ := tokResp["refresh_token"].(string)
	if accessToken == "" || refreshToken == "" {
		t.Fatalf("expected access_token and refresh_token, got %v", tokResp)
	}

	// Use minted token against /2.0/users/me.
	rec = doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/users/me", accessToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with minted token, got %d", rec.Code)
	}

	// 6. OAuth2 refresh_token exchange.
	refreshForm := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {DefaultOAuthClientSecret},
	}
	req = httptest.NewRequest(http.MethodPost, "https://api.box.simverse/oauth2/token", strings.NewReader(refreshForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on refresh_token grant, got %d: %s", rec.Code, rec.Body.String())
	}
	refreshedAccess, _ := decodeMap(t, rec)["access_token"].(string)
	if refreshedAccess == "" || refreshedAccess == accessToken {
		t.Fatalf("expected fresh access_token on refresh")
	}

	// 7. OAuth2 client_credentials grant (using HTTP Basic).
	ccForm := url.Values{
		"grant_type":       {"client_credentials"},
		"box_subject_type": {"enterprise"},
		"box_subject_id":   {"999001"},
	}
	req = httptest.NewRequest(http.MethodPost, "https://api.box.simverse/oauth2/token", strings.NewReader(ccForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(DefaultOAuthClientID, DefaultOAuthClientSecret)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on client_credentials grant, got %d: %s", rec.Code, rec.Body.String())
	}
	ccToken, _ := decodeMap(t, rec)["access_token"].(string)
	if rec2 := doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/folders/0", ccToken, nil); rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 with client_credentials token, got %d", rec2.Code)
	}

	// 8. OAuth2 JWT bearer grant.
	jwtForm := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig"},
	}
	req = httptest.NewRequest(http.MethodPost, "https://api.box.simverse/oauth2/token", strings.NewReader(jwtForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on jwt-bearer grant, got %d: %s", rec.Code, rec.Body.String())
	}

	// 9. Bad client credentials on /oauth2/token -> 401.
	badForm := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {"wrong"},
		"client_secret": {"wrong"},
	}
	req = httptest.NewRequest(http.MethodPost, "https://api.box.simverse/oauth2/token", strings.NewReader(badForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad client creds, got %d", rec.Code)
	}

	// 10. Revoke token via POST /oauth2/revoke -> subsequent API call fails with 401.
	revokeForm := url.Values{
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {DefaultOAuthClientSecret},
		"token":         {accessToken},
	}
	req = httptest.NewRequest(http.MethodPost, "https://api.box.simverse/oauth2/revoke", strings.NewReader(revokeForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /oauth2/revoke, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/users/me", accessToken, nil)
	assertBoxError(t, rec, http.StatusUnauthorized, "unauthorized")

	// Revoke with bad client secret -> 400 invalid_client.
	badRevoke := url.Values{
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {"wrong-secret"},
		"token":         {refreshedAccess},
	}
	req = httptest.NewRequest(http.MethodPost, "https://api.box.simverse/oauth2/revoke", strings.NewReader(badRevoke.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad client secret on revoke, got %d", rec.Code)
	}
}

func TestFoldersAndFilesLifecycle(t *testing.T) {
	tw := newTestTwin(t)
	h := tw.Handler()

	// Root folder "0" exists by default.
	rec := doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/folders/0", DefaultBearerToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on root folder 0, got %d: %s", rec.Code, rec.Body.String())
	}
	root := decodeMap(t, rec)
	if root["id"] != "0" || root["name"] != "All Files" {
		t.Fatalf("unexpected root folder: %v", root)
	}

	// Create two folders under root.
	rec = doJSON(t, h, http.MethodPost, "https://api.box.simverse/2.0/folders", DefaultBearerToken, map[string]any{
		"name":   "Engineering",
		"parent": map[string]any{"id": "0"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating folder, got %d: %s", rec.Code, rec.Body.String())
	}
	engFolder := decodeMap(t, rec)
	engID := engFolder["id"].(string)

	// Duplicate folder name in same parent -> 409 item_name_in_use.
	rec = doJSON(t, h, http.MethodPost, "https://api.box.simverse/2.0/folders", DefaultBearerToken, map[string]any{
		"name":   "Engineering",
		"parent": map[string]any{"id": "0"},
	})
	assertBoxError(t, rec, http.StatusConflict, "item_name_in_use")

	// Create subfolder inside Engineering.
	rec = doJSON(t, h, http.MethodPost, "https://api.box.simverse/2.0/folders", DefaultBearerToken, map[string]any{
		"name":   "Specs",
		"parent": map[string]any{"id": engID},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating subfolder, got %d", rec.Code)
	}
	specsID := decodeMap(t, rec)["id"].(string)

	// Create archive folder at root for move testing.
	rec = doJSON(t, h, http.MethodPost, "https://api.box.simverse/2.0/folders", DefaultBearerToken, map[string]any{
		"name":   "Archive",
		"parent": map[string]any{"id": "0"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating Archive, got %d", rec.Code)
	}
	archiveID := decodeMap(t, rec)["id"].(string)

	// Upload file via multipart/form-data to upload.box.simverse.
	fileBytes := []byte("Confidential Q4 Architecture Spec\nLine 2")
	rec = doMultipartUpload(t, h, "https://upload.box.simverse/2.0/files/content", DefaultBearerToken, map[string]any{
		"name":   "architecture.txt",
		"parent": map[string]any{"id": specsID},
	}, "architecture.txt", fileBytes)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on multipart upload, got %d: %s", rec.Code, rec.Body.String())
	}
	upResp := decodeMap(t, rec)
	if int(upResp["total_count"].(float64)) != 1 {
		t.Fatalf("expected total_count=1, got %v", upResp["total_count"])
	}
	entries := upResp["entries"].([]any)
	fileObj := entries[0].(map[string]any)
	fileID := fileObj["id"].(string)
	if fileObj["sha1"] != computeSHA1(fileBytes) {
		t.Fatalf("expected sha1 %s, got %v", computeSHA1(fileBytes), fileObj["sha1"])
	}

	// Upload second file via JSON fallback.
	rec = doJSON(t, h, http.MethodPost, "https://upload.box.simverse/2.0/files/content", DefaultBearerToken, map[string]any{
		"name":    "notes.md",
		"parent":  map[string]any{"id": specsID},
		"content": "Release checklist and security audit",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on JSON upload fallback, got %d: %s", rec.Code, rec.Body.String())
	}
	notesID := decodeMap(t, rec)["entries"].([]any)[0].(map[string]any)["id"].(string)

	// Download raw bytes via GET /2.0/files/{id}/content.
	rec = doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/files/"+fileID+"/content", DefaultBearerToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on download, got %d: %s", rec.Code, rec.Body.String())
	}
	if !bytes.Equal(rec.Body.Bytes(), fileBytes) {
		t.Fatalf("downloaded bytes mismatch: got %q, want %q", rec.Body.String(), string(fileBytes))
	}

	// Update file: set shared_link, rename, and move to Archive folder.
	rec = doJSON(t, h, http.MethodPut, "https://api.box.simverse/2.0/files/"+fileID, DefaultBearerToken, map[string]any{
		"name":        "architecture-final.txt",
		"description": "Approved system architecture",
		"parent":      map[string]any{"id": archiveID},
		"tags":        []string{"architecture", "approved"},
		"shared_link": map[string]any{
			"access": "open",
			"permissions": map[string]any{
				"can_download": true,
				"can_preview":  true,
			},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 updating file, got %d: %s", rec.Code, rec.Body.String())
	}
	updatedFile := decodeMap(t, rec)
	if updatedFile["name"] != "architecture-final.txt" {
		t.Fatalf("expected renamed file, got %v", updatedFile["name"])
	}
	if updatedFile["parent"].(map[string]any)["id"] != archiveID {
		t.Fatalf("expected parent id %s, got %v", archiveID, updatedFile["parent"])
	}
	sl, ok := updatedFile["shared_link"].(map[string]any)
	if !ok || !strings.HasPrefix(sl["url"].(string), "https://box.simverse/s/") {
		t.Fatalf("expected generated shared_link URL, got %v", updatedFile["shared_link"])
	}

	// Remove shared link by passing null.
	rec = doJSON(t, h, http.MethodPut, "https://api.box.simverse/2.0/files/"+fileID, DefaultBearerToken, map[string]any{
		"shared_link": nil,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 clearing shared_link, got %d", rec.Code)
	}
	if decodeMap(t, rec)["shared_link"] != nil {
		t.Fatalf("expected shared_link to be cleared")
	}

	// Folder items pagination on root folder (Engineering + Archive = 2 folders).
	rec = doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/folders/0/items?limit=1&offset=0", DefaultBearerToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on folder items, got %d", rec.Code)
	}
	page1 := decodeMap(t, rec)
	if int(page1["total_count"].(float64)) != 2 || len(page1["entries"].([]any)) != 1 {
		t.Fatalf("unexpected page1: %v", page1)
	}
	rec = doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/folders/0/items?limit=1&offset=1", DefaultBearerToken, nil)
	page2 := decodeMap(t, rec)
	if len(page2["entries"].([]any)) != 1 {
		t.Fatalf("unexpected page2: %v", page2)
	}
	if page1["entries"].([]any)[0].(map[string]any)["id"] == page2["entries"].([]any)[0].(map[string]any)["id"] {
		t.Fatalf("expected distinct items across pages")
	}

	// Prevent deleting non-empty folder without recursive=true.
	rec = doJSON(t, h, http.MethodDelete, "https://api.box.simverse/2.0/folders/"+engID, DefaultBearerToken, nil)
	assertBoxError(t, rec, http.StatusBadRequest, "folder_not_empty")

	// Recursive delete succeeds and removes nested folder + file.
	rec = doJSON(t, h, http.MethodDelete, "https://api.box.simverse/2.0/folders/"+engID+"?recursive=true", DefaultBearerToken, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on recursive folder delete, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/files/"+notesID, DefaultBearerToken, nil)
	assertBoxError(t, rec, http.StatusNotFound, "not_found")

	// Delete remaining file.
	rec = doJSON(t, h, http.MethodDelete, "https://api.box.simverse/2.0/files/"+fileID, DefaultBearerToken, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting file, got %d", rec.Code)
	}
	rec = doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/files/"+fileID, DefaultBearerToken, nil)
	assertBoxError(t, rec, http.StatusNotFound, "not_found")
}

func TestFileVersioningAndFolderGuards(t *testing.T) {
	tw := newTestTwin(t)
	h := tw.Handler()

	// Root folder "0" cannot be updated or deleted.
	rec := doJSON(t, h, http.MethodPut, "https://api.box.simverse/2.0/folders/0", DefaultBearerToken, map[string]any{"name": "Renamed Root"})
	assertBoxError(t, rec, http.StatusBadRequest, "bad_request")
	rec = doJSON(t, h, http.MethodDelete, "https://api.box.simverse/2.0/folders/0", DefaultBearerToken, nil)
	assertBoxError(t, rec, http.StatusBadRequest, "bad_request")

	// Create parent -> child hierarchy and verify cycle move is rejected.
	pRec := doJSON(t, h, http.MethodPost, "https://api.box.simverse/2.0/folders", DefaultBearerToken, map[string]any{
		"name":   "Parent",
		"parent": map[string]any{"id": "0"},
	})
	parentID := decodeMap(t, pRec)["id"].(string)

	cRec := doJSON(t, h, http.MethodPost, "https://api.box.simverse/2.0/folders", DefaultBearerToken, map[string]any{
		"name":   "Child",
		"parent": map[string]any{"id": parentID},
	})
	childID := decodeMap(t, cRec)["id"].(string)

	// Moving Parent into Child must fail with 400.
	rec = doJSON(t, h, http.MethodPut, "https://api.box.simverse/2.0/folders/"+parentID, DefaultBearerToken, map[string]any{
		"parent": map[string]any{"id": childID},
	})
	assertBoxError(t, rec, http.StatusBadRequest, "bad_request")

	// Upload v1 then v2 of a file and verify version increment + content update.
	up1 := doJSON(t, h, http.MethodPost, "https://upload.box.simverse/2.0/files/content", DefaultBearerToken, map[string]any{
		"name":    "policy.txt",
		"parent":  map[string]any{"id": childID},
		"content": "version 1",
	})
	if up1.Code != http.StatusCreated {
		t.Fatalf("v1 upload failed: %d", up1.Code)
	}
	f1 := decodeMap(t, up1)["entries"].([]any)[0].(map[string]any)
	fileID := f1["id"].(string)
	if f1["version_number"] != "1" {
		t.Fatalf("expected version_number 1, got %v", f1["version_number"])
	}

	up2 := doMultipartUpload(t, h, "https://upload.box.simverse/2.0/files/"+fileID+"/content", DefaultBearerToken, nil, "policy.txt", []byte("version 2 updated"))
	if up2.Code != http.StatusCreated {
		t.Fatalf("v2 upload failed: %d %s", up2.Code, up2.Body.String())
	}
	f2 := decodeMap(t, up2)["entries"].([]any)[0].(map[string]any)
	if f2["version_number"] != "2" || f2["sha1"] != computeSHA1([]byte("version 2 updated")) {
		t.Fatalf("unexpected v2 file metadata: %v", f2)
	}
	dl := doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/files/"+fileID+"/content", DefaultBearerToken, nil)
	if dl.Code != http.StatusOK || dl.Body.String() != "version 2 updated" {
		t.Fatalf("expected updated content, got %d %q", dl.Code, dl.Body.String())
	}
}

func TestCollaborationsAndTasks(t *testing.T) {
	tw := newTestTwin(t)
	h := tw.Handler()

	// Upload a file to attach collaborations & tasks to.
	rec := doJSON(t, h, http.MethodPost, "https://upload.box.simverse/2.0/files/content", DefaultBearerToken, map[string]any{
		"name":    "contract.pdf",
		"parent":  map[string]any{"id": "0"},
		"content": "Master Services Agreement",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload failed: %d %s", rec.Code, rec.Body.String())
	}
	fileID := decodeMap(t, rec)["entries"].([]any)[0].(map[string]any)["id"].(string)

	// Create collaboration.
	rec = doJSON(t, h, http.MethodPost, "https://api.box.simverse/2.0/collaborations", DefaultBearerToken, map[string]any{
		"item": map[string]any{"type": "file", "id": fileID},
		"accessible_by": map[string]any{
			"type":  "user",
			"login": "counsel@acme.simverse",
		},
		"role":   "viewer",
		"status": "pending",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating collaboration, got %d: %s", rec.Code, rec.Body.String())
	}
	collabID := decodeMap(t, rec)["id"].(string)

	// Invalid role -> 400.
	rec = doJSON(t, h, http.MethodPost, "https://api.box.simverse/2.0/collaborations", DefaultBearerToken, map[string]any{
		"item":          map[string]any{"type": "file", "id": fileID},
		"accessible_by": map[string]any{"type": "user", "login": "bad@acme.simverse"},
		"role":          "superadmin",
	})
	assertBoxError(t, rec, http.StatusBadRequest, "bad_request")

	// List collaborations filtered by status=pending.
	rec = doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/collaborations?status=pending", DefaultBearerToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 listing collaborations, got %d", rec.Code)
	}
	if int(decodeMap(t, rec)["total_count"].(float64)) != 1 {
		t.Fatalf("expected 1 pending collaboration")
	}

	// Update collaboration role and status.
	rec = doJSON(t, h, http.MethodPut, "https://api.box.simverse/2.0/collaborations/"+collabID, DefaultBearerToken, map[string]any{
		"role":   "editor",
		"status": "accepted",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 updating collaboration, got %d: %s", rec.Code, rec.Body.String())
	}
	updatedCollab := decodeMap(t, rec)
	if updatedCollab["role"] != "editor" || updatedCollab["status"] != "accepted" {
		t.Fatalf("unexpected updated collaboration: %v", updatedCollab)
	}

	// Delete collaboration.
	rec = doJSON(t, h, http.MethodDelete, "https://api.box.simverse/2.0/collaborations/"+collabID, DefaultBearerToken, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting collaboration, got %d", rec.Code)
	}

	// Create a review task on the file.
	rec = doJSON(t, h, http.MethodPost, "https://api.box.simverse/2.0/tasks", DefaultBearerToken, map[string]any{
		"item":            map[string]any{"type": "file", "id": fileID},
		"action":          "review",
		"message":         "Legal review required",
		"completion_rule": "all_assignees",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating task, got %d: %s", rec.Code, rec.Body.String())
	}
	taskID := decodeMap(t, rec)["id"].(string)

	// Assign task to user.
	rec = doJSON(t, h, http.MethodPost, "https://api.box.simverse/2.0/task_assignments", DefaultBearerToken, map[string]any{
		"task":      map[string]any{"type": "task", "id": taskID},
		"assign_to": map[string]any{"id": DefaultUserID},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating task assignment, got %d: %s", rec.Code, rec.Body.String())
	}
	assignObj := decodeMap(t, rec)
	assignID := assignObj["id"].(string)
	if assignObj["resolution_state"] != "incomplete" {
		t.Fatalf("expected initial resolution_state=incomplete, got %v", assignObj["resolution_state"])
	}

	// Update task assignment -> approved; parent task should become is_completed=true.
	rec = doJSON(t, h, http.MethodPut, "https://api.box.simverse/2.0/task_assignments/"+assignID, DefaultBearerToken, map[string]any{
		"message":          "Looks good!",
		"resolution_state": "approved",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 updating task assignment, got %d: %s", rec.Code, rec.Body.String())
	}
	updatedAssign := decodeMap(t, rec)
	if updatedAssign["resolution_state"] != "approved" || updatedAssign["completed_at"] == nil {
		t.Fatalf("unexpected updated task assignment: %v", updatedAssign)
	}

	// Verify GET /2.0/files/{id}/tasks reflects completed task & assignment.
	rec = doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/files/"+fileID+"/tasks", DefaultBearerToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on file tasks, got %d", rec.Code)
	}
	fileTasks := decodeMap(t, rec)
	if int(fileTasks["total_count"].(float64)) != 1 {
		t.Fatalf("expected 1 task on file, got %v", fileTasks)
	}
	firstTask := fileTasks["entries"].([]any)[0].(map[string]any)
	if firstTask["is_completed"] != true {
		t.Fatalf("expected task is_completed=true after approval, got %v", firstTask["is_completed"])
	}

	// Invalid resolution_state -> 400.
	rec = doJSON(t, h, http.MethodPut, "https://api.box.simverse/2.0/task_assignments/"+assignID, DefaultBearerToken, map[string]any{
		"resolution_state": "bogus_state",
	})
	assertBoxError(t, rec, http.StatusBadRequest, "bad_request")
}

func TestSearchAndWebhooks(t *testing.T) {
	tw := newTestTwin(t)
	h := tw.Handler()

	// Capture outbound webhooks on a real httptest server.
	type receivedHook struct {
		Headers http.Header
		Body    []byte
	}
	var (
		hookMu sync.Mutex
		hooks  []receivedHook
	)
	notify := make(chan struct{}, 10)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		hookMu.Lock()
		hooks = append(hooks, receivedHook{Headers: r.Header.Clone(), Body: b})
		hookMu.Unlock()
		select {
		case notify <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	// Create webhook watching root folder "0" for FILE.UPLOADED and FILE.DELETED.
	rec := doJSON(t, h, http.MethodPost, "https://api.box.simverse/2.0/webhooks", DefaultBearerToken, map[string]any{
		"target":   map[string]any{"id": "0", "type": "folder"},
		"address":  receiver.URL,
		"triggers": []string{"FILE.UPLOADED", "FILE.DELETED"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating webhook, got %d: %s", rec.Code, rec.Body.String())
	}
	whID := decodeMap(t, rec)["id"].(string)

	// List, Get, and Update webhook.
	if r := doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/webhooks", DefaultBearerToken, nil); r.Code != http.StatusOK {
		t.Fatalf("expected 200 listing webhooks, got %d", r.Code)
	}
	if r := doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/webhooks/"+whID, DefaultBearerToken, nil); r.Code != http.StatusOK {
		t.Fatalf("expected 200 getting webhook, got %d", r.Code)
	}
	if r := doJSON(t, h, http.MethodPut, "https://api.box.simverse/2.0/webhooks/"+whID, DefaultBearerToken, map[string]any{
		"triggers": []string{"FILE.UPLOADED", "FILE.DELETED"},
	}); r.Code != http.StatusOK {
		t.Fatalf("expected 200 updating webhook, got %d", r.Code)
	}

	// Create folder + upload file -> triggers FILE.UPLOADED webhook.
	rec = doJSON(t, h, http.MethodPost, "https://api.box.simverse/2.0/folders", DefaultBearerToken, map[string]any{
		"name":   "Security",
		"parent": map[string]any{"id": "0"},
	})
	secFolderID := decodeMap(t, rec)["id"].(string)

	rec = doJSON(t, h, http.MethodPost, "https://upload.box.simverse/2.0/files/content", DefaultBearerToken, map[string]any{
		"name":    "incident-playbook.txt",
		"parent":  map[string]any{"id": secFolderID},
		"content": "Containment steps for compromised OAuth token",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload failed: %d", rec.Code)
	}
	fileID := decodeMap(t, rec)["entries"].([]any)[0].(map[string]any)["id"].(string)

	// Search by content & extension & ancestor folder.
	rec = doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/search?query=compromised&type=file&file_extensions=txt&ancestor_folder_ids="+secFolderID, DefaultBearerToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on search, got %d: %s", rec.Code, rec.Body.String())
	}
	sr := decodeMap(t, rec)
	if int(sr["total_count"].(float64)) != 1 {
		t.Fatalf("expected 1 search result, got %v", sr)
	}

	// Missing query param -> 400.
	rec = doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/search", DefaultBearerToken, nil)
	assertBoxError(t, rec, http.StatusBadRequest, "bad_request")

	// Delete file -> triggers FILE.DELETED webhook.
	rec = doJSON(t, h, http.MethodDelete, "https://api.box.simverse/2.0/files/"+fileID, DefaultBearerToken, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting file, got %d", rec.Code)
	}

	// Wait for both webhook deliveries.
	deadline := time.After(3 * time.Second)
	for {
		hookMu.Lock()
		n := len(hooks)
		hookMu.Unlock()
		if n >= 2 {
			break
		}
		select {
		case <-notify:
		case <-deadline:
			t.Fatalf("timed out waiting for 2 webhook deliveries, got %d", n)
		}
	}

	hookMu.Lock()
	received := append([]receivedHook(nil), hooks...)
	hookMu.Unlock()

	triggersSeen := map[string]bool{}
	for _, rh := range received {
		ts := rh.Headers.Get("box-delivery-timestamp")
		sig := rh.Headers.Get("box-signature-primary")
		if ts == "" || sig == "" {
			t.Fatalf("missing Box signature headers: %v", rh.Headers)
		}
		if rh.Headers.Get("box-signature-version") != "1" || rh.Headers.Get("box-signature-algorithm") != "HmacSHA256" {
			t.Fatalf("unexpected signature metadata headers: %v", rh.Headers)
		}
		expectedInput := append(append([]byte(nil), rh.Body...), []byte(ts)...)
		expectedSig := saasutil.HMACSHA256Base64(DefaultWebhookPrimaryKey, expectedInput)
		if sig != expectedSig {
			t.Fatalf("box-signature-primary mismatch: got %q, want %q", sig, expectedSig)
		}
		var evt map[string]any
		if err := json.Unmarshal(rh.Body, &evt); err != nil {
			t.Fatalf("invalid webhook payload JSON: %v", err)
		}
		if evt["type"] != "webhook_event" {
			t.Fatalf("expected webhook_event type, got %v", evt["type"])
		}
		triggersSeen[evt["trigger"].(string)] = true
	}
	if !triggersSeen["FILE.UPLOADED"] || !triggersSeen["FILE.DELETED"] {
		t.Fatalf("expected FILE.UPLOADED and FILE.DELETED, got %v", triggersSeen)
	}

	// Delete webhook.
	if r := doJSON(t, h, http.MethodDelete, "https://api.box.simverse/2.0/webhooks/"+whID, DefaultBearerToken, nil); r.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting webhook, got %d", r.Code)
	}
	if r := doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/webhooks/"+whID, DefaultBearerToken, nil); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after deleting webhook, got %d", r.Code)
	}
}

func TestSeedAndReset(t *testing.T) {
	tw := newTestTwin(t)
	h := tw.Handler()
	ctx := context.Background()

	seedData := map[string]any{
		"tokens": []map[string]any{
			{
				"id":    "tok-analyst",
				"token": "simverse_custom_box_tok",
				"owner": "200100",
				"email": "alice@acme.simverse",
			},
		},
		"users": []map[string]any{
			{
				"id":    "200100",
				"name":  "Alice Analyst",
				"login": "alice@acme.simverse",
				"role":  "coadmin",
			},
		},
		"folders": []map[string]any{
			{
				"id":        "300100",
				"name":      "Finance",
				"parent_id": "0",
			},
		},
		"files": []map[string]any{
			{
				"id":        "400100",
				"name":      "budget.csv",
				"parent_id": "300100",
				"content":   "dept,budget\neng,500000\n",
			},
		},
		"collaborations": []map[string]any{
			{
				"id":        "500100",
				"item_type": "folder",
				"item_id":   "300100",
				"login":     "alice@acme.simverse",
				"role":      "co-owner",
			},
		},
		"tasks": []map[string]any{
			{
				"id":      "600100",
				"file_id": "400100",
				"action":  "review",
				"message": "Sign off Q4 budget",
				"assignments": []map[string]any{
					{
						"id":               "700100",
						"user_id":          "200100",
						"resolution_state": "incomplete",
					},
				},
			},
		},
	}

	if err := tw.Seed(ctx, seedData); err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	// Custom seeded token authenticates as Alice Analyst.
	rec := doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/users/me", "simverse_custom_box_tok", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded token, got %d: %s", rec.Code, rec.Body.String())
	}
	me := decodeMap(t, rec)
	if me["id"] != "200100" || me["login"] != "alice@acme.simverse" {
		t.Fatalf("expected Alice Analyst, got %v", me)
	}

	// Verify seeded users list with filter_term.
	rec = doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/users?filter_term=alice", "simverse_custom_box_tok", nil)
	if rec.Code != http.StatusOK || int(decodeMap(t, rec)["total_count"].(float64)) != 1 {
		t.Fatalf("expected 1 filtered user, got %d %s", rec.Code, rec.Body.String())
	}

	// Verify seeded file download.
	rec = doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/files/400100/content", "simverse_custom_box_tok", nil)
	if rec.Code != http.StatusOK || rec.Body.String() != "dept,budget\neng,500000\n" {
		t.Fatalf("unexpected seeded file content: %d %q", rec.Code, rec.Body.String())
	}

	// Verify seeded task & collaboration.
	rec = doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/files/400100/tasks", "simverse_custom_box_tok", nil)
	if rec.Code != http.StatusOK || int(decodeMap(t, rec)["total_count"].(float64)) != 1 {
		t.Fatalf("expected 1 seeded task, got %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/folders/300100/collaborations", "simverse_custom_box_tok", nil)
	if rec.Code != http.StatusOK || int(decodeMap(t, rec)["total_count"].(float64)) != 1 {
		t.Fatalf("expected 1 seeded collaboration, got %d %s", rec.Code, rec.Body.String())
	}

	// Reset clears all seeded state and custom tokens.
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("reset failed: %v", err)
	}
	rec = doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/users/me", "simverse_custom_box_tok", nil)
	assertBoxError(t, rec, http.StatusUnauthorized, "unauthorized")

	// Default token and root folder remain functional after Reset.
	rec = doJSON(t, h, http.MethodGet, "https://api.box.simverse/2.0/folders/0/items", DefaultBearerToken, nil)
	if rec.Code != http.StatusOK || int(decodeMap(t, rec)["total_count"].(float64)) != 0 {
		t.Fatalf("expected empty root folder after reset, got %d %s", rec.Code, rec.Body.String())
	}
}

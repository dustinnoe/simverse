package confluence

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func newTestTwin(t *testing.T) (*Twin, *store.Store) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "confluence.db")
	st, err := store.Open(ctx, "sqlite://"+dbPath)
	if err != nil {
		t.Fatalf("open sqlite store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return New("simverse", st), st
}

func basicHeader(email, token string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(email+":"+token))
}

func doReq(t *testing.T, h http.Handler, method, target, authHeader string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rBody io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			rBody = strings.NewReader(v)
		case []byte:
			rBody = bytes.NewReader(v)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal request body: %v", err)
			}
			rBody = bytes.NewReader(b)
		}
	}
	req := httptest.NewRequest(method, target, rBody)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeJSONMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("unmarshal response (%d): %v\nbody: %s", rec.Code, err, rec.Body.String())
	}
	return m
}

func assertConfluenceError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantCode string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("expected HTTP %d, got %d: %s", wantStatus, rec.Code, rec.Body.String())
	}
	var env ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode error envelope: %v\nbody: %s", err, rec.Body.String())
	}
	if len(env.Errors) == 0 {
		t.Fatalf("expected non-empty errors array, got: %s", rec.Body.String())
	}
	if env.Errors[0].Status != wantStatus {
		t.Fatalf("expected error status %d, got %d", wantStatus, env.Errors[0].Status)
	}
	if wantCode != "" && env.Errors[0].Code != wantCode {
		t.Fatalf("expected error code %q, got %q", wantCode, env.Errors[0].Code)
	}
	if env.Errors[0].Title == "" {
		t.Fatalf("expected non-empty error title")
	}
}

func TestMetadataAndHealth(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "confluence" {
		t.Fatalf("expected name 'confluence', got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 1 || hosts[0] != "confluence.simverse" {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}

	rec := doReq(t, tw.Handler(), http.MethodGet, "/status", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /status, got %d", rec.Code)
	}
	m := decodeJSONMap(t, rec)
	if m["state"] != "RUNNING" {
		t.Fatalf("expected state RUNNING, got %v", m["state"])
	}
}

func TestAuthenticationSchemesOAuthAndRevocation(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()

	// 1. Missing auth -> 401 with Confluence error JSON envelope
	rec := doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces", "", nil)
	assertConfluenceError(t, rec, http.StatusUnauthorized, "UNAUTHORIZED")

	// 2. Wrong scheme -> 401
	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces", "Token "+defaultBearerToken, nil)
	assertConfluenceError(t, rec, http.StatusUnauthorized, "UNAUTHORIZED")

	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces", defaultBearerToken, nil)
	assertConfluenceError(t, rec, http.StatusUnauthorized, "UNAUTHORIZED")

	// 3. Cross-scheme misuse (Basic token as Bearer, Bearer token as Basic, OAuth client as Basic) -> 401
	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces", "Bearer "+defaultBasicToken, nil)
	assertConfluenceError(t, rec, http.StatusUnauthorized, "UNAUTHORIZED")

	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces", basicHeader(defaultBasicEmail, defaultBearerToken), nil)
	assertConfluenceError(t, rec, http.StatusUnauthorized, "UNAUTHORIZED")

	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces", basicHeader(defaultClientID, defaultClientSec), nil)
	assertConfluenceError(t, rec, http.StatusUnauthorized, "UNAUTHORIZED")

	// 4. Invalid token / wrong password -> 401
	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces", "Bearer not-a-valid-token", nil)
	assertConfluenceError(t, rec, http.StatusUnauthorized, "UNAUTHORIZED")

	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces", basicHeader(defaultBasicEmail, "wrong-password"), nil)
	assertConfluenceError(t, rec, http.StatusUnauthorized, "UNAUTHORIZED")

	// 5. Valid default Basic Auth -> 200
	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces", basicHeader(defaultBasicEmail, defaultBasicToken), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default basic auth, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. Valid default Bearer Auth -> 200
	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces", "Bearer "+defaultBearerToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default bearer auth, got %d: %s", rec.Code, rec.Body.String())
	}

	// 7. OAuth 2.0 token exchange (client_credentials + refresh_token)
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", defaultClientID)
	form.Set("client_secret", defaultClientSec)
	oauthReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	oauthReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	oauthRec := httptest.NewRecorder()
	h.ServeHTTP(oauthRec, oauthReq)
	if oauthRec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /oauth/token, got %d: %s", oauthRec.Code, oauthRec.Body.String())
	}
	tokResp := decodeJSONMap(t, oauthRec)
	accessTok, _ := tokResp["access_token"].(string)
	refreshTok, _ := tokResp["refresh_token"].(string)
	if accessTok == "" || refreshTok == "" {
		t.Fatalf("expected access_token and refresh_token, got: %+v", tokResp)
	}

	// Use minted OAuth access token as Bearer
	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces", "Bearer "+accessTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with minted oauth access token, got %d: %s", rec.Code, rec.Body.String())
	}

	// Refresh token grant
	refForm := url.Values{}
	refForm.Set("grant_type", "refresh_token")
	refForm.Set("refresh_token", refreshTok)
	refReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(refForm.Encode()))
	refReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	refRec := httptest.NewRecorder()
	h.ServeHTTP(refRec, refReq)
	if refRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on refresh_token grant, got %d: %s", refRec.Code, refRec.Body.String())
	}

	// 8. Revoke minted access token via /oauth/revoke -> subsequent API calls fail with 401
	rec = doReq(t, h, http.MethodPost, "/oauth/revoke", basicHeader(defaultClientID, defaultClientSec), map[string]any{
		"token": accessTok,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /oauth/revoke, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces", "Bearer "+accessTok, nil)
	assertConfluenceError(t, rec, http.StatusUnauthorized, "UNAUTHORIZED")

	// Revoke default bearer token and verify it fails
	rec = doReq(t, h, http.MethodPost, "/oauth/revoke", basicHeader(defaultBasicEmail, defaultBasicToken), map[string]any{
		"token": defaultBearerToken,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 revoking default bearer token, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces", "Bearer "+defaultBearerToken, nil)
	assertConfluenceError(t, rec, http.StatusUnauthorized, "UNAUTHORIZED")

	// 9. Seeded custom credentials (both Bearer token and Basic API key)
	err := tw.Seed(context.Background(), map[string]any{
		"tokens": []any{
			map[string]any{"token": "custom-pat-999", "owner": "alice", "email": "alice@acme.simverse"},
		},
		"api_keys": []any{
			map[string]any{"email": "bob@acme.simverse", "token": "ATATT3xBobCustomKey", "owner": "bob"},
		},
	})
	if err != nil {
		t.Fatalf("seed custom creds: %v", err)
	}
	rec = doReq(t, h, http.MethodGet, "/wiki/rest/api/user/current", "Bearer custom-pat-999", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with custom PAT, got %d: %s", rec.Code, rec.Body.String())
	}
	if decodeJSONMap(t, rec)["email"] != "alice@acme.simverse" {
		t.Fatalf("unexpected current user for alice PAT: %s", rec.Body.String())
	}
	rec = doReq(t, h, http.MethodGet, "/wiki/rest/api/user/current", basicHeader("bob@acme.simverse", "ATATT3xBobCustomKey"), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with custom Basic API key, got %d: %s", rec.Code, rec.Body.String())
	}
	if decodeJSONMap(t, rec)["email"] != "bob@acme.simverse" {
		t.Fatalf("unexpected current user for bob Basic auth: %s", rec.Body.String())
	}
}

func TestSpacesFilteringAndCursorPagination(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	auth := basicHeader(defaultBasicEmail, defaultBasicToken)

	// Create 3 spaces (including using /api/v2 convenience alias without /wiki)
	createSpace := func(path string, payload map[string]any) Space {
		rec := doReq(t, h, http.MethodPost, path, auth, payload)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create space failed (%d): %s", rec.Code, rec.Body.String())
		}
		var sp Space
		if err := json.Unmarshal(rec.Body.Bytes(), &sp); err != nil {
			t.Fatalf("decode space: %v", err)
		}
		return sp
	}

	spEng := createSpace("/wiki/api/v2/spaces", map[string]any{
		"key":         "ENG",
		"name":        "Engineering",
		"type":        "global",
		"status":      "current",
		"description": map[string]any{"plain": map[string]any{"value": "Engineering docs", "representation": "plain"}},
	})
	spSec := createSpace("/api/v2/spaces", map[string]any{
		"key":         "SEC",
		"name":        "Security",
		"type":        "global",
		"status":      "current",
		"description": "Security policies",
	})
	spOld := createSpace("/wiki/api/v2/spaces", map[string]any{
		"key":    "OLD",
		"name":   "Archived Space",
		"type":   "personal",
		"status": "archived",
	})

	// Duplicate key -> 409
	rec := doReq(t, h, http.MethodPost, "/wiki/api/v2/spaces", auth, map[string]any{"key": "eng", "name": "Dup"})
	assertConfluenceError(t, rec, http.StatusConflict, "CONFLICT")

	// Missing key -> 400
	rec = doReq(t, h, http.MethodPost, "/wiki/api/v2/spaces", auth, map[string]any{"name": "No Key"})
	assertConfluenceError(t, rec, http.StatusBadRequest, "BAD_REQUEST")

	// Get by ID + 404
	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces/"+spEng.ID, auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get space by ID failed: %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces/999999", auth, nil)
	assertConfluenceError(t, rec, http.StatusNotFound, "NOT_FOUND")

	// Filter by keys, type, status
	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces?keys=ENG,SEC", auth, nil)
	m := decodeJSONMap(t, rec)
	results := m["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("expected 2 spaces for keys=ENG,SEC, got %d", len(results))
	}

	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces?type=personal&status=archived", auth, nil)
	results = decodeJSONMap(t, rec)["results"].([]any)
	if len(results) != 1 || results[0].(map[string]any)["id"] != spOld.ID {
		t.Fatalf("unexpected filtered archived personal space: %v", results)
	}

	// Cursor pagination (limit=2 -> 2 items + next link -> 1 item + no next link)
	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces?limit=2", auth, nil)
	p1 := decodeJSONMap(t, rec)
	if len(p1["results"].([]any)) != 2 {
		t.Fatalf("expected 2 items on page 1, got %d", len(p1["results"].([]any)))
	}
	links := p1["_links"].(map[string]any)
	nextURL, _ := links["next"].(string)
	if nextURL == "" {
		t.Fatalf("expected _links.next cursor on page 1")
	}

	rec = doReq(t, h, http.MethodGet, nextURL, auth, nil)
	p2 := decodeJSONMap(t, rec)
	if len(p2["results"].([]any)) != 1 {
		t.Fatalf("expected 1 item on page 2, got %d", len(p2["results"].([]any)))
	}
	if _, hasNext := p2["_links"].(map[string]any)["next"]; hasNext {
		t.Fatalf("expected no _links.next on final page")
	}

	// Malformed cursor -> 400
	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces?cursor=!!!invalid!!!", auth, nil)
	assertConfluenceError(t, rec, http.StatusBadRequest, "BAD_REQUEST")

	_ = spSec
}

func TestPagesCRUDAndOptimisticVersionConflict(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	auth := "Bearer " + defaultBearerToken

	// Create space first
	spRec := doReq(t, h, http.MethodPost, "/wiki/api/v2/spaces", auth, map[string]any{
		"key":  "OPS",
		"name": "Operations",
	})
	var sp Space
	_ = json.Unmarshal(spRec.Body.Bytes(), &sp)

	// Missing spaceId -> 400; unknown spaceId -> 404
	rec := doReq(t, h, http.MethodPost, "/wiki/api/v2/pages", auth, map[string]any{"title": "Orphan"})
	assertConfluenceError(t, rec, http.StatusBadRequest, "BAD_REQUEST")

	rec = doReq(t, h, http.MethodPost, "/wiki/api/v2/pages", auth, map[string]any{"spaceId": "does-not-exist", "title": "Orphan"})
	assertConfluenceError(t, rec, http.StatusNotFound, "NOT_FOUND")

	// Create parent page with body.storage.value format
	rec = doReq(t, h, http.MethodPost, "/wiki/api/v2/pages", auth, map[string]any{
		"spaceId": sp.ID,
		"title":   "Incident Runbook",
		"status":  "current",
		"body": map[string]any{
			"storage": map[string]any{
				"representation": "storage",
				"value":          "<p>Initial triage steps</p>",
			},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create page failed (%d): %s", rec.Code, rec.Body.String())
	}
	var parentPage Page
	_ = json.Unmarshal(rec.Body.Bytes(), &parentPage)
	if parentPage.Version.Number != 1 || parentPage.Body.Storage == nil || parentPage.Body.Storage.Value != "<p>Initial triage steps</p>" {
		t.Fatalf("unexpected created page: %+v", parentPage)
	}

	// Create child page using flat v2 body format and /api/v2 alias
	rec = doReq(t, h, http.MethodPost, "/api/v2/pages", auth, map[string]any{
		"spaceId":  sp.ID,
		"parentId": parentPage.ID,
		"title":    "Database Failover",
		"status":   "draft",
		"body": map[string]any{
			"representation": "storage",
			"value":          "<p>Promote replica</p>",
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create child page failed (%d): %s", rec.Code, rec.Body.String())
	}
	var childPage Page
	_ = json.Unmarshal(rec.Body.Bytes(), &childPage)
	if childPage.ParentID == nil || *childPage.ParentID != parentPage.ID {
		t.Fatalf("expected parentId %s, got %v", parentPage.ID, childPage.ParentID)
	}

	// List pages via /spaces/{id}/pages and /pages with filters
	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces/"+sp.ID+"/pages", auth, nil)
	if rec.Code != http.StatusOK || len(decodeJSONMap(t, rec)["results"].([]any)) != 2 {
		t.Fatalf("expected 2 pages in space, got (%d): %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/pages?space-id="+sp.ID+"&status=draft&title=Database+Failover", auth, nil)
	if rec.Code != http.StatusOK || len(decodeJSONMap(t, rec)["results"].([]any)) != 1 {
		t.Fatalf("expected 1 filtered draft page, got (%d): %s", rec.Code, rec.Body.String())
	}

	// PUT without version -> 400
	rec = doReq(t, h, http.MethodPut, "/wiki/api/v2/pages/"+parentPage.ID, auth, map[string]any{
		"title": "No Version",
	})
	assertConfluenceError(t, rec, http.StatusBadRequest, "BAD_REQUEST")

	// PUT with stale version (1 when current is 1) -> 409 CONFLICT
	rec = doReq(t, h, http.MethodPut, "/wiki/api/v2/pages/"+parentPage.ID, auth, map[string]any{
		"title":   "Stale Update",
		"version": map[string]any{"number": 1},
	})
	assertConfluenceError(t, rec, http.StatusConflict, "CONFLICT")

	// PUT with skipped version (3 when current is 1) -> 409 CONFLICT
	rec = doReq(t, h, http.MethodPut, "/wiki/api/v2/pages/"+parentPage.ID, auth, map[string]any{
		"title":   "Skipped Version",
		"version": map[string]any{"number": 3},
	})
	assertConfluenceError(t, rec, http.StatusConflict, "CONFLICT")

	// PUT with exact next version (2) -> 200 OK
	rec = doReq(t, h, http.MethodPut, "/wiki/api/v2/pages/"+parentPage.ID, auth, map[string]any{
		"title": "Incident Runbook v2",
		"body": map[string]any{
			"storage": map[string]any{
				"representation": "storage",
				"value":          "<p>Updated rollback procedure</p>",
			},
		},
		"version": map[string]any{"number": 2, "message": "Added rollback steps"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on version 2 update, got %d: %s", rec.Code, rec.Body.String())
	}
	var updated Page
	_ = json.Unmarshal(rec.Body.Bytes(), &updated)
	if updated.Version.Number != 2 || updated.Version.Message != "Added rollback steps" || updated.Title != "Incident Runbook v2" {
		t.Fatalf("unexpected updated page: %+v", updated)
	}

	// Re-submitting version 2 now triggers 409 CONFLICT
	rec = doReq(t, h, http.MethodPut, "/wiki/api/v2/pages/"+parentPage.ID, auth, map[string]any{
		"title":   "Concurrent overwrite",
		"version": map[string]any{"number": 2},
	})
	assertConfluenceError(t, rec, http.StatusConflict, "CONFLICT")

	// DELETE page -> 204, subsequent GET -> 404
	rec = doReq(t, h, http.MethodDelete, "/wiki/api/v2/pages/"+childPage.ID, auth, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on delete page, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/pages/"+childPage.ID, auth, nil)
	assertConfluenceError(t, rec, http.StatusNotFound, "NOT_FOUND")
}

func TestFooterCommentsLabelsAndCQLSearch(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	auth := basicHeader(defaultBasicEmail, defaultBasicToken)

	// Seed spaces and pages
	err := tw.Seed(context.Background(), map[string]any{
		"spaces": []any{
			map[string]any{"id": "1001", "key": "ENG", "name": "Engineering"},
			map[string]any{"id": "1002", "key": "SEC", "name": "Security"},
		},
		"pages": []any{
			map[string]any{
				"id":        "2001",
				"space_key": "ENG",
				"title":     "Kubernetes Upgrade Runbook",
				"body":      "<p>Drain worker nodes before upgrading etcd and kube-apiserver.</p>",
				"labels":    []string{"kubernetes", "runbook"},
			},
			map[string]any{
				"id":        "2002",
				"space_key": "SEC",
				"title":     "Token Rotation Policy",
				"body":      "<p>Rotate all API tokens every 90 days and revoke leaked keys immediately.</p>",
				"labels":    []string{"security", "policy"},
			},
		},
	})
	if err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	// Footer comments: POST via page sub-resource and via top-level /footer-comments
	rec := doReq(t, h, http.MethodPost, "/wiki/api/v2/pages/2001/footer-comments", auth, map[string]any{
		"body": map[string]any{
			"storage": map[string]any{"value": "<p>Verified on staging cluster.</p>"},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create page footer comment failed (%d): %s", rec.Code, rec.Body.String())
	}
	var c1 FooterComment
	_ = json.Unmarshal(rec.Body.Bytes(), &c1)

	rec = doReq(t, h, http.MethodPost, "/wiki/api/v2/footer-comments", auth, map[string]any{
		"pageId":          "2001",
		"parentCommentId": c1.ID,
		"body":            map[string]any{"representation": "storage", "value": "<p>Thanks, merging to prod runbook.</p>"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create top-level footer comment failed (%d): %s", rec.Code, rec.Body.String())
	}
	var c2 FooterComment
	_ = json.Unmarshal(rec.Body.Bytes(), &c2)

	// GET page footer comments & top-level footer comments
	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/pages/2001/footer-comments", auth, nil)
	if rec.Code != http.StatusOK || len(decodeJSONMap(t, rec)["results"].([]any)) != 2 {
		t.Fatalf("expected 2 footer comments on page 2001, got (%d): %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/footer-comments?page-id=2001", auth, nil)
	if rec.Code != http.StatusOK || len(decodeJSONMap(t, rec)["results"].([]any)) != 2 {
		t.Fatalf("expected 2 footer comments from collection filter, got (%d): %s", rec.Code, rec.Body.String())
	}

	// Update and delete a footer comment
	rec = doReq(t, h, http.MethodPut, "/wiki/api/v2/footer-comments/"+c2.ID, auth, map[string]any{
		"body":    map[string]any{"value": "<p>Updated reply</p>"},
		"version": map[string]any{"number": 2},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update footer comment failed (%d): %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, http.MethodDelete, "/wiki/api/v2/footer-comments/"+c2.ID, auth, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete footer comment failed (%d)", rec.Code)
	}

	// Labels: POST single, POST array (with duplicate), GET, DELETE by path & by query
	rec = doReq(t, h, http.MethodPost, "/wiki/api/v2/pages/2001/labels", auth, map[string]any{
		"name":   "production",
		"prefix": "global",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("add single label failed (%d): %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, http.MethodPost, "/wiki/api/v2/pages/2001/labels", auth, []map[string]any{
		{"name": "production", "prefix": "global"}, // duplicate ignored
		{"name": "tier-1", "prefix": "team"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("add array labels failed (%d): %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/pages/2001/labels", auth, nil)
	lbls := decodeJSONMap(t, rec)["results"].([]any)
	if len(lbls) != 4 { // kubernetes, runbook, production, tier-1
		t.Fatalf("expected 4 labels on page 2001, got %d: %s", len(lbls), rec.Body.String())
	}

	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/pages/2001/labels?prefix=team", auth, nil)
	if len(decodeJSONMap(t, rec)["results"].([]any)) != 1 {
		t.Fatalf("expected 1 team label, got: %s", rec.Body.String())
	}

	// DELETE label by path
	rec = doReq(t, h, http.MethodDelete, "/wiki/api/v2/pages/2001/labels/tier-1", auth, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete label by path failed: %d", rec.Code)
	}
	// DELETE label by query param
	rec = doReq(t, h, http.MethodDelete, "/wiki/api/v2/pages/2001/labels?name=production", auth, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete label by query failed: %d", rec.Code)
	}
	// Deleting missing label -> 404
	rec = doReq(t, h, http.MethodDelete, "/wiki/api/v2/pages/2001/labels/nonexistent", auth, nil)
	assertConfluenceError(t, rec, http.StatusNotFound, "NOT_FOUND")

	// CQL Search tests
	search := func(cql string) []any {
		u := "/wiki/rest/api/search?cql=" + url.QueryEscape(cql)
		r := doReq(t, h, http.MethodGet, u, auth, nil)
		if r.Code != http.StatusOK {
			t.Fatalf("CQL search %q failed (%d): %s", cql, r.Code, r.Body.String())
		}
		return decodeJSONMap(t, r)["results"].([]any)
	}

	// space = ENG AND type = page
	if got := search(`space = ENG AND type = page`); len(got) != 1 {
		t.Fatalf("expected 1 result for space=ENG AND type=page, got %d", len(got))
	}
	// title ~ "Runbook" (matches page + comment "Re: Kubernetes Upgrade Runbook") and narrowed by type = page
	if got := search(`title ~ "Runbook" AND type = page`); len(got) != 1 {
		t.Fatalf("expected 1 page result for title ~ Runbook AND type = page, got %d", len(got))
	}
	if got := search(`title ~ "Runbook"`); len(got) != 2 {
		t.Fatalf("expected 2 results (page + comment) for title ~ Runbook, got %d", len(got))
	}
	// text ~ "etcd" (inside HTML body)
	if got := search(`text ~ "etcd" AND type = page`); len(got) != 1 {
		t.Fatalf("expected 1 result for text ~ etcd, got %d", len(got))
	}
	// label = "security"
	if got := search(`label = "security"`); len(got) != 1 {
		t.Fatalf("expected 1 result for label = security, got %d", len(got))
	}
	// OR + IN + ORDER BY
	if got := search(`space IN (ENG, SEC) AND type = page ORDER BY lastModified DESC`); len(got) != 2 {
		t.Fatalf("expected 2 results for space IN (ENG, SEC), got %d", len(got))
	}
	// Comment search
	if got := search(`type = comment AND text ~ "staging"`); len(got) != 1 {
		t.Fatalf("expected 1 comment result, got %d", len(got))
	}
	// Alias without /wiki prefix
	rec = doReq(t, h, http.MethodGet, "/rest/api/search?cql="+url.QueryEscape(`label = "runbook"`), auth, nil)
	if rec.Code != http.StatusOK || len(decodeJSONMap(t, rec)["results"].([]any)) != 1 {
		t.Fatalf("expected /rest/api/search alias to return 1 result, got (%d): %s", rec.Code, rec.Body.String())
	}

	// Missing/malformed CQL -> 400
	rec = doReq(t, h, http.MethodGet, "/wiki/rest/api/search", auth, nil)
	assertConfluenceError(t, rec, http.StatusBadRequest, "BAD_REQUEST")

	rec = doReq(t, h, http.MethodGet, "/wiki/rest/api/search?cql="+url.QueryEscape(`title ~ "unterminated`), auth, nil)
	assertConfluenceError(t, rec, http.StatusBadRequest, "BAD_REQUEST")
}

func TestSignedWebhookDelivery(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	auth := "Bearer " + defaultBearerToken

	type receivedHook struct {
		Event     string
		Signature string
		Body      []byte
	}
	ch := make(chan receivedHook, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ch <- receivedHook{
			Event:     r.Header.Get("X-Confluence-Event"),
			Signature: r.Header.Get("X-Hub-Signature"),
			Body:      body,
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	secret := "confluence-wh-secret-42"
	rec := doReq(t, h, http.MethodPost, "/wiki/rest/webhooks/1.0/webhook", auth, map[string]any{
		"name":   "Page Audit Hook",
		"url":    srv.URL,
		"events": []string{"page_created"},
		"secret": secret,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create webhook failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Create space + page to trigger page_created
	spRec := doReq(t, h, http.MethodPost, "/wiki/api/v2/spaces", auth, map[string]any{"key": "WH", "name": "Webhook Space"})
	var sp Space
	_ = json.Unmarshal(spRec.Body.Bytes(), &sp)

	pRec := doReq(t, h, http.MethodPost, "/wiki/api/v2/pages", auth, map[string]any{
		"spaceId": sp.ID,
		"title":   "Webhook Trigger Page",
		"body":    map[string]any{"storage": map[string]any{"value": "<p>Hello hook</p>"}},
	})
	if pRec.Code != http.StatusCreated {
		t.Fatalf("create page failed (%d): %s", pRec.Code, pRec.Body.String())
	}

	select {
	case got := <-ch:
		if got.Event != "page_created" {
			t.Fatalf("expected event page_created, got %q", got.Event)
		}
		wantSig := "sha256=" + saasutil.HMACSHA256Hex(secret, got.Body)
		if got.Signature != wantSig {
			t.Fatalf("signature mismatch:\ngot:  %s\nwant: %s", got.Signature, wantSig)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for webhook delivery")
	}

	// Wait briefly for async delivery persistence, then inspect deliveries endpoint
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/webhooks/deliveries", auth, nil)
		if rec.Code == http.StatusOK && len(decodeJSONMap(t, rec)["results"].([]any)) >= 1 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("expected recorded webhook delivery in /wiki/api/v2/webhooks/deliveries")
}

func TestSeedSnapshotRollbackAndReset(t *testing.T) {
	tw, st := newTestTwin(t)
	h := tw.Handler()
	ctx := context.Background()
	auth := basicHeader(defaultBasicEmail, defaultBasicToken)

	if err := tw.Seed(ctx, map[string]any{
		"spaces": []any{
			map[string]any{"id": "5001", "key": "ARCH", "name": "Architecture"},
		},
		"pages": []any{
			map[string]any{"id": "6001", "space_key": "ARCH", "title": "System Overview", "body": "<p>v1</p>"},
		},
		"footer_comments": []any{
			map[string]any{"id": "7001", "page_id": "6001", "body": "<p>Looks good</p>"},
		},
	}); err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	// Save snapshot
	if _, err := st.SaveSnapshot(ctx, "baseline"); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}

	// Mutate page to v2
	rec := doReq(t, h, http.MethodPut, "/wiki/api/v2/pages/6001", auth, map[string]any{
		"title":   "System Overview Modified",
		"version": map[string]any{"number": 2},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update page failed: %d", rec.Code)
	}

	// Restore snapshot -> page reverts to v1
	if _, err := st.RestoreSnapshot(ctx, "baseline"); err != nil {
		t.Fatalf("restore snapshot: %v", err)
	}
	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/pages/6001", auth, nil)
	var restored Page
	_ = json.Unmarshal(rec.Body.Bytes(), &restored)
	if restored.Title != "System Overview" || restored.Version.Number != 1 {
		t.Fatalf("expected page restored to v1, got %+v", restored)
	}

	// Reset clears all persisted records while default auth stays active
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("reset failed: %v", err)
	}
	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/spaces", auth, nil)
	if rec.Code != http.StatusOK || len(decodeJSONMap(t, rec)["results"].([]any)) != 0 {
		t.Fatalf("expected 0 spaces after reset, got (%d): %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, http.MethodGet, "/wiki/api/v2/pages/6001", auth, nil)
	assertConfluenceError(t, rec, http.StatusNotFound, "NOT_FOUND")
}

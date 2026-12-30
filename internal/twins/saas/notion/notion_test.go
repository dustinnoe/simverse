package notion_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/notion"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func newTestTwin(t *testing.T) (*notion.Twin, *store.Store) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "notion.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return notion.New("simverse", st), st
}

func doReq(t *testing.T, tw *notion.Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rBody = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rBody)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, req)
	return rec
}

func authHeaders(token, version string) map[string]string {
	h := map[string]string{}
	if token != "" {
		h["Authorization"] = "Bearer " + token
	}
	if version != "" {
		h["Notion-Version"] = version
	}
	return h
}

func defaultHeaders() map[string]string {
	return authHeaders(notion.DefaultBearerToken, "2022-06-28")
}

func basicHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode JSON (status %d): %v\nbody: %s", rec.Code, err, rec.Body.String())
	}
	return m
}

func TestMetadataAndHealth(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "notion" {
		t.Fatalf("expected name notion, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "notion.simverse" || hosts[1] != "api.notion.simverse" {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}
	rec := doReq(t, tw, http.MethodGet, "/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on root health, got %d", rec.Code)
	}
}

func TestAuthenticationAndVersionEnforcement(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. Missing Authorization header -> 401 with exact Notion error envelope
	rec := doReq(t, tw, http.MethodGet, "/v1/users/me", nil, map[string]string{"Notion-Version": "2022-06-28"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on missing auth, got %d: %s", rec.Code, rec.Body.String())
	}
	errEnv := decodeMap(t, rec)
	if errEnv["object"] != "error" || errEnv["code"] != "unauthorized" || errEnv["status"] != float64(401) {
		t.Fatalf("unexpected 401 envelope: %v", errEnv)
	}

	// 2. Wrong Authorization scheme (Basic instead of Bearer) -> 401
	rec = doReq(t, tw, http.MethodGet, "/v1/users/me", nil, map[string]string{
		"Authorization":  basicHeader(notion.DefaultOAuthClientID, notion.DefaultOAuthClientSecret),
		"Notion-Version": "2022-06-28",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong auth scheme, got %d", rec.Code)
	}

	// 3. Invalid Bearer token -> 401
	rec = doReq(t, tw, http.MethodGet, "/v1/users/me", nil, authHeaders("ntn_invalid_token", "2022-06-28"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on invalid token, got %d", rec.Code)
	}

	// 4. Valid Bearer token but missing Notion-Version -> 400 missing_version
	rec = doReq(t, tw, http.MethodGet, "/v1/users/me", nil, authHeaders(notion.DefaultBearerToken, ""))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing Notion-Version, got %d: %s", rec.Code, rec.Body.String())
	}
	errEnv = decodeMap(t, rec)
	if errEnv["object"] != "error" || errEnv["code"] != "missing_version" || errEnv["message"] != "Notion-Version header is required." {
		t.Fatalf("unexpected missing_version envelope: %v", errEnv)
	}

	// 5. Valid default Bearer token (ntn_...) with 2022-06-28 -> 200
	rec = doReq(t, tw, http.MethodGet, "/v1/users/me", nil, authHeaders(notion.DefaultBearerToken, "2022-06-28"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default token, got %d: %s", rec.Code, rec.Body.String())
	}
	me := decodeMap(t, rec)
	if me["object"] != "user" || me["type"] != "bot" {
		t.Fatalf("unexpected /v1/users/me payload: %v", me)
	}

	// 6. Valid legacy alias Bearer token (secret_...) with 2025-09-03 -> 200
	rec = doReq(t, tw, http.MethodGet, "/v1/users/me", nil, authHeaders(notion.DefaultLegacyBearerToken, "2025-09-03"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with legacy secret_ token, got %d: %s", rec.Code, rec.Body.String())
	}

	// 7. Seeded custom credential and revoked credential
	if err := tw.Seed(context.Background(), map[string]any{
		"tokens": []map[string]any{
			{"id": "custom-tok", "token": "ntn_custom_seed_token", "owner": "sec-bot"},
			{"id": "revoked-tok", "token": "ntn_revoked_token", "owner": "old-bot", "revoked": true},
		},
	}); err != nil {
		t.Fatalf("seed custom tokens: %v", err)
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/users/me", nil, authHeaders("ntn_custom_seed_token", "2022-06-28"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded custom token, got %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/users/me", nil, authHeaders("ntn_revoked_token", "2022-06-28"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with revoked token, got %d", rec.Code)
	}
}

func TestOAuth2TokenExchangeRefreshAndRevoke(t *testing.T) {
	tw, _ := newTestTwin(t)

	// Missing Basic auth -> 401
	rec := doReq(t, tw, http.MethodPost, "/v1/oauth/token", map[string]any{
		"grant_type": "authorization_code",
		"code":       "code_123",
	}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Basic auth, got %d", rec.Code)
	}

	// Wrong Basic secret -> 401
	rec = doReq(t, tw, http.MethodPost, "/v1/oauth/token", map[string]any{
		"grant_type": "authorization_code",
		"code":       "code_123",
	}, map[string]string{"Authorization": basicHeader(notion.DefaultOAuthClientID, "wrong-secret")})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong Basic secret, got %d", rec.Code)
	}

	// Missing authorization code -> 400
	rec = doReq(t, tw, http.MethodPost, "/v1/oauth/token", map[string]any{
		"grant_type": "authorization_code",
	}, map[string]string{"Authorization": basicHeader(notion.DefaultOAuthClientID, notion.DefaultOAuthClientSecret)})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without code, got %d", rec.Code)
	}

	// Valid authorization_code exchange (no Notion-Version required on /v1/oauth/token)
	rec = doReq(t, tw, http.MethodPost, "/v1/oauth/token", map[string]any{
		"grant_type":   "authorization_code",
		"code":         "authz_code_42",
		"redirect_uri": "https://app.simverse/callback",
	}, map[string]string{"Authorization": basicHeader(notion.DefaultOAuthClientID, notion.DefaultOAuthClientSecret)})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on OAuth token exchange, got %d: %s", rec.Code, rec.Body.String())
	}
	tokResp := decodeMap(t, rec)
	accessToken, _ := tokResp["access_token"].(string)
	refreshToken, _ := tokResp["refresh_token"].(string)
	if !strings.HasPrefix(accessToken, "ntn_") || refreshToken == "" {
		t.Fatalf("unexpected oauth tokens: %v", tokResp)
	}
	if tokResp["bot_id"] == "" || tokResp["workspace_id"] == "" || tokResp["workspace_name"] == "" {
		t.Fatalf("missing Notion OAuth metadata fields: %v", tokResp)
	}

	// Minted OAuth access_token works on protected endpoints
	rec = doReq(t, tw, http.MethodGet, "/v1/users/me", nil, authHeaders(accessToken, "2022-06-28"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected minted oauth token to work, got %d: %s", rec.Code, rec.Body.String())
	}

	// Refresh token flow
	rec = doReq(t, tw, http.MethodPost, "/v1/oauth/token", map[string]any{
		"grant_type":    "refresh_token",
		"refresh_token": refreshToken,
	}, map[string]string{"Authorization": basicHeader(notion.DefaultOAuthClientID, notion.DefaultOAuthClientSecret)})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on refresh_token grant, got %d: %s", rec.Code, rec.Body.String())
	}
	refreshed := decodeMap(t, rec)
	newAccess, _ := refreshed["access_token"].(string)
	if newAccess == "" || newAccess == accessToken {
		t.Fatalf("expected new distinct access token from refresh: %v", refreshed)
	}

	// Revoke original access token via POST /v1/oauth/revoke
	rec = doReq(t, tw, http.MethodPost, "/v1/oauth/revoke", map[string]any{
		"token": accessToken,
	}, map[string]string{"Authorization": basicHeader(notion.DefaultOAuthClientID, notion.DefaultOAuthClientSecret)})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on revoke, got %d: %s", rec.Code, rec.Body.String())
	}
	// Revoked token must now return 401
	rec = doReq(t, tw, http.MethodGet, "/v1/users/me", nil, authHeaders(accessToken, "2022-06-28"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after revocation, got %d", rec.Code)
	}
}

func TestUsersEndpoints(t *testing.T) {
	tw, _ := newTestTwin(t)
	if err := tw.Seed(context.Background(), map[string]any{
		"users": []map[string]any{
			{"id": "user-alice", "type": "person", "name": "Alice Engineer", "person": map[string]any{"email": "alice@acme.simverse"}},
		},
	}); err != nil {
		t.Fatalf("seed users: %v", err)
	}

	rec := doReq(t, tw, http.MethodGet, "/v1/users", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/users failed: %d %s", rec.Code, rec.Body.String())
	}
	list := decodeMap(t, rec)
	results, _ := list["results"].([]any)
	if len(results) < 3 {
		t.Fatalf("expected at least 3 users (seeded + defaults), got %d", len(results))
	}

	rec = doReq(t, tw, http.MethodGet, "/v1/users/user-alice", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/users/user-alice failed: %d", rec.Code)
	}
	alice := decodeMap(t, rec)
	if alice["name"] != "Alice Engineer" {
		t.Fatalf("unexpected user: %v", alice)
	}

	rec = doReq(t, tw, http.MethodGet, "/v1/users/nonexistent", nil, defaultHeaders())
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown user, got %d", rec.Code)
	}
}

func TestDatabasesPagesBlocksQuerySearchAndComments(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultHeaders()

	// 1. Create a top-level root page under workspace
	rec := doReq(t, tw, http.MethodPost, "/v1/pages", map[string]any{
		"parent": map[string]any{"type": "workspace", "workspace": true},
		"properties": map[string]any{
			"title": map[string]any{
				"title": []map[string]any{{"text": map[string]any{"content": "Engineering Wiki"}}},
			},
		},
		"children": []map[string]any{
			{
				"object": "block",
				"type":   "heading_1",
				"heading_1": map[string]any{
					"rich_text": []map[string]any{{"text": map[string]any{"content": "Overview"}}},
				},
			},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/pages failed: %d %s", rec.Code, rec.Body.String())
	}
	rootPage := decodeMap(t, rec)
	rootPageID := rootPage["id"].(string)

	// 2. Create a database under rootPage
	rec = doReq(t, tw, http.MethodPost, "/v1/databases", map[string]any{
		"parent": map[string]any{"type": "page_id", "page_id": rootPageID},
		"title":  []map[string]any{{"text": map[string]any{"content": "Incident Tracker"}}},
		"properties": map[string]any{
			"Name":     map[string]any{"title": map[string]any{}},
			"Severity": map[string]any{"select": map[string]any{}},
			"Status":   map[string]any{"status": map[string]any{}},
			"Resolved": map[string]any{"checkbox": map[string]any{}},
			"Priority": map[string]any{"number": map[string]any{}},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/databases failed: %d %s", rec.Code, rec.Body.String())
	}
	db := decodeMap(t, rec)
	dbID := db["id"].(string)

	// GET & PATCH database
	rec = doReq(t, tw, http.MethodGet, "/v1/databases/"+dbID, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/databases failed: %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodPatch, "/v1/databases/"+dbID, map[string]any{
		"title": []map[string]any{{"text": map[string]any{"content": "Security Incident Tracker"}}},
		"properties": map[string]any{
			"Tags": map[string]any{"multi_select": map[string]any{}},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH /v1/databases failed: %d %s", rec.Code, rec.Body.String())
	}
	updatedDB := decodeMap(t, rec)
	dbProps := updatedDB["properties"].(map[string]any)
	if _, hasTags := dbProps["Tags"]; !hasTags {
		t.Fatalf("expected Tags property added to database schema: %v", dbProps)
	}

	// 3. Create 3 pages in the database
	createRow := func(title, severity, status string, resolved bool, priority float64) string {
		r := doReq(t, tw, http.MethodPost, "/v1/pages", map[string]any{
			"parent": map[string]any{"database_id": dbID},
			"properties": map[string]any{
				"Name":     map[string]any{"title": []map[string]any{{"text": map[string]any{"content": title}}}},
				"Severity": map[string]any{"select": map[string]any{"name": severity}},
				"Status":   map[string]any{"status": map[string]any{"name": status}},
				"Resolved": map[string]any{"checkbox": resolved},
				"Priority": map[string]any{"number": priority},
			},
		}, h)
		if r.Code != http.StatusOK {
			t.Fatalf("create row %q failed: %d %s", title, r.Code, r.Body.String())
		}
		return decodeMap(t, r)["id"].(string)
	}

	p1 := createRow("SSH Key Leak", "Critical", "In Progress", false, 1)
	p2 := createRow("TLS Cert Expiry", "High", "Done", true, 2)
	p3 := createRow("Firewall Rule Drift", "Critical", "Not Started", false, 3)

	// 4. GET page, GET page property (paginated title + scalar select), PATCH page
	rec = doReq(t, tw, http.MethodGet, "/v1/pages/"+p1, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/pages failed: %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/pages/"+p1+"/properties/title", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET page title property failed: %d %s", rec.Code, rec.Body.String())
	}
	titleProp := decodeMap(t, rec)
	if titleProp["object"] != "list" || len(titleProp["results"].([]any)) != 1 {
		t.Fatalf("unexpected title property response: %v", titleProp)
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/pages/"+p1+"/properties/Severity", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET page select property failed: %d %s", rec.Code, rec.Body.String())
	}
	sevProp := decodeMap(t, rec)
	if sevProp["object"] != "property_item" || sevProp["select"].(map[string]any)["name"] != "Critical" {
		t.Fatalf("unexpected select property response: %v", sevProp)
	}

	// Update p3 status & archive test later
	rec = doReq(t, tw, http.MethodPatch, "/v1/pages/"+p3, map[string]any{
		"properties": map[string]any{
			"Status": map[string]any{"status": map[string]any{"name": "In Progress"}},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH /v1/pages failed: %d", rec.Code)
	}

	// 5. Query database with compound filter (select + checkbox) and descending sort + pagination
	rec = doReq(t, tw, http.MethodPost, "/v1/databases/"+dbID+"/query", map[string]any{
		"filter": map[string]any{
			"and": []map[string]any{
				{"property": "Severity", "select": map[string]any{"equals": "Critical"}},
				{"property": "Resolved", "checkbox": map[string]any{"equals": false}},
			},
		},
		"sorts": []map[string]any{
			{"property": "Priority", "direction": "descending"},
		},
		"page_size": 1,
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/databases/{id}/query failed: %d %s", rec.Code, rec.Body.String())
	}
	q1 := decodeMap(t, rec)
	if q1["object"] != "list" || q1["has_more"] != true || q1["next_cursor"] == nil {
		t.Fatalf("expected paginated query result with has_more=true: %v", q1)
	}
	res1 := q1["results"].([]any)
	if len(res1) != 1 || res1[0].(map[string]any)["id"] != p3 {
		t.Fatalf("expected p3 first when sorted by Priority desc, got %v", res1)
	}

	// Fetch second page with start_cursor
	rec = doReq(t, tw, http.MethodPost, "/v1/databases/"+dbID+"/query", map[string]any{
		"filter": map[string]any{
			"and": []map[string]any{
				{"property": "Severity", "select": map[string]any{"equals": "Critical"}},
				{"property": "Resolved", "checkbox": map[string]any{"equals": false}},
			},
		},
		"sorts": []map[string]any{
			{"property": "Priority", "direction": "descending"},
		},
		"page_size":    1,
		"start_cursor": q1["next_cursor"],
	}, h)
	q2 := decodeMap(t, rec)
	res2 := q2["results"].([]any)
	if q2["has_more"] != false || len(res2) != 1 || res2[0].(map[string]any)["id"] != p1 {
		t.Fatalf("expected p1 on page 2 with has_more=false, got %v", q2)
	}

	// Query with title contains and status equals
	rec = doReq(t, tw, http.MethodPost, "/v1/databases/"+dbID+"/query", map[string]any{
		"filter": map[string]any{
			"and": []map[string]any{
				{"property": "Name", "title": map[string]any{"contains": "cert"}},
				{"property": "Status", "status": map[string]any{"equals": "Done"}},
			},
		},
	}, h)
	q3 := decodeMap(t, rec)
	if len(q3["results"].([]any)) != 1 || q3["results"].([]any)[0].(map[string]any)["id"] != p2 {
		t.Fatalf("expected p2 from title+status query, got %v", q3)
	}

	// Archive p2 and verify it's excluded from subsequent database queries
	rec = doReq(t, tw, http.MethodPatch, "/v1/pages/"+p2, map[string]any{"in_trash": true}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("archive page failed: %d", rec.Code)
	}
	archivedPage := decodeMap(t, rec)
	if archivedPage["archived"] != true || archivedPage["in_trash"] != true {
		t.Fatalf("expected both archived and in_trash true: %v", archivedPage)
	}
	rec = doReq(t, tw, http.MethodPost, "/v1/databases/"+dbID+"/query", map[string]any{}, h)
	if len(decodeMap(t, rec)["results"].([]any)) != 2 {
		t.Fatalf("expected archived page excluded from database query")
	}

	// 6. Blocks lifecycle: list children, append children, get, patch, delete
	rec = doReq(t, tw, http.MethodGet, "/v1/blocks/"+rootPageID+"/children", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET block children failed: %d", rec.Code)
	}
	initBlocks := decodeMap(t, rec)["results"].([]any)
	if len(initBlocks) != 1 {
		t.Fatalf("expected 1 initial child block on root page, got %d", len(initBlocks))
	}
	firstBlockID := initBlocks[0].(map[string]any)["id"].(string)

	rec = doReq(t, tw, http.MethodPatch, "/v1/blocks/"+rootPageID+"/children", map[string]any{
		"children": []map[string]any{
			{
				"object": "block",
				"type":   "paragraph",
				"paragraph": map[string]any{
					"rich_text": []map[string]any{{"text": map[string]any{"content": "Step 1: Isolate host"}}},
				},
			},
			{
				"object": "block",
				"type":   "to_do",
				"to_do": map[string]any{
					"rich_text": []map[string]any{{"text": map[string]any{"content": "Rotate keys"}}},
					"checked":   false,
				},
			},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH block children failed: %d %s", rec.Code, rec.Body.String())
	}
	appended := decodeMap(t, rec)["results"].([]any)
	if len(appended) != 2 {
		t.Fatalf("expected 2 appended blocks, got %d", len(appended))
	}
	todoID := appended[1].(map[string]any)["id"].(string)

	// PATCH todo block to checked=true
	rec = doReq(t, tw, http.MethodPatch, "/v1/blocks/"+todoID, map[string]any{
		"to_do": map[string]any{"checked": true},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH block failed: %d %s", rec.Code, rec.Body.String())
	}
	patchedTodo := decodeMap(t, rec)
	if patchedTodo["to_do"].(map[string]any)["checked"] != true {
		t.Fatalf("expected todo checked=true: %v", patchedTodo)
	}

	// GET block
	rec = doReq(t, tw, http.MethodGet, "/v1/blocks/"+firstBlockID, nil, h)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["type"] != "heading_1" {
		t.Fatalf("GET block failed: %d %s", rec.Code, rec.Body.String())
	}

	// DELETE block (archives it and hides it from children list)
	rec = doReq(t, tw, http.MethodDelete, "/v1/blocks/"+todoID, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE block failed: %d", rec.Code)
	}
	if decodeMap(t, rec)["archived"] != true {
		t.Fatalf("expected deleted block to have archived=true")
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/blocks/"+rootPageID+"/children", nil, h)
	if len(decodeMap(t, rec)["results"].([]any)) != 2 {
		t.Fatalf("expected 2 remaining active children after delete")
	}

	// 7. Search (filter by database, filter by page, query string, invalid filter -> 400)
	rec = doReq(t, tw, http.MethodPost, "/v1/search", map[string]any{
		"query":  "Incident",
		"filter": map[string]any{"property": "object", "value": "database"},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/search failed: %d %s", rec.Code, rec.Body.String())
	}
	searchDBs := decodeMap(t, rec)["results"].([]any)
	if len(searchDBs) != 1 || searchDBs[0].(map[string]any)["id"] != dbID {
		t.Fatalf("expected Security Incident Tracker DB in search, got %v", searchDBs)
	}

	rec = doReq(t, tw, http.MethodPost, "/v1/search", map[string]any{
		"query":     "SSH",
		"filter":    map[string]any{"property": "object", "value": "page"},
		"page_size": 10,
	}, h)
	searchPages := decodeMap(t, rec)["results"].([]any)
	if len(searchPages) != 1 || searchPages[0].(map[string]any)["id"] != p1 {
		t.Fatalf("expected SSH Key Leak page in search, got %v", searchPages)
	}

	rec = doReq(t, tw, http.MethodPost, "/v1/search", map[string]any{
		"filter": map[string]any{"property": "object", "value": "invalid_type"},
	}, h)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid search filter, got %d", rec.Code)
	}

	// 8. Comments: create comment, reply via discussion_id, list comments, error cases
	rec = doReq(t, tw, http.MethodPost, "/v1/comments", map[string]any{
		"parent":    map[string]any{"page_id": p1},
		"rich_text": []map[string]any{{"text": map[string]any{"content": "Investigating root cause now."}}},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/comments failed: %d %s", rec.Code, rec.Body.String())
	}
	c1 := decodeMap(t, rec)
	discussionID := c1["discussion_id"].(string)

	// Reply in same discussion_id without repeating parent
	rec = doReq(t, tw, http.MethodPost, "/v1/comments", map[string]any{
		"discussion_id": discussionID,
		"rich_text":     []map[string]any{{"text": map[string]any{"content": "Key rotated and revoked."}}},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/comments reply failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, tw, http.MethodGet, "/v1/comments?block_id="+p1, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/comments failed: %d %s", rec.Code, rec.Body.String())
	}
	comments := decodeMap(t, rec)["results"].([]any)
	if len(comments) != 2 {
		t.Fatalf("expected 2 comments on page p1, got %d", len(comments))
	}

	// Missing block_id query param -> 400
	rec = doReq(t, tw, http.MethodGet, "/v1/comments", nil, h)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing block_id, got %d", rec.Code)
	}

	// Unknown page -> 404
	rec = doReq(t, tw, http.MethodGet, "/v1/pages/00000000-0000-0000-0000-000000000999", nil, h)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown page, got %d", rec.Code)
	}
}

func TestWebhooksDeliveryAndSignature(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultHeaders()

	type receivedHook struct {
		Sig   string
		Event string
		Body  []byte
	}
	ch := make(chan receivedHook, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ch <- receivedHook{
			Sig:   r.Header.Get("X-Notion-Signature"),
			Event: r.Header.Get("X-Notion-Event"),
			Body:  b,
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	secret := "whsec_notion_test_secret"
	rec := doReq(t, tw, http.MethodPost, "/v1/webhooks", map[string]any{
		"url":                srv.URL,
		"verification_token": secret,
		"events":             []string{"page.created"},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/webhooks failed: %d %s", rec.Code, rec.Body.String())
	}

	// Trigger page.created
	rec = doReq(t, tw, http.MethodPost, "/v1/pages", map[string]any{
		"parent": map[string]any{"type": "workspace", "workspace": true},
		"properties": map[string]any{
			"title": map[string]any{"title": []map[string]any{{"text": map[string]any{"content": "Webhook Trigger Page"}}}},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/pages failed: %d", rec.Code)
	}

	select {
	case got := <-ch:
		wantSig := "sha256=" + saasutil.HMACSHA256Hex(secret, got.Body)
		if got.Sig != wantSig {
			t.Fatalf("signature mismatch: got %q, want %q", got.Sig, wantSig)
		}
		if got.Event != "page.created" {
			t.Fatalf("unexpected event header: %q", got.Event)
		}
		var payload map[string]any
		if err := json.Unmarshal(got.Body, &payload); err != nil {
			t.Fatalf("unmarshal webhook body: %v", err)
		}
		if payload["type"] != "page.created" {
			t.Fatalf("unexpected payload type: %v", payload["type"])
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Notion webhook delivery")
	}
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"auth": map[string]any{
			"tokens": []string{"ntn_seeded_team_token"},
		},
		"databases": []map[string]any{
			{
				"id":     "db-runbooks",
				"title":  []map[string]any{{"text": map[string]any{"content": "Runbooks"}}},
				"parent": map[string]any{"type": "workspace", "workspace": true},
				"properties": map[string]any{
					"Name": map[string]any{"title": map[string]any{}},
				},
			},
		},
		"pages": []map[string]any{
			{
				"id":     "page-rb-1",
				"parent": map[string]any{"database_id": "db-runbooks"},
				"properties": map[string]any{
					"Name": map[string]any{"title": []map[string]any{{"text": map[string]any{"content": "Rotate Prod DB Creds"}}}},
				},
			},
		},
		"blocks": []map[string]any{
			{
				"id":        "blk-1",
				"parent_id": "page-rb-1",
				"type":      "paragraph",
				"paragraph": map[string]any{
					"rich_text": []map[string]any{{"text": map[string]any{"content": "Run rotation script"}}},
				},
			},
		},
		"comments": []map[string]any{
			{
				"parent":    map[string]any{"page_id": "page-rb-1"},
				"rich_text": []map[string]any{{"text": map[string]any{"content": "Verified in staging"}}},
			},
		},
	})
	if err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	// Verify seeded data accessible with seeded token
	seededHeaders := authHeaders("ntn_seeded_team_token", "2022-06-28")
	rec := doReq(t, tw, http.MethodGet, "/v1/pages/page-rb-1", nil, seededHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected seeded page 200, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/blocks/page-rb-1/children", nil, seededHeaders)
	if len(decodeMap(t, rec)["results"].([]any)) != 1 {
		t.Fatalf("expected 1 seeded block")
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/comments?block_id=page-rb-1", nil, seededHeaders)
	if len(decodeMap(t, rec)["results"].([]any)) != 1 {
		t.Fatalf("expected 1 seeded comment")
	}

	// Reset clears all seeded state and seeded credentials
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("reset failed: %v", err)
	}

	// Seeded token should no longer validate
	rec = doReq(t, tw, http.MethodGet, "/v1/users/me", nil, seededHeaders)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for seeded token after reset, got %d", rec.Code)
	}
	// Built-in default token still works, and seeded page is gone
	rec = doReq(t, tw, http.MethodGet, "/v1/pages/page-rb-1", nil, defaultHeaders())
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for seeded page after reset, got %d", rec.Code)
	}
}

func TestUUIDNormalizationNestedBlocksAfterAndSchemaRemoval(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultHeaders()

	// Create database with schema property to remove later
	rec := doReq(t, tw, http.MethodPost, "/v1/databases", map[string]any{
		"parent": map[string]any{"type": "workspace", "workspace": true},
		"title":  []map[string]any{{"text": map[string]any{"content": "Tasks"}}},
		"properties": map[string]any{
			"Name":  map[string]any{"title": map[string]any{}},
			"Score": map[string]any{"number": map[string]any{}},
			"Tags":  map[string]any{"multi_select": map[string]any{}},
			"Temp":  map[string]any{"rich_text": map[string]any{}},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create db failed: %d %s", rec.Code, rec.Body.String())
	}
	dbID := decodeMap(t, rec)["id"].(string)

	// Remove "Temp" property by setting it to null
	rec = doReq(t, tw, http.MethodPatch, "/v1/databases/"+dbID, map[string]any{
		"properties": map[string]any{"Temp": nil},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch db failed: %d", rec.Code)
	}
	if _, exists := decodeMap(t, rec)["properties"].(map[string]any)["Temp"]; exists {
		t.Fatalf("expected Temp property to be removed from schema")
	}

	// Create page using unhyphenated database ID
	compactDBID := strings.ReplaceAll(dbID, "-", "")
	rec = doReq(t, tw, http.MethodPost, "/v1/pages", map[string]any{
		"parent": map[string]any{"database_id": compactDBID},
		"properties": map[string]any{
			"Name":  map[string]any{"title": []map[string]any{{"text": map[string]any{"content": "Alpha Task"}}}},
			"Score": map[string]any{"number": 95},
			"Tags":  map[string]any{"multi_select": []map[string]any{{"name": "backend"}, {"name": "urgent"}}},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create page with compact db id failed: %d %s", rec.Code, rec.Body.String())
	}
	pageID := decodeMap(t, rec)["id"].(string)

	// Fetch page using unhyphenated UUID
	compactPageID := strings.ReplaceAll(pageID, "-", "")
	rec = doReq(t, tw, http.MethodGet, "/v1/pages/"+compactPageID, nil, h)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["id"] != pageID {
		t.Fatalf("expected compact UUID lookup to resolve canonical page: %d %s", rec.Code, rec.Body.String())
	}

	// Query with OR filter (number > 90 OR multi_select contains "urgent")
	rec = doReq(t, tw, http.MethodPost, "/v1/databases/"+compactDBID+"/query", map[string]any{
		"filter": map[string]any{
			"or": []map[string]any{
				{"property": "Score", "number": map[string]any{"greater_than": 90}},
				{"property": "Tags", "multi_select": map[string]any{"contains": "urgent"}},
			},
		},
	}, h)
	if rec.Code != http.StatusOK || len(decodeMap(t, rec)["results"].([]any)) != 1 {
		t.Fatalf("expected 1 match for OR query: %d %s", rec.Code, rec.Body.String())
	}

	// Append 2 blocks (one toggle with nested child), then insert a block "after" the first block
	rec = doReq(t, tw, http.MethodPatch, "/v1/blocks/"+pageID+"/children", map[string]any{
		"children": []map[string]any{
			{
				"type": "toggle",
				"toggle": map[string]any{
					"rich_text": []map[string]any{{"text": map[string]any{"content": "Details"}}},
					"children": []map[string]any{
						{
							"type":      "paragraph",
							"paragraph": map[string]any{"rich_text": []map[string]any{{"text": map[string]any{"content": "Nested content"}}}},
						},
					},
				},
			},
			{
				"type":      "paragraph",
				"paragraph": map[string]any{"rich_text": []map[string]any{{"text": map[string]any{"content": "Third"}}}},
			},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("append children failed: %d %s", rec.Code, rec.Body.String())
	}
	res := decodeMap(t, rec)["results"].([]any)
	toggleID := res[0].(map[string]any)["id"].(string)
	if res[0].(map[string]any)["has_children"] != true {
		t.Fatalf("expected toggle block to have has_children=true")
	}

	// Verify nested child under toggle
	rec = doReq(t, tw, http.MethodGet, "/v1/blocks/"+toggleID+"/children", nil, h)
	if rec.Code != http.StatusOK || len(decodeMap(t, rec)["results"].([]any)) != 1 {
		t.Fatalf("expected 1 nested child under toggle block: %d %s", rec.Code, rec.Body.String())
	}

	// Insert "Second" right after toggleID
	rec = doReq(t, tw, http.MethodPatch, "/v1/blocks/"+pageID+"/children", map[string]any{
		"after": toggleID,
		"children": []map[string]any{
			{
				"type":      "paragraph",
				"paragraph": map[string]any{"rich_text": []map[string]any{{"text": map[string]any{"content": "Second"}}}},
			},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("insert after failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/blocks/"+pageID+"/children", nil, h)
	ordered := decodeMap(t, rec)["results"].([]any)
	if len(ordered) != 3 {
		t.Fatalf("expected 3 ordered children, got %d", len(ordered))
	}
	midText := ordered[1].(map[string]any)["paragraph"].(map[string]any)["rich_text"].([]any)[0].(map[string]any)["plain_text"]
	if midText != "Second" {
		t.Fatalf("expected middle block to be 'Second', got %v", midText)
	}
}

package clickup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
)

func newTestTwin(t *testing.T) (*Twin, *store.Store) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "clickup.db")
	st, err := store.Open(ctx, "sqlite://"+dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return New("simverse", st), st
}

func doReq(t *testing.T, h http.Handler, method, path, authHeader string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	contentType := ""
	switch v := body.(type) {
	case nil:
	case string:
		reader = strings.NewReader(v)
		contentType = "application/x-www-form-urlencoded"
	default:
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(b)
		contentType = "application/json"
	}
	req := httptest.NewRequest(method, "https://api.clickup.simverse"+path, reader)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func decodeMap(t *testing.T, rr *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON (status=%d, body=%q): %v", rr.Code, rr.Body.String(), err)
	}
	return out
}

func assertClickUpError(t *testing.T, rr *httptest.ResponseRecorder, wantStatus int, wantECODE string) {
	t.Helper()
	if rr.Code != wantStatus {
		t.Fatalf("expected status %d, got %d: %s", wantStatus, rr.Code, rr.Body.String())
	}
	m := decodeMap(t, rr)
	if m["ECODE"] != wantECODE {
		t.Fatalf("expected ECODE=%q, got %v (body=%s)", wantECODE, m["ECODE"], rr.Body.String())
	}
	if msg, _ := m["err"].(string); msg == "" {
		t.Fatalf("expected non-empty err field, got %v", m)
	}
}

func TestIdentityAndHostnames(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "clickup" {
		t.Fatalf("expected name clickup, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "clickup.simverse" || hosts[1] != "api.clickup.simverse" {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}
	// Root service check
	rr := doReq(t, tw.Handler(), http.MethodGet, "/", "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on root health, got %d", rr.Code)
	}
	m := decodeMap(t, rr)
	if m["service"] != "simverse-clickup" {
		t.Fatalf("unexpected root payload: %v", m)
	}
}

func TestAuthenticationAndOAuth2(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()

	// 1. Missing Authorization header -> 401 OAUTH_017
	rr := doReq(t, h, http.MethodGet, "/api/v2/user", "", nil)
	assertClickUpError(t, rr, http.StatusUnauthorized, "OAUTH_017")
	if decodeMap(t, rr)["err"] != "Authorization header required" {
		t.Fatalf("unexpected missing auth message: %s", rr.Body.String())
	}
	assertClickUpError(t, doReq(t, h, http.MethodGet, "/api/v2/team", "", nil), http.StatusUnauthorized, "OAUTH_017")

	// 2. Wrong schemes -> 401 OAUTH_025
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(DefaultPersonalToken+":"))
	assertClickUpError(t, doReq(t, h, http.MethodGet, "/api/v2/user", basic, nil), http.StatusUnauthorized, "OAUTH_025")
	assertClickUpError(t, doReq(t, h, http.MethodGet, "/api/v2/user", "Token "+DefaultPersonalToken, nil), http.StatusUnauthorized, "OAUTH_025")
	// Personal API token passed with Bearer scheme should be rejected as wrong scheme
	assertClickUpError(t, doReq(t, h, http.MethodGet, "/api/v2/user", "Bearer "+DefaultPersonalToken, nil), http.StatusUnauthorized, "OAUTH_025")

	// 3. Invalid token (raw and Bearer) -> 401 OAUTH_025
	assertClickUpError(t, doReq(t, h, http.MethodGet, "/api/v2/user", "pk_invalid_token", nil), http.StatusUnauthorized, "OAUTH_025")
	assertClickUpError(t, doReq(t, h, http.MethodGet, "/api/v2/user", "Bearer cu_invalid_token", nil), http.StatusUnauthorized, "OAUTH_025")

	// 4. Valid default Personal API Token (raw header, no Bearer) -> 200
	rr = doReq(t, h, http.MethodGet, "/api/v2/user", DefaultPersonalToken, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 with default personal token, got %d: %s", rr.Code, rr.Body.String())
	}
	userResp := decodeMap(t, rr)
	uObj := userResp["user"].(map[string]any)
	if int(uObj["id"].(float64)) != DefaultUserID {
		t.Fatalf("expected default user id %d, got %v", DefaultUserID, uObj["id"])
	}

	// 5. OAuth 2.0 native ClickUp query parameter exchange (no grant_type)
	q := url.Values{}
	q.Set("client_id", DefaultOAuthClientID)
	q.Set("client_secret", DefaultOAuthClientSecret)
	q.Set("code", "auth_code_123")
	rr = doReq(t, h, http.MethodPost, "/api/v2/oauth/token?"+q.Encode(), "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on native oauth exchange, got %d: %s", rr.Code, rr.Body.String())
	}
	tokResp := decodeMap(t, rr)
	accessTok, _ := tokResp["access_token"].(string)
	refreshTok, _ := tokResp["refresh_token"].(string)
	if accessTok == "" || refreshTok == "" {
		t.Fatalf("expected access_token and refresh_token, got %v", tokResp)
	}

	// Minted OAuth access token works with Authorization: Bearer <token>
	rr = doReq(t, h, http.MethodGet, "/api/v2/team", "Bearer "+accessTok, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 with Bearer oauth token, got %d: %s", rr.Code, rr.Body.String())
	}
	// Minted OAuth access token without Bearer prefix should be rejected
	assertClickUpError(t, doReq(t, h, http.MethodGet, "/api/v2/team", accessTok, nil), http.StatusUnauthorized, "OAUTH_025")

	// 6. OAuth 2.0 JSON body with client_credentials
	rr = doReq(t, h, http.MethodPost, "/api/v2/oauth/token", "", map[string]any{
		"grant_type":    "client_credentials",
		"client_id":     DefaultOAuthClientID,
		"client_secret": DefaultOAuthClientSecret,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on client_credentials grant, got %d: %s", rr.Code, rr.Body.String())
	}
	ccTok, _ := decodeMap(t, rr)["access_token"].(string)
	if ccTok == "" {
		t.Fatalf("missing client_credentials access_token")
	}
	if rr := doReq(t, h, http.MethodGet, "/api/v2/user", "Bearer "+ccTok, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 with client_credentials token, got %d", rr.Code)
	}

	// 7. OAuth 2.0 refresh_token grant
	rr = doReq(t, h, http.MethodPost, "/api/v2/oauth/token", "", map[string]any{
		"grant_type":    "refresh_token",
		"refresh_token": refreshTok,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on refresh_token grant, got %d: %s", rr.Code, rr.Body.String())
	}
	refreshedTok, _ := decodeMap(t, rr)["access_token"].(string)
	if rr := doReq(t, h, http.MethodGet, "/api/v2/user", "Bearer "+refreshedTok, nil); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 with refreshed token, got %d", rr.Code)
	}

	// Invalid client secret -> 401 OAUTH_014
	rr = doReq(t, h, http.MethodPost, "/api/v2/oauth/token", "", map[string]any{
		"client_id":     DefaultOAuthClientID,
		"client_secret": "wrong-secret",
		"code":          "abc",
	})
	assertClickUpError(t, rr, http.StatusUnauthorized, "OAUTH_014")

	// Missing code -> 400 OAUTH_001
	rr = doReq(t, h, http.MethodPost, "/api/v2/oauth/token", "", map[string]any{
		"client_id":     DefaultOAuthClientID,
		"client_secret": DefaultOAuthClientSecret,
	})
	assertClickUpError(t, rr, http.StatusBadRequest, "OAUTH_001")

	// 8. Revoked token -> 401 OAUTH_025
	revoked, err := tw.auth.RevokeByToken(context.Background(), accessTok)
	if err != nil || !revoked {
		t.Fatalf("expected access token to be revoked: revoked=%v err=%v", revoked, err)
	}
	assertClickUpError(t, doReq(t, h, http.MethodGet, "/api/v2/user", "Bearer "+accessTok, nil), http.StatusUnauthorized, "OAUTH_025")

	// 9. Seeded custom personal token & custom bearer token
	err = tw.Seed(context.Background(), map[string]any{
		"tokens": []any{
			map[string]any{
				"id":    "custom-pk",
				"token": "pk_seeded_custom_999",
				"owner": "Alice Ops",
				"email": "alice@acme.simverse",
			},
			map[string]any{
				"id":    "custom-bearer",
				"kind":  "bearer",
				"token": "cu_seeded_oauth_777",
				"owner": "Bot Runner",
				"email": "bot@acme.simverse",
			},
		},
	})
	if err != nil {
		t.Fatalf("seed custom tokens: %v", err)
	}
	rr = doReq(t, h, http.MethodGet, "/api/v2/user", "pk_seeded_custom_999", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded personal token, got %d: %s", rr.Code, rr.Body.String())
	}
	if decodeMap(t, rr)["user"].(map[string]any)["email"] != "alice@acme.simverse" {
		t.Fatalf("expected seeded user email, got %s", rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, "/api/v2/user", "Bearer cu_seeded_oauth_777", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded bearer token, got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestHierarchySpacesFoldersLists(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	auth := DefaultPersonalToken

	// Default team exists
	rr := doReq(t, h, http.MethodGet, "/api/v2/team", auth, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /team failed: %d %s", rr.Code, rr.Body.String())
	}
	teams := decodeMap(t, rr)["teams"].([]any)
	if len(teams) != 1 || teams[0].(map[string]any)["id"] != DefaultTeamID {
		t.Fatalf("unexpected default teams: %v", teams)
	}

	// Create Space
	rr = doReq(t, h, http.MethodPost, "/api/v2/team/"+DefaultTeamID+"/space", auth, map[string]any{
		"name":               "Platform Engineering",
		"multiple_assignees": true,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("POST space failed: %d %s", rr.Code, rr.Body.String())
	}
	space := decodeMap(t, rr)
	spaceID := space["id"].(string)
	if space["name"] != "Platform Engineering" {
		t.Fatalf("unexpected space name: %v", space["name"])
	}

	// Validation: empty space name -> 400
	assertClickUpError(t, doReq(t, h, http.MethodPost, "/api/v2/team/"+DefaultTeamID+"/space", auth, map[string]any{"name": ""}), http.StatusBadRequest, "PROJ_002")
	// Unknown team -> 404
	assertClickUpError(t, doReq(t, h, http.MethodGet, "/api/v2/team/nonexistent/space", auth, nil), http.StatusNotFound, "TEAM_001")

	// List, Get, Update Space
	rr = doReq(t, h, http.MethodGet, "/api/v2/team/"+DefaultTeamID+"/space", auth, nil)
	if len(decodeMap(t, rr)["spaces"].([]any)) != 1 {
		t.Fatalf("expected 1 space, got %s", rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, "/api/v2/space/"+spaceID, auth, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET space failed: %d", rr.Code)
	}
	rr = doReq(t, h, http.MethodPut, "/api/v2/space/"+spaceID, auth, map[string]any{"name": "Core Infrastructure"})
	if rr.Code != http.StatusOK || decodeMap(t, rr)["name"] != "Core Infrastructure" {
		t.Fatalf("PUT space failed: %d %s", rr.Code, rr.Body.String())
	}

	// Create Folder inside Space
	rr = doReq(t, h, http.MethodPost, "/api/v2/space/"+spaceID+"/folder", auth, map[string]any{"name": "Q4 Security"})
	if rr.Code != http.StatusOK {
		t.Fatalf("POST folder failed: %d %s", rr.Code, rr.Body.String())
	}
	folderID := decodeMap(t, rr)["id"].(string)

	// Update Folder
	rr = doReq(t, h, http.MethodPut, "/api/v2/folder/"+folderID, auth, map[string]any{"name": "Q4 SecOps"})
	if rr.Code != http.StatusOK || decodeMap(t, rr)["name"] != "Q4 SecOps" {
		t.Fatalf("PUT folder failed: %d %s", rr.Code, rr.Body.String())
	}

	// Create List inside Folder
	rr = doReq(t, h, http.MethodPost, "/api/v2/folder/"+folderID+"/list", auth, map[string]any{
		"name":     "Incident Response",
		"content":  "Active IR runbooks",
		"priority": 1,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("POST folder list failed: %d %s", rr.Code, rr.Body.String())
	}
	folderListID := decodeMap(t, rr)["id"].(string)

	// Create Folderless List directly inside Space
	rr = doReq(t, h, http.MethodPost, "/api/v2/space/"+spaceID+"/list", auth, map[string]any{
		"name": "Backlog",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("POST folderless list failed: %d %s", rr.Code, rr.Body.String())
	}
	folderlessList := decodeMap(t, rr)
	folderlessListID := folderlessList["id"].(string)
	if folderlessList["folder"].(map[string]any)["hidden"] != true {
		t.Fatalf("expected folderless list folder.hidden=true, got %v", folderlessList["folder"])
	}

	// Verify folder lists vs folderless lists separation
	rr = doReq(t, h, http.MethodGet, "/api/v2/folder/"+folderID+"/list", auth, nil)
	if lists := decodeMap(t, rr)["lists"].([]any); len(lists) != 1 || lists[0].(map[string]any)["id"] != folderListID {
		t.Fatalf("unexpected folder lists: %v", lists)
	}
	rr = doReq(t, h, http.MethodGet, "/api/v2/space/"+spaceID+"/list", auth, nil)
	if lists := decodeMap(t, rr)["lists"].([]any); len(lists) != 1 || lists[0].(map[string]any)["id"] != folderlessListID {
		t.Fatalf("unexpected folderless lists: %v", lists)
	}

	// Get Folder should hydrate nested lists
	rr = doReq(t, h, http.MethodGet, "/api/v2/folder/"+folderID, auth, nil)
	if len(decodeMap(t, rr)["lists"].([]any)) != 1 {
		t.Fatalf("expected folder to include 1 nested list, got %s", rr.Body.String())
	}

	// Get, Update, Delete List
	rr = doReq(t, h, http.MethodPut, "/api/v2/list/"+folderlessListID, auth, map[string]any{
		"name":    "Triage Backlog",
		"content": "Updated",
	})
	if rr.Code != http.StatusOK || decodeMap(t, rr)["name"] != "Triage Backlog" {
		t.Fatalf("PUT list failed: %d %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodDelete, "/api/v2/list/"+folderlessListID, auth, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("DELETE list failed: %d", rr.Code)
	}
	assertClickUpError(t, doReq(t, h, http.MethodGet, "/api/v2/list/"+folderlessListID, auth, nil), http.StatusNotFound, "SUBCAT_001")

	// Delete Folder and Space
	if rr := doReq(t, h, http.MethodDelete, "/api/v2/folder/"+folderID, auth, nil); rr.Code != http.StatusOK {
		t.Fatalf("DELETE folder failed: %d", rr.Code)
	}
	assertClickUpError(t, doReq(t, h, http.MethodGet, "/api/v2/folder/"+folderID, auth, nil), http.StatusNotFound, "CAT_001")

	if rr := doReq(t, h, http.MethodDelete, "/api/v2/space/"+spaceID, auth, nil); rr.Code != http.StatusOK {
		t.Fatalf("DELETE space failed: %d", rr.Code)
	}
	assertClickUpError(t, doReq(t, h, http.MethodGet, "/api/v2/space/"+spaceID, auth, nil), http.StatusNotFound, "PROJ_001")
}

func TestTasksFilteringCommentsAndChecklists(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	auth := DefaultPersonalToken

	// Setup Space -> List
	sp := decodeMap(t, doReq(t, h, http.MethodPost, "/api/v2/team/"+DefaultTeamID+"/space", auth, map[string]any{"name": "Security"}))
	spaceID := sp["id"].(string)
	lst := decodeMap(t, doReq(t, h, http.MethodPost, "/api/v2/space/"+spaceID+"/list", auth, map[string]any{"name": "Alerts"}))
	listID := lst["id"].(string)

	// Create 3 tasks with different statuses, assignees, priorities, tags, custom fields
	t1 := decodeMap(t, doReq(t, h, http.MethodPost, "/api/v2/list/"+listID+"/task", auth, map[string]any{
		"name":        "Rotate TLS cert",
		"description": "Production ingress cert expires soon",
		"status":      "to do",
		"priority":    1,
		"assignees":   []int{1001, 2002},
		"tags":        []string{"tls", "urgent"},
		"due_date":    1735689600000,
		"custom_fields": []map[string]any{
			{"id": "cf_env", "name": "Environment", "type": "short_text", "value": "prod"},
		},
	}))
	t1ID := t1["id"].(string)
	if t1["priority"].(map[string]any)["priority"] != "urgent" {
		t.Fatalf("expected priority urgent, got %v", t1["priority"])
	}
	if len(t1["assignees"].([]any)) != 2 {
		t.Fatalf("expected 2 assignees, got %v", t1["assignees"])
	}

	t2 := decodeMap(t, doReq(t, h, http.MethodPost, "/api/v2/list/"+listID+"/task", auth, map[string]any{
		"name":      "Audit IAM roles",
		"status":    "in progress",
		"priority":  2,
		"assignees": []int{2002},
		"tags":      []string{"iam"},
	}))
	t2ID := t2["id"].(string)

	t3 := decodeMap(t, doReq(t, h, http.MethodPost, "/api/v2/list/"+listID+"/task", auth, map[string]any{
		"name":      "Patch OpenSSL",
		"status":    "complete",
		"priority":  3,
		"assignees": []int{1001},
		"tags":      []string{"tls"},
	}))
	t3ID := t3["id"].(string)
	if t3["date_closed"] == nil {
		t.Fatalf("expected closed task to have date_closed set")
	}

	// Default list tasks excludes closed tasks
	rr := doReq(t, h, http.MethodGet, "/api/v2/list/"+listID+"/task", auth, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET list tasks failed: %d", rr.Code)
	}
	if tasks := decodeMap(t, rr)["tasks"].([]any); len(tasks) != 2 {
		t.Fatalf("expected 2 open tasks, got %d", len(tasks))
	}

	// include_closed=true returns all 3
	rr = doReq(t, h, http.MethodGet, "/api/v2/list/"+listID+"/task?include_closed=true", auth, nil)
	if tasks := decodeMap(t, rr)["tasks"].([]any); len(tasks) != 3 {
		t.Fatalf("expected 3 tasks with include_closed=true, got %d", len(tasks))
	}

	// Filter by statuses[]
	rr = doReq(t, h, http.MethodGet, "/api/v2/list/"+listID+"/task?statuses[]=in%20progress", auth, nil)
	if tasks := decodeMap(t, rr)["tasks"].([]any); len(tasks) != 1 || tasks[0].(map[string]any)["id"] != t2ID {
		t.Fatalf("unexpected statuses[] filter result: %v", tasks)
	}

	// Filter by assignees[] and tags[]
	rr = doReq(t, h, http.MethodGet, "/api/v2/list/"+listID+"/task?assignees[]=1001&tags[]=tls&include_closed=true", auth, nil)
	if tasks := decodeMap(t, rr)["tasks"].([]any); len(tasks) != 2 {
		t.Fatalf("expected 2 tasks matching assignee 1001 + tag tls, got %d", len(tasks))
	}

	// Pagination via page + limit
	rr = doReq(t, h, http.MethodGet, "/api/v2/list/"+listID+"/task?include_closed=true&limit=2&page=0", auth, nil)
	page0 := decodeMap(t, rr)
	if len(page0["tasks"].([]any)) != 2 || page0["last_page"] != false {
		t.Fatalf("unexpected page 0: %v", page0)
	}
	rr = doReq(t, h, http.MethodGet, "/api/v2/list/"+listID+"/task?include_closed=true&limit=2&page=1", auth, nil)
	page1 := decodeMap(t, rr)
	if len(page1["tasks"].([]any)) != 1 || page1["last_page"] != true {
		t.Fatalf("unexpected page 1: %v", page1)
	}

	// Team-wide filtered tasks: GET /api/v2/team/{team_id}/task
	rr = doReq(t, h, http.MethodGet, "/api/v2/team/"+DefaultTeamID+"/task?tags[]=iam", auth, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET team tasks failed: %d", rr.Code)
	}
	if tasks := decodeMap(t, rr)["tasks"].([]any); len(tasks) != 1 || tasks[0].(map[string]any)["id"] != t2ID {
		t.Fatalf("unexpected team task filter result: %v", tasks)
	}

	// PUT /api/v2/task/{id} with ClickUp's assignees {add, rem}, status transition, custom_fields update
	rr = doReq(t, h, http.MethodPut, "/api/v2/task/"+t1ID, auth, map[string]any{
		"name":        "Rotate TLS cert (DONE)",
		"description": "Rotated and verified",
		"status":      "complete",
		"priority":    2,
		"assignees":   map[string]any{"add": []int{3003}, "rem": []int{2002}},
		"due_date":    1736000000000,
		"tags":        []string{"tls", "verified"},
		"custom_fields": []map[string]any{
			{"id": "cf_env", "value": "prod-us-east"},
		},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT task failed: %d %s", rr.Code, rr.Body.String())
	}
	updated := decodeMap(t, rr)
	if updated["status"].(map[string]any)["type"] != "closed" || updated["date_closed"] == nil {
		t.Fatalf("expected closed status and date_closed, got %v", updated)
	}
	assignees := updated["assignees"].([]any)
	if len(assignees) != 2 {
		t.Fatalf("expected 2 assignees after add/rem, got %v", assignees)
	}
	cfs := updated["custom_fields"].([]any)
	if len(cfs) != 1 || cfs[0].(map[string]any)["value"] != "prod-us-east" {
		t.Fatalf("expected updated custom field, got %v", cfs)
	}

	// Comments: POST & GET /api/v2/task/{id}/comment
	rr = doReq(t, h, http.MethodPost, "/api/v2/task/"+t1ID+"/comment", auth, map[string]any{
		"comment_text": "Certificate verified via openssl s_client",
		"assignee":     1001,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("POST comment failed: %d %s", rr.Code, rr.Body.String())
	}
	cResp := decodeMap(t, rr)
	if cResp["id"] == "" || cResp["hist_id"] == "" {
		t.Fatalf("unexpected comment create response: %v", cResp)
	}
	rr = doReq(t, h, http.MethodGet, "/api/v2/task/"+t1ID+"/comment", auth, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET comments failed: %d", rr.Code)
	}
	comments := decodeMap(t, rr)["comments"].([]any)
	if len(comments) != 1 || comments[0].(map[string]any)["comment_text"] != "Certificate verified via openssl s_client" {
		t.Fatalf("unexpected comments list: %v", comments)
	}

	// Checklists & Checklist Items
	rr = doReq(t, h, http.MethodPost, "/api/v2/task/"+t1ID+"/checklist", auth, map[string]any{
		"name": "Verification Steps",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("POST checklist failed: %d %s", rr.Code, rr.Body.String())
	}
	clID := decodeMap(t, rr)["checklist"].(map[string]any)["id"].(string)

	rr = doReq(t, h, http.MethodPost, "/api/v2/checklist/"+clID+"/checklist_item", auth, map[string]any{
		"name":     "Check chain validity",
		"assignee": 1001,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("POST checklist item failed: %d %s", rr.Code, rr.Body.String())
	}
	clObj := decodeMap(t, rr)["checklist"].(map[string]any)
	if int(clObj["unresolved"].(float64)) != 1 || int(clObj["resolved"].(float64)) != 0 {
		t.Fatalf("expected 1 unresolved / 0 resolved, got %v", clObj)
	}
	itemID := clObj["items"].([]any)[0].(map[string]any)["id"].(string)

	// Resolve checklist item
	rr = doReq(t, h, http.MethodPut, "/api/v2/checklist/"+clID+"/checklist_item/"+itemID, auth, map[string]any{
		"name":     "Check chain validity (OK)",
		"resolved": true,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT checklist item failed: %d %s", rr.Code, rr.Body.String())
	}
	clObj = decodeMap(t, rr)["checklist"].(map[string]any)
	if int(clObj["resolved"].(float64)) != 1 || int(clObj["unresolved"].(float64)) != 0 {
		t.Fatalf("expected 1 resolved / 0 unresolved, got %v", clObj)
	}

	// GET /api/v2/task/{id} hydrates checklists live
	rr = doReq(t, h, http.MethodGet, "/api/v2/task/"+t1ID, auth, nil)
	if cls := decodeMap(t, rr)["checklists"].([]any); len(cls) != 1 {
		t.Fatalf("expected task to hydrate 1 checklist, got %v", cls)
	}

	// Delete task -> 204 No Content, subsequent GET -> 404 ITEM_013
	rr = doReq(t, h, http.MethodDelete, "/api/v2/task/"+t3ID, auth, nil)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on DELETE task, got %d", rr.Code)
	}
	assertClickUpError(t, doReq(t, h, http.MethodGet, "/api/v2/task/"+t3ID, auth, nil), http.StatusNotFound, "ITEM_013")

	// Error cases
	assertClickUpError(t, doReq(t, h, http.MethodPost, "/api/v2/list/"+listID+"/task", auth, map[string]any{"name": ""}), http.StatusBadRequest, "ITEM_001")
	assertClickUpError(t, doReq(t, h, http.MethodPost, "/api/v2/list/missing/task", auth, map[string]any{"name": "x"}), http.StatusNotFound, "SUBCAT_001")
	assertClickUpError(t, doReq(t, h, http.MethodPut, "/api/v2/checklist/missing/checklist_item/missing", auth, map[string]any{"resolved": true}), http.StatusNotFound, "CHKLST_001")
	assertClickUpError(t, doReq(t, h, http.MethodPut, "/api/v2/checklist/"+clID+"/checklist_item/missing", auth, map[string]any{"resolved": true}), http.StatusNotFound, "CHKLST_002")
}

func TestWebhooksDeliveryAndHMACSignature(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	auth := DefaultPersonalToken

	type receivedEvent struct {
		Sig  string
		Body []byte
	}
	var (
		mu       sync.Mutex
		received []receivedEvent
		ch       = make(chan receivedEvent, 16)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ev := receivedEvent{
			Sig:  r.Header.Get("X-Signature"),
			Body: body,
		}
		mu.Lock()
		received = append(received, ev)
		mu.Unlock()
		ch <- ev
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Create webhook
	rr := doReq(t, h, http.MethodPost, "/api/v2/team/"+DefaultTeamID+"/webhook", auth, map[string]any{
		"endpoint": srv.URL,
		"events":   []string{"taskCreated", "taskCommentPosted"},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("POST webhook failed: %d %s", rr.Code, rr.Body.String())
	}
	whResp := decodeMap(t, rr)
	whID := whResp["id"].(string)
	secret := whResp["webhook"].(map[string]any)["secret"].(string)
	if secret == "" {
		t.Fatalf("expected non-empty webhook secret")
	}

	// List webhooks
	rr = doReq(t, h, http.MethodGet, "/api/v2/team/"+DefaultTeamID+"/webhook", auth, nil)
	if hooks := decodeMap(t, rr)["webhooks"].([]any); len(hooks) != 1 {
		t.Fatalf("expected 1 webhook, got %d", len(hooks))
	}

	// Trigger taskCreated and taskCommentPosted
	sp := decodeMap(t, doReq(t, h, http.MethodPost, "/api/v2/team/"+DefaultTeamID+"/space", auth, map[string]any{"name": "Ops"}))
	lst := decodeMap(t, doReq(t, h, http.MethodPost, "/api/v2/space/"+sp["id"].(string)+"/list", auth, map[string]any{"name": "Queue"}))
	tk := decodeMap(t, doReq(t, h, http.MethodPost, "/api/v2/list/"+lst["id"].(string)+"/task", auth, map[string]any{"name": "Investigate alert"}))
	taskID := tk["id"].(string)
	_ = doReq(t, h, http.MethodPost, "/api/v2/task/"+taskID+"/comment", auth, map[string]any{"comment_text": "On it"})

	// Wait for both webhook deliveries and verify HMAC-SHA256 hex X-Signature
	seenEvents := map[string]bool{}
	for i := 0; i < 2; i++ {
		select {
		case ev := <-ch:
			mac := hmac.New(sha256.New, []byte(secret))
			_, _ = mac.Write(ev.Body)
			wantSig := hex.EncodeToString(mac.Sum(nil))
			if ev.Sig != wantSig {
				t.Fatalf("X-Signature mismatch: got %q want %q", ev.Sig, wantSig)
			}
			var payload map[string]any
			if err := json.Unmarshal(ev.Body, &payload); err != nil {
				t.Fatalf("unmarshal webhook payload: %v", err)
			}
			if payload["webhook_id"] != whID || payload["task_id"] != taskID {
				t.Fatalf("unexpected webhook payload: %v", payload)
			}
			seenEvents[payload["event"].(string)] = true
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for webhook event #%d (seen=%v)", i+1, seenEvents)
		}
	}
	if !seenEvents["taskCreated"] || !seenEvents["taskCommentPosted"] {
		t.Fatalf("missing expected webhook events: %v", seenEvents)
	}

	// Update webhook to inactive & verify PUT response
	rr = doReq(t, h, http.MethodPut, "/api/v2/webhook/"+whID, auth, map[string]any{
		"status": "inactive",
		"events": []string{"*"},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT webhook failed: %d %s", rr.Code, rr.Body.String())
	}
	if decodeMap(t, rr)["webhook"].(map[string]any)["health"].(map[string]any)["status"] != "inactive" {
		t.Fatalf("expected webhook status inactive, got %s", rr.Body.String())
	}

	// Delete webhook
	if rr := doReq(t, h, http.MethodDelete, "/api/v2/webhook/"+whID, auth, nil); rr.Code != http.StatusOK {
		t.Fatalf("DELETE webhook failed: %d", rr.Code)
	}
	assertClickUpError(t, doReq(t, h, http.MethodDelete, "/api/v2/webhook/"+whID, auth, nil), http.StatusNotFound, "WHK_001")
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"tokens": []any{
			map[string]any{
				"id":    "seed-tok-1",
				"token": "pk_scenario_acme_01",
				"owner": "Dana SecOps",
				"email": "dana@acme.simverse",
			},
		},
		"users": []any{
			map[string]any{"id": 4201, "username": "Dana SecOps", "email": "dana@acme.simverse"},
		},
		"teams": []any{
			map[string]any{
				"id":   "team-acme",
				"name": "Acme Security",
				"spaces": []any{
					map[string]any{
						"id":   "sp-ir",
						"name": "Incident Response",
						"folders": []any{
							map[string]any{
								"id":   "fld-active",
								"name": "Active Incidents",
								"lists": []any{
									map[string]any{
										"id":   "lst-sev1",
										"name": "SEV-1 Queue",
										"tasks": []any{
											map[string]any{
												"id":          "tsk-001",
												"name":        "Revoke leaked CI key",
												"description": "Key exposed in build log",
												"status":      "in progress",
												"priority":    1,
												"assignees":   []int{4201},
												"tags":        []string{"sev1", "iam"},
												"comments": []any{
													map[string]any{"comment_text": "Containment started", "user_id": 4201},
												},
												"checklists": []any{
													map[string]any{
														"name": "Containment",
														"items": []any{
															map[string]any{"name": "Revoke token", "resolved": true},
															map[string]any{"name": "Audit logs", "resolved": false},
														},
													},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	// Verify seeded token & data
	rr := doReq(t, h, http.MethodGet, "/api/v2/team", "pk_scenario_acme_01", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET team with seeded token failed: %d %s", rr.Code, rr.Body.String())
	}
	teams := decodeMap(t, rr)["teams"].([]any)
	if len(teams) != 1 || teams[0].(map[string]any)["id"] != "team-acme" {
		t.Fatalf("expected seeded team-acme, got %v", teams)
	}

	rr = doReq(t, h, http.MethodGet, "/api/v2/task/tsk-001", "pk_scenario_acme_01", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET seeded task failed: %d %s", rr.Code, rr.Body.String())
	}
	tk := decodeMap(t, rr)
	if tk["name"] != "Revoke leaked CI key" || len(tk["checklists"].([]any)) != 1 {
		t.Fatalf("unexpected seeded task: %v", tk)
	}
	cl := tk["checklists"].([]any)[0].(map[string]any)
	if int(cl["resolved"].(float64)) != 1 || int(cl["unresolved"].(float64)) != 1 {
		t.Fatalf("unexpected checklist counts: %v", cl)
	}

	rr = doReq(t, h, http.MethodGet, "/api/v2/task/tsk-001/comment", "pk_scenario_acme_01", nil)
	if len(decodeMap(t, rr)["comments"].([]any)) != 1 {
		t.Fatalf("expected 1 seeded comment, got %s", rr.Body.String())
	}

	// Reset wipes seeded records & credentials, restoring defaults
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	// Seeded token is no longer valid after Reset
	assertClickUpError(t, doReq(t, h, http.MethodGet, "/api/v2/user", "pk_scenario_acme_01", nil), http.StatusUnauthorized, "OAUTH_025")
	// Seeded task is gone
	assertClickUpError(t, doReq(t, h, http.MethodGet, "/api/v2/task/tsk-001", DefaultPersonalToken, nil), http.StatusNotFound, "ITEM_013")
	// Default team is restored
	rr = doReq(t, h, http.MethodGet, "/api/v2/team", DefaultPersonalToken, nil)
	if teams := decodeMap(t, rr)["teams"].([]any); len(teams) != 1 || teams[0].(map[string]any)["id"] != DefaultTeamID {
		t.Fatalf("expected default team after reset, got %v", teams)
	}
}

func TestMethodNotAllowedAndUnknownRoutes(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	auth := DefaultPersonalToken

	assertClickUpError(t, doReq(t, h, http.MethodGet, "/api/v2/oauth/token", "", nil), http.StatusMethodNotAllowed, "APP_002")
	assertClickUpError(t, doReq(t, h, http.MethodPost, "/api/v2/user", auth, nil), http.StatusMethodNotAllowed, "APP_002")
	assertClickUpError(t, doReq(t, h, http.MethodGet, "/api/v2/does-not-exist", auth, nil), http.StatusNotFound, "APP_001")
	assertClickUpError(t, doReq(t, h, http.MethodGet, "/unknown", auth, nil), http.StatusNotFound, "APP_001")
	// Verify error format helper doesn't panic on empty bodies
	assertClickUpError(t, doReq(t, h, http.MethodPost, fmt.Sprintf("/api/v2/team/%s/webhook", DefaultTeamID), auth, map[string]any{}), http.StatusBadRequest, "WHK_002")
}

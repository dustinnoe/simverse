package asana_test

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
	"sync"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/asana"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func newTestTwin(t *testing.T) (*asana.Twin, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://"+filepath.Join(t.TempDir(), "asana.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return asana.New("simverse", st), st
}

func doJSON(t *testing.T, tw *asana.Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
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

func doForm(t *testing.T, tw *asana.Twin, method, path string, form url.Values, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, req)
	return rec
}

func bearerHeaders(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

func defaultHeaders() map[string]string {
	return bearerHeaders(asana.DefaultPAT)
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

func assertAsanaError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantMsgSubstr string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("expected status %d, got %d: %s", wantStatus, rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	errs, ok := m["errors"].([]any)
	if !ok || len(errs) == 0 {
		t.Fatalf("expected Asana errors array, got: %v", m)
	}
	first, _ := errs[0].(map[string]any)
	msg, _ := first["message"].(string)
	if wantMsgSubstr != "" && !strings.Contains(msg, wantMsgSubstr) {
		t.Fatalf("expected error message containing %q, got %q", wantMsgSubstr, msg)
	}
}

func TestMetadataAndHealth(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "asana" {
		t.Fatalf("expected name asana, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "asana.simverse" || hosts[1] != "app.asana.simverse" {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}

	rec := doJSON(t, tw, http.MethodGet, "/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on root health, got %d", rec.Code)
	}
}

func TestAuthenticationEnforcement(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. Missing Authorization header -> 401 {"errors":[{"message":"Not Authorized"}]}
	rec := doJSON(t, tw, http.MethodGet, "/api/1.0/users/me", nil, nil)
	assertAsanaError(t, rec, http.StatusUnauthorized, "Not Authorized")

	// 2. Wrong scheme (Basic instead of Bearer) -> 401
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/users/me", nil, map[string]string{
		"Authorization": basicHeader(asana.DefaultOAuthClientID, asana.DefaultOAuthClientSecret),
	})
	assertAsanaError(t, rec, http.StatusUnauthorized, "Not Authorized")

	// 3. Wrong scheme (Token instead of Bearer) -> 401
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/users/me", nil, map[string]string{
		"Authorization": "Token " + asana.DefaultPAT,
	})
	assertAsanaError(t, rec, http.StatusUnauthorized, "Not Authorized")

	// 4. Unknown Bearer token -> 401
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/users/me", nil, bearerHeaders("2/unknown_token"))
	assertAsanaError(t, rec, http.StatusUnauthorized, "Not Authorized")

	// 5. Valid built-in default PAT -> 200
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/users/me", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default PAT, got %d: %s", rec.Code, rec.Body.String())
	}
	me := decodeMap(t, rec)["data"].(map[string]any)
	if me["gid"] != asana.DefaultUserGID || me["resource_type"] != "user" {
		t.Fatalf("unexpected /users/me payload: %v", me)
	}

	// 6. Seeded custom PAT and revoked PAT
	if err := tw.Seed(context.Background(), map[string]any{
		"tokens": []map[string]any{
			{"id": "tok-sec", "token": "2/custom_seeded_pat", "owner": "1200000000000099", "email": "sec@acme.simverse"},
			{"id": "tok-revoked", "token": "2/revoked_pat", "owner": "1200000000000098", "revoked": true},
		},
	}); err != nil {
		t.Fatalf("seed tokens: %v", err)
	}

	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/users/me", nil, bearerHeaders("2/custom_seeded_pat"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded custom PAT, got %d: %s", rec.Code, rec.Body.String())
	}
	customMe := decodeMap(t, rec)["data"].(map[string]any)
	if customMe["gid"] != "1200000000000099" || customMe["email"] != "sec@acme.simverse" {
		t.Fatalf("unexpected custom /users/me payload: %v", customMe)
	}

	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/users/me", nil, bearerHeaders("2/revoked_pat"))
	assertAsanaError(t, rec, http.StatusUnauthorized, "Not Authorized")
}

func TestOAuth2TokenEndpointAllGrantsAndRevocation(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. Invalid client credentials -> 401
	rec := doForm(t, tw, http.MethodPost, "/-/oauth_token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {asana.DefaultOAuthClientID},
		"client_secret": {"wrong-secret"},
		"code":          {"auth_code_1"},
	}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong client secret, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. authorization_code grant (missing code -> 400)
	rec = doForm(t, tw, http.MethodPost, "/-/oauth_token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {asana.DefaultOAuthClientID},
		"client_secret": {asana.DefaultOAuthClientSecret},
	}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when code is missing, got %d", rec.Code)
	}

	// 3. Valid authorization_code grant (form-encoded)
	rec = doForm(t, tw, http.MethodPost, "/-/oauth_token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {asana.DefaultOAuthClientID},
		"client_secret": {asana.DefaultOAuthClientSecret},
		"code":          {"asana_auth_code_42"},
		"redirect_uri":  {"https://app.simverse/callback"},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on authorization_code grant, got %d: %s", rec.Code, rec.Body.String())
	}
	tokResp := decodeMap(t, rec)
	accessToken, _ := tokResp["access_token"].(string)
	refreshToken, _ := tokResp["refresh_token"].(string)
	if !strings.HasPrefix(accessToken, "2/") || refreshToken == "" {
		t.Fatalf("unexpected oauth tokens: %v", tokResp)
	}
	if dataObj, ok := tokResp["data"].(map[string]any); !ok || dataObj["gid"] != asana.DefaultUserGID {
		t.Fatalf("expected Asana user data block in oauth_token response: %v", tokResp)
	}

	// Minted OAuth access_token works on protected API endpoints
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/workspaces", nil, bearerHeaders(accessToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected minted oauth token to authorize /api/1.0/workspaces, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. refresh_token grant
	rec = doForm(t, tw, http.MethodPost, "/-/oauth_token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {asana.DefaultOAuthClientID},
		"client_secret": {asana.DefaultOAuthClientSecret},
		"refresh_token": {refreshToken},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on refresh_token grant, got %d: %s", rec.Code, rec.Body.String())
	}
	refreshed := decodeMap(t, rec)
	refreshedAccess, _ := refreshed["access_token"].(string)
	if refreshedAccess == "" || refreshedAccess == accessToken {
		t.Fatalf("expected fresh distinct access_token: %v", refreshed)
	}

	// 5. client_credentials grant (using HTTP Basic)
	rec = doJSON(t, tw, http.MethodPost, "/-/oauth_token", map[string]any{
		"grant_type": "client_credentials",
	}, map[string]string{
		"Authorization": basicHeader(asana.DefaultOAuthClientID, asana.DefaultOAuthClientSecret),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on client_credentials grant, got %d: %s", rec.Code, rec.Body.String())
	}
	ccAccess, _ := decodeMap(t, rec)["access_token"].(string)
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/users/me", nil, bearerHeaders(ccAccess))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected client_credentials token to work, got %d", rec.Code)
	}

	// 6. Revoke access token via POST /-/oauth_revoke -> subsequent request returns 401
	rec = doForm(t, tw, http.MethodPost, "/-/oauth_revoke", url.Values{
		"token": {accessToken},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on oauth_revoke, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/users/me", nil, bearerHeaders(accessToken))
	assertAsanaError(t, rec, http.StatusUnauthorized, "Not Authorized")
}

func TestWorkspacesProjectsSectionsTasksAndSearch(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultHeaders()

	// Seed an additional user
	if err := tw.Seed(context.Background(), map[string]any{
		"users": []map[string]any{
			{"gid": "1200000000000020", "name": "Alice Security", "email": "alice@example.com"},
		},
	}); err != nil {
		t.Fatalf("seed user: %v", err)
	}

	// 1. List workspaces & users
	rec := doJSON(t, tw, http.MethodGet, "/api/1.0/workspaces", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /workspaces failed: %d", rec.Code)
	}
	wsList := decodeMap(t, rec)["data"].([]any)
	if len(wsList) != 1 || wsList[0].(map[string]any)["gid"] != asana.DefaultWorkspaceGID {
		t.Fatalf("unexpected workspaces: %v", wsList)
	}

	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/users", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /users failed: %d", rec.Code)
	}
	if len(decodeMap(t, rec)["data"].([]any)) != 2 {
		t.Fatalf("expected 2 users (seeded + default)")
	}

	// 2. Projects CRUD
	rec = doJSON(t, tw, http.MethodPost, "/api/1.0/projects", map[string]any{
		"data": map[string]any{
			"name":      "Security Operations",
			"notes":     "SOC incident tracking board",
			"workspace": asana.DefaultWorkspaceGID,
			"color":     "dark-red",
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /projects failed: %d %s", rec.Code, rec.Body.String())
	}
	prj1 := decodeMap(t, rec)["data"].(map[string]any)
	prj1GID := prj1["gid"].(string)

	// Create second project
	rec = doJSON(t, tw, http.MethodPost, "/api/1.0/projects", map[string]any{
		"data": map[string]any{
			"name":      "Platform Reliability",
			"workspace": asana.DefaultWorkspaceGID,
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST second project failed: %d", rec.Code)
	}
	prj2GID := decodeMap(t, rec)["data"].(map[string]any)["gid"].(string)

	// Validation: missing name -> 400
	rec = doJSON(t, tw, http.MethodPost, "/api/1.0/projects", map[string]any{"data": map[string]any{}}, h)
	assertAsanaError(t, rec, http.StatusBadRequest, "name")

	// List workspace projects
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/workspaces/"+asana.DefaultWorkspaceGID+"/projects", nil, h)
	if rec.Code != http.StatusOK || len(decodeMap(t, rec)["data"].([]any)) != 2 {
		t.Fatalf("expected 2 workspace projects: %d %s", rec.Code, rec.Body.String())
	}

	// GET & PUT project
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/projects/"+prj1GID, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET project failed: %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodPut, "/api/1.0/projects/"+prj1GID, map[string]any{
		"data": map[string]any{"name": "SecOps Incident Board", "notes": "Updated notes"},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT project failed: %d %s", rec.Code, rec.Body.String())
	}
	if decodeMap(t, rec)["data"].(map[string]any)["name"] != "SecOps Incident Board" {
		t.Fatalf("expected updated project name")
	}

	// 3. Sections
	rec = doJSON(t, tw, http.MethodPost, "/api/1.0/projects/"+prj1GID+"/sections", map[string]any{
		"data": map[string]any{"name": "Triage"},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST section failed: %d %s", rec.Code, rec.Body.String())
	}
	secTriageGID := decodeMap(t, rec)["data"].(map[string]any)["gid"].(string)

	rec = doJSON(t, tw, http.MethodPost, "/api/1.0/projects/"+prj1GID+"/sections", map[string]any{
		"data": map[string]any{"name": "Containment"},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST second section failed: %d", rec.Code)
	}
	secContainGID := decodeMap(t, rec)["data"].(map[string]any)["gid"].(string)

	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/projects/"+prj1GID+"/sections", nil, h)
	if rec.Code != http.StatusOK || len(decodeMap(t, rec)["data"].([]any)) != 2 {
		t.Fatalf("expected 2 sections: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Tasks CRUD, custom fields, section assignment, project membership
	rec = doJSON(t, tw, http.MethodPost, "/api/1.0/tasks", map[string]any{
		"data": map[string]any{
			"name":      "Revoke leaked CI token",
			"notes":     "Found exposed key in build logs",
			"workspace": asana.DefaultWorkspaceGID,
			"projects":  []string{prj1GID},
			"assignee":  "1200000000000020",
			"completed": false,
			"due_on":    "2026-12-31",
			"custom_fields": map[string]any{
				"cf_severity": "Critical",
				"cf_score":    95,
			},
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /tasks failed: %d %s", rec.Code, rec.Body.String())
	}
	task1 := decodeMap(t, rec)["data"].(map[string]any)
	task1GID := task1["gid"].(string)
	if task1["assignee"].(map[string]any)["gid"] != "1200000000000020" {
		t.Fatalf("unexpected assignee: %v", task1["assignee"])
	}
	cfs := task1["custom_fields"].([]any)
	if len(cfs) != 2 {
		t.Fatalf("expected 2 custom fields, got %v", cfs)
	}

	// Create second task
	rec = doJSON(t, tw, http.MethodPost, "/api/1.0/tasks", map[string]any{
		"data": map[string]any{
			"name":      "Audit IAM policies",
			"notes":     "Quarterly review",
			"projects":  []string{prj1GID},
			"assignee":  "me",
			"completed": true,
			"due_on":    "2026-12-20",
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST second task failed: %d %s", rec.Code, rec.Body.String())
	}
	task2GID := decodeMap(t, rec)["data"].(map[string]any)["gid"].(string)

	// Move task1 into Triage section, then Containment section
	rec = doJSON(t, tw, http.MethodPost, "/api/1.0/sections/"+secTriageGID+"/addTask", map[string]any{
		"data": map[string]any{"task": task1GID},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("addTask to Triage failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/sections/"+secTriageGID+"/tasks", nil, h)
	if len(decodeMap(t, rec)["data"].([]any)) != 1 {
		t.Fatalf("expected 1 task in Triage")
	}

	rec = doJSON(t, tw, http.MethodPost, "/api/1.0/sections/"+secContainGID+"/addTask", map[string]any{
		"data": map[string]any{"task": task1GID},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("addTask to Containment failed: %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/sections/"+secTriageGID+"/tasks", nil, h)
	if len(decodeMap(t, rec)["data"].([]any)) != 0 {
		t.Fatalf("expected task1 moved out of Triage")
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/sections/"+secContainGID+"/tasks", nil, h)
	if len(decodeMap(t, rec)["data"].([]any)) != 1 {
		t.Fatalf("expected task1 in Containment")
	}

	// Add task1 to prj2 and then remove it
	rec = doJSON(t, tw, http.MethodPost, "/api/1.0/tasks/"+task1GID+"/addProject", map[string]any{
		"data": map[string]any{"project": prj2GID},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("addProject failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/projects/"+prj2GID+"/tasks", nil, h)
	if len(decodeMap(t, rec)["data"].([]any)) != 1 {
		t.Fatalf("expected task1 in prj2")
	}

	rec = doJSON(t, tw, http.MethodPost, "/api/1.0/tasks/"+task1GID+"/removeProject", map[string]any{
		"data": map[string]any{"project": prj2GID},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("removeProject failed: %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/projects/"+prj2GID+"/tasks", nil, h)
	if len(decodeMap(t, rec)["data"].([]any)) != 0 {
		t.Fatalf("expected 0 tasks in prj2 after removeProject")
	}

	// 5. Subtasks
	rec = doJSON(t, tw, http.MethodPost, "/api/1.0/tasks/"+task1GID+"/subtasks", map[string]any{
		"data": map[string]any{"name": "Rotate webhook secret"},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST subtask failed: %d %s", rec.Code, rec.Body.String())
	}
	subtaskGID := decodeMap(t, rec)["data"].(map[string]any)["gid"].(string)

	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/tasks/"+task1GID+"/subtasks", nil, h)
	subtasks := decodeMap(t, rec)["data"].([]any)
	if len(subtasks) != 1 || subtasks[0].(map[string]any)["gid"] != subtaskGID {
		t.Fatalf("unexpected subtasks: %v", subtasks)
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/tasks/"+task1GID, nil, h)
	if decodeMap(t, rec)["data"].(map[string]any)["num_subtasks"] != float64(1) {
		t.Fatalf("expected num_subtasks=1 on parent task")
	}

	// 6. Dependencies (both addDependencies and POST /dependencies)
	rec = doJSON(t, tw, http.MethodPost, "/api/1.0/tasks/"+task1GID+"/addDependencies", map[string]any{
		"data": map[string]any{"dependencies": []string{task2GID}},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("addDependencies failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodPost, "/api/1.0/tasks/"+task1GID+"/dependencies", map[string]any{
		"data": map[string]any{"dependencies": []string{subtaskGID}},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /dependencies failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/tasks/"+task1GID+"/dependencies", nil, h)
	if len(decodeMap(t, rec)["data"].([]any)) != 2 {
		t.Fatalf("expected 2 dependencies on task1")
	}
	// Self-dependency rejected with 400
	rec = doJSON(t, tw, http.MethodPost, "/api/1.0/tasks/"+task1GID+"/addDependencies", map[string]any{
		"data": map[string]any{"dependencies": []string{task1GID}},
	}, h)
	assertAsanaError(t, rec, http.StatusBadRequest, "cannot depend on itself")

	// 7. Stories (comments)
	rec = doJSON(t, tw, http.MethodPost, "/api/1.0/tasks/"+task1GID+"/stories", map[string]any{
		"data": map[string]any{"text": "Token revoked in CI pipeline.", "is_pinned": true},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST story failed: %d %s", rec.Code, rec.Body.String())
	}
	story := decodeMap(t, rec)["data"].(map[string]any)
	if story["resource_type"] != "story" || story["resource_subtype"] != "comment_added" || story["is_pinned"] != true {
		t.Fatalf("unexpected story: %v", story)
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/tasks/"+task1GID+"/stories", nil, h)
	if len(decodeMap(t, rec)["data"].([]any)) != 1 {
		t.Fatalf("expected 1 story on task1")
	}

	// 8. Workspace task search (text, completed, assignee, project, section, custom field, due_on, is_blocked)
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/workspaces/"+asana.DefaultWorkspaceGID+"/tasks/search?text=leaked&completed=false&assignee.any=1200000000000020&projects.any="+prj1GID+"&sections.any="+secContainGID+"&custom_fields.cf_severity.value=Critical&is_blocked=true", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("task search failed: %d %s", rec.Code, rec.Body.String())
	}
	found := decodeMap(t, rec)["data"].([]any)
	if len(found) != 1 || found[0].(map[string]any)["gid"] != task1GID {
		t.Fatalf("expected only task1 in filtered search, got %v", found)
	}

	// Pagination test with limit=1
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/projects/"+prj1GID+"/tasks?limit=1", nil, h)
	p1Resp := decodeMap(t, rec)
	if len(p1Resp["data"].([]any)) != 1 || p1Resp["next_page"] == nil {
		t.Fatalf("expected paginated page 1 with next_page: %v", p1Resp)
	}
	nextOffset := p1Resp["next_page"].(map[string]any)["offset"].(string)
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/projects/"+prj1GID+"/tasks?limit=1&offset="+nextOffset, nil, h)
	p2Resp := decodeMap(t, rec)
	if len(p2Resp["data"].([]any)) != 1 || p2Resp["next_page"] != nil {
		t.Fatalf("expected paginated page 2 with next_page=nil: %v", p2Resp)
	}

	// 9. Update task (complete + merge custom_fields) & Delete task + Delete project
	rec = doJSON(t, tw, http.MethodPut, "/api/1.0/tasks/"+task1GID, map[string]any{
		"data": map[string]any{
			"completed": true,
			"custom_fields": map[string]any{
				"cf_severity": "Resolved",
			},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT task failed: %d %s", rec.Code, rec.Body.String())
	}
	updatedT1 := decodeMap(t, rec)["data"].(map[string]any)
	if updatedT1["completed"] != true || updatedT1["completed_at"] == nil {
		t.Fatalf("expected task1 completed with completed_at timestamp: %v", updatedT1)
	}

	rec = doJSON(t, tw, http.MethodDelete, "/api/1.0/tasks/"+task2GID, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE task failed: %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/tasks/"+task2GID, nil, h)
	assertAsanaError(t, rec, http.StatusNotFound, "Unknown object")

	rec = doJSON(t, tw, http.MethodDelete, "/api/1.0/projects/"+prj2GID, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE project failed: %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/projects/"+prj2GID, nil, h)
	assertAsanaError(t, rec, http.StatusNotFound, "Unknown object")
}

func TestWebhooksHandshakeSignedDeliveryAndDelete(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultHeaders()

	// Create a project to watch
	rec := doJSON(t, tw, http.MethodPost, "/api/1.0/projects", map[string]any{
		"data": map[string]any{"name": "Webhook Watch Project"},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create project failed: %d", rec.Code)
	}
	prjGID := decodeMap(t, rec)["data"].(map[string]any)["gid"].(string)

	// 1. Failing handshake target (does not echo X-Hook-Secret) -> 400
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer badSrv.Close()

	rec = doJSON(t, tw, http.MethodPost, "/api/1.0/webhooks", map[string]any{
		"data": map[string]any{
			"resource": prjGID,
			"target":   badSrv.URL,
		},
	}, h)
	assertAsanaError(t, rec, http.StatusBadRequest, "handshake secret")

	// 2. Valid handshake target echoing X-Hook-Secret and capturing signed deliveries
	type delivery struct {
		Sig  string
		Body []byte
	}
	deliveries := make(chan delivery, 4)
	var secretMu sync.Mutex
	var handshakeSecret string

	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sec := r.Header.Get("X-Hook-Secret"); sec != "" {
			secretMu.Lock()
			handshakeSecret = sec
			secretMu.Unlock()
			w.Header().Set("X-Hook-Secret", sec)
			w.WriteHeader(http.StatusOK)
			return
		}
		b, _ := io.ReadAll(r.Body)
		deliveries <- delivery{
			Sig:  r.Header.Get("X-Hook-Signature"),
			Body: b,
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer goodSrv.Close()

	rec = doJSON(t, tw, http.MethodPost, "/api/1.0/webhooks", map[string]any{
		"data": map[string]any{
			"resource": prjGID,
			"target":   goodSrv.URL,
			"filters": []map[string]any{
				{"resource_type": "task", "action": "added"},
			},
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /webhooks failed: %d %s", rec.Code, rec.Body.String())
	}
	whResp := decodeMap(t, rec)
	whGID := whResp["data"].(map[string]any)["gid"].(string)
	respSecret, _ := whResp["X-Hook-Secret"].(string)

	secretMu.Lock()
	gotHandshakeSecret := handshakeSecret
	secretMu.Unlock()
	if gotHandshakeSecret == "" || respSecret != gotHandshakeSecret {
		t.Fatalf("expected matching handshake secret, target got %q, response got %q", gotHandshakeSecret, respSecret)
	}

	// List webhooks
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/webhooks?resource="+prjGID, nil, h)
	if rec.Code != http.StatusOK || len(decodeMap(t, rec)["data"].([]any)) != 1 {
		t.Fatalf("expected 1 webhook listed for project: %d %s", rec.Code, rec.Body.String())
	}

	// Trigger matching event: create a task in prjGID
	rec = doJSON(t, tw, http.MethodPost, "/api/1.0/tasks", map[string]any{
		"data": map[string]any{
			"name":     "Trigger webhook task",
			"projects": []string{prjGID},
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST task failed: %d", rec.Code)
	}

	select {
	case del := <-deliveries:
		wantSig := saasutil.HMACSHA256Hex(gotHandshakeSecret, del.Body)
		if del.Sig != wantSig {
			t.Fatalf("X-Hook-Signature mismatch: got %q, want %q", del.Sig, wantSig)
		}
		var payload map[string]any
		if err := json.Unmarshal(del.Body, &payload); err != nil {
			t.Fatalf("unmarshal delivery payload: %v", err)
		}
		events, _ := payload["events"].([]any)
		if len(events) != 1 {
			t.Fatalf("expected 1 event in delivery payload, got %v", payload)
		}
		ev := events[0].(map[string]any)
		if ev["action"] != "added" || ev["resource"].(map[string]any)["resource_type"] != "task" {
			t.Fatalf("unexpected webhook event: %v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for signed Asana webhook delivery")
	}

	// Delete webhook
	rec = doJSON(t, tw, http.MethodDelete, "/api/1.0/webhooks/"+whGID, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE webhook failed: %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/webhooks?resource="+prjGID, nil, h)
	if len(decodeMap(t, rec)["data"].([]any)) != 0 {
		t.Fatalf("expected 0 webhooks after delete")
	}
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"auth": map[string]any{
			"tokens": []string{"2/seeded_scenario_pat"},
		},
		"workspaces": []map[string]any{
			{"gid": "ws-acme", "name": "Acme Corp", "is_organization": true},
		},
		"users": []map[string]any{
			{"gid": "usr-bob", "name": "Bob Ops", "email": "bob@acme.simverse", "workspaces": []string{"ws-acme"}},
		},
		"projects": []map[string]any{
			{
				"gid":       "prj-ir",
				"name":      "Incident Response",
				"workspace": "ws-acme",
				"sections": []map[string]any{
					{"gid": "sec-open", "name": "Open"},
				},
			},
		},
		"tasks": []map[string]any{
			{
				"gid":      "task-ir-1",
				"name":     "Isolate compromised build runner",
				"projects": []string{"prj-ir"},
				"section":  "sec-open",
				"assignee": "usr-bob",
				"stories": []map[string]any{
					{"gid": "story-1", "text": "Containment started"},
				},
			},
		},
		"webhooks": []map[string]any{
			{
				"gid":      "wh-seeded",
				"resource": "prj-ir",
				"target":   "https://collector.simverse/asana",
				"secret":   "seeded_hook_secret",
			},
		},
	})
	if err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	seededH := bearerHeaders("2/seeded_scenario_pat")

	// Verify seeded task, section membership, stories, and seeded webhook
	rec := doJSON(t, tw, http.MethodGet, "/api/1.0/tasks/task-ir-1", nil, seededH)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET seeded task failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/sections/sec-open/tasks", nil, seededH)
	if len(decodeMap(t, rec)["data"].([]any)) != 1 {
		t.Fatalf("expected 1 seeded task in sec-open")
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/tasks/task-ir-1/stories", nil, seededH)
	if len(decodeMap(t, rec)["data"].([]any)) != 1 {
		t.Fatalf("expected 1 seeded story on task-ir-1")
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/webhooks?resource=prj-ir", nil, seededH)
	if len(decodeMap(t, rec)["data"].([]any)) != 1 {
		t.Fatalf("expected 1 seeded webhook without live handshake")
	}

	// Reset clears all seeded state and seeded credentials
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}

	// Seeded token is no longer valid
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/users/me", nil, seededH)
	assertAsanaError(t, rec, http.StatusUnauthorized, "Not Authorized")

	// Default PAT still works, and seeded task is gone
	rec = doJSON(t, tw, http.MethodGet, "/api/1.0/tasks/task-ir-1", nil, defaultHeaders())
	assertAsanaError(t, rec, http.StatusNotFound, "Unknown object")
}

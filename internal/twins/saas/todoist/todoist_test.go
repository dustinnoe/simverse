package todoist_test

import (
	"bytes"
	"context"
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
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
	"github.com/dustinnoe/simverse/internal/twins/saas/todoist"
)

func newTestTwin(t *testing.T) (*todoist.Twin, *store.Store) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "todoist.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return todoist.New("simverse", st), st
}

func doJSON(t *testing.T, tw *todoist.Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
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

func doForm(t *testing.T, tw *todoist.Twin, method, path string, values url.Values, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, req)
	return rec
}

func bearerHeader(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

func defaultAuth() map[string]string {
	return bearerHeader(todoist.DefaultBearerToken)
}

func decodeJSON[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON (status %d): %v\nbody: %s", rec.Code, err, rec.Body.String())
	}
	return out
}

func TestMetadataAndHealth(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "todoist" {
		t.Fatalf("expected name todoist, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "todoist.simverse" || hosts[1] != "api.todoist.simverse" {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}
	rec := doJSON(t, tw, http.MethodGet, "/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on health check, got %d", rec.Code)
	}
}

func TestAuthenticationEnforcement(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	// 1. Missing Authorization header -> 401
	rec := doJSON(t, tw, http.MethodGet, "/rest/v2/projects", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing auth, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 2. Wrong auth schemes -> 401
	for _, hdr := range []string{
		"Basic dXNlcjpwYXNz",
		"Token " + todoist.DefaultBearerToken,
		todoist.DefaultBearerToken,
		"Bearer ",
	} {
		rec = doJSON(t, tw, http.MethodGet, "/rest/v2/projects", nil, map[string]string{"Authorization": hdr})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for header %q, got %d", hdr, rec.Code)
		}
	}

	// 3. Unknown Bearer token -> 401
	rec = doJSON(t, tw, http.MethodGet, "/rest/v2/projects", nil, bearerHeader("invalid_token_xyz"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unknown token, got %d", rec.Code)
	}

	// 4. Valid default Bearer token -> 200
	rec = doJSON(t, tw, http.MethodGet, "/rest/v2/projects", nil, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for default token, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 5. Seeded custom token -> 200
	if err := tw.Seed(ctx, map[string]any{
		"tokens": []map[string]any{
			{
				"id":    "tok-custom",
				"token": "todoist_custom_secret_token",
				"owner": "alice",
			},
		},
	}); err != nil {
		t.Fatalf("seed custom token: %v", err)
	}
	rec = doJSON(t, tw, http.MethodGet, "/rest/v2/projects", nil, bearerHeader("todoist_custom_secret_token"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for seeded custom token, got %d", rec.Code)
	}

	// 6. Revoked token -> 401
	revoked, err := tw.Auth().RevokeByToken(ctx, "todoist_custom_secret_token")
	if err != nil || !revoked {
		t.Fatalf("expected token revocation to succeed, revoked=%v err=%v", revoked, err)
	}
	rec = doJSON(t, tw, http.MethodGet, "/rest/v2/projects", nil, bearerHeader("todoist_custom_secret_token"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked token, got %d", rec.Code)
	}
}

func TestOAuth2TokenExchangeAndRevocation(t *testing.T) {
	tw, _ := newTestTwin(t)

	// Invalid client credentials -> 401
	rec := doForm(t, tw, http.MethodPost, "/oauth/access_token", url.Values{
		"client_id":     {"wrong-client"},
		"client_secret": {"wrong-secret"},
		"code":          {"authz-code-1"},
	}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid client, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Missing code -> 400
	rec = doForm(t, tw, http.MethodPost, "/oauth/access_token", url.Values{
		"client_id":     {todoist.DefaultOAuthClientID},
		"client_secret": {todoist.DefaultOAuthClientSecret},
	}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing code, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Valid OAuth2 form-encoded exchange -> 200 {"access_token":"...","token_type":"Bearer"}
	rec = doForm(t, tw, http.MethodPost, "/oauth/access_token", url.Values{
		"client_id":     {todoist.DefaultOAuthClientID},
		"client_secret": {todoist.DefaultOAuthClientSecret},
		"code":          {"authz-code-123"},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /oauth/access_token, got %d (%s)", rec.Code, rec.Body.String())
	}
	tokResp := decodeJSON[map[string]string](t, rec)
	if tokResp["access_token"] == "" || tokResp["token_type"] != "Bearer" {
		t.Fatalf("unexpected OAuth2 token response: %+v", tokResp)
	}
	accessTok := tokResp["access_token"]

	// Minted OAuth token works on REST API v2
	rec = doJSON(t, tw, http.MethodGet, "/rest/v2/projects", nil, bearerHeader(accessTok))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 using minted OAuth token, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Revoke via POST /oauth/revoke -> 204
	rec = doForm(t, tw, http.MethodPost, "/oauth/revoke", url.Values{
		"client_id":     {todoist.DefaultOAuthClientID},
		"client_secret": {todoist.DefaultOAuthClientSecret},
		"access_token":  {accessTok},
	}, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 from /oauth/revoke, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Revoked OAuth token is rejected
	rec = doJSON(t, tw, http.MethodGet, "/rest/v2/projects", nil, bearerHeader(accessTok))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after OAuth token revocation, got %d", rec.Code)
	}
}

func TestProjectsAndSectionsLifecycle(t *testing.T) {
	tw, _ := newTestTwin(t)

	// Validation: empty project name -> 400
	rec := doJSON(t, tw, http.MethodPost, "/rest/v2/projects", map[string]any{"name": ""}, defaultAuth())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty project name, got %d", rec.Code)
	}

	// Create parent project
	rec = doJSON(t, tw, http.MethodPost, "/rest/v2/projects", map[string]any{
		"name":        "Security Ops",
		"color":       "berry_red",
		"is_favorite": true,
		"view_style":  "board",
	}, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("create project failed: %d %s", rec.Code, rec.Body.String())
	}
	proj := decodeJSON[todoist.Project](t, rec)
	if proj.ID == "" || proj.Name != "Security Ops" || proj.Color != "berry_red" || !proj.IsFavorite || proj.ViewStyle != "board" {
		t.Fatalf("unexpected project: %+v", proj)
	}
	if !strings.Contains(proj.URL, "todoist.simverse") {
		t.Fatalf("expected simverse URL, got %q", proj.URL)
	}

	// Create sub-project
	rec = doJSON(t, tw, http.MethodPost, "/rest/v2/projects", map[string]any{
		"name":      "Incident Playbooks",
		"parent_id": proj.ID,
	}, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("create sub-project failed: %d %s", rec.Code, rec.Body.String())
	}
	subProj := decodeJSON[todoist.Project](t, rec)
	if subProj.ParentID == nil || *subProj.ParentID != proj.ID {
		t.Fatalf("expected parent_id %q, got %v", proj.ID, subProj.ParentID)
	}

	// List projects
	rec = doJSON(t, tw, http.MethodGet, "/rest/v2/projects", nil, defaultAuth())
	projects := decodeJSON[[]todoist.Project](t, rec)
	if len(projects) != 2 {
		t.Fatalf("expected 2 projects, got %d", len(projects))
	}

	// Update project via POST /rest/v2/projects/{id}
	rec = doJSON(t, tw, http.MethodPost, "/rest/v2/projects/"+proj.ID, map[string]any{
		"name":        "SecOps Command",
		"is_favorite": false,
	}, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("update project failed: %d %s", rec.Code, rec.Body.String())
	}
	updatedProj := decodeJSON[todoist.Project](t, rec)
	if updatedProj.Name != "SecOps Command" || updatedProj.IsFavorite {
		t.Fatalf("project update not reflected: %+v", updatedProj)
	}

	// Sections: create in both projects, filter by ?project_id=
	rec = doJSON(t, tw, http.MethodPost, "/rest/v2/sections", map[string]any{
		"name":       "Triage",
		"project_id": proj.ID,
	}, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("create section failed: %d %s", rec.Code, rec.Body.String())
	}
	sec1 := decodeJSON[todoist.Section](t, rec)

	rec = doJSON(t, tw, http.MethodPost, "/rest/v2/sections", map[string]any{
		"name":       "Drafts",
		"project_id": subProj.ID,
	}, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("create section 2 failed: %d %s", rec.Code, rec.Body.String())
	}
	sec2 := decodeJSON[todoist.Section](t, rec)

	rec = doJSON(t, tw, http.MethodGet, "/rest/v2/sections?project_id="+proj.ID, nil, defaultAuth())
	filteredSecs := decodeJSON[[]todoist.Section](t, rec)
	if len(filteredSecs) != 1 || filteredSecs[0].ID != sec1.ID {
		t.Fatalf("expected 1 filtered section %q, got %+v", sec1.ID, filteredSecs)
	}

	// Update section via POST
	rec = doJSON(t, tw, http.MethodPost, "/rest/v2/sections/"+sec1.ID, map[string]any{"name": "Active Triage"}, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("update section failed: %d", rec.Code)
	}
	if decodeJSON[todoist.Section](t, rec).Name != "Active Triage" {
		t.Fatalf("expected updated section name")
	}

	// Delete section 2 -> 204, then GET -> 404
	rec = doJSON(t, tw, http.MethodDelete, "/rest/v2/sections/"+sec2.ID, nil, defaultAuth())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting section, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/rest/v2/sections/"+sec2.ID, nil, defaultAuth())
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for deleted section, got %d", rec.Code)
	}

	// Delete parent project -> 204, cascades sec1
	rec = doJSON(t, tw, http.MethodDelete, "/rest/v2/projects/"+proj.ID, nil, defaultAuth())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting project, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/rest/v2/sections/"+sec1.ID, nil, defaultAuth())
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected cascaded section delete (404), got %d", rec.Code)
	}
}

func TestTasksCRUDFiltersCloseReopenAndInboxFallback(t *testing.T) {
	tw, _ := newTestTwin(t)

	// Create project & section
	proj := decodeJSON[todoist.Project](t, doJSON(t, tw, http.MethodPost, "/rest/v2/projects", map[string]any{
		"name": "Engineering",
	}, defaultAuth()))
	sec := decodeJSON[todoist.Section](t, doJSON(t, tw, http.MethodPost, "/rest/v2/sections", map[string]any{
		"name":       "Backlog",
		"project_id": proj.ID,
	}, defaultAuth()))

	// Validation: invalid priority -> 400
	rec := doJSON(t, tw, http.MethodPost, "/rest/v2/tasks", map[string]any{
		"content":  "Bad priority",
		"priority": 5,
	}, defaultAuth())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for priority=5, got %d", rec.Code)
	}

	// Validation: invalid due_date -> 400
	rec = doJSON(t, tw, http.MethodPost, "/rest/v2/tasks", map[string]any{
		"content":  "Bad date",
		"due_date": "12/31/2026",
	}, defaultAuth())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad due_date, got %d", rec.Code)
	}

	// Task 1: full fields with due_string (recurring)
	t1 := decodeJSON[todoist.Task](t, doJSON(t, tw, http.MethodPost, "/rest/v2/tasks", map[string]any{
		"content":       "Audit firewall rules",
		"description":   "Review egress ACLs across production VPCs",
		"project_id":    proj.ID,
		"section_id":    sec.ID,
		"labels":        []string{"security", "weekly"},
		"priority":      4,
		"due_string":    "every Monday",
		"duration":      30,
		"duration_unit": "minute",
	}, defaultAuth()))
	if t1.Priority != 4 || t1.Due == nil || !t1.Due.IsRecurring || t1.Duration == nil || t1.Duration.Amount != 30 {
		t.Fatalf("unexpected task 1: %+v", t1)
	}

	// Task 2: subtask of t1 with explicit due_date
	t2 := decodeJSON[todoist.Task](t, doJSON(t, tw, http.MethodPost, "/rest/v2/tasks", map[string]any{
		"content":   "Export firewall diff",
		"parent_id": t1.ID,
		"labels":    []string{"security"},
		"priority":  2,
		"due_date":  "2026-12-31",
	}, defaultAuth()))
	if t2.ParentID == nil || *t2.ParentID != t1.ID || t2.ProjectID != proj.ID || t2.Due == nil || t2.Due.Date != "2026-12-31" {
		t.Fatalf("unexpected subtask t2: %+v", t2)
	}

	// Task 3: without project_id -> auto-assigned to Inbox
	t3 := decodeJSON[todoist.Task](t, doJSON(t, tw, http.MethodPost, "/rest/v2/tasks", map[string]any{
		"content": "Buy coffee beans",
		"labels":  []string{"personal"},
	}, defaultAuth()))
	if t3.ProjectID == "" {
		t.Fatalf("expected Inbox project_id fallback, got empty")
	}
	inboxProj := decodeJSON[todoist.Project](t, doJSON(t, tw, http.MethodGet, "/rest/v2/projects/"+t3.ProjectID, nil, defaultAuth()))
	if !inboxProj.IsInboxProject {
		t.Fatalf("expected auto-assigned project to be inbox, got %+v", inboxProj)
	}
	// Deleting inbox project -> 403
	rec = doJSON(t, tw, http.MethodDelete, "/rest/v2/projects/"+inboxProj.ID, nil, defaultAuth())
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 deleting inbox project, got %d", rec.Code)
	}

	// Filter by project_id
	byProj := decodeJSON[[]todoist.Task](t, doJSON(t, tw, http.MethodGet, "/rest/v2/tasks?project_id="+proj.ID, nil, defaultAuth()))
	if len(byProj) != 2 {
		t.Fatalf("expected 2 tasks in Engineering, got %d", len(byProj))
	}

	// Filter by section_id
	bySec := decodeJSON[[]todoist.Task](t, doJSON(t, tw, http.MethodGet, "/rest/v2/tasks?section_id="+sec.ID, nil, defaultAuth()))
	if len(bySec) != 1 || bySec[0].ID != t1.ID {
		t.Fatalf("expected 1 task in Backlog section, got %+v", bySec)
	}

	// Filter by label
	byLbl := decodeJSON[[]todoist.Task](t, doJSON(t, tw, http.MethodGet, "/rest/v2/tasks?label=security", nil, defaultAuth()))
	if len(byLbl) != 2 {
		t.Fatalf("expected 2 tasks with label security, got %d", len(byLbl))
	}

	// Filter by ids
	byIDs := decodeJSON[[]todoist.Task](t, doJSON(t, tw, http.MethodGet, "/rest/v2/tasks?ids="+t1.ID+","+t3.ID, nil, defaultAuth()))
	if len(byIDs) != 2 {
		t.Fatalf("expected 2 tasks by ids, got %d", len(byIDs))
	}

	// Filter expression: p1 & @security
	byFilter := decodeJSON[[]todoist.Task](t, doJSON(t, tw, http.MethodGet, "/rest/v2/tasks?filter="+url.QueryEscape("p1 & @security"), nil, defaultAuth()))
	if len(byFilter) != 1 || byFilter[0].ID != t1.ID {
		t.Fatalf("expected only t1 for 'p1 & @security', got %+v", byFilter)
	}

	// Update task via POST /rest/v2/tasks/{id} and clear due date with "no date"
	rec = doJSON(t, tw, http.MethodPost, "/rest/v2/tasks/"+t2.ID, map[string]any{
		"content":    "Export production firewall diff",
		"priority":   3,
		"due_string": "no date",
	}, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("update task failed: %d %s", rec.Code, rec.Body.String())
	}
	t2Upd := decodeJSON[todoist.Task](t, rec)
	if t2Upd.Content != "Export production firewall diff" || t2Upd.Priority != 3 || t2Upd.Due != nil {
		t.Fatalf("unexpected updated task: %+v", t2Upd)
	}

	// Close task -> 204, removed from GET /rest/v2/tasks, is_completed=true on GET /rest/v2/tasks/{id}
	rec = doJSON(t, tw, http.MethodPost, "/rest/v2/tasks/"+t3.ID+"/close", nil, defaultAuth())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 closing task, got %d", rec.Code)
	}
	active := decodeJSON[[]todoist.Task](t, doJSON(t, tw, http.MethodGet, "/rest/v2/tasks", nil, defaultAuth()))
	if len(active) != 2 {
		t.Fatalf("expected 2 active tasks after close, got %d", len(active))
	}
	closedTask := decodeJSON[todoist.Task](t, doJSON(t, tw, http.MethodGet, "/rest/v2/tasks/"+t3.ID, nil, defaultAuth()))
	if !closedTask.IsCompleted {
		t.Fatalf("expected closed task to have is_completed=true")
	}

	// Reopen task -> 204, appears again in GET /rest/v2/tasks
	rec = doJSON(t, tw, http.MethodPost, "/rest/v2/tasks/"+t3.ID+"/reopen", nil, defaultAuth())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 reopening task, got %d", rec.Code)
	}
	active = decodeJSON[[]todoist.Task](t, doJSON(t, tw, http.MethodGet, "/rest/v2/tasks", nil, defaultAuth()))
	if len(active) != 3 {
		t.Fatalf("expected 3 active tasks after reopen, got %d", len(active))
	}

	// Delete parent task t1 -> 204, cascades subtask t2
	rec = doJSON(t, tw, http.MethodDelete, "/rest/v2/tasks/"+t1.ID, nil, defaultAuth())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting task, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/rest/v2/tasks/"+t2.ID, nil, defaultAuth())
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cascaded subtask delete, got %d", rec.Code)
	}
}

func TestLabelsAndCommentsLifecycle(t *testing.T) {
	tw, _ := newTestTwin(t)

	// Create label
	rec := doJSON(t, tw, http.MethodPost, "/rest/v2/labels", map[string]any{
		"name":        "urgent",
		"color":       "red",
		"is_favorite": true,
	}, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("create label failed: %d %s", rec.Code, rec.Body.String())
	}
	lbl := decodeJSON[todoist.Label](t, rec)

	// Duplicate label -> 400
	rec = doJSON(t, tw, http.MethodPost, "/rest/v2/labels", map[string]any{"name": "Urgent"}, defaultAuth())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for duplicate label, got %d", rec.Code)
	}

	// Create project & task carrying the label
	proj := decodeJSON[todoist.Project](t, doJSON(t, tw, http.MethodPost, "/rest/v2/projects", map[string]any{
		"name": "Ops",
	}, defaultAuth()))
	task := decodeJSON[todoist.Task](t, doJSON(t, tw, http.MethodPost, "/rest/v2/tasks", map[string]any{
		"content":    "Rotate TLS certs",
		"project_id": proj.ID,
		"labels":     []string{"urgent"},
	}, defaultAuth()))

	// Rename label -> propagates to task
	rec = doJSON(t, tw, http.MethodPost, "/rest/v2/labels/"+lbl.ID, map[string]any{"name": "sev1"}, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("rename label failed: %d", rec.Code)
	}
	taskAfterRename := decodeJSON[todoist.Task](t, doJSON(t, tw, http.MethodGet, "/rest/v2/tasks/"+task.ID, nil, defaultAuth()))
	if len(taskAfterRename.Labels) != 1 || taskAfterRename.Labels[0] != "sev1" {
		t.Fatalf("expected label rename propagation to 'sev1', got %v", taskAfterRename.Labels)
	}

	// Delete label -> removes from task
	rec = doJSON(t, tw, http.MethodDelete, "/rest/v2/labels/"+lbl.ID, nil, defaultAuth())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete label failed: %d", rec.Code)
	}
	taskAfterDel := decodeJSON[todoist.Task](t, doJSON(t, tw, http.MethodGet, "/rest/v2/tasks/"+task.ID, nil, defaultAuth()))
	if len(taskAfterDel.Labels) != 0 {
		t.Fatalf("expected label removal from task, got %v", taskAfterDel.Labels)
	}

	// Comments: GET without query param -> 400
	rec = doJSON(t, tw, http.MethodGet, "/rest/v2/comments", nil, defaultAuth())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when listing comments without task_id/project_id, got %d", rec.Code)
	}

	// Create task comment & project comment
	cTask := decodeJSON[todoist.Comment](t, doJSON(t, tw, http.MethodPost, "/rest/v2/comments", map[string]any{
		"task_id": task.ID,
		"content": "Cert expires in 48 hours",
	}, defaultAuth()))
	cProj := decodeJSON[todoist.Comment](t, doJSON(t, tw, http.MethodPost, "/rest/v2/comments", map[string]any{
		"project_id": proj.ID,
		"content":    "Quarterly maintenance window",
	}, defaultAuth()))

	// Verify comment_count updated on task and project
	tCheck := decodeJSON[todoist.Task](t, doJSON(t, tw, http.MethodGet, "/rest/v2/tasks/"+task.ID, nil, defaultAuth()))
	pCheck := decodeJSON[todoist.Project](t, doJSON(t, tw, http.MethodGet, "/rest/v2/projects/"+proj.ID, nil, defaultAuth()))
	if tCheck.CommentCount != 1 || pCheck.CommentCount != 1 {
		t.Fatalf("expected comment_count=1 on task (%d) and project (%d)", tCheck.CommentCount, pCheck.CommentCount)
	}

	// List comments by task_id and project_id
	taskComments := decodeJSON[[]todoist.Comment](t, doJSON(t, tw, http.MethodGet, "/rest/v2/comments?task_id="+task.ID, nil, defaultAuth()))
	if len(taskComments) != 1 || taskComments[0].ID != cTask.ID {
		t.Fatalf("unexpected task comments: %+v", taskComments)
	}
	projComments := decodeJSON[[]todoist.Comment](t, doJSON(t, tw, http.MethodGet, "/rest/v2/comments?project_id="+proj.ID, nil, defaultAuth()))
	if len(projComments) != 1 || projComments[0].ID != cProj.ID {
		t.Fatalf("unexpected project comments: %+v", projComments)
	}

	// Update comment via POST
	rec = doJSON(t, tw, http.MethodPost, "/rest/v2/comments/"+cTask.ID, map[string]any{
		"content": "Cert expires in 24 hours",
	}, defaultAuth())
	if rec.Code != http.StatusOK || decodeJSON[todoist.Comment](t, rec).Content != "Cert expires in 24 hours" {
		t.Fatalf("comment update failed: %d %s", rec.Code, rec.Body.String())
	}

	// Delete comment -> 204, count returns to 0
	rec = doJSON(t, tw, http.MethodDelete, "/rest/v2/comments/"+cTask.ID, nil, defaultAuth())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete comment failed: %d", rec.Code)
	}
	tCheck = decodeJSON[todoist.Task](t, doJSON(t, tw, http.MethodGet, "/rest/v2/tasks/"+task.ID, nil, defaultAuth()))
	if tCheck.CommentCount != 0 {
		t.Fatalf("expected comment_count=0 after delete, got %d", tCheck.CommentCount)
	}
}

func TestIdempotencyXRequestID(t *testing.T) {
	tw, _ := newTestTwin(t)

	headers := map[string]string{
		"Authorization": "Bearer " + todoist.DefaultBearerToken,
		"X-Request-Id":  "req-idemp-0001",
	}
	body := map[string]any{"content": "Deploy canary release"}

	rec1 := doJSON(t, tw, http.MethodPost, "/rest/v2/tasks", body, headers)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first POST failed: %d %s", rec1.Code, rec1.Body.String())
	}
	t1 := decodeJSON[todoist.Task](t, rec1)

	// Replay with identical X-Request-Id -> returns same task ID without creating duplicate
	rec2 := doJSON(t, tw, http.MethodPost, "/rest/v2/tasks", body, headers)
	if rec2.Code != http.StatusOK {
		t.Fatalf("replayed POST failed: %d %s", rec2.Code, rec2.Body.String())
	}
	t2 := decodeJSON[todoist.Task](t, rec2)
	if t1.ID != t2.ID {
		t.Fatalf("expected idempotent replay to return same task ID (%q vs %q)", t1.ID, t2.ID)
	}
	if rec2.Header().Get("X-Request-Id") != "req-idemp-0001" {
		t.Fatalf("expected X-Request-Id echoed back, got %q", rec2.Header().Get("X-Request-Id"))
	}

	// Verify only 1 task exists
	all := decodeJSON[[]todoist.Task](t, doJSON(t, tw, http.MethodGet, "/rest/v2/tasks", nil, defaultAuth()))
	if len(all) != 1 {
		t.Fatalf("expected exactly 1 task after idempotent replay, got %d", len(all))
	}

	// Different X-Request-Id creates a second task
	headers["X-Request-Id"] = "req-idemp-0002"
	rec3 := doJSON(t, tw, http.MethodPost, "/rest/v2/tasks", body, headers)
	t3 := decodeJSON[todoist.Task](t, rec3)
	if t3.ID == t1.ID {
		t.Fatalf("expected new task ID for new X-Request-Id")
	}
}

func TestOutboundWebhooks(t *testing.T) {
	tw, _ := newTestTwin(t)

	var (
		mu       sync.Mutex
		received []struct {
			Event string
			Sig   string
			Body  []byte
		}
	)
	doneCh := make(chan struct{}, 4)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var env struct {
			EventName string `json:"event_name"`
		}
		_ = json.Unmarshal(raw, &env)
		mu.Lock()
		received = append(received, struct {
			Event string
			Sig   string
			Body  []byte
		}{
			Event: env.EventName,
			Sig:   r.Header.Get("X-Todoist-Hmac-SHA256"),
			Body:  raw,
		})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		doneCh <- struct{}{}
	}))
	defer srv.Close()

	secret := "whsec_todoist_test_secret"
	rec := doJSON(t, tw, http.MethodPost, "/rest/v2/webhooks", map[string]any{
		"url":    srv.URL,
		"secret": secret,
		"events": []string{"item:added", "item:completed"},
	}, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("create webhook failed: %d %s", rec.Code, rec.Body.String())
	}

	// Create task -> triggers item:added
	task := decodeJSON[todoist.Task](t, doJSON(t, tw, http.MethodPost, "/rest/v2/tasks", map[string]any{
		"content": "Verify webhook delivery",
	}, defaultAuth()))

	// Close task -> triggers item:completed
	rec = doJSON(t, tw, http.MethodPost, "/rest/v2/tasks/"+task.ID+"/close", nil, defaultAuth())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("close task failed: %d", rec.Code)
	}

	for i := 0; i < 2; i++ {
		select {
		case <-doneCh:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for webhook %d", i+1)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("expected 2 webhook deliveries, got %d", len(received))
	}
	seenEvents := map[string]bool{}
	for _, ev := range received {
		seenEvents[ev.Event] = true
		wantSig := saasutil.HMACSHA256Base64(secret, ev.Body)
		if ev.Sig != wantSig {
			t.Fatalf("signature mismatch for %s: got %q, want %q", ev.Event, ev.Sig, wantSig)
		}
	}
	if !seenEvents["item:added"] || !seenEvents["item:completed"] {
		t.Fatalf("missing expected webhook events: %+v", seenEvents)
	}

	// Verify delivery log endpoint
	time.Sleep(50 * time.Millisecond)
	delRec := doJSON(t, tw, http.MethodGet, "/rest/v2/webhooks/deliveries", nil, defaultAuth())
	if delRec.Code != http.StatusOK {
		t.Fatalf("list deliveries failed: %d", delRec.Code)
	}
	deliveries := decodeJSON[[]saasutil.WebhookDelivery](t, delRec)
	if len(deliveries) < 2 {
		t.Fatalf("expected at least 2 recorded deliveries, got %d", len(deliveries))
	}
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"tokens": []map[string]any{
			{"id": "tok-seed", "token": "seeded_todoist_tok", "owner": "bot"},
		},
		"projects": []map[string]any{
			{"id": "proj-1", "name": "Roadmap", "color": "blue", "is_favorite": true},
		},
		"sections": []map[string]any{
			{"id": "sec-1", "project_id": "proj-1", "name": "Q1"},
		},
		"labels": []map[string]any{
			{"id": "lbl-1", "name": "p0", "color": "red"},
		},
		"tasks": []map[string]any{
			{
				"id":         "task-1",
				"project_id": "proj-1",
				"section_id": "sec-1",
				"content":    "Ship Todoist twin",
				"labels":     []string{"p0"},
				"priority":   4,
				"due_date":   "2026-12-31",
			},
		},
		"comments": []map[string]any{
			{"id": "cmt-1", "task_id": "task-1", "content": "All tests green"},
		},
	})
	if err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	// Verify seeded auth + domain objects
	auth := bearerHeader("seeded_todoist_tok")
	task := decodeJSON[todoist.Task](t, doJSON(t, tw, http.MethodGet, "/rest/v2/tasks/task-1", nil, auth))
	if task.Content != "Ship Todoist twin" || task.CommentCount != 1 || task.Priority != 4 {
		t.Fatalf("unexpected seeded task: %+v", task)
	}
	labels := decodeJSON[[]todoist.Label](t, doJSON(t, tw, http.MethodGet, "/rest/v2/labels", nil, auth))
	if len(labels) != 1 || labels[0].Name != "p0" {
		t.Fatalf("unexpected seeded labels: %+v", labels)
	}

	// Reset clears all seeded state and custom tokens
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("reset failed: %v", err)
	}
	rec := doJSON(t, tw, http.MethodGet, "/rest/v2/projects", nil, auth)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected seeded token to be cleared after Reset, got %d", rec.Code)
	}
	projects := decodeJSON[[]todoist.Project](t, doJSON(t, tw, http.MethodGet, "/rest/v2/projects", nil, defaultAuth()))
	if len(projects) != 0 {
		t.Fatalf("expected 0 projects after Reset, got %d", len(projects))
	}
	tasks := decodeJSON[[]todoist.Task](t, doJSON(t, tw, http.MethodGet, "/rest/v2/tasks", nil, defaultAuth()))
	if len(tasks) != 0 {
		t.Fatalf("expected 0 tasks after Reset, got %d", len(tasks))
	}
}

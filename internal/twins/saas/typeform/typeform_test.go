package typeform_test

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
	"github.com/dustinnoe/simverse/internal/twins/saas/typeform"
)

func newTestTwin(t *testing.T) (*typeform.Twin, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://"+filepath.Join(t.TempDir(), "typeform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return typeform.New("simverse", st), st
}

func doJSON(t *testing.T, tw *typeform.Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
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

func doForm(t *testing.T, tw *typeform.Twin, method, path string, form url.Values, headers map[string]string) *httptest.ResponseRecorder {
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
	return bearerHeaders(typeform.DefaultPersonalToken)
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

func assertAuthFailed(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401, got %d: %s", rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	if m["code"] != "AUTHENTICATION_FAILED" || m["description"] != "Authentication failed" {
		t.Fatalf("expected exact Typeform 401 payload, got: %v", m)
	}
}

func assertTypeformError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantCode string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("expected status %d, got %d: %s", wantStatus, rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	if m["code"] != wantCode {
		t.Fatalf("expected error code %q, got %v", wantCode, m)
	}
	if desc, _ := m["description"].(string); desc == "" {
		t.Fatalf("expected non-empty error description, got %v", m)
	}
}

func TestMetadataAndHealth(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "typeform" {
		t.Fatalf("expected name typeform, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	wantHosts := []string{"typeform.simverse", "api.typeform.simverse"}
	if len(hosts) != len(wantHosts) {
		t.Fatalf("expected %d hostnames, got %v", len(wantHosts), hosts)
	}
	for i, w := range wantHosts {
		if hosts[i] != w {
			t.Fatalf("hostname[%d]: want %q, got %q", i, w, hosts[i])
		}
	}

	rec := doJSON(t, tw, http.MethodGet, "/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on root health, got %d", rec.Code)
	}
	body := decodeMap(t, rec)
	if body["service"] != "simverse-typeform" || body["status"] != "ok" {
		t.Fatalf("unexpected health response: %v", body)
	}
}

func TestAuthenticationEnforcement(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. Missing Authorization header -> 401 exact Typeform envelope
	for _, ep := range []string{"/me", "/workspaces", "/forms"} {
		rec := doJSON(t, tw, http.MethodGet, ep, nil, nil)
		assertAuthFailed(t, rec)
	}

	// 2. Wrong scheme (Basic instead of Bearer) -> 401
	rec := doJSON(t, tw, http.MethodGet, "/me", nil, map[string]string{
		"Authorization": basicHeader(typeform.DefaultOAuthClientID, typeform.DefaultOAuthClientSecret),
	})
	assertAuthFailed(t, rec)

	// 3. Wrong scheme (Token instead of Bearer) -> 401
	rec = doJSON(t, tw, http.MethodGet, "/me", nil, map[string]string{
		"Authorization": "Token " + typeform.DefaultPersonalToken,
	})
	assertAuthFailed(t, rec)

	// 4. Raw token without scheme -> 401
	rec = doJSON(t, tw, http.MethodGet, "/me", nil, map[string]string{
		"Authorization": typeform.DefaultPersonalToken,
	})
	assertAuthFailed(t, rec)

	// 5. Invalid / unknown Bearer token -> 401
	rec = doJSON(t, tw, http.MethodGet, "/me", nil, bearerHeaders("tfp_unknown_invalid_token"))
	assertAuthFailed(t, rec)

	// 6. Valid built-in default Personal Token -> 200
	rec = doJSON(t, tw, http.MethodGet, "/me", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default personal token, got %d: %s", rec.Code, rec.Body.String())
	}
	me := decodeMap(t, rec)
	if me["user_id"] != typeform.DefaultUserID || me["email"] != typeform.DefaultUserEmail || me["alias"] != typeform.DefaultUserAlias {
		t.Fatalf("unexpected /me response: %v", me)
	}

	// 7. Seeded custom personal token + revoked personal token
	if err := tw.Seed(context.Background(), map[string]any{
		"tokens": []map[string]any{
			{"id": "tok-custom", "token": "tfp_custom_seeded_token", "owner": "usr-alice-01", "email": "alice@acme.simverse"},
			{"id": "tok-revoked", "token": "tfp_revoked_token", "owner": "usr-revoked", "revoked": true},
		},
		"users": []map[string]any{
			{"user_id": "usr-alice-01", "alias": "Alice Chen", "email": "alice@acme.simverse", "language": "en"},
		},
	}); err != nil {
		t.Fatalf("seed tokens: %v", err)
	}

	rec = doJSON(t, tw, http.MethodGet, "/me", nil, bearerHeaders("tfp_custom_seeded_token"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded custom token, got %d: %s", rec.Code, rec.Body.String())
	}
	customMe := decodeMap(t, rec)
	if customMe["user_id"] != "usr-alice-01" || customMe["alias"] != "Alice Chen" || customMe["email"] != "alice@acme.simverse" {
		t.Fatalf("unexpected seeded /me payload: %v", customMe)
	}

	// Revoked token -> 401
	rec = doJSON(t, tw, http.MethodGet, "/me", nil, bearerHeaders("tfp_revoked_token"))
	assertAuthFailed(t, rec)
}

func TestOAuth2TokenAndRevocation(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. Invalid client credentials -> 401
	rec := doForm(t, tw, http.MethodPost, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {typeform.DefaultOAuthClientID},
		"client_secret": {"wrong-secret"},
		"code":          {"tf_auth_code_1"},
	}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid client_secret, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. authorization_code grant without code -> 400
	rec = doForm(t, tw, http.MethodPost, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {typeform.DefaultOAuthClientID},
		"client_secret": {typeform.DefaultOAuthClientSecret},
	}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when code is missing, got %d", rec.Code)
	}

	// 3. Valid authorization_code grant -> 200
	rec = doForm(t, tw, http.MethodPost, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {typeform.DefaultOAuthClientID},
		"client_secret": {typeform.DefaultOAuthClientSecret},
		"code":          {"tf_authz_code_42"},
		"redirect_uri":  {"https://app.simverse/callback"},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on authorization_code grant, got %d: %s", rec.Code, rec.Body.String())
	}
	tokResp := decodeMap(t, rec)
	accessToken, _ := tokResp["access_token"].(string)
	refreshToken, _ := tokResp["refresh_token"].(string)
	if accessToken == "" || refreshToken == "" || tokResp["token_type"] != "Bearer" {
		t.Fatalf("unexpected OAuth2 token response: %v", tokResp)
	}

	// Minted OAuth access token works on protected endpoints
	rec = doJSON(t, tw, http.MethodGet, "/forms", nil, bearerHeaders(accessToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected minted OAuth token to authorize /forms, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. refresh_token grant -> mints a distinct working access token
	rec = doForm(t, tw, http.MethodPost, "/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {typeform.DefaultOAuthClientID},
		"client_secret": {typeform.DefaultOAuthClientSecret},
		"refresh_token": {refreshToken},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on refresh_token grant, got %d: %s", rec.Code, rec.Body.String())
	}
	refreshedAccess, _ := decodeMap(t, rec)["access_token"].(string)
	if refreshedAccess == "" || refreshedAccess == accessToken {
		t.Fatalf("expected distinct refreshed access token")
	}

	// 5. client_credentials grant via HTTP Basic auth
	rec = doJSON(t, tw, http.MethodPost, "/oauth/token", map[string]any{
		"grant_type": "client_credentials",
	}, map[string]string{
		"Authorization": basicHeader(typeform.DefaultOAuthClientID, typeform.DefaultOAuthClientSecret),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on client_credentials grant, got %d: %s", rec.Code, rec.Body.String())
	}
	ccToken, _ := decodeMap(t, rec)["access_token"].(string)
	rec = doJSON(t, tw, http.MethodGet, "/me", nil, bearerHeaders(ccToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected client_credentials token to work on /me, got %d", rec.Code)
	}

	// 6. Revoke access token -> subsequent call fails with 401 AUTHENTICATION_FAILED
	rec = doForm(t, tw, http.MethodPost, "/oauth/revoke", url.Values{
		"client_id":     {typeform.DefaultOAuthClientID},
		"client_secret": {typeform.DefaultOAuthClientSecret},
		"token":         {accessToken},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /oauth/revoke, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/me", nil, bearerHeaders(accessToken))
	assertAuthFailed(t, rec)
}

func TestWorkspacesCRUD(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultHeaders()

	// Default workspace exists initially
	rec := doJSON(t, tw, http.MethodGet, "/workspaces", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /workspaces failed: %d %s", rec.Code, rec.Body.String())
	}
	list := decodeMap(t, rec)
	if list["total_items"] != float64(1) {
		t.Fatalf("expected 1 default workspace, got %v", list)
	}

	// Validation: empty workspace name -> 400
	rec = doJSON(t, tw, http.MethodPost, "/workspaces", map[string]any{"name": "   "}, h)
	assertTypeformError(t, rec, http.StatusBadRequest, "BAD_REQUEST")

	// Create custom workspace
	rec = doJSON(t, tw, http.MethodPost, "/workspaces", map[string]any{
		"name":   "Security Operations",
		"shared": true,
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /workspaces failed: %d %s", rec.Code, rec.Body.String())
	}
	ws := decodeMap(t, rec)
	wsID := ws["id"].(string)
	if ws["name"] != "Security Operations" || ws["shared"] != true {
		t.Fatalf("unexpected created workspace: %v", ws)
	}

	// Filter by search
	rec = doJSON(t, tw, http.MethodGet, "/workspaces?search=security", nil, h)
	filtered := decodeMap(t, rec)
	if filtered["total_items"] != float64(1) {
		t.Fatalf("expected 1 workspace matching search, got %v", filtered)
	}

	// PATCH workspace name via JSON Patch
	rec = doJSON(t, tw, http.MethodPatch, "/workspaces/"+wsID, []map[string]any{
		{"op": "replace", "path": "/name", "value": "SecOps Intake"},
	}, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("PATCH /workspaces/{id} expected 204, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/workspaces/"+wsID, nil, h)
	if decodeMap(t, rec)["name"] != "SecOps Intake" {
		t.Fatalf("expected updated workspace name")
	}

	// Cannot delete default workspace -> 400
	rec = doJSON(t, tw, http.MethodDelete, "/workspaces/"+typeform.DefaultWorkspaceID, nil, h)
	assertTypeformError(t, rec, http.StatusBadRequest, "BAD_REQUEST")

	// Delete custom workspace -> 204, then 404
	rec = doJSON(t, tw, http.MethodDelete, "/workspaces/"+wsID, nil, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /workspaces/{id} expected 204, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/workspaces/"+wsID, nil, h)
	assertTypeformError(t, rec, http.StatusNotFound, "NOT_FOUND")
}

func TestFormsCreateReadUpdatePatchDelete(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultHeaders()

	// Create a second workspace for filtering tests
	rec := doJSON(t, tw, http.MethodPost, "/workspaces", map[string]any{"name": "Product Feedback"}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create workspace failed: %d", rec.Code)
	}
	wsID := decodeMap(t, rec)["id"].(string)

	// Validation: missing title -> 400 VALIDATION_ERROR
	rec = doJSON(t, tw, http.MethodPost, "/forms", map[string]any{"type": "form"}, h)
	assertTypeformError(t, rec, http.StatusBadRequest, "VALIDATION_ERROR")

	// Create form 1 in custom workspace
	rec = doJSON(t, tw, http.MethodPost, "/forms", map[string]any{
		"title":     "Customer NPS Survey",
		"workspace": map[string]any{"href": "https://api.typeform.simverse/workspaces/" + wsID},
		"theme":     map[string]any{"href": "https://api.typeform.simverse/themes/custom-dark"},
		"hidden":    []string{"utm_source", "customer_id"},
		"settings": map[string]any{
			"language":  "en",
			"is_public": true,
		},
		"fields": []map[string]any{
			{"id": "fld_name", "ref": "respondent_name", "title": "What is your name?", "type": "short_text"},
			{"id": "fld_score", "ref": "nps_score", "title": "How likely are you to recommend us?", "type": "opinion_scale"},
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /forms failed: %d %s", rec.Code, rec.Body.String())
	}
	form1 := decodeMap(t, rec)
	form1ID := form1["id"].(string)
	if form1["title"] != "Customer NPS Survey" {
		t.Fatalf("unexpected form title: %v", form1)
	}
	if len(form1["fields"].([]any)) != 2 || len(form1["hidden"].([]any)) != 2 {
		t.Fatalf("expected 2 fields and 2 hidden params: %v", form1)
	}

	// Create form 2 in default workspace
	rec = doJSON(t, tw, http.MethodPost, "/forms", map[string]any{
		"title": "Security Incident Intake",
		"fields": []map[string]any{
			{"title": "Summary", "type": "long_text"},
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST second form failed: %d", rec.Code)
	}
	form2ID := decodeMap(t, rec)["id"].(string)

	// Workspace forms.count reflects actual forms
	rec = doJSON(t, tw, http.MethodGet, "/workspaces/"+wsID, nil, h)
	wsForms := decodeMap(t, rec)["forms"].(map[string]any)
	if wsForms["count"] != float64(1) {
		t.Fatalf("expected workspace forms.count == 1, got %v", wsForms)
	}

	// List forms with workspace_id filter & search filter
	rec = doJSON(t, tw, http.MethodGet, "/forms?workspace_id="+wsID, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /forms?workspace_id failed: %d", rec.Code)
	}
	byWS := decodeMap(t, rec)
	if byWS["total_items"] != float64(1) {
		t.Fatalf("expected 1 form in workspace %s, got %v", wsID, byWS)
	}

	rec = doJSON(t, tw, http.MethodGet, "/forms?search=incident", nil, h)
	bySearch := decodeMap(t, rec)
	if bySearch["total_items"] != float64(1) || bySearch["items"].([]any)[0].(map[string]any)["id"] != form2ID {
		t.Fatalf("expected form2 from search=incident, got %v", bySearch)
	}

	// GET single form + 404
	rec = doJSON(t, tw, http.MethodGet, "/forms/"+form1ID, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /forms/{id} failed: %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/forms/nonexistent-form", nil, h)
	assertTypeformError(t, rec, http.StatusNotFound, "NOT_FOUND")

	// PUT /forms/{id} replaces form definition
	rec = doJSON(t, tw, http.MethodPut, "/forms/"+form1ID, map[string]any{
		"title":  "Customer NPS Survey v2",
		"hidden": []string{"utm_campaign"},
		"settings": map[string]any{
			"language":  "fr",
			"is_public": true,
		},
		"fields": []map[string]any{
			{"id": "fld_name", "ref": "respondent_name", "title": "Full name", "type": "short_text"},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /forms/{id} failed: %d %s", rec.Code, rec.Body.String())
	}
	putResp := decodeMap(t, rec)
	if putResp["title"] != "Customer NPS Survey v2" || len(putResp["fields"].([]any)) != 1 {
		t.Fatalf("unexpected PUT response: %v", putResp)
	}
	if putResp["settings"].(map[string]any)["language"] != "fr" {
		t.Fatalf("expected language fr after PUT, got %v", putResp["settings"])
	}

	// PATCH /forms/{id} using RFC 6902 JSON Patch operations
	rec = doJSON(t, tw, http.MethodPatch, "/forms/"+form1ID, []map[string]any{
		{"op": "replace", "path": "/title", "value": "Customer NPS Survey v3"},
		{"op": "replace", "path": "/settings/is_public", "value": false},
		{"op": "add", "path": "/hidden/-", "value": "region"},
		{"op": "add", "path": "/fields/-", "value": map[string]any{"id": "fld_email", "title": "Email", "type": "email"}},
	}, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("PATCH /forms/{id} expected 204, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, tw, http.MethodGet, "/forms/"+form1ID, nil, h)
	patched := decodeMap(t, rec)
	if patched["title"] != "Customer NPS Survey v3" {
		t.Fatalf("expected patched title, got %v", patched["title"])
	}
	if patched["settings"].(map[string]any)["is_public"] != false {
		t.Fatalf("expected settings.is_public=false, got %v", patched["settings"])
	}
	if len(patched["hidden"].([]any)) != 2 || len(patched["fields"].([]any)) != 2 {
		t.Fatalf("expected patched hidden and fields length 2, got hidden=%v fields=%v", patched["hidden"], patched["fields"])
	}

	// Invalid PATCH path -> 400
	rec = doJSON(t, tw, http.MethodPatch, "/forms/"+form1ID, []map[string]any{
		{"op": "replace", "path": "/unsupported_field", "value": "x"},
	}, h)
	assertTypeformError(t, rec, http.StatusBadRequest, "BAD_REQUEST")

	// DELETE /forms/{id} -> 204, then 404
	rec = doJSON(t, tw, http.MethodDelete, "/forms/"+form2ID, nil, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /forms/{id} expected 204, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/forms/"+form2ID, nil, h)
	assertTypeformError(t, rec, http.StatusNotFound, "NOT_FOUND")
}

func TestResponsesSubmissionAndFiltering(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultHeaders()

	// Create form first
	rec := doJSON(t, tw, http.MethodPost, "/forms", map[string]any{
		"title":  "Support Triage Form",
		"hidden": []string{"account_tier"},
		"fields": []map[string]any{
			{"id": "f_email", "ref": "contact_email", "title": "Work Email", "type": "email"},
			{"id": "f_issue", "ref": "issue_desc", "title": "Describe the issue", "type": "long_text"},
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create form failed: %d", rec.Code)
	}
	formID := decodeMap(t, rec)["id"].(string)

	// Nonexistent form -> 404
	rec = doJSON(t, tw, http.MethodGet, "/forms/missing-form/responses", nil, h)
	assertTypeformError(t, rec, http.StatusNotFound, "NOT_FOUND")

	// Record 3 responses: 2 completed at different times, 1 incomplete
	rec = doJSON(t, tw, http.MethodPost, "/forms/"+formID+"/responses", map[string]any{
		"token":        "resp_01",
		"landed_at":    "2026-12-20T10:00:00Z",
		"submitted_at": "2026-12-20T10:02:00Z",
		"hidden":       map[string]string{"account_tier": "enterprise"},
		"answers": []map[string]any{
			{"field": map[string]any{"id": "f_email"}, "type": "email", "email": "alice@corp.example"},
			{"field": map[string]any{"ref": "issue_desc"}, "type": "text", "text": "SSO login failure on Okta"},
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST response 1 failed: %d %s", rec.Code, rec.Body.String())
	}
	r1 := decodeMap(t, rec)
	// Verify field metadata was enriched from the form definition
	ans0 := r1["answers"].([]any)[0].(map[string]any)["field"].(map[string]any)
	if ans0["ref"] != "contact_email" || ans0["type"] != "email" {
		t.Fatalf("expected answer field metadata to be enriched from form, got %v", ans0)
	}

	rec = doJSON(t, tw, http.MethodPost, "/forms/"+formID+"/responses", map[string]any{
		"token":        "resp_02",
		"landed_at":    "2026-12-25T14:00:00Z",
		"submitted_at": "2026-12-25T14:05:00Z",
		"hidden":       map[string]string{"account_tier": "starter"},
		"answers": []map[string]any{
			{"field": map[string]any{"id": "f_email"}, "type": "email", "email": "bob@startup.io"},
			{"field": map[string]any{"id": "f_issue"}, "type": "text", "text": "Billing invoice question"},
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST response 2 failed: %d", rec.Code)
	}

	completedFalse := false
	rec = doJSON(t, tw, http.MethodPost, "/forms/"+formID+"/responses", map[string]any{
		"token":     "resp_03_partial",
		"landed_at": "2026-12-28T09:00:00Z",
		"completed": completedFalse,
		"answers":   []map[string]any{},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST partial response 3 failed: %d", rec.Code)
	}

	// List all responses -> total_items=3, page_count=1
	rec = doJSON(t, tw, http.MethodGet, "/forms/"+formID+"/responses", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET responses failed: %d %s", rec.Code, rec.Body.String())
	}
	allResp := decodeMap(t, rec)
	if allResp["total_items"] != float64(3) || allResp["page_count"] != float64(1) {
		t.Fatalf("expected total_items=3, page_count=1, got %v", allResp)
	}

	// Filter completed=true -> 2 items; completed=false -> 1 item
	rec = doJSON(t, tw, http.MethodGet, "/forms/"+formID+"/responses?completed=true", nil, h)
	compTrue := decodeMap(t, rec)
	if compTrue["total_items"] != float64(2) {
		t.Fatalf("expected 2 completed responses, got %v", compTrue)
	}

	rec = doJSON(t, tw, http.MethodGet, "/forms/"+formID+"/responses?completed=false", nil, h)
	compFalse := decodeMap(t, rec)
	if compFalse["total_items"] != float64(1) || compFalse["items"].([]any)[0].(map[string]any)["token"] != "resp_03_partial" {
		t.Fatalf("expected 1 incomplete response, got %v", compFalse)
	}

	// Filter since & until
	rec = doJSON(t, tw, http.MethodGet, "/forms/"+formID+"/responses?since=2026-12-21T00:00:00Z&until=2026-12-26T00:00:00Z", nil, h)
	byRange := decodeMap(t, rec)
	if byRange["total_items"] != float64(1) || byRange["items"].([]any)[0].(map[string]any)["token"] != "resp_02" {
		t.Fatalf("expected only resp_02 in since/until window, got %v", byRange)
	}

	// Filter query (case-insensitive match across answers & hidden fields)
	rec = doJSON(t, tw, http.MethodGet, "/forms/"+formID+"/responses?query=OKTA", nil, h)
	byQuery := decodeMap(t, rec)
	if byQuery["total_items"] != float64(1) || byQuery["items"].([]any)[0].(map[string]any)["token"] != "resp_01" {
		t.Fatalf("expected only resp_01 matching query=OKTA, got %v", byQuery)
	}

	// Pagination with page_size=1 -> total_items=3, page_count=3, len(items)=1
	rec = doJSON(t, tw, http.MethodGet, "/forms/"+formID+"/responses?page_size=1", nil, h)
	page1 := decodeMap(t, rec)
	if page1["total_items"] != float64(3) || page1["page_count"] != float64(3) || len(page1["items"].([]any)) != 1 {
		t.Fatalf("unexpected page_size=1 result: %v", page1)
	}
	firstTok := page1["items"].([]any)[0].(map[string]any)["token"].(string)

	// Cursor pagination with after=<firstTok>
	rec = doJSON(t, tw, http.MethodGet, "/forms/"+formID+"/responses?page_size=1&after="+firstTok, nil, h)
	page2 := decodeMap(t, rec)
	secondTok := page2["items"].([]any)[0].(map[string]any)["token"].(string)
	if secondTok == firstTok {
		t.Fatalf("expected next response after cursor %s", firstTok)
	}

	// Invalid since timestamp -> 400
	rec = doJSON(t, tw, http.MethodGet, "/forms/"+formID+"/responses?since=not-a-date", nil, h)
	assertTypeformError(t, rec, http.StatusBadRequest, "BAD_REQUEST")

	// DELETE specific response -> 204
	rec = doJSON(t, tw, http.MethodDelete, "/forms/"+formID+"/responses?included_response_ids=resp_03_partial", nil, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE responses expected 204, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/forms/"+formID+"/responses", nil, h)
	if decodeMap(t, rec)["total_items"] != float64(2) {
		t.Fatalf("expected 2 responses after deletion")
	}
}

func TestWebhooksAndSignedFormResponseDelivery(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultHeaders()

	// Create form
	rec := doJSON(t, tw, http.MethodPost, "/forms", map[string]any{
		"title":  "Incident Escalation Form",
		"hidden": []string{"severity"},
		"fields": []map[string]any{
			{"id": "fld_desc", "ref": "desc", "title": "Incident Description", "type": "long_text"},
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create form failed: %d", rec.Code)
	}
	formID := decodeMap(t, rec)["id"].(string)

	type receivedWebhook struct {
		SigHeader string
		UserAgent string
		Body      []byte
	}
	deliveries := make(chan receivedWebhook, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		deliveries <- receivedWebhook{
			SigHeader: r.Header.Get("Typeform-Signature"),
			UserAgent: r.Header.Get("User-Agent"),
			Body:      b,
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Validation: invalid URL -> 400
	rec = doJSON(t, tw, http.MethodPut, "/forms/"+formID+"/webhooks/bad-hook", map[string]any{
		"url":     "not-a-url",
		"enabled": true,
	}, h)
	assertTypeformError(t, rec, http.StatusBadRequest, "VALIDATION_ERROR")

	// Register enabled webhook with secret
	const secret = "tf_webhook_secret_key_987"
	rec = doJSON(t, tw, http.MethodPut, "/forms/"+formID+"/webhooks/siem-ingest", map[string]any{
		"url":        srv.URL,
		"enabled":    true,
		"secret":     secret,
		"verify_ssl": true,
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT webhook failed: %d %s", rec.Code, rec.Body.String())
	}
	wh := decodeMap(t, rec)
	whID := wh["id"].(string)
	if wh["tag"] != "siem-ingest" || wh["enabled"] != true || wh["verify_ssl"] != true || wh["secret"] != secret {
		t.Fatalf("unexpected webhook object: %v", wh)
	}

	// Register a second disabled webhook that should NOT receive events
	disabledCalled := make(chan struct{}, 1)
	disabledSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		disabledCalled <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer disabledSrv.Close()

	rec = doJSON(t, tw, http.MethodPut, "/forms/"+formID+"/webhooks/disabled-hook", map[string]any{
		"url":        disabledSrv.URL,
		"enabled":    false,
		"verify_ssl": false,
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT disabled webhook failed: %d", rec.Code)
	}

	// List & GET webhooks
	rec = doJSON(t, tw, http.MethodGet, "/forms/"+formID+"/webhooks", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET webhooks failed: %d", rec.Code)
	}
	items := decodeMap(t, rec)["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("expected 2 webhooks, got %d", len(items))
	}

	rec = doJSON(t, tw, http.MethodGet, "/forms/"+formID+"/webhooks/siem-ingest", nil, h)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["id"] != whID {
		t.Fatalf("GET single webhook failed: %d %s", rec.Code, rec.Body.String())
	}

	// Submit a response -> fires signed form_response webhook!
	rec = doJSON(t, tw, http.MethodPost, "/forms/"+formID+"/responses", map[string]any{
		"token":  "resp_wh_01",
		"hidden": map[string]string{"severity": "sev1"},
		"answers": []map[string]any{
			{"field": map[string]any{"id": "fld_desc"}, "type": "text", "text": "Suspicious OAuth grant detected"},
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST response failed: %d %s", rec.Code, rec.Body.String())
	}

	select {
	case del := <-deliveries:
		expectedSig := "sha256=" + saasutil.HMACSHA256Base64(secret, del.Body)
		if del.SigHeader != expectedSig {
			t.Fatalf("Typeform-Signature mismatch: got %q, want %q", del.SigHeader, expectedSig)
		}
		if del.UserAgent != "Typeform Webhooks" {
			t.Fatalf("expected User-Agent 'Typeform Webhooks', got %q", del.UserAgent)
		}
		var payload map[string]any
		if err := json.Unmarshal(del.Body, &payload); err != nil {
			t.Fatalf("unmarshal webhook payload: %v", err)
		}
		if payload["event_type"] != "form_response" || payload["event_id"] == "" {
			t.Fatalf("unexpected webhook envelope: %v", payload)
		}
		fr := payload["form_response"].(map[string]any)
		if fr["form_id"] != formID || fr["token"] != "resp_wh_01" {
			t.Fatalf("unexpected form_response body: %v", fr)
		}
		def := fr["definition"].(map[string]any)
		if def["title"] != "Incident Escalation Form" || len(def["fields"].([]any)) != 1 {
			t.Fatalf("unexpected webhook definition block: %v", def)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for form_response webhook delivery")
	}

	// Ensure disabled webhook was NOT called
	select {
	case <-disabledCalled:
		t.Fatal("disabled webhook should not have been invoked")
	case <-time.After(150 * time.Millisecond):
	}

	// Delete webhook -> 204, then 404
	rec = doJSON(t, tw, http.MethodDelete, "/forms/"+formID+"/webhooks/siem-ingest", nil, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE webhook expected 204, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/forms/"+formID+"/webhooks/siem-ingest", nil, h)
	assertTypeformError(t, rec, http.StatusNotFound, "NOT_FOUND")
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"auth": map[string]any{
			"tokens": []string{"tfp_scenario_seeded_token"},
		},
		"workspaces": []map[string]any{
			{"id": "ws_secops", "name": "SecOps Workspace", "shared": true},
		},
		"forms": []map[string]any{
			{
				"id":           "tf_phish_report",
				"title":        "Phishing Report Form",
				"workspace_id": "ws_secops",
				"hidden":       []string{"reporter_dept"},
				"fields": []map[string]any{
					{"id": "f_subj", "ref": "email_subject", "title": "Email Subject", "type": "short_text"},
				},
				"responses": []map[string]any{
					{
						"token":        "seed_resp_01",
						"submitted_at": "2026-12-29T12:00:00Z",
						"hidden":       map[string]string{"reporter_dept": "finance"},
						"answers": []map[string]any{
							{"field": map[string]any{"id": "f_subj"}, "type": "text", "text": "Urgent Wire Transfer"},
						},
					},
				},
				"webhooks": []map[string]any{
					{
						"tag":        "soc-alert",
						"url":        "https://collector.simverse/typeform",
						"enabled":    true,
						"verify_ssl": true,
						"secret":     "whsec_seeded_tf",
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	seededH := bearerHeaders("tfp_scenario_seeded_token")

	// Verify seeded workspace, form, response, and webhook
	rec := doJSON(t, tw, http.MethodGet, "/workspaces/ws_secops", nil, seededH)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["name"] != "SecOps Workspace" {
		t.Fatalf("GET seeded workspace failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, tw, http.MethodGet, "/forms/tf_phish_report", nil, seededH)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["title"] != "Phishing Report Form" {
		t.Fatalf("GET seeded form failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, tw, http.MethodGet, "/forms/tf_phish_report/responses", nil, seededH)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["total_items"] != float64(1) {
		t.Fatalf("GET seeded responses failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, tw, http.MethodGet, "/forms/tf_phish_report/webhooks/soc-alert", nil, seededH)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["secret"] != "whsec_seeded_tf" {
		t.Fatalf("GET seeded webhook failed: %d %s", rec.Code, rec.Body.String())
	}

	// Reset wipes seeded records and seeded credentials
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}

	// Seeded token is no longer valid
	rec = doJSON(t, tw, http.MethodGet, "/me", nil, seededH)
	assertAuthFailed(t, rec)

	// Default token still works; seeded form and workspace are gone
	rec = doJSON(t, tw, http.MethodGet, "/me", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected default token to work after Reset, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/forms/tf_phish_report", nil, defaultHeaders())
	assertTypeformError(t, rec, http.StatusNotFound, "NOT_FOUND")
	rec = doJSON(t, tw, http.MethodGet, "/workspaces/ws_secops", nil, defaultHeaders())
	assertTypeformError(t, rec, http.StatusNotFound, "NOT_FOUND")
}

package bamboohr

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
	tw := New("simverse", st)
	if err := tw.Reset(context.Background()); err != nil {
		t.Fatalf("reset twin: %v", err)
	}
	return tw
}

func doReq(t *testing.T, tw *Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			rdr = strings.NewReader(v)
		case []byte:
			rdr = bytes.NewReader(v)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal request body: %v", err)
			}
			rdr = bytes.NewReader(b)
		}
	}
	req := httptest.NewRequest(method, path, rdr)
	req.Host = "api.bamboohr.simverse"
	if body != nil && headers["Content-Type"] == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, req)
	return rec
}

func basicAuthHeader(user, pass string) map[string]string {
	enc := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return map[string]string{
		"Authorization": "Basic " + enc,
		"Accept":        "application/json",
	}
}

func bearerAuthHeader(token string) map[string]string {
	return map[string]string{
		"Authorization": "Bearer " + token,
		"Accept":        "application/json",
	}
}

func defaultBasicAuth() map[string]string {
	return basicAuthHeader(DefaultAPIKey, "x")
}

func defaultBearerAuth() map[string]string {
	return bearerAuthHeader(DefaultOAuthToken)
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON map (status=%d): %v; body=%s", rec.Code, err, rec.Body.String())
	}
	return out
}

func decodeSlice(t *testing.T, rec *httptest.ResponseRecorder) []map[string]any {
	t.Helper()
	var out []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON slice (status=%d): %v; body=%s", rec.Code, err, rec.Body.String())
	}
	return out
}

func assertBamboo401(t *testing.T, rec *httptest.ResponseRecorder, desc string) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("%s: status = %d, want 401; body=%s", desc, rec.Code, rec.Body.String())
	}
	wwwAuth := rec.Header().Get("WWW-Authenticate")
	if wwwAuth != `Basic realm="BambooHR"` {
		t.Fatalf("%s: WWW-Authenticate = %q, want %q", desc, wwwAuth, `Basic realm="BambooHR"`)
	}
	if rec.Header().Get("X-BambooHR-Error-Message") == "" {
		t.Fatalf("%s: expected X-BambooHR-Error-Message header", desc)
	}
	m := decodeMap(t, rec)
	if m["error"] != "Unauthorized" {
		t.Fatalf("%s: error = %v, want Unauthorized", desc, m["error"])
	}
}

func TestMetadataAndHealth(t *testing.T) {
	tw := newTestTwin(t)
	if tw.Name() != "bamboohr" {
		t.Fatalf("Name() = %q, want bamboohr", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "bamboohr.simverse" || hosts[1] != "api.bamboohr.simverse" {
		t.Fatalf("Hostnames() = %v, want [bamboohr.simverse api.bamboohr.simverse]", hosts)
	}

	// Custom TLD check
	st, err := store.Open(context.Background(), "sqlite://:memory:")
	if err != nil {
		t.Fatalf("open memory store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	customTw := New("corp.local", st)
	customHosts := customTw.Hostnames()
	if len(customHosts) != 2 || customHosts[0] != "bamboohr.corp.local" || customHosts[1] != "api.bamboohr.corp.local" {
		t.Fatalf("custom Hostnames() = %v", customHosts)
	}

	for _, path := range []string{"/", "/health"} {
		rec := doReq(t, tw, http.MethodGet, path, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", path, rec.Code)
		}
		m := decodeMap(t, rec)
		if m["status"] != "ok" || m["service"] != "simverse-bamboohr" {
			t.Fatalf("GET %s body = %v", path, m)
		}
	}
}

func TestAuthenticationEnforcementAndOAuth2(t *testing.T) {
	tw := newTestTwin(t)
	ctx := context.Background()

	// 1. Missing auth -> 401 with WWW-Authenticate: Basic realm="BambooHR"
	rec := doReq(t, tw, http.MethodGet, "/api/gateway.php/acme/v1/employees/directory", nil, nil)
	assertBamboo401(t, rec, "missing auth on gateway path")

	rec = doReq(t, tw, http.MethodGet, "/v1/employees/directory", nil, nil)
	assertBamboo401(t, rec, "missing auth on /v1 alias")

	// 2. Wrong schemes -> 401
	rec = doReq(t, tw, http.MethodGet, "/v1/employees/directory", nil, map[string]string{
		"Authorization": "Token " + DefaultAPIKey,
	})
	assertBamboo401(t, rec, "unsupported Token scheme")

	rec = doReq(t, tw, http.MethodGet, "/v1/employees/directory", nil, map[string]string{
		"X-API-Key": DefaultAPIKey,
	})
	assertBamboo401(t, rec, "unsupported X-API-Key header")

	// Using API key as Bearer token (wrong scheme) -> 401
	rec = doReq(t, tw, http.MethodGet, "/v1/employees/directory", nil, bearerAuthHeader(DefaultAPIKey))
	assertBamboo401(t, rec, "API key sent as Bearer")

	// Using OAuth token as Basic username (wrong scheme) -> 401
	rec = doReq(t, tw, http.MethodGet, "/v1/employees/directory", nil, basicAuthHeader(DefaultOAuthToken, "x"))
	assertBamboo401(t, rec, "OAuth token sent as Basic")

	// 3. Invalid credentials -> 401
	rec = doReq(t, tw, http.MethodGet, "/v1/employees/directory", nil, basicAuthHeader("invalid_key", "x"))
	assertBamboo401(t, rec, "invalid Basic API key")

	rec = doReq(t, tw, http.MethodGet, "/v1/employees/directory", nil, bearerAuthHeader("invalid_oauth_token"))
	assertBamboo401(t, rec, "invalid Bearer token")

	// 4. Valid default Basic Auth (<api_key>:x) -> 200
	rec = doReq(t, tw, http.MethodGet, "/api/gateway.php/acme/v1/employees/directory", nil, defaultBasicAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("default Basic Auth status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	// Valid default Basic Auth with arbitrary password -> 200
	rec = doReq(t, tw, http.MethodGet, "/v1/employees/directory", nil, basicAuthHeader(DefaultAPIKey, "anything"))
	if rec.Code != http.StatusOK {
		t.Fatalf("default Basic Auth arbitrary password status = %d, want 200", rec.Code)
	}

	// 5. Valid default OAuth Bearer token -> 200
	rec = doReq(t, tw, http.MethodGet, "/api/gateway.php/acme/v1/employees/directory", nil, defaultBearerAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("default OAuth Bearer status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	// 6. OAuth 2.0 token exchange via /token.php?request=token and /oauth/token
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", DefaultOAuthClientID)
	form.Set("client_secret", DefaultOAuthClientSecret)
	rec = doReq(t, tw, http.MethodPost, "/token.php?request=token", form.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("OAuth token exchange status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	tokResp := decodeMap(t, rec)
	accessTok, _ := tokResp["access_token"].(string)
	refreshTok, _ := tokResp["refresh_token"].(string)
	if !strings.HasPrefix(accessTok, "bhr_at_") || !strings.HasPrefix(refreshTok, "bhr_rt_") {
		t.Fatalf("unexpected OAuth tokens: %v", tokResp)
	}

	// Minted OAuth Bearer token works on API routes
	rec = doReq(t, tw, http.MethodGet, "/v1/employees/directory", nil, bearerAuthHeader(accessTok))
	if rec.Code != http.StatusOK {
		t.Fatalf("minted OAuth token status = %d, want 200", rec.Code)
	}

	// Refresh token grant via /api/gateway.php/acme/oauth/token
	rec = doReq(t, tw, http.MethodPost, "/api/gateway.php/acme/oauth/token", map[string]any{
		"grant_type":    "refresh_token",
		"refresh_token": refreshTok,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("OAuth refresh status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	// 7. Revoked credential returns 401
	revoked, err := tw.AuthStore().RevokeByToken(ctx, DefaultAPIKey)
	if err != nil || !revoked {
		t.Fatalf("RevokeByToken failed: revoked=%v err=%v", revoked, err)
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/employees/directory", nil, defaultBasicAuth())
	assertBamboo401(t, rec, "revoked default API key")

	revoked, err = tw.AuthStore().RevokeByToken(ctx, accessTok)
	if err != nil || !revoked {
		t.Fatalf("RevokeByToken(accessTok) failed: revoked=%v err=%v", revoked, err)
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/employees/directory", nil, bearerAuthHeader(accessTok))
	assertBamboo401(t, rec, "revoked minted OAuth token")

	// 8. Seeded custom API key & Bearer token work
	err = tw.Seed(ctx, map[string]any{
		"api_keys": []string{"custom_hr_api_key"},
		"tokens":   []string{"custom_hr_bearer_tok"},
	})
	if err != nil {
		t.Fatalf("Seed custom creds: %v", err)
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/employees/directory", nil, basicAuthHeader("custom_hr_api_key", "x"))
	if rec.Code != http.StatusOK {
		t.Fatalf("seeded custom API key status = %d, want 200", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/employees/directory", nil, bearerAuthHeader("custom_hr_bearer_tok"))
	if rec.Code != http.StatusOK {
		t.Fatalf("seeded custom Bearer token status = %d, want 200", rec.Code)
	}
}

func TestEmployeesLifecycleAndChanged(t *testing.T) {
	tw := newTestTwin(t)

	// Missing required fields -> 400
	rec := doReq(t, tw, http.MethodPost, "/api/gateway.php/acme/v1/employees/", map[string]any{
		"firstName": "Alice",
	}, defaultBasicAuth())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST employee missing lastName status = %d, want 400", rec.Code)
	}

	// Create employee 1 via gateway path
	beforeCreate := time.Now().UTC().Add(-1 * time.Second).Format(time.RFC3339)
	rec = doReq(t, tw, http.MethodPost, "/api/gateway.php/acme/v1/employees/", map[string]any{
		"firstName":  "Alice",
		"lastName":   "Mercer",
		"workEmail":  "alice@acme.simverse",
		"department": "Security",
		"jobTitle":   "Staff Security Engineer",
		"location":   "Austin, TX",
		"division":   "Engineering",
	}, defaultBasicAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST employee status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	loc := rec.Header().Get("Location")
	if !strings.Contains(loc, "/api/gateway.php/acme/v1/employees/101") {
		t.Fatalf("Location = %q, want to contain /api/gateway.php/acme/v1/employees/101", loc)
	}
	created := decodeMap(t, rec)
	if created["id"] != "101" || created["status"] != "Active" {
		t.Fatalf("created employee = %v", created)
	}

	// Create employee 2 via /v1 alias
	rec = doReq(t, tw, http.MethodPost, "/v1/employees/", map[string]any{
		"firstName":  "Bob",
		"lastName":   "Vance",
		"workEmail":  "bob@acme.simverse",
		"department": "Sales",
		"jobTitle":   "Account Executive",
	}, defaultBearerAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST employee 2 status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.HasSuffix(rec.Header().Get("Location"), "/employees/102") {
		t.Fatalf("Location = %q, want suffix /employees/102", rec.Header().Get("Location"))
	}

	// GET /v1/employees/directory
	rec = doReq(t, tw, http.MethodGet, "/api/gateway.php/acme/v1/employees/directory", nil, defaultBasicAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET directory status = %d, want 200", rec.Code)
	}
	dir := decodeMap(t, rec)
	fields, ok := dir["fields"].([]any)
	if !ok || len(fields) == 0 {
		t.Fatalf("directory fields missing: %v", dir)
	}
	emps, ok := dir["employees"].([]any)
	if !ok || len(emps) != 2 {
		t.Fatalf("directory employees count = %d, want 2", len(emps))
	}

	// GET /v1/employees/{id}?fields=...
	rec = doReq(t, tw, http.MethodGet, "/api/gateway.php/acme/v1/employees/101?fields=firstName,lastName,workEmail,department,jobTitle,status,terminationDate", nil, defaultBasicAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET employee 101 status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	emp101 := decodeMap(t, rec)
	if emp101["id"] != "101" || emp101["firstName"] != "Alice" || emp101["department"] != "Security" || emp101["status"] != "Active" {
		t.Fatalf("unexpected employee 101 fields: %v", emp101)
	}
	if emp101["terminationDate"] != nil {
		t.Fatalf("expected nil terminationDate, got %v", emp101["terminationDate"])
	}
	// Ensure unrequested fields are not returned when ?fields= is specified
	if _, exists := emp101["location"]; exists {
		t.Fatalf("expected unrequested field 'location' to be omitted, got %v", emp101)
	}

	// GET nonexistent employee -> 404
	rec = doReq(t, tw, http.MethodGet, "/v1/employees/999?fields=firstName", nil, defaultBasicAuth())
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET missing employee status = %d, want 404", rec.Code)
	}

	// Pause briefly so nanosecond timestamp advances cleanly for /changed test
	time.Sleep(5 * time.Millisecond)
	afterCreates := time.Now().UTC().Format(time.RFC3339Nano)
	time.Sleep(5 * time.Millisecond)

	// POST /v1/employees/102 -> offboard employee (status=Inactive + terminationDate)
	rec = doReq(t, tw, http.MethodPost, "/api/gateway.php/acme/v1/employees/102", map[string]any{
		"status":          "Inactive",
		"terminationDate": "2026-12-29",
		"jobTitle":        "Former Account Executive",
	}, defaultBasicAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("POST update employee 102 status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	updated102 := decodeMap(t, rec)
	if updated102["status"] != "Inactive" || updated102["terminationDate"] != "2026-12-29" {
		t.Fatalf("updated employee 102 = %v", updated102)
	}

	// Verify invalid status -> 400
	rec = doReq(t, tw, http.MethodPost, "/v1/employees/102", map[string]any{
		"status": "TerminatedInvalid",
	}, defaultBasicAuth())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST invalid status = %d, want 400", rec.Code)
	}

	// Verify GET /v1/employees/102 reflects updated fields
	rec = doReq(t, tw, http.MethodGet, "/v1/employees/102?fields=status,terminationDate,jobTitle", nil, defaultBasicAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET updated employee 102 status = %d, want 200", rec.Code)
	}
	emp102 := decodeMap(t, rec)
	if emp102["status"] != "Inactive" || emp102["terminationDate"] != "2026-12-29" {
		t.Fatalf("GET updated employee 102 = %v", emp102)
	}

	// GET /v1/employees/changed without since -> 400
	rec = doReq(t, tw, http.MethodGet, "/v1/employees/changed", nil, defaultBasicAuth())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("GET changed missing since status = %d, want 400", rec.Code)
	}

	// GET /v1/employees/changed?since=<beforeCreate> returns both 101 (Inserted) and 102 (Updated)
	rec = doReq(t, tw, http.MethodGet, "/api/gateway.php/acme/v1/employees/changed?since="+url.QueryEscape(beforeCreate), nil, defaultBasicAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET changed status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	chResp := decodeMap(t, rec)
	chEmps, ok := chResp["employees"].(map[string]any)
	if !ok || len(chEmps) != 2 {
		t.Fatalf("changed employees = %v, want 2 entries", chResp)
	}
	e101Ch := chEmps["101"].(map[string]any)
	e102Ch := chEmps["102"].(map[string]any)
	if e101Ch["action"] != "Inserted" || e102Ch["action"] != "Updated" {
		t.Fatalf("unexpected change actions: 101=%v, 102=%v", e101Ch, e102Ch)
	}

	// GET /v1/employees/changed?since=<afterCreates> returns ONLY 102
	rec = doReq(t, tw, http.MethodGet, "/v1/employees/changed?since="+url.QueryEscape(afterCreates), nil, defaultBasicAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET changed since afterCreates status = %d, want 200", rec.Code)
	}
	chRecent := decodeMap(t, rec)["employees"].(map[string]any)
	if len(chRecent) != 1 || chRecent["102"] == nil {
		t.Fatalf("expected only employee 102 in recent changes, got %v", chRecent)
	}

	// Metadata endpoints
	rec = doReq(t, tw, http.MethodGet, "/v1/meta/fields", nil, defaultBasicAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/meta/fields status = %d, want 200", rec.Code)
	}
	if len(decodeSlice(t, rec)) == 0 {
		t.Fatalf("expected non-empty field catalog")
	}
}

func TestTimeOffWorkflowAndWhosOut(t *testing.T) {
	tw := newTestTwin(t)

	// Create two employees
	rec := doReq(t, tw, http.MethodPost, "/v1/employees/", map[string]any{
		"firstName": "Alice",
		"lastName":  "Mercer",
	}, defaultBasicAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("create emp 101 failed: %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodPost, "/v1/employees/", map[string]any{
		"firstName": "Charlie",
		"lastName":  "Day",
	}, defaultBasicAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("create emp 102 failed: %d", rec.Code)
	}

	// Request for nonexistent employee -> 404
	rec = doReq(t, tw, http.MethodPut, "/v1/employees/999/time_off/request", map[string]any{
		"start": "2026-07-01",
		"end":   "2026-07-03",
	}, defaultBasicAuth())
	if rec.Code != http.StatusNotFound {
		t.Fatalf("time_off for missing employee = %d, want 404", rec.Code)
	}

	// Invalid date range (end < start) -> 400
	rec = doReq(t, tw, http.MethodPut, "/v1/employees/101/time_off/request", map[string]any{
		"start": "2026-07-10",
		"end":   "2026-07-05",
	}, defaultBasicAuth())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("time_off invalid range = %d, want 400", rec.Code)
	}

	// Create time-off request #1 for Alice (default status=requested)
	rec = doReq(t, tw, http.MethodPut, "/api/gateway.php/acme/v1/employees/101/time_off/request", map[string]any{
		"start":         "2026-07-01",
		"end":           "2026-07-03",
		"timeOffTypeId": "1",
		"notes": []map[string]any{
			{"from": "employee", "note": "Summer break"},
		},
	}, defaultBasicAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("create time_off #1 status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	req1 := decodeMap(t, rec)
	statusObj := req1["status"].(map[string]any)
	if req1["id"] != "1" || req1["employeeId"] != "101" || statusObj["status"] != "requested" {
		t.Fatalf("unexpected time_off #1: %v", req1)
	}
	amtObj := req1["amount"].(map[string]any)
	if amtObj["amount"] != "24" {
		t.Fatalf("expected auto-computed amount 24 hours (3 days), got %v", amtObj)
	}

	// Create time-off request #2 for Charlie
	rec = doReq(t, tw, http.MethodPut, "/v1/employees/102/time_off/request", map[string]any{
		"start":         "2026-07-05",
		"end":           "2026-07-06",
		"timeOffTypeId": "2",
	}, defaultBasicAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("create time_off #2 status = %d, want 201", rec.Code)
	}

	// Create time-off request #3 for Charlie (to test canceled/superseded)
	rec = doReq(t, tw, http.MethodPut, "/v1/employees/102/time_off/request", map[string]any{
		"start":         "2026-08-01",
		"end":           "2026-08-02",
		"timeOffTypeId": "3",
	}, defaultBasicAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("create time_off #3 status = %d, want 201", rec.Code)
	}

	// Before approval, whos_out should be empty
	rec = doReq(t, tw, http.MethodGet, "/v1/time_off/whos_out?start=2026-07-01&end=2026-07-31", nil, defaultBasicAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET whos_out status = %d, want 200", rec.Code)
	}
	if len(decodeSlice(t, rec)) != 0 {
		t.Fatalf("expected 0 entries in whos_out before approval")
	}

	// Approve request #1
	rec = doReq(t, tw, http.MethodPut, "/api/gateway.php/acme/v1/time_off/requests/1/status", map[string]any{
		"status": "approved",
		"note":   "Have a great trip!",
	}, defaultBasicAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("approve request #1 status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	approved1 := decodeMap(t, rec)
	if approved1["status"].(map[string]any)["status"] != "approved" {
		t.Fatalf("expected approved status, got %v", approved1["status"])
	}
	if approved1["notes"].(map[string]any)["manager"] != "Have a great trip!" {
		t.Fatalf("expected manager note, got %v", approved1["notes"])
	}

	// Deny request #2
	rec = doReq(t, tw, http.MethodPut, "/v1/time_off/requests/2/status", map[string]any{
		"status": "denied",
		"note":   "Coverage needed",
	}, defaultBasicAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("deny request #2 status = %d, want 200", rec.Code)
	}

	// Cancel and supersede transitions on request #3
	rec = doReq(t, tw, http.MethodPut, "/v1/time_off/requests/3/status", map[string]any{
		"status": "canceled",
	}, defaultBasicAuth())
	if rec.Code != http.StatusOK || decodeMap(t, rec)["status"].(map[string]any)["status"] != "canceled" {
		t.Fatalf("cancel request #3 failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, tw, http.MethodPut, "/v1/time_off/requests/3/status", map[string]any{
		"status": "superseded",
	}, defaultBasicAuth())
	if rec.Code != http.StatusOK || decodeMap(t, rec)["status"].(map[string]any)["status"] != "superseded" {
		t.Fatalf("supersede request #3 failed: %d %s", rec.Code, rec.Body.String())
	}

	// Invalid status transition -> 400
	rec = doReq(t, tw, http.MethodPut, "/v1/time_off/requests/1/status", map[string]any{
		"status": "bogus",
	}, defaultBasicAuth())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid status transition = %d, want 400", rec.Code)
	}

	// Missing request -> 404
	rec = doReq(t, tw, http.MethodPut, "/v1/time_off/requests/999/status", map[string]any{
		"status": "approved",
	}, defaultBasicAuth())
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing request status = %d, want 404", rec.Code)
	}

	// Filter GET /v1/time_off/requests by start, end, employeeId, status
	rec = doReq(t, tw, http.MethodGet, "/v1/time_off/requests?start=2026-07-01&end=2026-07-31&status=approved", nil, defaultBasicAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("list time_off filtered status = %d, want 200", rec.Code)
	}
	filtered := decodeSlice(t, rec)
	if len(filtered) != 1 || filtered[0]["id"] != "1" {
		t.Fatalf("expected only request #1, got %v", filtered)
	}

	rec = doReq(t, tw, http.MethodGet, "/v1/time_off/requests?employeeId=102", nil, defaultBasicAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("list time_off by employeeId status = %d, want 200", rec.Code)
	}
	if len(decodeSlice(t, rec)) != 2 {
		t.Fatalf("expected 2 requests for employee 102")
	}

	// GET /v1/time_off/whos_out returns ONLY approved request #1 (not denied #2)
	rec = doReq(t, tw, http.MethodGet, "/api/gateway.php/acme/v1/time_off/whos_out?start=2026-07-01&end=2026-07-10", nil, defaultBasicAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET whos_out status = %d, want 200", rec.Code)
	}
	out := decodeSlice(t, rec)
	if len(out) != 1 || out[0]["type"] != "timeOff" || out[0]["name"] != "Alice Mercer" {
		t.Fatalf("unexpected whos_out: %v", out)
	}
}

func TestWebhooksCRUDAndHMACDelivery(t *testing.T) {
	tw := newTestTwin(t)

	type capturedHook struct {
		signature string
		timestamp string
		event     string
		body      []byte
	}
	var (
		mu       sync.Mutex
		received []capturedHook
		notifyCh = make(chan struct{}, 10)
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, capturedHook{
			signature: r.Header.Get("X-BambooHR-Signature"),
			timestamp: r.Header.Get("X-BambooHR-Timestamp"),
			event:     r.Header.Get("X-BambooHR-Event"),
			body:      body,
		})
		mu.Unlock()
		notifyCh <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// POST /v1/webhooks/ missing required fields -> 400
	rec := doReq(t, tw, http.MethodPost, "/v1/webhooks/", map[string]any{
		"name": "Missing URL",
	}, defaultBasicAuth())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST webhook missing url = %d, want 400", rec.Code)
	}

	// Create webhook
	rec = doReq(t, tw, http.MethodPost, "/api/gateway.php/acme/v1/webhooks/", map[string]any{
		"name":                 "HR Offboarding Sync",
		"url":                  srv.URL,
		"format":               "json",
		"monitorFields":        []string{"status", "terminationDate", "jobTitle"},
		"postFields":           map[string]string{"firstName": "First name", "lastName": "Last name", "status": "Status", "terminationDate": "Termination date"},
		"includeCompanyDomain": true,
	}, defaultBasicAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST webhook status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	createdWH := decodeMap(t, rec)
	whID, _ := createdWH["id"].(string)
	privateKey, _ := createdWH["privateKey"].(string)
	if whID == "" || privateKey == "" {
		t.Fatalf("expected id and privateKey on webhook create: %v", createdWH)
	}

	// GET /v1/webhooks/ lists webhooks without exposing privateKey
	rec = doReq(t, tw, http.MethodGet, "/v1/webhooks/", nil, defaultBasicAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET webhooks status = %d, want 200", rec.Code)
	}
	whList := decodeMap(t, rec)["webhooks"].([]any)
	if len(whList) != 1 {
		t.Fatalf("expected 1 webhook, got %d", len(whList))
	}
	if _, leaked := whList[0].(map[string]any)["privateKey"]; leaked {
		t.Fatalf("privateKey should not be exposed in GET /v1/webhooks/")
	}

	// GET /v1/webhooks/{id}
	rec = doReq(t, tw, http.MethodGet, "/v1/webhooks/"+whID, nil, defaultBasicAuth())
	if rec.Code != http.StatusOK || decodeMap(t, rec)["name"] != "HR Offboarding Sync" {
		t.Fatalf("GET webhook %s failed: %d %s", whID, rec.Code, rec.Body.String())
	}

	// PUT /v1/webhooks/{id}
	rec = doReq(t, tw, http.MethodPut, "/v1/webhooks/"+whID, map[string]any{
		"name": "HR Provisioning & Offboarding Sync",
	}, defaultBasicAuth())
	if rec.Code != http.StatusOK || decodeMap(t, rec)["name"] != "HR Provisioning & Offboarding Sync" {
		t.Fatalf("PUT webhook %s failed: %d %s", whID, rec.Code, rec.Body.String())
	}

	// Trigger employee.created webhook
	rec = doReq(t, tw, http.MethodPost, "/api/gateway.php/acme/v1/employees/", map[string]any{
		"firstName": "Dana",
		"lastName":  "Scully",
		"workEmail": "dana@acme.simverse",
	}, defaultBasicAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST employee status = %d, want 201", rec.Code)
	}
	empID := decodeMap(t, rec)["id"].(string)

	select {
	case <-notifyCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for employee.created webhook")
	}

	// Trigger update on an UNMONITORED field ("location") — should NOT fire webhook
	rec = doReq(t, tw, http.MethodPost, "/api/gateway.php/acme/v1/employees/"+empID, map[string]any{
		"location": "Remote",
	}, defaultBasicAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("POST update unmonitored field status = %d, want 200", rec.Code)
	}
	select {
	case <-notifyCh:
		t.Fatalf("unexpected webhook delivery for unmonitored field update")
	case <-time.After(150 * time.Millisecond):
	}

	// Trigger employee.updated webhook (monitored field: status & terminationDate)
	rec = doReq(t, tw, http.MethodPost, "/api/gateway.php/acme/v1/employees/"+empID, map[string]any{
		"status":          "Inactive",
		"terminationDate": "2026-12-30",
	}, defaultBasicAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("POST update employee status = %d, want 200", rec.Code)
	}

	select {
	case <-notifyCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for employee.updated webhook")
	}

	// Wait briefly for async delivery log persistence, then inspect GET /v1/webhooks/{id}/log
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		deliveries, _ := tw.WebhookDeliveries(context.Background())
		if len(deliveries) >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/webhooks/"+whID+"/log", nil, defaultBasicAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET webhook log status = %d, want 200", rec.Code)
	}
	logs := decodeMap(t, rec)["logs"].([]any)
	if len(logs) != 2 {
		t.Fatalf("expected 2 webhook delivery logs, got %d", len(logs))
	}

	// Verify HMAC-SHA256 signatures and payloads for both deliveries
	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("received %d webhook deliveries, want 2", len(received))
	}

	expectedEvents := []string{"employee.created", "employee.updated"}
	for i, got := range received {
		if got.timestamp == "" || got.signature == "" {
			t.Fatalf("delivery %d missing signature or timestamp headers", i)
		}
		signedMsg := append(append([]byte(nil), got.body...), got.timestamp...)
		wantSig := saasutil.HMACSHA256Hex(privateKey, signedMsg)
		if got.signature != wantSig {
			t.Fatalf("delivery %d signature = %q, want %q", i, got.signature, wantSig)
		}
		var payload map[string]any
		if err := json.Unmarshal(got.body, &payload); err != nil {
			t.Fatalf("delivery %d invalid JSON: %v", i, err)
		}
		if payload["event"] != expectedEvents[i] {
			t.Fatalf("delivery %d event = %v, want %q", i, payload["event"], expectedEvents[i])
		}
		if payload["companyDomain"] != "acme" {
			t.Fatalf("delivery %d companyDomain = %v, want acme", i, payload["companyDomain"])
		}
		emps := payload["employees"].([]any)
		if len(emps) != 1 || emps[0].(map[string]any)["id"] != empID {
			t.Fatalf("delivery %d employees = %v", i, emps)
		}
	}

	// DELETE /v1/webhooks/{id}
	rec = doReq(t, tw, http.MethodDelete, "/v1/webhooks/"+whID, nil, defaultBasicAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE webhook status = %d, want 200", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/webhooks/"+whID, nil, defaultBasicAuth())
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET deleted webhook status = %d, want 404", rec.Code)
	}
}

func TestSeedAndReset(t *testing.T) {
	tw := newTestTwin(t)
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"company_domain": "globex",
		"api_keys":       []string{"globex_api_key_99"},
		"employees": []map[string]any{
			{
				"id":         "201",
				"first_name": "Hank",
				"last_name":  "Scorpio",
				"work_email": "hank@globex.simverse",
				"department": "Executive",
				"job_title":  "CEO",
				"status":     "Active",
			},
			{
				"id":         "202",
				"firstName":  "Homer",
				"lastName":   "Simpson",
				"workEmail":  "homer@globex.simverse",
				"department": "Operations",
				"jobTitle":   "Safety Inspector",
				"status":     "Active",
			},
		},
		"time_off_requests": []map[string]any{
			{
				"id":            "50",
				"employeeId":    "202",
				"start":         "2026-09-01",
				"end":           "2026-09-05",
				"status":        "approved",
				"timeOffTypeId": "1",
			},
		},
		"holidays": []map[string]any{
			{
				"id":    "1",
				"name":  "Labor Day",
				"start": "2026-09-07",
				"end":   "2026-09-07",
			},
		},
		"webhooks": []map[string]any{
			{
				"id":     "10",
				"name":   "Seeded Hook",
				"url":    "https://collector.simverse/bamboohr",
				"secret": "seeded_secret_123",
			},
		},
	})
	if err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	// Authenticate with seeded API key
	seededAuth := basicAuthHeader("globex_api_key_99", "x")

	rec := doReq(t, tw, http.MethodGet, "/v1/employees/directory", nil, seededAuth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET seeded directory status = %d, want 200", rec.Code)
	}
	if len(decodeMap(t, rec)["employees"].([]any)) != 2 {
		t.Fatalf("expected 2 seeded employees")
	}

	// Verify snake_case seed mapped onto camelCase BambooHR fields
	rec = doReq(t, tw, http.MethodGet, "/v1/employees/201?fields=firstName,lastName,workEmail,jobTitle", nil, seededAuth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET seeded employee 201 status = %d, want 200", rec.Code)
	}
	emp201 := decodeMap(t, rec)
	if emp201["firstName"] != "Hank" || emp201["workEmail"] != "hank@globex.simverse" || emp201["jobTitle"] != "CEO" {
		t.Fatalf("unexpected seeded employee 201: %v", emp201)
	}

	// Verify whos_out returns both seeded approved time-off and seeded holiday
	rec = doReq(t, tw, http.MethodGet, "/v1/time_off/whos_out?start=2026-09-01&end=2026-09-10", nil, seededAuth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET seeded whos_out status = %d, want 200", rec.Code)
	}
	whosOut := decodeSlice(t, rec)
	if len(whosOut) != 2 {
		t.Fatalf("expected 2 whos_out items (1 timeOff + 1 holiday), got %v", whosOut)
	}

	// Verify seeded webhook exists
	rec = doReq(t, tw, http.MethodGet, "/v1/webhooks/10", nil, seededAuth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET seeded webhook 10 status = %d, want 200", rec.Code)
	}

	// Reset wipes all seeded records and custom credentials
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}

	// Seeded API key no longer works after Reset
	rec = doReq(t, tw, http.MethodGet, "/v1/employees/directory", nil, seededAuth)
	assertBamboo401(t, rec, "seeded API key after Reset")

	// Default API key works and returns empty directory
	rec = doReq(t, tw, http.MethodGet, "/v1/employees/directory", nil, defaultBasicAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET directory after Reset status = %d, want 200", rec.Code)
	}
	if len(decodeMap(t, rec)["employees"].([]any)) != 0 {
		t.Fatalf("expected empty directory after Reset")
	}
}

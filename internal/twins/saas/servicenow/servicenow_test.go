package servicenow

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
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

func doReq(t *testing.T, h http.Handler, method, target string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		switch b := body.(type) {
		case string:
			rdr = strings.NewReader(b)
		default:
			raw, err := json.Marshal(b)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			rdr = bytes.NewReader(raw)
		}
	}
	req := httptest.NewRequest(method, target, rdr)
	if body != nil && (headers == nil || headers["Content-Type"] == "") {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func basicAuthHeader(user, pass string) map[string]string {
	enc := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return map[string]string{"Authorization": "Basic " + enc}
}

func bearerAuthHeader(tok string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + tok}
}

func assertSnowError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int) snowErrorEnvelope {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("expected HTTP %d, got %d: %s", wantStatus, rec.Code, rec.Body.String())
	}
	var env snowErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode error envelope: %v (%s)", err, rec.Body.String())
	}
	if env.Status != "failure" || env.Error.Message == "" {
		t.Fatalf("unexpected ServiceNow error envelope: %+v", env)
	}
	return env
}

func TestMetadataAndHealth(t *testing.T) {
	twin := newTestTwin(t)
	if twin.Name() != "servicenow" {
		t.Fatalf("expected name servicenow, got %q", twin.Name())
	}
	hosts := twin.Hostnames()
	want := []string{"servicenow.simverse", "snow.simverse"}
	if len(hosts) != len(want) {
		t.Fatalf("expected hosts %v, got %v", want, hosts)
	}
	for i := range want {
		if hosts[i] != want[i] {
			t.Fatalf("host[%d]: want %q, got %q", i, want[i], hosts[i])
		}
	}

	for _, p := range []string{"/", "/health"} {
		rec := doReq(t, twin.Handler(), http.MethodGet, "https://servicenow.simverse"+p, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", p, rec.Code)
		}
	}
}

func TestAuthenticationAndOAuthToken(t *testing.T) {
	twin := newTestTwin(t)
	h := twin.Handler()

	// 1. Missing Authorization header -> 401 ServiceNow error envelope.
	rec := doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/table/incident", nil, nil)
	env := assertSnowError(t, rec, http.StatusUnauthorized)
	if env.Error.Message != "User Not Authenticated" {
		t.Fatalf("unexpected 401 message: %+v", env)
	}

	// 2. Invalid credentials & wrong schemes -> 401.
	badHeaders := []map[string]string{
		basicAuthHeader("admin", "wrong-password"),
		basicAuthHeader("unknown", "simverse"),
		bearerAuthHeader("invalid-snow-token"),
		{"Authorization": "Token simverse-snow-token"},
	}
	for _, hdrs := range badHeaders {
		rec = doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/table/incident", nil, hdrs)
		assertSnowError(t, rec, http.StatusUnauthorized)
	}

	// 3. Valid default Basic Auth (admin/simverse) -> 200.
	rec = doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/table/incident", nil, basicAuthHeader(DefaultUsername, DefaultPassword))
	if rec.Code != http.StatusOK {
		t.Fatalf("Basic auth expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Valid default Bearer token (simverse-snow-token) -> 200.
	rec = doReq(t, h, http.MethodGet, "https://snow.simverse/api/now/table/incident", nil, bearerAuthHeader(DefaultBearerToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("Bearer auth expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. POST /oauth_token.do grant_type=client_credentials (bad client -> 401).
	formBadClient := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {"bad-client"},
		"client_secret": {"bad-secret"},
	}
	rec = doReq(t, h, http.MethodPost, "https://servicenow.simverse/oauth_token.do", formBadClient.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad oauth client, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. POST /oauth_token.do grant_type=client_credentials (valid) -> 200.
	formCC := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {DefaultOAuthClientSecret},
	}
	rec = doReq(t, h, http.MethodPost, "https://servicenow.simverse/oauth_token.do", formCC.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for client_credentials grant, got %d: %s", rec.Code, rec.Body.String())
	}
	var tokResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int    `json:"expires_in"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokResp); err != nil {
		t.Fatalf("decode oauth response: %v", err)
	}
	if tokResp.AccessToken == "" || tokResp.RefreshToken == "" || tokResp.TokenType != "Bearer" || tokResp.ExpiresIn <= 0 {
		t.Fatalf("unexpected oauth token response: %+v", tokResp)
	}

	// Minted client_credentials token works on Table API.
	rec = doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/table/sys_user", nil, bearerAuthHeader(tokResp.AccessToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("minted client_credentials token expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// 7. POST /oauth_token.do grant_type=password (wrong user password -> 401).
	formBadPass := url.Values{
		"grant_type":    {"password"},
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {DefaultOAuthClientSecret},
		"username":      {DefaultUsername},
		"password":      {"nope"},
	}
	rec = doReq(t, h, http.MethodPost, "https://servicenow.simverse/oauth_token.do", formBadPass.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad password grant, got %d: %s", rec.Code, rec.Body.String())
	}

	// 8. POST /oauth_token.do grant_type=password (valid) -> 200.
	formPass := url.Values{
		"grant_type":    {"password"},
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {DefaultOAuthClientSecret},
		"username":      {DefaultUsername},
		"password":      {DefaultPassword},
	}
	rec = doReq(t, h, http.MethodPost, "https://servicenow.simverse/oauth_token.do", formPass.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for password grant, got %d: %s", rec.Code, rec.Body.String())
	}
	var passTok struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &passTok)
	rec = doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/table/change_request", nil, bearerAuthHeader(passTok.AccessToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("minted password grant token expected 200, got %d", rec.Code)
	}

	// 9. Refresh token grant works.
	formRef := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {passTok.RefreshToken},
	}
	rec = doReq(t, h, http.MethodPost, "https://servicenow.simverse/oauth_token.do", formRef.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for refresh_token grant, got %d: %s", rec.Code, rec.Body.String())
	}

	// 10. Unsupported grant_type -> 400.
	formUnsupported := url.Values{"grant_type": {"implicit"}}
	rec = doReq(t, h, http.MethodPost, "https://servicenow.simverse/oauth_token.do", formUnsupported.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported grant_type, got %d", rec.Code)
	}

	// 11. Revoking minted token immediately rejects requests.
	revoked, err := twin.RevokeCredential(context.Background(), passTok.AccessToken)
	if err != nil || !revoked {
		t.Fatalf("expected revoke=true, err=nil; got %v, %v", revoked, err)
	}
	rec = doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/table/incident", nil, bearerAuthHeader(passTok.AccessToken))
	assertSnowError(t, rec, http.StatusUnauthorized)
}

func TestBaselineTablesAndCMDBInheritance(t *testing.T) {
	twin := newTestTwin(t)
	h := twin.Handler()
	auth := basicAuthHeader(DefaultUsername, DefaultPassword)

	expectedCounts := map[string]int{
		"incident":        2,
		"change_request":  1,
		"cmdb_ci":         4,
		"cmdb_ci_server":  2,
		"cmdb_ci_netgear": 2,
		"sys_user":        3,
		"sys_user_group":  2,
	}

	for table, wantCount := range expectedCounts {
		rec := doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/table/"+table, nil, auth)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET table %s expected 200, got %d: %s", table, rec.Code, rec.Body.String())
		}
		var resp struct {
			Result []map[string]any `json:"result"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode %s: %v", table, err)
		}
		if len(resp.Result) != wantCount {
			t.Fatalf("table %s: expected %d baseline records, got %d", table, wantCount, len(resp.Result))
		}
		if gotTotal := rec.Header().Get("X-Total-Count"); gotTotal != strings.TrimSpace(gotTotal) || gotTotal == "" {
			t.Fatalf("table %s: missing X-Total-Count header", table)
		}
	}

	// Verify CMDB subclass record is accessible via parent cmdb_ci but NOT via sibling cmdb_ci_netgear.
	rec := doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/table/cmdb_ci/"+BaselineCIServerDC01ID, nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET cmdb_ci/{server_id} expected 200, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/table/cmdb_ci_netgear/"+BaselineCIServerDC01ID, nil, auth)
	assertSnowError(t, rec, http.StatusNotFound)
}

func TestTableCRUDAutoNumberingAndQueries(t *testing.T) {
	twin := newTestTwin(t)
	h := twin.Handler()
	auth := bearerAuthHeader(DefaultBearerToken)

	// 1. Create incident -> 201 Created, 32-hex sys_id, timestamps, auto-numbered INC0010003.
	rec := doReq(t, h, http.MethodPost, "https://servicenow.simverse/api/now/table/incident", map[string]any{
		"short_description": "VPN concentrator latency spike",
		"priority":          "2",
		"impact":            "2",
		"urgency":           "2",
		"category":          "network",
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST incident expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var singleResp struct {
		Result map[string]any `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &singleResp); err != nil {
		t.Fatalf("decode POST incident: %v", err)
	}
	inc := singleResp.Result
	sysID := fieldStringValue(inc, "sys_id")
	if len(sysID) != 32 {
		t.Fatalf("expected 32-hex sys_id, got %q (len %d)", sysID, len(sysID))
	}
	if _, err := hex.DecodeString(sysID); err != nil {
		t.Fatalf("sys_id %q is not valid hex: %v", sysID, err)
	}
	if fieldStringValue(inc, "number") != "INC0010003" {
		t.Fatalf("expected auto-number INC0010003, got %q", fieldStringValue(inc, "number"))
	}
	if fieldStringValue(inc, "sys_created_on") == "" || fieldStringValue(inc, "sys_updated_on") == "" {
		t.Fatalf("expected timestamps on created incident: %+v", inc)
	}

	// 2. Auto-numbering on change_request (CHG0030002), problem (PRB0040001), sc_request (REQ0010001).
	for _, tc := range []struct {
		table      string
		wantNumber string
	}{
		{"change_request", "CHG0030002"},
		{"problem", "PRB0040001"},
		{"sc_request", "REQ0010001"},
	} {
		rec = doReq(t, h, http.MethodPost, "https://servicenow.simverse/api/now/table/"+tc.table, map[string]any{
			"short_description": "Test record for " + tc.table,
		}, auth)
		if rec.Code != http.StatusCreated {
			t.Fatalf("POST %s expected 201, got %d: %s", tc.table, rec.Code, rec.Body.String())
		}
		var r struct {
			Result map[string]any `json:"result"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &r)
		if got := fieldStringValue(r.Result, "number"); got != tc.wantNumber {
			t.Fatalf("POST %s: expected number %q, got %q", tc.table, tc.wantNumber, got)
		}
	}

	// 3. Query predicates: =, !=, LIKE, STARTSWITH, IN, ^ compound, sysparm_fields, sysparm_limit, sysparm_offset, X-Total-Count.
	q := url.Values{
		"sysparm_query":  {"category=network^state!=6^short_descriptionLIKEVPN^numberSTARTSWITHINC^priorityIN1,2"},
		"sysparm_fields": {"sys_id,number,short_description,priority"},
	}
	rec = doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/table/incident?"+q.Encode(), nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("filtered GET incident expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Total-Count") != "1" {
		t.Fatalf("expected X-Total-Count=1, got %q", rec.Header().Get("X-Total-Count"))
	}
	var listResp struct {
		Result []map[string]any `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &listResp)
	if len(listResp.Result) != 1 || fieldStringValue(listResp.Result[0], "sys_id") != sysID {
		t.Fatalf("unexpected filtered incidents: %+v", listResp.Result)
	}
	// Verify sysparm_fields projected only requested fields.
	if len(listResp.Result[0]) != 4 {
		t.Fatalf("expected 4 projected fields, got %+v", listResp.Result[0])
	}
	if _, exists := listResp.Result[0]["category"]; exists {
		t.Fatalf("unrequested field 'category' should not be present: %+v", listResp.Result[0])
	}

	// 4. Pagination with sysparm_limit and sysparm_offset preserves full X-Total-Count.
	rec = doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/table/incident?sysparm_query=ORDERBYnumber&sysparm_limit=1&sysparm_offset=1", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("paginated GET expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("X-Total-Count") != "3" {
		t.Fatalf("expected X-Total-Count=3 before pagination, got %q", rec.Header().Get("X-Total-Count"))
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &listResp)
	if len(listResp.Result) != 1 || fieldStringValue(listResp.Result[0], "number") != "INC0010002" {
		t.Fatalf("expected page item INC0010002, got %+v", listResp.Result)
	}

	// 5. GET single record by sys_id.
	rec = doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/table/incident/"+sysID+"?sysparm_fields=sys_id,number", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET single incident expected 200, got %d", rec.Code)
	}
	var getSingle struct {
		Result map[string]any `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &getSingle); err != nil {
		t.Fatalf("decode single GET: %v", err)
	}
	if fieldStringValue(getSingle.Result, "number") != "INC0010003" || len(getSingle.Result) != 2 {
		t.Fatalf("unexpected single GET result: %+v", getSingle.Result)
	}

	// 6. PATCH incident -> updates fields, increments sys_mod_count, populates resolved_at on state=6.
	rec = doReq(t, h, http.MethodPatch, "https://servicenow.simverse/api/now/table/incident/"+sysID, map[string]any{
		"state":       "6",
		"close_code":  "Solved (Permanently)",
		"close_notes": "Failover completed to secondary tunnel.",
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH incident expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var patchResp struct {
		Result map[string]any `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &patchResp); err != nil {
		t.Fatalf("decode PATCH response: %v", err)
	}
	if fieldStringValue(patchResp.Result, "sys_mod_count") != "1" || fieldStringValue(patchResp.Result, "resolved_at") == "" {
		t.Fatalf("expected mod_count=1 and resolved_at set: %+v", patchResp.Result)
	}

	// 7. PUT incident -> updates fields, increments sys_mod_count again.
	rec = doReq(t, h, http.MethodPut, "https://servicenow.simverse/api/now/table/incident/"+sysID, map[string]any{
		"state": "7",
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT incident expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var putResp struct {
		Result map[string]any `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &putResp); err != nil {
		t.Fatalf("decode PUT response: %v", err)
	}
	if fieldStringValue(putResp.Result, "sys_mod_count") != "2" || fieldStringValue(putResp.Result, "active") != "false" {
		t.Fatalf("expected mod_count=2 and active=false on closed incident: %+v", putResp.Result)
	}

	// 8. DELETE incident -> 204 No Content, subsequent GET -> 404 ServiceNow error envelope.
	rec = doReq(t, h, http.MethodDelete, "https://servicenow.simverse/api/now/table/incident/"+sysID, nil, auth)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE incident expected 204, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/table/incident/"+sysID, nil, auth)
	assertSnowError(t, rec, http.StatusNotFound)
}

func TestStatsAPI(t *testing.T) {
	twin := newTestTwin(t)
	h := twin.Handler()
	auth := basicAuthHeader(DefaultUsername, DefaultPassword)

	// Count all baseline incidents.
	rec := doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/stats/incident?sysparm_count=true", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET stats/incident expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var statsResp struct {
		Result struct {
			Stats map[string]string `json:"stats"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &statsResp); err != nil {
		t.Fatalf("decode stats response: %v", err)
	}
	if statsResp.Result.Stats["count"] != "2" {
		t.Fatalf("expected stats count=2, got %+v", statsResp)
	}

	// Filtered stats query.
	rec = doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/stats/incident?sysparm_count=true&sysparm_query=priority=1", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("filtered stats expected 200, got %d", rec.Code)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &statsResp)
	if statsResp.Result.Stats["count"] != "1" {
		t.Fatalf("expected priority=1 stats count=1, got %+v", statsResp)
	}

	// CMDB stats across parent and child tables.
	rec = doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/stats/cmdb_ci?sysparm_count=true", nil, auth)
	_ = json.Unmarshal(rec.Body.Bytes(), &statsResp)
	if statsResp.Result.Stats["count"] != "4" {
		t.Fatalf("expected cmdb_ci stats count=4, got %+v", statsResp)
	}

	// Grouped stats.
	rec = doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/stats/cmdb_ci?sysparm_count=true&sysparm_group_by=sys_class_name", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("grouped stats expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var groupResp struct {
		Result []struct {
			Stats         map[string]string   `json:"stats"`
			GroupByFields []map[string]string `json:"groupby_fields"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &groupResp); err != nil {
		t.Fatalf("decode grouped stats: %v", err)
	}
	if len(groupResp.Result) != 2 {
		t.Fatalf("expected 2 CMDB class groups, got %+v", groupResp.Result)
	}
}

func TestPersistenceAcrossReload(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "servicenow_test.db")
	dsn := "sqlite://" + filepath.ToSlash(dbPath)
	ctx := context.Background()

	st1, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open sqlite db1: %v", err)
	}
	t1 := New("simverse", st1)

	// Mint OAuth token and create a custom incident + CMDB CI in instance 1.
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {DefaultOAuthClientSecret},
	}
	rec := doReq(t, t1.Handler(), http.MethodPost, "https://servicenow.simverse/oauth_token.do", form.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("oauth mint expected 200, got %d", rec.Code)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &tok)

	rec = doReq(t, t1.Handler(), http.MethodPost, "https://servicenow.simverse/api/now/table/incident", map[string]any{
		"short_description": "Persisted DB failover incident",
		"priority":          "1",
	}, bearerAuthHeader(tok.AccessToken))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create incident in db1 expected 201, got %d", rec.Code)
	}
	var created struct {
		Result map[string]any `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	createdID := fieldStringValue(created.Result, "sys_id")

	_ = st1.Close()

	// Re-open store and instantiate fresh Twin instance 2.
	st2, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open sqlite db2: %v", err)
	}
	defer func() { _ = st2.Close() }()
	t2 := New("simverse", st2)

	// Minted token and created record both survive reload.
	rec = doReq(t, t2.Handler(), http.MethodGet, "https://servicenow.simverse/api/now/table/incident/"+createdID, nil, bearerAuthHeader(tok.AccessToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("reloaded GET incident expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var fetched struct {
		Result map[string]any `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &fetched)
	if fieldStringValue(fetched.Result, "number") != "INC0010003" {
		t.Fatalf("expected persisted number INC0010003, got %+v", fetched.Result)
	}

	// Next incident auto-number continues monotonically at INC0010004.
	rec = doReq(t, t2.Handler(), http.MethodPost, "https://servicenow.simverse/api/now/table/incident", map[string]any{
		"short_description": "Post-reload incident",
	}, bearerAuthHeader(tok.AccessToken))
	if rec.Code != http.StatusCreated {
		t.Fatalf("post-reload POST incident expected 201, got %d", rec.Code)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if fieldStringValue(created.Result, "number") != "INC0010004" {
		t.Fatalf("expected monotonic INC0010004 after reload, got %q", fieldStringValue(created.Result, "number"))
	}
}

func TestSeedResetAndNilStore(t *testing.T) {
	// Test both nil-store (in-memory) and SQLite-backed twins.
	for _, useNilStore := range []bool{true, false} {
		name := "sqlite"
		if useNilStore {
			name = "nil_store"
		}
		t.Run(name, func(t *testing.T) {
			var twin *Twin
			if useNilStore {
				twin = New("simverse", nil)
			} else {
				twin = newTestTwin(t)
			}
			ctx := context.Background()
			h := twin.Handler()

			// Empty seed must succeed and bootstrap baseline tables.
			if err := twin.Seed(ctx, map[string]any{}); err != nil {
				t.Fatalf("empty Seed failed: %v", err)
			}

			// Seed custom credentials + custom table records.
			err := twin.Seed(ctx, map[string]any{
				"basic_credentials": []map[string]any{
					{"username": "soar_bot", "password": "soar-password-123"},
				},
				"tokens": []string{"custom-seeded-snow-token"},
				"oauth_clients": []map[string]any{
					{"client_id": "custom-client", "client_secret": "custom-secret", "owner": "soar_bot"},
				},
				"incidents": []map[string]any{
					{
						"sys_id":            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
						"number":            "INC0010010",
						"short_description": "Seeded ransomware alert",
						"priority":          "1",
						"state":             "1",
					},
				},
				"cmdb_ci_server": []map[string]any{
					{
						"sys_id":     "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
						"name":       "db01.prod.simverse",
						"ip_address": "10.10.2.30",
					},
				},
				"tables": map[string]any{
					"u_custom_audit": []map[string]any{
						{"name": "audit-entry-1", "status": "ok"},
					},
				},
			})
			if err != nil {
				t.Fatalf("Seed failed: %v", err)
			}

			// Custom Basic Auth works.
			rec := doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/table/incident/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", nil, basicAuthHeader("soar_bot", "soar-password-123"))
			if rec.Code != http.StatusOK {
				t.Fatalf("seeded basic auth expected 200, got %d: %s", rec.Code, rec.Body.String())
			}

			// Custom Bearer token works on custom table and CMDB inheritance.
			rec = doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/table/u_custom_audit", nil, bearerAuthHeader("custom-seeded-snow-token"))
			if rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "1" {
				t.Fatalf("custom table expected 200 with count 1, got %d (X-Total-Count=%s)", rec.Code, rec.Header().Get("X-Total-Count"))
			}
			rec = doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/stats/cmdb_ci?sysparm_count=true", nil, bearerAuthHeader("custom-seeded-snow-token"))
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"count":"5"`) {
				t.Fatalf("expected 5 total CIs after seeding db01, got %d: %s", rec.Code, rec.Body.String())
			}

			// Next auto-numbered incident advances past seeded INC0010010 -> INC0010011.
			rec = doReq(t, h, http.MethodPost, "https://servicenow.simverse/api/now/table/incident", map[string]any{
				"short_description": "Post-seed incident",
			}, bearerAuthHeader("custom-seeded-snow-token"))
			if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"number":"INC0010011"`) {
				t.Fatalf("expected INC0010011 after seeded INC0010010, got %d: %s", rec.Code, rec.Body.String())
			}

			// Reset clears seeded credentials and custom records, restoring baseline cleanly.
			if err := twin.Reset(ctx); err != nil {
				t.Fatalf("Reset failed: %v", err)
			}
			// Seeded token no longer valid after Reset.
			rec = doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/table/incident", nil, bearerAuthHeader("custom-seeded-snow-token"))
			assertSnowError(t, rec, http.StatusUnauthorized)

			// Baseline incidents restored to 2.
			rec = doReq(t, h, http.MethodGet, "https://servicenow.simverse/api/now/table/incident", nil, basicAuthHeader(DefaultUsername, DefaultPassword))
			if rec.Code != http.StatusOK || rec.Header().Get("X-Total-Count") != "2" {
				t.Fatalf("after Reset expected 2 baseline incidents, got %d (count=%s)", rec.Code, rec.Header().Get("X-Total-Count"))
			}

			// Replace-mode seed starts auto-numbering fresh at INC0010001 and CHG0030001.
			if err := twin.Seed(ctx, map[string]any{"replace": true}); err != nil {
				t.Fatalf("replace Seed failed: %v", err)
			}
			rec = doReq(t, h, http.MethodPost, "https://servicenow.simverse/api/now/table/incident", map[string]any{
				"short_description": "Clean slate incident",
			}, basicAuthHeader(DefaultUsername, DefaultPassword))
			if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"number":"INC0010001"`) {
				t.Fatalf("expected INC0010001 on clean slate, got %d: %s", rec.Code, rec.Body.String())
			}
			rec = doReq(t, h, http.MethodPost, "https://servicenow.simverse/api/now/table/change_request", map[string]any{
				"short_description": "Clean slate change",
			}, basicAuthHeader(DefaultUsername, DefaultPassword))
			if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"number":"CHG0030001"`) {
				t.Fatalf("expected CHG0030001 on clean slate, got %d: %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestTelemetryAuditEvents(t *testing.T) {
	twin := newTestTwin(t)
	bus := core.NewTelemetryBus(100)
	twin.SetTelemetryBus(bus)

	h := twin.Handler()
	auth := basicAuthHeader(DefaultUsername, DefaultPassword)

	// 1. Incident creation emits audit event.
	rec := doReq(t, h, http.MethodPost, "https://servicenow.simverse/api/now/table/incident", map[string]any{
		"short_description": "Core router CPU 99%",
		"priority":          "1",
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create incident expected 201, got %d", rec.Code)
	}
	var incResp struct {
		Result map[string]any `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &incResp)
	incID := fieldStringValue(incResp.Result, "sys_id")

	// 2. Incident resolution emits audit event.
	rec = doReq(t, h, http.MethodPatch, "https://servicenow.simverse/api/now/table/incident/"+incID, map[string]any{
		"state":      "6",
		"close_code": "Solved (Permanently)",
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("resolve incident expected 200, got %d", rec.Code)
	}

	// 3. Change approval emits audit event.
	rec = doReq(t, h, http.MethodPatch, "https://servicenow.simverse/api/now/table/change_request/"+BaselineChange1ID, map[string]any{
		"approval": "approved",
		"state":    "-2",
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve change expected 200, got %d", rec.Code)
	}

	// 4. CMDB create, update, and delete emit audit events.
	rec = doReq(t, h, http.MethodPost, "https://servicenow.simverse/api/now/table/cmdb_ci_server", map[string]any{
		"name":       "k8s-node01.prod.simverse",
		"ip_address": "10.10.3.11",
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create CMDB CI expected 201, got %d", rec.Code)
	}
	var ciResp struct {
		Result map[string]any `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &ciResp)
	ciID := fieldStringValue(ciResp.Result, "sys_id")

	rec = doReq(t, h, http.MethodPatch, "https://servicenow.simverse/api/now/table/cmdb_ci/"+ciID, map[string]any{
		"operational_status": "2",
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("update CMDB CI expected 200, got %d", rec.Code)
	}

	rec = doReq(t, h, http.MethodDelete, "https://servicenow.simverse/api/now/table/cmdb_ci/"+ciID, nil, auth)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete CMDB CI expected 204, got %d", rec.Code)
	}

	events := bus.Query(core.TelemetryFilter{Source: "servicenow", Category: "audit"})
	actions := make(map[string]bool)
	for _, ev := range events {
		if ev.Source != "servicenow" || ev.Category != "audit" {
			t.Fatalf("unexpected telemetry event metadata: %+v", ev)
		}
		if act, ok := ev.Fields["action"].(string); ok {
			actions[act] = true
		}
	}

	wantActions := []string{
		"incident.created",
		"incident.resolved",
		"change.approved",
		"cmdb.created",
		"cmdb.updated",
		"cmdb.deleted",
	}
	for _, want := range wantActions {
		if !actions[want] {
			t.Fatalf("missing expected audit telemetry action %q; observed actions: %v", want, actions)
		}
	}
}

package okta

import (
	"bytes"
	"context"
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

func newTestTwin(t *testing.T) (*Twin, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://:memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return New("simverse", st), st
}

func doReq(t *testing.T, tw *Twin, method, target, authHeader string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	contentType := ""
	switch v := body.(type) {
	case nil:
	case string:
		reader = strings.NewReader(v)
		contentType = "application/x-www-form-urlencoded"
	case url.Values:
		reader = strings.NewReader(v.Encode())
		contentType = "application/x-www-form-urlencoded"
	default:
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(b)
		contentType = "application/json"
	}

	req := httptest.NewRequest(method, target, reader)
	req.Host = "okta.simverse"
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	rec := httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, req)
	return rec
}

func sswsAuth(tok string) string   { return "SSWS " + tok }
func bearerAuth(tok string) string { return "Bearer " + tok }

func assertOktaError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantCode string) ErrorResponse {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("status = %d, want %d; body = %s", rec.Code, wantStatus, rec.Body.String())
	}
	var errResp ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("decode okta error: %v; body = %s", err, rec.Body.String())
	}
	if errResp.ErrorCode != wantCode {
		t.Fatalf("errorCode = %q, want %q; body = %s", errResp.ErrorCode, wantCode, rec.Body.String())
	}
	if errResp.ErrorLink != wantCode {
		t.Fatalf("errorLink = %q, want %q", errResp.ErrorLink, wantCode)
	}
	if errResp.ErrorID == "" {
		t.Fatalf("expected non-empty errorId")
	}
	if errResp.ErrorCauses == nil {
		t.Fatalf("expected non-nil errorCauses slice")
	}
	return errResp
}

func TestMetadata(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "okta" {
		t.Fatalf("Name() = %q, want okta", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 1 || hosts[0] != "okta.simverse" {
		t.Fatalf("Hostnames() = %v, want [okta.simverse]", hosts)
	}
}

func TestAuthenticationAndOAuth2(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. Missing Authorization header -> 401 E0000011.
	rec := doReq(t, tw, http.MethodGet, "/api/v1/users", "", nil)
	errResp := assertOktaError(t, rec, http.StatusUnauthorized, "E0000011")
	if errResp.ErrorSummary != "Invalid token provided" {
		t.Fatalf("errorSummary = %q, want 'Invalid token provided'", errResp.ErrorSummary)
	}

	// 2. Wrong schemes -> 401 E0000011.
	for _, hdr := range []string{
		"Basic dXNlcjpwYXNz",
		"Token " + DefaultSSWSToken,
		"Bearer " + DefaultSSWSToken, // SSWS token must NOT work under Bearer!
		"SSWS unknown_token",
		"Bearer unknown_token",
	} {
		rec = doReq(t, tw, http.MethodGet, "/api/v1/users", hdr, nil)
		assertOktaError(t, rec, http.StatusUnauthorized, "E0000011")
	}

	// 3. Valid default SSWS API token -> 200 OK.
	rec = doReq(t, tw, http.MethodGet, "/api/v1/users", sswsAuth(DefaultSSWSToken), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("default SSWS status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}

	// 4. OAuth2 invalid client -> 401 invalid_client.
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {"bad"}, "client_secret": {"bad"}}
	rec = doReq(t, tw, http.MethodPost, "/oauth2/default/v1/token", "", form)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid oauth client status = %d, want 401; body = %s", rec.Code, rec.Body.String())
	}

	// 5. OAuth2 token exchange on /oauth2/default/v1/token using HTTP Basic Auth.
	req := httptest.NewRequest(http.MethodPost, "/oauth2/default/v1/token", strings.NewReader("grant_type=client_credentials&scope=okta.users.manage"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(DefaultOAuthClientID, DefaultOAuthClientSecret)
	rec = httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("oauth2 token status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	var tokResp struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int    `json:"expires_in"`
		Scope        string `json:"scope"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokResp); err != nil {
		t.Fatalf("decode token resp: %v", err)
	}
	if tokResp.AccessToken == "" || tokResp.TokenType != "Bearer" {
		t.Fatalf("unexpected oauth2 response: %+v", tokResp)
	}

	// 6. Bearer access token works on Management API, but NOT under SSWS scheme.
	rec = doReq(t, tw, http.MethodGet, "/api/v1/users", bearerAuth(tokResp.AccessToken), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("bearer access token status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, tw, http.MethodGet, "/api/v1/users", sswsAuth(tokResp.AccessToken), nil)
	assertOktaError(t, rec, http.StatusUnauthorized, "E0000011")

	// 7. Introspect active token -> active: true.
	introReq := httptest.NewRequest(http.MethodPost, "/oauth2/default/v1/introspect", strings.NewReader("token="+url.QueryEscape(tokResp.AccessToken)))
	introReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	introReq.SetBasicAuth(DefaultOAuthClientID, DefaultOAuthClientSecret)
	rec = httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, introReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("introspect status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	var intro map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &intro)
	if active, _ := intro["active"].(bool); !active {
		t.Fatalf("expected active=true in introspect response, got %v", intro)
	}
	if intro["iss"] != "https://okta.simverse/oauth2/default" {
		t.Fatalf("unexpected iss: %v", intro["iss"])
	}

	// 8. Revoke token -> 200, then token is rejected with 401 and introspect returns active: false.
	revReq := httptest.NewRequest(http.MethodPost, "/oauth2/default/v1/revoke", strings.NewReader("token="+url.QueryEscape(tokResp.AccessToken)))
	revReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revReq.SetBasicAuth(DefaultOAuthClientID, DefaultOAuthClientSecret)
	rec = httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, revReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, tw, http.MethodGet, "/api/v1/users", bearerAuth(tokResp.AccessToken), nil)
	assertOktaError(t, rec, http.StatusUnauthorized, "E0000011")

	introReq2 := httptest.NewRequest(http.MethodPost, "/oauth2/default/v1/introspect", strings.NewReader("token="+url.QueryEscape(tokResp.AccessToken)))
	introReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	introReq2.SetBasicAuth(DefaultOAuthClientID, DefaultOAuthClientSecret)
	rec = httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, introReq2)
	var intro2 map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &intro2)
	if active, _ := intro2["active"].(bool); active {
		t.Fatalf("expected active=false after revoke, got %v", intro2)
	}

	// 9. Org Authorization Server endpoint (/oauth2/v1/token) also works.
	orgForm := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {DefaultOAuthClientSecret},
	}
	rec = doReq(t, tw, http.MethodPost, "/oauth2/v1/token", "", orgForm)
	if rec.Code != http.StatusOK {
		t.Fatalf("/oauth2/v1/token status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
}

func TestUsersLifecycleSessionsAndFactors(t *testing.T) {
	tw, _ := newTestTwin(t)
	auth := sswsAuth(DefaultSSWSToken)

	// Validation error on missing login/email.
	rec := doReq(t, tw, http.MethodPost, "/api/v1/users", auth, map[string]any{
		"profile": map[string]any{"firstName": "NoLogin"},
	})
	assertOktaError(t, rec, http.StatusBadRequest, "E0000001")

	// Create STAGED user (?activate=false).
	rec = doReq(t, tw, http.MethodPost, "/api/v1/users?activate=false", auth, map[string]any{
		"profile": map[string]any{
			"firstName":  "Alice",
			"lastName":   "Chen",
			"email":      "alice@acme.simverse",
			"login":      "alice@acme.simverse",
			"department": "Security",
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create staged user status = %d; body = %s", rec.Code, rec.Body.String())
	}
	var alice User
	_ = json.Unmarshal(rec.Body.Bytes(), &alice)
	if alice.Status != "STAGED" || !strings.HasPrefix(alice.ID, "00u") {
		t.Fatalf("unexpected staged user: %+v", alice)
	}

	// Duplicate login -> 400 E0000001.
	rec = doReq(t, tw, http.MethodPost, "/api/v1/users", auth, map[string]any{
		"profile": map[string]any{"login": "ALICE@acme.simverse"},
	})
	assertOktaError(t, rec, http.StatusBadRequest, "E0000001")

	// Cannot suspend a STAGED user.
	rec = doReq(t, tw, http.MethodPost, "/api/v1/users/"+alice.ID+"/lifecycle/suspend", auth, nil)
	assertOktaError(t, rec, http.StatusBadRequest, "E0000112")

	// Activate STAGED -> ACTIVE (with sendEmail=false returns activation token).
	rec = doReq(t, tw, http.MethodPost, "/api/v1/users/alice@acme.simverse/lifecycle/activate?sendEmail=false", auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("activate status = %d; body = %s", rec.Code, rec.Body.String())
	}
	var actResp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &actResp)
	if actResp["activationToken"] == "" {
		t.Fatalf("expected activationToken when sendEmail=false, got %v", actResp)
	}

	// Lookup by login/email and verify ACTIVE.
	rec = doReq(t, tw, http.MethodGet, "/api/v1/users/alice@acme.simverse", auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get by login status = %d; body = %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &alice)
	if alice.Status != "ACTIVE" {
		t.Fatalf("status = %q, want ACTIVE", alice.Status)
	}

	// Partial update (POST) keeps untouched profile fields.
	rec = doReq(t, tw, http.MethodPost, "/api/v1/users/"+alice.ID, auth, map[string]any{
		"profile": map[string]any{"title": "Staff Security Engineer"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("partial update status = %d; body = %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &alice)
	if alice.Profile["title"] != "Staff Security Engineer" || alice.Profile["firstName"] != "Alice" {
		t.Fatalf("partial update profile mismatch: %v", alice.Profile)
	}

	// Full update (PUT) replaces profile.
	rec = doReq(t, tw, http.MethodPut, "/api/v1/users/"+alice.ID, auth, map[string]any{
		"profile": map[string]any{
			"firstName":  "Alice",
			"lastName":   "Chen-Updated",
			"email":      "alice@acme.simverse",
			"login":      "alice@acme.simverse",
			"department": "SecOps",
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put update status = %d; body = %s", rec.Code, rec.Body.String())
	}
	var aliceUpdated User
	_ = json.Unmarshal(rec.Body.Bytes(), &aliceUpdated)
	if _, hasOldTitle := aliceUpdated.Profile["title"]; hasOldTitle {
		t.Fatalf("PUT should replace profile, but title remained: %v", aliceUpdated.Profile)
	}
	alice = aliceUpdated

	// Enroll two MFA factors (push + totp).
	rec = doReq(t, tw, http.MethodPost, "/api/v1/users/"+alice.ID+"/factors", auth, map[string]any{
		"factorType": "push",
		"provider":   "OKTA",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("enroll push factor status = %d; body = %s", rec.Code, rec.Body.String())
	}
	var pushFactor Factor
	_ = json.Unmarshal(rec.Body.Bytes(), &pushFactor)
	if !strings.HasPrefix(pushFactor.ID, "opf") || pushFactor.Status != "ACTIVE" {
		t.Fatalf("unexpected push factor: %+v", pushFactor)
	}

	rec = doReq(t, tw, http.MethodPost, "/api/v1/users/"+alice.ID+"/factors", auth, map[string]any{
		"factorType": "token:software:totp",
		"provider":   "GOOGLE",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("enroll totp factor status = %d", rec.Code)
	}
	var totpFactor Factor
	_ = json.Unmarshal(rec.Body.Bytes(), &totpFactor)

	// List factors -> 2.
	rec = doReq(t, tw, http.MethodGet, "/api/v1/users/"+alice.ID+"/factors", auth, nil)
	var factors []Factor
	_ = json.Unmarshal(rec.Body.Bytes(), &factors)
	if len(factors) != 2 {
		t.Fatalf("factors len = %d, want 2", len(factors))
	}

	// Delete one factor -> 204, then list -> 1.
	rec = doReq(t, tw, http.MethodDelete, "/api/v1/users/"+alice.ID+"/factors/"+pushFactor.ID, auth, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete factor status = %d, want 204", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/api/v1/users/"+alice.ID+"/factors", auth, nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &factors)
	if len(factors) != 1 || factors[0].ID != totpFactor.ID {
		t.Fatalf("expected 1 remaining factor, got %+v", factors)
	}

	// Reset all factors -> 200, then list -> 0.
	rec = doReq(t, tw, http.MethodPost, "/api/v1/users/"+alice.ID+"/lifecycle/reset_factors", auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("reset_factors status = %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/api/v1/users/"+alice.ID+"/factors", auth, nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &factors)
	if len(factors) != 0 {
		t.Fatalf("expected 0 factors after reset_factors, got %d", len(factors))
	}

	// Suspend ACTIVE -> SUSPENDED, then Unsuspend SUSPENDED -> ACTIVE.
	rec = doReq(t, tw, http.MethodPost, "/api/v1/users/"+alice.ID+"/lifecycle/suspend", auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("suspend status = %d; body = %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, tw, http.MethodGet, "/api/v1/users/"+alice.ID, auth, nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &alice)
	if alice.Status != "SUSPENDED" {
		t.Fatalf("status = %q, want SUSPENDED", alice.Status)
	}

	rec = doReq(t, tw, http.MethodPost, "/api/v1/users/"+alice.ID+"/lifecycle/unsuspend", auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("unsuspend status = %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/api/v1/users/"+alice.ID, auth, nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &alice)
	if alice.Status != "ACTIVE" {
		t.Fatalf("status = %q, want ACTIVE", alice.Status)
	}

	// Clear user sessions -> 204 and logs user.session.clear.
	rec = doReq(t, tw, http.MethodDelete, "/api/v1/users/"+alice.ID+"/sessions", auth, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("clear sessions status = %d, want 204", rec.Code)
	}

	// Create second user for filtering & search tests.
	rec = doReq(t, tw, http.MethodPost, "/api/v1/users", auth, map[string]any{
		"profile": map[string]any{
			"firstName":  "Bob",
			"lastName":   "Martinez",
			"email":      "bob@acme.simverse",
			"login":      "bob@acme.simverse",
			"department": "Engineering",
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create bob status = %d", rec.Code)
	}

	// Query with q, filter, search, limit.
	rec = doReq(t, tw, http.MethodGet, "/api/v1/users?q=bob", auth, nil)
	var list []User
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list) != 1 || userLogin(list[0]) != "bob@acme.simverse" {
		t.Fatalf("q=bob got %+v", list)
	}

	rec = doReq(t, tw, http.MethodGet, "/api/v1/users?search="+url.QueryEscape(`profile.department eq "SecOps" and status eq "ACTIVE"`), auth, nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list) != 1 || list[0].ID != alice.ID {
		t.Fatalf("search SecOps got %+v", list)
	}

	rec = doReq(t, tw, http.MethodGet, "/api/v1/users?limit=1", auth, nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list) != 1 || !strings.Contains(rec.Header().Get("Link"), `rel="next"`) {
		t.Fatalf("expected 1 user with Link next header, got len=%d Link=%q", len(list), rec.Header().Get("Link"))
	}

	// Deactivate Alice -> DEPROVISIONED; excluded from default list, visible with status filter.
	rec = doReq(t, tw, http.MethodPost, "/api/v1/users/"+alice.ID+"/lifecycle/deactivate", auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("deactivate status = %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/api/v1/users", auth, nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list) != 1 || userLogin(list[0]) != "bob@acme.simverse" {
		t.Fatalf("default list should exclude DEPROVISIONED, got %+v", list)
	}
	rec = doReq(t, tw, http.MethodGet, "/api/v1/users?filter="+url.QueryEscape(`status eq "DEPROVISIONED"`), auth, nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list) != 1 || list[0].ID != alice.ID {
		t.Fatalf("filter DEPROVISIONED got %+v", list)
	}

	// DELETE on already DEPROVISIONED user permanently removes them -> subsequent GET returns 404.
	rec = doReq(t, tw, http.MethodDelete, "/api/v1/users/"+alice.ID, auth, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete deprovisioned user status = %d, want 204", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/api/v1/users/"+alice.ID, auth, nil)
	assertOktaError(t, rec, http.StatusNotFound, "E0000007")
}

func TestGroupsAppsZonesAndSystemLog(t *testing.T) {
	tw, _ := newTestTwin(t)
	auth := sswsAuth(DefaultSSWSToken)

	// Create a user.
	rec := doReq(t, tw, http.MethodPost, "/api/v1/users", auth, map[string]any{
		"profile": map[string]any{"firstName": "Dana", "lastName": "Kim", "login": "dana@acme.simverse"},
	})
	var dana User
	_ = json.Unmarshal(rec.Body.Bytes(), &dana)

	// --- Groups ---
	rec = doReq(t, tw, http.MethodPost, "/api/v1/groups", auth, map[string]any{
		"profile": map[string]any{"name": "Production-Admins", "description": "Privileged prod access"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create group status = %d; body = %s", rec.Code, rec.Body.String())
	}
	var grp Group
	_ = json.Unmarshal(rec.Body.Bytes(), &grp)

	// Update group.
	rec = doReq(t, tw, http.MethodPut, "/api/v1/groups/"+grp.ID, auth, map[string]any{
		"profile": map[string]any{"name": "Production-Admins", "description": "Updated description"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update group status = %d", rec.Code)
	}

	// Add user to group by login, verify membership, then remove.
	rec = doReq(t, tw, http.MethodPut, "/api/v1/groups/"+grp.ID+"/users/dana@acme.simverse", auth, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("add group user status = %d; body = %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, tw, http.MethodGet, "/api/v1/groups/"+grp.ID+"/users", auth, nil)
	var members []User
	_ = json.Unmarshal(rec.Body.Bytes(), &members)
	if len(members) != 1 || members[0].ID != dana.ID {
		t.Fatalf("group members = %+v, want [dana]", members)
	}
	rec = doReq(t, tw, http.MethodGet, "/api/v1/users/"+dana.ID+"/groups", auth, nil)
	var userGroups []Group
	_ = json.Unmarshal(rec.Body.Bytes(), &userGroups)
	if len(userGroups) != 1 || userGroups[0].ID != grp.ID {
		t.Fatalf("user groups = %+v", userGroups)
	}
	rec = doReq(t, tw, http.MethodDelete, "/api/v1/groups/"+grp.ID+"/users/"+dana.ID, auth, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("remove group user status = %d", rec.Code)
	}

	// --- Applications ---
	rec = doReq(t, tw, http.MethodPost, "/api/v1/apps", auth, map[string]any{
		"label":      "AWS Production SSO",
		"signOnMode": "SAML_2_0",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create app status = %d; body = %s", rec.Code, rec.Body.String())
	}
	var app Application
	_ = json.Unmarshal(rec.Body.Bytes(), &app)
	if app.Status != "ACTIVE" || app.SignOnMode != "SAML_2_0" {
		t.Fatalf("unexpected app: %+v", app)
	}

	// Assign user to app.
	rec = doReq(t, tw, http.MethodPost, "/api/v1/apps/"+app.ID+"/users", auth, map[string]any{
		"id":    dana.ID,
		"scope": "USER",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("assign app user status = %d; body = %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, tw, http.MethodGet, "/api/v1/apps/"+app.ID+"/users", auth, nil)
	var appUsers []AppUser
	_ = json.Unmarshal(rec.Body.Bytes(), &appUsers)
	if len(appUsers) != 1 || appUsers[0].ID != dana.ID {
		t.Fatalf("app users = %+v", appUsers)
	}

	// Remove app user, deactivate app, delete app.
	rec = doReq(t, tw, http.MethodDelete, "/api/v1/apps/"+app.ID+"/users/"+dana.ID, auth, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete app user status = %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodPost, "/api/v1/apps/"+app.ID+"/lifecycle/deactivate", auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("deactivate app status = %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/api/v1/apps/"+app.ID, auth, nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &app)
	if app.Status != "INACTIVE" {
		t.Fatalf("app status = %q, want INACTIVE", app.Status)
	}
	rec = doReq(t, tw, http.MethodDelete, "/api/v1/apps/"+app.ID, auth, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete app status = %d", rec.Code)
	}

	// --- Network Zones ---
	rec = doReq(t, tw, http.MethodPost, "/api/v1/zones", auth, map[string]any{
		"name":  "Blocked-Attacker-IPs",
		"type":  "IP",
		"usage": "BLOCKLIST",
		"gateways": []map[string]any{
			{"type": "CIDR", "value": "198.51.100.42/32"},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create zone status = %d; body = %s", rec.Code, rec.Body.String())
	}
	var zone NetworkZone
	_ = json.Unmarshal(rec.Body.Bytes(), &zone)

	rec = doReq(t, tw, http.MethodPut, "/api/v1/zones/"+zone.ID, auth, map[string]any{
		"name":  "Blocked-Attacker-IPs",
		"type":  "IP",
		"usage": "BLOCKLIST",
		"gateways": []map[string]any{
			{"type": "CIDR", "value": "198.51.100.42/32"},
			{"type": "CIDR", "value": "203.0.113.0/24"},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update zone status = %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/api/v1/zones?filter="+url.QueryEscape(`usage eq "BLOCKLIST"`), auth, nil)
	var zones []NetworkZone
	_ = json.Unmarshal(rec.Body.Bytes(), &zones)
	if len(zones) != 1 || len(zones[0].Gateways) != 2 {
		t.Fatalf("filtered zones = %+v", zones)
	}

	rec = doReq(t, tw, http.MethodDelete, "/api/v1/zones/"+zone.ID, auth, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete zone status = %d", rec.Code)
	}

	// Delete group.
	rec = doReq(t, tw, http.MethodDelete, "/api/v1/groups/"+grp.ID, auth, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete group status = %d", rec.Code)
	}

	// --- System Log verification ---
	rec = doReq(t, tw, http.MethodGet, "/api/v1/logs?filter="+url.QueryEscape(`eventType eq "zone.update"`), auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("logs filter status = %d; body = %s", rec.Code, rec.Body.String())
	}
	var logEvents []LogEvent
	_ = json.Unmarshal(rec.Body.Bytes(), &logEvents)
	if len(logEvents) != 1 || logEvents[0].EventType != "zone.update" {
		t.Fatalf("expected 1 zone.update log event, got %+v", logEvents)
	}

	// Filter by target.id (array traversal) and q.
	rec = doReq(t, tw, http.MethodGet, "/api/v1/logs?filter="+url.QueryEscape(`target.id eq "`+dana.ID+`"`)+"&q=membership", auth, nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &logEvents)
	if len(logEvents) < 2 {
		t.Fatalf("expected membership events for dana, got %d", len(logEvents))
	}

	// Filter by since / until / limit.
	past := time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339)
	future := time.Now().UTC().Add(1 * time.Hour).Format(time.RFC3339)
	rec = doReq(t, tw, http.MethodGet, "/api/v1/logs?since="+url.QueryEscape(past)+"&until="+url.QueryEscape(future)+"&limit=3", auth, nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &logEvents)
	if len(logEvents) != 3 {
		t.Fatalf("expected 3 logs with limit=3, got %d", len(logEvents))
	}
}

func TestEventHooksOutboundWebhookDelivery(t *testing.T) {
	tw, _ := newTestTwin(t)
	auth := sswsAuth(DefaultSSWSToken)

	var (
		mu       sync.Mutex
		received []struct {
			body    []byte
			headers http.Header
		}
		done = make(chan struct{}, 4)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, struct {
			body    []byte
			headers http.Header
		}{body: b, headers: r.Header.Clone()})
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		done <- struct{}{}
	}))
	defer srv.Close()

	// Register an Okta Event Hook for suspend and session clear events.
	hookSecret := "okta-hook-secret-123"
	rec := doReq(t, tw, http.MethodPost, "/api/v1/eventHooks", auth, map[string]any{
		"name": "SIEM Containment Hook",
		"events": map[string]any{
			"type":  "EVENT_TYPE",
			"items": []string{"user.lifecycle.suspend", "user.session.clear"},
		},
		"channel": map[string]any{
			"type":    "HTTP",
			"version": "1.0.0",
			"config": map[string]any{
				"uri": srv.URL,
				"headers": []map[string]any{
					{"key": "X-Custom-Tenant", "value": "acme-prod"},
				},
				"authScheme": map[string]any{
					"type":  "HEADER",
					"key":   "Authorization",
					"value": hookSecret,
				},
			},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create eventHook status = %d; body = %s", rec.Code, rec.Body.String())
	}
	var hook EventHook
	_ = json.Unmarshal(rec.Body.Bytes(), &hook)
	if !strings.HasPrefix(hook.ID, "whk") || hook.Status != "ACTIVE" {
		t.Fatalf("unexpected hook: %+v", hook)
	}

	// Create a user, clear sessions, and suspend user.
	rec = doReq(t, tw, http.MethodPost, "/api/v1/users", auth, map[string]any{
		"profile": map[string]any{"firstName": "Eve", "lastName": "Compromised", "login": "eve@acme.simverse"},
	})
	var eve User
	_ = json.Unmarshal(rec.Body.Bytes(), &eve)

	rec = doReq(t, tw, http.MethodDelete, "/api/v1/users/"+eve.ID+"/sessions", auth, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("clear sessions status = %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodPost, "/api/v1/users/"+eve.ID+"/lifecycle/suspend", auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("suspend status = %d", rec.Code)
	}

	// Wait for 2 asynchronous event hook deliveries.
	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for event hook delivery #%d", i+1)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("received %d deliveries, want 2", len(received))
	}

	seenEvents := map[string]bool{}
	for _, r := range received {
		if r.headers.Get("Authorization") != hookSecret {
			t.Fatalf("Authorization header = %q, want %q", r.headers.Get("Authorization"), hookSecret)
		}
		if r.headers.Get("X-Custom-Tenant") != "acme-prod" {
			t.Fatalf("X-Custom-Tenant header = %q, want acme-prod", r.headers.Get("X-Custom-Tenant"))
		}
		wantSig := saasutil.HMACSHA256Hex(hookSecret, r.body)
		if gotSig := r.headers.Get("X-Okta-Event-Hook-Signature"); gotSig != wantSig {
			t.Fatalf("signature = %q, want %q", gotSig, wantSig)
		}
		var payload struct {
			EventType string `json:"eventType"`
			Data      struct {
				Events []LogEvent `json:"events"`
			} `json:"data"`
		}
		if err := json.Unmarshal(r.body, &payload); err != nil {
			t.Fatalf("unmarshal webhook payload: %v", err)
		}
		if payload.EventType != "com.okta.event_hook" || len(payload.Data.Events) != 1 {
			t.Fatalf("unexpected okta event hook envelope: %s", string(r.body))
		}
		seenEvents[payload.Data.Events[0].EventType] = true
	}
	if !seenEvents["user.session.clear"] || !seenEvents["user.lifecycle.suspend"] {
		t.Fatalf("expected both user.session.clear and user.lifecycle.suspend, got %v", seenEvents)
	}

	// List & Delete Event Hook.
	rec = doReq(t, tw, http.MethodGet, "/api/v1/eventHooks", auth, nil)
	var hooks []EventHook
	_ = json.Unmarshal(rec.Body.Bytes(), &hooks)
	if len(hooks) != 1 {
		t.Fatalf("expected 1 hook, got %d", len(hooks))
	}
	rec = doReq(t, tw, http.MethodDelete, "/api/v1/eventHooks/"+hook.ID, auth, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete eventHook status = %d, want 204", rec.Code)
	}
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	seedData := map[string]any{
		"auth": map[string]any{
			"tokens": []map[string]any{
				{
					"id":    "tok-secops",
					"token": "00custom_secops_ssws_token",
					"owner": "00usecops01",
					"email": "secops@acme.simverse",
				},
			},
			"oauth_clients": []map[string]any{
				{
					"client_id":     "acme-soar-client",
					"client_secret": "acme-soar-secret",
					"owner":         "00usecops01",
				},
			},
		},
		"users": []map[string]any{
			{
				"id":        "00ualice0001",
				"firstName": "Alice",
				"lastName":  "Chen",
				"email":     "alice@acme.simverse",
				"login":     "alice@acme.simverse",
				"factors": []map[string]any{
					{"id": "opf_alice_push", "factorType": "push", "provider": "OKTA"},
				},
			},
		},
		"groups": []map[string]any{
			{
				"id":      "00gsecops0001",
				"name":    "SecOps",
				"members": []string{"alice@acme.simverse"},
			},
		},
		"apps": []map[string]any{
			{
				"id":         "0oaaws0001",
				"label":      "AWS SSO",
				"signOnMode": "SAML_2_0",
				"users":      []string{"alice@acme.simverse"},
			},
		},
		"zones": []map[string]any{
			{
				"id":       "nzocorp0001",
				"name":     "Corp-Egress",
				"usage":    "POLICY",
				"gateways": []string{"10.42.0.0/16"},
			},
		},
	}

	if err := tw.Seed(ctx, seedData); err != nil {
		t.Fatalf("Seed() error: %v", err)
	}

	customAuth := sswsAuth("00custom_secops_ssws_token")

	// Verify seeded custom SSWS token works and sees seeded resources.
	rec := doReq(t, tw, http.MethodGet, "/api/v1/users/alice@acme.simverse", customAuth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("seeded user lookup status = %d; body = %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, tw, http.MethodGet, "/api/v1/users/00ualice0001/factors", customAuth, nil)
	var factors []Factor
	_ = json.Unmarshal(rec.Body.Bytes(), &factors)
	if len(factors) != 1 || factors[0].ID != "opf_alice_push" {
		t.Fatalf("seeded factors = %+v", factors)
	}
	rec = doReq(t, tw, http.MethodGet, "/api/v1/groups/00gsecops0001/users", customAuth, nil)
	var members []User
	_ = json.Unmarshal(rec.Body.Bytes(), &members)
	if len(members) != 1 || members[0].ID != "00ualice0001" {
		t.Fatalf("seeded group members = %+v", members)
	}
	rec = doReq(t, tw, http.MethodGet, "/api/v1/apps/0oaaws0001/users", customAuth, nil)
	var appUsers []AppUser
	_ = json.Unmarshal(rec.Body.Bytes(), &appUsers)
	if len(appUsers) != 1 || appUsers[0].ID != "00ualice0001" {
		t.Fatalf("seeded app users = %+v", appUsers)
	}
	rec = doReq(t, tw, http.MethodGet, "/api/v1/zones/nzocorp0001", customAuth, nil)
	var zone NetworkZone
	_ = json.Unmarshal(rec.Body.Bytes(), &zone)
	if len(zone.Gateways) != 1 || zone.Gateways[0].Value != "10.42.0.0/16" {
		t.Fatalf("seeded zone = %+v", zone)
	}

	// Verify seeded custom OAuth client mints working Bearer tokens.
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {"acme-soar-client"},
		"client_secret": {"acme-soar-secret"},
	}
	rec = doReq(t, tw, http.MethodPost, "/oauth2/default/v1/token", "", form)
	if rec.Code != http.StatusOK {
		t.Fatalf("seeded oauth client status = %d; body = %s", rec.Code, rec.Body.String())
	}

	// Reset wipes seeded data and custom credentials, while defaults remain active.
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("Reset() error: %v", err)
	}
	rec = doReq(t, tw, http.MethodGet, "/api/v1/users", customAuth, nil)
	assertOktaError(t, rec, http.StatusUnauthorized, "E0000011")

	rec = doReq(t, tw, http.MethodGet, "/api/v1/users", sswsAuth(DefaultSSWSToken), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("default SSWS after reset status = %d", rec.Code)
	}
	var users []User
	_ = json.Unmarshal(rec.Body.Bytes(), &users)
	if len(users) != 0 {
		t.Fatalf("expected 0 users after Reset, got %d", len(users))
	}
}

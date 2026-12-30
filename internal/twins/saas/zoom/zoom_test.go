package zoom_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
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
	"github.com/dustinnoe/simverse/internal/twins/saas/zoom"
)

func newTestTwin(t *testing.T) (*zoom.Twin, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://"+filepath.Join(t.TempDir(), "zoom.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return zoom.New("simverse", st), st
}

func doJSON(t *testing.T, tw *zoom.Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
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

func doForm(t *testing.T, tw *zoom.Twin, method, path string, form url.Values, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rBody io.Reader
	if form != nil {
		rBody = strings.NewReader(form.Encode())
	}
	req := httptest.NewRequest(method, path, rBody)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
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
	return bearerHeaders(zoom.DefaultAccessToken)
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

func assertZoomError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus, wantCode int, wantMsg string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("expected HTTP %d, got %d: %s", wantStatus, rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	gotCode, _ := m["code"].(float64)
	if int(gotCode) != wantCode {
		t.Fatalf("expected Zoom error code %d, got %v (body: %s)", wantCode, m["code"], rec.Body.String())
	}
	gotMsg, _ := m["message"].(string)
	if wantMsg != "" && !strings.Contains(gotMsg, wantMsg) {
		t.Fatalf("expected Zoom error message containing %q, got %q", wantMsg, gotMsg)
	}
}

func TestMetadataAndHealth(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "zoom" {
		t.Fatalf("expected name zoom, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "zoom.simverse" || hosts[1] != "api.zoom.simverse" {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}

	rec := doJSON(t, tw, http.MethodGet, "/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on root health, got %d", rec.Code)
	}
}

func TestAuthenticationEnforcement(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. Missing Authorization header -> 401 {"code":124,"message":"Invalid access token."}
	rec := doJSON(t, tw, http.MethodGet, "/v2/users/me", nil, nil)
	assertZoomError(t, rec, http.StatusUnauthorized, 124, "Invalid access token.")

	// 2. Wrong scheme (Basic instead of Bearer) -> 401
	rec = doJSON(t, tw, http.MethodGet, "/v2/users/me", nil, map[string]string{
		"Authorization": basicHeader(zoom.DefaultOAuthClientID, zoom.DefaultOAuthClientSecret),
	})
	assertZoomError(t, rec, http.StatusUnauthorized, 124, "Invalid access token.")

	// 3. Wrong scheme (Token instead of Bearer) -> 401
	rec = doJSON(t, tw, http.MethodGet, "/v2/users/me", nil, map[string]string{
		"Authorization": "Token " + zoom.DefaultAccessToken,
	})
	assertZoomError(t, rec, http.StatusUnauthorized, 124, "Invalid access token.")

	// 4. Unknown Bearer token -> 401
	rec = doJSON(t, tw, http.MethodGet, "/v2/users/me", nil, bearerHeaders("eyJhbGci.unknown_token"))
	assertZoomError(t, rec, http.StatusUnauthorized, 124, "Invalid access token.")

	// 5. Valid built-in default Bearer token -> 200
	rec = doJSON(t, tw, http.MethodGet, "/v2/users/me", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default Bearer token, got %d: %s", rec.Code, rec.Body.String())
	}
	me := decodeMap(t, rec)
	if me["id"] != zoom.DefaultUserID || me["email"] != zoom.DefaultUserEmail {
		t.Fatalf("unexpected /v2/users/me payload: %v", me)
	}

	// 6. Seeded custom valid, revoked, and expired tokens
	if err := tw.Seed(context.Background(), map[string]any{
		"users": []map[string]any{
			{"id": "usr_alice", "first_name": "Alice", "last_name": "Chen", "email": "alice@acme.simverse"},
		},
		"tokens": []map[string]any{
			{"id": "tok-alice", "token": "eyJhbGci.alice_custom_token", "owner": "usr_alice", "email": "alice@acme.simverse"},
			{"id": "tok-revoked", "token": "eyJhbGci.revoked_token", "owner": "usr_alice", "revoked": true},
			{"id": "tok-expired", "token": "eyJhbGci.expired_token", "owner": "usr_alice", "expires_at": "2020-01-01T00:00:00Z"},
		},
	}); err != nil {
		t.Fatalf("seed tokens: %v", err)
	}

	rec = doJSON(t, tw, http.MethodGet, "/v2/users/me", nil, bearerHeaders("eyJhbGci.alice_custom_token"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded custom token, got %d: %s", rec.Code, rec.Body.String())
	}
	aliceMe := decodeMap(t, rec)
	if aliceMe["id"] != "usr_alice" || aliceMe["email"] != "alice@acme.simverse" {
		t.Fatalf("expected /v2/users/me to resolve to usr_alice, got %v", aliceMe)
	}

	rec = doJSON(t, tw, http.MethodGet, "/v2/users/me", nil, bearerHeaders("eyJhbGci.revoked_token"))
	assertZoomError(t, rec, http.StatusUnauthorized, 124, "Invalid access token.")

	rec = doJSON(t, tw, http.MethodGet, "/v2/users/me", nil, bearerHeaders("eyJhbGci.expired_token"))
	assertZoomError(t, rec, http.StatusUnauthorized, 124, "Invalid access token.")
}

func TestOAuth2ServerToServerStandardGrantsAndRevoke(t *testing.T) {
	tw, _ := newTestTwin(t)
	basic := map[string]string{
		"Authorization": basicHeader(zoom.DefaultOAuthClientID, zoom.DefaultOAuthClientSecret),
	}

	// 1. Server-to-Server OAuth (account_credentials) missing account_id -> 400
	rec := doForm(t, tw, http.MethodPost, "/oauth/token?grant_type=account_credentials", nil, basic)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when account_id missing, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Server-to-Server OAuth with wrong account_id -> 400
	rec = doForm(t, tw, http.MethodPost, "/oauth/token?grant_type=account_credentials&account_id=wrong-account", nil, basic)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on wrong account_id, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Server-to-Server OAuth with wrong client secret -> 401
	rec = doForm(t, tw, http.MethodPost, "/oauth/token?grant_type=account_credentials&account_id="+zoom.DefaultAccountID, nil, map[string]string{
		"Authorization": basicHeader(zoom.DefaultOAuthClientID, "bad-secret"),
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong client secret, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Valid Server-to-Server OAuth (account_credentials via query + HTTP Basic)
	rec = doForm(t, tw, http.MethodPost, "/oauth/token?grant_type=account_credentials&account_id="+zoom.DefaultAccountID, nil, basic)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on account_credentials grant, got %d: %s", rec.Code, rec.Body.String())
	}
	s2s := decodeMap(t, rec)
	s2sToken, _ := s2s["access_token"].(string)
	if !strings.HasPrefix(s2sToken, "eyJhbGci.") {
		t.Fatalf("expected zoom-prefixed access_token, got %v", s2s)
	}
	if s2s["api_url"] != "https://api.zoom.simverse" {
		t.Fatalf("expected api_url in S2S response, got %v", s2s["api_url"])
	}

	// Minted S2S token authenticates /v2/users/me
	rec = doJSON(t, tw, http.MethodGet, "/v2/users/me", nil, bearerHeaders(s2sToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected minted S2S token to authorize /v2/users/me, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. authorization_code grant (missing code -> 400, valid code -> 200)
	rec = doForm(t, tw, http.MethodPost, "/oauth/token", url.Values{
		"grant_type": {"authorization_code"},
	}, basic)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when authorization code missing, got %d", rec.Code)
	}

	rec = doForm(t, tw, http.MethodPost, "/oauth/token", url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {"zm_authz_code_99"},
		"redirect_uri": {"https://app.simverse/zoom/callback"},
	}, basic)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on authorization_code grant, got %d: %s", rec.Code, rec.Body.String())
	}
	authzResp := decodeMap(t, rec)
	authzAccess, _ := authzResp["access_token"].(string)
	refreshTok, _ := authzResp["refresh_token"].(string)
	if authzAccess == "" || refreshTok == "" {
		t.Fatalf("expected access_token and refresh_token, got %v", authzResp)
	}

	// 6. refresh_token grant
	rec = doForm(t, tw, http.MethodPost, "/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshTok},
	}, basic)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on refresh_token grant, got %d: %s", rec.Code, rec.Body.String())
	}
	refreshedAccess, _ := decodeMap(t, rec)["access_token"].(string)
	if refreshedAccess == "" || refreshedAccess == authzAccess {
		t.Fatalf("expected fresh distinct access_token on refresh")
	}

	// 7. client_credentials grant (using form params)
	rec = doForm(t, tw, http.MethodPost, "/oauth/token", url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {zoom.DefaultOAuthClientID},
		"client_secret": {zoom.DefaultOAuthClientSecret},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on client_credentials grant, got %d: %s", rec.Code, rec.Body.String())
	}
	ccAccess, _ := decodeMap(t, rec)["access_token"].(string)
	rec = doJSON(t, tw, http.MethodGet, "/v2/users", nil, bearerHeaders(ccAccess))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected client_credentials token to work on /v2/users, got %d", rec.Code)
	}

	// 8. POST /oauth/revoke revokes s2sToken -> subsequent /v2/users/me returns 401 code 124
	rec = doForm(t, tw, http.MethodPost, "/oauth/revoke?token="+url.QueryEscape(s2sToken), nil, basic)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /oauth/revoke, got %d: %s", rec.Code, rec.Body.String())
	}
	if decodeMap(t, rec)["status"] != "success" {
		t.Fatalf("expected {\"status\":\"success\"} from /oauth/revoke")
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/users/me", nil, bearerHeaders(s2sToken))
	assertZoomError(t, rec, http.StatusUnauthorized, 124, "Invalid access token.")
}

func TestUsersCRUDFilterAndPagination(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultHeaders()

	// Create user with Zoom user_info envelope
	rec := doJSON(t, tw, http.MethodPost, "/v2/users", map[string]any{
		"action": "create",
		"user_info": map[string]any{
			"email":      "alice@acme.simverse",
			"type":       2,
			"first_name": "Alice",
			"last_name":  "Chen",
			"department": "Security",
			"job_title":  "Incident Commander",
			"timezone":   "America/Los_Angeles",
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v2/users failed: %d %s", rec.Code, rec.Body.String())
	}
	alice := decodeMap(t, rec)
	aliceID, _ := alice["id"].(string)
	if aliceID == "" || alice["email"] != "alice@acme.simverse" || alice["dept"] != "Security" {
		t.Fatalf("unexpected created user: %v", alice)
	}

	// Duplicate email -> 409 code 1005
	rec = doJSON(t, tw, http.MethodPost, "/v2/users", map[string]any{
		"user_info": map[string]any{"email": "alice@acme.simverse", "type": 2},
	}, h)
	assertZoomError(t, rec, http.StatusConflict, 1005, "User already in the account")

	// Missing email -> 400 code 300
	rec = doJSON(t, tw, http.MethodPost, "/v2/users", map[string]any{
		"user_info": map[string]any{"first_name": "NoEmail"},
	}, h)
	assertZoomError(t, rec, http.StatusBadRequest, 300, "email is required")

	// Create second user with status pending
	rec = doJSON(t, tw, http.MethodPost, "/v2/users", map[string]any{
		"user_info": map[string]any{
			"email":      "bob@acme.simverse",
			"first_name": "Bob",
			"last_name":  "Ops",
			"status":     "pending",
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST second user failed: %d", rec.Code)
	}

	// GET by ID and by email
	rec = doJSON(t, tw, http.MethodGet, "/v2/users/"+aliceID, nil, h)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["id"] != aliceID {
		t.Fatalf("GET user by ID failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/users/alice@acme.simverse", nil, h)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["id"] != aliceID {
		t.Fatalf("GET user by email failed: %d %s", rec.Code, rec.Body.String())
	}

	// Filter by status=pending
	rec = doJSON(t, tw, http.MethodGet, "/v2/users?status=pending", nil, h)
	listResp := decodeMap(t, rec)
	if listResp["total_records"] != float64(1) {
		t.Fatalf("expected 1 pending user, got %v", listResp)
	}

	// Pagination (page_size=2 over 3 total users -> 2 pages)
	rec = doJSON(t, tw, http.MethodGet, "/v2/users?page_size=2", nil, h)
	p1 := decodeMap(t, rec)
	if len(p1["users"].([]any)) != 2 || p1["total_records"] != float64(3) || p1["next_page_token"] == "" {
		t.Fatalf("unexpected page 1: %v", p1)
	}
	nextTok := p1["next_page_token"].(string)
	rec = doJSON(t, tw, http.MethodGet, "/v2/users?page_size=2&next_page_token="+nextTok, nil, h)
	p2 := decodeMap(t, rec)
	if len(p2["users"].([]any)) != 1 || p2["next_page_token"] != "" {
		t.Fatalf("unexpected page 2: %v", p2)
	}

	// PATCH user -> 204
	rec = doJSON(t, tw, http.MethodPatch, "/v2/users/"+aliceID, map[string]any{
		"job_title": "Principal Security Engineer",
		"dept":      "SecOps",
	}, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("PATCH user failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/users/"+aliceID, nil, h)
	updated := decodeMap(t, rec)
	if updated["job_title"] != "Principal Security Engineer" || updated["dept"] != "SecOps" {
		t.Fatalf("expected updated user fields, got %v", updated)
	}

	// DELETE user -> 204, subsequent GET -> 404 code 1001
	rec = doJSON(t, tw, http.MethodDelete, "/v2/users/"+aliceID, nil, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE user failed: %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/users/"+aliceID, nil, h)
	assertZoomError(t, rec, http.StatusNotFound, 1001, "User does not exist")
}

func TestMeetingsRegistrantsStatusAndSignedWebhooks(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultHeaders()

	// Set up webhook receiver verifying Zoom x-zm-request-timestamp & x-zm-signature
	type hookDelivery struct {
		Timestamp string
		Signature string
		Body      []byte
		Event     string
	}
	deliveries := make(chan hookDelivery, 16)
	hookSecret := "zm_super_secret_token_42"

	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var env map[string]any
		_ = json.Unmarshal(b, &env)
		ev, _ := env["event"].(string)
		deliveries <- hookDelivery{
			Timestamp: r.Header.Get("x-zm-request-timestamp"),
			Signature: r.Header.Get("x-zm-signature"),
			Body:      b,
			Event:     ev,
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	// Register webhook via API
	rec := doJSON(t, tw, http.MethodPost, "/v2/webhooks", map[string]any{
		"url":          whSrv.URL,
		"secret_token": hookSecret,
		"events":       []string{"meeting.ended", "recording.completed", "meeting.registration_approved"},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v2/webhooks failed: %d %s", rec.Code, rec.Body.String())
	}
	whID := decodeMap(t, rec)["id"].(string)

	// 1. Create meeting for "me" with manual registrant approval & cloud auto_recording
	rec = doJSON(t, tw, http.MethodPost, "/v2/users/me/meetings", map[string]any{
		"topic":    "Incident Bridge #42",
		"type":     2,
		"duration": 45,
		"agenda":   "Containment coordination",
		"settings": map[string]any{
			"waiting_room":   true,
			"approval_type":  1,
			"auto_recording": "cloud",
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST meeting failed: %d %s", rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	mID := int64(m["id"].(float64))
	mIDStr := fmt.Sprintf("%d", mID)
	if mID < 80000000000 {
		t.Fatalf("expected realistic 11-digit numeric meeting ID, got %d", mID)
	}
	joinURL, _ := m["join_url"].(string)
	startURL, _ := m["start_url"].(string)
	passcode, _ := m["password"].(string)
	if !strings.Contains(joinURL, "https://zoom.simverse/j/"+mIDStr) || !strings.Contains(startURL, "https://zoom.simverse/s/"+mIDStr) || passcode == "" {
		t.Fatalf("unexpected meeting URLs/passcode: join=%q start=%q pwd=%q", joinURL, startURL, passcode)
	}

	// List user meetings
	rec = doJSON(t, tw, http.MethodGet, "/v2/users/me/meetings?type=upcoming", nil, h)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["total_records"] != float64(1) {
		t.Fatalf("expected 1 upcoming meeting: %d %s", rec.Code, rec.Body.String())
	}

	// PATCH meeting (topic + password + settings merge)
	rec = doJSON(t, tw, http.MethodPatch, "/v2/meetings/"+mIDStr, map[string]any{
		"topic":    "Incident Bridge #42 (Updated)",
		"password": "SecOps99",
		"settings": map[string]any{
			"mute_upon_entry": true,
		},
	}, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("PATCH meeting failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/meetings/"+mIDStr, nil, h)
	updatedM := decodeMap(t, rec)
	if updatedM["topic"] != "Incident Bridge #42 (Updated)" || updatedM["password"] != "SecOps99" {
		t.Fatalf("unexpected updated meeting: %v", updatedM)
	}
	settingsMap := updatedM["settings"].(map[string]any)
	if settingsMap["waiting_room"] != true || settingsMap["mute_upon_entry"] != true {
		t.Fatalf("expected settings to merge cleanly, got %v", settingsMap)
	}

	// 2. Registrants: add, list, approve/deny/cancel
	// Validation: missing first_name -> 400
	rec = doJSON(t, tw, http.MethodPost, "/v2/meetings/"+mIDStr+"/registrants", map[string]any{
		"email": "guest@partner.simverse",
	}, h)
	assertZoomError(t, rec, http.StatusBadRequest, 300, "first_name")

	rec = doJSON(t, tw, http.MethodPost, "/v2/meetings/"+mIDStr+"/registrants", map[string]any{
		"email":      "responder1@acme.simverse",
		"first_name": "Dana",
		"last_name":  "Kim",
		"org":        "Acme SOC",
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST registrant 1 failed: %d %s", rec.Code, rec.Body.String())
	}
	reg1Resp := decodeMap(t, rec)
	reg1ID := reg1Resp["registrant_id"].(string)
	if reg1Resp["status"] != "pending" {
		t.Fatalf("expected pending registrant for approval_type=1, got %v", reg1Resp)
	}

	rec = doJSON(t, tw, http.MethodPost, "/v2/meetings/"+mIDStr+"/registrants", map[string]any{
		"email":      "external@untrusted.simverse",
		"first_name": "Eve",
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST registrant 2 failed: %d", rec.Code)
	}
	reg2ID := decodeMap(t, rec)["registrant_id"].(string)

	// List pending registrants
	rec = doJSON(t, tw, http.MethodGet, "/v2/meetings/"+mIDStr+"/registrants?status=pending", nil, h)
	if decodeMap(t, rec)["total_records"] != float64(2) {
		t.Fatalf("expected 2 pending registrants")
	}

	// Approve registrant 1, deny registrant 2
	rec = doJSON(t, tw, http.MethodPut, "/v2/meetings/"+mIDStr+"/registrants/status", map[string]any{
		"action": "approve",
		"registrants": []map[string]any{
			{"id": reg1ID, "email": "responder1@acme.simverse"},
		},
	}, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("approve registrant failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, tw, http.MethodPut, "/v2/meetings/"+mIDStr+"/registrants/status", map[string]any{
		"action": "deny",
		"registrants": []map[string]any{
			{"id": reg2ID},
		},
	}, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("deny registrant failed: %d %s", rec.Code, rec.Body.String())
	}

	// Verify status filters
	rec = doJSON(t, tw, http.MethodGet, "/v2/meetings/"+mIDStr+"/registrants?status=approved", nil, h)
	if decodeMap(t, rec)["total_records"] != float64(1) {
		t.Fatalf("expected 1 approved registrant")
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/meetings/"+mIDStr+"/registrants?status=denied", nil, h)
	if decodeMap(t, rec)["total_records"] != float64(1) {
		t.Fatalf("expected 1 denied registrant")
	}

	// Cancel registrant 1
	rec = doJSON(t, tw, http.MethodPut, "/v2/meetings/"+mIDStr+"/registrants/status", map[string]any{
		"action": "cancel",
		"registrants": []map[string]any{
			{"email": "responder1@acme.simverse"},
		},
	}, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("cancel registrant failed: %d", rec.Code)
	}

	// Invalid registrant action -> 400
	rec = doJSON(t, tw, http.MethodPut, "/v2/meetings/"+mIDStr+"/registrants/status", map[string]any{
		"action":      "bogus",
		"registrants": []map[string]any{{"id": reg1ID}},
	}, h)
	assertZoomError(t, rec, http.StatusBadRequest, 300, "approve")

	// 3. PUT /v2/meetings/{meetingId}/status {"action":"end"} -> ends meeting, fires signed meeting.ended webhook & creates cloud recording
	rec = doJSON(t, tw, http.MethodPut, "/v2/meetings/"+mIDStr+"/status", map[string]any{
		"action": "end",
	}, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("PUT meeting status end failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, tw, http.MethodGet, "/v2/meetings/"+mIDStr, nil, h)
	if decodeMap(t, rec)["status"] != "ended" {
		t.Fatalf("expected meeting status ended")
	}

	// Verify signed webhook deliveries (registration_approved, meeting.ended, recording.completed)
	seenEvents := map[string]bool{}
	deadline := time.After(3 * time.Second)
	for len(seenEvents) < 3 {
		select {
		case del := <-deliveries:
			if del.Timestamp == "" || !strings.HasPrefix(del.Signature, "v0=") {
				t.Fatalf("missing Zoom webhook signature headers: ts=%q sig=%q", del.Timestamp, del.Signature)
			}
			expectedSig := "v0=" + saasutil.HMACSHA256Hex(hookSecret, []byte("v0:"+del.Timestamp+":"+string(del.Body)))
			if del.Signature != expectedSig {
				t.Fatalf("Zoom webhook signature mismatch for %s: got %q, want %q", del.Event, del.Signature, expectedSig)
			}
			seenEvents[del.Event] = true
		case <-deadline:
			t.Fatalf("timed out waiting for Zoom webhook deliveries; saw: %v", seenEvents)
		}
	}
	if !seenEvents["meeting.ended"] {
		t.Fatalf("expected meeting.ended webhook event, saw: %v", seenEvents)
	}

	// Cloud recording was synthesized on meeting end because auto_recording == "cloud"
	rec = doJSON(t, tw, http.MethodGet, "/v2/meetings/"+mIDStr+"/recordings", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected cloud recording after auto_recording meeting ended, got %d: %s", rec.Code, rec.Body.String())
	}
	recObj := decodeMap(t, rec)
	if len(recObj["recording_files"].([]any)) == 0 {
		t.Fatalf("expected recording_files in cloud recording: %v", recObj)
	}

	// 4. DELETE meeting -> 404 on GET, then PUT /status {"action":"recover"} restores it!
	rec = doJSON(t, tw, http.MethodDelete, "/v2/meetings/"+mIDStr, nil, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE meeting failed: %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/meetings/"+mIDStr, nil, h)
	assertZoomError(t, rec, http.StatusNotFound, 3001, "Meeting does not exist")

	rec = doJSON(t, tw, http.MethodPut, "/v2/meetings/"+mIDStr+"/status", map[string]any{
		"action": "recover",
	}, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("PUT meeting status recover failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/meetings/"+mIDStr, nil, h)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["status"] != "waiting" {
		t.Fatalf("expected recovered meeting with status waiting, got %d %s", rec.Code, rec.Body.String())
	}

	// Clean up webhook
	rec = doJSON(t, tw, http.MethodDelete, "/v2/webhooks/"+whID, nil, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE webhook failed: %d", rec.Code)
	}
}

func TestCloudRecordingsAndWebinars(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultHeaders()

	// Seed a cloud recording
	if err := tw.Seed(context.Background(), map[string]any{
		"recordings": []map[string]any{
			{
				"id":         88811122233,
				"host_id":    zoom.DefaultUserID,
				"topic":      "Q4 Security Review",
				"start_time": "2026-11-15T18:00:00Z",
				"duration":   60,
				"recording_files": []map[string]any{
					{"id": "rf_mp4", "file_type": "MP4", "file_size": 20480000},
					{"id": "rf_vtt", "file_type": "TRANSCRIPT", "file_extension": "VTT", "file_size": 4096},
				},
			},
		},
	}); err != nil {
		t.Fatalf("seed recording: %v", err)
	}

	// List user recordings with date range filter
	rec := doJSON(t, tw, http.MethodGet, "/v2/users/me/recordings?from=2026-11-01&to=2026-11-30", nil, h)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["total_records"] != float64(1) {
		t.Fatalf("expected 1 recording in Nov 2026: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/users/me/recordings?from=2026-12-01&to=2026-12-31", nil, h)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["total_records"] != float64(0) {
		t.Fatalf("expected 0 recordings in Dec 2026: %d %s", rec.Code, rec.Body.String())
	}

	// Get meeting recording
	rec = doJSON(t, tw, http.MethodGet, "/v2/meetings/88811122233/recordings", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET meeting recordings failed: %d", rec.Code)
	}
	if decodeMap(t, rec)["recording_count"] != float64(2) {
		t.Fatalf("expected 2 recording files")
	}

	// Trash recording -> hidden from GET /meetings/{id}/recordings, visible in ?trash=true
	rec = doJSON(t, tw, http.MethodDelete, "/v2/meetings/88811122233/recordings?action=trash", nil, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE recording (trash) failed: %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/meetings/88811122233/recordings", nil, h)
	assertZoomError(t, rec, http.StatusNotFound, 3301, "There is no recording")

	rec = doJSON(t, tw, http.MethodGet, "/v2/users/me/recordings?trash=true", nil, h)
	if decodeMap(t, rec)["total_records"] != float64(1) {
		t.Fatalf("expected 1 trashed recording")
	}

	// Permanent delete
	rec = doJSON(t, tw, http.MethodDelete, "/v2/meetings/88811122233/recordings?action=delete", nil, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE recording (permanent) failed: %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/users/me/recordings?trash=true", nil, h)
	if decodeMap(t, rec)["total_records"] != float64(0) {
		t.Fatalf("expected 0 trashed recordings after permanent delete")
	}

	// Webinars CRUD
	rec = doJSON(t, tw, http.MethodPost, "/v2/users/me/webinars", map[string]any{
		"topic":    "Zero Trust Architecture Town Hall",
		"type":     5,
		"duration": 90,
		"agenda":   "Quarterly engineering all-hands",
		"settings": map[string]any{
			"practice_session": true,
			"approval_type":    0,
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST webinar failed: %d %s", rec.Code, rec.Body.String())
	}
	wb := decodeMap(t, rec)
	wbIDStr := fmt.Sprintf("%d", int64(wb["id"].(float64)))
	if wb["topic"] != "Zero Trust Architecture Town Hall" || !strings.Contains(wb["join_url"].(string), "https://zoom.simverse/j/") {
		t.Fatalf("unexpected webinar: %v", wb)
	}

	rec = doJSON(t, tw, http.MethodGet, "/v2/users/me/webinars", nil, h)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["total_records"] != float64(1) {
		t.Fatalf("expected 1 webinar listed")
	}

	rec = doJSON(t, tw, http.MethodPatch, "/v2/webinars/"+wbIDStr, map[string]any{
		"topic":    "Zero Trust Town Hall (Updated)",
		"duration": 120,
	}, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("PATCH webinar failed: %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/webinars/"+wbIDStr, nil, h)
	gotWB := decodeMap(t, rec)
	if gotWB["topic"] != "Zero Trust Town Hall (Updated)" || gotWB["duration"] != float64(120) {
		t.Fatalf("expected updated webinar, got %v", gotWB)
	}

	rec = doJSON(t, tw, http.MethodDelete, "/v2/webinars/"+wbIDStr, nil, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE webinar failed: %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/webinars/"+wbIDStr, nil, h)
	assertZoomError(t, rec, http.StatusNotFound, 3001, "Webinar does not exist")
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"auth": map[string]any{
			"tokens": []string{"eyJhbGci.seeded_scenario_token"},
			"oauth_clients": []map[string]any{
				{
					"client_id":     "acme-zoom-s2s",
					"client_secret": "acme-zoom-secret",
					"account_id":    "acme-zoom-acct",
					"owner":         "usr_secops",
				},
			},
		},
		"users": []map[string]any{
			{
				"id":         "usr_secops",
				"first_name": "SecOps",
				"last_name":  "Lead",
				"email":      "secops@acme.simverse",
			},
		},
		"meetings": []map[string]any{
			{
				"id":      81234567890,
				"host_id": "usr_secops",
				"topic":   "P1 Outage War Room",
				"registrants": []map[string]any{
					{"id": "reg_01", "email": "oncall@acme.simverse", "first_name": "OnCall"},
				},
			},
		},
		"webinars": []map[string]any{
			{
				"id":      91234567890,
				"host_id": "usr_secops",
				"topic":   "Customer Security Briefing",
			},
		},
		"webhooks": []map[string]any{
			{
				"id":           "wh_audit",
				"url":          "https://collector.simverse/zoom-events",
				"secret_token": "seeded_zm_secret",
				"events":       []string{"meeting.*"},
			},
		},
	})
	if err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	seededH := bearerHeaders("eyJhbGci.seeded_scenario_token")

	// Verify seeded S2S OAuth client with account_id works
	rec := doForm(t, tw, http.MethodPost, "/oauth/token?grant_type=account_credentials&account_id=acme-zoom-acct", nil, map[string]string{
		"Authorization": basicHeader("acme-zoom-s2s", "acme-zoom-secret"),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("seeded S2S OAuth client failed: %d %s", rec.Code, rec.Body.String())
	}

	// Verify seeded meeting, registrant, webinar, webhook
	rec = doJSON(t, tw, http.MethodGet, "/v2/meetings/81234567890", nil, seededH)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["topic"] != "P1 Outage War Room" {
		t.Fatalf("GET seeded meeting failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/meetings/81234567890/registrants", nil, seededH)
	if decodeMap(t, rec)["total_records"] != float64(1) {
		t.Fatalf("expected 1 seeded registrant")
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/webinars/91234567890", nil, seededH)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET seeded webinar failed: %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/webhooks", nil, seededH)
	if len(decodeMap(t, rec)["webhooks"].([]any)) != 1 {
		t.Fatalf("expected 1 seeded webhook")
	}

	// Reset clears all seeded state and credentials
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}

	// Seeded token is revoked/gone
	rec = doJSON(t, tw, http.MethodGet, "/v2/users/me", nil, seededH)
	assertZoomError(t, rec, http.StatusUnauthorized, 124, "Invalid access token.")

	// Default token still works, and seeded entities are gone
	rec = doJSON(t, tw, http.MethodGet, "/v2/meetings/81234567890", nil, defaultHeaders())
	assertZoomError(t, rec, http.StatusNotFound, 3001, "Meeting does not exist")
	rec = doJSON(t, tw, http.MethodGet, "/v2/webinars/91234567890", nil, defaultHeaders())
	assertZoomError(t, rec, http.StatusNotFound, 3001, "Webinar does not exist")
}

package zendesk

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

func basicHeader(user, pass string) map[string]string {
	enc := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return map[string]string{"Authorization": "Basic " + enc}
}

func bearerHeader(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

func defaultAPIAuth() map[string]string {
	return basicHeader("admin@acme.simverse/token", DefaultAPIToken)
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON response (%d): %v; body=%s", rec.Code, err, rec.Body.String())
	}
	return out
}

func assertZendesk401(t *testing.T, rec *httptest.ResponseRecorder, desc string) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("%s: status = %d, want 401; body=%s", desc, rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	if m["error"] != "Couldn't authenticate you" {
		t.Fatalf("%s: error = %v, want %q", desc, m["error"], "Couldn't authenticate you")
	}
}

func TestMetadataAndHealth(t *testing.T) {
	tw := newTestTwin(t)
	if tw.Name() != "zendesk" {
		t.Fatalf("Name() = %q, want zendesk", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 1 || hosts[0] != "zendesk.simverse" {
		t.Fatalf("Hostnames() = %v, want [zendesk.simverse]", hosts)
	}

	for _, path := range []string{"/", "/health"} {
		rec := doReq(t, tw, http.MethodGet, path, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", path, rec.Code)
		}
		m := decodeMap(t, rec)
		if m["status"] != "ok" || m["service"] != "zendesk" {
			t.Fatalf("GET %s body = %v", path, m)
		}
	}

	// Custom TLD hostnames & default auth domain
	st, err := store.Open(context.Background(), "sqlite://:memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()
	custom := New("lab", st)
	if got := custom.Hostnames(); len(got) != 1 || got[0] != "zendesk.lab" {
		t.Fatalf("custom Hostnames() = %v, want [zendesk.lab]", got)
	}
	if rec := doReq(t, custom, http.MethodGet, "/api/v2/users/me.json", nil, basicHeader("admin@acme.lab/token", DefaultAPIToken)); rec.Code != http.StatusOK {
		t.Fatalf("custom TLD basic auth status = %d, want 200", rec.Code)
	}
}

func TestAuthenticationSchemesAndRevocation(t *testing.T) {
	tw := newTestTwin(t)

	// 1. Missing auth -> exact 401
	assertZendesk401(t, doReq(t, tw, http.MethodGet, "/api/v2/tickets.json", nil, nil), "missing auth")

	// 2. Wrong schemes -> exact 401
	assertZendesk401(t, doReq(t, tw, http.MethodGet, "/api/v2/tickets.json", nil, map[string]string{
		"Authorization": "Token " + DefaultOAuthToken,
	}), "Token scheme")
	assertZendesk401(t, doReq(t, tw, http.MethodGet, "/api/v2/tickets.json", nil, map[string]string{
		"X-API-Key": DefaultAPIToken,
	}), "X-API-Key header")

	// 3. Misused credentials across schemes -> exact 401
	assertZendesk401(t, doReq(t, tw, http.MethodGet, "/api/v2/tickets.json", nil, bearerHeader(DefaultAPIToken)), "API token as Bearer")
	assertZendesk401(t, doReq(t, tw, http.MethodGet, "/api/v2/tickets.json", nil, basicHeader("admin@acme.simverse", DefaultAPIToken)), "API token without /token suffix")
	assertZendesk401(t, doReq(t, tw, http.MethodGet, "/api/v2/tickets.json", nil, basicHeader("admin@acme.simverse/token", DefaultPassword)), "password with /token suffix")
	assertZendesk401(t, doReq(t, tw, http.MethodGet, "/api/v2/tickets.json", nil, basicHeader(DefaultOAuthClientID, DefaultOAuthClientSecret)), "OAuth client on API endpoint")
	assertZendesk401(t, doReq(t, tw, http.MethodGet, "/api/v2/tickets.json", nil, bearerHeader("unknown_token")), "unknown bearer")

	// 4. All three documented Zendesk auth methods succeed
	for name, hdr := range map[string]map[string]string{
		"basic_api_token": basicHeader("admin@acme.simverse/token", DefaultAPIToken),
		"basic_password":  basicHeader("admin@acme.simverse", DefaultPassword),
		"oauth_bearer":    bearerHeader(DefaultOAuthToken),
	} {
		rec := doReq(t, tw, http.MethodGet, "/api/v2/users/me.json", nil, hdr)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200; body=%s", name, rec.Code, rec.Body.String())
		}
		m := decodeMap(t, rec)
		user := m["user"].(map[string]any)
		if user["email"] != "admin@acme.simverse" {
			t.Fatalf("%s: users/me email = %v, want admin@acme.simverse", name, user["email"])
		}
	}

	// 5. Revoking a token blocks subsequent access
	revoked, err := tw.AuthStore().RevokeByToken(context.Background(), DefaultOAuthToken)
	if err != nil || !revoked {
		t.Fatalf("RevokeByToken = (%v, %v), want (true, nil)", revoked, err)
	}
	assertZendesk401(t, doReq(t, tw, http.MethodGet, "/api/v2/tickets.json", nil, bearerHeader(DefaultOAuthToken)), "revoked oauth token")

	revoked, err = tw.AuthStore().RevokeByToken(context.Background(), DefaultAPIToken)
	if err != nil || !revoked {
		t.Fatalf("RevokeByToken API token = (%v, %v), want (true, nil)", revoked, err)
	}
	assertZendesk401(t, doReq(t, tw, http.MethodGet, "/api/v2/tickets.json", nil, defaultAPIAuth()), "revoked api token")
}

func TestOAuth2TokenExchange(t *testing.T) {
	tw := newTestTwin(t)

	// Invalid client -> 401
	rec := doReq(t, tw, http.MethodPost, "/oauth/tokens", map[string]any{
		"grant_type":    "client_credentials",
		"client_id":     "wrong",
		"client_secret": "wrong",
	}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid client status = %d, want 401", rec.Code)
	}

	// client_credentials grant (JSON)
	rec = doReq(t, tw, http.MethodPost, "/oauth/tokens", map[string]any{
		"grant_type":    "client_credentials",
		"client_id":     DefaultOAuthClientID,
		"client_secret": DefaultOAuthClientSecret,
		"scope":         "read write",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("client_credentials status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	tokResp := decodeMap(t, rec)
	accessToken, _ := tokResp["access_token"].(string)
	refreshToken, _ := tokResp["refresh_token"].(string)
	if !strings.HasPrefix(accessToken, "zd_at_") || !strings.HasPrefix(refreshToken, "zd_rt_") {
		t.Fatalf("unexpected oauth tokens: %v", tokResp)
	}
	if tokResp["token_type"] != "Bearer" {
		t.Fatalf("token_type = %v, want Bearer", tokResp["token_type"])
	}

	// Use minted access_token on protected endpoint
	rec = doReq(t, tw, http.MethodGet, "/api/v2/users/me.json", nil, bearerHeader(accessToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("minted bearer token status = %d, want 200", rec.Code)
	}

	// authorization_code grant without code -> 400
	rec = doReq(t, tw, http.MethodPost, "/oauth/tokens", map[string]any{
		"grant_type":    "authorization_code",
		"client_id":     DefaultOAuthClientID,
		"client_secret": DefaultOAuthClientSecret,
	}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing code status = %d, want 400", rec.Code)
	}

	// authorization_code grant with form encoding & Basic client auth
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", "sim-auth-code-999")
	form.Set("redirect_uri", "https://app.acme.simverse/cb")
	hdrs := basicHeader(DefaultOAuthClientID, DefaultOAuthClientSecret)
	hdrs["Content-Type"] = "application/x-www-form-urlencoded"
	rec = doReq(t, tw, http.MethodPost, "/oauth/tokens", form.Encode(), hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("authorization_code status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	authCodeTok := decodeMap(t, rec)["access_token"].(string)
	if doReq(t, tw, http.MethodGet, "/api/v2/tickets.json", nil, bearerHeader(authCodeTok)).Code != http.StatusOK {
		t.Fatalf("auth_code minted token failed on /api/v2/tickets.json")
	}

	// refresh_token grant
	rec = doReq(t, tw, http.MethodPost, "/oauth/tokens", map[string]any{
		"grant_type":    "refresh_token",
		"refresh_token": refreshToken,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("refresh_token status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	refreshedTok := decodeMap(t, rec)["access_token"].(string)
	if refreshedTok == accessToken {
		t.Fatalf("refreshed token should be distinct from previous access token")
	}
	if doReq(t, tw, http.MethodGet, "/api/v2/tickets.json", nil, bearerHeader(refreshedTok)).Code != http.StatusOK {
		t.Fatalf("refreshed token failed on /api/v2/tickets.json")
	}

	// Invalid refresh_token -> 400
	rec = doReq(t, tw, http.MethodPost, "/oauth/tokens", map[string]any{
		"grant_type":    "refresh_token",
		"refresh_token": "zd_rt_invalid",
	}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid refresh_token status = %d, want 400", rec.Code)
	}
}

func TestOrganizationsAndUsersCRUD(t *testing.T) {
	tw := newTestTwin(t)
	auth := defaultAPIAuth()

	// Create organization
	rec := doReq(t, tw, http.MethodPost, "/api/v2/organizations.json", map[string]any{
		"organization": map[string]any{
			"name":         "Acme Security",
			"domain_names": []string{"acme.simverse"},
			"details":      "Enterprise customer",
			"tags":         []string{"enterprise", "vip"},
		},
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST org status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	org := decodeMap(t, rec)["organization"].(map[string]any)
	orgID := int64(org["id"].(float64))

	// Duplicate org name -> 422
	rec = doReq(t, tw, http.MethodPost, "/api/v2/organizations.json", map[string]any{
		"organization": map[string]any{"name": "Acme Security"},
	}, auth)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("duplicate org status = %d, want 422", rec.Code)
	}

	// Update organization
	rec = doReq(t, tw, http.MethodPut, fmt.Sprintf("/api/v2/organizations/%d.json", orgID), map[string]any{
		"organization": map[string]any{
			"notes":          "Priority SLA",
			"shared_tickets": true,
		},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT org status = %d, want 200", rec.Code)
	}
	org = decodeMap(t, rec)["organization"].(map[string]any)
	if org["notes"] != "Priority SLA" || org["shared_tickets"] != true {
		t.Fatalf("updated org mismatch: %v", org)
	}

	// List organizations
	rec = doReq(t, tw, http.MethodGet, "/api/v2/organizations.json", nil, auth)
	if rec.Code != http.StatusOK || int(decodeMap(t, rec)["count"].(float64)) != 1 {
		t.Fatalf("GET orgs unexpected: %d %s", rec.Code, rec.Body.String())
	}

	// Create user in organization
	rec = doReq(t, tw, http.MethodPost, "/api/v2/users.json", map[string]any{
		"user": map[string]any{
			"name":            "Alice Mercer",
			"email":           "alice@acme.simverse",
			"role":            "agent",
			"organization_id": orgID,
			"tags":            []string{"tier2"},
		},
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST user status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	user := decodeMap(t, rec)["user"].(map[string]any)
	userID := int64(user["id"].(float64))
	if user["suspended"] != false {
		t.Fatalf("new user suspended = %v, want false", user["suspended"])
	}

	// Duplicate email -> 422
	rec = doReq(t, tw, http.MethodPost, "/api/v2/users.json", map[string]any{
		"user": map[string]any{"name": "Alice Clone", "email": "alice@acme.simverse"},
	}, auth)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("duplicate email status = %d, want 422", rec.Code)
	}

	// Suspend user (suspended: true)
	rec = doReq(t, tw, http.MethodPut, fmt.Sprintf("/api/v2/users/%d.json", userID), map[string]any{
		"user": map[string]any{"suspended": true},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("suspend user status = %d, want 200", rec.Code)
	}
	if decodeMap(t, rec)["user"].(map[string]any)["suspended"] != true {
		t.Fatalf("user should be suspended=true")
	}

	// Unsuspend user (suspended: false)
	rec = doReq(t, tw, http.MethodPut, fmt.Sprintf("/api/v2/users/%d.json", userID), map[string]any{
		"user": map[string]any{"suspended": false},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("unsuspend user status = %d, want 200", rec.Code)
	}
	if decodeMap(t, rec)["user"].(map[string]any)["suspended"] != false {
		t.Fatalf("user should be suspended=false")
	}

	// Filter users by role=agent
	rec = doReq(t, tw, http.MethodGet, "/api/v2/users.json?role=agent", nil, auth)
	if rec.Code != http.StatusOK || int(decodeMap(t, rec)["count"].(float64)) != 1 {
		t.Fatalf("GET users?role=agent unexpected: %d %s", rec.Code, rec.Body.String())
	}

	// Delete user (returns 200 with active=false, then 404 on GET)
	rec = doReq(t, tw, http.MethodDelete, fmt.Sprintf("/api/v2/users/%d.json", userID), nil, auth)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["user"].(map[string]any)["active"] != false {
		t.Fatalf("DELETE user unexpected: %d %s", rec.Code, rec.Body.String())
	}
	if doReq(t, tw, http.MethodGet, fmt.Sprintf("/api/v2/users/%d.json", userID), nil, auth).Code != http.StatusNotFound {
		t.Fatalf("GET deleted user should return 404")
	}

	// Delete organization (returns 204, then 404 on GET)
	rec = doReq(t, tw, http.MethodDelete, fmt.Sprintf("/api/v2/organizations/%d.json", orgID), nil, auth)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE org status = %d, want 204", rec.Code)
	}
	if doReq(t, tw, http.MethodGet, fmt.Sprintf("/api/v2/organizations/%d.json", orgID), nil, auth).Code != http.StatusNotFound {
		t.Fatalf("GET deleted org should return 404")
	}
}

func TestTicketsCommentsAndWebhooks(t *testing.T) {
	tw := newTestTwin(t)
	auth := defaultAPIAuth()

	// Spin up an httptest receiver to verify real signed webhook deliveries.
	type receivedHook struct {
		sig       string
		timestamp string
		eventType string
		customHdr string
		rawBody   []byte
	}
	var (
		mu       sync.Mutex
		received []receivedHook
		hookCh   = make(chan receivedHook, 10)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		h := receivedHook{
			sig:       r.Header.Get("X-Zendesk-Webhook-Signature"),
			timestamp: r.Header.Get("X-Zendesk-Webhook-Signature-Timestamp"),
			eventType: r.Header.Get("X-Zendesk-Webhook-Event-Type"),
			customHdr: r.Header.Get("X-Custom-Source"),
			rawBody:   body,
		}
		mu.Lock()
		received = append(received, h)
		mu.Unlock()
		hookCh <- h
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Create active webhook
	const whSecret = "test_zendesk_signing_secret_123"
	rec := doReq(t, tw, http.MethodPost, "/api/v2/webhooks", map[string]any{
		"webhook": map[string]any{
			"name":           "SIEM Ticket Notifier",
			"endpoint":       srv.URL,
			"http_method":    "POST",
			"request_format": "json",
			"status":         "active",
			"subscriptions":  []string{"zen:event-type:ticket.created", "zen:event-type:ticket.updated"},
			"signing_secret": whSecret,
			"custom_headers": map[string]string{"X-Custom-Source": "simverse-test"},
		},
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST webhook status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	wh := decodeMap(t, rec)["webhook"].(map[string]any)
	whID := wh["id"].(string)

	// Verify GET /api/v2/webhooks/{id}/signing_secret
	rec = doReq(t, tw, http.MethodGet, "/api/v2/webhooks/"+whID+"/signing_secret", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET signing_secret status = %d, want 200", rec.Code)
	}
	secObj := decodeMap(t, rec)["signing_secret"].(map[string]any)
	if secObj["secret"] != whSecret || secObj["algorithm"] != "SHA256" {
		t.Fatalf("unexpected signing_secret: %v", secObj)
	}

	// Create a ticket
	rec = doReq(t, tw, http.MethodPost, "/api/v2/tickets.json", map[string]any{
		"ticket": map[string]any{
			"subject":  "Suspicious VPN login from unknown ASN",
			"priority": "high",
			"status":   "new",
			"tags":     []string{"security", "vpn"},
			"custom_fields": []map[string]any{
				{"id": 360001, "value": "tier-1"},
			},
			"comment": map[string]any{
				"body":   "User reported unexpected MFA prompt at 02:14 UTC.",
				"public": true,
			},
		},
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST ticket status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	tk := decodeMap(t, rec)["ticket"].(map[string]any)
	ticketID := int64(tk["id"].(float64))
	if tk["status"] != "new" || tk["priority"] != "high" {
		t.Fatalf("unexpected ticket fields: %v", tk)
	}

	// Wait for ticket.created webhook delivery and verify HMAC signature
	select {
	case h := <-hookCh:
		if h.timestamp == "" || h.sig == "" {
			t.Fatalf("missing signature headers: ts=%q sig=%q", h.timestamp, h.sig)
		}
		if _, err := time.Parse(time.RFC3339, h.timestamp); err != nil {
			t.Fatalf("invalid timestamp header %q: %v", h.timestamp, err)
		}
		expectedSig := saasutil.HMACSHA256Base64(whSecret, append([]byte(h.timestamp), h.rawBody...))
		if h.sig != expectedSig {
			t.Fatalf("webhook signature = %q, want %q", h.sig, expectedSig)
		}
		if h.customHdr != "simverse-test" {
			t.Fatalf("custom header = %q, want simverse-test", h.customHdr)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for ticket.created webhook")
	}

	// PUT ticket: transition status, update tags, merge custom_fields, and append an internal note comment
	rec = doReq(t, tw, http.MethodPut, fmt.Sprintf("/api/v2/tickets/%d.json", ticketID), map[string]any{
		"ticket": map[string]any{
			"status":          "open",
			"priority":        "urgent",
			"additional_tags": []string{"escalated"},
			"remove_tags":     []string{"vpn"},
			"custom_fields": []map[string]any{
				{"id": 360001, "value": "tier-2"},
				{"id": 360002, "value": "INC-9001"},
			},
			"comment": map[string]any{
				"body":   "Revoked active VPN session and forced password reset.",
				"public": false,
			},
		},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT ticket status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	tk = decodeMap(t, rec)["ticket"].(map[string]any)
	if tk["status"] != "open" || tk["priority"] != "urgent" {
		t.Fatalf("updated ticket status/priority mismatch: %v", tk)
	}

	// Verify ticket.updated webhook fires with valid signature and comment in payload
	select {
	case h := <-hookCh:
		expectedSig := saasutil.HMACSHA256Base64(whSecret, append([]byte(h.timestamp), h.rawBody...))
		if h.sig != expectedSig {
			t.Fatalf("ticket.updated signature = %q, want %q", h.sig, expectedSig)
		}
		var payload map[string]any
		if err := json.Unmarshal(h.rawBody, &payload); err != nil {
			t.Fatalf("unmarshal webhook payload: %v", err)
		}
		if payload["type"] != "zen:event-type:ticket.updated" {
			t.Fatalf("webhook payload type = %v, want zen:event-type:ticket.updated", payload["type"])
		}
		if payload["comment"] == nil {
			t.Fatalf("expected comment in ticket.updated webhook payload")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for ticket.updated webhook")
	}

	// Verify comments list (ascending and descending)
	rec = doReq(t, tw, http.MethodGet, fmt.Sprintf("/api/v2/tickets/%d/comments.json", ticketID), nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET comments status = %d, want 200", rec.Code)
	}
	cResp := decodeMap(t, rec)
	comments := cResp["comments"].([]any)
	if len(comments) != 2 || int(cResp["count"].(float64)) != 2 {
		t.Fatalf("expected 2 comments, got %d (%v)", len(comments), cResp)
	}
	first := comments[0].(map[string]any)
	second := comments[1].(map[string]any)
	if first["public"] != true || second["public"] != false {
		t.Fatalf("comment public flags mismatch: first=%v second=%v", first["public"], second["public"])
	}
	if !strings.Contains(second["body"].(string), "Revoked active VPN session") {
		t.Fatalf("second comment body mismatch: %v", second["body"])
	}

	rec = doReq(t, tw, http.MethodGet, fmt.Sprintf("/api/v2/tickets/%d/comments.json?sort_order=desc", ticketID), nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET comments desc status = %d, want 200", rec.Code)
	}
	descComments := decodeMap(t, rec)["comments"].([]any)
	if descComments[0].(map[string]any)["id"] != second["id"] {
		t.Fatalf("sort_order=desc did not reverse comment order")
	}

	// Verify webhook delivery audit records were persisted in store
	deadline := time.Now().Add(2 * time.Second)
	for {
		dels, err := tw.WebhookDeliveries(context.Background())
		if err == nil && len(dels) >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected >=2 recorded webhook deliveries, got %d (err=%v)", len(dels), err)
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Transition through remaining statuses: pending -> hold -> solved -> closed
	for _, st := range []string{"pending", "hold", "solved", "closed"} {
		rec = doReq(t, tw, http.MethodPut, fmt.Sprintf("/api/v2/tickets/%d.json", ticketID), map[string]any{
			"ticket": map[string]any{"status": st},
		}, auth)
		if rec.Code != http.StatusOK || decodeMap(t, rec)["ticket"].(map[string]any)["status"] != st {
			t.Fatalf("transition to %s failed: %d %s", st, rec.Code, rec.Body.String())
		}
	}

	// Invalid status -> 422, malformed body -> 400, bad ID -> 404
	rec = doReq(t, tw, http.MethodPut, fmt.Sprintf("/api/v2/tickets/%d.json", ticketID), map[string]any{
		"ticket": map[string]any{"status": "invalid_status"},
	}, auth)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid status code = %d, want 422", rec.Code)
	}
	if rec := doReq(t, tw, http.MethodPost, "/api/v2/tickets.json", "{bad-json", auth); rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed json code = %d, want 400", rec.Code)
	}
	if rec := doReq(t, tw, http.MethodGet, "/api/v2/tickets/not-a-number.json", nil, auth); rec.Code != http.StatusNotFound {
		t.Fatalf("non-numeric ticket id code = %d, want 404", rec.Code)
	}

	// Drain any queued deliveries from status transitions before disabling webhook
	time.Sleep(50 * time.Millisecond)
	for len(hookCh) > 0 {
		<-hookCh
	}

	// PATCH webhook to inactive, verify no delivery fires on subsequent ticket update
	rec = doReq(t, tw, http.MethodPatch, "/api/v2/webhooks/"+whID, map[string]any{
		"webhook": map[string]any{"status": "inactive"},
	}, auth)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["webhook"].(map[string]any)["status"] != "inactive" {
		t.Fatalf("PATCH webhook failed: %d %s", rec.Code, rec.Body.String())
	}
	_ = doReq(t, tw, http.MethodPut, fmt.Sprintf("/api/v2/tickets/%d.json", ticketID), map[string]any{
		"ticket": map[string]any{"subject": "Updated while webhook inactive"},
	}, auth)
	select {
	case unexpected := <-hookCh:
		t.Fatalf("inactive webhook received unexpected delivery: %+v", unexpected)
	case <-time.After(100 * time.Millisecond):
	}

	rec = doReq(t, tw, http.MethodPut, "/api/v2/webhooks/"+whID, map[string]any{
		"webhook": map[string]any{"name": "Renamed Notifier"},
	}, auth)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["webhook"].(map[string]any)["name"] != "Renamed Notifier" {
		t.Fatalf("PUT webhook failed: %d %s", rec.Code, rec.Body.String())
	}

	// GET webhooks list
	rec = doReq(t, tw, http.MethodGet, "/api/v2/webhooks?filter[status]=inactive", nil, auth)
	if rec.Code != http.StatusOK || int(decodeMap(t, rec)["count"].(float64)) != 1 {
		t.Fatalf("GET webhooks filtered failed: %d %s", rec.Code, rec.Body.String())
	}

	// DELETE webhook
	rec = doReq(t, tw, http.MethodDelete, "/api/v2/webhooks/"+whID, nil, auth)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE webhook status = %d, want 204", rec.Code)
	}
	if doReq(t, tw, http.MethodGet, "/api/v2/webhooks/"+whID, nil, auth).Code != http.StatusNotFound {
		t.Fatalf("GET deleted webhook should return 404")
	}

	// DELETE ticket
	rec = doReq(t, tw, http.MethodDelete, fmt.Sprintf("/api/v2/tickets/%d.json", ticketID), nil, auth)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE ticket status = %d, want 204", rec.Code)
	}
	if doReq(t, tw, http.MethodGet, fmt.Sprintf("/api/v2/tickets/%d/comments.json", ticketID), nil, auth).Code != http.StatusNotFound {
		t.Fatalf("GET comments of deleted ticket should return 404")
	}
}

func TestSearchAPI(t *testing.T) {
	tw := newTestTwin(t)
	auth := defaultAPIAuth()

	err := tw.Seed(context.Background(), map[string]any{
		"organizations": []map[string]any{
			{"id": 2001, "name": "Acme Corp", "domain_names": []string{"acme.simverse"}, "tags": []string{"enterprise"}},
			{"id": 2002, "name": "Globex LLC", "domain_names": []string{"globex.simverse"}, "tags": []string{"smb"}},
		},
		"users": []map[string]any{
			{"id": 1001, "name": "Alice Analyst", "email": "alice@acme.simverse", "role": "agent", "organization_id": 2001, "tags": []string{"soc"}},
			{"id": 1002, "name": "Bob Suspended", "email": "bob@globex.simverse", "role": "end-user", "organization_id": 2002, "suspended": true},
		},
		"tickets": []map[string]any{
			{
				"id": 10, "subject": "Phishing email reported", "description": "Employee clicked suspicious invoice link",
				"status": "open", "priority": "urgent", "tags": []string{"security", "phishing"},
				"requester_id": 1002, "assignee_id": 1001, "organization_id": 2002,
			},
			{
				"id": 11, "subject": "Laptop keyboard replacement", "description": "Keycap broken",
				"status": "solved", "priority": "low", "tags": []string{"hardware"},
				"requester_id": 1001, "organization_id": 2001,
			},
			{
				"id": 12, "subject": "Firewall rule change request", "description": "Allow outbound HTTPS to Acme mirror",
				"status": "pending", "priority": "high", "tags": []string{"security", "network"},
				"requester_id": 1001, "organization_id": 2001,
			},
		},
	})
	if err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	search := func(q string) []any {
		t.Helper()
		rec := doReq(t, tw, http.MethodGet, "/api/v2/search.json?query="+url.QueryEscape(q), nil, auth)
		if rec.Code != http.StatusOK {
			t.Fatalf("search %q status = %d, want 200; body=%s", q, rec.Code, rec.Body.String())
		}
		return decodeMap(t, rec)["results"].([]any)
	}

	// Filter tickets by status, priority, and tag
	res := search("type:ticket status:open priority:urgent tags:phishing")
	if len(res) != 1 || int(res[0].(map[string]any)["id"].(float64)) != 10 {
		t.Fatalf("phishing search got %v", res)
	}
	if res[0].(map[string]any)["result_type"] != "ticket" {
		t.Fatalf("missing result_type=ticket: %v", res[0])
	}

	// Comparison & negation on ticket status
	res = search("type:ticket status<solved tags:security")
	if len(res) != 2 {
		t.Fatalf("status<solved tags:security got %d results, want 2", len(res))
	}
	res = search("type:ticket -status:solved priority>=high")
	if len(res) != 2 {
		t.Fatalf("-status:solved priority>=high got %d results, want 2", len(res))
	}

	// Search users by suspended flag and role
	res = search("type:user suspended:true")
	if len(res) != 1 || res[0].(map[string]any)["email"] != "bob@globex.simverse" {
		t.Fatalf("suspended user search got %v", res)
	}
	res = search("type:user role:agent")
	if len(res) != 1 || res[0].(map[string]any)["email"] != "alice@acme.simverse" {
		t.Fatalf("agent user search got %v", res)
	}

	// Search organizations
	res = search("type:organization Globex")
	if len(res) != 1 || res[0].(map[string]any)["name"] != "Globex LLC" {
		t.Fatalf("org search got %v", res)
	}

	// Quoted subject phrase search
	res = search(`type:ticket subject:"Phishing email"`)
	if len(res) != 1 || int(res[0].(map[string]any)["id"].(float64)) != 10 {
		t.Fatalf("quoted subject search got %v", res)
	}

	// Cross-entity free-text search (matches Acme Corp org, Alice/Admin users, and ticket #12 mentioning Acme)
	res = search("Acme")
	if len(res) < 3 {
		t.Fatalf("cross-entity free-text search for Acme got %d results, want >=3", len(res))
	}
}

func TestSeedCustomCredentialsAndReset(t *testing.T) {
	tw := newTestTwin(t)
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"tokens":   []string{"zd_seeded_bearer_001"},
		"api_keys": []map[string]any{{"email": "secbot@acme.simverse", "token": "zd_seeded_api_key_001"}},
		"credentials": []map[string]any{
			{"kind": "basic", "username": "agent@acme.simverse", "email": "agent@acme.simverse", "password": "agent-secret-pw"},
		},
		"users": []map[string]any{
			{"name": "SecBot", "email": "secbot@acme.simverse", "role": "agent"},
		},
		"tickets": []map[string]any{
			{
				"id":      50,
				"subject": "Seeded incident",
				"status":  "open",
				"comments": []map[string]any{
					{"body": "Initial triage note", "public": false},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	// Seeded Bearer token works
	if rec := doReq(t, tw, http.MethodGet, "/api/v2/tickets/50.json", nil, bearerHeader("zd_seeded_bearer_001")); rec.Code != http.StatusOK {
		t.Fatalf("seeded bearer failed: %d %s", rec.Code, rec.Body.String())
	}
	// Seeded API token resolves SecBot on /users/me.json
	rec := doReq(t, tw, http.MethodGet, "/api/v2/users/me.json", nil, basicHeader("secbot@acme.simverse/token", "zd_seeded_api_key_001"))
	if rec.Code != http.StatusOK || decodeMap(t, rec)["user"].(map[string]any)["email"] != "secbot@acme.simverse" {
		t.Fatalf("seeded api token users/me failed: %d %s", rec.Code, rec.Body.String())
	}
	// Seeded Basic password works
	if rec := doReq(t, tw, http.MethodGet, "/api/v2/tickets/50/comments.json", nil, basicHeader("agent@acme.simverse", "agent-secret-pw")); rec.Code != http.StatusOK || int(decodeMap(t, rec)["count"].(float64)) != 1 {
		t.Fatalf("seeded basic password failed: %d %s", rec.Code, rec.Body.String())
	}

	// Subsequent ticket POST advances counter past seeded ID 50
	rec = doReq(t, tw, http.MethodPost, "/api/v2/tickets.json", map[string]any{
		"ticket": map[string]any{"subject": "Follow-up ticket", "comment": map[string]any{"body": "body"}},
	}, defaultAPIAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST after seed failed: %d %s", rec.Code, rec.Body.String())
	}
	newID := int64(decodeMap(t, rec)["ticket"].(map[string]any)["id"].(float64))
	if newID <= 50 {
		t.Fatalf("new ticket ID = %d, want > 50", newID)
	}

	// Reset clears all seeded tickets and custom credentials
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	assertZendesk401(t, doReq(t, tw, http.MethodGet, "/api/v2/tickets.json", nil, bearerHeader("zd_seeded_bearer_001")), "seeded token after reset")
	rec = doReq(t, tw, http.MethodGet, "/api/v2/tickets.json", nil, defaultAPIAuth())
	if rec.Code != http.StatusOK || int(decodeMap(t, rec)["count"].(float64)) != 0 {
		t.Fatalf("tickets after reset = %d %s, want count=0", rec.Code, rec.Body.String())
	}
}

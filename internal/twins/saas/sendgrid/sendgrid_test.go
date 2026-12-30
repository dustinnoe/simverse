package sendgrid_test

import (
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
	"github.com/dustinnoe/simverse/internal/twins/saas/sendgrid"
)

const exactAuthErrorJSON = `{"errors":[{"message":"The provided authorization grant is invalid, expired, or revoked","field":null,"help":null}]}`

func newTestTwin(t *testing.T) (*sendgrid.Twin, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://"+filepath.Join(t.TempDir(), "sendgrid.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return sendgrid.New("simverse", st), st
}

func bearerHeaders(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

func defaultHeaders() map[string]string {
	return bearerHeaders(sendgrid.DefaultAPIKey)
}

func doJSON(t *testing.T, tw *sendgrid.Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			reader = strings.NewReader(v)
		default:
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			reader = strings.NewReader(string(raw))
		}
	}
	req := httptest.NewRequest(method, path, reader)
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

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode JSON map (status %d): %v\nbody: %s", rec.Code, err, rec.Body.String())
	}
	return m
}

func assertExactAuthError(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized, got %d: %s", rec.Code, rec.Body.String())
	}
	got := strings.TrimSpace(rec.Body.String())
	if got != exactAuthErrorJSON {
		t.Fatalf("expected exact SendGrid 401 JSON:\n got: %s\nwant: %s", got, exactAuthErrorJSON)
	}
}

func TestIdentityAndHealth(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "sendgrid" {
		t.Fatalf("expected name sendgrid, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "sendgrid.simverse" || hosts[1] != "api.sendgrid.simverse" {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}

	// Unauthenticated root health check works.
	rec := doJSON(t, tw, http.MethodGet, "/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /, got %d", rec.Code)
	}
	m := decodeMap(t, rec)
	if m["service"] != "simverse-sendgrid" || m["status"] != "ok" {
		t.Fatalf("unexpected health body: %v", m)
	}
}

func TestAuthenticationEnforcement(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. Missing Authorization header -> exact 401.
	assertExactAuthError(t, doJSON(t, tw, http.MethodGet, "/v3/messages", nil, nil))
	assertExactAuthError(t, doJSON(t, tw, http.MethodPost, "/v3/mail/send", map[string]any{}, nil))

	// 2. Wrong auth schemes (Basic, Token, raw key without Bearer) -> exact 401.
	assertExactAuthError(t, doJSON(t, tw, http.MethodGet, "/v3/templates", nil, map[string]string{
		"Authorization": "Basic c2ltdmVyc2U6c2VjcmV0",
	}))
	assertExactAuthError(t, doJSON(t, tw, http.MethodGet, "/v3/api_keys", nil, map[string]string{
		"Authorization": "Token " + sendgrid.DefaultAPIKey,
	}))
	assertExactAuthError(t, doJSON(t, tw, http.MethodGet, "/v3/suppression/bounces", nil, map[string]string{
		"Authorization": sendgrid.DefaultAPIKey,
	}))

	// 3. Unknown Bearer token -> exact 401.
	assertExactAuthError(t, doJSON(t, tw, http.MethodGet, "/v3/messages", nil, bearerHeaders("SG.unknown.invalid")))

	// 4. Valid built-in default API key -> 200.
	rec := doJSON(t, tw, http.MethodGet, "/v3/api_keys", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default key, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Seeded custom credential works; revoking it immediately returns exact 401.
	customKey := "SG.seeded_key_01.seeded_secret_01"
	if err := tw.Seed(context.Background(), map[string]any{
		"api_keys": []map[string]any{
			{
				"api_key_id": "seeded_key_01",
				"api_key":    customKey,
				"name":       "Seeded CI Key",
				"scopes":     []string{"mail.send", "email_activity.read"},
			},
		},
	}); err != nil {
		t.Fatalf("seed custom key: %v", err)
	}

	rec = doJSON(t, tw, http.MethodGet, "/v3/messages", nil, bearerHeaders(customKey))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded key, got %d: %s", rec.Code, rec.Body.String())
	}

	// Revoke via DELETE /v3/api_keys/{id}.
	rec = doJSON(t, tw, http.MethodDelete, "/v3/api_keys/seeded_key_01", nil, defaultHeaders())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on revoke, got %d: %s", rec.Code, rec.Body.String())
	}
	assertExactAuthError(t, doJSON(t, tw, http.MethodGet, "/v3/messages", nil, bearerHeaders(customKey)))
}

func TestAPIKeysLifecycle(t *testing.T) {
	tw, _ := newTestTwin(t)

	// Create new API key.
	rec := doJSON(t, tw, http.MethodPost, "/v3/api_keys", map[string]any{
		"name":   "Billing Service",
		"scopes": []string{"mail.send", "templates.read"},
	}, defaultHeaders())
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating api key, got %d: %s", rec.Code, rec.Body.String())
	}
	created := decodeMap(t, rec)
	apiKey, _ := created["api_key"].(string)
	keyID, _ := created["api_key_id"].(string)
	if !strings.HasPrefix(apiKey, "SG."+keyID+".") {
		t.Fatalf("expected SG.<id>.<secret> format, got key=%q id=%q", apiKey, keyID)
	}

	// Validation error on empty name.
	badRec := doJSON(t, tw, http.MethodPost, "/v3/api_keys", map[string]any{"name": ""}, defaultHeaders())
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty name, got %d", badRec.Code)
	}

	// Newly minted key authenticates requests immediately.
	rec = doJSON(t, tw, http.MethodGet, "/v3/api_keys", nil, bearerHeaders(apiKey))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with newly minted key, got %d: %s", rec.Code, rec.Body.String())
	}
	list := decodeMap(t, rec)["result"].([]any)
	if len(list) != 2 {
		t.Fatalf("expected 2 active api keys (default + minted), got %d", len(list))
	}

	// GET single API key does not expose secret.
	rec = doJSON(t, tw, http.MethodGet, "/v3/api_keys/"+keyID, nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on get api key, got %d: %s", rec.Code, rec.Body.String())
	}
	detail := decodeMap(t, rec)
	if detail["name"] != "Billing Service" {
		t.Fatalf("unexpected key name: %v", detail["name"])
	}
	if _, leaked := detail["api_key"]; leaked {
		t.Fatalf("GET /v3/api_keys/{id} must not expose api_key secret")
	}

	// PATCH updates name and scopes.
	rec = doJSON(t, tw, http.MethodPatch, "/v3/api_keys/"+keyID, map[string]any{
		"name":   "Billing Service Rotated",
		"scopes": []string{"mail.send"},
	}, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on patch api key, got %d: %s", rec.Code, rec.Body.String())
	}
	patched := decodeMap(t, rec)
	if patched["name"] != "Billing Service Rotated" {
		t.Fatalf("expected updated name, got %v", patched["name"])
	}

	// DELETE revokes key immediately; subsequent auth with it fails with exact 401.
	rec = doJSON(t, tw, http.MethodDelete, "/v3/api_keys/"+keyID, nil, defaultHeaders())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on delete api key, got %d", rec.Code)
	}
	assertExactAuthError(t, doJSON(t, tw, http.MethodGet, "/v3/messages", nil, bearerHeaders(apiKey)))

	// GET on deleted key returns 404.
	rec = doJSON(t, tw, http.MethodGet, "/v3/api_keys/"+keyID, nil, defaultHeaders())
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for revoked key, got %d", rec.Code)
	}
}

func TestMailSendValidationOutboxAndFiltering(t *testing.T) {
	tw, _ := newTestTwin(t)

	// Missing required fields -> 400 with SendGrid errors array.
	rec := doJSON(t, tw, http.MethodPost, "/v3/mail/send", map[string]any{}, defaultHeaders())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty mail send, got %d: %s", rec.Code, rec.Body.String())
	}
	errMap := decodeMap(t, rec)
	errs := errMap["errors"].([]any)
	if len(errs) < 3 {
		t.Fatalf("expected validation errors for personalizations, from, content; got %v", errs)
	}

	// Invalid recipient email -> 400.
	rec = doJSON(t, tw, http.MethodPost, "/v3/mail/send", map[string]any{
		"personalizations": []map[string]any{{"to": []map[string]any{{"email": "not-an-email"}}}},
		"from":             map[string]any{"email": "noreply@acme.com"},
		"subject":          "Test",
		"content":          []map[string]any{{"type": "text/plain", "value": "hi"}},
	}, defaultHeaders())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid to email, got %d", rec.Code)
	}

	// Valid Mail Send -> 202 Accepted + X-Message-Id.
	rec = doJSON(t, tw, http.MethodPost, "/v3/mail/send", map[string]any{
		"personalizations": []map[string]any{
			{
				"to": []map[string]any{{"email": "alice@example.com", "name": "Alice"}},
			},
		},
		"from":    map[string]any{"email": "noreply@acme.com", "name": "Acme"},
		"subject": "Welcome to Acme",
		"content": []map[string]any{
			{"type": "text/plain", "value": "Hello Alice!"},
			{"type": "text/html", "value": "<p>Hello Alice!</p>"},
		},
		"categories": []string{"onboarding"},
	}, defaultHeaders())
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted, got %d: %s", rec.Code, rec.Body.String())
	}
	msgID := rec.Header().Get("X-Message-Id")
	if msgID == "" {
		t.Fatalf("expected non-empty X-Message-Id header")
	}

	// Send a second message for filtering tests.
	rec2 := doJSON(t, tw, http.MethodPost, "/v3/mail/send", map[string]any{
		"personalizations": []map[string]any{
			{"to": []map[string]any{{"email": "bob@example.com"}}},
		},
		"from":    map[string]any{"email": "billing@acme.com"},
		"subject": "Invoice #1042",
		"content": []map[string]any{{"type": "text/plain", "value": "Amount due: $50"}},
	}, defaultHeaders())
	if rec2.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for second message, got %d", rec2.Code)
	}

	// GET /v3/messages/{msg_id} returns persisted message.
	rec = doJSON(t, tw, http.MethodGet, "/v3/messages/"+msgID, nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on get message, got %d: %s", rec.Code, rec.Body.String())
	}
	msg := decodeMap(t, rec)
	if msg["to_email"] != "alice@example.com" || msg["status"] != "delivered" || msg["subject"] != "Welcome to Acme" {
		t.Fatalf("unexpected message detail: %v", msg)
	}

	// GET /v3/messages/{missing} -> 404.
	rec = doJSON(t, tw, http.MethodGet, "/v3/messages/nonexistent", nil, defaultHeaders())
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown msg_id, got %d", rec.Code)
	}

	// Filter by direct query params (to_email, subject, status).
	rec = doJSON(t, tw, http.MethodGet, "/v3/messages?to_email=bob@example.com&subject=Invoice&status=delivered", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 listing messages, got %d", rec.Code)
	}
	msgs := decodeMap(t, rec)["messages"].([]any)
	if len(msgs) != 1 || msgs[0].(map[string]any)["to_email"] != "bob@example.com" {
		t.Fatalf("unexpected filtered messages: %v", msgs)
	}

	// Filter by SendGrid Email Activity query language.
	q := url.QueryEscape(`to_email="alice@example.com" AND status="delivered"`)
	rec = doJSON(t, tw, http.MethodGet, "/v3/messages?query="+q, nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on query filter, got %d", rec.Code)
	}
	msgs = decodeMap(t, rec)["messages"].([]any)
	if len(msgs) != 1 || msgs[0].(map[string]any)["msg_id"] != msgID {
		t.Fatalf("unexpected query results: %v", msgs)
	}
}

func TestSuppressionsDropRecipientsAndWebhookBatch(t *testing.T) {
	tw, _ := newTestTwin(t)

	// Stand up a real HTTP server to capture signed Event Webhook batches.
	var (
		mu          sync.Mutex
		gotEvents   []sendgrid.WebhookEvent
		gotHeaders  http.Header
		gotRawBody  []byte
		receivedCh  = make(chan struct{}, 4)
	)
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotHeaders = r.Header.Clone()
		gotRawBody = body
		_ = json.Unmarshal(body, &gotEvents)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		receivedCh <- struct{}{}
	}))
	defer whSrv.Close()

	// Configure Event Webhook settings via PATCH /v3/user/webhooks/event/settings.
	customSecret := "whsec_sendgrid_test_99"
	rec := doJSON(t, tw, http.MethodPatch, "/v3/user/webhooks/event/settings", map[string]any{
		"enabled":        true,
		"url":            whSrv.URL,
		"processed":      true,
		"delivered":      true,
		"dropped":        true,
		"signing_secret": customSecret,
	}, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 updating webhook settings, got %d: %s", rec.Code, rec.Body.String())
	}

	// Verify GET /v3/user/webhooks/event/settings reflects update.
	rec = doJSON(t, tw, http.MethodGet, "/v3/user/webhooks/event/settings", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 getting webhook settings, got %d", rec.Code)
	}
	whCfg := decodeMap(t, rec)
	if whCfg["enabled"] != true || whCfg["url"] != whSrv.URL {
		t.Fatalf("unexpected webhook settings: %v", whCfg)
	}

	// Add a bounce and a block suppression.
	rec = doJSON(t, tw, http.MethodPost, "/v3/suppression/bounces", map[string]any{
		"email":  "bounced@example.com",
		"reason": "550 5.1.1 User unknown",
	}, defaultHeaders())
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 adding bounce, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, tw, http.MethodPost, "/v3/suppression/blocks", map[string]any{
		"email":  "blocked@example.com",
		"reason": "554 5.7.1 IP reputation block",
	}, defaultHeaders())
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 adding block, got %d: %s", rec.Code, rec.Body.String())
	}

	// List bounces & blocks.
	rec = doJSON(t, tw, http.MethodGet, "/v3/suppression/bounces", nil, defaultHeaders())
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "bounced@example.com") {
		t.Fatalf("expected bounce in list, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/v3/suppression/blocks", nil, defaultHeaders())
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "blocked@example.com") {
		t.Fatalf("expected block in list, got %d: %s", rec.Code, rec.Body.String())
	}

	// Send one mail with 3 recipients: 1 delivered, 1 bounced (dropped), 1 blocked (dropped).
	rec = doJSON(t, tw, http.MethodPost, "/v3/mail/send", map[string]any{
		"personalizations": []map[string]any{
			{
				"to": []map[string]any{
					{"email": "good@example.com"},
					{"email": "BOUNCED@example.com"},
					{"email": "blocked@example.com"},
				},
			},
		},
		"from":    map[string]any{"email": "alerts@acme.com"},
		"subject": "System Alert",
		"content": []map[string]any{{"type": "text/plain", "value": "Disk usage 90%"}},
	}, defaultHeaders())
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted, got %d: %s", rec.Code, rec.Body.String())
	}

	// Verify outbox statuses: 1 delivered, 2 dropped.
	rec = doJSON(t, tw, http.MethodGet, "/v3/messages?status=dropped", nil, defaultHeaders())
	droppedMsgs := decodeMap(t, rec)["messages"].([]any)
	if len(droppedMsgs) != 2 {
		t.Fatalf("expected 2 dropped messages, got %d: %v", len(droppedMsgs), droppedMsgs)
	}
	rec = doJSON(t, tw, http.MethodGet, "/v3/messages?status=delivered", nil, defaultHeaders())
	deliveredMsgs := decodeMap(t, rec)["messages"].([]any)
	if len(deliveredMsgs) != 1 || deliveredMsgs[0].(map[string]any)["to_email"] != "good@example.com" {
		t.Fatalf("expected 1 delivered message to good@example.com, got %v", deliveredMsgs)
	}

	// Wait for async Event Webhook batch delivery.
	select {
	case <-receivedCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for SendGrid Event Webhook delivery")
	}

	mu.Lock()
	events := append([]sendgrid.WebhookEvent(nil), gotEvents...)
	hdrs := gotHeaders.Clone()
	rawBody := append([]byte(nil), gotRawBody...)
	mu.Unlock()

	// Expect 4 events in batch: processed + delivered for good@example.com, dropped for bounced + blocked.
	if len(events) != 4 {
		t.Fatalf("expected 4 webhook events in batch, got %d: %+v", len(events), events)
	}
	counts := map[string]int{}
	for _, ev := range events {
		counts[ev.Event]++
	}
	if counts["processed"] != 1 || counts["delivered"] != 1 || counts["dropped"] != 2 {
		t.Fatalf("unexpected event counts: %v", counts)
	}

	// Verify X-Twilio-Email-Event-Webhook-Timestamp and HMAC-SHA256 Base64 signature.
	ts := hdrs.Get(sendgrid.WebhookTimestampHeader)
	sig := hdrs.Get(sendgrid.WebhookSignatureHeader)
	if ts == "" || sig == "" {
		t.Fatalf("missing webhook signature headers: ts=%q sig=%q", ts, sig)
	}
	wantSig := saasutil.HMACSHA256Base64(customSecret, append([]byte(ts), rawBody...))
	if sig != wantSig {
		t.Fatalf("webhook signature mismatch:\n got: %s\nwant: %s", sig, wantSig)
	}

	// Remove bounce and block suppressions, then verify subsequent send delivers.
	rec = doJSON(t, tw, http.MethodDelete, "/v3/suppression/bounces/bounced@example.com", nil, defaultHeaders())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting bounce, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodDelete, "/v3/suppression/blocks/blocked@example.com", nil, defaultHeaders())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting block, got %d", rec.Code)
	}
	// Deleting already-deleted bounce returns 404.
	rec = doJSON(t, tw, http.MethodDelete, "/v3/suppression/bounces/bounced@example.com", nil, defaultHeaders())
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting nonexistent bounce, got %d", rec.Code)
	}

	// Now bounced@example.com is delivered.
	rec = doJSON(t, tw, http.MethodPost, "/v3/mail/send", map[string]any{
		"personalizations": []map[string]any{{"to": []map[string]any{{"email": "bounced@example.com"}}}},
		"from":             map[string]any{"email": "alerts@acme.com"},
		"subject":          "Retry",
		"content":          []map[string]any{{"type": "text/plain", "value": "Retried"}},
	}, defaultHeaders())
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on retry, got %d", rec.Code)
	}
	retryID := rec.Header().Get("X-Message-Id")
	rec = doJSON(t, tw, http.MethodGet, "/v3/messages/"+retryID, nil, defaultHeaders())
	if decodeMap(t, rec)["status"] != "delivered" {
		t.Fatalf("expected delivered after removing bounce, got %s", rec.Body.String())
	}
}

func TestDynamicTemplatesAndTemplateMailSend(t *testing.T) {
	tw, _ := newTestTwin(t)

	// Create dynamic template.
	rec := doJSON(t, tw, http.MethodPost, "/v3/templates", map[string]any{
		"name":       "Password Reset",
		"generation": "dynamic",
	}, defaultHeaders())
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating template, got %d: %s", rec.Code, rec.Body.String())
	}
	tpl := decodeMap(t, rec)
	tplID := tpl["id"].(string)
	if !strings.HasPrefix(tplID, "d-") {
		t.Fatalf("expected dynamic template ID starting with d-, got %q", tplID)
	}

	// Create version 1 (active=1).
	rec = doJSON(t, tw, http.MethodPost, "/v3/templates/"+tplID+"/versions", map[string]any{
		"name":          "v1",
		"subject":       "Reset password for {{name}}",
		"html_content":  "<p>Click here, {{name}}</p>",
		"plain_content": "Click here, {{name}}",
		"active":        1,
	}, defaultHeaders())
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating version, got %d: %s", rec.Code, rec.Body.String())
	}
	ver1 := decodeMap(t, rec)
	if int(ver1["active"].(float64)) != 1 {
		t.Fatalf("expected active=1 on v1, got %v", ver1["active"])
	}

	// Create version 2 (active=1) -> automatically deactivates v1.
	rec = doJSON(t, tw, http.MethodPost, "/v3/templates/"+tplID+"/versions", map[string]any{
		"name":          "v2",
		"subject":       "Security Reset for {{name}}",
		"html_content":  "<h1>Reset, {{name}}</h1>",
		"plain_content": "Reset, {{name}}",
		"active":        1,
	}, defaultHeaders())
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating v2, got %d: %s", rec.Code, rec.Body.String())
	}

	// PATCH template name.
	rec = doJSON(t, tw, http.MethodPatch, "/v3/templates/"+tplID, map[string]any{
		"name": "Password Reset (Prod)",
	}, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 patching template, got %d", rec.Code)
	}
	updated := decodeMap(t, rec)
	if updated["name"] != "Password Reset (Prod)" {
		t.Fatalf("expected updated name, got %v", updated["name"])
	}
	versions := updated["versions"].([]any)
	if len(versions) != 2 {
		t.Fatalf("expected 2 versions, got %d", len(versions))
	}
	if int(versions[0].(map[string]any)["active"].(float64)) != 0 || int(versions[1].(map[string]any)["active"].(float64)) != 1 {
		t.Fatalf("expected v1 inactive and v2 active, got %v", versions)
	}

	// Send mail using template_id (no subject or content required) with dynamic_template_data.
	rec = doJSON(t, tw, http.MethodPost, "/v3/mail/send", map[string]any{
		"personalizations": []map[string]any{
			{
				"to":                    []map[string]any{{"email": "carol@example.com"}},
				"dynamic_template_data": map[string]any{"name": "Carol"},
			},
		},
		"from":        map[string]any{"email": "security@acme.com"},
		"template_id": tplID,
	}, defaultHeaders())
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 sending template mail, got %d: %s", rec.Code, rec.Body.String())
	}
	msgID := rec.Header().Get("X-Message-Id")
	rec = doJSON(t, tw, http.MethodGet, "/v3/messages/"+msgID, nil, defaultHeaders())
	msg := decodeMap(t, rec)
	if msg["subject"] != "Security Reset for Carol" {
		t.Fatalf("expected hydrated subject, got %v", msg["subject"])
	}

	// List templates with generations filter.
	rec = doJSON(t, tw, http.MethodGet, "/v3/templates?generations=dynamic", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 listing templates, got %d", rec.Code)
	}
	res := decodeMap(t, rec)["result"].([]any)
	if len(res) != 1 {
		t.Fatalf("expected 1 dynamic template, got %d", len(res))
	}

	// Delete template -> 204, then GET -> 404.
	rec = doJSON(t, tw, http.MethodDelete, "/v3/templates/"+tplID, nil, defaultHeaders())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting template, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/v3/templates/"+tplID, nil, defaultHeaders())
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after deleting template, got %d", rec.Code)
	}
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	seedData := map[string]any{
		"api_keys": []string{"SG.custom_seed.secret_xyz"},
		"bounces":  []string{"hardbounce@example.com"},
		"blocks": []map[string]any{
			{"email": "spamblock@example.com", "reason": "554 Blocked by policy"},
		},
		"templates": []map[string]any{
			{
				"id":         "d-seeded-welcome",
				"name":       "Seeded Welcome",
				"generation": "dynamic",
				"versions": []map[string]any{
					{
						"name":    "v1",
						"active":  1,
						"subject": "Welcome {{user}}",
					},
				},
			},
		},
		"messages": []map[string]any{
			{
				"msg_id":     "msg_seeded_1",
				"from_email": "noreply@acme.com",
				"to_email":   "seeded@example.com",
				"subject":    "Pre-seeded email",
				"status":     "delivered",
			},
		},
		"event_webhook": map[string]any{
			"enabled": true,
			"url":     "https://collector.simverse/sendgrid-events",
		},
	}

	if err := tw.Seed(ctx, seedData); err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	// Seeded key works and sees all seeded resources.
	h := bearerHeaders("SG.custom_seed.secret_xyz")
	if rec := doJSON(t, tw, http.MethodGet, "/v3/messages/msg_seeded_1", nil, h); rec.Code != http.StatusOK {
		t.Fatalf("expected seeded message, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(t, tw, http.MethodGet, "/v3/templates/d-seeded-welcome", nil, h); rec.Code != http.StatusOK {
		t.Fatalf("expected seeded template, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(t, tw, http.MethodGet, "/v3/suppression/bounces", nil, h); !strings.Contains(rec.Body.String(), "hardbounce@example.com") {
		t.Fatalf("expected seeded bounce, got %s", rec.Body.String())
	}
	if rec := doJSON(t, tw, http.MethodGet, "/v3/suppression/blocks", nil, h); !strings.Contains(rec.Body.String(), "spamblock@example.com") {
		t.Fatalf("expected seeded block, got %s", rec.Body.String())
	}
	if rec := doJSON(t, tw, http.MethodGet, "/v3/user/webhooks/event/settings", nil, h); decodeMap(t, rec)["enabled"] != true {
		t.Fatalf("expected seeded webhook enabled=true, got %s", rec.Body.String())
	}

	// Reset clears all seeded state and restores default behavior.
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}

	// Seeded API key is gone -> 401.
	assertExactAuthError(t, doJSON(t, tw, http.MethodGet, "/v3/messages", nil, h))

	// Default API key still works, and all seeded domain data is cleared.
	if rec := doJSON(t, tw, http.MethodGet, "/v3/messages/msg_seeded_1", nil, defaultHeaders()); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after reset, got %d", rec.Code)
	}
	if rec := doJSON(t, tw, http.MethodGet, "/v3/templates/d-seeded-welcome", nil, defaultHeaders()); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for template after reset, got %d", rec.Code)
	}
	if rec := doJSON(t, tw, http.MethodGet, "/v3/user/webhooks/event/settings", nil, defaultHeaders()); decodeMap(t, rec)["enabled"] != false {
		t.Fatalf("expected default webhook enabled=false after reset, got %s", rec.Body.String())
	}
}

func TestEdgeCasesAndDefaultKeyRevocation(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	// Enabling webhook without a URL -> 400 with field "url".
	rec := doJSON(t, tw, http.MethodPatch, "/v3/user/webhooks/event/settings", map[string]any{
		"enabled": true,
	}, defaultHeaders())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 enabling webhook without url, got %d: %s", rec.Code, rec.Body.String())
	}

	// Sandbox mode mail send returns 202 and records status "sandbox".
	rec = doJSON(t, tw, http.MethodPost, "/v3/mail/send", map[string]any{
		"personalizations": []map[string]any{{"to": []map[string]any{{"email": "sand@example.com"}}}},
		"from":             map[string]any{"email": "noreply@acme.com"},
		"subject":          "Sandbox Check",
		"content":          []map[string]any{{"type": "text/plain", "value": "dry run"}},
		"mail_settings":    map[string]any{"sandbox_mode": map[string]any{"enable": true}},
	}, defaultHeaders())
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 in sandbox mode, got %d", rec.Code)
	}
	sandID := rec.Header().Get("X-Message-Id")
	rec = doJSON(t, tw, http.MethodGet, "/v3/messages/"+sandID, nil, defaultHeaders())
	if decodeMap(t, rec)["status"] != "sandbox" {
		t.Fatalf("expected sandbox status, got %s", rec.Body.String())
	}

	// Query with LIKE and != operators.
	q := url.QueryEscape(`subject LIKE "%Sandbox%" AND status!="dropped"`)
	rec = doJSON(t, tw, http.MethodGet, "/v3/messages?query="+q, nil, defaultHeaders())
	if len(decodeMap(t, rec)["messages"].([]any)) != 1 {
		t.Fatalf("expected 1 match for LIKE/!= query, got %s", rec.Body.String())
	}

	// Bulk suppression add & delete.
	rec = doJSON(t, tw, http.MethodPost, "/v3/suppression/bounces", map[string]any{
		"emails": []string{"a@example.com", "b@example.com"},
		"reason": "550 bounce",
	}, defaultHeaders())
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on bulk bounce create, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodDelete, "/v3/suppression/bounces", map[string]any{
		"delete_all": true,
	}, defaultHeaders())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on bulk delete_all, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/v3/suppression/bounces", nil, defaultHeaders())
	if strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("expected empty bounces after delete_all, got %s", rec.Body.String())
	}

	// Revoking default API key immediately invalidates it; Reset() restores it.
	rec = doJSON(t, tw, http.MethodDelete, "/v3/api_keys/"+sendgrid.DefaultAPIKeyID, nil, defaultHeaders())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 revoking default key, got %d", rec.Code)
	}
	assertExactAuthError(t, doJSON(t, tw, http.MethodGet, "/v3/messages", nil, defaultHeaders()))

	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("reset failed: %v", err)
	}
	rec = doJSON(t, tw, http.MethodGet, "/v3/messages", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected default key restored after Reset, got %d", rec.Code)
	}
}

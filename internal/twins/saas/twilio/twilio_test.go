package twilio_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/twilio"
)

func newTestTwin(t *testing.T) (*twilio.Twin, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://"+filepath.Join(t.TempDir(), "twilio.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return twilio.New("simverse", st), st
}

func basicHeader(user, pass string) map[string]string {
	raw := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return map[string]string{"Authorization": "Basic " + raw}
}

func defaultAuthHeader() map[string]string {
	return basicHeader(twilio.DefaultAccountSID, twilio.DefaultAuthToken)
}

func doReq(t *testing.T, tw *twilio.Twin, method, path, formBody string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(formBody))
	if formBody != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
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
		t.Fatalf("decode JSON (status %d): %v\nbody: %s", rec.Code, err, rec.Body.String())
	}
	return m
}

func assertTwilioAuthError(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("WWW-Authenticate"); got != `Basic realm="Twilio API"` {
		t.Fatalf("expected WWW-Authenticate Basic realm=\"Twilio API\", got %q", got)
	}
	wantExact := `{"code":20003,"message":"Authenticate","more_info":"https://www.twilio.com/docs/errors/20003","status":401}`
	gotTrimmed := strings.TrimSpace(rec.Body.String())
	if gotTrimmed != wantExact {
		t.Fatalf("expected exact Twilio 401 JSON:\n got: %s\nwant: %s", gotTrimmed, wantExact)
	}
}

func assertTwilioError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus, wantCode int) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("expected status %d, got %d: %s", wantStatus, rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	if int(m["code"].(float64)) != wantCode || int(m["status"].(float64)) != wantStatus {
		t.Fatalf("expected code=%d status=%d, got: %v", wantCode, wantStatus, m)
	}
}

func verifyTwilioSignature(t *testing.T, fullURL string, form url.Values, authToken, gotSig string) {
	t.Helper()
	keys := make([]string, 0, len(form))
	for k := range form {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(fullURL)
	for _, k := range keys {
		vals := append([]string(nil), form[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			b.WriteString(k)
			b.WriteString(v)
		}
	}
	mac := hmac.New(sha1.New, []byte(authToken))
	_, _ = mac.Write([]byte(b.String()))
	wantSig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(gotSig), []byte(wantSig)) {
		t.Fatalf("invalid X-Twilio-Signature: got %q, want %q (signed payload %q)", gotSig, wantSig, b.String())
	}
}

func TestMetadataAndHealth(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "twilio" {
		t.Fatalf("expected Name()=twilio, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	wantHosts := []string{"twilio.simverse", "api.twilio.simverse", "verify.twilio.simverse"}
	if len(hosts) != len(wantHosts) {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}
	for i, w := range wantHosts {
		if hosts[i] != w {
			t.Fatalf("hostname[%d] = %q, want %q", i, hosts[i], w)
		}
	}

	rec := doReq(t, tw, http.MethodGet, "/", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /, got %d", rec.Code)
	}
	m := decodeMap(t, rec)
	if m["service"] != "simverse-twilio" || m["status"] != "ok" {
		t.Fatalf("unexpected health response: %v", m)
	}
	if rec.Header().Get("Twilio-Request-Id") == "" {
		t.Fatalf("expected Twilio-Request-Id header")
	}
}

func TestAuthentication(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()
	acctURL := "/2010-04-01/Accounts.json"

	// 1. Missing Authorization header -> 401
	assertTwilioAuthError(t, doReq(t, tw, http.MethodGet, acctURL, "", nil))

	// 2. Bearer auth MUST be rejected with 401 (Twilio REST API uses HTTP Basic Auth only)
	assertTwilioAuthError(t, doReq(t, tw, http.MethodGet, acctURL, "", map[string]string{
		"Authorization": "Bearer " + twilio.DefaultAuthToken,
	}))
	assertTwilioAuthError(t, doReq(t, tw, http.MethodGet, acctURL, "", map[string]string{
		"Authorization": "Token " + twilio.DefaultAuthToken,
	}))

	// 3. Basic Auth with missing password or wrong secret -> 401
	assertTwilioAuthError(t, doReq(t, tw, http.MethodGet, acctURL, "", basicHeader(twilio.DefaultAccountSID, "")))
	assertTwilioAuthError(t, doReq(t, tw, http.MethodGet, acctURL, "", basicHeader(twilio.DefaultAccountSID, "wrong_token")))
	assertTwilioAuthError(t, doReq(t, tw, http.MethodGet, acctURL, "", basicHeader("AC99999999999999999999999999999999", twilio.DefaultAuthToken)))

	// 4. Valid default AccountSid:AuthToken -> 200
	rec := doReq(t, tw, http.MethodGet, acctURL, "", basicHeader(twilio.DefaultAccountSID, twilio.DefaultAuthToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for AccountSid:AuthToken, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Valid default ApiKeySid:ApiKeySecret -> 200
	rec = doReq(t, tw, http.MethodGet, acctURL, "", basicHeader(twilio.DefaultAPIKeySID, twilio.DefaultAPIKeySecret))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for ApiKeySid:ApiKeySecret, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. Seeded custom API key -> 200, then revoked -> 401
	if err := tw.Seed(ctx, map[string]any{
		"api_keys": []map[string]any{
			{
				"id":       "custom-sk-1",
				"key":      "SK11111111111111111111111111111111",
				"username": "SK11111111111111111111111111111111",
				"token":    "custom_api_secret_42",
			},
		},
	}); err != nil {
		t.Fatalf("seed api_keys: %v", err)
	}
	rec = doReq(t, tw, http.MethodGet, "/v2/Services", "", basicHeader("SK11111111111111111111111111111111", "custom_api_secret_42"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for seeded API key, got %d: %s", rec.Code, rec.Body.String())
	}
	revoked, err := tw.AuthStore().RevokeByToken(ctx, "custom_api_secret_42")
	if err != nil || !revoked {
		t.Fatalf("expected revoke to succeed, got revoked=%v err=%v", revoked, err)
	}
	assertTwilioAuthError(t, doReq(t, tw, http.MethodGet, "/v2/Services", "", basicHeader("SK11111111111111111111111111111111", "custom_api_secret_42")))
}

func TestAccountsEndpoints(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultAuthHeader()

	// List default account
	listRec := doReq(t, tw, http.MethodGet, "/2010-04-01/Accounts.json", "", h)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list accounts failed: %d %s", listRec.Code, listRec.Body.String())
	}
	list := decodeMap(t, listRec)
	accts := list["accounts"].([]any)
	if len(accts) != 1 || accts[0].(map[string]any)["sid"] != twilio.DefaultAccountSID {
		t.Fatalf("expected default account in list, got %v", accts)
	}

	// Fetch default account by SID
	getRec := doReq(t, tw, http.MethodGet, "/2010-04-01/Accounts/"+twilio.DefaultAccountSID+".json", "", h)
	if getRec.Code != http.StatusOK {
		t.Fatalf("get account failed: %d %s", getRec.Code, getRec.Body.String())
	}
	acc := decodeMap(t, getRec)
	if acc["sid"] != twilio.DefaultAccountSID || acc["status"] != "active" {
		t.Fatalf("unexpected default account: %v", acc)
	}

	// Nonexistent account -> 404
	assertTwilioError(t, doReq(t, tw, http.MethodGet, "/2010-04-01/Accounts/AC00000000000000000000000000000999.json", "", h), http.StatusNotFound, 20404)

	// Create subaccount and verify its credentials work immediately
	createRec := doReq(t, tw, http.MethodPost, "/2010-04-01/Accounts.json", "FriendlyName=Payments+Subaccount", h)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create subaccount failed: %d %s", createRec.Code, createRec.Body.String())
	}
	sub := decodeMap(t, createRec)
	subSID := sub["sid"].(string)
	subTok := sub["auth_token"].(string)
	if !strings.HasPrefix(subSID, "AC") || subTok == "" {
		t.Fatalf("unexpected subaccount: %v", sub)
	}
	subGet := doReq(t, tw, http.MethodGet, "/2010-04-01/Accounts/"+subSID+".json", "", basicHeader(subSID, subTok))
	if subGet.Code != http.StatusOK {
		t.Fatalf("subaccount auth failed: %d %s", subGet.Code, subGet.Body.String())
	}

	// Update subaccount status
	upd := decodeMap(t, doReq(t, tw, http.MethodPost, "/2010-04-01/Accounts/"+subSID+".json", "Status=suspended", h))
	if upd["status"] != "suspended" {
		t.Fatalf("expected suspended status, got %v", upd["status"])
	}
}

func TestMessagesAndSignedStatusCallback(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultAuthHeader()
	base := "/2010-04-01/Accounts/" + twilio.DefaultAccountSID + "/Messages.json"

	type cbCapture struct {
		contentType string
		sig         string
		form        url.Values
	}
	var (
		mu       sync.Mutex
		captured []cbCapture
		gotCh    = make(chan struct{}, 4)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		vals, _ := url.ParseQuery(string(body))
		mu.Lock()
		captured = append(captured, cbCapture{
			contentType: r.Header.Get("Content-Type"),
			sig:         r.Header.Get("X-Twilio-Signature"),
			form:        vals,
		})
		mu.Unlock()
		gotCh <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Validation errors
	assertTwilioError(t, doReq(t, tw, http.MethodPost, base, "From=%2B15550001111&Body=Hi", h), http.StatusBadRequest, 21211)
	assertTwilioError(t, doReq(t, tw, http.MethodPost, base, "To=%2B15559998888&Body=Hi", h), http.StatusBadRequest, 20001)
	assertTwilioError(t, doReq(t, tw, http.MethodPost, base, "To=%2B15559998888&From=%2B15550001111", h), http.StatusBadRequest, 21602)

	// Send SMS with MediaUrl and StatusCallback (including query params to verify exact Twilio signing)
	cbURL := srv.URL + "/twilio/status?env=simverse&tag=sms"
	form := url.Values{}
	form.Set("To", "+15551234567")
	form.Set("From", "+15550001111")
	form.Set("Body", "Your Simverse alert code is 994210")
	form.Add("MediaUrl", "https://assets.simverse/img1.png")
	form.Add("MediaUrl", "https://assets.simverse/img2.png")
	form.Set("StatusCallback", cbURL)

	createRec := doReq(t, tw, http.MethodPost, base, form.Encode(), h)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create message failed: %d %s", createRec.Code, createRec.Body.String())
	}
	msg := decodeMap(t, createRec)
	msgSID := msg["sid"].(string)
	if !strings.HasPrefix(msgSID, "SM") || msg["status"] != "queued" || msg["num_media"] != "2" {
		t.Fatalf("unexpected created message: %v", msg)
	}

	// Subsequent GET reflects delivered state
	getRec := doReq(t, tw, http.MethodGet, "/2010-04-01/Accounts/"+twilio.DefaultAccountSID+"/Messages/"+msgSID+".json", "", h)
	if getRec.Code != http.StatusOK {
		t.Fatalf("get message failed: %d %s", getRec.Code, getRec.Body.String())
	}
	fetched := decodeMap(t, getRec)
	if fetched["status"] != "delivered" || fetched["date_sent"] == nil {
		t.Fatalf("expected delivered message with date_sent, got %v", fetched)
	}

	// Verify signed StatusCallback webhook
	select {
	case <-gotCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for Twilio StatusCallback webhook")
	}
	mu.Lock()
	cb := captured[0]
	mu.Unlock()
	if !strings.HasPrefix(cb.contentType, "application/x-www-form-urlencoded") {
		t.Fatalf("expected form-encoded StatusCallback, got Content-Type %q", cb.contentType)
	}
	if cb.form.Get("MessageSid") != msgSID || cb.form.Get("MessageStatus") != "delivered" || cb.form.Get("To") != "+15551234567" {
		t.Fatalf("unexpected StatusCallback params: %v", cb.form)
	}
	verifyTwilioSignature(t, cbURL, cb.form, twilio.DefaultAuthToken, cb.sig)

	// Send WhatsApp message using MessagingServiceSid
	waForm := url.Values{}
	waForm.Set("To", "whatsapp:+15557654321")
	waForm.Set("MessagingServiceSid", "MG00000000000000000000000000000001")
	waForm.Set("Body", "WhatsApp order shipped")
	waRec := doReq(t, tw, http.MethodPost, base, waForm.Encode(), h)
	if waRec.Code != http.StatusCreated {
		t.Fatalf("create WhatsApp message failed: %d %s", waRec.Code, waRec.Body.String())
	}
	waMsg := decodeMap(t, waRec)
	if waMsg["messaging_service_sid"] != "MG00000000000000000000000000000001" {
		t.Fatalf("expected messaging_service_sid, got %v", waMsg)
	}

	// List & filter by To, From, DateSent
	today := time.Now().UTC().Format("2006-01-02")
	listByTo := decodeMap(t, doReq(t, tw, http.MethodGet, base+"?To=%2B15551234567&DateSent="+today, "", h))
	msgs := listByTo["messages"].([]any)
	if len(msgs) != 1 || msgs[0].(map[string]any)["sid"] != msgSID {
		t.Fatalf("expected 1 filtered message, got %v", msgs)
	}
	listWrongDate := decodeMap(t, doReq(t, tw, http.MethodGet, base+"?DateSent=2020-01-01", "", h))
	if len(listWrongDate["messages"].([]any)) != 0 {
		t.Fatalf("expected 0 messages for 2020-01-01, got %v", listWrongDate["messages"])
	}

	// POST update (redact Body)
	redacted := decodeMap(t, doReq(t, tw, http.MethodPost, "/2010-04-01/Accounts/"+twilio.DefaultAccountSID+"/Messages/"+msgSID+".json", "Body=", h))
	if redacted["body"] != "" {
		t.Fatalf("expected redacted empty body, got %q", redacted["body"])
	}

	// DELETE message -> 204, subsequent GET -> 404
	delRec := doReq(t, tw, http.MethodDelete, "/2010-04-01/Accounts/"+twilio.DefaultAccountSID+"/Messages/"+msgSID+".json", "", h)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on DELETE message, got %d", delRec.Code)
	}
	assertTwilioError(t, doReq(t, tw, http.MethodGet, "/2010-04-01/Accounts/"+twilio.DefaultAccountSID+"/Messages/"+msgSID+".json", "", h), http.StatusNotFound, 20404)
}

func TestCallsLifecycleAndCallback(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := basicHeader(twilio.DefaultAPIKeySID, twilio.DefaultAPIKeySecret)
	base := "/2010-04-01/Accounts/" + twilio.DefaultAccountSID + "/Calls.json"

	var (
		mu       sync.Mutex
		statuses []string
		gotCh    = make(chan struct{}, 4)
	)
	var cbURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		vals, _ := url.ParseQuery(string(body))
		verifyTwilioSignature(t, cbURL, vals, twilio.DefaultAuthToken, r.Header.Get("X-Twilio-Signature"))
		mu.Lock()
		statuses = append(statuses, vals.Get("CallStatus"))
		mu.Unlock()
		gotCh <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	cbURL = srv.URL + "/voice-status"

	// Validation error: missing Url/Twiml
	assertTwilioError(t, doReq(t, tw, http.MethodPost, base, "To=%2B15551112222&From=%2B15550001111", h), http.StatusBadRequest, 20001)

	// Create call with Twiml + StatusCallback
	f := url.Values{}
	f.Set("To", "+15551112222")
	f.Set("From", "+15550001111")
	f.Set("Twiml", "<Response><Say>Hello from Simverse</Say></Response>")
	f.Set("StatusCallback", cbURL)

	cRec := doReq(t, tw, http.MethodPost, base, f.Encode(), h)
	if cRec.Code != http.StatusCreated {
		t.Fatalf("create call failed: %d %s", cRec.Code, cRec.Body.String())
	}
	call := decodeMap(t, cRec)
	callSID := call["sid"].(string)
	if !strings.HasPrefix(callSID, "CA") || call["status"] != "queued" {
		t.Fatalf("unexpected created call: %v", call)
	}

	// Update call to completed
	updRec := doReq(t, tw, http.MethodPost, "/2010-04-01/Accounts/"+twilio.DefaultAccountSID+"/Calls/"+callSID+".json", "Status=completed", h)
	if updRec.Code != http.StatusOK {
		t.Fatalf("update call failed: %d %s", updRec.Code, updRec.Body.String())
	}
	completed := decodeMap(t, updRec)
	if completed["status"] != "completed" || completed["end_time"] == nil || completed["duration"] == nil {
		t.Fatalf("unexpected completed call: %v", completed)
	}

	// Wait for queued + completed callbacks
	for i := 0; i < 2; i++ {
		select {
		case <-gotCh:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for call status callback #%d", i+1)
		}
	}

	// Create second call and cancel it
	f2 := url.Values{}
	f2.Set("To", "+15553334444")
	f2.Set("From", "+15550001111")
	f2.Set("Url", "https://voice.simverse/twiml.xml")
	call2 := decodeMap(t, doReq(t, tw, http.MethodPost, base, f2.Encode(), h))
	call2SID := call2["sid"].(string)
	canceled := decodeMap(t, doReq(t, tw, http.MethodPost, "/2010-04-01/Accounts/"+twilio.DefaultAccountSID+"/Calls/"+call2SID+".json", "Status=canceled", h))
	if canceled["status"] != "canceled" || canceled["duration"] != "0" {
		t.Fatalf("unexpected canceled call: %v", canceled)
	}

	// Invalid status transition -> 400
	assertTwilioError(t, doReq(t, tw, http.MethodPost, "/2010-04-01/Accounts/"+twilio.DefaultAccountSID+"/Calls/"+call2SID+".json", "Status=bogus", h), http.StatusBadRequest, 20001)

	// List filtered by Status=completed
	listed := decodeMap(t, doReq(t, tw, http.MethodGet, base+"?Status=completed", "", h))
	calls := listed["calls"].([]any)
	if len(calls) != 1 || calls[0].(map[string]any)["sid"] != callSID {
		t.Fatalf("expected 1 completed call, got %v", calls)
	}
}

func TestVerifyV2Workflow(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultAuthHeader()

	// Missing FriendlyName -> 400
	assertTwilioError(t, doReq(t, tw, http.MethodPost, "/v2/Services", "CodeLength=6", h), http.StatusBadRequest, 60200)

	// Create Verify Service
	svcRec := doReq(t, tw, http.MethodPost, "/v2/Services", "FriendlyName=Acme+MFA&CodeLength=6", h)
	if svcRec.Code != http.StatusCreated {
		t.Fatalf("create verify service failed: %d %s", svcRec.Code, svcRec.Body.String())
	}
	svc := decodeMap(t, svcRec)
	svcSID := svc["sid"].(string)
	if !strings.HasPrefix(svcSID, "VA") || svc["friendly_name"] != "Acme MFA" {
		t.Fatalf("unexpected verify service: %v", svc)
	}

	// List & Get Verify Service
	listRec := decodeMap(t, doReq(t, tw, http.MethodGet, "/v2/Services", "", h))
	services := listRec["services"].([]any)
	if len(services) != 1 || services[0].(map[string]any)["sid"] != svcSID {
		t.Fatalf("unexpected services list: %v", listRec)
	}
	gotSvc := decodeMap(t, doReq(t, tw, http.MethodGet, "/v2/Services/"+svcSID, "", h))
	if gotSvc["sid"] != svcSID {
		t.Fatalf("unexpected get service: %v", gotSvc)
	}

	// Invalid channel -> 400
	assertTwilioError(t, doReq(t, tw, http.MethodPost, "/v2/Services/"+svcSID+"/Verifications", "To=%2B15551234567&Channel=carrier_pigeon", h), http.StatusBadRequest, 60200)

	// Create SMS verification -> generates 6-digit OTP stored in VE... record
	verRec := doReq(t, tw, http.MethodPost, "/v2/Services/"+svcSID+"/Verifications", "To=%2B15551234567&Channel=sms", h)
	if verRec.Code != http.StatusCreated {
		t.Fatalf("create verification failed: %d %s", verRec.Code, verRec.Body.String())
	}
	ver := decodeMap(t, verRec)
	verSID := ver["sid"].(string)
	code := ver["code"].(string)
	if !strings.HasPrefix(verSID, "VE") || ver["status"] != "pending" || ver["valid"] != false || len(code) != 6 {
		t.Fatalf("unexpected verification: %v", ver)
	}

	// VerificationCheck with wrong code -> 200 status="pending", valid=false
	wrongCode := "000000"
	if code == wrongCode {
		wrongCode = "999999"
	}
	badCheck := decodeMap(t, doReq(t, tw, http.MethodPost, "/v2/Services/"+svcSID+"/VerificationCheck",
		"To=%2B15551234567&Code="+wrongCode, h))
	if badCheck["status"] != "pending" || badCheck["valid"] != false {
		t.Fatalf("expected pending/false on wrong OTP, got %v", badCheck)
	}

	// VerificationCheck with correct code -> 200 status="approved", valid=true
	goodCheck := decodeMap(t, doReq(t, tw, http.MethodPost, "/v2/Services/"+svcSID+"/VerificationCheck",
		"To=%2B15551234567&Code="+code, h))
	if goodCheck["status"] != "approved" || goodCheck["valid"] != true || goodCheck["sid"] != verSID {
		t.Fatalf("expected approved/true on valid OTP, got %v", goodCheck)
	}

	// Re-checking already approved verification -> 404 (no active pending OTP)
	assertTwilioError(t, doReq(t, tw, http.MethodPost, "/v2/Services/"+svcSID+"/VerificationCheck",
		"To=%2B15551234567&Code="+code, h), http.StatusNotFound, 20404)

	// Email & Call channels + CustomCode
	emailVer := decodeMap(t, doReq(t, tw, http.MethodPost, "/v2/Services/"+svcSID+"/Verifications",
		"To=alice%40acme.simverse&Channel=email&CustomCode=731942", h))
	if emailVer["channel"] != "email" || emailVer["code"] != "731942" {
		t.Fatalf("unexpected email verification: %v", emailVer)
	}
	emailCheck := decodeMap(t, doReq(t, tw, http.MethodPost, "/v2/Services/"+svcSID+"/VerificationCheck",
		"To=alice%40acme.simverse&Code=731942", h))
	if emailCheck["status"] != "approved" || emailCheck["valid"] != true {
		t.Fatalf("expected approved email check, got %v", emailCheck)
	}

	// Delete Verify Service -> 204, subsequent GET -> 404
	delRec := doReq(t, tw, http.MethodDelete, "/v2/Services/"+svcSID, "", h)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting service, got %d", delRec.Code)
	}
	assertTwilioError(t, doReq(t, tw, http.MethodGet, "/v2/Services/"+svcSID, "", h), http.StatusNotFound, 20404)
}

func TestIncomingPhoneNumbers(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultAuthHeader()
	base := "/2010-04-01/Accounts/" + twilio.DefaultAccountSID + "/IncomingPhoneNumbers.json"

	// Validation: require PhoneNumber or AreaCode
	assertTwilioError(t, doReq(t, tw, http.MethodPost, base, "FriendlyName=No+Number", h), http.StatusBadRequest, 20001)

	// Provision explicit phone number
	pn1Rec := doReq(t, tw, http.MethodPost, base,
		"PhoneNumber=%2B14155550101&FriendlyName=Support+Line&SmsUrl=https%3A%2F%2Fapp.simverse%2Fsms", h)
	if pn1Rec.Code != http.StatusCreated {
		t.Fatalf("create phone number failed: %d %s", pn1Rec.Code, pn1Rec.Body.String())
	}
	pn1 := decodeMap(t, pn1Rec)
	pn1SID := pn1["sid"].(string)
	if !strings.HasPrefix(pn1SID, "PN") || pn1["phone_number"] != "+14155550101" {
		t.Fatalf("unexpected phone number: %v", pn1)
	}

	// Provision via AreaCode
	pn2 := decodeMap(t, doReq(t, tw, http.MethodPost, base, "AreaCode=512&FriendlyName=Austin+Desk", h))
	if !strings.HasPrefix(pn2["phone_number"].(string), "+1512555") {
		t.Fatalf("expected +1512555... number, got %v", pn2["phone_number"])
	}

	// List filtered by PhoneNumber
	listed := decodeMap(t, doReq(t, tw, http.MethodGet, base+"?PhoneNumber=%2B14155550101", "", h))
	nums := listed["incoming_phone_numbers"].([]any)
	if len(nums) != 1 || nums[0].(map[string]any)["sid"] != pn1SID {
		t.Fatalf("expected 1 filtered phone number, got %v", nums)
	}

	// Update FriendlyName & Delete
	upd := decodeMap(t, doReq(t, tw, http.MethodPost, "/2010-04-01/Accounts/"+twilio.DefaultAccountSID+"/IncomingPhoneNumbers/"+pn1SID+".json",
		"FriendlyName=Updated+Line", h))
	if upd["friendly_name"] != "Updated Line" {
		t.Fatalf("expected Updated Line, got %v", upd["friendly_name"])
	}
	delRec := doReq(t, tw, http.MethodDelete, "/2010-04-01/Accounts/"+twilio.DefaultAccountSID+"/IncomingPhoneNumbers/"+pn1SID+".json", "", h)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting phone number, got %d", delRec.Code)
	}
	assertTwilioError(t, doReq(t, tw, http.MethodGet, "/2010-04-01/Accounts/"+twilio.DefaultAccountSID+"/IncomingPhoneNumbers/"+pn1SID+".json", "", h), http.StatusNotFound, 20404)
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	seedData := map[string]any{
		"accounts": []map[string]any{
			{
				"sid":           "AC22222222222222222222222222222222",
				"friendly_name": "Acme Production",
				"auth_token":    "acme_prod_secret_token",
			},
		},
		"incoming_phone_numbers": []map[string]any{
			{
				"sid":           "PN22222222222222222222222222222222",
				"account_sid":   "AC22222222222222222222222222222222",
				"phone_number":  "+15550199999",
				"friendly_name": "Acme Dispatch",
			},
		},
		"messages": []map[string]any{
			{
				"sid":         "SM22222222222222222222222222222222",
				"account_sid": "AC22222222222222222222222222222222",
				"to":          "+15551230000",
				"from":        "+15550199999",
				"body":        "Seeded incident alert",
				"status":      "delivered",
			},
		},
		"verify_services": []map[string]any{
			{
				"sid":           "VA22222222222222222222222222222222",
				"account_sid":   "AC22222222222222222222222222222222",
				"friendly_name": "Acme Login Verify",
			},
		},
		"verifications": []map[string]any{
			{
				"sid":         "VE22222222222222222222222222222222",
				"service_sid": "VA22222222222222222222222222222222",
				"account_sid": "AC22222222222222222222222222222222",
				"to":          "+15551230000",
				"channel":     "sms",
				"code":        "654321",
			},
		},
	}

	if err := tw.Seed(ctx, seedData); err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	customAuth := basicHeader("AC22222222222222222222222222222222", "acme_prod_secret_token")

	// Seeded message accessible with seeded account credentials
	gotMsg := decodeMap(t, doReq(t, tw, http.MethodGet, "/2010-04-01/Accounts/AC22222222222222222222222222222222/Messages/SM22222222222222222222222222222222.json", "", customAuth))
	if gotMsg["body"] != "Seeded incident alert" {
		t.Fatalf("unexpected seeded message: %v", gotMsg)
	}

	// Seeded verification OTP validates via VerificationCheck
	chk := decodeMap(t, doReq(t, tw, http.MethodPost, "/v2/Services/VA22222222222222222222222222222222/VerificationCheck",
		"To=%2B15551230000&Code=654321", customAuth))
	if chk["status"] != "approved" || chk["valid"] != true {
		t.Fatalf("expected seeded OTP approval, got %v", chk)
	}

	// Reset clears all seeded accounts, credentials, and resources while preserving built-in defaults
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	assertTwilioAuthError(t, doReq(t, tw, http.MethodGet, "/2010-04-01/Accounts.json", "", customAuth))
	assertTwilioError(t, doReq(t, tw, http.MethodGet, "/v2/Services/VA22222222222222222222222222222222", "", defaultAuthHeader()), http.StatusNotFound, 20404)

	// Built-in default account still exists after Reset
	defRec := doReq(t, tw, http.MethodGet, "/2010-04-01/Accounts/"+twilio.DefaultAccountSID+".json", "", defaultAuthHeader())
	if defRec.Code != http.StatusOK {
		t.Fatalf("expected default account after reset, got %d", defRec.Code)
	}
}

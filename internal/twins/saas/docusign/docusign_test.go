package docusign_test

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
	"github.com/dustinnoe/simverse/internal/twins/saas/docusign"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

const testAccount = docusign.DefaultAccountID

func newTestTwin(t *testing.T) (*docusign.Twin, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://"+filepath.Join(t.TempDir(), "docusign.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return docusign.New("simverse", st), st
}

func doJSON(t *testing.T, tw *docusign.Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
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

func doForm(t *testing.T, tw *docusign.Twin, host, method, path string, form url.Values, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	if host != "" {
		req.Host = host
	}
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
	return bearerHeaders(docusign.DefaultBearerToken)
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
	if m["errorCode"] != "USER_AUTHENTICATION_FAILED" || m["message"] != "One or both of Username and Password are invalid." {
		t.Fatalf("expected exact DocuSign 401 error payload, got: %v", m)
	}
}

func assertDocuSignError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantCode string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("expected status %d, got %d: %s", wantStatus, rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	if m["errorCode"] != wantCode {
		t.Fatalf("expected errorCode %q, got: %v", wantCode, m)
	}
}

func TestMetadataAndHealth(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "docusign" {
		t.Fatalf("expected twin name 'docusign', got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	want := []string{"docusign.simverse", "account.docusign.simverse", "demo.docusign.simverse"}
	if len(hosts) != len(want) {
		t.Fatalf("expected %d hostnames, got %v", len(want), hosts)
	}
	for i := range want {
		if hosts[i] != want[i] {
			t.Fatalf("hostname[%d]: expected %q, got %q", i, want[i], hosts[i])
		}
	}

	rec := doJSON(t, tw, http.MethodGet, "/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /, got %d", rec.Code)
	}
	m := decodeMap(t, rec)
	if m["service"] != "simverse-docusign" || m["api_version"] != "v2.1" {
		t.Fatalf("unexpected health response: %v", m)
	}
}

func TestAuthenticationEnforcementAndOAuth2Flows(t *testing.T) {
	tw, _ := newTestTwin(t)

	protectedPaths := []string{
		"/oauth/userinfo",
		"/restapi/v2.1/accounts/" + testAccount + "/envelopes",
		"/restapi/v2.1/accounts/" + testAccount + "/templates",
		"/restapi/v2.1/accounts/" + testAccount + "/connect",
	}

	for _, p := range protectedPaths {
		// Missing Authorization header
		assertAuthFailed(t, doJSON(t, tw, http.MethodGet, p, nil, nil))
		// Wrong auth scheme (Basic)
		assertAuthFailed(t, doJSON(t, tw, http.MethodGet, p, nil, map[string]string{
			"Authorization": basicHeader(docusign.DefaultOAuthClientID, docusign.DefaultOAuthClientSecret),
		}))
		// Wrong auth scheme (Token)
		assertAuthFailed(t, doJSON(t, tw, http.MethodGet, p, nil, map[string]string{
			"Authorization": "Token " + docusign.DefaultBearerToken,
		}))
		// Unknown Bearer token
		assertAuthFailed(t, doJSON(t, tw, http.MethodGet, p, nil, bearerHeaders("eyJ0eXAi.invalid_token")))
	}

	// Default Bearer token works on /oauth/userinfo
	rec := doJSON(t, tw, http.MethodGet, "/oauth/userinfo", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /oauth/userinfo, got %d: %s", rec.Code, rec.Body.String())
	}
	var ui docusign.UserInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &ui); err != nil {
		t.Fatalf("decode userinfo: %v", err)
	}
	if len(ui.Accounts) != 1 || ui.Accounts[0].AccountID != "simverse-account-01" || !ui.Accounts[0].IsDefault || ui.Accounts[0].BaseURI != "https://demo.docusign.simverse" {
		t.Fatalf("unexpected userinfo accounts: %+v", ui.Accounts)
	}

	// 1. OAuth2 authorization_code via HTTP Basic
	form := url.Values{
		"grant_type": {"authorization_code"},
		"code":       {"ds_auth_code_99"},
	}
	rec = doForm(t, tw, "account.docusign.simverse", http.MethodPost, "/oauth/token", form, map[string]string{
		"Authorization": basicHeader(docusign.DefaultOAuthClientID, docusign.DefaultOAuthClientSecret),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for authorization_code grant, got %d: %s", rec.Code, rec.Body.String())
	}
	tokResp := decodeMap(t, rec)
	accessTok, _ := tokResp["access_token"].(string)
	refreshTok, _ := tokResp["refresh_token"].(string)
	if accessTok == "" || refreshTok == "" || tokResp["token_type"] != "Bearer" {
		t.Fatalf("unexpected oauth token response: %v", tokResp)
	}

	// Minted access token works on API
	rec = doJSON(t, tw, http.MethodGet, "/restapi/v2.1/accounts/"+testAccount+"/envelopes", nil, bearerHeaders(accessTok))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with minted access token, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. OAuth2 refresh_token grant
	rec = doForm(t, tw, "account.docusign.simverse", http.MethodPost, "/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshTok},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for refresh_token grant, got %d: %s", rec.Code, rec.Body.String())
	}
	refreshedTok, _ := decodeMap(t, rec)["access_token"].(string)
	if refreshedTok == "" || refreshedTok == accessTok {
		t.Fatalf("expected new refreshed access token, got %q", refreshedTok)
	}
	if rec := doJSON(t, tw, http.MethodGet, "/oauth/userinfo", nil, bearerHeaders(refreshedTok)); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with refreshed token, got %d", rec.Code)
	}

	// 3. OAuth2 client_credentials via form params
	rec = doForm(t, tw, "account.docusign.simverse", http.MethodPost, "/oauth/token", url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {docusign.DefaultOAuthClientID},
		"client_secret": {docusign.DefaultOAuthClientSecret},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for client_credentials grant, got %d: %s", rec.Code, rec.Body.String())
	}
	ccTok, _ := decodeMap(t, rec)["access_token"].(string)
	if ccTok == "" {
		t.Fatalf("missing access_token for client_credentials")
	}

	// 4. OAuth2 JWT Grant (urn:ietf:params:oauth:grant-type:jwt-bearer)
	rec = doForm(t, tw, "account.docusign.simverse", http.MethodPost, "/oauth/token", url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {"eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJzaW12ZXJzZSJ9.sig"},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for jwt-bearer grant, got %d: %s", rec.Code, rec.Body.String())
	}
	jwtTok, _ := decodeMap(t, rec)["access_token"].(string)
	if jwtTok == "" {
		t.Fatalf("missing access_token for jwt-bearer grant")
	}
	if rec := doJSON(t, tw, http.MethodGet, "/oauth/userinfo", nil, bearerHeaders(jwtTok)); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with jwt-bearer token, got %d", rec.Code)
	}

	// Missing JWT assertion -> 400
	rec = doForm(t, tw, "account.docusign.simverse", http.MethodPost, "/oauth/token", url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
	}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when jwt assertion missing, got %d", rec.Code)
	}

	// Invalid client credentials -> 401
	rec = doForm(t, tw, "account.docusign.simverse", http.MethodPost, "/oauth/token", url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {"wrong-client"},
		"client_secret": {"wrong-secret"},
	}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid client credentials, got %d", rec.Code)
	}

	// Revoke token -> subsequent call fails with 401 USER_AUTHENTICATION_FAILED
	rec = doForm(t, tw, "account.docusign.simverse", http.MethodPost, "/oauth/revoke", url.Values{
		"token": {accessTok},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /oauth/revoke, got %d: %s", rec.Code, rec.Body.String())
	}
	assertAuthFailed(t, doJSON(t, tw, http.MethodGet, "/oauth/userinfo", nil, bearerHeaders(accessTok)))
}

func TestEnvelopeLifecycleRecipientsDocumentsAndViews(t *testing.T) {
	tw, _ := newTestTwin(t)
	base := "/restapi/v2.1/accounts/" + testAccount

	docBytes := []byte("Master Services Agreement - Confidential Content")
	docB64 := base64.StdEncoding.EncodeToString(docBytes)

	// 1. Create a draft ("created") envelope with 1 document and 2 signers.
	rec := doJSON(t, tw, http.MethodPost, base+"/envelopes", map[string]any{
		"emailSubject": "Please sign Acme MSA",
		"emailBlurb":   "Review and countersign",
		"status":       "created",
		"documents": []map[string]any{
			{
				"documentId":     "1",
				"name":           "Acme-MSA.txt",
				"fileExtension":  "txt",
				"documentBase64": docB64,
			},
		},
		"recipients": map[string]any{
			"signers": []map[string]any{
				{
					"recipientId":  "1",
					"name":         "Alice Legal",
					"email":        "alice@acme.simverse",
					"routingOrder": "1",
					"clientUserId": "client-alice-1",
				},
				{
					"recipientId":  "2",
					"name":         "Bob Vendor",
					"email":        "bob@vendor.example",
					"routingOrder": "2",
				},
			},
		},
	}, defaultHeaders())
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating draft envelope, got %d: %s", rec.Code, rec.Body.String())
	}
	created := decodeMap(t, rec)
	envID, _ := created["envelopeId"].(string)
	if envID == "" || created["status"] != "created" {
		t.Fatalf("unexpected create summary: %v", created)
	}

	// Recipient view on a draft envelope returns 400
	rec = doJSON(t, tw, http.MethodPost, base+"/envelopes/"+envID+"/views/recipient", map[string]any{
		"returnUrl": "https://app.acme.simverse/done",
		"email":     "alice@acme.simverse",
	}, defaultHeaders())
	assertDocuSignError(t, rec, http.StatusBadRequest, "ENVELOPE_INVALID_STATUS")

	// 2. Transition draft -> sent via PUT /envelopes/{envelopeId}
	rec = doJSON(t, tw, http.MethodPut, base+"/envelopes/"+envID, map[string]any{
		"status": "sent",
	}, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 sending draft envelope, got %d: %s", rec.Code, rec.Body.String())
	}
	if decodeMap(t, rec)["status"] != "sent" {
		t.Fatalf("expected status 'sent', got %s", rec.Body.String())
	}

	// 3. List documents & download document content
	rec = doJSON(t, tw, http.MethodGet, base+"/envelopes/"+envID+"/documents", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 listing docs, got %d: %s", rec.Code, rec.Body.String())
	}
	var docsResp docusign.EnvelopeDocumentsResult
	if err := json.Unmarshal(rec.Body.Bytes(), &docsResp); err != nil {
		t.Fatalf("decode documents list: %v", err)
	}
	if len(docsResp.EnvelopeDocuments) != 1 || docsResp.EnvelopeDocuments[0].Name != "Acme-MSA.txt" {
		t.Fatalf("unexpected documents list: %+v", docsResp)
	}

	rec = doJSON(t, tw, http.MethodGet, base+"/envelopes/"+envID+"/documents/1", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 fetching doc 1, got %d", rec.Code)
	}
	if !bytes.Equal(rec.Body.Bytes(), docBytes) {
		t.Fatalf("expected document bytes %q, got %q", string(docBytes), rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("expected text/plain content type, got %q", rec.Header().Get("Content-Type"))
	}

	// Combined and certificate virtual documents work; missing doc returns 404
	if rec := doJSON(t, tw, http.MethodGet, base+"/envelopes/"+envID+"/documents/combined", nil, defaultHeaders()); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for combined doc, got %d", rec.Code)
	}
	if rec := doJSON(t, tw, http.MethodGet, base+"/envelopes/"+envID+"/documents/certificate", nil, defaultHeaders()); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for certificate doc, got %d", rec.Code)
	}
	assertDocuSignError(t, doJSON(t, tw, http.MethodGet, base+"/envelopes/"+envID+"/documents/99", nil, defaultHeaders()), http.StatusNotFound, "RESOURCE_NOT_FOUND")

	// 4. Create embedded recipient signing view
	rec = doJSON(t, tw, http.MethodPost, base+"/envelopes/"+envID+"/views/recipient", map[string]any{
		"returnUrl":            "https://app.acme.simverse/signed",
		"authenticationMethod": "none",
		"email":                "alice@acme.simverse",
		"userName":             "Alice Legal",
		"clientUserId":         "client-alice-1",
	}, defaultHeaders())
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for recipient view, got %d: %s", rec.Code, rec.Body.String())
	}
	viewURL, _ := decodeMap(t, rec)["url"].(string)
	if !strings.HasPrefix(viewURL, "https://demo.docusign.simverse/Signing/MTRedeem/v1/") || !strings.Contains(viewURL, envID) {
		t.Fatalf("unexpected signing view url: %q", viewURL)
	}
	// Missing returnUrl -> 400; unknown signer -> 400
	assertDocuSignError(t, doJSON(t, tw, http.MethodPost, base+"/envelopes/"+envID+"/views/recipient", map[string]any{"email": "alice@acme.simverse"}, defaultHeaders()), http.StatusBadRequest, "INVALID_REQUEST_PARAMETER")
	assertDocuSignError(t, doJSON(t, tw, http.MethodPost, base+"/envelopes/"+envID+"/views/recipient", map[string]any{"returnUrl": "https://app.acme.simverse/done", "email": "nobody@example.com"}, defaultHeaders()), http.StatusBadRequest, "UNKNOWN_ENVELOPE_RECIPIENT")

	// 5. Update signer 1 to completed -> envelope stays sent until signer 2 also completes
	rec = doJSON(t, tw, http.MethodPut, base+"/envelopes/"+envID+"/recipients", map[string]any{
		"signers": []map[string]any{
			{"recipientId": "1", "status": "completed"},
		},
	}, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 updating signer 1, got %d: %s", rec.Code, rec.Body.String())
	}
	if decodeMap(t, rec)["envelopeStatus"] != "sent" {
		t.Fatalf("expected envelope to remain 'sent' with 1 of 2 signers completed, got %s", rec.Body.String())
	}

	// Update signer 2 to completed -> envelope automatically becomes completed!
	rec = doJSON(t, tw, http.MethodPut, base+"/envelopes/"+envID+"/recipients", map[string]any{
		"signers": []map[string]any{
			{"recipientId": "2", "status": "completed"},
		},
	}, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 updating signer 2, got %d: %s", rec.Code, rec.Body.String())
	}
	if decodeMap(t, rec)["envelopeStatus"] != "completed" {
		t.Fatalf("expected envelope to auto-complete when all signers complete, got %s", rec.Body.String())
	}

	// Verify GET /envelopes/{id} and GET /envelopes/{id}/recipients reflect completed state
	rec = doJSON(t, tw, http.MethodGet, base+"/envelopes/"+envID, nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 getting envelope, got %d", rec.Code)
	}
	var gotEnv docusign.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &gotEnv); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if gotEnv.Status != "completed" || gotEnv.CompletedDateTime == "" {
		t.Fatalf("expected completed envelope with completedDateTime, got %+v", gotEnv)
	}

	rec = doJSON(t, tw, http.MethodGet, base+"/envelopes/"+envID+"/recipients", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 getting recipients, got %d", rec.Code)
	}
	var recips docusign.Recipients
	if err := json.Unmarshal(rec.Body.Bytes(), &recips); err != nil {
		t.Fatalf("decode recipients: %v", err)
	}
	if len(recips.Signers) != 2 || recips.Signers[0].Status != "completed" || recips.Signers[1].Status != "completed" {
		t.Fatalf("expected both signers completed, got %+v", recips.Signers)
	}

	// Cannot void an already completed envelope
	assertDocuSignError(t, doJSON(t, tw, http.MethodPut, base+"/envelopes/"+envID, map[string]any{
		"status":       "voided",
		"voidedReason": "Too late",
	}, defaultHeaders()), http.StatusBadRequest, "ENVELOPE_CANNOT_VOID_INVALID_STATE")

	// Missing envelope -> 404
	assertDocuSignError(t, doJSON(t, tw, http.MethodGet, base+"/envelopes/nonexistent-id", nil, defaultHeaders()), http.StatusNotFound, "ENVELOPE_DOES_NOT_EXIST")
}

func TestEnvelopeVoidingFilteringAndSearch(t *testing.T) {
	tw, _ := newTestTwin(t)
	base := "/restapi/v2.1/accounts/" + testAccount

	// Create two sent envelopes
	r1 := doJSON(t, tw, http.MethodPost, base+"/envelopes", map[string]any{
		"emailSubject": "Q4 Vendor NDA",
		"status":       "sent",
		"recipients": map[string]any{
			"signers": []map[string]any{{"name": "Carol", "email": "carol@vendor.example"}},
		},
	}, defaultHeaders())
	if r1.Code != http.StatusCreated {
		t.Fatalf("create env1: %d %s", r1.Code, r1.Body.String())
	}
	env1 := decodeMap(t, r1)["envelopeId"].(string)

	r2 := doJSON(t, tw, http.MethodPost, base+"/envelopes", map[string]any{
		"emailSubject": "Employee Offer Letter",
		"status":       "sent",
		"recipients": map[string]any{
			"signers": []map[string]any{{"name": "Dave", "email": "dave@acme.simverse"}},
		},
	}, defaultHeaders())
	if r2.Code != http.StatusCreated {
		t.Fatalf("create env2: %d %s", r2.Code, r2.Body.String())
	}
	env2 := decodeMap(t, r2)["envelopeId"].(string)

	// Voiding without voidedReason -> 400
	assertDocuSignError(t, doJSON(t, tw, http.MethodPut, base+"/envelopes/"+env1, map[string]any{
		"status": "voided",
	}, defaultHeaders()), http.StatusBadRequest, "VOID_REASON_REQUIRED")

	// Void env1 with reason
	rec := doJSON(t, tw, http.MethodPut, base+"/envelopes/"+env1, map[string]any{
		"status":       "voided",
		"voidedReason": "Superseded by revised NDA",
	}, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 voiding env1, got %d: %s", rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	if m["status"] != "voided" || m["voidedReason"] != "Superseded by revised NDA" {
		t.Fatalf("unexpected void response: %v", m)
	}

	// Filter by status=voided
	rec = doJSON(t, tw, http.MethodGet, base+"/envelopes?status=voided", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("list voided: %d", rec.Code)
	}
	var listResp docusign.EnvelopesInformation
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if listResp.ResultSetSize != "1" || listResp.Envelopes[0].EnvelopeID != env1 {
		t.Fatalf("expected only env1 for status=voided, got %+v", listResp)
	}

	// Filter by search_text matching signer email
	rec = doJSON(t, tw, http.MethodGet, base+"/envelopes?search_text=dave@acme.simverse", nil, defaultHeaders())
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode search list: %v", err)
	}
	if listResp.ResultSetSize != "1" || listResp.Envelopes[0].EnvelopeID != env2 {
		t.Fatalf("expected only env2 for search_text, got %+v", listResp)
	}

	// Filter by from_date in future -> 0 results
	future := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	rec = doJSON(t, tw, http.MethodGet, base+"/envelopes?from_date="+url.QueryEscape(future), nil, defaultHeaders())
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode from_date list: %v", err)
	}
	if listResp.ResultSetSize != "0" {
		t.Fatalf("expected 0 envelopes for future from_date, got %+v", listResp)
	}

	// Invalid from_date -> 400
	assertDocuSignError(t, doJSON(t, tw, http.MethodGet, base+"/envelopes?from_date=not-a-date", nil, defaultHeaders()), http.StatusBadRequest, "INVALID_REQUEST_PARAMETER")
}

func TestTemplatesAndEnvelopeFromTemplate(t *testing.T) {
	tw, _ := newTestTwin(t)
	base := "/restapi/v2.1/accounts/" + testAccount

	// Missing template name -> 400
	assertDocuSignError(t, doJSON(t, tw, http.MethodPost, base+"/templates", map[string]any{
		"description": "No name",
	}, defaultHeaders()), http.StatusBadRequest, "INVALID_REQUEST_PARAMETER")

	tplContent := []byte("Standard Mutual NDA Template Body")
	rec := doJSON(t, tw, http.MethodPost, base+"/templates", map[string]any{
		"name":         "Standard Mutual NDA",
		"description":  "Default legal NDA template",
		"emailSubject": "Please sign Mutual NDA",
		"documents": []map[string]any{
			{
				"documentId":     "1",
				"name":           "Mutual-NDA.txt",
				"fileExtension":  "txt",
				"documentBase64": base64.StdEncoding.EncodeToString(tplContent),
			},
		},
		"recipients": map[string]any{
			"signers": []map[string]any{
				{
					"recipientId":  "1",
					"roleName":     "Counterparty",
					"routingOrder": "1",
				},
			},
		},
	}, defaultHeaders())
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating template, got %d: %s", rec.Code, rec.Body.String())
	}
	tplID, _ := decodeMap(t, rec)["templateId"].(string)
	if tplID == "" {
		t.Fatalf("missing templateId")
	}

	// List templates with search_text
	rec = doJSON(t, tw, http.MethodGet, base+"/templates?search_text=mutual", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("list templates: %d", rec.Code)
	}
	var tplList docusign.EnvelopeTemplateResults
	if err := json.Unmarshal(rec.Body.Bytes(), &tplList); err != nil {
		t.Fatalf("decode templates: %v", err)
	}
	if tplList.ResultSetSize != "1" || tplList.EnvelopeTemplates[0].TemplateID != tplID {
		t.Fatalf("unexpected template list: %+v", tplList)
	}

	// Get single template
	rec = doJSON(t, tw, http.MethodGet, base+"/templates/"+tplID, nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("get template: %d", rec.Code)
	}
	assertDocuSignError(t, doJSON(t, tw, http.MethodGet, base+"/templates/missing-tpl", nil, defaultHeaders()), http.StatusNotFound, "TEMPLATE_NOT_FOUND")

	// Create envelope from template with templateRoles
	rec = doJSON(t, tw, http.MethodPost, base+"/envelopes", map[string]any{
		"templateId": tplID,
		"status":     "sent",
		"templateRoles": []map[string]any{
			{
				"roleName": "Counterparty",
				"name":     "Eve Partner",
				"email":    "eve@partner.example",
			},
		},
	}, defaultHeaders())
	if rec.Code != http.StatusCreated {
		t.Fatalf("create envelope from template: %d %s", rec.Code, rec.Body.String())
	}
	envID := decodeMap(t, rec)["envelopeId"].(string)

	// Verify envelope inherited subject, signer role binding, and document bytes
	rec = doJSON(t, tw, http.MethodGet, base+"/envelopes/"+envID, nil, defaultHeaders())
	var env docusign.Envelope
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	if env.EmailSubject != "Please sign Mutual NDA" || env.TemplateID != tplID {
		t.Fatalf("expected inherited template metadata, got %+v", env)
	}
	if env.Recipients == nil || len(env.Recipients.Signers) != 1 || env.Recipients.Signers[0].Email != "eve@partner.example" {
		t.Fatalf("expected merged templateRole signer, got %+v", env.Recipients)
	}

	rec = doJSON(t, tw, http.MethodGet, base+"/envelopes/"+envID+"/documents/1", nil, defaultHeaders())
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), tplContent) {
		t.Fatalf("expected inherited template doc bytes %q, got status=%d body=%q", string(tplContent), rec.Code, rec.Body.String())
	}

	// Unknown templateId -> 404
	assertDocuSignError(t, doJSON(t, tw, http.MethodPost, base+"/envelopes", map[string]any{
		"templateId": "does-not-exist",
		"status":     "sent",
	}, defaultHeaders()), http.StatusNotFound, "TEMPLATE_NOT_FOUND")
}

func TestConnectWebhooksDeliveryAndHMACSignature(t *testing.T) {
	tw, _ := newTestTwin(t)
	base := "/restapi/v2.1/accounts/" + testAccount

	const hmacSecret = "super-secret-docusign-hmac-key"

	type receivedHook struct {
		Event     string
		Signature string
		Body      []byte
	}
	var (
		mu       sync.Mutex
		received []receivedHook
		notifyCh = make(chan struct{}, 10)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, receivedHook{
			Event:     r.Header.Get("X-DocuSign-Event"),
			Signature: r.Header.Get("X-DocuSign-Signature-1"),
			Body:      body,
		})
		mu.Unlock()
		select {
		case notifyCh <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Missing URL -> 400
	assertDocuSignError(t, doJSON(t, tw, http.MethodPost, base+"/connect", map[string]any{
		"name": "Missing URL",
	}, defaultHeaders()), http.StatusBadRequest, "INVALID_REQUEST_PARAMETER")

	// Register Connect webhook configuration
	rec := doJSON(t, tw, http.MethodPost, base+"/connect", map[string]any{
		"name":           "Audit Connect Listener",
		"urlToPublishTo": srv.URL,
		"events":         []string{"envelope-sent", "envelope-completed", "envelope-voided"},
		"hmacSecret":     hmacSecret,
	}, defaultHeaders())
	if rec.Code != http.StatusCreated {
		t.Fatalf("create connect: %d %s", rec.Code, rec.Body.String())
	}
	connectID, _ := decodeMap(t, rec)["connectId"].(string)
	if connectID == "" {
		t.Fatalf("missing connectId")
	}

	// GET /connect lists the configuration
	rec = doJSON(t, tw, http.MethodGet, base+"/connect", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("list connect: %d", rec.Code)
	}
	var listRes docusign.ConnectConfigResults
	if err := json.Unmarshal(rec.Body.Bytes(), &listRes); err != nil {
		t.Fatalf("decode connect list: %v", err)
	}
	if listRes.TotalRecords != "1" || listRes.Configurations[0].ConnectID != connectID {
		t.Fatalf("unexpected connect list: %+v", listRes)
	}

	// Trigger envelope-sent and envelope-completed
	rEnv := doJSON(t, tw, http.MethodPost, base+"/envelopes", map[string]any{
		"emailSubject": "Webhook Triggered Contract",
		"status":       "sent",
		"recipients": map[string]any{
			"signers": []map[string]any{{"recipientId": "1", "name": "Frank", "email": "frank@acme.simverse"}},
		},
	}, defaultHeaders())
	if rEnv.Code != http.StatusCreated {
		t.Fatalf("create sent envelope: %d", rEnv.Code)
	}
	envID := decodeMap(t, rEnv)["envelopeId"].(string)

	// Completing the sole signer triggers envelope-completed
	rUpd := doJSON(t, tw, http.MethodPut, base+"/envelopes/"+envID+"/recipients", map[string]any{
		"signers": []map[string]any{{"recipientId": "1", "status": "completed"}},
	}, defaultHeaders())
	if rUpd.Code != http.StatusOK {
		t.Fatalf("complete signer: %d", rUpd.Code)
	}

	// Wait for 2 asynchronous deliveries (envelope-sent + envelope-completed)
	deadline := time.After(3 * time.Second)
	for {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n >= 2 {
			break
		}
		select {
		case <-notifyCh:
		case <-deadline:
			t.Fatalf("timed out waiting for Connect webhooks; received %d", n)
		}
	}

	mu.Lock()
	hooks := append([]receivedHook(nil), received...)
	mu.Unlock()

	seenEvents := make(map[string]bool)
	for _, h := range hooks {
		wantSig := saasutil.HMACSHA256Base64(hmacSecret, h.Body)
		if h.Signature != wantSig {
			t.Fatalf("event %q: X-DocuSign-Signature-1 mismatch: got %q, want %q", h.Event, h.Signature, wantSig)
		}
		var payload docusign.ConnectWebhookPayload
		if err := json.Unmarshal(h.Body, &payload); err != nil {
			t.Fatalf("unmarshal webhook body: %v", err)
		}
		if payload.Data.EnvelopeID != envID || payload.Data.AccountID != testAccount {
			t.Fatalf("unexpected webhook data: %+v", payload.Data)
		}
		seenEvents[payload.Event] = true
	}
	if !seenEvents["envelope-sent"] || !seenEvents["envelope-completed"] {
		t.Fatalf("expected envelope-sent and envelope-completed webhooks, saw %v", seenEvents)
	}

	// Delete Connect config -> 200, then GET -> 404
	rec = doJSON(t, tw, http.MethodDelete, base+"/connect/"+connectID, nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("delete connect: %d %s", rec.Code, rec.Body.String())
	}
	assertDocuSignError(t, doJSON(t, tw, http.MethodGet, base+"/connect/"+connectID, nil, defaultHeaders()), http.StatusNotFound, "CONNECT_CONFIGURATION_NOT_FOUND")
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"tokens": []map[string]any{
			{
				"id":    "seeded-ds-token",
				"token": "eyJ0eXAi.custom_seeded_token",
				"owner": "Security Automation",
				"email": "secops@acme.simverse",
			},
		},
		"oauth_clients": []map[string]any{
			{
				"id":            "seeded-ds-client",
				"client_id":     "acme-ds-app",
				"client_secret": "acme-ds-secret",
			},
		},
		"accounts": []map[string]any{
			{
				"account_id":   "acme-prod-acct",
				"account_name": "Acme Production",
				"is_default":   true,
			},
		},
		"templates": []map[string]any{
			{
				"template_id":   "tpl-vendor-nda",
				"account_id":    "acme-prod-acct",
				"name":          "Vendor NDA",
				"email_subject": "Sign Vendor NDA",
				"documents": []map[string]any{
					{"document_id": "1", "name": "nda.txt", "content": "Seeded NDA body"},
				},
			},
		},
		"envelopes": []map[string]any{
			{
				"envelope_id":   "env-seeded-01",
				"account_id":    "acme-prod-acct",
				"status":        "sent",
				"email_subject": "Q1 Board Consent",
				"documents": []map[string]any{
					{"document_id": "1", "name": "consent.txt", "content": "Board resolution text"},
				},
				"recipients": map[string]any{
					"signers": []map[string]any{
						{"recipientId": "1", "name": "Grace Chair", "email": "grace@acme.simverse"},
					},
				},
			},
		},
		"connect": []map[string]any{
			{
				"connect_id":  "conn-seeded-01",
				"account_id":  "acme-prod-acct",
				"name":        "SIEM Listener",
				"url":         "https://collector.simverse/docusign",
				"hmac_secret": "seeded-hmac-secret",
			},
		},
	})
	if err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	customHeaders := bearerHeaders("eyJ0eXAi.custom_seeded_token")

	// Seeded token & account reflected in /oauth/userinfo
	rec := doJSON(t, tw, http.MethodGet, "/oauth/userinfo", nil, customHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("userinfo with seeded token: %d %s", rec.Code, rec.Body.String())
	}
	var ui docusign.UserInfo
	_ = json.Unmarshal(rec.Body.Bytes(), &ui)
	if ui.Email != "secops@acme.simverse" {
		t.Fatalf("expected seeded email, got %q", ui.Email)
	}
	foundProd := false
	for _, a := range ui.Accounts {
		if a.AccountID == "acme-prod-acct" && a.IsDefault {
			foundProd = true
		}
	}
	if !foundProd {
		t.Fatalf("expected seeded default account acme-prod-acct, got %+v", ui.Accounts)
	}

	// Seeded OAuth client exchanges token
	rec = doForm(t, tw, "account.docusign.simverse", http.MethodPost, "/oauth/token", url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {"acme-ds-app"},
		"client_secret": {"acme-ds-secret"},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("seeded oauth client exchange: %d %s", rec.Code, rec.Body.String())
	}

	// Seeded template, envelope, document, and Connect config are accessible
	if rec := doJSON(t, tw, http.MethodGet, "/restapi/v2.1/accounts/acme-prod-acct/templates/tpl-vendor-nda", nil, customHeaders); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for seeded template, got %d", rec.Code)
	}
	if rec := doJSON(t, tw, http.MethodGet, "/restapi/v2.1/accounts/acme-prod-acct/envelopes/env-seeded-01", nil, customHeaders); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for seeded envelope, got %d", rec.Code)
	}
	if rec := doJSON(t, tw, http.MethodGet, "/restapi/v2.1/accounts/acme-prod-acct/envelopes/env-seeded-01/documents/1", nil, customHeaders); rec.Code != http.StatusOK || rec.Body.String() != "Board resolution text" {
		t.Fatalf("unexpected seeded doc: %d %q", rec.Code, rec.Body.String())
	}
	if rec := doJSON(t, tw, http.MethodGet, "/restapi/v2.1/accounts/acme-prod-acct/connect/conn-seeded-01", nil, customHeaders); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for seeded connect config, got %d", rec.Code)
	}

	// Reset clears all seeded records and custom tokens while preserving built-in defaults
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("reset failed: %v", err)
	}
	assertAuthFailed(t, doJSON(t, tw, http.MethodGet, "/oauth/userinfo", nil, customHeaders))
	if rec := doJSON(t, tw, http.MethodGet, "/oauth/userinfo", nil, defaultHeaders()); rec.Code != http.StatusOK {
		t.Fatalf("expected built-in default token to work after reset, got %d", rec.Code)
	}
	assertDocuSignError(t, doJSON(t, tw, http.MethodGet, "/restapi/v2.1/accounts/acme-prod-acct/envelopes/env-seeded-01", nil, defaultHeaders()), http.StatusNotFound, "ENVELOPE_DOES_NOT_EXIST")
}

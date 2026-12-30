package xero_test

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
	"sync"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
	"github.com/dustinnoe/simverse/internal/twins/saas/xero"
)

func newTestTwin(t *testing.T) (*xero.Twin, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://"+filepath.Join(t.TempDir(), "xero.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return xero.New("simverse", st), st
}

func doJSON(t *testing.T, tw *xero.Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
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

func doForm(t *testing.T, tw *xero.Twin, method, path string, form url.Values, headers map[string]string) *httptest.ResponseRecorder {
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

func bearerOnly(token string) map[string]string {
	return map[string]string{
		"Authorization": "Bearer " + token,
	}
}

func tenantHeaders(token, tenantID string) map[string]string {
	return map[string]string{
		"Authorization":  "Bearer " + token,
		"Xero-Tenant-Id": tenantID,
	}
}

func defaultTenantHeaders() map[string]string {
	return tenantHeaders(xero.DefaultAccessToken, xero.DefaultTenantID)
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

func assertProblemError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantTitle string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("expected HTTP %d, got %d: %s", wantStatus, rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	typeVal, hasType := m["Type"]
	if !hasType || typeVal != nil {
		t.Fatalf("expected Type: null in Xero error envelope, got %v (body: %s)", typeVal, rec.Body.String())
	}
	if title, _ := m["Title"].(string); title != wantTitle {
		t.Fatalf("expected Title %q, got %q (body: %s)", wantTitle, title, rec.Body.String())
	}
	if status, _ := m["Status"].(float64); int(status) != wantStatus {
		t.Fatalf("expected Status %d, got %v (body: %s)", wantStatus, m["Status"], rec.Body.String())
	}
	if detail, _ := m["Detail"].(string); detail == "" {
		t.Fatalf("expected non-empty Detail in Xero error envelope (body: %s)", rec.Body.String())
	}
}

func assertValidationError(t *testing.T, rec *httptest.ResponseRecorder, wantSubstr string) {
	t.Helper()
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400, got %d: %s", rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	if typ, _ := m["Type"].(string); typ != "ValidationException" {
		t.Fatalf("expected ValidationException, got %v (body: %s)", m["Type"], rec.Body.String())
	}
	if wantSubstr != "" && !strings.Contains(strings.ToLower(rec.Body.String()), strings.ToLower(wantSubstr)) {
		t.Fatalf("expected validation error containing %q, got %s", wantSubstr, rec.Body.String())
	}
}

func TestMetadataAndHealth(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "xero" {
		t.Fatalf("expected name xero, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	wantHosts := []string{"xero.simverse", "api.xero.simverse", "identity.xero.simverse"}
	if len(hosts) != len(wantHosts) {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}
	for i := range wantHosts {
		if hosts[i] != wantHosts[i] {
			t.Fatalf("expected host[%d]=%q, got %q", i, wantHosts[i], hosts[i])
		}
	}

	rec := doJSON(t, tw, http.MethodGet, "/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /, got %d", rec.Code)
	}
	m := decodeMap(t, rec)
	if m["service"] != "simverse-xero" || m["status"] != "ok" {
		t.Fatalf("unexpected health response: %v", m)
	}
}

func TestAuthenticationAndTenantEnforcement(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. Missing Authorization header on /connections -> 401
	rec := doJSON(t, tw, http.MethodGet, "/connections", nil, nil)
	assertProblemError(t, rec, http.StatusUnauthorized, "Unauthorized")

	// 2. Missing Authorization header on Accounting API -> 401
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Organisation", nil, map[string]string{
		"Xero-Tenant-Id": xero.DefaultTenantID,
	})
	assertProblemError(t, rec, http.StatusUnauthorized, "Unauthorized")

	// 3. Wrong auth scheme (Basic / Token / raw) -> 401
	for _, hdr := range []string{
		basicHeader("user", "pass"),
		"Token " + xero.DefaultAccessToken,
		xero.DefaultAccessToken,
	} {
		rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Organisation", nil, map[string]string{
			"Authorization":  hdr,
			"Xero-Tenant-Id": xero.DefaultTenantID,
		})
		assertProblemError(t, rec, http.StatusUnauthorized, "Unauthorized")
	}

	// 4. Unknown Bearer token -> 401
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Organisation", nil, tenantHeaders("eyJhbGci.unknown_token", xero.DefaultTenantID))
	assertProblemError(t, rec, http.StatusUnauthorized, "Unauthorized")

	// 5. Valid Bearer token WITHOUT Xero-Tenant-Id -> 403 Forbidden
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Organisation", nil, bearerOnly(xero.DefaultAccessToken))
	assertProblemError(t, rec, http.StatusForbidden, "Forbidden")

	// 6. Valid Bearer token WITH unknown Xero-Tenant-Id -> 403 Forbidden
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Organisation", nil, tenantHeaders(xero.DefaultAccessToken, "nonexistent-tenant-999"))
	assertProblemError(t, rec, http.StatusForbidden, "Forbidden")

	// 7. Valid default Bearer token + default Xero-Tenant-Id -> 200 OK
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Organisation", nil, defaultTenantHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	orgs := m["Organisations"].([]any)
	if len(orgs) != 1 {
		t.Fatalf("expected 1 organisation, got %d", len(orgs))
	}
	org := orgs[0].(map[string]any)
	if org["Name"] != xero.DefaultOrganisationName || org["OrganisationID"] != xero.DefaultTenantID {
		t.Fatalf("unexpected default organisation: %v", org)
	}
}

func TestOAuth2TokenExchangeAndRevocation(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. Invalid client credentials -> 401
	rec := doForm(t, tw, http.MethodPost, "/connect/token", url.Values{
		"grant_type": {"client_credentials"},
	}, map[string]string{
		"Authorization": basicHeader("bad-client", "bad-secret"),
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad client, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. authorization_code grant via Basic Auth
	rec = doForm(t, tw, http.MethodPost, "/connect/token", url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {"auth-code-xyz"},
		"redirect_uri": {"https://app.simverse/callback"},
	}, map[string]string{
		"Authorization": basicHeader(xero.DefaultOAuthClientID, xero.DefaultOAuthClientSecret),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /connect/token, got %d: %s", rec.Code, rec.Body.String())
	}
	tokResp := decodeMap(t, rec)
	accessToken, _ := tokResp["access_token"].(string)
	refreshToken, _ := tokResp["refresh_token"].(string)
	idToken, _ := tokResp["id_token"].(string)
	if accessToken == "" || refreshToken == "" || idToken == "" {
		t.Fatalf("expected access_token, refresh_token, id_token; got %v", tokResp)
	}

	// Minted access token works on /connections and /api.xro/2.0/Organisation
	rec = doJSON(t, tw, http.MethodGet, "/connections", nil, bearerOnly(accessToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected minted token to access /connections, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Organisation", nil, tenantHeaders(accessToken, xero.DefaultTenantID))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected minted token to access /Organisation, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. refresh_token grant mints a second access token
	rec = doForm(t, tw, http.MethodPost, "/connect/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
	}, map[string]string{
		"Authorization": basicHeader(xero.DefaultOAuthClientID, xero.DefaultOAuthClientSecret),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on refresh_token grant, got %d: %s", rec.Code, rec.Body.String())
	}
	refreshed := decodeMap(t, rec)
	refreshedAccess, _ := refreshed["access_token"].(string)
	if refreshedAccess == "" || refreshedAccess == accessToken {
		t.Fatalf("expected fresh access_token on refresh, got %q", refreshedAccess)
	}

	// 4. client_credentials grant via form parameters
	rec = doForm(t, tw, http.MethodPost, "/connect/token", url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {xero.DefaultOAuthClientID},
		"client_secret": {xero.DefaultOAuthClientSecret},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on client_credentials grant, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Revoke accessToken via POST /connect/revocation -> 200 OK, subsequent calls -> 401
	rec = doForm(t, tw, http.MethodPost, "/connect/revocation", url.Values{
		"token": {accessToken},
	}, map[string]string{
		"Authorization": basicHeader(xero.DefaultOAuthClientID, xero.DefaultOAuthClientSecret),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on revocation, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Organisation", nil, tenantHeaders(accessToken, xero.DefaultTenantID))
	assertProblemError(t, rec, http.StatusUnauthorized, "Unauthorized")

	// Revoking with invalid client fails 401
	rec = doForm(t, tw, http.MethodPost, "/connect/revocation", url.Values{
		"token": {refreshedAccess},
	}, map[string]string{
		"Authorization": basicHeader("wrong-client", "wrong-secret"),
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on revocation with bad client, got %d", rec.Code)
	}
}

func TestConnectionsLifecycle(t *testing.T) {
	tw, _ := newTestTwin(t)

	// GET /connections returns default Acme Corp connection
	rec := doJSON(t, tw, http.MethodGet, "/connections", nil, bearerOnly(xero.DefaultAccessToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var conns []xero.Connection
	if err := json.Unmarshal(rec.Body.Bytes(), &conns); err != nil {
		t.Fatalf("decode connections: %v", err)
	}
	if len(conns) != 1 || conns[0].TenantID != xero.DefaultTenantID || conns[0].TenantName != "Acme Corp" || conns[0].TenantType != "ORGANISATION" {
		t.Fatalf("unexpected default connections: %+v", conns)
	}

	// DELETE /connections/{id} disconnects the tenant
	rec = doJSON(t, tw, http.MethodDelete, "/connections/"+conns[0].ID, nil, bearerOnly(xero.DefaultAccessToken))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting connection, got %d: %s", rec.Code, rec.Body.String())
	}

	// GET /connections is now empty
	rec = doJSON(t, tw, http.MethodGet, "/connections", nil, bearerOnly(xero.DefaultAccessToken))
	if err := json.Unmarshal(rec.Body.Bytes(), &conns); err != nil {
		t.Fatalf("decode connections: %v", err)
	}
	if len(conns) != 0 {
		t.Fatalf("expected 0 connections after delete, got %d", len(conns))
	}

	// Accounting API with disconnected tenant now returns 403 Forbidden
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Organisation", nil, defaultTenantHeaders())
	assertProblemError(t, rec, http.StatusForbidden, "Forbidden")

	// Deleting unknown connection -> 404
	rec = doJSON(t, tw, http.MethodDelete, "/connections/conn-missing", nil, bearerOnly(xero.DefaultAccessToken))
	assertProblemError(t, rec, http.StatusNotFound, "Not Found")
}

func TestContactsCRUDAndFiltering(t *testing.T) {
	tw, _ := newTestTwin(t)
	hdrs := defaultTenantHeaders()

	// Create two contacts via PUT
	rec := doJSON(t, tw, http.MethodPut, "/api.xro/2.0/Contacts", map[string]any{
		"Contacts": []map[string]any{
			{
				"Name":         "Globex Corporation",
				"EmailAddress": "ap@globex.example",
				"IsCustomer":   true,
			},
			{
				"Name":         "Initech Supplies",
				"EmailAddress": "billing@initech.example",
				"IsSupplier":   true,
			},
		},
	}, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 creating contacts, got %d: %s", rec.Code, rec.Body.String())
	}
	var env struct {
		Contacts []xero.Contact `json:"Contacts"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	if len(env.Contacts) != 2 {
		t.Fatalf("expected 2 created contacts, got %d", len(env.Contacts))
	}
	globexID := env.Contacts[0].ContactID
	initechID := env.Contacts[1].ContactID

	// GET single contact
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Contacts/"+globexID, nil, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on single contact, got %d", rec.Code)
	}

	// Update contact via POST /Contacts/{ContactID} (archive Initech)
	rec = doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Contacts/"+initechID, map[string]any{
		"ContactStatus": "ARCHIVED",
	}, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 updating contact, got %d: %s", rec.Code, rec.Body.String())
	}

	// Default list excludes ARCHIVED contacts
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Contacts", nil, hdrs)
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	if len(env.Contacts) != 1 || env.Contacts[0].ContactID != globexID {
		t.Fatalf("expected only active Globex contact, got %+v", env.Contacts)
	}

	// includeArchived=true returns both
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Contacts?includeArchived=true&order=Name+ASC", nil, hdrs)
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	if len(env.Contacts) != 2 || env.Contacts[0].Name != "Globex Corporation" {
		t.Fatalf("expected 2 contacts ordered ASC, got %+v", env.Contacts)
	}

	// where filter with Contains and IsCustomer
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Contacts?where="+url.QueryEscape(`Name.Contains("Globex") AND IsCustomer==true`), nil, hdrs)
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	if len(env.Contacts) != 1 || env.Contacts[0].ContactID != globexID {
		t.Fatalf("unexpected where-filtered contacts: %+v", env.Contacts)
	}

	// Validation error on missing Name
	rec = doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Contacts", map[string]any{
		"EmailAddress": "noname@example.com",
	}, hdrs)
	assertValidationError(t, rec, "Name is required")

	// 404 on unknown ContactID
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Contacts/contact-does-not-exist", nil, hdrs)
	assertProblemError(t, rec, http.StatusNotFound, "Not Found")
}

func TestInvoiceLifecycleAndFiltering(t *testing.T) {
	tw, _ := newTestTwin(t)
	hdrs := defaultTenantHeaders()

	// Create contact first
	rec := doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Contacts", map[string]any{
		"Name": "Stark Industries",
	}, hdrs)
	var cEnv struct {
		Contacts []xero.Contact `json:"Contacts"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &cEnv)
	contactID := cEnv.Contacts[0].ContactID

	// Create DRAFT invoice via POST
	rec = doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Invoices", map[string]any{
		"Invoices": []map[string]any{
			{
				"Type": "ACCREC",
				"Contact": map[string]any{
					"ContactID": contactID,
				},
				"Status": "DRAFT",
				"LineItems": []map[string]any{
					{
						"Description": "Cloud Consulting",
						"Quantity":    10,
						"UnitAmount":  150.0,
						"AccountCode": "200",
						"TaxAmount":   150.0,
					},
				},
			},
		},
	}, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 creating invoice, got %d: %s", rec.Code, rec.Body.String())
	}
	var iEnv struct {
		Invoices []xero.Invoice `json:"Invoices"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &iEnv)
	inv := iEnv.Invoices[0]
	if inv.Status != "DRAFT" || inv.SubTotal != 1500 || inv.TotalTax != 150 || inv.Total != 1650 || inv.AmountDue != 1650 {
		t.Fatalf("unexpected invoice calculation: %+v", inv)
	}

	// Invalid transitions from DRAFT: DRAFT -> PAID and DRAFT -> VOIDED must fail (400)
	rec = doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Invoices/"+inv.InvoiceID, map[string]any{"Status": "PAID"}, hdrs)
	assertValidationError(t, rec, "PAID")
	rec = doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Invoices/"+inv.InvoiceID, map[string]any{"Status": "VOIDED"}, hdrs)
	assertValidationError(t, rec, "VOIDED")

	// Valid transition: DRAFT -> SUBMITTED
	rec = doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Invoices/"+inv.InvoiceID, map[string]any{"Status": "SUBMITTED"}, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected DRAFT->SUBMITTED 200, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &iEnv)
	if iEnv.Invoices[0].Status != "SUBMITTED" {
		t.Fatalf("expected SUBMITTED, got %s", iEnv.Invoices[0].Status)
	}

	// Valid transition: SUBMITTED -> AUTHORISED
	rec = doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Invoices/"+inv.InvoiceID, map[string]any{"Status": "AUTHORISED"}, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected SUBMITTED->AUTHORISED 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// Invalid transitions from AUTHORISED: AUTHORISED -> DRAFT, AUTHORISED -> PAID (without payment)
	rec = doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Invoices/"+inv.InvoiceID, map[string]any{"Status": "DRAFT"}, hdrs)
	assertValidationError(t, rec, "AUTHORISED")
	rec = doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Invoices/"+inv.InvoiceID, map[string]any{"Status": "PAID"}, hdrs)
	assertValidationError(t, rec, "Payment")

	// Create a second invoice and void it from AUTHORISED
	rec = doJSON(t, tw, http.MethodPut, "/api.xro/2.0/Invoices", map[string]any{
		"Type":    "ACCREC",
		"Status":  "AUTHORISED",
		"Contact": map[string]any{"Name": "Wayne Enterprises"},
		"LineItems": []map[string]any{
			{"Description": "Support Retainer", "Quantity": 1, "UnitAmount": 500},
		},
	}, hdrs)
	_ = json.Unmarshal(rec.Body.Bytes(), &iEnv)
	inv2 := iEnv.Invoices[0]

	rec = doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Invoices/"+inv2.InvoiceID, map[string]any{"Status": "VOIDED"}, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected AUTHORISED->VOIDED 200, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &iEnv)
	if iEnv.Invoices[0].Status != "VOIDED" || iEnv.Invoices[0].AmountDue != 0 {
		t.Fatalf("expected VOIDED with AmountDue=0, got %+v", iEnv.Invoices[0])
	}

	// VOIDED is terminal
	rec = doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Invoices/"+inv2.InvoiceID, map[string]any{"Status": "AUTHORISED"}, hdrs)
	assertValidationError(t, rec, "VOIDED")

	// Test filtering: where, Statuses, ContactIDs
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Invoices?where="+url.QueryEscape(`Status=="AUTHORISED"`), nil, hdrs)
	_ = json.Unmarshal(rec.Body.Bytes(), &iEnv)
	if len(iEnv.Invoices) != 1 || iEnv.Invoices[0].InvoiceID != inv.InvoiceID {
		t.Fatalf("expected 1 AUTHORISED invoice, got %+v", iEnv.Invoices)
	}

	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Invoices?Statuses=VOIDED", nil, hdrs)
	_ = json.Unmarshal(rec.Body.Bytes(), &iEnv)
	if len(iEnv.Invoices) != 1 || iEnv.Invoices[0].InvoiceID != inv2.InvoiceID {
		t.Fatalf("expected 1 VOIDED invoice, got %+v", iEnv.Invoices)
	}

	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Invoices?ContactIDs="+contactID, nil, hdrs)
	_ = json.Unmarshal(rec.Body.Bytes(), &iEnv)
	if len(iEnv.Invoices) != 1 || iEnv.Invoices[0].InvoiceID != inv.InvoiceID {
		t.Fatalf("expected 1 invoice for Stark Industries, got %+v", iEnv.Invoices)
	}

	// Lookup by InvoiceNumber
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Invoices/"+inv.InvoiceNumber, nil, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 looking up invoice by number %s, got %d", inv.InvoiceNumber, rec.Code)
	}
}

func TestPaymentsSettlementAndReversal(t *testing.T) {
	tw, _ := newTestTwin(t)
	hdrs := defaultTenantHeaders()

	// Create DRAFT invoice
	rec := doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Invoices", map[string]any{
		"Type":    "ACCREC",
		"Status":  "DRAFT",
		"Contact": map[string]any{"Name": "Umbrella Corp"},
		"LineItems": []map[string]any{
			{"Description": "License", "Quantity": 1, "UnitAmount": 1000},
		},
	}, hdrs)
	var iEnv struct {
		Invoices []xero.Invoice `json:"Invoices"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &iEnv)
	invID := iEnv.Invoices[0].InvoiceID

	// Payment against DRAFT invoice must fail
	rec = doJSON(t, tw, http.MethodPut, "/api.xro/2.0/Payments", map[string]any{
		"Invoice": map[string]any{"InvoiceID": invID},
		"Account": map[string]any{"Code": "090"},
		"Amount":  500,
	}, hdrs)
	assertValidationError(t, rec, "AUTHORISED")

	// Authorise the invoice
	rec = doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Invoices/"+invID, map[string]any{"Status": "AUTHORISED"}, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("failed to authorise invoice: %d %s", rec.Code, rec.Body.String())
	}

	// Overpayment must fail
	rec = doJSON(t, tw, http.MethodPut, "/api.xro/2.0/Payments", map[string]any{
		"Invoice": map[string]any{"InvoiceID": invID},
		"Account": map[string]any{"Code": "090"},
		"Amount":  1200,
	}, hdrs)
	assertValidationError(t, rec, "exceeds")

	// Partial payment (400) -> AmountPaid=400, AmountDue=600, Status=AUTHORISED
	rec = doJSON(t, tw, http.MethodPut, "/api.xro/2.0/Payments", map[string]any{
		"Invoice":   map[string]any{"InvoiceID": invID},
		"Account":   map[string]any{"Code": "090"},
		"Amount":    400,
		"Reference": "WIRE-001",
	}, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on partial payment, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Invoices/"+invID, nil, hdrs)
	_ = json.Unmarshal(rec.Body.Bytes(), &iEnv)
	if iEnv.Invoices[0].AmountPaid != 400 || iEnv.Invoices[0].AmountDue != 600 || iEnv.Invoices[0].Status != "AUTHORISED" {
		t.Fatalf("unexpected invoice after partial payment: %+v", iEnv.Invoices[0])
	}

	// Cannot void an AUTHORISED invoice that has partial payments
	rec = doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Invoices/"+invID, map[string]any{"Status": "VOIDED"}, hdrs)
	assertValidationError(t, rec, "payments applied")

	// Second payment (600) -> settles invoice and transitions to PAID!
	rec = doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Payments", map[string]any{
		"Payments": []map[string]any{
			{
				"Invoice":   map[string]any{"InvoiceID": invID},
				"Account":   map[string]any{"Code": "090"},
				"Amount":    600,
				"Reference": "WIRE-002",
			},
		},
	}, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on settling payment, got %d: %s", rec.Code, rec.Body.String())
	}
	var pEnv struct {
		Payments []xero.Payment `json:"Payments"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pEnv)
	secondPaymentID := pEnv.Payments[0].PaymentID

	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Invoices/"+invID, nil, hdrs)
	_ = json.Unmarshal(rec.Body.Bytes(), &iEnv)
	if iEnv.Invoices[0].AmountPaid != 1000 || iEnv.Invoices[0].AmountDue != 0 || iEnv.Invoices[0].Status != "PAID" || iEnv.Invoices[0].FullyPaidOnDate == "" {
		t.Fatalf("expected PAID invoice after full settlement, got %+v", iEnv.Invoices[0])
	}

	// PAID invoice cannot be modified
	rec = doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Invoices/"+invID, map[string]any{"Reference": "late-edit"}, hdrs)
	assertValidationError(t, rec, "PAID")

	// Reverse the second payment (Status: DELETED) -> invoice reverts to AUTHORISED with AmountDue=600
	rec = doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Payments/"+secondPaymentID, map[string]any{
		"Status": "DELETED",
	}, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 reversing payment, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Invoices/"+invID, nil, hdrs)
	_ = json.Unmarshal(rec.Body.Bytes(), &iEnv)
	if iEnv.Invoices[0].Status != "AUTHORISED" || iEnv.Invoices[0].AmountPaid != 400 || iEnv.Invoices[0].AmountDue != 600 {
		t.Fatalf("expected invoice reverted to AUTHORISED with AmountDue=600, got %+v", iEnv.Invoices[0])
	}
}

func TestAccountsItemsBankTransactionsAndJournals(t *testing.T) {
	tw, _ := newTestTwin(t)
	hdrs := defaultTenantHeaders()

	// Accounts: built-in defaults exist
	rec := doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Accounts?where="+url.QueryEscape(`Type=="BANK"`), nil, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 listing accounts, got %d", rec.Code)
	}
	var aEnv struct {
		Accounts []xero.Account `json:"Accounts"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &aEnv)
	if len(aEnv.Accounts) != 1 || aEnv.Accounts[0].Code != "090" {
		t.Fatalf("expected default BANK account 090, got %+v", aEnv.Accounts)
	}

	// Create custom account
	rec = doJSON(t, tw, http.MethodPut, "/api.xro/2.0/Accounts", map[string]any{
		"Code": "410",
		"Name": "Cloud Infrastructure",
		"Type": "EXPENSE",
	}, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 creating account, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &aEnv)
	if aEnv.Accounts[0].Class != "EXPENSE" {
		t.Fatalf("expected derived Class EXPENSE, got %q", aEnv.Accounts[0].Class)
	}

	// Duplicate account code rejected
	rec = doJSON(t, tw, http.MethodPut, "/api.xro/2.0/Accounts", map[string]any{
		"Code": "410",
		"Name": "Duplicate Code",
		"Type": "EXPENSE",
	}, hdrs)
	assertValidationError(t, rec, "already exists")

	// Items: create, fetch by code, update, delete
	rec = doJSON(t, tw, http.MethodPut, "/api.xro/2.0/Items", map[string]any{
		"Code":        "SVC-SEC-AUDIT",
		"Name":        "Security Audit",
		"Description": "Annual penetration test",
		"SalesDetails": map[string]any{
			"UnitPrice":   4500.0,
			"AccountCode": "200",
		},
	}, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 creating item, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Items/SVC-SEC-AUDIT", nil, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 getting item by code, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodDelete, "/api.xro/2.0/Items/SVC-SEC-AUDIT", nil, hdrs)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting item, got %d", rec.Code)
	}

	// BankTransactions: create SPEND transaction -> generates journal
	rec = doJSON(t, tw, http.MethodPut, "/api.xro/2.0/BankTransactions", map[string]any{
		"Type":        "SPEND",
		"Contact":     map[string]any{"Name": "AWS"},
		"BankAccount": map[string]any{"Code": "090"},
		"Reference":   "AWS-DEC",
		"LineItems": []map[string]any{
			{"Description": "EC2 Compute", "Quantity": 1, "UnitAmount": 320.50, "AccountCode": "410"},
		},
	}, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 creating bank tx, got %d: %s", rec.Code, rec.Body.String())
	}
	var btEnv struct {
		BankTransactions []xero.BankTransaction `json:"BankTransactions"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &btEnv)
	if btEnv.BankTransactions[0].Total != 320.50 {
		t.Fatalf("expected bank tx total 320.50, got %v", btEnv.BankTransactions[0].Total)
	}

	// Journals: read-only, includes auto-generated journal from BankTransaction
	rec = doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Journals", map[string]any{}, hdrs)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /Journals, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Journals", nil, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 listing journals, got %d", rec.Code)
	}
	var jEnv struct {
		Journals []xero.Journal `json:"Journals"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &jEnv)
	if len(jEnv.Journals) != 1 || jEnv.Journals[0].SourceType != "CASHPAID" || jEnv.Journals[0].JournalNumber != 1 {
		t.Fatalf("unexpected journals: %+v", jEnv.Journals)
	}

	// offset=1 filters out journal #1
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Journals?offset=1", nil, hdrs)
	_ = json.Unmarshal(rec.Body.Bytes(), &jEnv)
	if len(jEnv.Journals) != 0 {
		t.Fatalf("expected 0 journals after offset=1, got %d", len(jEnv.Journals))
	}

	// Lookup single journal by number
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Journals/1", nil, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 getting journal #1, got %d", rec.Code)
	}
}

func TestWebhookDeliveryAndHMACSignature(t *testing.T) {
	tw, _ := newTestTwin(t)

	const webhookKey = "xero_test_webhook_signing_key_12345"

	type receivedHook struct {
		sig  string
		body []byte
	}
	var mu sync.Mutex
	var received []receivedHook
	notify := make(chan struct{}, 10)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, receivedHook{
			sig:  r.Header.Get("x-xero-signature"),
			body: b,
		})
		mu.Unlock()
		notify <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if err := tw.Seed(context.Background(), map[string]any{
		"webhooks": []map[string]any{
			{
				"id":     "wh-xero-1",
				"url":    srv.URL,
				"key":    webhookKey,
				"events": []string{"CONTACT", "INVOICE"},
			},
		},
	}); err != nil {
		t.Fatalf("seed webhooks: %v", err)
	}

	hdrs := defaultTenantHeaders()

	// Trigger CONTACT.CREATE and INVOICE.CREATE
	rec := doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Contacts", map[string]any{
		"Name": "Webhook Customer",
	}, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("create contact failed: %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodPost, "/api.xro/2.0/Invoices", map[string]any{
		"Type":    "ACCREC",
		"Contact": map[string]any{"Name": "Webhook Customer"},
		"LineItems": []map[string]any{
			{"Description": "Webhook Item", "Quantity": 1, "UnitAmount": 99.99},
		},
	}, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("create invoice failed: %d", rec.Code)
	}

	// Wait for 2 asynchronous deliveries
	for i := 0; i < 2; i++ {
		select {
		case <-notify:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for webhook delivery #%d", i+1)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("expected 2 webhook deliveries, got %d", len(received))
	}

	categories := map[string]bool{}
	for _, h := range received {
		wantSig := saasutil.HMACSHA256Base64(webhookKey, h.body)
		if h.sig != wantSig {
			t.Fatalf("x-xero-signature mismatch: got %q, want %q", h.sig, wantSig)
		}
		var payload xero.WebhookPayload
		if err := json.Unmarshal(h.body, &payload); err != nil {
			t.Fatalf("unmarshal webhook payload: %v", err)
		}
		if len(payload.Events) != 1 {
			t.Fatalf("expected 1 event in payload, got %d", len(payload.Events))
		}
		ev := payload.Events[0]
		if ev.TenantID != xero.DefaultTenantID || ev.EventType != "CREATE" {
			t.Fatalf("unexpected webhook event: %+v", ev)
		}
		categories[ev.EventCategory] = true
	}
	if !categories["CONTACT"] || !categories["INVOICE"] {
		t.Fatalf("expected CONTACT and INVOICE webhook events, got %v", categories)
	}
}

func TestSeedMultiTenantAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"tokens": []map[string]any{
			{
				"id":    "tok-cfo",
				"owner": "cfo@beta.simverse",
				"token": "eyJhbGci.seeded_cfo_token",
			},
		},
		"organisations": []map[string]any{
			{
				"OrganisationID": "tenant-beta-002",
				"Name":           "Beta Holdings LLC",
				"BaseCurrency":   "GBP",
			},
		},
		"contacts": []map[string]any{
			{
				"tenant_id": "tenant-beta-002",
				"ContactID": "c-beta-1",
				"Name":      "London Supplier Ltd",
			},
			{
				"tenant_id": xero.DefaultTenantID,
				"ContactID": "c-acme-1",
				"Name":      "Acme Partner Inc",
			},
		},
		"invoices": []map[string]any{
			{
				"tenant_id":     "tenant-beta-002",
				"InvoiceID":     "inv-beta-1",
				"InvoiceNumber": "BETA-001",
				"Status":        "AUTHORISED",
				"Contact":       map[string]any{"ContactID": "c-beta-1", "Name": "London Supplier Ltd"},
				"LineItems": []map[string]any{
					{"Description": "Advisory", "Quantity": 2, "UnitAmount": 250},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	// Custom seeded token works on Beta tenant
	betaHdrs := tenantHeaders("eyJhbGci.seeded_cfo_token", "tenant-beta-002")
	rec := doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Organisation", nil, betaHdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for Beta org, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Beta Holdings LLC") {
		t.Fatalf("expected Beta Holdings LLC in response: %s", rec.Body.String())
	}

	// Tenant isolation: Beta sees only c-beta-1; Default tenant sees only c-acme-1
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Contacts", nil, betaHdrs)
	var cEnv struct {
		Contacts []xero.Contact `json:"Contacts"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &cEnv)
	if len(cEnv.Contacts) != 1 || cEnv.Contacts[0].ContactID != "c-beta-1" {
		t.Fatalf("unexpected Beta contacts: %+v", cEnv.Contacts)
	}

	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Contacts", nil, defaultTenantHeaders())
	_ = json.Unmarshal(rec.Body.Bytes(), &cEnv)
	if len(cEnv.Contacts) != 1 || cEnv.Contacts[0].ContactID != "c-acme-1" {
		t.Fatalf("unexpected Acme contacts: %+v", cEnv.Contacts)
	}

	// Reset clears all seeded state and custom tokens, restoring default tenant cleanly
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("reset failed: %v", err)
	}

	// Seeded custom token is no longer valid -> 401
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Organisation", nil, betaHdrs)
	assertProblemError(t, rec, http.StatusUnauthorized, "Unauthorized")

	// Beta tenant is no longer connected -> 403
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Organisation", nil, tenantHeaders(xero.DefaultAccessToken, "tenant-beta-002"))
	assertProblemError(t, rec, http.StatusForbidden, "Forbidden")

	// Default tenant is intact and empty of seeded contacts
	rec = doJSON(t, tw, http.MethodGet, "/api.xro/2.0/Contacts", nil, defaultTenantHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 after reset on default tenant, got %d", rec.Code)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &cEnv)
	if len(cEnv.Contacts) != 0 {
		t.Fatalf("expected 0 contacts after reset, got %d (fmt check: %s)", len(cEnv.Contacts), fmt.Sprint(cEnv.Contacts))
	}
}

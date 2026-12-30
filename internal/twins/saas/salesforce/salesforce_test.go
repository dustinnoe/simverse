package salesforce_test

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
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
	"github.com/dustinnoe/simverse/internal/twins/saas/salesforce"
)

func newTestTwin(t *testing.T) (*salesforce.Twin, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://"+filepath.Join(t.TempDir(), "salesforce.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return salesforce.New("simverse", st), st
}

func doJSON(t *testing.T, tw *salesforce.Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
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

func doForm(t *testing.T, tw *salesforce.Twin, method, path string, form url.Values, headers map[string]string) *httptest.ResponseRecorder {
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

func bearer(tok string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + tok}
}

func defaultAuth() map[string]string {
	return bearer(salesforce.DefaultAccessToken)
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode JSON object (status %d): %v\nbody: %s", rec.Code, err, rec.Body.String())
	}
	return m
}

func decodeErrors(t *testing.T, rec *httptest.ResponseRecorder) []salesforce.APIError {
	t.Helper()
	var errs []salesforce.APIError
	if err := json.Unmarshal(rec.Body.Bytes(), &errs); err != nil {
		t.Fatalf("decode Salesforce error array (status %d): %v\nbody: %s", rec.Code, err, rec.Body.String())
	}
	return errs
}

func assertInvalidSession(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized, got %d: %s", rec.Code, rec.Body.String())
	}
	errs := decodeErrors(t, rec)
	if len(errs) != 1 {
		t.Fatalf("expected 1 Salesforce error item, got %d: %v", len(errs), errs)
	}
	if errs[0].ErrorCode != "INVALID_SESSION_ID" || errs[0].Message != "Session expired or invalid" {
		t.Fatalf("unexpected error payload: %+v", errs[0])
	}
}

func TestIdentityAndHostnames(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "salesforce" {
		t.Fatalf("expected Name() == salesforce, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "salesforce.simverse" || hosts[1] != "login.salesforce.simverse" {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}

	// Unauthenticated version discovery returns API versions.
	rec := doJSON(t, tw, http.MethodGet, "/services/data/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /services/data/, got %d", rec.Code)
	}
}

func TestAuthenticationEnforcement(t *testing.T) {
	tw, _ := newTestTwin(t)

	protectedRoutes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/services/data/v61.0/"},
		{http.MethodGet, "/services/data/v61.0/sobjects"},
		{http.MethodGet, "/services/data/v60.0/sobjects/Account/describe"},
		{http.MethodPost, "/services/data/v61.0/sobjects/Account"},
		{http.MethodGet, "/services/data/v61.0/query?q=SELECT+Id+FROM+Account"},
		{http.MethodPost, "/services/data/v61.0/composite"},
		{http.MethodGet, "/services/oauth2/userinfo"},
	}

	for _, rt := range protectedRoutes {
		// 1. Missing Authorization header -> 401 INVALID_SESSION_ID
		rec := doJSON(t, tw, rt.method, rt.path, nil, nil)
		assertInvalidSession(t, rec)

		// 2. Wrong auth scheme (Basic / Token / raw) -> 401 INVALID_SESSION_ID
		basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass"))
		assertInvalidSession(t, doJSON(t, tw, rt.method, rt.path, nil, map[string]string{"Authorization": basic}))
		assertInvalidSession(t, doJSON(t, tw, rt.method, rt.path, nil, map[string]string{"Authorization": "Token " + salesforce.DefaultAccessToken}))
		assertInvalidSession(t, doJSON(t, tw, rt.method, rt.path, nil, map[string]string{"Authorization": salesforce.DefaultAccessToken}))

		// 3. Unknown Bearer token -> 401 INVALID_SESSION_ID
		assertInvalidSession(t, doJSON(t, tw, rt.method, rt.path, nil, bearer("00DInvalid!BogusToken")))
	}

	// 4. Valid built-in default Bearer token -> 200 OK
	rec := doJSON(t, tw, http.MethodGet, "/services/data/v61.0/sobjects", nil, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default Bearer token, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Revoke default token via POST /services/oauth2/revoke -> subsequent calls return 401
	revRec := doForm(t, tw, http.MethodPost, "/services/oauth2/revoke", url.Values{
		"token": {salesforce.DefaultAccessToken},
	}, nil)
	if revRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on revoke, got %d: %s", revRec.Code, revRec.Body.String())
	}
	assertInvalidSession(t, doJSON(t, tw, http.MethodGet, "/services/data/v61.0/sobjects", nil, defaultAuth()))

	// 6. Seed custom Bearer token -> accepted immediately
	if err := tw.Seed(context.Background(), map[string]any{
		"tokens": []map[string]any{
			{
				"id":    "seeded-sf-tok",
				"owner": "svc-crm@acme.simverse",
				"email": "svc-crm@acme.simverse",
				"token": "00DCustom!SeededToken123",
			},
		},
	}); err != nil {
		t.Fatalf("seed custom token: %v", err)
	}

	uiRec := doJSON(t, tw, http.MethodGet, "/services/oauth2/userinfo", nil, bearer("00DCustom!SeededToken123"))
	if uiRec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded custom token, got %d: %s", uiRec.Code, uiRec.Body.String())
	}
	ui := decodeMap(t, uiRec)
	if ui["preferred_username"] != "svc-crm@acme.simverse" {
		t.Fatalf("expected preferred_username svc-crm@acme.simverse, got %v", ui["preferred_username"])
	}
}

func TestOAuth2FlowsAndRevocation(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. client_credentials grant
	rec := doForm(t, tw, http.MethodPost, "/services/oauth2/token", url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {salesforce.DefaultOAuthClientID},
		"client_secret": {salesforce.DefaultOAuthClientSecret},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("client_credentials failed (%d): %s", rec.Code, rec.Body.String())
	}
	tokResp := decodeMap(t, rec)
	accessTok, _ := tokResp["access_token"].(string)
	if accessTok == "" {
		t.Fatalf("expected access_token, got %v", tokResp)
	}
	if tokResp["instance_url"] != "https://salesforce.simverse" {
		t.Fatalf("unexpected instance_url: %v", tokResp["instance_url"])
	}
	if tokResp["token_type"] != "Bearer" {
		t.Fatalf("unexpected token_type: %v", tokResp["token_type"])
	}
	if tokResp["id"] == "" || tokResp["issued_at"] == "" || tokResp["signature"] == "" {
		t.Fatalf("expected id, issued_at, and signature in token response: %v", tokResp)
	}
	// Verify minted token works on REST API and userinfo.
	if r := doJSON(t, tw, http.MethodGet, "/services/oauth2/userinfo", nil, bearer(accessTok)); r.Code != http.StatusOK {
		t.Fatalf("userinfo with minted token failed: %d %s", r.Code, r.Body.String())
	}

	// 2. authorization_code grant (issues refresh_token)
	rec = doForm(t, tw, http.MethodPost, "/services/oauth2/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {salesforce.DefaultOAuthClientID},
		"client_secret": {salesforce.DefaultOAuthClientSecret},
		"code":          {"aPrxSimverseAuthCode123"},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("authorization_code failed (%d): %s", rec.Code, rec.Body.String())
	}
	authCodeResp := decodeMap(t, rec)
	refreshTok, _ := authCodeResp["refresh_token"].(string)
	if refreshTok == "" {
		t.Fatalf("expected refresh_token from authorization_code grant: %v", authCodeResp)
	}

	// Refresh token must NOT be accepted directly as a Bearer access token.
	assertInvalidSession(t, doJSON(t, tw, http.MethodGet, "/services/data/v61.0/sobjects", nil, bearer(refreshTok)))

	// 3. refresh_token grant
	rec = doForm(t, tw, http.MethodPost, "/services/oauth2/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {salesforce.DefaultOAuthClientID},
		"client_secret": {salesforce.DefaultOAuthClientSecret},
		"refresh_token": {refreshTok},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("refresh_token grant failed (%d): %s", rec.Code, rec.Body.String())
	}
	refreshedResp := decodeMap(t, rec)
	refreshedAccess, _ := refreshedResp["access_token"].(string)
	if refreshedAccess == "" || refreshedAccess == accessTok {
		t.Fatalf("expected fresh access_token from refresh_token grant: %v", refreshedResp)
	}
	if r := doJSON(t, tw, http.MethodGet, "/services/data/v61.0/sobjects", nil, bearer(refreshedAccess)); r.Code != http.StatusOK {
		t.Fatalf("API call with refreshed token failed: %d", r.Code)
	}

	// 4. password grant (valid and invalid)
	badPass := doForm(t, tw, http.MethodPost, "/services/oauth2/token", url.Values{
		"grant_type":    {"password"},
		"client_id":     {salesforce.DefaultOAuthClientID},
		"client_secret": {salesforce.DefaultOAuthClientSecret},
		"username":      {salesforce.DefaultUsername},
		"password":      {"wrong-password"},
	}, nil)
	if badPass.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on wrong password, got %d: %s", badPass.Code, badPass.Body.String())
	}

	goodPass := doForm(t, tw, http.MethodPost, "/services/oauth2/token", url.Values{
		"grant_type":    {"password"},
		"client_id":     {salesforce.DefaultOAuthClientID},
		"client_secret": {salesforce.DefaultOAuthClientSecret},
		"username":      {salesforce.DefaultUsername},
		"password":      {salesforce.DefaultPassword},
	}, nil)
	if goodPass.Code != http.StatusOK {
		t.Fatalf("password grant failed (%d): %s", goodPass.Code, goodPass.Body.String())
	}
	passResp := decodeMap(t, goodPass)
	passTok, _ := passResp["access_token"].(string)

	// 5. Revoke minted token -> 401 on subsequent API calls
	rev := doForm(t, tw, http.MethodPost, "/services/oauth2/revoke", url.Values{"token": {passTok}}, nil)
	if rev.Code != http.StatusOK {
		t.Fatalf("revoke failed: %d", rev.Code)
	}
	assertInvalidSession(t, doJSON(t, tw, http.MethodGet, "/services/data/v61.0/sobjects", nil, bearer(passTok)))

	// 6. Invalid client credentials rejected
	badClient := doForm(t, tw, http.MethodPost, "/services/oauth2/token", url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {"wrong-client"},
		"client_secret": {"wrong-secret"},
	}, nil)
	if badClient.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid client, got %d: %s", badClient.Code, badClient.Body.String())
	}
}

func TestSObjectsCRUDExternalIDAndCustomObjects(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. GET /sobjects lists standard objects across any API version (v60.0, v61.0).
	rec := doJSON(t, tw, http.MethodGet, "/services/data/v60.0/sobjects", nil, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /sobjects failed: %d %s", rec.Code, rec.Body.String())
	}
	listResp := decodeMap(t, rec)
	sobjects, _ := listResp["sobjects"].([]any)
	if len(sobjects) < 6 {
		t.Fatalf("expected at least 6 standard sObjects, got %d", len(sobjects))
	}

	// 2. GET /sobjects/Account/describe
	descRec := doJSON(t, tw, http.MethodGet, "/services/data/v61.0/sobjects/Account/describe", nil, defaultAuth())
	if descRec.Code != http.StatusOK {
		t.Fatalf("describe Account failed: %d %s", descRec.Code, descRec.Body.String())
	}
	desc := decodeMap(t, descRec)
	if desc["keyPrefix"] != "001" || desc["name"] != "Account" {
		t.Fatalf("unexpected Account describe: %v", desc)
	}

	// 3. Validation error on missing required field (Account.Name)
	badCreate := doJSON(t, tw, http.MethodPost, "/services/data/v61.0/sobjects/Account", map[string]any{
		"Industry": "Technology",
	}, defaultAuth())
	if badCreate.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing Name, got %d: %s", badCreate.Code, badCreate.Body.String())
	}
	errs := decodeErrors(t, badCreate)
	if len(errs) != 1 || errs[0].ErrorCode != "REQUIRED_FIELD_MISSING" {
		t.Fatalf("expected REQUIRED_FIELD_MISSING, got %+v", errs)
	}

	// 4. Create Account -> 201 with realistic 18-char 001... ID and valid Salesforce checksum
	createRec := doJSON(t, tw, http.MethodPost, "/services/data/v61.0/sobjects/Account", map[string]any{
		"Name":          "Acme Corporation",
		"Industry":      "Technology",
		"AnnualRevenue": 15000000,
		"External_Id__c": "ERP-ACME-001",
	}, defaultAuth())
	if createRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on create Account, got %d: %s", createRec.Code, createRec.Body.String())
	}
	created := decodeMap(t, createRec)
	accID, _ := created["id"].(string)
	if len(accID) != 18 || !strings.HasPrefix(accID, "001") {
		t.Fatalf("expected 18-char ID starting with 001, got %q (len=%d)", accID, len(accID))
	}
	if salesforce.To18CharID(accID[:15]) != accID {
		t.Fatalf("expected valid 18-char Salesforce checksum for %q, got %q", accID, salesforce.To18CharID(accID[:15]))
	}
	if created["success"] != true {
		t.Fatalf("expected success=true, got %v", created["success"])
	}

	// 5. GET Account by 18-char ID and 15-char ID
	getRec := doJSON(t, tw, http.MethodGet, "/services/data/v61.0/sobjects/Account/"+accID, nil, defaultAuth())
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET Account failed: %d %s", getRec.Code, getRec.Body.String())
	}
	acc := decodeMap(t, getRec)
	if acc["Name"] != "Acme Corporation" || acc["Industry"] != "Technology" {
		t.Fatalf("unexpected Account fields: %v", acc)
	}
	get15Rec := doJSON(t, tw, http.MethodGet, "/services/data/v61.0/sobjects/Account/"+accID[:15]+"?fields=Id,Name", nil, defaultAuth())
	if get15Rec.Code != http.StatusOK {
		t.Fatalf("GET Account by 15-char ID failed: %d %s", get15Rec.Code, get15Rec.Body.String())
	}
	acc15 := decodeMap(t, get15Rec)
	if acc15["Name"] != "Acme Corporation" || acc15["Industry"] != nil {
		t.Fatalf("expected filtered fields only, got %v", acc15)
	}

	// 6. PATCH Account -> 204 No Content
	patchRec := doJSON(t, tw, http.MethodPatch, "/services/data/v61.0/sobjects/Account/"+accID, map[string]any{
		"Industry": "Cybersecurity",
	}, defaultAuth())
	if patchRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on PATCH, got %d: %s", patchRec.Code, patchRec.Body.String())
	}
	afterPatch := decodeMap(t, doJSON(t, tw, http.MethodGet, "/services/data/v61.0/sobjects/Account/"+accID, nil, defaultAuth()))
	if afterPatch["Industry"] != "Cybersecurity" {
		t.Fatalf("expected updated Industry Cybersecurity, got %v", afterPatch["Industry"])
	}

	// 7. GET & PATCH Upsert by External ID
	extGet := doJSON(t, tw, http.MethodGet, "/services/data/v61.0/sobjects/Account/External_Id__c/ERP-ACME-001", nil, defaultAuth())
	if extGet.Code != http.StatusOK {
		t.Fatalf("GET by External_Id__c failed: %d %s", extGet.Code, extGet.Body.String())
	}
	if decodeMap(t, extGet)["Id"] != accID {
		t.Fatalf("expected external ID lookup to return %s", accID)
	}

	// Upsert existing -> 204 No Content
	extUpdate := doJSON(t, tw, http.MethodPatch, "/services/data/v61.0/sobjects/Account/External_Id__c/ERP-ACME-001", map[string]any{
		"Phone": "+1-555-0100",
	}, defaultAuth())
	if extUpdate.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on external ID update, got %d: %s", extUpdate.Code, extUpdate.Body.String())
	}
	if decodeMap(t, doJSON(t, tw, http.MethodGet, "/services/data/v61.0/sobjects/Account/"+accID, nil, defaultAuth()))["Phone"] != "+1-555-0100" {
		t.Fatalf("expected Phone updated via external ID upsert")
	}

	// Upsert new -> 201 Created
	extInsert := doJSON(t, tw, http.MethodPatch, "/services/data/v61.0/sobjects/Account/External_Id__c/ERP-GLOBEX-002", map[string]any{
		"Name":     "Globex Corp",
		"Industry": "Manufacturing",
	}, defaultAuth())
	if extInsert.Code != http.StatusCreated {
		t.Fatalf("expected 201 on external ID insert, got %d: %s", extInsert.Code, extInsert.Body.String())
	}
	extInsertResp := decodeMap(t, extInsert)
	if extInsertResp["created"] != true || !strings.HasPrefix(extInsertResp["id"].(string), "001") {
		t.Fatalf("unexpected upsert insert response: %v", extInsertResp)
	}

	// 8. Custom sObject (*__c) create, get, describe, and list visibility
	custCreate := doJSON(t, tw, http.MethodPost, "/services/data/v61.0/sobjects/Deployment_Asset__c", map[string]any{
		"Name":        "FW-PROD-01",
		"Region__c":   "us-east-1",
		"Critical__c": true,
	}, defaultAuth())
	if custCreate.Code != http.StatusCreated {
		t.Fatalf("create custom object failed: %d %s", custCreate.Code, custCreate.Body.String())
	}
	custID := decodeMap(t, custCreate)["id"].(string)
	if len(custID) != 18 || !strings.HasPrefix(custID, "a") {
		t.Fatalf("expected 18-char custom object ID starting with 'a', got %q", custID)
	}
	custDesc := decodeMap(t, doJSON(t, tw, http.MethodGet, "/services/data/v61.0/sobjects/Deployment_Asset__c/describe", nil, defaultAuth()))
	if custDesc["custom"] != true {
		t.Fatalf("expected custom=true in describe: %v", custDesc)
	}

	// 9. Standard sObjects prefixes & derived fields (Contact, Lead, Opportunity, Case, Task)
	contactRes := decodeMap(t, doJSON(t, tw, http.MethodPost, "/services/data/v61.0/sobjects/Contact", map[string]any{
		"FirstName": "Alice", "LastName": "Smith", "AccountId": accID, "Email": "alice@acme.simverse",
	}, defaultAuth()))
	if !strings.HasPrefix(contactRes["id"].(string), "003") {
		t.Fatalf("expected Contact prefix 003, got %v", contactRes["id"])
	}
	contactObj := decodeMap(t, doJSON(t, tw, http.MethodGet, "/services/data/v61.0/sobjects/Contact/"+contactRes["id"].(string), nil, defaultAuth()))
	if contactObj["Name"] != "Alice Smith" {
		t.Fatalf("expected computed Contact Name 'Alice Smith', got %v", contactObj["Name"])
	}

	oppRes := decodeMap(t, doJSON(t, tw, http.MethodPost, "/services/data/v61.0/sobjects/Opportunity", map[string]any{
		"Name": "Enterprise Expansion", "StageName": "Closed Won", "CloseDate": "2026-12-31", "Amount": 250000, "AccountId": accID,
	}, defaultAuth()))
	if !strings.HasPrefix(oppRes["id"].(string), "006") {
		t.Fatalf("expected Opportunity prefix 006, got %v", oppRes["id"])
	}
	oppObj := decodeMap(t, doJSON(t, tw, http.MethodGet, "/services/data/v61.0/sobjects/Opportunity/"+oppRes["id"].(string), nil, defaultAuth()))
	if oppObj["IsClosed"] != true || oppObj["IsWon"] != true {
		t.Fatalf("expected Closed Won Opportunity to set IsClosed=true, IsWon=true: %v", oppObj)
	}

	caseRes := decodeMap(t, doJSON(t, tw, http.MethodPost, "/services/data/v61.0/sobjects/Case", map[string]any{
		"Subject": "VPN tunnel flapping", "Priority": "High",
	}, defaultAuth()))
	if !strings.HasPrefix(caseRes["id"].(string), "500") {
		t.Fatalf("expected Case prefix 500, got %v", caseRes["id"])
	}
	caseObj := decodeMap(t, doJSON(t, tw, http.MethodGet, "/services/data/v61.0/sobjects/Case/"+caseRes["id"].(string), nil, defaultAuth()))
	if caseObj["CaseNumber"] == "" {
		t.Fatalf("expected auto-generated CaseNumber, got %v", caseObj)
	}

	// 10. DELETE Account -> 204, subsequent GET -> 404 NOT_FOUND
	delRec := doJSON(t, tw, http.MethodDelete, "/services/data/v61.0/sobjects/Account/"+accID, nil, defaultAuth())
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on DELETE, got %d", delRec.Code)
	}
	notFoundRec := doJSON(t, tw, http.MethodGet, "/services/data/v61.0/sobjects/Account/"+accID, nil, defaultAuth())
	if notFoundRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after DELETE, got %d", notFoundRec.Code)
	}
	if decodeErrors(t, notFoundRec)[0].ErrorCode != "NOT_FOUND" {
		t.Fatalf("expected NOT_FOUND errorCode")
	}

	// 11. Unsupported non-custom sObject -> 404 NOT_FOUND
	bogus := doJSON(t, tw, http.MethodGet, "/services/data/v61.0/sobjects/BogusObject/describe", nil, defaultAuth())
	if bogus.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown non-custom object, got %d", bogus.Code)
	}
}

func TestSOQLQueryEngine(t *testing.T) {
	tw, _ := newTestTwin(t)

	err := tw.Seed(context.Background(), map[string]any{
		"accounts": []map[string]any{
			{"Id": "001000000000001AAA", "Name": "Acme Security", "Industry": "Technology", "AnnualRevenue": 5000000, "BillingCountry": "US"},
			{"Id": "001000000000002AAA", "Name": "Beta Cloud", "Industry": "Technology", "AnnualRevenue": 12000000, "BillingCountry": "US"},
			{"Id": "001000000000003AAA", "Name": "Gamma Retail", "Industry": "Retail", "AnnualRevenue": 8000000, "BillingCountry": "UK"},
			{"Id": "001000000000004AAA", "Name": "Delta Finance", "Industry": "Finance", "AnnualRevenue": 25000000, "BillingCountry": "US"},
		},
		"contacts": []map[string]any{
			{"FirstName": "Alice", "LastName": "Nguyen", "AccountId": "001000000000001AAA", "Email": "alice@acme.simverse"},
			{"FirstName": "Bob", "LastName": "Martinez", "AccountId": "001000000000002AAA", "Email": "bob@beta.simverse"},
		},
	})
	if err != nil {
		t.Fatalf("seed: %v", err)
	}

	runQuery := func(soql string) map[string]any {
		t.Helper()
		path := "/services/data/v61.0/query?q=" + url.QueryEscape(soql)
		rec := doJSON(t, tw, http.MethodGet, path, nil, defaultAuth())
		if rec.Code != http.StatusOK {
			t.Fatalf("SOQL %q failed (%d): %s", soql, rec.Code, rec.Body.String())
		}
		return decodeMap(t, rec)
	}

	// 1. WHERE with =, AND, ORDER BY DESC, LIMIT
	res := runQuery("SELECT Id, Name, AnnualRevenue FROM Account WHERE Industry = 'Technology' AND BillingCountry = 'US' ORDER BY AnnualRevenue DESC LIMIT 1")
	if res["totalSize"].(float64) != 1 || res["done"] != true {
		t.Fatalf("unexpected query metadata: %v", res)
	}
	recs := res["records"].([]any)
	first := recs[0].(map[string]any)
	if first["Name"] != "Beta Cloud" {
		t.Fatalf("expected Beta Cloud first, got %v", first)
	}
	attrs := first["attributes"].(map[string]any)
	if attrs["type"] != "Account" || !strings.HasPrefix(attrs["url"].(string), "/services/data/v61.0/sobjects/Account/") {
		t.Fatalf("unexpected attributes: %v", attrs)
	}

	// 2. WHERE with LIKE and OR
	res = runQuery("SELECT Name FROM Account WHERE Name LIKE 'Acme%' OR Name LIKE '%Finance' ORDER BY Name ASC")
	recs = res["records"].([]any)
	if len(recs) != 2 || recs[0].(map[string]any)["Name"] != "Acme Security" || recs[1].(map[string]any)["Name"] != "Delta Finance" {
		t.Fatalf("unexpected LIKE/OR result: %v", recs)
	}

	// 3. WHERE with IN and !=
	res = runQuery("SELECT Name FROM Account WHERE Industry IN ('Retail', 'Finance') AND BillingCountry != 'DE' ORDER BY AnnualRevenue ASC")
	recs = res["records"].([]any)
	if len(recs) != 2 || recs[0].(map[string]any)["Name"] != "Gamma Retail" || recs[1].(map[string]any)["Name"] != "Delta Finance" {
		t.Fatalf("unexpected IN/!= result: %v", recs)
	}

	// 4. Parentheses precedence: (Industry = 'Retail' OR Industry = 'Technology') AND AnnualRevenue >= 8000000
	res = runQuery("SELECT Name FROM Account WHERE (Industry = 'Retail' OR Industry = 'Technology') AND AnnualRevenue >= 8000000 ORDER BY Name ASC")
	recs = res["records"].([]any)
	if len(recs) != 2 || recs[0].(map[string]any)["Name"] != "Beta Cloud" || recs[1].(map[string]any)["Name"] != "Gamma Retail" {
		t.Fatalf("unexpected parenthesized WHERE result: %v", recs)
	}

	// 5. COUNT() query
	res = runQuery("SELECT COUNT() FROM Account WHERE BillingCountry = 'US'")
	if res["totalSize"].(float64) != 3 {
		t.Fatalf("expected COUNT()=3, got %v", res)
	}

	// 6. Parent relationship projection (Contact -> Account.Name)
	res = runQuery("SELECT Id, Name, Account.Name FROM Contact WHERE LastName = 'Nguyen'")
	recs = res["records"].([]any)
	if len(recs) != 1 {
		t.Fatalf("expected 1 contact, got %v", recs)
	}
	parentAcc := recs[0].(map[string]any)["Account"].(map[string]any)
	if parentAcc["Name"] != "Acme Security" {
		t.Fatalf("expected Account.Name == 'Acme Security', got %v", parentAcc)
	}

	// 7. Malformed SOQL and invalid sObject return 400 with Salesforce error codes
	badQ := doJSON(t, tw, http.MethodGet, "/services/data/v61.0/query?q="+url.QueryEscape("INVALID QUERY"), nil, defaultAuth())
	if badQ.Code != http.StatusBadRequest || decodeErrors(t, badQ)[0].ErrorCode != "MALFORMED_QUERY" {
		t.Fatalf("expected 400 MALFORMED_QUERY, got %d %s", badQ.Code, badQ.Body.String())
	}

	badObj := doJSON(t, tw, http.MethodGet, "/services/data/v61.0/query?q="+url.QueryEscape("SELECT Id FROM NonExistent"), nil, defaultAuth())
	if badObj.Code != http.StatusBadRequest || decodeErrors(t, badObj)[0].ErrorCode != "INVALID_TYPE" {
		t.Fatalf("expected 400 INVALID_TYPE, got %d %s", badObj.Code, badObj.Body.String())
	}
}

func TestCompositeAPIAndAllOrNoneRollback(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. Composite create Account -> create Contact referencing @{refAccount.id} -> GET Account -> SOQL query
	compPayload := map[string]any{
		"allOrNone": true,
		"compositeRequest": []map[string]any{
			{
				"method":      "POST",
				"url":         "/services/data/v61.0/sobjects/Account",
				"referenceId": "refAccount",
				"body": map[string]any{
					"Name":     "Initech",
					"Industry": "Software",
				},
			},
			{
				"method":      "POST",
				"url":         "/services/data/v61.0/sobjects/Contact",
				"referenceId": "refContact",
				"body": map[string]any{
					"FirstName": "Peter",
					"LastName":  "Gibbons",
					"AccountId": "@{refAccount.id}",
				},
			},
			{
				"method":      "GET",
				"url":         "/services/data/v61.0/sobjects/Contact/@{refContact.id}",
				"referenceId": "getContact",
			},
		},
	}

	rec := doJSON(t, tw, http.MethodPost, "/services/data/v61.0/composite", compPayload, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("composite failed (%d): %s", rec.Code, rec.Body.String())
	}
	resp := decodeMap(t, rec)
	subResps := resp["compositeResponse"].([]any)
	if len(subResps) != 3 {
		t.Fatalf("expected 3 subresponses, got %d", len(subResps))
	}

	accResp := subResps[0].(map[string]any)
	accID := accResp["body"].(map[string]any)["id"].(string)
	if accResp["httpStatusCode"].(float64) != 201 {
		t.Fatalf("expected 201 for refAccount, got %v", accResp)
	}

	getContactResp := subResps[2].(map[string]any)
	if getContactResp["httpStatusCode"].(float64) != 200 {
		t.Fatalf("expected 200 for getContact, got %v", getContactResp)
	}
	contactBody := getContactResp["body"].(map[string]any)
	if contactBody["AccountId"] != accID || contactBody["Name"] != "Peter Gibbons" {
		t.Fatalf("expected substituted AccountId=%s and Name='Peter Gibbons', got %v", accID, contactBody)
	}

	// 2. allOrNone rollback: first subrequest succeeds, second fails (missing required LastName) -> first is rolled back!
	rollbackPayload := map[string]any{
		"allOrNone": true,
		"compositeRequest": []map[string]any{
			{
				"method":      "POST",
				"url":         "/services/data/v61.0/sobjects/Account",
				"referenceId": "willRollback",
				"body":        map[string]any{"Name": "Should Not Persist"},
			},
			{
				"method":      "POST",
				"url":         "/services/data/v61.0/sobjects/Contact",
				"referenceId": "failsValidation",
				"body":        map[string]any{"FirstName": "NoLastName"},
			},
		},
	}
	rbRec := doJSON(t, tw, http.MethodPost, "/services/data/v61.0/composite", rollbackPayload, defaultAuth())
	if rbRec.Code != http.StatusOK {
		t.Fatalf("composite rollback request failed (%d): %s", rbRec.Code, rbRec.Body.String())
	}
	rbSub := decodeMap(t, rbRec)["compositeResponse"].([]any)
	if rbSub[0].(map[string]any)["httpStatusCode"].(float64) != 400 || rbSub[1].(map[string]any)["httpStatusCode"].(float64) != 400 {
		t.Fatalf("expected both subresponses rolled back to 400, got %v", rbSub)
	}
	// Verify "Should Not Persist" was rolled back while "Initech" remains intact.
	qRec := doJSON(t, tw, http.MethodGet, "/services/data/v61.0/query?q="+url.QueryEscape("SELECT Name FROM Account"), nil, defaultAuth())
	qResp := decodeMap(t, qRec)
	if qResp["totalSize"].(float64) != 1 {
		t.Fatalf("expected only 1 Account (Initech) after rollback, got %v", qResp)
	}
}

func TestOutboundWebhooksSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)

	var (
		mu          sync.Mutex
		gotEvent    string
		gotSig      string
		gotBody     []byte
		receivedCh  = make(chan struct{}, 2)
	)
	const hookSecret = "sf-webhook-signing-secret"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotEvent = r.Header.Get("X-Salesforce-Event")
		gotSig = r.Header.Get("X-Salesforce-Signature")
		gotBody = body
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		select {
		case receivedCh <- struct{}{}:
		default:
		}
	}))
	defer srv.Close()

	err := tw.Seed(context.Background(), map[string]any{
		"accounts": []map[string]any{
			{"Name": "Seeded Corp", "Industry": "Finance"},
		},
		"webhooks": []map[string]any{
			{
				"id":     "wh-crm-events",
				"url":    srv.URL,
				"secret": hookSecret,
				"events": []string{"Account.created"},
			},
		},
	})
	if err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	// Trigger Account.created webhook.
	createRec := doJSON(t, tw, http.MethodPost, "/services/data/v61.0/sobjects/Account", map[string]any{
		"Name": "Webhook Triggered LLC",
	}, defaultAuth())
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create account failed: %d", createRec.Code)
	}

	select {
	case <-receivedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for outbound webhook delivery")
	}

	mu.Lock()
	ev := gotEvent
	sig := gotSig
	body := append([]byte(nil), gotBody...)
	mu.Unlock()

	if ev != "Account.created" {
		t.Fatalf("expected X-Salesforce-Event Account.created, got %q", ev)
	}
	expectedSig := saasutil.HMACSHA256Base64(hookSecret, body)
	if sig != expectedSig {
		t.Fatalf("expected signature %q, got %q", expectedSig, sig)
	}

	// Reset clears all seeded and created records and restores built-in defaults.
	if err := tw.Reset(context.Background()); err != nil {
		t.Fatalf("reset failed: %v", err)
	}
	qAfter := decodeMap(t, doJSON(t, tw, http.MethodGet, "/services/data/v61.0/query?q="+url.QueryEscape("SELECT Id FROM Account"), nil, defaultAuth()))
	if qAfter["totalSize"].(float64) != 0 {
		t.Fatalf("expected 0 accounts after Reset(), got %v", qAfter)
	}
}

func TestEdgeCasesCompositeSOQLAndOAuth2(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. OAuth2 client credentials via HTTP Basic Auth + unsupported grant + revoked refresh token.
	basicAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(salesforce.DefaultOAuthClientID+":"+salesforce.DefaultOAuthClientSecret))
	tokRec := doForm(t, tw, http.MethodPost, "/services/oauth2/token", url.Values{
		"grant_type": {"authorization_code"},
		"code":       {"code-basic-1"},
	}, map[string]string{"Authorization": basicAuth})
	if tokRec.Code != http.StatusOK {
		t.Fatalf("OAuth2 Basic Auth failed: %d %s", tokRec.Code, tokRec.Body.String())
	}
	refreshTok := decodeMap(t, tokRec)["refresh_token"].(string)

	// Revoke via GET ?token=... then verify refresh_token grant fails.
	revGet := doJSON(t, tw, http.MethodGet, "/services/oauth2/revoke?token="+url.QueryEscape(refreshTok), nil, nil)
	if revGet.Code != http.StatusOK {
		t.Fatalf("GET revoke failed: %d", revGet.Code)
	}
	revRefresh := doForm(t, tw, http.MethodPost, "/services/oauth2/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshTok},
	}, nil)
	if revRefresh.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on revoked refresh_token, got %d", revRefresh.Code)
	}

	unsup := doForm(t, tw, http.MethodPost, "/services/oauth2/token", url.Values{
		"grant_type": {"magic_grant"},
	}, nil)
	if unsup.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unsupported grant, got %d", unsup.Code)
	}

	// 2. Version discovery, limits, Lead, Task, invalid Id on POST, and 300 Multiple Choices on external ID.
	if r := doJSON(t, tw, http.MethodGet, "/services/data/v62.0/", nil, defaultAuth()); r.Code != http.StatusOK {
		t.Fatalf("expected 200 on /services/data/v62.0/, got %d", r.Code)
	}
	if r := doJSON(t, tw, http.MethodGet, "/services/data/v61.0/limits", nil, defaultAuth()); r.Code != http.StatusOK {
		t.Fatalf("expected 200 on /limits, got %d", r.Code)
	}
	if r := doJSON(t, tw, http.MethodPost, "/services/data/v61.0/sobjects/Account", map[string]any{"Id": "001000000000099AAA", "Name": "Bad"}, defaultAuth()); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when Id provided in POST, got %d", r.Code)
	}

	leadRec := doJSON(t, tw, http.MethodPost, "/services/data/v61.0/sobjects/Lead", map[string]any{
		"FirstName": "Jane", "LastName": "Roe", "Company": "Roe Labs",
	}, defaultAuth())
	if leadRec.Code != http.StatusCreated || !strings.HasPrefix(decodeMap(t, leadRec)["id"].(string), "00Q") {
		t.Fatalf("unexpected Lead create: %d %s", leadRec.Code, leadRec.Body.String())
	}

	taskRec := doJSON(t, tw, http.MethodPost, "/services/data/v61.0/sobjects/Task", map[string]any{
		"Subject": "Follow up", "Status": "Completed",
	}, defaultAuth())
	taskID := decodeMap(t, taskRec)["id"].(string)
	if !strings.HasPrefix(taskID, "00T") {
		t.Fatalf("expected Task 00T prefix, got %q", taskID)
	}
	if decodeMap(t, doJSON(t, tw, http.MethodGet, "/services/data/v61.0/sobjects/Task/"+taskID, nil, defaultAuth()))["IsClosed"] != true {
		t.Fatalf("expected Completed Task to have IsClosed=true")
	}

	// Duplicate external ID -> 300 Multiple Choices.
	_ = doJSON(t, tw, http.MethodPost, "/services/data/v61.0/sobjects/Account", map[string]any{"Name": "Dup A", "External_Id__c": "DUP-1"}, defaultAuth())
	_ = doJSON(t, tw, http.MethodPost, "/services/data/v61.0/sobjects/Account", map[string]any{"Name": "Dup B", "External_Id__c": "DUP-1"}, defaultAuth())
	dupGet := doJSON(t, tw, http.MethodGet, "/services/data/v61.0/sobjects/Account/External_Id__c/DUP-1", nil, defaultAuth())
	if dupGet.Code != http.StatusMultipleChoices {
		t.Fatalf("expected 300 Multiple Choices, got %d %s", dupGet.Code, dupGet.Body.String())
	}

	// 3. Composite array-index substitution @{refQuery.records[0].Id} + partial failure with allOrNone=false.
	comp := doJSON(t, tw, http.MethodPost, "/services/data/v61.0/composite", map[string]any{
		"allOrNone": false,
		"compositeRequest": []map[string]any{
			{
				"method":      "GET",
				"url":         "/services/data/v61.0/query?q=" + url.QueryEscape("SELECT Id, Name FROM Account ORDER BY Name ASC LIMIT 1"),
				"referenceId": "qAcc",
			},
			{
				"method":      "PATCH",
				"url":         "/services/data/v61.0/sobjects/Account/@{qAcc.records[0].Id}",
				"referenceId": "patchFirst",
				"body":        map[string]any{"Industry": "Energy"},
			},
			{
				"method":      "POST",
				"url":         "/services/data/v61.0/sobjects/Account",
				"referenceId": "badSubreq",
				"body":        map[string]any{"Industry": "MissingName"},
			},
			{
				"method":      "GET",
				"url":         "/services/data/v61.0/sobjects/Account/@{qAcc.records[0].Id}",
				"referenceId": "verifyPatched",
			},
		},
	}, defaultAuth())
	if comp.Code != http.StatusOK {
		t.Fatalf("composite failed: %d %s", comp.Code, comp.Body.String())
	}
	subs := decodeMap(t, comp)["compositeResponse"].([]any)
	if subs[1].(map[string]any)["httpStatusCode"].(float64) != 204 {
		t.Fatalf("expected 204 for patchFirst, got %v", subs[1])
	}
	if subs[2].(map[string]any)["httpStatusCode"].(float64) != 400 {
		t.Fatalf("expected 400 for badSubreq, got %v", subs[2])
	}
	if subs[3].(map[string]any)["body"].(map[string]any)["Industry"] != "Energy" {
		t.Fatalf("expected verifyPatched Industry == Energy, got %v", subs[3])
	}

	// Duplicate referenceId rejected with 400.
	dupRef := doJSON(t, tw, http.MethodPost, "/services/data/v61.0/composite", map[string]any{
		"compositeRequest": []map[string]any{
			{"method": "GET", "url": "/services/data/v61.0/sobjects", "referenceId": "same"},
			{"method": "GET", "url": "/services/data/v61.0/sobjects", "referenceId": "same"},
		},
	}, defaultAuth())
	if dupRef.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on duplicate referenceId, got %d", dupRef.Code)
	}

	// 4. SOQL FIELDS(ALL), NOT IN, and OFFSET.
	soqlRes := decodeMap(t, doJSON(t, tw, http.MethodGet,
		"/services/data/v61.0/query?q="+url.QueryEscape("SELECT FIELDS(ALL) FROM Account WHERE Name NOT IN ('Dup A') ORDER BY Name ASC LIMIT 1 OFFSET 0"),
		nil, defaultAuth()))
	recs := soqlRes["records"].([]any)
	if len(recs) != 1 || recs[0].(map[string]any)["Name"] != "Dup B" {
		t.Fatalf("expected Dup B from FIELDS(ALL) + NOT IN, got %v", recs)
	}
}

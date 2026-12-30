package hubspot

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

func newTestTwin(t *testing.T) *Twin {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://"+t.TempDir()+"/hubspot_test.db")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return New("simverse", st)
}

func doReq(t *testing.T, h http.Handler, method, target string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rBody io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			rBody = strings.NewReader(v)
		case []byte:
			rBody = bytes.NewReader(v)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal request body: %v", err)
			}
			rBody = bytes.NewReader(b)
		}
	}
	req := httptest.NewRequest(method, target, rBody)
	if body != nil {
		if _, hasCT := headers["Content-Type"]; !hasCT {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func authHeaders(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON (status %d, body %q): %v", rec.Code, rec.Body.String(), err)
	}
	return out
}

func assertHubSpot401(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	body := decodeMap(t, rec)
	if body["status"] != "error" ||
		body["message"] != "Authentication credentials not found." ||
		body["category"] != "INVALID_AUTHENTICATION" {
		t.Fatalf("unexpected 401 envelope: %#v", body)
	}
}

func TestMetadataAndHealth(t *testing.T) {
	tw := newTestTwin(t)
	if tw.Name() != "hubspot" {
		t.Fatalf("expected Name()=hubspot, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "hubspot.simverse" || hosts[1] != "api.hubapi.simverse" {
		t.Fatalf("unexpected Hostnames(): %#v", hosts)
	}

	rec := doReq(t, tw.Handler(), http.MethodGet, "/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /, got %d", rec.Code)
	}
	body := decodeMap(t, rec)
	if body["service"] != "simverse-hubspot" || body["status"] != "ok" {
		t.Fatalf("unexpected health body: %#v", body)
	}
}

func TestAuthenticationEnforcement(t *testing.T) {
	tw := newTestTwin(t)
	h := tw.Handler()

	// 1. Missing Authorization header -> 401 exact HubSpot JSON.
	rec := doReq(t, h, http.MethodGet, "/crm/v3/objects/contacts", nil, nil)
	assertHubSpot401(t, rec)

	// 2. Wrong schemes -> 401.
	for _, hdr := range []string{
		"Basic dXNlcjpwYXNz",
		"Token " + DefaultPrivateAppToken,
		DefaultPrivateAppToken,
		"Bearer ",
	} {
		rec = doReq(t, h, http.MethodGet, "/crm/v3/objects/contacts", nil, map[string]string{"Authorization": hdr})
		assertHubSpot401(t, rec)
	}

	// 3. Unknown Bearer token -> 401.
	rec = doReq(t, h, http.MethodGet, "/crm/v3/objects/contacts", nil, authHeaders("pat-na1-unknown-token"))
	assertHubSpot401(t, rec)

	// 4. Valid default Private App token -> 200.
	rec = doReq(t, h, http.MethodGet, "/crm/v3/objects/contacts", nil, authHeaders(DefaultPrivateAppToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default PAT, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 5. Seeded custom credential works, and fails after revocation.
	if err := tw.Seed(context.Background(), map[string]any{
		"tokens": []string{"pat-na1-custom-seeded-token"},
	}); err != nil {
		t.Fatalf("seed custom token: %v", err)
	}
	rec = doReq(t, h, http.MethodGet, "/crm/v3/owners", nil, authHeaders("pat-na1-custom-seeded-token"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded token, got %d (%s)", rec.Code, rec.Body.String())
	}

	revoked, err := tw.AuthStore().RevokeByToken(context.Background(), "pat-na1-custom-seeded-token")
	if err != nil || !revoked {
		t.Fatalf("revoke custom token failed: revoked=%v err=%v", revoked, err)
	}
	rec = doReq(t, h, http.MethodGet, "/crm/v3/owners", nil, authHeaders("pat-na1-custom-seeded-token"))
	assertHubSpot401(t, rec)
}

func TestOAuth2Lifecycle(t *testing.T) {
	tw := newTestTwin(t)
	h := tw.Handler()

	// Invalid client credentials -> 401.
	formBad := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {"wrong-client"},
		"client_secret": {"wrong-secret"},
	}.Encode()
	rec := doReq(t, h, http.MethodPost, "/oauth/v1/token", formBad, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad client creds, got %d (%s)", rec.Code, rec.Body.String())
	}

	// authorization_code exchange with default client.
	formAuthCode := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {DefaultOAuthClientSecret},
		"code":          {"sim-auth-code-123"},
		"redirect_uri":  {"https://app.simverse/callback"},
	}.Encode()
	rec = doReq(t, h, http.MethodPost, "/oauth/v1/token", formAuthCode, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on authorization_code exchange, got %d (%s)", rec.Code, rec.Body.String())
	}
	tokResp := decodeMap(t, rec)
	accessTok, _ := tokResp["access_token"].(string)
	refreshTok, _ := tokResp["refresh_token"].(string)
	if accessTok == "" || refreshTok == "" {
		t.Fatalf("expected non-empty access_token and refresh_token: %#v", tokResp)
	}

	// Access token works on protected CRM endpoint; refresh token does NOT.
	rec = doReq(t, h, http.MethodGet, "/crm/v3/objects/contacts", nil, authHeaders(accessTok))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with OAuth access token, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "/crm/v3/objects/contacts", nil, authHeaders(refreshTok))
	assertHubSpot401(t, rec)

	// GET /oauth/v1/access-tokens/{token} returns token metadata.
	rec = doReq(t, h, http.MethodGet, "/oauth/v1/access-tokens/"+accessTok, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on access-tokens inspect, got %d (%s)", rec.Code, rec.Body.String())
	}
	meta := decodeMap(t, rec)
	if meta["token"] != accessTok || meta["token_type"] != "access" || meta["hub_domain"] != "hubspot.simverse" {
		t.Fatalf("unexpected access token metadata: %#v", meta)
	}

	// Unknown access token -> 404.
	rec = doReq(t, h, http.MethodGet, "/oauth/v1/access-tokens/does-not-exist", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown access token, got %d", rec.Code)
	}

	// refresh_token grant mints a fresh access token.
	formRefresh := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {DefaultOAuthClientSecret},
		"refresh_token": {refreshTok},
	}.Encode()
	rec = doReq(t, h, http.MethodPost, "/oauth/v1/token", formRefresh, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on refresh_token exchange, got %d (%s)", rec.Code, rec.Body.String())
	}
	refreshed := decodeMap(t, rec)
	newAccess, _ := refreshed["access_token"].(string)
	if newAccess == "" || newAccess == accessTok {
		t.Fatalf("expected fresh access_token on refresh: %#v", refreshed)
	}

	// DELETE /oauth/v1/refresh-tokens/{token} revokes refresh token.
	rec = doReq(t, h, http.MethodDelete, "/oauth/v1/refresh-tokens/"+refreshTok, nil, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on refresh token delete, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Reusing revoked refresh token fails with 400 invalid_grant.
	rec = doReq(t, h, http.MethodPost, "/oauth/v1/token", formRefresh, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 reusing revoked refresh token, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Deleting already-revoked refresh token returns 404.
	rec = doReq(t, h, http.MethodDelete, "/oauth/v1/refresh-tokens/"+refreshTok, nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting revoked refresh token, got %d", rec.Code)
	}
}

func TestCRMObjectsCRUDAndIDProperty(t *testing.T) {
	tw := newTestTwin(t)
	h := tw.Handler()
	hdr := authHeaders(DefaultPrivateAppToken)

	// Unsupported object type -> 400.
	rec := doReq(t, h, http.MethodGet, "/crm/v3/objects/widgets", nil, hdr)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported object type, got %d", rec.Code)
	}

	// Create company first so we can link a contact inline.
	rec = doReq(t, h, http.MethodPost, "/crm/v3/objects/companies", map[string]any{
		"properties": map[string]any{
			"name":   "Acme Corp",
			"domain": "acme.simverse",
		},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating company, got %d (%s)", rec.Code, rec.Body.String())
	}
	comp := decodeMap(t, rec)
	compID, _ := comp["id"].(string)

	// Create contact with inline association to company.
	rec = doReq(t, h, http.MethodPost, "/crm/v3/objects/contacts", map[string]any{
		"properties": map[string]any{
			"email":          "alice@acme.simverse",
			"firstname":      "Alice",
			"lastname":       "Chen",
			"phone":          "+1-555-0100",
			"lifecyclestage": "lead",
		},
		"associations": []map[string]any{
			{
				"to": map[string]any{"id": compID},
				"types": []map[string]any{
					{"associationCategory": "HUBSPOT_DEFINED", "associationTypeId": 1},
				},
			},
		},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating contact, got %d (%s)", rec.Code, rec.Body.String())
	}
	contact := decodeMap(t, rec)
	contactID, _ := contact["id"].(string)

	// Duplicate contact email -> 409 Conflict.
	rec = doReq(t, h, http.MethodPost, "/crm/v3/objects/contacts", map[string]any{
		"properties": map[string]any{
			"email": "ALICE@acme.simverse",
		},
	}, hdr)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate contact email, got %d (%s)", rec.Code, rec.Body.String())
	}

	// GET contact by ?idProperty=email (case-insensitive) + properties filter + inline associations.
	rec = doReq(t, h, http.MethodGet, "/crm/v3/objects/contacts/ALICE@acme.simverse?idProperty=email&properties=email,firstname&associations=companies", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on idProperty=email lookup, got %d (%s)", rec.Code, rec.Body.String())
	}
	fetched := decodeMap(t, rec)
	if fetched["id"] != contactID {
		t.Fatalf("expected contact ID %s, got %v", contactID, fetched["id"])
	}
	props := fetched["properties"].(map[string]any)
	if props["email"] != "alice@acme.simverse" || props["firstname"] != "Alice" {
		t.Fatalf("unexpected filtered properties: %#v", props)
	}
	if _, hasPhone := props["phone"]; hasPhone {
		t.Fatalf("expected unrequested property 'phone' to be omitted, got %#v", props)
	}
	assocs, ok := fetched["associations"].(map[string]any)
	if !ok || assocs["companies"] == nil {
		t.Fatalf("expected inline companies association on GET, got %#v", fetched)
	}

	// PATCH contact using ?idProperty=email.
	rec = doReq(t, h, http.MethodPatch, "/crm/v3/objects/contacts/alice@acme.simverse?idProperty=email", map[string]any{
		"properties": map[string]any{
			"lifecyclestage": "customer",
		},
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on PATCH, got %d (%s)", rec.Code, rec.Body.String())
	}
	patched := decodeMap(t, rec)
	if patched["properties"].(map[string]any)["lifecyclestage"] != "customer" {
		t.Fatalf("expected updated lifecyclestage=customer, got %#v", patched)
	}

	// Create second contact to test pagination (limit=1, after).
	rec = doReq(t, h, http.MethodPost, "/crm/v3/objects/contacts", map[string]any{
		"properties": map[string]any{"email": "bob@acme.simverse", "firstname": "Bob"},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating bob, got %d", rec.Code)
	}

	rec = doReq(t, h, http.MethodGet, "/crm/v3/objects/contacts?limit=1", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 listing contacts, got %d", rec.Code)
	}
	page1 := decodeMap(t, rec)
	if len(page1["results"].([]any)) != 1 {
		t.Fatalf("expected 1 result on page 1, got %#v", page1)
	}
	nextAfter := page1["paging"].(map[string]any)["next"].(map[string]any)["after"].(string)
	rec = doReq(t, h, http.MethodGet, "/crm/v3/objects/contacts?limit=1&after="+nextAfter, nil, hdr)
	page2 := decodeMap(t, rec)
	if len(page2["results"].([]any)) != 1 || page2["paging"] != nil {
		t.Fatalf("expected 1 result and no further paging on page 2, got %#v", page2)
	}

	// DELETE archives contact -> excluded from normal GET, visible with ?archived=true.
	rec = doReq(t, h, http.MethodDelete, "/crm/v3/objects/contacts/"+contactID, nil, hdr)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 archiving contact, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "/crm/v3/objects/contacts/"+contactID, nil, hdr)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 getting archived contact without archived=true, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "/crm/v3/objects/contacts/"+contactID+"?archived=true", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 getting archived contact with archived=true, got %d", rec.Code)
	}
}

func TestBatchEndpointsAndSearch(t *testing.T) {
	tw := newTestTwin(t)
	h := tw.Handler()
	hdr := authHeaders(DefaultPrivateAppToken)

	// Batch create deals.
	rec := doReq(t, h, http.MethodPost, "/crm/v3/objects/deals/batch/create", map[string]any{
		"inputs": []map[string]any{
			{"properties": map[string]any{"dealname": "Enterprise Security Suite", "amount": "50000", "dealstage": "contractsent", "pipeline": "default", "region": "NA"}},
			{"properties": map[string]any{"dealname": "Starter Expansion", "amount": "12000", "dealstage": "qualifiedtobuy", "pipeline": "default"}},
			{"properties": map[string]any{"dealname": "Global Cloud Renewal", "amount": "95000", "dealstage": "closedwon", "pipeline": "default", "region": "EMEA"}},
		},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on batch/create, got %d (%s)", rec.Code, rec.Body.String())
	}
	batchRes := decodeMap(t, rec)
	created := batchRes["results"].([]any)
	if len(created) != 3 {
		t.Fatalf("expected 3 created deals, got %d", len(created))
	}
	id1 := created[0].(map[string]any)["id"].(string)
	id2 := created[1].(map[string]any)["id"].(string)
	id3 := created[2].(map[string]any)["id"].(string)

	// Batch read (with one missing ID -> 207 Multi-Status).
	rec = doReq(t, h, http.MethodPost, "/crm/v3/objects/deals/batch/read", map[string]any{
		"properties": []string{"dealname", "amount"},
		"inputs":     []map[string]any{{"id": id1}, {"id": id3}, {"id": "999999"}},
	}, hdr)
	if rec.Code != http.StatusMultiStatus {
		t.Fatalf("expected 207 on partial batch/read, got %d (%s)", rec.Code, rec.Body.String())
	}
	readRes := decodeMap(t, rec)
	if len(readRes["results"].([]any)) != 2 || readRes["numErrors"].(float64) != 1 {
		t.Fatalf("unexpected partial batch/read response: %#v", readRes)
	}

	// Batch update.
	rec = doReq(t, h, http.MethodPost, "/crm/v3/objects/deals/batch/update", map[string]any{
		"inputs": []map[string]any{
			{"id": id2, "properties": map[string]any{"amount": "18000", "dealstage": "presentationscheduled"}},
		},
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on batch/update, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Search with filterGroups (GT, LT, EQ, NEQ, CONTAINS_TOKEN, HAS_PROPERTY), query, sorts, pagination.
	rec = doReq(t, h, http.MethodPost, "/crm/v3/objects/deals/search", map[string]any{
		"filterGroups": []map[string]any{
			{
				"filters": []map[string]any{
					{"propertyName": "amount", "operator": "GT", "value": "15000"},
					{"propertyName": "region", "operator": "HAS_PROPERTY"},
					{"propertyName": "dealstage", "operator": "NEQ", "value": "closedlost"},
				},
			},
		},
		"sorts":      []map[string]any{{"propertyName": "amount", "direction": "DESCENDING"}},
		"properties": []string{"dealname", "amount", "region"},
		"limit":      1,
		"after":      "0",
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on search, got %d (%s)", rec.Code, rec.Body.String())
	}
	sr := decodeMap(t, rec)
	if sr["total"].(float64) != 2 {
		t.Fatalf("expected total=2 matching deals, got %#v", sr)
	}
	firstDeal := sr["results"].([]any)[0].(map[string]any)["properties"].(map[string]any)
	if firstDeal["dealname"] != "Global Cloud Renewal" {
		t.Fatalf("expected highest amount deal first (DESC), got %#v", firstDeal)
	}
	if sr["paging"] == nil {
		t.Fatalf("expected paging next cursor on search with limit=1")
	}

	// Search using CONTAINS_TOKEN + LT + query.
	rec = doReq(t, h, http.MethodPost, "/crm/v3/objects/deals/search", map[string]any{
		"filterGroups": []map[string]any{
			{
				"filters": []map[string]any{
					{"propertyName": "dealname", "operator": "CONTAINS_TOKEN", "value": "expansion"},
					{"propertyName": "amount", "operator": "LT", "value": "25000"},
				},
			},
		},
		"query": "starter",
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on CONTAINS_TOKEN search, got %d (%s)", rec.Code, rec.Body.String())
	}
	sr2 := decodeMap(t, rec)
	if sr2["total"].(float64) != 1 {
		t.Fatalf("expected total=1 for CONTAINS_TOKEN+LT+query, got %#v", sr2)
	}

	// Batch archive.
	rec = doReq(t, h, http.MethodPost, "/crm/v3/objects/deals/batch/archive", map[string]any{
		"inputs": []map[string]any{{"id": id1}, {"id": id2}},
	}, hdr)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on batch/archive, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "/crm/v3/objects/deals", nil, hdr)
	rem := decodeMap(t, rec)["results"].([]any)
	if len(rem) != 1 {
		t.Fatalf("expected 1 remaining unarchived deal, got %d", len(rem))
	}
}

func TestAssociationsV4(t *testing.T) {
	tw := newTestTwin(t)
	h := tw.Handler()
	hdr := authHeaders(DefaultPrivateAppToken)

	cRec := doReq(t, h, http.MethodPost, "/crm/v3/objects/contacts", map[string]any{
		"properties": map[string]any{"email": "dev@acme.simverse"},
	}, hdr)
	contactID := decodeMap(t, cRec)["id"].(string)

	coRec := doReq(t, h, http.MethodPost, "/crm/v3/objects/companies", map[string]any{
		"properties": map[string]any{"name": "Acme Inc"},
	}, hdr)
	companyID := decodeMap(t, coRec)["id"].(string)

	// PUT v4 association with label.
	rec := doReq(t, h, http.MethodPut,
		"/crm/v4/objects/contacts/"+contactID+"/associations/companies/"+companyID,
		[]map[string]any{
			{"associationCategory": "USER_DEFINED", "associationTypeId": 10, "label": "Primary Contact"},
		}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT v4 association, got %d (%s)", rec.Code, rec.Body.String())
	}

	// GET associations from contact -> companies.
	rec = doReq(t, h, http.MethodGet, "/crm/v4/objects/contacts/"+contactID+"/associations/companies", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET v4 associations list, got %d (%s)", rec.Code, rec.Body.String())
	}
	list := decodeMap(t, rec)["results"].([]any)
	if len(list) != 1 {
		t.Fatalf("expected 1 associated company, got %#v", list)
	}

	// GET reverse associations from company -> contacts.
	rec = doReq(t, h, http.MethodGet, "/crm/v4/objects/companies/"+companyID+"/associations/contacts", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on reverse GET v4 associations, got %d", rec.Code)
	}
	if len(decodeMap(t, rec)["results"].([]any)) != 1 {
		t.Fatalf("expected reverse association to exist")
	}

	// GET specific pair.
	rec = doReq(t, h, http.MethodGet, "/crm/v4/objects/contacts/"+contactID+"/associations/companies/"+companyID, nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET specific association, got %d", rec.Code)
	}

	// DELETE association -> 204, then GET -> 404.
	rec = doReq(t, h, http.MethodDelete, "/crm/v4/objects/contacts/"+contactID+"/associations/companies/"+companyID, nil, hdr)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on DELETE association, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "/crm/v4/objects/contacts/"+contactID+"/associations/companies/"+companyID, nil, hdr)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after deleting association, got %d", rec.Code)
	}

	// Missing target object -> 404.
	rec = doReq(t, h, http.MethodPut, "/crm/v4/objects/contacts/"+contactID+"/associations/companies/99999", []map[string]any{}, hdr)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 associating missing target, got %d", rec.Code)
	}
}

func TestPipelinesAndOwners(t *testing.T) {
	tw := newTestTwin(t)
	h := tw.Handler()
	hdr := authHeaders(DefaultPrivateAppToken)

	// Built-in default deals pipeline.
	rec := doReq(t, h, http.MethodGet, "/crm/v3/pipelines/deals", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 listing deal pipelines, got %d", rec.Code)
	}
	pipes := decodeMap(t, rec)["results"].([]any)
	if len(pipes) != 1 || pipes[0].(map[string]any)["id"] != "default" {
		t.Fatalf("expected built-in default sales pipeline, got %#v", pipes)
	}

	// Create custom ticket pipeline.
	rec = doReq(t, h, http.MethodPost, "/crm/v3/pipelines/tickets", map[string]any{
		"label":        "Security Incident Triage",
		"displayOrder": 1,
		"stages": []map[string]any{
			{"label": "Detected", "displayOrder": 0, "metadata": map[string]string{"ticketState": "OPEN"}},
			{"label": "Contained", "displayOrder": 1, "metadata": map[string]string{"ticketState": "CLOSED"}},
		},
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating ticket pipeline, got %d (%s)", rec.Code, rec.Body.String())
	}
	newPipe := decodeMap(t, rec)
	pipeID := newPipe["id"].(string)

	rec = doReq(t, h, http.MethodGet, "/crm/v3/pipelines/tickets", nil, hdr)
	if len(decodeMap(t, rec)["results"].([]any)) != 2 {
		t.Fatalf("expected 2 ticket pipelines (default + custom)")
	}

	rec = doReq(t, h, http.MethodPatch, "/crm/v3/pipelines/tickets/"+pipeID, map[string]any{
		"label": "SOC Triage",
	}, hdr)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["label"] != "SOC Triage" {
		t.Fatalf("expected updated pipeline label, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Built-in default owner.
	rec = doReq(t, h, http.MethodGet, "/crm/v3/owners", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 listing owners, got %d", rec.Code)
	}
	owners := decodeMap(t, rec)["results"].([]any)
	if len(owners) != 1 || owners[0].(map[string]any)["id"] != DefaultOwnerID {
		t.Fatalf("expected built-in owner, got %#v", owners)
	}
}

func TestWebhooksV3AndSignatureVerification(t *testing.T) {
	tw := newTestTwin(t)
	h := tw.Handler()
	hdr := authHeaders(DefaultPrivateAppToken)

	type receivedHook struct {
		body      []byte
		sigV3     string
		sigVer    string
		timestamp string
	}
	var (
		mu       sync.Mutex
		received []receivedHook
		doneCh   = make(chan struct{}, 4)
	)
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, receivedHook{
			body:      b,
			sigV3:     r.Header.Get("X-HubSpot-Signature-v3"),
			sigVer:    r.Header.Get("X-HubSpot-Signature-Version"),
			timestamp: r.Header.Get("X-HubSpot-Request-Timestamp"),
		})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		doneCh <- struct{}{}
	}))
	defer collector.Close()

	appSecret := "hubspot-test-app-secret"

	// Configure app webhook settings.
	rec := doReq(t, h, http.MethodPut, "/webhooks/v3/1001/settings", map[string]any{
		"targetUrl": collector.URL,
		"secret":    appSecret,
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 setting webhook settings, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Create two subscriptions: contact.creation and contact.propertyChange (email).
	rec = doReq(t, h, http.MethodPost, "/webhooks/v3/1001/subscriptions", map[string]any{
		"eventType": "contact.creation",
		"active":    true,
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating subscription 1, got %d (%s)", rec.Code, rec.Body.String())
	}
	sub1ID := decodeMap(t, rec)["id"].(string)

	rec = doReq(t, h, http.MethodPost, "/webhooks/v3/1001/subscriptions", map[string]any{
		"eventType":    "contact.propertyChange",
		"propertyName": "lifecyclestage",
		"active":       true,
	}, hdr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating subscription 2, got %d (%s)", rec.Code, rec.Body.String())
	}
	sub2ID := decodeMap(t, rec)["id"].(string)

	// List subscriptions.
	rec = doReq(t, h, http.MethodGet, "/webhooks/v3/1001/subscriptions", nil, hdr)
	if rec.Code != http.StatusOK || len(decodeMap(t, rec)["results"].([]any)) != 2 {
		t.Fatalf("expected 2 subscriptions, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Trigger contact.creation.
	cRec := doReq(t, h, http.MethodPost, "/crm/v3/objects/contacts", map[string]any{
		"properties": map[string]any{"email": "hook@acme.simverse", "lifecyclestage": "lead"},
	}, hdr)
	if cRec.Code != http.StatusCreated {
		t.Fatalf("create contact failed: %d", cRec.Code)
	}
	contactID := decodeMap(t, cRec)["id"].(string)

	// Trigger contact.propertyChange on lifecyclestage.
	pRec := doReq(t, h, http.MethodPatch, "/crm/v3/objects/contacts/"+contactID, map[string]any{
		"properties": map[string]any{"lifecyclestage": "customer"},
	}, hdr)
	if pRec.Code != http.StatusOK {
		t.Fatalf("patch contact failed: %d", pRec.Code)
	}

	// Wait for both asynchronous deliveries.
	for i := 0; i < 2; i++ {
		select {
		case <-doneCh:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for webhook delivery #%d", i+1)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("expected 2 webhook deliveries, got %d", len(received))
	}
	seenTypes := map[string]bool{}
	for _, r := range received {
		if r.sigVer != "v3" || r.timestamp == "" || r.sigV3 == "" {
			t.Fatalf("missing HubSpot v3 signature headers: %#v", r)
		}
		expectedSig := saasutil.HMACSHA256Base64(appSecret, []byte("POST"+collector.URL+string(r.body)+r.timestamp))
		if r.sigV3 != expectedSig {
			t.Fatalf("X-HubSpot-Signature-v3 mismatch: got %q, want %q", r.sigV3, expectedSig)
		}
		var batch []WebhookEvent
		if err := json.Unmarshal(r.body, &batch); err != nil || len(batch) == 0 {
			t.Fatalf("expected JSON array batch payload, got %s (err=%v)", string(r.body), err)
		}
		seenTypes[batch[0].SubscriptionType] = true
	}
	if !seenTypes["contact.creation"] || !seenTypes["contact.propertyChange"] {
		t.Fatalf("expected both contact.creation and contact.propertyChange events, got %#v", seenTypes)
	}

	// PATCH disable sub1 and DELETE sub2.
	rec = doReq(t, h, http.MethodPatch, "/webhooks/v3/1001/subscriptions/"+sub1ID, map[string]any{"active": false}, hdr)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["active"] != false {
		t.Fatalf("expected sub1 active=false, got %d (%s)", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, http.MethodDelete, "/webhooks/v3/1001/subscriptions/"+sub2ID, nil, hdr)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting sub2, got %d", rec.Code)
	}
}

func TestSeedAndReset(t *testing.T) {
	tw := newTestTwin(t)
	h := tw.Handler()

	err := tw.Seed(context.Background(), map[string]any{
		"tokens": []string{"pat-na1-scenario-seed"},
		"contacts": []map[string]any{
			{"id": "501", "email": "ceo@acme.simverse", "firstname": "Jane", "lastname": "Doe"},
		},
		"companies": []map[string]any{
			{"id": "601", "name": "Acme Global", "domain": "acme.simverse"},
		},
		"deals": []map[string]any{
			{"id": "701", "dealname": "Annual Platform License", "amount": "120000", "dealstage": "closedwon"},
		},
		"tickets": []map[string]any{
			{"id": "801", "subject": "SSO configuration help", "hs_ticket_priority": "HIGH"},
		},
		"associations": []map[string]any{
			{"from_type": "contacts", "from_id": "501", "to_type": "companies", "to_id": "601"},
		},
		"owners": []map[string]any{
			{"id": "301", "email": "rep@acme.simverse", "firstName": "Sam", "lastName": "Sales"},
		},
	})
	if err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	hdr := authHeaders("pat-na1-scenario-seed")
	rec := doReq(t, h, http.MethodGet, "/crm/v3/objects/contacts/ceo@acme.simverse?idProperty=email", nil, hdr)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["id"] != "501" {
		t.Fatalf("expected seeded contact 501, got %d (%s)", rec.Code, rec.Body.String())
	}

	rec = doReq(t, h, http.MethodGet, "/crm/v4/objects/contacts/501/associations/companies", nil, hdr)
	if rec.Code != http.StatusOK || len(decodeMap(t, rec)["results"].([]any)) != 1 {
		t.Fatalf("expected seeded association, got %d (%s)", rec.Code, rec.Body.String())
	}

	rec = doReq(t, h, http.MethodGet, "/crm/v3/owners?email=rep@acme.simverse", nil, hdr)
	if rec.Code != http.StatusOK || len(decodeMap(t, rec)["results"].([]any)) != 1 {
		t.Fatalf("expected seeded owner, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Reset clears seeded records and custom tokens while restoring built-in defaults.
	if err := tw.Reset(context.Background()); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	rec = doReq(t, h, http.MethodGet, "/crm/v3/objects/contacts", nil, hdr)
	assertHubSpot401(t, rec)

	rec = doReq(t, h, http.MethodGet, "/crm/v3/objects/contacts", nil, authHeaders(DefaultPrivateAppToken))
	if rec.Code != http.StatusOK || len(decodeMap(t, rec)["results"].([]any)) != 0 {
		t.Fatalf("expected empty contacts after Reset, got %d (%s)", rec.Code, rec.Body.String())
	}
}

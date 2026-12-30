package intercom_test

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
	"github.com/dustinnoe/simverse/internal/twins/saas/intercom"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func newTestTwin(t *testing.T) (*intercom.Twin, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://"+filepath.Join(t.TempDir(), "intercom.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return intercom.New("simverse", st), st
}

func doJSON(t *testing.T, tw *intercom.Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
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

func doForm(t *testing.T, tw *intercom.Twin, method, path string, form url.Values, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, req)
	return rec
}

func bearerHeaders(token string) map[string]string {
	return map[string]string{
		"Authorization":    "Bearer " + token,
		"Intercom-Version": "2.11",
	}
}

func defaultHeaders() map[string]string {
	return bearerHeaders(intercom.DefaultAccessToken)
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode JSON (status %d): %v\nbody: %s", rec.Code, err, rec.Body.String())
	}
	return m
}

func assertIntercomError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantCode string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("expected status %d, got %d: %s", wantStatus, rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	if m["type"] != "error.list" {
		t.Fatalf("expected type=error.list, got %v", m["type"])
	}
	if reqID, _ := m["request_id"].(string); reqID == "" {
		t.Fatalf("expected non-empty request_id, got %v", m)
	}
	errs, ok := m["errors"].([]any)
	if !ok || len(errs) == 0 {
		t.Fatalf("expected non-empty errors array, got %v", m)
	}
	first, _ := errs[0].(map[string]any)
	if wantCode != "" && first["code"] != wantCode {
		t.Fatalf("expected error code %q, got %v (full: %v)", wantCode, first["code"], m)
	}
	if msg, _ := first["message"].(string); msg == "" {
		t.Fatalf("expected non-empty error message, got %v", first)
	}
}

func TestTwinIdentityAndHeaders(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "intercom" {
		t.Fatalf("expected name intercom, got %s", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "intercom.simverse" || hosts[1] != "api.intercom.simverse" {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}

	rec := doJSON(t, tw, http.MethodGet, "/me", nil, map[string]string{
		"Authorization":    "Bearer " + intercom.DefaultAccessToken,
		"Intercom-Version": "2.10",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Intercom-Version"); got != "2.10" {
		t.Fatalf("expected Intercom-Version 2.10 echoed, got %q", got)
	}
	if rec.Header().Get("X-Request-Id") == "" {
		t.Fatalf("expected X-Request-Id header")
	}
}

func TestAuthenticationAndOAuth2(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. Missing Authorization header -> 401 Intercom error.list
	rec := doJSON(t, tw, http.MethodGet, "/me", nil, nil)
	assertIntercomError(t, rec, http.StatusUnauthorized, "unauthorized")

	// 2. Wrong scheme (Basic) -> 401
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(intercom.DefaultAccessToken+":"))
	rec = doJSON(t, tw, http.MethodGet, "/contacts", nil, map[string]string{"Authorization": basic})
	assertIntercomError(t, rec, http.StatusUnauthorized, "unauthorized")

	// 3. Wrong scheme (Token) -> 401
	rec = doJSON(t, tw, http.MethodGet, "/contacts", nil, map[string]string{"Authorization": "Token " + intercom.DefaultAccessToken})
	assertIntercomError(t, rec, http.StatusUnauthorized, "unauthorized")

	// 4. Invalid token -> 401
	rec = doJSON(t, tw, http.MethodGet, "/contacts", nil, bearerHeaders("dG9r_invalid_token"))
	assertIntercomError(t, rec, http.StatusUnauthorized, "unauthorized")

	// 5. Valid default Bearer token -> 200
	rec = doJSON(t, tw, http.MethodGet, "/me", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default token, got %d: %s", rec.Code, rec.Body.String())
	}
	me := decodeMap(t, rec)
	if me["type"] != "admin" || me["id"] != intercom.DefaultAdminID {
		t.Fatalf("unexpected /me response: %v", me)
	}
	app, _ := me["app"].(map[string]any)
	if app["id_code"] != intercom.DefaultWorkspaceID {
		t.Fatalf("unexpected app block in /me: %v", app)
	}

	// 6. OAuth2 invalid client -> 401
	rec = doForm(t, tw, http.MethodPost, "/auth/eagle/token", url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {"wrong"},
		"client_secret": {"wrong"},
	}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad oauth client, got %d: %s", rec.Code, rec.Body.String())
	}

	// 7. OAuth2 authorization_code grant missing code -> 400
	rec = doForm(t, tw, http.MethodPost, "/auth/eagle/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {intercom.DefaultOAuthClientID},
		"client_secret": {intercom.DefaultOAuthClientSecret},
	}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing code, got %d", rec.Code)
	}

	// 8. OAuth2 authorization_code grant -> 200 + usable access_token + refresh_token
	rec = doForm(t, tw, http.MethodPost, "/auth/eagle/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {intercom.DefaultOAuthClientID},
		"client_secret": {intercom.DefaultOAuthClientSecret},
		"code":          {"intercom_auth_code_123"},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /auth/eagle/token, got %d: %s", rec.Code, rec.Body.String())
	}
	tokResp := decodeMap(t, rec)
	accessTok, _ := tokResp["access_token"].(string)
	refreshTok, _ := tokResp["refresh_token"].(string)
	if accessTok == "" || refreshTok == "" || tokResp["token"] != accessTok || tokResp["type"] != "token" {
		t.Fatalf("unexpected oauth token payload: %v", tokResp)
	}

	// Minted OAuth token works against /admins
	rec = doJSON(t, tw, http.MethodGet, "/admins", nil, bearerHeaders(accessTok))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with minted oauth token, got %d: %s", rec.Code, rec.Body.String())
	}

	// 9. OAuth2 refresh_token grant -> mints fresh access token
	rec = doJSON(t, tw, http.MethodPost, "/auth/eagle/token", map[string]any{
		"grant_type":    "refresh_token",
		"refresh_token": refreshTok,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on refresh_token grant, got %d: %s", rec.Code, rec.Body.String())
	}
	refResp := decodeMap(t, rec)
	newAccessTok, _ := refResp["access_token"].(string)
	if newAccessTok == "" || newAccessTok == accessTok {
		t.Fatalf("expected new access token on refresh, got %v", refResp)
	}
	rec = doJSON(t, tw, http.MethodGet, "/me", nil, bearerHeaders(newAccessTok))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with refreshed token, got %d", rec.Code)
	}

	// 10. OAuth2 client_credentials grant via HTTP Basic
	clientBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte(intercom.DefaultOAuthClientID+":"+intercom.DefaultOAuthClientSecret))
	rec = doForm(t, tw, http.MethodPost, "/auth/eagle/token", url.Values{
		"grant_type": {"client_credentials"},
	}, map[string]string{"Authorization": clientBasic})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on client_credentials grant, got %d: %s", rec.Code, rec.Body.String())
	}

	// 11. Revoked token -> 401
	revoked, err := tw.AuthStore().RevokeByToken(context.Background(), accessTok)
	if err != nil || !revoked {
		t.Fatalf("expected revocation to succeed, got revoked=%v err=%v", revoked, err)
	}
	rec = doJSON(t, tw, http.MethodGet, "/me", nil, bearerHeaders(accessTok))
	assertIntercomError(t, rec, http.StatusUnauthorized, "unauthorized")

	// 12. Seeded custom credential works
	if err := tw.Seed(context.Background(), map[string]any{
		"admins": []map[string]any{
			{"id": "500099", "name": "Ops Lead", "email": "ops@acme.simverse"},
		},
		"tokens": []map[string]any{
			{"id": "tok-ops", "owner": "500099", "email": "ops@acme.simverse", "token": "dG9rCustomOpsToken"},
		},
	}); err != nil {
		t.Fatalf("seed custom token: %v", err)
	}
	rec = doJSON(t, tw, http.MethodGet, "/me", nil, bearerHeaders("dG9rCustomOpsToken"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded custom token, got %d: %s", rec.Code, rec.Body.String())
	}
	customMe := decodeMap(t, rec)
	if customMe["id"] != "500099" || customMe["email"] != "ops@acme.simverse" {
		t.Fatalf("expected seeded admin profile, got %v", customMe)
	}
}

func TestContactsCompaniesTagsAndSearch(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultHeaders()

	// Create contacts
	rec := doJSON(t, tw, http.MethodPost, "/contacts", map[string]any{
		"role":        "user",
		"external_id": "ext-alice",
		"email":       "alice@acme.simverse",
		"name":        "Alice Chen",
		"custom_attributes": map[string]any{
			"tier": "enterprise",
			"seat": 42,
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create contact alice: %d %s", rec.Code, rec.Body.String())
	}
	alice := decodeMap(t, rec)
	aliceID := alice["id"].(string)

	// Duplicate external_id -> 409
	rec = doJSON(t, tw, http.MethodPost, "/contacts", map[string]any{
		"role":        "user",
		"external_id": "ext-alice",
		"email":       "other@acme.simverse",
	}, h)
	assertIntercomError(t, rec, http.StatusConflict, "unique_user_constraint")

	// Invalid role -> 422
	rec = doJSON(t, tw, http.MethodPost, "/contacts", map[string]any{
		"role":  "superuser",
		"email": "bad@acme.simverse",
	}, h)
	assertIntercomError(t, rec, http.StatusUnprocessableEntity, "parameter_invalid")

	// Create second contact (lead)
	rec = doJSON(t, tw, http.MethodPost, "/contacts", map[string]any{
		"role":  "lead",
		"email": "bob@globex.simverse",
		"name":  "Bob Rivera",
		"custom_attributes": map[string]any{
			"tier": "starter",
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create contact bob: %d %s", rec.Code, rec.Body.String())
	}
	bob := decodeMap(t, rec)
	bobID := bob["id"].(string)

	// Update contact (merges custom_attributes)
	rec = doJSON(t, tw, http.MethodPut, "/contacts/"+aliceID, map[string]any{
		"name": "Alice C.",
		"custom_attributes": map[string]any{
			"region": "us-east",
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("update contact: %d %s", rec.Code, rec.Body.String())
	}
	updatedAlice := decodeMap(t, rec)
	attrs := updatedAlice["custom_attributes"].(map[string]any)
	if updatedAlice["name"] != "Alice C." || attrs["tier"] != "enterprise" || attrs["region"] != "us-east" {
		t.Fatalf("unexpected updated contact: %v", updatedAlice)
	}

	// Create tags (including idempotency)
	rec = doJSON(t, tw, http.MethodPost, "/tags", map[string]any{"name": "VIP"}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create tag: %d %s", rec.Code, rec.Body.String())
	}
	vipTag := decodeMap(t, rec)
	vipTagID := vipTag["id"].(string)

	rec = doJSON(t, tw, http.MethodPost, "/tags", map[string]any{"name": "VIP"}, h)
	if decodeMap(t, rec)["id"] != vipTagID {
		t.Fatalf("expected idempotent POST /tags by name")
	}

	// Attach tag to Alice
	rec = doJSON(t, tw, http.MethodPost, "/contacts/"+aliceID+"/tags", map[string]any{"id": vipTagID}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("attach tag: %d %s", rec.Code, rec.Body.String())
	}

	// Verify contact tags list
	rec = doJSON(t, tw, http.MethodGet, "/contacts/"+aliceID+"/tags", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("list contact tags: %d %s", rec.Code, rec.Body.String())
	}
	tagData := decodeMap(t, rec)["data"].([]any)
	if len(tagData) != 1 {
		t.Fatalf("expected 1 tag attached, got %v", tagData)
	}

	// Create company + upsert by company_id
	rec = doJSON(t, tw, http.MethodPost, "/companies", map[string]any{
		"company_id":    "acme-001",
		"name":          "Acme Corp",
		"monthly_spend": 5000,
		"plan":          "Enterprise",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create company: %d %s", rec.Code, rec.Body.String())
	}
	acme := decodeMap(t, rec)
	acmeID := acme["id"].(string)

	// POST /companies with same company_id updates existing company
	rec = doJSON(t, tw, http.MethodPost, "/companies", map[string]any{
		"company_id":    "acme-001",
		"monthly_spend": 7500,
		"industry":      "Security",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("upsert company: %d %s", rec.Code, rec.Body.String())
	}
	upserted := decodeMap(t, rec)
	if upserted["id"] != acmeID || upserted["monthly_spend"].(float64) != 7500 || upserted["industry"] != "Security" {
		t.Fatalf("expected upsert in place, got %v", upserted)
	}

	// Lookup company by ?company_id=
	rec = doJSON(t, tw, http.MethodGet, "/companies?company_id=acme-001", nil, h)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["id"] != acmeID {
		t.Fatalf("expected company lookup by company_id, got %d %s", rec.Code, rec.Body.String())
	}

	// Attach company to Alice and verify GET /companies/{id}/contacts
	rec = doJSON(t, tw, http.MethodPost, "/contacts/"+aliceID+"/companies", map[string]any{"id": acmeID}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("attach company: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/companies/"+acmeID+"/contacts", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("list company contacts: %d %s", rec.Code, rec.Body.String())
	}
	compContacts := decodeMap(t, rec)["data"].([]any)
	if len(compContacts) != 1 || compContacts[0].(map[string]any)["id"] != aliceID {
		t.Fatalf("expected Alice in company contacts, got %v", compContacts)
	}

	// Search contacts: =, !=, ~, AND, OR
	rec = doJSON(t, tw, http.MethodPost, "/contacts/search", map[string]any{
		"query": map[string]any{
			"operator": "AND",
			"value": []map[string]any{
				{"field": "email", "operator": "~", "value": "acme.simverse"},
				{"field": "role", "operator": "=", "value": "user"},
				{"field": "custom_attributes.tier", "operator": "!=", "value": "starter"},
			},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("search contacts AND: %d %s", rec.Code, rec.Body.String())
	}
	searchRes := decodeMap(t, rec)
	if int(searchRes["total_count"].(float64)) != 1 {
		t.Fatalf("expected 1 contact from AND search, got %v", searchRes)
	}

	rec = doJSON(t, tw, http.MethodPost, "/contacts/search", map[string]any{
		"query": map[string]any{
			"operator": "OR",
			"value": []map[string]any{
				{"field": "email", "operator": "=", "value": "alice@acme.simverse"},
				{"field": "name", "operator": "~", "value": "Rivera"},
			},
		},
	}, h)
	if rec.Code != http.StatusOK || int(decodeMap(t, rec)["total_count"].(float64)) != 2 {
		t.Fatalf("expected 2 contacts from OR search, got %d %s", rec.Code, rec.Body.String())
	}

	// Invalid search operator -> 400
	rec = doJSON(t, tw, http.MethodPost, "/contacts/search", map[string]any{
		"query": map[string]any{"field": "email", "operator": "BOGUS", "value": "x"},
	}, h)
	assertIntercomError(t, rec, http.StatusBadRequest, "parameter_invalid")

	// Detach tag and delete tag
	rec = doJSON(t, tw, http.MethodDelete, "/contacts/"+aliceID+"/tags/"+vipTagID, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("detach tag: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodDelete, "/tags/"+vipTagID, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete tag: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/tags/"+vipTagID, nil, h)
	assertIntercomError(t, rec, http.StatusNotFound, "not_found")

	// Delete company & contact
	rec = doJSON(t, tw, http.MethodDelete, "/companies/"+acmeID, nil, h)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["deleted"] != true {
		t.Fatalf("delete company failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodDelete, "/contacts/"+bobID, nil, h)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["deleted"] != true {
		t.Fatalf("delete contact failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/contacts/"+bobID, nil, h)
	assertIntercomError(t, rec, http.StatusNotFound, "not_found")
}

func TestConversationsLifecycleAndSearch(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultHeaders()

	// Create contact first
	rec := doJSON(t, tw, http.MethodPost, "/contacts", map[string]any{
		"role":  "user",
		"email": "customer@acme.simverse",
		"name":  "Customer One",
	}, h)
	contactID := decodeMap(t, rec)["id"].(string)

	// Create conversation
	rec = doJSON(t, tw, http.MethodPost, "/conversations", map[string]any{
		"from":    map[string]any{"type": "user", "id": contactID},
		"subject": "SSO login issue",
		"body":    "SAML assertion fails with 403",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create conversation: %d %s", rec.Code, rec.Body.String())
	}
	conv := decodeMap(t, rec)
	convID := conv["id"].(string)
	if conv["state"] != "open" || conv["open"] != true {
		t.Fatalf("expected open conversation, got %v", conv)
	}

	// 1. Admin comment reply
	rec = doJSON(t, tw, http.MethodPost, "/conversations/"+convID+"/reply", map[string]any{
		"message_type": "comment",
		"type":         "admin",
		"body":         "Looking into your SAML IdP logs now.",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("reply comment: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Internal note
	rec = doJSON(t, tw, http.MethodPost, "/conversations/"+convID+"/reply", map[string]any{
		"message_type": "note",
		"type":         "admin",
		"body":         "Checked cert thumbprint mismatch.",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("reply note: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Assign to admin
	rec = doJSON(t, tw, http.MethodPost, "/conversations/"+convID+"/reply", map[string]any{
		"message_type": "assign",
		"type":         "admin",
		"assignee_id":  "500001",
		"body":         "Assigning to Support Lead",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("reply assign: %d %s", rec.Code, rec.Body.String())
	}
	if decodeMap(t, rec)["admin_assignee_id"] != "500001" {
		t.Fatalf("expected admin_assignee_id=500001")
	}

	// 4. Snooze
	snoozeTarget := time.Now().Unix() + 7200
	rec = doJSON(t, tw, http.MethodPost, "/conversations/"+convID+"/reply", map[string]any{
		"message_type":  "snooze",
		"type":          "admin",
		"snoozed_until": snoozeTarget,
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("reply snooze: %d %s", rec.Code, rec.Body.String())
	}
	snoozed := decodeMap(t, rec)
	if snoozed["state"] != "snoozed" || snoozed["open"] != false {
		t.Fatalf("expected snoozed state, got %v", snoozed)
	}

	// 5. Close
	rec = doJSON(t, tw, http.MethodPost, "/conversations/"+convID+"/reply", map[string]any{
		"message_type": "close",
		"type":         "admin",
		"body":         "Resolved cert rotation.",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("reply close: %d %s", rec.Code, rec.Body.String())
	}
	closed := decodeMap(t, rec)
	if closed["state"] != "closed" || closed["open"] != false {
		t.Fatalf("expected closed state, got %v", closed)
	}

	// 6. Reopen via open action
	rec = doJSON(t, tw, http.MethodPost, "/conversations/"+convID+"/reply", map[string]any{
		"message_type": "open",
		"type":         "admin",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("reply open: %d %s", rec.Code, rec.Body.String())
	}
	reopened := decodeMap(t, rec)
	if reopened["state"] != "open" || reopened["open"] != true {
		t.Fatalf("expected reopened state, got %v", reopened)
	}

	// Verify all 6 parts were appended in order
	partsWrapper := reopened["conversation_parts"].(map[string]any)
	parts := partsWrapper["conversation_parts"].([]any)
	if len(parts) != 6 {
		t.Fatalf("expected 6 conversation_parts, got %d: %v", len(parts), parts)
	}
	wantTypes := []string{"comment", "note", "assignment", "snoozed", "close", "open"}
	for i, wt := range wantTypes {
		pt := parts[i].(map[string]any)["part_type"]
		if pt != wt {
			t.Fatalf("part[%d] expected part_type=%s, got %v", i, wt, pt)
		}
	}

	// PUT /conversations/{id}
	rec = doJSON(t, tw, http.MethodPut, "/conversations/"+convID, map[string]any{
		"read":     true,
		"priority": "priority",
		"title":    "Escalated SSO",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("put conversation: %d %s", rec.Code, rec.Body.String())
	}
	updated := decodeMap(t, rec)
	if updated["read"] != true || updated["priority"] != "priority" || updated["title"] != "Escalated SSO" {
		t.Fatalf("unexpected PUT conversation result: %v", updated)
	}

	// POST /conversations/search
	rec = doJSON(t, tw, http.MethodPost, "/conversations/search", map[string]any{
		"query": map[string]any{
			"operator": "AND",
			"value": []map[string]any{
				{"field": "state", "operator": "=", "value": "open"},
				{"field": "source.body", "operator": "~", "value": "SAML"},
				{"field": "admin_assignee_id", "operator": "=", "value": "500001"},
			},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("search conversations: %d %s", rec.Code, rec.Body.String())
	}
	found := decodeMap(t, rec)
	if int(found["total_count"].(float64)) != 1 {
		t.Fatalf("expected 1 conversation from search, got %v", found)
	}

	// Invalid message_type -> 400; nonexistent conversation -> 404
	rec = doJSON(t, tw, http.MethodPost, "/conversations/"+convID+"/reply", map[string]any{
		"message_type": "teleport",
	}, h)
	assertIntercomError(t, rec, http.StatusBadRequest, "parameter_invalid")

	rec = doJSON(t, tw, http.MethodGet, "/conversations/does-not-exist", nil, h)
	assertIntercomError(t, rec, http.StatusNotFound, "not_found")
}

func TestEventsAndTickets(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultHeaders()

	// Create contact
	rec := doJSON(t, tw, http.MethodPost, "/contacts", map[string]any{
		"role":        "user",
		"external_id": "u-100",
		"email":       "dev@acme.simverse",
		"name":        "Dev User",
	}, h)
	contactID := decodeMap(t, rec)["id"].(string)

	// POST /events -> 202 Accepted
	rec = doJSON(t, tw, http.MethodPost, "/events", map[string]any{
		"event_name": "api-key-rotated",
		"created_at": time.Now().Unix(),
		"email":      "dev@acme.simverse",
		"metadata":   map[string]any{"key_id": "k-9"},
	}, h)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for POST /events, got %d: %s", rec.Code, rec.Body.String())
	}

	// Missing event_name -> 400
	rec = doJSON(t, tw, http.MethodPost, "/events", map[string]any{
		"email": "dev@acme.simverse",
	}, h)
	assertIntercomError(t, rec, http.StatusBadRequest, "parameter_not_found")

	// GET /events?type=user&email=...
	rec = doJSON(t, tw, http.MethodGet, "/events?type=user&email=dev@acme.simverse", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("get events: %d %s", rec.Code, rec.Body.String())
	}
	evResp := decodeMap(t, rec)
	events := evResp["events"].([]any)
	if len(events) != 1 || events[0].(map[string]any)["event_name"] != "api-key-rotated" {
		t.Fatalf("unexpected events list: %v", evResp)
	}

	// POST /tickets
	rec = doJSON(t, tw, http.MethodPost, "/tickets", map[string]any{
		"ticket_type_id": "1",
		"contacts":       []map[string]any{{"id": contactID}},
		"ticket_attributes": map[string]any{
			"_default_title_":       "Webhook delivery timeout",
			"_default_description_": "Receiving 504 on eu-west endpoint",
		},
		"is_shared": true,
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create ticket: %d %s", rec.Code, rec.Body.String())
	}
	ticket := decodeMap(t, rec)
	ticketID := ticket["id"].(string)
	if ticket["open"] != true || ticket["ticket_state"].(map[string]any)["category"] != "submitted" {
		t.Fatalf("unexpected new ticket: %v", ticket)
	}

	// PUT /tickets/{id} -> transition to resolved
	rec = doJSON(t, tw, http.MethodPut, "/tickets/"+ticketID, map[string]any{
		"state":             "resolved",
		"admin_assignee_id": "500001",
		"ticket_attributes": map[string]any{
			"resolution": "Increased timeout",
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("update ticket: %d %s", rec.Code, rec.Body.String())
	}
	updatedTicket := decodeMap(t, rec)
	if updatedTicket["open"] != false || updatedTicket["ticket_state"].(map[string]any)["category"] != "resolved" {
		t.Fatalf("expected resolved closed ticket, got %v", updatedTicket)
	}

	// Invalid ticket state -> 422
	rec = doJSON(t, tw, http.MethodPut, "/tickets/"+ticketID, map[string]any{
		"state": "not_a_real_state",
	}, h)
	assertIntercomError(t, rec, http.StatusUnprocessableEntity, "parameter_invalid")

	// GET /tickets & GET /tickets/{id}
	rec = doJSON(t, tw, http.MethodGet, "/tickets", nil, h)
	if rec.Code != http.StatusOK || int(decodeMap(t, rec)["total_count"].(float64)) != 1 {
		t.Fatalf("expected 1 ticket in list, got %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/tickets/missing-id", nil, h)
	assertIntercomError(t, rec, http.StatusNotFound, "not_found")
}

func TestWebhooksSignedWithSHA1(t *testing.T) {
	tw, _ := newTestTwin(t)

	var (
		mu       sync.Mutex
		received []struct {
			Sig   string
			Topic string
			Body  []byte
		}
		done = make(chan struct{}, 4)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, struct {
			Sig   string
			Topic string
			Body  []byte
		}{
			Sig:   r.Header.Get("X-Hub-Signature"),
			Topic: r.Header.Get("X-Intercom-Topic"),
			Body:  body,
		})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		select {
		case done <- struct{}{}:
		default:
		}
	}))
	defer srv.Close()

	secret := "intercom_webhook_secret_42"
	if err := tw.Seed(context.Background(), map[string]any{
		"webhooks": []map[string]any{
			{
				"id":     "wh-test-1",
				"url":    srv.URL,
				"secret": secret,
				"topics": []string{"contact.user.created", "conversation.*"},
				"active": true,
			},
		},
	}); err != nil {
		t.Fatalf("seed webhook: %v", err)
	}

	// Trigger contact.user.created
	rec := doJSON(t, tw, http.MethodPost, "/contacts", map[string]any{
		"role":  "user",
		"email": "hookuser@acme.simverse",
		"name":  "Hook User",
	}, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("create contact: %d %s", rec.Code, rec.Body.String())
	}

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for Intercom webhook delivery")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) == 0 {
		t.Fatalf("expected at least 1 webhook delivery")
	}
	got := received[0]
	wantSig := "sha1=" + saasutil.HMACSHA1Hex(secret, got.Body)
	if got.Sig != wantSig {
		t.Fatalf("X-Hub-Signature mismatch: got %q, want %q", got.Sig, wantSig)
	}
	var payload map[string]any
	if err := json.Unmarshal(got.Body, &payload); err != nil {
		t.Fatalf("invalid webhook JSON: %v", err)
	}
	if payload["type"] != "notification_event" || payload["topic"] != "contact.user.created" {
		t.Fatalf("unexpected webhook payload: %v", payload)
	}
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	seedData := map[string]any{
		"app": map[string]any{
			"id_code": "acme99",
			"name":    "Acme Support",
			"region":  "EU",
		},
		"admins": []map[string]any{
			{"id": "adm-1", "name": "Jane Doe", "email": "jane@acme.simverse"},
		},
		"tags": []map[string]any{
			{"id": "tag-vip", "name": "VIP"},
		},
		"companies": []map[string]any{
			{"id": "comp-1", "company_id": "acme-inc", "name": "Acme Inc", "plan": "Enterprise"},
		},
		"contacts": []map[string]any{
			{
				"id":          "cont-1",
				"role":        "user",
				"external_id": "ext-1",
				"email":       "user1@acme.simverse",
				"name":        "User One",
				"tags":        []string{"tag-vip"},
				"companies":   []string{"comp-1"},
			},
		},
		"conversations": []map[string]any{
			{
				"id":         "conv-1",
				"title":      "Seeded thread",
				"state":      "open",
				"contact_id": "cont-1",
				"body":       "Need invoice copy",
			},
		},
		"events": []map[string]any{
			{"event_name": "signed-up", "email": "user1@acme.simverse"},
		},
		"tickets": []map[string]any{
			{"id": "tkt-1", "title": "Seeded ticket", "state": "in_progress", "contact_ids": []string{"cont-1"}},
		},
	}

	if err := tw.Seed(ctx, seedData); err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	h := defaultHeaders()
	if me := decodeMap(t, doJSON(t, tw, http.MethodGet, "/me", nil, h)); me["app"].(map[string]any)["id_code"] != "acme99" {
		t.Fatalf("expected seeded app id_code=acme99, got %v", me)
	}
	if int(decodeMap(t, doJSON(t, tw, http.MethodGet, "/contacts", nil, h))["total_count"].(float64)) != 1 {
		t.Fatalf("expected 1 seeded contact")
	}
	if int(decodeMap(t, doJSON(t, tw, http.MethodGet, "/companies", nil, h))["total_count"].(float64)) != 1 {
		t.Fatalf("expected 1 seeded company")
	}
	if int(decodeMap(t, doJSON(t, tw, http.MethodGet, "/conversations", nil, h))["total_count"].(float64)) != 1 {
		t.Fatalf("expected 1 seeded conversation")
	}
	if int(decodeMap(t, doJSON(t, tw, http.MethodGet, "/tickets", nil, h))["total_count"].(float64)) != 1 {
		t.Fatalf("expected 1 seeded ticket")
	}

	// Reset clears all seeded state cleanly while preserving built-in defaults
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("reset failed: %v", err)
	}
	if me := decodeMap(t, doJSON(t, tw, http.MethodGet, "/me", nil, h)); me["app"].(map[string]any)["id_code"] != intercom.DefaultWorkspaceID {
		t.Fatalf("expected default workspace restored after reset, got %v", me)
	}
	if int(decodeMap(t, doJSON(t, tw, http.MethodGet, "/contacts", nil, h))["total_count"].(float64)) != 0 {
		t.Fatalf("expected 0 contacts after reset")
	}
	if int(decodeMap(t, doJSON(t, tw, http.MethodGet, "/conversations", nil, h))["total_count"].(float64)) != 0 {
		t.Fatalf("expected 0 conversations after reset")
	}
	if int(decodeMap(t, doJSON(t, tw, http.MethodGet, "/tickets", nil, h))["total_count"].(float64)) != 0 {
		t.Fatalf("expected 0 tickets after reset")
	}
}

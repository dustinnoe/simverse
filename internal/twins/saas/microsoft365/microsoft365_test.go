package microsoft365

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func newTestTwin(t *testing.T) (*Twin, *store.Store) {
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
	return tw, st
}

func doReq(t *testing.T, tw *Twin, method, host, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	var ct string
	switch b := body.(type) {
	case nil:
	case string:
		rdr = strings.NewReader(b)
	case []byte:
		rdr = bytes.NewReader(b)
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatalf("marshal request body: %v", err)
		}
		rdr = bytes.NewReader(raw)
		ct = "application/json"
	}
	req := httptest.NewRequest(method, "https://"+host+path, rdr)
	req.Host = host
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	tw.Handler().ServeHTTP(rr, req)
	return rr
}

func authHeaders(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

func decodeMap(t *testing.T, rr *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode json (status=%d, body=%s): %v", rr.Code, rr.Body.String(), err)
	}
	return m
}

func TestTwinMetadata(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "microsoft365" {
		t.Fatalf("expected name microsoft365, got %q", tw.Name())
	}
	got := tw.Hostnames()
	want := []string{
		"microsoft365.simverse",
		"graph.simverse",
		"graph.microsoft.simverse",
		"login.microsoftonline.simverse",
	}
	if len(got) != len(want) {
		t.Fatalf("hostnames mismatch: got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("hostname[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestAuthenticationEnforcementAndOAuth2(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	assertUnauth := func(name string, rr *httptest.ResponseRecorder) {
		t.Helper()
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s: expected 401, got %d (%s)", name, rr.Code, rr.Body.String())
		}
		m := decodeMap(t, rr)
		errObj, _ := m["error"].(map[string]any)
		if errObj["code"] != "InvalidAuthenticationToken" || errObj["message"] != "Access token is empty or invalid." {
			t.Fatalf("%s: unexpected error envelope: %v", name, m)
		}
	}

	// 1. Missing Authorization header
	assertUnauth("missing auth", doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/users", nil, nil))
	// 2. Wrong scheme (Basic / Token)
	assertUnauth("basic scheme", doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/users", nil, map[string]string{"Authorization": "Basic dXNlcjpwYXNz"}))
	assertUnauth("token scheme", doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/users", nil, map[string]string{"Authorization": "Token " + DefaultBearerToken}))
	// 3. Unknown bearer token
	assertUnauth("unknown token", doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/users", nil, authHeaders("invalid-token-xyz")))
	// 4. Beta prefix also enforces auth
	assertUnauth("beta missing auth", doReq(t, tw, http.MethodGet, "graph.simverse", "/beta/me", nil, nil))

	// 5. Built-in default Bearer token works on v1.0 and beta
	rr := doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/me", nil, authHeaders(DefaultBearerToken))
	if rr.Code != http.StatusOK {
		t.Fatalf("default bearer /v1.0/me: expected 200, got %d (%s)", rr.Code, rr.Body.String())
	}
	me := decodeMap(t, rr)
	if me["userPrincipalName"] != DefaultUserEmail {
		t.Fatalf("unexpected /v1.0/me UPN: %v", me)
	}
	rrBeta := doReq(t, tw, http.MethodGet, "graph.simverse", "/beta/me", nil, authHeaders(DefaultBearerToken))
	if rrBeta.Code != http.StatusOK {
		t.Fatalf("default bearer /beta/me: expected 200, got %d", rrBeta.Code)
	}
	if !strings.Contains(decodeMap(t, rrBeta)["@odata.context"].(string), "/beta/$metadata") {
		t.Fatalf("expected beta odata.context, got %s", rrBeta.Body.String())
	}

	// 6. OIDC discovery on login.microsoftonline.simverse
	rrOIDC := doReq(t, tw, http.MethodGet, "login.microsoftonline.simverse", "/simverse-tenant/v2.0/.well-known/openid-configuration", nil, nil)
	if rrOIDC.Code != http.StatusOK {
		t.Fatalf("oidc discovery: expected 200, got %d (%s)", rrOIDC.Code, rrOIDC.Body.String())
	}
	oidc := decodeMap(t, rrOIDC)
	if oidc["token_endpoint"] != "https://login.microsoftonline.simverse/simverse-tenant/oauth2/v2.0/token" {
		t.Fatalf("unexpected token_endpoint: %v", oidc["token_endpoint"])
	}

	// 7. OAuth2 client_credentials on login.microsoftonline.simverse
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {DefaultClientID},
		"client_secret": {DefaultClientSecret},
		"scope":         {"https://graph.microsoft.com/.default"},
	}
	rrTok := doReq(t, tw, http.MethodPost, "login.microsoftonline.simverse", "/common/oauth2/v2.0/token", form.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rrTok.Code != http.StatusOK {
		t.Fatalf("oauth2 client_credentials: expected 200, got %d (%s)", rrTok.Code, rrTok.Body.String())
	}
	tokResp := decodeMap(t, rrTok)
	accessTok, _ := tokResp["access_token"].(string)
	refreshTok, _ := tokResp["refresh_token"].(string)
	if accessTok == "" || refreshTok == "" || tokResp["token_type"] != "Bearer" {
		t.Fatalf("unexpected token response: %v", tokResp)
	}

	// Use minted access token against Graph API
	rrCheck := doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/me", nil, authHeaders(accessTok))
	if rrCheck.Code != http.StatusOK {
		t.Fatalf("minted token Graph call failed: %d (%s)", rrCheck.Code, rrCheck.Body.String())
	}

	// 8. OAuth2 authorization_code on microsoft365.simverse
	authCodeForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {DefaultClientID},
		"client_secret": {DefaultClientSecret},
		"code":          {"sim-auth-code-123"},
	}
	rrAuthCode := doReq(t, tw, http.MethodPost, "microsoft365.simverse", "/simverse-tenant/oauth2/v2.0/token", authCodeForm.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rrAuthCode.Code != http.StatusOK {
		t.Fatalf("oauth2 authorization_code on microsoft365 host: expected 200, got %d (%s)", rrAuthCode.Code, rrAuthCode.Body.String())
	}

	// Missing code fails with 400
	badAuthCode := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {DefaultClientID},
		"client_secret": {DefaultClientSecret},
	}
	rrBadCode := doReq(t, tw, http.MethodPost, "login.microsoftonline.simverse", "/common/oauth2/v2.0/token", badAuthCode.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rrBadCode.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing authorization code, got %d", rrBadCode.Code)
	}

	// 9. OAuth2 refresh_token exchange
	refForm := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshTok},
	}
	rrRef := doReq(t, tw, http.MethodPost, "login.microsoftonline.simverse", "/common/oauth2/v2.0/token", refForm.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rrRef.Code != http.StatusOK {
		t.Fatalf("oauth2 refresh_token: expected 200, got %d (%s)", rrRef.Code, rrRef.Body.String())
	}
	refAccess, _ := decodeMap(t, rrRef)["access_token"].(string)
	if refAccess == "" {
		t.Fatalf("missing refreshed access_token")
	}

	// 10. Invalid client credentials -> 401
	badClient := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {DefaultClientID},
		"client_secret": {"wrong-secret"},
	}
	rrBadClient := doReq(t, tw, http.MethodPost, "login.microsoftonline.simverse", "/common/oauth2/v2.0/token", badClient.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rrBadClient.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad client_secret, got %d", rrBadClient.Code)
	}

	// 11. Seeded custom token & revocation
	if err := tw.Seed(ctx, map[string]any{
		"tokens": []map[string]any{
			{"id": "tok-custom", "token": "custom-seeded-token", "owner": "user-custom", "email": "custom@simverse.onmicrosoft.com"},
		},
	}); err != nil {
		t.Fatalf("seed custom token: %v", err)
	}
	if rr := doReq(t, tw, http.MethodGet, "graph.simverse", "/v1.0/me", nil, authHeaders("custom-seeded-token")); rr.Code != http.StatusOK {
		t.Fatalf("seeded custom token expected 200, got %d", rr.Code)
	}
	if _, err := tw.auth.RevokeByToken(ctx, "custom-seeded-token"); err != nil {
		t.Fatalf("revoke token: %v", err)
	}
	assertUnauth("revoked token", doReq(t, tw, http.MethodGet, "graph.simverse", "/v1.0/me", nil, authHeaders("custom-seeded-token")))
}

func TestUsersGroupsAndOData(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := authHeaders(DefaultBearerToken)

	// Create Alice and Bob
	rrAlice := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/users", map[string]any{
		"displayName":       "Alice Analyst",
		"userPrincipalName": "alice@simverse.onmicrosoft.com",
		"department":        "Security",
		"jobTitle":          "SOC Lead",
	}, h)
	if rrAlice.Code != http.StatusCreated {
		t.Fatalf("create alice: expected 201, got %d (%s)", rrAlice.Code, rrAlice.Body.String())
	}
	aliceID := decodeMap(t, rrAlice)["id"].(string)

	rrBob := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/users", map[string]any{
		"displayName":       "Bob Builder",
		"userPrincipalName": "bob@simverse.onmicrosoft.com",
		"department":        "Engineering",
	}, h)
	if rrBob.Code != http.StatusCreated {
		t.Fatalf("create bob: expected 201, got %d", rrBob.Code)
	}
	bobID := decodeMap(t, rrBob)["id"].(string)

	// Duplicate UPN -> 400
	rrDup := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/users", map[string]any{
		"displayName":       "Alice Clone",
		"userPrincipalName": "alice@simverse.onmicrosoft.com",
	}, h)
	if rrDup.Code != http.StatusBadRequest {
		t.Fatalf("duplicate UPN: expected 400, got %d", rrDup.Code)
	}

	// Lookup by UPN & PATCH
	rrGet := doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/users/alice@simverse.onmicrosoft.com", nil, h)
	if rrGet.Code != http.StatusOK || decodeMap(t, rrGet)["id"] != aliceID {
		t.Fatalf("get user by UPN failed: %d (%s)", rrGet.Code, rrGet.Body.String())
	}
	rrPatch := doReq(t, tw, http.MethodPatch, "graph.microsoft.simverse", "/v1.0/users/"+aliceID, map[string]any{
		"jobTitle": "Principal SOC Engineer",
	}, h)
	if rrPatch.Code != http.StatusNoContent {
		t.Fatalf("patch user: expected 204, got %d", rrPatch.Code)
	}

	// OData $filter (eq, startswith, contains), $select, $top, $count
	rrFilter := doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/users?"+url.Values{
		"$filter": {"department eq 'Security' and startswith(displayName,'Alice')"},
		"$select": {"id,displayName,jobTitle"},
		"$count":  {"true"},
	}.Encode(), nil, h)
	if rrFilter.Code != http.StatusOK {
		t.Fatalf("odata filter: expected 200, got %d (%s)", rrFilter.Code, rrFilter.Body.String())
	}
	filterBody := decodeMap(t, rrFilter)
	vals := filterBody["value"].([]any)
	if len(vals) != 1 {
		t.Fatalf("expected 1 filtered user, got %d: %v", len(vals), vals)
	}
	u0 := vals[0].(map[string]any)
	if u0["jobTitle"] != "Principal SOC Engineer" {
		t.Fatalf("expected patched jobTitle, got %v", u0)
	}
	if _, hasDept := u0["department"]; hasDept {
		t.Fatalf("$select should have excluded department: %v", u0)
	}
	if filterBody["@odata.count"].(float64) != 1 {
		t.Fatalf("expected @odata.count=1, got %v", filterBody["@odata.count"])
	}

	// $filter contains + $top
	rrTop := doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/users?"+url.Values{
		"$filter": {"contains(userPrincipalName,'simverse.onmicrosoft.com')"},
		"$top":    {"1"},
	}.Encode(), nil, h)
	if len(decodeMap(t, rrTop)["value"].([]any)) != 1 {
		t.Fatalf("expected $top=1 to limit to 1 user")
	}

	// Revoke sign-in sessions for Bob (also revokes Bob's active token)
	_ = tw.auth.Put(context.Background(), saasutil.Credential{
		ID:    "bob-tok",
		Kind:  saasutil.AuthKindBearer,
		Token: "bob-live-token",
		Owner: bobID,
		Email: "bob@simverse.onmicrosoft.com",
	})
	if rr := doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/me", nil, authHeaders("bob-live-token")); rr.Code != http.StatusOK {
		t.Fatalf("bob token should work before revoke, got %d", rr.Code)
	}
	rrRev := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/users/"+bobID+"/revokeSignInSessions", nil, h)
	if rrRev.Code != http.StatusOK {
		t.Fatalf("revokeSignInSessions: expected 200, got %d (%s)", rrRev.Code, rrRev.Body.String())
	}
	if decodeMap(t, rrRev)["value"] != true {
		t.Fatalf("expected {\"value\":true}, got %s", rrRev.Body.String())
	}
	if rr := doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/me", nil, authHeaders("bob-live-token")); rr.Code != http.StatusUnauthorized {
		t.Fatalf("bob token should return 401 after revokeSignInSessions, got %d", rr.Code)
	}

	// Groups & $ref membership
	rrGrp := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/groups", map[string]any{
		"displayName":     "Incident Response",
		"mailNickname":    "ir-team",
		"mailEnabled":     false,
		"securityEnabled": true,
	}, h)
	if rrGrp.Code != http.StatusCreated {
		t.Fatalf("create group: expected 201, got %d", rrGrp.Code)
	}
	groupID := decodeMap(t, rrGrp)["id"].(string)

	// Add Alice and Bob via $ref
	for _, uid := range []string{aliceID, bobID} {
		rrAdd := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/groups/"+groupID+"/members/$ref", map[string]any{
			"@odata.id": "https://graph.microsoft.simverse/v1.0/directoryObjects/" + uid,
		}, h)
		if rrAdd.Code != http.StatusNoContent {
			t.Fatalf("add member %s: expected 204, got %d (%s)", uid, rrAdd.Code, rrAdd.Body.String())
		}
	}

	// List $ref
	rrRefs := doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/groups/"+groupID+"/members/$ref", nil, h)
	if rrRefs.Code != http.StatusOK || len(decodeMap(t, rrRefs)["value"].([]any)) != 2 {
		t.Fatalf("list group members/$ref expected 2, got %d (%s)", rrRefs.Code, rrRefs.Body.String())
	}

	// Delete member via official DELETE /groups/{id}/members/{memberId}/$ref
	rrDelRef := doReq(t, tw, http.MethodDelete, "graph.microsoft.simverse", "/v1.0/groups/"+groupID+"/members/"+bobID+"/$ref", nil, h)
	if rrDelRef.Code != http.StatusNoContent {
		t.Fatalf("delete member $ref: expected 204, got %d", rrDelRef.Code)
	}
	rrRefs2 := doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/groups/"+groupID+"/members/$ref", nil, h)
	if len(decodeMap(t, rrRefs2)["value"].([]any)) != 1 {
		t.Fatalf("expected 1 member after delete, got %s", rrRefs2.Body.String())
	}

	// Delete Alice user -> 204, subsequent GET -> 404
	if rr := doReq(t, tw, http.MethodDelete, "graph.microsoft.simverse", "/v1.0/users/"+aliceID, nil, h); rr.Code != http.StatusNoContent {
		t.Fatalf("delete user: expected 204, got %d", rr.Code)
	}
	if rr := doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/users/"+aliceID, nil, h); rr.Code != http.StatusNotFound {
		t.Fatalf("deleted user GET: expected 404, got %d", rr.Code)
	}
}

func TestOutlookMailAndCalendar(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := authHeaders(DefaultBearerToken)

	// Create recipient user Bob
	rrBob := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/users", map[string]any{
		"displayName":       "Bob",
		"userPrincipalName": "bob@simverse.onmicrosoft.com",
	}, h)
	bobID := decodeMap(t, rrBob)["id"].(string)

	// Create a draft message under /v1.0/me/messages
	rrDraft := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/me/messages", map[string]any{
		"subject": "Quarterly Review",
		"body":    map[string]any{"contentType": "text", "content": "Draft notes"},
	}, h)
	if rrDraft.Code != http.StatusCreated {
		t.Fatalf("create draft: expected 201, got %d", rrDraft.Code)
	}
	draftID := decodeMap(t, rrDraft)["id"].(string)

	// PATCH draft -> mark read
	rrPatch := doReq(t, tw, http.MethodPatch, "graph.microsoft.simverse", "/v1.0/me/messages/"+draftID, map[string]any{
		"isRead":  true,
		"subject": "Quarterly Review Final",
	}, h)
	if rrPatch.Code != http.StatusOK || decodeMap(t, rrPatch)["subject"] != "Quarterly Review Final" {
		t.Fatalf("patch message failed: %d (%s)", rrPatch.Code, rrPatch.Body.String())
	}

	// Move draft to deleteditems
	rrMove := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/me/messages/"+draftID+"/move", map[string]any{
		"destinationId": "deleteditems",
	}, h)
	if rrMove.Code != http.StatusCreated || decodeMap(t, rrMove)["parentFolderId"] != "deleteditems" {
		t.Fatalf("move message failed: %d (%s)", rrMove.Code, rrMove.Body.String())
	}

	// sendMail from /me to bob@simverse.onmicrosoft.com
	rrSend := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/me/sendMail", map[string]any{
		"message": map[string]any{
			"subject": "Phishing Triage",
			"body":    map[string]any{"contentType": "text", "content": "Please inspect alert #42"},
			"toRecipients": []map[string]any{
				{"emailAddress": map[string]any{"address": "bob@simverse.onmicrosoft.com"}},
			},
		},
		"saveToSentItems": true,
	}, h)
	if rrSend.Code != http.StatusAccepted {
		t.Fatalf("sendMail: expected 202, got %d (%s)", rrSend.Code, rrSend.Body.String())
	}

	// Check Bob's inbox via /v1.0/users/{bobId}/mailFolders/inbox/messages
	rrBobInbox := doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/users/"+bobID+"/mailFolders/inbox/messages", nil, h)
	if rrBobInbox.Code != http.StatusOK {
		t.Fatalf("bob inbox: expected 200, got %d", rrBobInbox.Code)
	}
	bobMsgs := decodeMap(t, rrBobInbox)["value"].([]any)
	if len(bobMsgs) != 1 {
		t.Fatalf("expected 1 message in bob inbox, got %d", len(bobMsgs))
	}
	bobMsgID := bobMsgs[0].(map[string]any)["id"].(string)

	// Bob replies to the message
	rrReply := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/users/"+bobID+"/messages/"+bobMsgID+"/reply", map[string]any{
		"comment": "On it, isolating host now.",
	}, h)
	if rrReply.Code != http.StatusAccepted {
		t.Fatalf("reply: expected 202, got %d", rrReply.Code)
	}

	// Verify /me/mailFolders counts reflect inbox reply + sentitems + deleteditems
	rrFolders := doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/me/mailFolders", nil, h)
	if rrFolders.Code != http.StatusOK {
		t.Fatalf("mailFolders: expected 200, got %d", rrFolders.Code)
	}
	folders := decodeMap(t, rrFolders)["value"].([]any)
	counts := map[string]int{}
	for _, f := range folders {
		fm := f.(map[string]any)
		counts[fm["id"].(string)] = int(fm["totalItemCount"].(float64))
	}
	if counts["inbox"] != 1 || counts["sentitems"] != 1 || counts["deleteditems"] != 1 {
		t.Fatalf("unexpected folder counts: %v", counts)
	}

	// Delete message
	if rr := doReq(t, tw, http.MethodDelete, "graph.microsoft.simverse", "/v1.0/me/messages/"+draftID, nil, h); rr.Code != http.StatusNoContent {
		t.Fatalf("delete message: expected 204, got %d", rr.Code)
	}

	// --- Calendar ---
	rrEv := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/me/events", map[string]any{
		"subject": "Incident Standup",
		"start":   map[string]any{"dateTime": "2026-12-30T10:00:00Z", "timeZone": "UTC"},
		"end":     map[string]any{"dateTime": "2026-12-30T11:00:00Z", "timeZone": "UTC"},
		"location": map[string]any{
			"displayName": "War Room A",
		},
		"attendees": []map[string]any{
			{"type": "required", "emailAddress": map[string]any{"address": "bob@simverse.onmicrosoft.com"}},
		},
	}, h)
	if rrEv.Code != http.StatusCreated {
		t.Fatalf("create event: expected 201, got %d (%s)", rrEv.Code, rrEv.Body.String())
	}
	evID := decodeMap(t, rrEv)["id"].(string)

	// CalendarView overlapping & non-overlapping
	rrView := doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/me/calendarView?startDateTime=2026-12-30T09:00:00Z&endDateTime=2026-12-30T12:00:00Z", nil, h)
	if rrView.Code != http.StatusOK || len(decodeMap(t, rrView)["value"].([]any)) != 1 {
		t.Fatalf("calendarView expected 1 event, got %d (%s)", rrView.Code, rrView.Body.String())
	}
	rrBadView := doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/me/calendarView", nil, h)
	if rrBadView.Code != http.StatusBadRequest {
		t.Fatalf("calendarView missing params: expected 400, got %d", rrBadView.Code)
	}

	// findMeetingTimes skips busy 10:00-11:00 slot and suggests 11:00-12:00
	rrFind := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/me/findMeetingTimes", map[string]any{
		"attendees": []map[string]any{
			{"type": "required", "emailAddress": map[string]any{"address": "bob@simverse.onmicrosoft.com"}},
		},
		"timeConstraint": map[string]any{
			"activityDomain": "work",
			"timeSlots": []map[string]any{
				{
					"start": map[string]any{"dateTime": "2026-12-30T10:00:00Z", "timeZone": "UTC"},
					"end":   map[string]any{"dateTime": "2026-12-30T12:00:00Z", "timeZone": "UTC"},
				},
			},
		},
		"meetingDuration": "PT1H",
	}, h)
	if rrFind.Code != http.StatusOK {
		t.Fatalf("findMeetingTimes: expected 200, got %d (%s)", rrFind.Code, rrFind.Body.String())
	}
	sugs := decodeMap(t, rrFind)["meetingTimeSuggestions"].([]any)
	if len(sugs) != 1 {
		t.Fatalf("expected 1 suggestion (11:00-12:00), got %d: %v", len(sugs), sugs)
	}
	slot := sugs[0].(map[string]any)["meetingTimeSlot"].(map[string]any)
	if slot["start"].(map[string]any)["dateTime"] != "2026-12-30T11:00:00Z" {
		t.Fatalf("expected suggestion starting at 11:00Z, got %v", slot)
	}

	// Accept / tentativelyAccept / decline
	if rr := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/me/events/"+evID+"/tentativelyAccept", map[string]any{"comment": "Maybe"}, h); rr.Code != http.StatusAccepted {
		t.Fatalf("tentativelyAccept: expected 202, got %d", rr.Code)
	}
	if rr := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/me/events/"+evID+"/decline", map[string]any{"comment": "Conflict"}, h); rr.Code != http.StatusAccepted {
		t.Fatalf("decline: expected 202, got %d", rr.Code)
	}
	if rr := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/me/events/"+evID+"/accept", map[string]any{"comment": "Confirmed"}, h); rr.Code != http.StatusAccepted {
		t.Fatalf("accept: expected 202, got %d", rr.Code)
	}
	rrEvGet := doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/me/events/"+evID, nil, h)
	evResp := decodeMap(t, rrEvGet)["responseStatus"].(map[string]any)
	if evResp["response"] != "accepted" {
		t.Fatalf("expected responseStatus=accepted, got %v", evResp)
	}

	// PATCH & DELETE event
	if rr := doReq(t, tw, http.MethodPatch, "graph.microsoft.simverse", "/v1.0/me/events/"+evID, map[string]any{"subject": "Updated Standup"}, h); rr.Code != http.StatusOK {
		t.Fatalf("patch event: expected 200, got %d", rr.Code)
	}
	if rr := doReq(t, tw, http.MethodDelete, "graph.microsoft.simverse", "/v1.0/me/events/"+evID, nil, h); rr.Code != http.StatusNoContent {
		t.Fatalf("delete event: expected 204, got %d", rr.Code)
	}
}

func TestOneDriveSharePointTeamsSecurityAndWebhooks(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := authHeaders(DefaultBearerToken)

	// --- OneDrive ---
	uploadHeaders := map[string]string{
		"Authorization": "Bearer " + DefaultBearerToken,
		"Content-Type":  "text/plain",
	}
	rrUp := doReq(t, tw, http.MethodPut, "graph.microsoft.simverse", "/v1.0/me/drive/root:/reports/q4-summary.txt:/content", "Q4 revenue up 18%", uploadHeaders)
	if rrUp.Code != http.StatusCreated {
		t.Fatalf("onedrive upload: expected 201, got %d (%s)", rrUp.Code, rrUp.Body.String())
	}
	itemID := decodeMap(t, rrUp)["id"].(string)

	rrList := doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/me/drive/root/children", nil, h)
	if rrList.Code != http.StatusOK || len(decodeMap(t, rrList)["value"].([]any)) != 1 {
		t.Fatalf("drive/root/children expected 1 item, got %d (%s)", rrList.Code, rrList.Body.String())
	}

	rrDl := doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/me/drive/root:/reports/q4-summary.txt:/content", nil, h)
	if rrDl.Code != http.StatusOK || rrDl.Body.String() != "Q4 revenue up 18%" {
		t.Fatalf("onedrive download mismatch: code=%d body=%q", rrDl.Code, rrDl.Body.String())
	}

	rrLink := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/me/drive/items/"+itemID+"/createLink", map[string]any{
		"type":  "view",
		"scope": "organization",
	}, h)
	if rrLink.Code != http.StatusCreated {
		t.Fatalf("createLink: expected 201, got %d (%s)", rrLink.Code, rrLink.Body.String())
	}
	linkObj := decodeMap(t, rrLink)["link"].(map[string]any)
	if linkObj["type"] != "view" || !strings.Contains(linkObj["webUrl"].(string), "microsoft365.simverse") {
		t.Fatalf("unexpected share link: %v", linkObj)
	}

	if rr := doReq(t, tw, http.MethodDelete, "graph.microsoft.simverse", "/v1.0/me/drive/items/"+itemID, nil, h); rr.Code != http.StatusNoContent {
		t.Fatalf("delete drive item: expected 204, got %d", rr.Code)
	}
	if rr := doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/me/drive/items/"+itemID, nil, h); rr.Code != http.StatusNotFound {
		t.Fatalf("deleted drive item GET: expected 404, got %d", rr.Code)
	}

	// --- SharePoint ---
	rrSite := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/sites", map[string]any{
		"displayName": "Security Ops Portal",
		"name":        "secops",
	}, h)
	if rrSite.Code != http.StatusCreated {
		t.Fatalf("create site: expected 201, got %d", rrSite.Code)
	}
	siteID := decodeMap(t, rrSite)["id"].(string)

	rrSPList := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/sites/"+siteID+"/lists", map[string]any{
		"displayName": "Incident Tracker",
	}, h)
	if rrSPList.Code != http.StatusCreated {
		t.Fatalf("create list: expected 201, got %d", rrSPList.Code)
	}
	listID := decodeMap(t, rrSPList)["id"].(string)

	rrLI := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/sites/"+siteID+"/lists/"+listID+"/items", map[string]any{
		"fields": map[string]any{"Title": "IOC-2026-01", "Status": "Open"},
	}, h)
	if rrLI.Code != http.StatusCreated {
		t.Fatalf("create list item: expected 201, got %d", rrLI.Code)
	}
	liID := decodeMap(t, rrLI)["id"].(string)

	rrLIPatch := doReq(t, tw, http.MethodPatch, "graph.microsoft.simverse", "/v1.0/sites/"+siteID+"/lists/"+listID+"/items/"+liID, map[string]any{
		"fields": map[string]any{"Status": "Closed"},
	}, h)
	if rrLIPatch.Code != http.StatusOK {
		t.Fatalf("patch list item: expected 200, got %d", rrLIPatch.Code)
	}
	if decodeMap(t, rrLIPatch)["fields"].(map[string]any)["Status"] != "Closed" {
		t.Fatalf("expected updated Status=Closed")
	}
	if rr := doReq(t, tw, http.MethodDelete, "graph.microsoft.simverse", "/v1.0/sites/"+siteID+"/lists/"+listID+"/items/"+liID, nil, h); rr.Code != http.StatusNoContent {
		t.Fatalf("delete list item: expected 204, got %d", rr.Code)
	}

	// --- Microsoft Teams ---
	rrTeam := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/teams", map[string]any{
		"displayName": "SOC Response",
		"description": "24x7 security operations",
	}, h)
	if rrTeam.Code != http.StatusCreated {
		t.Fatalf("create team: expected 201, got %d", rrTeam.Code)
	}
	teamID := decodeMap(t, rrTeam)["id"].(string)

	// General channel auto-created; add a new channel
	rrCh := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/teams/"+teamID+"/channels", map[string]any{
		"displayName": "Alerts",
	}, h)
	if rrCh.Code != http.StatusCreated {
		t.Fatalf("create channel: expected 201, got %d", rrCh.Code)
	}
	chID := decodeMap(t, rrCh)["id"].(string)

	rrChList := doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/teams/"+teamID+"/channels", nil, h)
	if len(decodeMap(t, rrChList)["value"].([]any)) != 2 {
		t.Fatalf("expected 2 channels (General + Alerts)")
	}

	rrChMsg := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/teams/"+teamID+"/channels/"+chID+"/messages", map[string]any{
		"body": map[string]any{"content": "Investigating suspicious OAuth consent grant"},
	}, h)
	if rrChMsg.Code != http.StatusCreated {
		t.Fatalf("post channel message: expected 201, got %d", rrChMsg.Code)
	}

	rrChat := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/chats", map[string]any{
		"chatType": "group",
		"topic":    "IR Bridge",
	}, h)
	if rrChat.Code != http.StatusCreated {
		t.Fatalf("create chat: expected 201, got %d", rrChat.Code)
	}
	chatID := decodeMap(t, rrChat)["id"].(string)

	rrChatMsg := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/chats/"+chatID+"/messages", map[string]any{
		"body": map[string]any{"content": "Host quarantined"},
	}, h)
	if rrChatMsg.Code != http.StatusCreated {
		t.Fatalf("post chat message: expected 201, got %d", rrChatMsg.Code)
	}
	rrChatMsgs := doReq(t, tw, http.MethodGet, "graph.microsoft.simverse", "/v1.0/chats/"+chatID+"/messages", nil, h)
	if len(decodeMap(t, rrChatMsgs)["value"].([]any)) != 1 {
		t.Fatalf("expected 1 chat message")
	}

	// --- Subscriptions (Webhooks) + Security Alerts v2 ---
	received := make(chan struct {
		body      []byte
		signature string
		state     string
	}, 2)
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		received <- struct {
			body      []byte
			signature string
			state     string
		}{
			body:      b,
			signature: r.Header.Get("X-Simverse-Signature-256"),
			state:     r.Header.Get("X-Microsoft-Graph-ClientState"),
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer hookSrv.Close()

	clientState := "secret-client-state-99"
	rrSub := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/subscriptions", map[string]any{
		"changeType":         "created,updated",
		"notificationUrl":    hookSrv.URL,
		"resource":           "security/alerts_v2",
		"expirationDateTime": time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339),
		"clientState":        clientState,
	}, h)
	if rrSub.Code != http.StatusCreated {
		t.Fatalf("create subscription: expected 201, got %d (%s)", rrSub.Code, rrSub.Body.String())
	}
	subID := decodeMap(t, rrSub)["id"].(string)

	// Trigger alert creation -> dispatches webhook notification
	rrAlert := doReq(t, tw, http.MethodPost, "graph.microsoft.simverse", "/v1.0/security/alerts_v2", map[string]any{
		"title":       "Impossible travel activity",
		"severity":    "high",
		"category":    "InitialAccess",
		"description": "Sign-in from two distant locations within 5 minutes",
	}, h)
	if rrAlert.Code != http.StatusCreated {
		t.Fatalf("create security alert: expected 201, got %d (%s)", rrAlert.Code, rrAlert.Body.String())
	}
	alertID := decodeMap(t, rrAlert)["id"].(string)

	select {
	case ev := <-received:
		wantSig := "sha256=" + saasutil.HMACSHA256Hex(clientState, ev.body)
		if ev.signature != wantSig {
			t.Fatalf("webhook signature mismatch: got %q, want %q", ev.signature, wantSig)
		}
		if ev.state != clientState {
			t.Fatalf("webhook clientState mismatch: got %q, want %q", ev.state, clientState)
		}
		var notif map[string]any
		if err := json.Unmarshal(ev.body, &notif); err != nil {
			t.Fatalf("decode webhook payload: %v", err)
		}
		arr := notif["value"].([]any)
		if len(arr) != 1 || arr[0].(map[string]any)["changeType"] != "created" {
			t.Fatalf("unexpected notification payload: %s", string(ev.body))
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for Graph subscription webhook delivery")
	}

	// PATCH security alert -> resolve
	rrAlertPatch := doReq(t, tw, http.MethodPatch, "graph.microsoft.simverse", "/v1.0/security/alerts_v2/"+alertID, map[string]any{
		"status":         "resolved",
		"classification": "truePositive",
		"determination":  "compromisedAccount",
		"assignedTo":     "alice@simverse.onmicrosoft.com",
		"comments":       []map[string]any{{"comment": "Revoked sessions and reset MFA"}},
	}, h)
	if rrAlertPatch.Code != http.StatusOK {
		t.Fatalf("patch security alert: expected 200, got %d", rrAlertPatch.Code)
	}
	patchedAlert := decodeMap(t, rrAlertPatch)
	if patchedAlert["status"] != "resolved" || patchedAlert["resolvedDateTime"] == "" {
		t.Fatalf("expected resolved status and resolvedDateTime, got %v", patchedAlert)
	}

	// DELETE subscription
	if rr := doReq(t, tw, http.MethodDelete, "graph.microsoft.simverse", "/v1.0/subscriptions/"+subID, nil, h); rr.Code != http.StatusNoContent {
		t.Fatalf("delete subscription: expected 204, got %d", rr.Code)
	}
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"auth": map[string]any{
			"tokens": []string{"seeded-ms-token"},
		},
		"users": []map[string]any{
			{"id": "u-1", "displayName": "Seeded User", "userPrincipalName": "seeded@simverse.onmicrosoft.com"},
		},
		"drive_items": []map[string]any{
			{"id": "f-1", "path": "handbook.md", "content": "# Handbook", "content_type": "text/markdown"},
		},
		"security_alerts": []map[string]any{
			{"id": "a-1", "title": "Seeded Alert", "severity": "high", "status": "new"},
		},
	})
	if err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	h := authHeaders("seeded-ms-token")
	if rr := doReq(t, tw, http.MethodGet, "graph.simverse", "/v1.0/users/u-1", nil, h); rr.Code != http.StatusOK {
		t.Fatalf("seeded user not found: %d", rr.Code)
	}
	if rr := doReq(t, tw, http.MethodGet, "graph.simverse", "/v1.0/me/drive/root:/handbook.md:/content", nil, h); rr.Code != http.StatusOK || rr.Body.String() != "# Handbook" {
		t.Fatalf("seeded drive item download mismatch: %d %q", rr.Code, rr.Body.String())
	}
	if rr := doReq(t, tw, http.MethodGet, "graph.simverse", "/v1.0/security/alerts_v2/a-1", nil, h); rr.Code != http.StatusOK {
		t.Fatalf("seeded security alert not found: %d", rr.Code)
	}

	// Reset clears all seeded state and seeded credentials (built-in default remains valid)
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("reset failed: %v", err)
	}
	if rr := doReq(t, tw, http.MethodGet, "graph.simverse", "/v1.0/users", nil, h); rr.Code != http.StatusUnauthorized {
		t.Fatalf("seeded token should be invalid after Reset, got %d", rr.Code)
	}
	rrUsers := doReq(t, tw, http.MethodGet, "graph.simverse", "/v1.0/users", nil, authHeaders(DefaultBearerToken))
	if rrUsers.Code != http.StatusOK || len(decodeMap(t, rrUsers)["value"].([]any)) != 0 {
		t.Fatalf("expected 0 users after Reset, got %d (%s)", rrUsers.Code, rrUsers.Body.String())
	}
}

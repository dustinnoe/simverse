package gitlab

import (
	"bytes"
	"context"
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
)

func newTestTwin(t *testing.T) (*Twin, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://:memory:")
	if err != nil {
		t.Fatalf("open memory store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return New("simverse", st), st
}

func doReq(t *testing.T, h http.Handler, method, target string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rBody io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			rBody = strings.NewReader(v)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal request body: %v", err)
			}
			rBody = bytes.NewReader(b)
		}
	}
	req := httptest.NewRequest(method, target, rBody)
	if body != nil && (headers == nil || headers["Content-Type"] == "") {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func patHeaders(tok string) map[string]string {
	return map[string]string{"PRIVATE-TOKEN": tok}
}

func bearerHeaders(tok string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + tok}
}

func decodeBody[T any](t *testing.T, rr *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON response (status=%d, body=%q): %v", rr.Code, rr.Body.String(), err)
	}
	return out
}

func assertUnauthorized(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized, got %d: %s", rr.Code, rr.Body.String())
	}
	var errResp map[string]string
	if err := json.Unmarshal(rr.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("decode 401 body %q: %v", rr.Body.String(), err)
	}
	if errResp["message"] != "401 Unauthorized" {
		t.Fatalf("expected exact GitLab 401 message %q, got %q", "401 Unauthorized", errResp["message"])
	}
}

func TestMetadata(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "gitlab" {
		t.Fatalf("expected name gitlab, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 1 || hosts[0] != "gitlab.simverse" {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}
}

func TestAuthenticationAndOAuth2(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()

	// 1. Missing auth -> 401 with exact GitLab JSON
	assertUnauthorized(t, doReq(t, h, http.MethodGet, "/api/v4/user", nil, nil))
	assertUnauthorized(t, doReq(t, h, http.MethodGet, "/api/v4/projects", nil, nil))

	// 2. Wrong auth schemes -> 401
	assertUnauthorized(t, doReq(t, h, http.MethodGet, "/api/v4/user", nil, map[string]string{
		"Authorization": "Basic cm9vdDpzZWNyZXQ=",
	}))
	assertUnauthorized(t, doReq(t, h, http.MethodGet, "/api/v4/user", nil, map[string]string{
		"Authorization": "Token " + DefaultPAT,
	}))
	assertUnauthorized(t, doReq(t, h, http.MethodGet, "/api/v4/user", nil, map[string]string{
		"Authorization": DefaultPAT,
	}))

	// 3. Invalid token in both valid headers -> 401
	assertUnauthorized(t, doReq(t, h, http.MethodGet, "/api/v4/user", nil, patHeaders("glpat-invalid")))
	assertUnauthorized(t, doReq(t, h, http.MethodGet, "/api/v4/user", nil, bearerHeaders("glpat-invalid")))

	// 4. Valid default PAT via PRIVATE-TOKEN -> 200
	rr := doReq(t, h, http.MethodGet, "/api/v4/user", nil, patHeaders(DefaultPAT))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 with PRIVATE-TOKEN, got %d: %s", rr.Code, rr.Body.String())
	}
	u := decodeBody[User](t, rr)
	if u.Username != DefaultUsername || !u.IsAdmin {
		t.Fatalf("unexpected default user: %+v", u)
	}

	// 5. Valid default PAT via Authorization: Bearer -> 200
	rr = doReq(t, h, http.MethodGet, "/api/v4/user", nil, bearerHeaders(DefaultPAT))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 with Bearer default PAT, got %d: %s", rr.Code, rr.Body.String())
	}

	// 6. OAuth 2.0 invalid client -> 401
	formBad := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {"wrong-secret"},
	}.Encode()
	rr = doReq(t, h, http.MethodPost, "/oauth/token", formBad, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad oauth client, got %d: %s", rr.Code, rr.Body.String())
	}

	// 7. OAuth 2.0 valid client_credentials -> 200 with access_token, refresh_token, created_at
	formOK := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {DefaultOAuthClientSecret},
	}.Encode()
	rr = doReq(t, h, http.MethodPost, "/oauth/token", formOK, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 from /oauth/token, got %d: %s", rr.Code, rr.Body.String())
	}
	tokResp := decodeBody[map[string]any](t, rr)
	accessTok, _ := tokResp["access_token"].(string)
	refreshTok, _ := tokResp["refresh_token"].(string)
	if accessTok == "" || refreshTok == "" || tokResp["token_type"] != "Bearer" {
		t.Fatalf("unexpected oauth token response: %+v", tokResp)
	}
	if _, ok := tokResp["created_at"]; !ok {
		t.Fatalf("expected GitLab created_at field in /oauth/token response: %+v", tokResp)
	}

	// OAuth access token works with Authorization: Bearer
	rr = doReq(t, h, http.MethodGet, "/api/v4/user", nil, bearerHeaders(accessTok))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 with OAuth Bearer token, got %d: %s", rr.Code, rr.Body.String())
	}
	// OAuth access token is rejected in PRIVATE-TOKEN header (GitLab requires PAT for PRIVATE-TOKEN)
	assertUnauthorized(t, doReq(t, h, http.MethodGet, "/api/v4/user", nil, patHeaders(accessTok)))

	// 8. OAuth 2.0 refresh_token grant mints a new access token
	formRefresh := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshTok},
	}.Encode()
	rr = doReq(t, h, http.MethodPost, "/oauth/token", formRefresh, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 from refresh_token grant, got %d: %s", rr.Code, rr.Body.String())
	}
	tokResp2 := decodeBody[map[string]any](t, rr)
	accessTok2, _ := tokResp2["access_token"].(string)
	if accessTok2 == "" || accessTok2 == accessTok {
		t.Fatalf("expected distinct refreshed access token, got %q", accessTok2)
	}

	// 9. OAuth 2.0 authorization_code grant with HTTP Basic Auth
	formAuthCode := url.Values{
		"grant_type": {"authorization_code"},
		"code":       {"authz-code-123"},
	}.Encode()
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(formAuthCode))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(DefaultOAuthClientID, DefaultOAuthClientSecret)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 from authorization_code grant with Basic auth, got %d: %s", rr.Code, rr.Body.String())
	}

	// Missing code in authorization_code grant -> 400
	formNoCode := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {DefaultOAuthClientSecret},
	}.Encode()
	rr = doReq(t, h, http.MethodPost, "/oauth/token", formNoCode, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing authorization code, got %d", rr.Code)
	}

	// 10. POST /oauth/revoke immediately invalidates the access token
	revokeForm := url.Values{
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {DefaultOAuthClientSecret},
		"token":         {accessTok},
	}.Encode()
	rr = doReq(t, h, http.MethodPost, "/oauth/revoke", revokeForm, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 from /oauth/revoke, got %d: %s", rr.Code, rr.Body.String())
	}
	assertUnauthorized(t, doReq(t, h, http.MethodGet, "/api/v4/user", nil, bearerHeaders(accessTok)))
	// Second token remains valid
	rr = doReq(t, h, http.MethodGet, "/api/v4/user", nil, bearerHeaders(accessTok2))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for unrevoked second oauth token, got %d", rr.Code)
	}
}

func TestUsersAndPersonalAccessTokens(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	adminHdr := patHeaders(DefaultPAT)

	// Default PAT self lookup works before any custom PATs are created
	rr := doReq(t, h, http.MethodGet, "/api/v4/personal_access_tokens/self", nil, adminHdr)
	if rr.Code != http.StatusOK {
		t.Fatalf("default PAT /self failed (%d): %s", rr.Code, rr.Body.String())
	}
	defSelf := decodeBody[PersonalAccessToken](t, rr)
	if defSelf.ID != 1 || defSelf.Name != "simverse-default-pat" || defSelf.Token != "" {
		t.Fatalf("unexpected default self PAT: %+v", defSelf)
	}

	// Create user
	rr = doReq(t, h, http.MethodPost, "/api/v4/users", map[string]any{
		"username":     "alice",
		"name":         "Alice Chen",
		"email":        "alice@acme.simverse",
		"organization": "Acme",
	}, adminHdr)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create user failed (%d): %s", rr.Code, rr.Body.String())
	}
	alice := decodeBody[User](t, rr)
	if alice.ID <= 1 || alice.Username != "alice" || alice.State != "active" {
		t.Fatalf("unexpected user: %+v", alice)
	}

	// Duplicate username -> 409 Conflict
	rr = doReq(t, h, http.MethodPost, "/api/v4/users", map[string]any{
		"username": "alice",
		"email":    "alice2@acme.simverse",
	}, adminHdr)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for duplicate username, got %d", rr.Code)
	}

	// Update user
	rr = doReq(t, h, http.MethodPut, fmt.Sprintf("/api/v4/users/%d", alice.ID), map[string]any{
		"name": "Alice C.",
		"bio":  "Staff Security Engineer",
	}, adminHdr)
	if rr.Code != http.StatusOK {
		t.Fatalf("update user failed (%d): %s", rr.Code, rr.Body.String())
	}
	alice = decodeBody[User](t, rr)
	if alice.Name != "Alice C." || alice.Bio != "Staff Security Engineer" {
		t.Fatalf("user update did not persist: %+v", alice)
	}

	// Mint a PAT for Alice
	rr = doReq(t, h, http.MethodPost, "/api/v4/personal_access_tokens", map[string]any{
		"name":    "alice-ci-pat",
		"user_id": alice.ID,
		"scopes":  []string{"api", "read_repository"},
	}, adminHdr)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create PAT failed (%d): %s", rr.Code, rr.Body.String())
	}
	alicePAT := decodeBody[PersonalAccessToken](t, rr)
	if !strings.HasPrefix(alicePAT.Token, "glpat-") || alicePAT.UserID != alice.ID || !alicePAT.Active {
		t.Fatalf("unexpected created PAT: %+v", alicePAT)
	}

	// Authenticate as Alice using her new PAT -> GET /api/v4/user & /personal_access_tokens/self
	rr = doReq(t, h, http.MethodGet, "/api/v4/user", nil, patHeaders(alicePAT.Token))
	if rr.Code != http.StatusOK {
		t.Fatalf("alice auth failed (%d): %s", rr.Code, rr.Body.String())
	}
	me := decodeBody[User](t, rr)
	if me.ID != alice.ID || me.Username != "alice" {
		t.Fatalf("expected alice user, got %+v", me)
	}

	rr = doReq(t, h, http.MethodGet, "/api/v4/personal_access_tokens/self", nil, bearerHeaders(alicePAT.Token))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /personal_access_tokens/self failed (%d): %s", rr.Code, rr.Body.String())
	}
	selfPAT := decodeBody[PersonalAccessToken](t, rr)
	if selfPAT.ID != alicePAT.ID || selfPAT.Name != "alice-ci-pat" || selfPAT.Token != "" {
		t.Fatalf("unexpected self PAT view (token must be omitted): %+v", selfPAT)
	}

	// Block Alice -> state becomes blocked and her PAT is immediately rejected
	rr = doReq(t, h, http.MethodPost, fmt.Sprintf("/api/v4/users/%d/block", alice.ID), nil, adminHdr)
	if rr.Code != http.StatusCreated {
		t.Fatalf("block user failed (%d): %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, fmt.Sprintf("/api/v4/users/%d", alice.ID), nil, adminHdr)
	if decodeBody[User](t, rr).State != "blocked" {
		t.Fatalf("expected user state blocked")
	}
	assertUnauthorized(t, doReq(t, h, http.MethodGet, "/api/v4/user", nil, patHeaders(alicePAT.Token)))

	// Filter blocked users
	rr = doReq(t, h, http.MethodGet, "/api/v4/users?blocked=true", nil, adminHdr)
	blockedUsers := decodeBody[[]User](t, rr)
	if len(blockedUsers) != 1 || blockedUsers[0].ID != alice.ID {
		t.Fatalf("expected 1 blocked user (alice), got %+v", blockedUsers)
	}

	// Unblock Alice -> state active and PAT works again
	rr = doReq(t, h, http.MethodPost, fmt.Sprintf("/api/v4/users/%d/unblock", alice.ID), nil, adminHdr)
	if rr.Code != http.StatusCreated {
		t.Fatalf("unblock user failed (%d): %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, "/api/v4/user", nil, patHeaders(alicePAT.Token))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected alice PAT to work after unblock, got %d", rr.Code)
	}

	// Revoke Alice's PAT via DELETE /api/v4/personal_access_tokens/{id} -> immediately fails in AuthStore
	rr = doReq(t, h, http.MethodDelete, fmt.Sprintf("/api/v4/personal_access_tokens/%d", alicePAT.ID), nil, adminHdr)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("revoke PAT failed (%d): %s", rr.Code, rr.Body.String())
	}
	assertUnauthorized(t, doReq(t, h, http.MethodGet, "/api/v4/user", nil, patHeaders(alicePAT.Token)))
	assertUnauthorized(t, doReq(t, h, http.MethodGet, "/api/v4/user", nil, bearerHeaders(alicePAT.Token)))

	// List PATs filtered by revoked=true
	rr = doReq(t, h, http.MethodGet, "/api/v4/personal_access_tokens?revoked=true", nil, adminHdr)
	revokedList := decodeBody[[]PersonalAccessToken](t, rr)
	if len(revokedList) != 1 || revokedList[0].ID != alicePAT.ID || !revokedList[0].Revoked || revokedList[0].Active {
		t.Fatalf("expected revoked alice PAT in list, got %+v", revokedList)
	}

	// Delete user -> 204, subsequent GET -> 404
	rr = doReq(t, h, http.MethodDelete, fmt.Sprintf("/api/v4/users/%d", alice.ID), nil, adminHdr)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("delete user failed (%d)", rr.Code)
	}
	rr = doReq(t, h, http.MethodGet, fmt.Sprintf("/api/v4/users/%d", alice.ID), nil, adminHdr)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for deleted user, got %d", rr.Code)
	}
}

func TestProjectsIssuesMergeRequestsAndEncodedPaths(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	hdr := patHeaders(DefaultPAT)

	// Create project under custom group namespace
	rr := doReq(t, h, http.MethodPost, "/api/v4/projects", map[string]any{
		"name":        "Payments API",
		"path":        "payments-api",
		"namespace":   "acme",
		"description": "Core billing service",
		"visibility":  "private",
		"topics":      []string{"go", "payments"},
	}, hdr)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create project failed (%d): %s", rr.Code, rr.Body.String())
	}
	proj := decodeBody[Project](t, rr)
	if proj.ID != 1 || proj.PathWithNamespace != "acme/payments-api" {
		t.Fatalf("unexpected project: %+v", proj)
	}

	// Duplicate path -> 400
	rr = doReq(t, h, http.MethodPost, "/api/v4/projects", map[string]any{
		"name":      "Payments API Dup",
		"path":      "payments-api",
		"namespace": "acme",
	}, hdr)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for duplicate project path, got %d", rr.Code)
	}

	// Access project by BOTH numeric ID and URL-encoded namespace%2Fproject
	encodedPath := "acme%2Fpayments-api"
	rr = doReq(t, h, http.MethodGet, "/api/v4/projects/"+encodedPath, nil, hdr)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET project by URL-encoded path failed (%d): %s", rr.Code, rr.Body.String())
	}
	gotByPath := decodeBody[Project](t, rr)
	if gotByPath.ID != proj.ID {
		t.Fatalf("ID mismatch: %d vs %d", gotByPath.ID, proj.ID)
	}

	// Update project via encoded path
	rr = doReq(t, h, http.MethodPut, "/api/v4/projects/"+encodedPath, map[string]any{
		"description": "Updated billing service",
		"visibility":  "internal",
	}, hdr)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT project failed (%d): %s", rr.Code, rr.Body.String())
	}
	if decodeBody[Project](t, rr).Visibility != "internal" {
		t.Fatalf("expected visibility internal")
	}

	// Filter projects by search & topic
	rr = doReq(t, h, http.MethodGet, "/api/v4/projects?search=billing&topic=payments", nil, hdr)
	if rr.Code != http.StatusOK || rr.Header().Get("X-Total") != "1" {
		t.Fatalf("expected 1 matching project with X-Total=1, got code=%d X-Total=%q", rr.Code, rr.Header().Get("X-Total"))
	}

	// --- Issues & Notes (using URL-encoded namespace%2Fproject) ---
	rr = doReq(t, h, http.MethodPost, "/api/v4/projects/"+encodedPath+"/issues", map[string]any{
		"title":       "Rotate exposed CI token",
		"description": "Detected in runner logs",
		"labels":      "security,urgent",
	}, hdr)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create issue failed (%d): %s", rr.Code, rr.Body.String())
	}
	iss := decodeBody[Issue](t, rr)
	if iss.IID != 1 || iss.State != "opened" || len(iss.Labels) != 2 {
		t.Fatalf("unexpected issue: %+v", iss)
	}

	// Missing title -> 400
	rr = doReq(t, h, http.MethodPost, "/api/v4/projects/1/issues", map[string]any{"description": "no title"}, hdr)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing issue title, got %d", rr.Code)
	}

	// Update issue: add label & close
	rr = doReq(t, h, http.MethodPut, "/api/v4/projects/"+encodedPath+"/issues/1", map[string]any{
		"add_labels":  "triaged",
		"state_event": "close",
	}, hdr)
	if rr.Code != http.StatusOK {
		t.Fatalf("update issue failed (%d): %s", rr.Code, rr.Body.String())
	}
	iss = decodeBody[Issue](t, rr)
	if iss.State != "closed" || iss.ClosedAt == nil || len(iss.Labels) != 3 {
		t.Fatalf("unexpected updated issue: %+v", iss)
	}

	// Filter issues by state & labels
	rr = doReq(t, h, http.MethodGet, "/api/v4/projects/1/issues?state=closed&labels=security,triaged", nil, hdr)
	if len(decodeBody[[]Issue](t, rr)) != 1 {
		t.Fatalf("expected 1 closed security+triaged issue")
	}

	// Issue Notes
	rr = doReq(t, h, http.MethodPost, "/api/v4/projects/"+encodedPath+"/issues/1/notes", map[string]any{
		"body": "Token revoked and secret rotated.",
	}, hdr)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create issue note failed (%d): %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, "/api/v4/projects/1/issues/1/notes", nil, hdr)
	notes := decodeBody[[]Note](t, rr)
	if len(notes) != 1 || notes[0].NoteableType != "Issue" || notes[0].NoteableIID != 1 {
		t.Fatalf("unexpected issue notes: %+v", notes)
	}

	// --- Merge Requests, Approve, Merge, Notes ---
	// Invalid MR (same source & target branch) -> 422
	rr = doReq(t, h, http.MethodPost, "/api/v4/projects/1/merge_requests", map[string]any{
		"title":         "Bad MR",
		"source_branch": "main",
		"target_branch": "main",
	}, hdr)
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for identical branches, got %d", rr.Code)
	}

	// Create valid MR (IID starts at 1 independently of Issues!)
	rr = doReq(t, h, http.MethodPost, "/api/v4/projects/"+encodedPath+"/merge_requests", map[string]any{
		"title":         "Fix token scrubbing in CI",
		"description":   "Masks glpat- tokens in runner stdout",
		"source_branch": "fix/scrub-tokens",
		"target_branch": "main",
		"labels":        []string{"security"},
	}, hdr)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create MR failed (%d): %s", rr.Code, rr.Body.String())
	}
	mr := decodeBody[MergeRequest](t, rr)
	if mr.IID != 1 || mr.State != "opened" || mr.Approved {
		t.Fatalf("unexpected MR: %+v", mr)
	}

	// Add MR note
	rr = doReq(t, h, http.MethodPost, "/api/v4/projects/"+encodedPath+"/merge_requests/1/notes", map[string]any{
		"body": "LGTM! Ready to merge.",
	}, hdr)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create MR note failed (%d): %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, "/api/v4/projects/1/merge_requests/1/notes", nil, hdr)
	mrNotes := decodeBody[[]Note](t, rr)
	if len(mrNotes) != 1 || mrNotes[0].NoteableType != "MergeRequest" {
		t.Fatalf("unexpected MR notes: %+v", mrNotes)
	}

	// Approve MR
	rr = doReq(t, h, http.MethodPost, "/api/v4/projects/"+encodedPath+"/merge_requests/1/approve", nil, hdr)
	if rr.Code != http.StatusCreated {
		t.Fatalf("approve MR failed (%d): %s", rr.Code, rr.Body.String())
	}
	approvalResp := decodeBody[map[string]any](t, rr)
	if approvalResp["approved"] != true {
		t.Fatalf("expected approved=true, got %+v", approvalResp)
	}

	// Merge MR with mismatched SHA -> 409 Conflict
	rr = doReq(t, h, http.MethodPut, "/api/v4/projects/1/merge_requests/1/merge", map[string]any{
		"sha": "0000000000000000000000000000000000000000",
	}, hdr)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 for mismatched SHA, got %d", rr.Code)
	}

	// Merge MR cleanly -> 200
	rr = doReq(t, h, http.MethodPut, "/api/v4/projects/"+encodedPath+"/merge_requests/1/merge", map[string]any{
		"squash": true,
	}, hdr)
	if rr.Code != http.StatusOK {
		t.Fatalf("merge MR failed (%d): %s", rr.Code, rr.Body.String())
	}
	mergedMR := decodeBody[MergeRequest](t, rr)
	if mergedMR.State != "merged" || mergedMR.MergedAt == nil || mergedMR.MergeCommitSHA == nil || !mergedMR.Squash || !mergedMR.Approved {
		t.Fatalf("unexpected merged MR: %+v", mergedMR)
	}

	// Re-merging already merged MR -> 422
	rr = doReq(t, h, http.MethodPut, "/api/v4/projects/1/merge_requests/1/merge", nil, hdr)
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 when merging already merged MR, got %d", rr.Code)
	}

	// Draft MR cannot be merged until undrafted
	rr = doReq(t, h, http.MethodPost, "/api/v4/projects/1/merge_requests", map[string]any{
		"title":         "Draft: Experimental cache",
		"source_branch": "feat/cache",
		"target_branch": "main",
	}, hdr)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create draft MR failed (%d): %s", rr.Code, rr.Body.String())
	}
	draftMR := decodeBody[MergeRequest](t, rr)
	if !draftMR.Draft {
		t.Fatalf("expected draft MR to have draft=true")
	}
	rr = doReq(t, h, http.MethodPut, fmt.Sprintf("/api/v4/projects/1/merge_requests/%d/merge", draftMR.IID), nil, hdr)
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 when merging draft MR, got %d", rr.Code)
	}
	rr = doReq(t, h, http.MethodPut, fmt.Sprintf("/api/v4/projects/1/merge_requests/%d", draftMR.IID), map[string]any{
		"title": "Experimental cache",
	}, hdr)
	if rr.Code != http.StatusOK || decodeBody[MergeRequest](t, rr).Draft {
		t.Fatalf("expected MR to be undrafted after title update")
	}
	rr = doReq(t, h, http.MethodPut, fmt.Sprintf("/api/v4/projects/1/merge_requests/%d/merge", draftMR.IID), nil, hdr)
	if rr.Code != http.StatusOK || decodeBody[MergeRequest](t, rr).State != "merged" {
		t.Fatalf("expected undrafted MR to merge cleanly (%d): %s", rr.Code, rr.Body.String())
	}

	// Delete issue & MR -> 204
	if rr := doReq(t, h, http.MethodDelete, "/api/v4/projects/1/issues/1", nil, hdr); rr.Code != http.StatusNoContent {
		t.Fatalf("delete issue failed (%d)", rr.Code)
	}
	if rr := doReq(t, h, http.MethodDelete, "/api/v4/projects/1/merge_requests/1", nil, hdr); rr.Code != http.StatusNoContent {
		t.Fatalf("delete MR failed (%d)", rr.Code)
	}

	// Delete project -> 202 Accepted, subsequent GET -> 404
	if rr := doReq(t, h, http.MethodDelete, "/api/v4/projects/"+encodedPath, nil, hdr); rr.Code != http.StatusAccepted {
		t.Fatalf("delete project failed (%d): %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(t, h, http.MethodGet, "/api/v4/projects/1", nil, hdr); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after project delete, got %d", rr.Code)
	}
}

func TestPipelinesJobsAndWebhooks(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	hdr := patHeaders(DefaultPAT)

	// Webhook receiver server
	type receivedHook struct {
		Event   string
		Token   string
		Payload map[string]any
	}
	var (
		mu       sync.Mutex
		received []receivedHook
	)
	hookCh := make(chan receivedHook, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		ev := receivedHook{
			Event:   r.Header.Get("X-Gitlab-Event"),
			Token:   r.Header.Get("X-Gitlab-Token"),
			Payload: payload,
		}
		mu.Lock()
		received = append(received, ev)
		mu.Unlock()
		hookCh <- ev
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Create project
	rr := doReq(t, h, http.MethodPost, "/api/v4/projects", map[string]any{
		"name":      "deploy-service",
		"namespace": "platform",
	}, hdr)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create project failed: %s", rr.Body.String())
	}
	proj := decodeBody[Project](t, rr)

	// Register project webhook with secret token
	rr = doReq(t, h, http.MethodPost, fmt.Sprintf("/api/v4/projects/%d/hooks", proj.ID), map[string]any{
		"url":                   srv.URL,
		"token":                 "glwh-secret-999",
		"issues_events":         true,
		"merge_requests_events": true,
		"note_events":           true,
		"pipeline_events":       true,
	}, hdr)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create hook failed (%d): %s", rr.Code, rr.Body.String())
	}
	hook := decodeBody[ProjectHook](t, rr)
	if hook.Token != "" {
		t.Fatalf("expected hook secret token to be omitted from API response, got %q", hook.Token)
	}

	// Update hook
	rr = doReq(t, h, http.MethodPut, fmt.Sprintf("/api/v4/projects/%d/hooks/%d", proj.ID, hook.ID), map[string]any{
		"name": "secops-collector",
	}, hdr)
	if rr.Code != http.StatusOK || decodeBody[ProjectHook](t, rr).Name != "secops-collector" {
		t.Fatalf("update hook failed (%d): %s", rr.Code, rr.Body.String())
	}

	// Trigger pipeline via singular POST /pipeline?ref=main
	rr = doReq(t, h, http.MethodPost, "/api/v4/projects/platform%2Fdeploy-service/pipeline?ref=main", nil, hdr)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create pipeline failed (%d): %s", rr.Code, rr.Body.String())
	}
	pl := decodeBody[Pipeline](t, rr)
	if pl.Ref != "main" || pl.Status != "running" {
		t.Fatalf("unexpected pipeline: %+v", pl)
	}

	// Also verify plural POST /pipelines works
	rr = doReq(t, h, http.MethodPost, fmt.Sprintf("/api/v4/projects/%d/pipelines", proj.ID), map[string]any{
		"ref": "release/v2",
		"variables": []map[string]string{
			{"key": "DEPLOY_ENV", "value": "staging"},
		},
	}, hdr)
	if rr.Code != http.StatusCreated {
		t.Fatalf("plural create pipeline failed (%d): %s", rr.Code, rr.Body.String())
	}

	// List pipelines filtered by ref
	rr = doReq(t, h, http.MethodGet, fmt.Sprintf("/api/v4/projects/%d/pipelines?ref=main", proj.ID), nil, hdr)
	pls := decodeBody[[]Pipeline](t, rr)
	if len(pls) != 1 || pls[0].ID != pl.ID {
		t.Fatalf("expected 1 pipeline on main, got %+v", pls)
	}

	// List jobs for pipeline
	rr = doReq(t, h, http.MethodGet, fmt.Sprintf("/api/v4/projects/%d/pipelines/%d/jobs", proj.ID, pl.ID), nil, hdr)
	if rr.Code != http.StatusOK {
		t.Fatalf("list pipeline jobs failed (%d): %s", rr.Code, rr.Body.String())
	}
	jobs := decodeBody[[]Job](t, rr)
	if len(jobs) != 3 {
		t.Fatalf("expected 3 default CI jobs, got %d", len(jobs))
	}

	// Cancel pipeline -> pipeline and non-terminal jobs become canceled
	rr = doReq(t, h, http.MethodPost, fmt.Sprintf("/api/v4/projects/%d/pipelines/%d/cancel", proj.ID, pl.ID), nil, hdr)
	if rr.Code != http.StatusOK {
		t.Fatalf("cancel pipeline failed (%d): %s", rr.Code, rr.Body.String())
	}
	if decodeBody[Pipeline](t, rr).Status != "canceled" {
		t.Fatalf("expected pipeline status canceled")
	}
	rr = doReq(t, h, http.MethodGet, fmt.Sprintf("/api/v4/projects/%d/pipelines/%d/jobs?scope=canceled", proj.ID, pl.ID), nil, hdr)
	canceledJobs := decodeBody[[]Job](t, rr)
	if len(canceledJobs) != 2 {
		t.Fatalf("expected 2 canceled jobs (test & deploy), got %d", len(canceledJobs))
	}

	// Retry pipeline -> pipeline and canceled jobs become running
	rr = doReq(t, h, http.MethodPost, fmt.Sprintf("/api/v4/projects/%d/pipelines/%d/retry", proj.ID, pl.ID), nil, hdr)
	if rr.Code != http.StatusCreated {
		t.Fatalf("retry pipeline failed (%d): %s", rr.Code, rr.Body.String())
	}
	if decodeBody[Pipeline](t, rr).Status != "running" {
		t.Fatalf("expected pipeline status running after retry")
	}

	// Create an Issue, an Issue Note, and a Merge Request to trigger all webhook event types
	rr = doReq(t, h, http.MethodPost, fmt.Sprintf("/api/v4/projects/%d/issues", proj.ID), map[string]any{
		"title": "Verify webhook delivery",
	}, hdr)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create issue failed (%d)", rr.Code)
	}
	rr = doReq(t, h, http.MethodPost, fmt.Sprintf("/api/v4/projects/%d/issues/1/notes", proj.ID), map[string]any{
		"body": "Triggering note hook",
	}, hdr)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create note failed (%d)", rr.Code)
	}
	rr = doReq(t, h, http.MethodPost, fmt.Sprintf("/api/v4/projects/%d/merge_requests", proj.ID), map[string]any{
		"title":         "Trigger MR hook",
		"source_branch": "feat/hooks",
		"target_branch": "main",
	}, hdr)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create MR failed (%d)", rr.Code)
	}

	// Wait for webhook deliveries (4 pipeline hooks + 1 issue hook + 1 note hook + 1 MR hook = 7)
	gotEvents := map[string]int{}
	deadline := time.After(3 * time.Second)
	for i := 0; i < 7; i++ {
		select {
		case ev := <-hookCh:
			if ev.Token != "glwh-secret-999" {
				t.Fatalf("expected X-Gitlab-Token glwh-secret-999, got %q", ev.Token)
			}
			gotEvents[ev.Event]++
		case <-deadline:
			t.Fatalf("timed out waiting for webhook deliveries; received so far: %+v", gotEvents)
		}
	}
	if gotEvents["Pipeline Hook"] != 4 || gotEvents["Issue Hook"] != 1 || gotEvents["Note Hook"] != 1 || gotEvents["Merge Request Hook"] != 1 {
		t.Fatalf("unexpected webhook event counts: %+v", gotEvents)
	}

	// Delete hook -> 204, GET -> 404
	if rr := doReq(t, h, http.MethodDelete, fmt.Sprintf("/api/v4/projects/%d/hooks/%d", proj.ID, hook.ID), nil, hdr); rr.Code != http.StatusNoContent {
		t.Fatalf("delete hook failed (%d)", rr.Code)
	}
	if rr := doReq(t, h, http.MethodGet, fmt.Sprintf("/api/v4/projects/%d/hooks/%d", proj.ID, hook.ID), nil, hdr); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for deleted hook, got %d", rr.Code)
	}
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()
	h := tw.Handler()

	err := tw.Seed(ctx, map[string]any{
		"tokens": []map[string]any{
			{
				"id":    "seeded-svc-tok",
				"owner": "svc-ci",
				"token": "glpat-seeded-ci-token-001",
			},
		},
		"users": []map[string]any{
			{
				"id":       10,
				"username": "svc-ci",
				"name":     "CI Service Bot",
				"email":    "svc-ci@acme.simverse",
			},
		},
		"personal_access_tokens": []map[string]any{
			{
				"id":      50,
				"name":    "leaked-runner-pat",
				"user_id": 10,
				"token":   "glpat-leaked-runner-secret",
				"scopes":  []string{"api", "write_repository"},
			},
		},
		"projects": []map[string]any{
			{
				"id":                  100,
				"name":                "infra-terraform",
				"path_with_namespace": "acme/infra-terraform",
				"visibility":          "private",
			},
		},
		"issues": []map[string]any{
			{
				"project": "acme/infra-terraform",
				"title":   "Audit IAM role trust policies",
				"labels":  []string{"security"},
				"notes": []map[string]any{
					{"body": "Initial triage note", "author": "svc-ci"},
				},
			},
		},
		"merge_requests": []map[string]any{
			{
				"project":       "acme/infra-terraform",
				"title":         "Restrict S3 bucket policy",
				"source_branch": "sec/s3-lockdown",
				"target_branch": "main",
				"approved_by":   []string{"svc-ci"},
			},
		},
		"pipelines": []map[string]any{
			{
				"id":      500,
				"project": "acme/infra-terraform",
				"ref":     "main",
				"status":  "failed",
				"jobs": []map[string]any{
					{"name": "tf-validate", "stage": "validate", "status": "success"},
					{"name": "tf-plan", "stage": "plan", "status": "failed"},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	// Authenticate with seeded token from tokens[]
	rr := doReq(t, h, http.MethodGet, "/api/v4/user", nil, patHeaders("glpat-seeded-ci-token-001"))
	if rr.Code != http.StatusOK || decodeBody[User](t, rr).Username != "svc-ci" {
		t.Fatalf("seeded token auth failed (%d): %s", rr.Code, rr.Body.String())
	}

	// Authenticate with seeded PAT from personal_access_tokens[]
	rr = doReq(t, h, http.MethodGet, "/api/v4/projects/acme%2Finfra-terraform", nil, patHeaders("glpat-leaked-runner-secret"))
	if rr.Code != http.StatusOK || decodeBody[Project](t, rr).ID != 100 {
		t.Fatalf("seeded PAT auth / project lookup failed (%d): %s", rr.Code, rr.Body.String())
	}

	// Verify seeded issue & nested note
	rr = doReq(t, h, http.MethodGet, "/api/v4/projects/100/issues/1/notes", nil, patHeaders(DefaultPAT))
	if len(decodeBody[[]Note](t, rr)) != 1 {
		t.Fatalf("expected 1 seeded issue note")
	}

	// Verify seeded MR approval
	rr = doReq(t, h, http.MethodGet, "/api/v4/projects/100/merge_requests/1", nil, patHeaders(DefaultPAT))
	if !decodeBody[MergeRequest](t, rr).Approved {
		t.Fatalf("expected seeded MR to be approved")
	}

	// Verify seeded pipeline & custom jobs
	rr = doReq(t, h, http.MethodGet, "/api/v4/projects/100/pipelines/500/jobs", nil, patHeaders(DefaultPAT))
	jobs := decodeBody[[]Job](t, rr)
	if len(jobs) != 2 || jobs[1].Name != "tf-plan" || jobs[1].Status != "failed" {
		t.Fatalf("unexpected seeded pipeline jobs: %+v", jobs)
	}

	// Revoke default PAT, then Reset -> default PAT must be restored and seeded project wiped
	rr = doReq(t, h, http.MethodDelete, "/api/v4/personal_access_tokens/1", nil, patHeaders(DefaultPAT))
	if rr.Code != http.StatusNoContent {
		t.Fatalf("revoke default PAT failed (%d)", rr.Code)
	}
	assertUnauthorized(t, doReq(t, h, http.MethodGet, "/api/v4/user", nil, patHeaders(DefaultPAT)))

	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}

	// Default PAT works again after Reset
	rr = doReq(t, h, http.MethodGet, "/api/v4/user", nil, patHeaders(DefaultPAT))
	if rr.Code != http.StatusOK || decodeBody[User](t, rr).Username != DefaultUsername {
		t.Fatalf("expected default PAT to work after Reset (%d): %s", rr.Code, rr.Body.String())
	}
	// Seeded token and seeded project are gone
	assertUnauthorized(t, doReq(t, h, http.MethodGet, "/api/v4/user", nil, patHeaders("glpat-leaked-runner-secret")))
	rr = doReq(t, h, http.MethodGet, "/api/v4/projects/100", nil, patHeaders(DefaultPAT))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected seeded project to be wiped after Reset, got %d", rr.Code)
	}
}

func TestRealHTTPWireEncodedProjectPath(t *testing.T) {
	tw, _ := newTestTwin(t)
	srv := httptest.NewServer(tw.Handler())
	defer srv.Close()

	// Create a nested-group project over HTTP
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v4/projects", strings.NewReader(`{"name":"Ledger","path_with_namespace":"acme/finops/ledger"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("PRIVATE-TOKEN", DefaultPAT)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST project over HTTP: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", resp.StatusCode)
	}

	// Fetch project via raw URL-encoded nested namespace path (acme%2Ffinops%2Fledger)
	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/api/v4/projects/acme%2Ffinops%2Fledger", nil)
	req.Header.Set("PRIVATE-TOKEN", DefaultPAT)
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatalf("GET encoded project over HTTP: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200 for encoded nested project path, got %d: %s", resp.StatusCode, string(b))
	}
	var proj Project
	if err := json.NewDecoder(resp.Body).Decode(&proj); err != nil {
		t.Fatalf("decode project: %v", err)
	}
	if proj.PathWithNamespace != "acme/finops/ledger" {
		t.Fatalf("unexpected path_with_namespace: %q", proj.PathWithNamespace)
	}
}

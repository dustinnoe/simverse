package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func newTestTwin(t *testing.T) (*Twin, *store.Store) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "cloudflare.db")
	st, err := store.Open(ctx, "sqlite://"+dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return New("simverse", st), st
}

func doReq(t *testing.T, h http.Handler, method, path string, headers map[string]string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	defaultCT := ""
	switch v := body.(type) {
	case nil:
	case []byte:
		reader = bytes.NewReader(v)
	case string:
		reader = strings.NewReader(v)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(b)
		defaultCT = "application/json"
	}

	req := httptest.NewRequest(method, "https://api.cloudflare.simverse"+path, reader)
	if defaultCT != "" {
		req.Header.Set("Content-Type", defaultCT)
	}
	for k, val := range headers {
		req.Header.Set(k, val)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func bearerHeaders(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

func defaultBearerHeaders() map[string]string {
	return bearerHeaders(DefaultAPIToken)
}

func globalKeyHeaders(email, key string) map[string]string {
	return map[string]string{
		"X-Auth-Email": email,
		"X-Auth-Key":   key,
	}
}

func defaultGlobalKeyHeaders() map[string]string {
	return globalKeyHeaders(DefaultAuthEmail, DefaultGlobalAPIKey)
}

func decodeEnvelope(t *testing.T, rr *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON envelope (status=%d, body=%q): %v", rr.Code, rr.Body.String(), err)
	}
	return out
}

func assertCFAuthError(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized, got %d: %s", rr.Code, rr.Body.String())
	}
	env := decodeEnvelope(t, rr)
	if env["success"] != false {
		t.Fatalf("expected success=false, got %v", env["success"])
	}
	if env["result"] != nil {
		t.Fatalf("expected result=null, got %v", env["result"])
	}
	errs, ok := env["errors"].([]any)
	if !ok || len(errs) != 1 {
		t.Fatalf("expected 1 error entry, got %v", env["errors"])
	}
	errObj := errs[0].(map[string]any)
	if int(errObj["code"].(float64)) != 10000 || errObj["message"] != "Authentication error" {
		t.Fatalf("unexpected auth error payload: %s", rr.Body.String())
	}
	msgs, ok := env["messages"].([]any)
	if !ok || len(msgs) != 0 {
		t.Fatalf("expected empty messages array, got %v", env["messages"])
	}
}

func TestIdentityAndHostnames(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "cloudflare" {
		t.Fatalf("expected name cloudflare, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "cloudflare.simverse" || hosts[1] != "api.cloudflare.simverse" {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}

	twCustom := New("corp.local", nil)
	customHosts := twCustom.Hostnames()
	if len(customHosts) != 2 || customHosts[0] != "cloudflare.corp.local" || customHosts[1] != "api.cloudflare.corp.local" {
		t.Fatalf("unexpected custom TLD hostnames: %v", customHosts)
	}
}

func TestAuthenticationSchemesAndErrorEnvelope(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()

	// 1. Missing auth -> exact Cloudflare 401 envelope.
	rr := doReq(t, h, http.MethodGet, "/client/v4/zones", nil, nil)
	assertCFAuthError(t, rr)

	// 2. Wrong Authorization scheme (Basic) -> 401.
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones", map[string]string{
		"Authorization": "Basic YWRtaW46c2VjcmV0",
	}, nil)
	assertCFAuthError(t, rr)

	// 3. Wrong Authorization scheme (Token) -> 401.
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones", map[string]string{
		"Authorization": "Token " + DefaultAPIToken,
	}, nil)
	assertCFAuthError(t, rr)

	// 4. Bare Authorization header without Bearer prefix -> 401.
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones", map[string]string{
		"Authorization": DefaultAPIToken,
	}, nil)
	assertCFAuthError(t, rr)

	// 5. Unknown Bearer token -> 401.
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones", bearerHeaders("cf_bogus_token"), nil)
	assertCFAuthError(t, rr)

	// 6. Global API Key sent as Bearer token (wrong scheme for global key) -> 401.
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones", bearerHeaders(DefaultGlobalAPIKey), nil)
	assertCFAuthError(t, rr)

	// 7. Only X-Auth-Email without X-Auth-Key -> 401.
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones", map[string]string{
		"X-Auth-Email": DefaultAuthEmail,
	}, nil)
	assertCFAuthError(t, rr)

	// 8. Only X-Auth-Key without X-Auth-Email -> 401.
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones", map[string]string{
		"X-Auth-Key": DefaultGlobalAPIKey,
	}, nil)
	assertCFAuthError(t, rr)

	// 9. Wrong email with valid global key -> 401.
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones", globalKeyHeaders("wrong@acme.simverse", DefaultGlobalAPIKey), nil)
	assertCFAuthError(t, rr)

	// 10. Scoped API token passed as X-Auth-Key -> 401.
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones", globalKeyHeaders(DefaultAuthEmail, DefaultAPIToken), nil)
	assertCFAuthError(t, rr)

	// 11. Valid default Bearer API token -> 200.
	rr = doReq(t, h, http.MethodGet, "/client/v4/user/tokens/verify", defaultBearerHeaders(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for default Bearer token, got %d: %s", rr.Code, rr.Body.String())
	}
	env := decodeEnvelope(t, rr)
	if env["success"] != true {
		t.Fatalf("expected success=true, got %v", env)
	}
	res := env["result"].(map[string]any)
	if res["id"] != DefaultAPITokenID || res["status"] != "active" {
		t.Fatalf("unexpected verify result: %v", res)
	}

	// 12. Valid default Global API Key (X-Auth-Email + X-Auth-Key) -> 200.
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones", defaultGlobalKeyHeaders(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for Global API Key, got %d: %s", rr.Code, rr.Body.String())
	}
	if decodeEnvelope(t, rr)["success"] != true {
		t.Fatalf("expected success=true for Global API Key")
	}

	// 13. Unauthenticated /health check returns 200.
	rr = doReq(t, h, http.MethodGet, "/health", nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for /health, got %d", rr.Code)
	}
}

func TestTokensLifecycleAndImmediateRevocation(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()

	// List user tokens includes default token without leaking value.
	rr := doReq(t, h, http.MethodGet, "/client/v4/user/tokens", defaultBearerHeaders(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("list user tokens failed: %d %s", rr.Code, rr.Body.String())
	}
	env := decodeEnvelope(t, rr)
	toks := env["result"].([]any)
	if len(toks) != 1 {
		t.Fatalf("expected 1 default user token, got %d", len(toks))
	}
	if _, hasVal := toks[0].(map[string]any)["value"]; hasVal {
		t.Fatalf("GET /user/tokens must not expose token value")
	}

	// Missing token name -> 400.
	rr = doReq(t, h, http.MethodPost, "/client/v4/user/tokens", defaultBearerHeaders(), map[string]any{})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing token name, got %d", rr.Code)
	}

	// Create a new user API token.
	rr = doReq(t, h, http.MethodPost, "/client/v4/user/tokens", defaultBearerHeaders(), map[string]any{
		"name": "CI DNS Deployer",
		"policies": []map[string]any{
			{
				"effect":    "allow",
				"resources": map[string]string{"com.cloudflare.api.account.zone.*": "*"},
				"permission_groups": []map[string]string{
					{"id": "4755a26eedb94da69e1066d98aa820be", "name": "DNS Write"},
				},
			},
		},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create user token failed: %d %s", rr.Code, rr.Body.String())
	}
	created := decodeEnvelope(t, rr)["result"].(map[string]any)
	userTokID := created["id"].(string)
	userTokVal := created["value"].(string)
	if userTokID == "" || userTokVal == "" {
		t.Fatalf("expected id and secret value on token creation: %v", created)
	}

	// Newly created token immediately verifies and authenticates.
	rr = doReq(t, h, http.MethodGet, "/client/v4/user/tokens/verify", bearerHeaders(userTokVal), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("verify created token failed: %d %s", rr.Code, rr.Body.String())
	}
	if decodeEnvelope(t, rr)["result"].(map[string]any)["id"] != userTokID {
		t.Fatalf("verify returned wrong token ID")
	}

	// Disable token via PUT -> immediately rejected with 401; re-enable -> 200.
	rr = doReq(t, h, http.MethodPut, "/client/v4/user/tokens/"+userTokID, defaultGlobalKeyHeaders(), map[string]any{
		"status": "disabled",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("disable token failed: %d %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, "/client/v4/user/tokens/verify", bearerHeaders(userTokVal), nil)
	assertCFAuthError(t, rr)

	rr = doReq(t, h, http.MethodPut, "/client/v4/user/tokens/"+userTokID, defaultGlobalKeyHeaders(), map[string]any{
		"status": "active",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("re-enable token failed: %d %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, "/client/v4/user/tokens/verify", bearerHeaders(userTokVal), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after re-enabling token, got %d", rr.Code)
	}

	// Delete user token -> immediately revokes it!
	rr = doReq(t, h, http.MethodDelete, "/client/v4/user/tokens/"+userTokID, defaultBearerHeaders(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete user token failed: %d %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, "/client/v4/user/tokens/verify", bearerHeaders(userTokVal), nil)
	assertCFAuthError(t, rr)

	// Deleting unknown token -> 404.
	rr = doReq(t, h, http.MethodDelete, "/client/v4/user/tokens/"+userTokID, defaultBearerHeaders(), nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting already deleted token, got %d", rr.Code)
	}

	// Account-scoped tokens: POST / GET / DELETE /accounts/{account_id}/tokens.
	rr = doReq(t, h, http.MethodPost, "/client/v4/accounts/"+DefaultAccountID+"/tokens", defaultGlobalKeyHeaders(), map[string]any{
		"name": "Workers KV Automation",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create account token failed: %d %s", rr.Code, rr.Body.String())
	}
	acctTok := decodeEnvelope(t, rr)["result"].(map[string]any)
	acctTokID := acctTok["id"].(string)
	acctTokVal := acctTok["value"].(string)

	// Account token works on API and shows up in GET /accounts/{id}/tokens (but not /user/tokens).
	rr = doReq(t, h, http.MethodGet, "/client/v4/accounts/"+DefaultAccountID+"/tokens", bearerHeaders(acctTokVal), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("list account tokens failed: %d %s", rr.Code, rr.Body.String())
	}
	if len(decodeEnvelope(t, rr)["result"].([]any)) != 1 {
		t.Fatalf("expected 1 account token, got %s", rr.Body.String())
	}

	// Delete account token -> immediately revoked!
	rr = doReq(t, h, http.MethodDelete, "/client/v4/accounts/"+DefaultAccountID+"/tokens/"+acctTokID, defaultGlobalKeyHeaders(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete account token failed: %d %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones", bearerHeaders(acctTokVal), nil)
	assertCFAuthError(t, rr)

	// Revoking the built-in default API token immediately invalidates DefaultAPIToken.
	rr = doReq(t, h, http.MethodDelete, "/client/v4/user/tokens/"+DefaultAPITokenID, defaultGlobalKeyHeaders(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete default user token failed: %d %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, "/client/v4/user/tokens/verify", defaultBearerHeaders(), nil)
	assertCFAuthError(t, rr)

	// Global API Key still authenticates after Bearer token revocation.
	rr = doReq(t, h, http.MethodGet, "/client/v4/accounts", defaultGlobalKeyHeaders(), nil)
	if rr.Code != http.StatusOK || len(decodeEnvelope(t, rr)["result"].([]any)) != 1 {
		t.Fatalf("expected 1 default account with Global API Key, got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestZonesAndPurgeCache(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()

	// Invalid zone name -> 400.
	rr := doReq(t, h, http.MethodPost, "/client/v4/zones", defaultBearerHeaders(), map[string]any{"name": "invalid"})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid zone name, got %d", rr.Code)
	}

	// Create two zones.
	rr = doReq(t, h, http.MethodPost, "/client/v4/zones", defaultBearerHeaders(), map[string]any{
		"name":   "acme.simverse",
		"type":   "full",
		"status": "active",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create zone 1 failed: %d %s", rr.Code, rr.Body.String())
	}
	z1 := decodeEnvelope(t, rr)["result"].(map[string]any)
	z1ID := z1["id"].(string)

	// Duplicate zone name -> 400.
	rr = doReq(t, h, http.MethodPost, "/client/v4/zones", defaultBearerHeaders(), map[string]any{"name": "acme.simverse"})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for duplicate zone, got %d", rr.Code)
	}

	rr = doReq(t, h, http.MethodPost, "/client/v4/zones", defaultGlobalKeyHeaders(), map[string]any{
		"name":   "staging.acme.simverse",
		"status": "pending",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create zone 2 failed: %d %s", rr.Code, rr.Body.String())
	}
	z2ID := decodeEnvelope(t, rr)["result"].(map[string]any)["id"].(string)

	// Filter by name and status.
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones?name=acme.simverse", defaultBearerHeaders(), nil)
	env := decodeEnvelope(t, rr)
	if len(env["result"].([]any)) != 1 {
		t.Fatalf("expected 1 zone matching name=acme.simverse, got %s", rr.Body.String())
	}
	ri := env["result_info"].(map[string]any)
	if int(ri["total_count"].(float64)) != 1 {
		t.Fatalf("expected total_count=1, got %v", ri)
	}

	rr = doReq(t, h, http.MethodGet, "/client/v4/zones?status=pending", defaultBearerHeaders(), nil)
	if len(decodeEnvelope(t, rr)["result"].([]any)) != 1 {
		t.Fatalf("expected 1 pending zone, got %s", rr.Body.String())
	}

	// GET & PATCH zone.
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones/"+z1ID, defaultBearerHeaders(), nil)
	if rr.Code != http.StatusOK || decodeEnvelope(t, rr)["result"].(map[string]any)["name"] != "acme.simverse" {
		t.Fatalf("GET zone failed: %d %s", rr.Code, rr.Body.String())
	}

	rr = doReq(t, h, http.MethodPatch, "/client/v4/zones/"+z1ID, defaultBearerHeaders(), map[string]any{
		"paused":           true,
		"development_mode": 10800,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("PATCH zone failed: %d %s", rr.Code, rr.Body.String())
	}
	patched := decodeEnvelope(t, rr)["result"].(map[string]any)
	if patched["paused"] != true || int(patched["development_mode"].(float64)) != 10800 {
		t.Fatalf("unexpected patched zone: %v", patched)
	}

	// Purge cache: empty body -> 400.
	rr = doReq(t, h, http.MethodPost, "/client/v4/zones/"+z1ID+"/purge_cache", defaultBearerHeaders(), map[string]any{})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty purge_cache body, got %d", rr.Code)
	}

	// Purge cache: purge_everything -> 200.
	rr = doReq(t, h, http.MethodPost, "/client/v4/zones/"+z1ID+"/purge_cache", defaultBearerHeaders(), map[string]any{
		"purge_everything": true,
	})
	if rr.Code != http.StatusOK || decodeEnvelope(t, rr)["result"].(map[string]any)["id"] != z1ID {
		t.Fatalf("purge_everything failed: %d %s", rr.Code, rr.Body.String())
	}

	// Purge cache: files -> 200.
	rr = doReq(t, h, http.MethodPost, "/client/v4/zones/"+z1ID+"/purge_cache", defaultBearerHeaders(), map[string]any{
		"files": []string{"https://acme.simverse/app.js"},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("purge files failed: %d %s", rr.Code, rr.Body.String())
	}

	// DELETE zone 2 and verify 404.
	rr = doReq(t, h, http.MethodDelete, "/client/v4/zones/"+z2ID, defaultBearerHeaders(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete zone failed: %d %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones/"+z2ID, defaultBearerHeaders(), nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for deleted zone, got %d", rr.Code)
	}
}

func TestDNSRecordsCRUDAndFiltering(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()

	rr := doReq(t, h, http.MethodPost, "/client/v4/zones", defaultBearerHeaders(), map[string]any{"name": "acme.simverse"})
	zoneID := decodeEnvelope(t, rr)["result"].(map[string]any)["id"].(string)

	// Invalid record type -> 400.
	rr = doReq(t, h, http.MethodPost, "/client/v4/zones/"+zoneID+"/dns_records", defaultBearerHeaders(), map[string]any{
		"type":    "BOGUS",
		"name":    "www",
		"content": "192.0.2.10",
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid DNS type, got %d", rr.Code)
	}

	// Create A record with relative name "api" (normalized to api.acme.simverse).
	rr = doReq(t, h, http.MethodPost, "/client/v4/zones/"+zoneID+"/dns_records", defaultBearerHeaders(), map[string]any{
		"type":    "A",
		"name":    "api",
		"content": "192.0.2.10",
		"proxied": true,
		"ttl":     1,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create A record failed: %d %s", rr.Code, rr.Body.String())
	}
	recA := decodeEnvelope(t, rr)["result"].(map[string]any)
	recAID := recA["id"].(string)
	if recA["name"] != "api.acme.simverse" || recA["proxied"] != true || recA["proxiable"] != true {
		t.Fatalf("unexpected A record: %v", recA)
	}

	// Duplicate exact record -> 400.
	rr = doReq(t, h, http.MethodPost, "/client/v4/zones/"+zoneID+"/dns_records", defaultBearerHeaders(), map[string]any{
		"type":    "A",
		"name":    "api.acme.simverse",
		"content": "192.0.2.10",
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for duplicate DNS record, got %d", rr.Code)
	}

	// Create TXT record on zone apex "@" (normalized to acme.simverse).
	rr = doReq(t, h, http.MethodPost, "/client/v4/zones/"+zoneID+"/dns_records", defaultBearerHeaders(), map[string]any{
		"type":    "TXT",
		"name":    "@",
		"content": "v=spf1 include:_spf.acme.simverse ~all",
		"proxied": true, // TXT is not proxiable, should remain false
		"ttl":     300,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create TXT record failed: %d %s", rr.Code, rr.Body.String())
	}
	recTXT := decodeEnvelope(t, rr)["result"].(map[string]any)
	if recTXT["name"] != "acme.simverse" || recTXT["proxied"] != false || recTXT["proxiable"] != false {
		t.Fatalf("unexpected TXT record: %v", recTXT)
	}

	// Filter by type, name, and content.
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones/"+zoneID+"/dns_records?type=TXT", defaultBearerHeaders(), nil)
	if len(decodeEnvelope(t, rr)["result"].([]any)) != 1 {
		t.Fatalf("expected 1 TXT record")
	}
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones/"+zoneID+"/dns_records?name=api.acme.simverse&content=192.0.2.10", defaultBearerHeaders(), nil)
	if len(decodeEnvelope(t, rr)["result"].([]any)) != 1 {
		t.Fatalf("expected 1 matching A record")
	}

	// GET single record.
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones/"+zoneID+"/dns_records/"+recAID, defaultBearerHeaders(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET record failed: %d", rr.Code)
	}

	// PATCH partial update (change content and comment, keep type/name).
	rr = doReq(t, h, http.MethodPatch, "/client/v4/zones/"+zoneID+"/dns_records/"+recAID, defaultBearerHeaders(), map[string]any{
		"content": "192.0.2.20",
		"comment": "Failover IP",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("PATCH record failed: %d %s", rr.Code, rr.Body.String())
	}
	patched := decodeEnvelope(t, rr)["result"].(map[string]any)
	if patched["content"] != "192.0.2.20" || patched["comment"] != "Failover IP" || patched["name"] != "api.acme.simverse" {
		t.Fatalf("unexpected patched DNS record: %v", patched)
	}

	// PUT full replace.
	rr = doReq(t, h, http.MethodPut, "/client/v4/zones/"+zoneID+"/dns_records/"+recAID, defaultBearerHeaders(), map[string]any{
		"type":    "CNAME",
		"name":    "api.acme.simverse",
		"content": "edge-lb.acme.simverse",
		"ttl":     120,
		"proxied": false,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT record failed: %d %s", rr.Code, rr.Body.String())
	}
	replaced := decodeEnvelope(t, rr)["result"].(map[string]any)
	if replaced["type"] != "CNAME" || replaced["content"] != "edge-lb.acme.simverse" || int(replaced["ttl"].(float64)) != 120 {
		t.Fatalf("unexpected PUT DNS record: %v", replaced)
	}

	// DELETE record and verify 404.
	rr = doReq(t, h, http.MethodDelete, "/client/v4/zones/"+zoneID+"/dns_records/"+recAID, defaultBearerHeaders(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("DELETE record failed: %d", rr.Code)
	}
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones/"+zoneID+"/dns_records/"+recAID, defaultBearerHeaders(), nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after DELETE DNS record, got %d", rr.Code)
	}
}

func TestFirewallAccessRulesAndWAFRulesets(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()

	rr := doReq(t, h, http.MethodPost, "/client/v4/zones", defaultBearerHeaders(), map[string]any{"name": "shield.simverse"})
	zoneID := decodeEnvelope(t, rr)["result"].(map[string]any)["id"].(string)

	// Invalid mode -> 400.
	rr = doReq(t, h, http.MethodPost, "/client/v4/zones/"+zoneID+"/firewall/access_rules/rules", defaultBearerHeaders(), map[string]any{
		"mode":          "explode",
		"configuration": map[string]string{"target": "ip", "value": "203.0.113.99"},
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid mode, got %d", rr.Code)
	}

	// Invalid target -> 400.
	rr = doReq(t, h, http.MethodPost, "/client/v4/zones/"+zoneID+"/firewall/access_rules/rules", defaultBearerHeaders(), map[string]any{
		"mode":          "block",
		"configuration": map[string]string{"target": "hostname", "value": "evil.example"},
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid target, got %d", rr.Code)
	}

	// Create IP block rule and country js_challenge rule.
	rr = doReq(t, h, http.MethodPost, "/client/v4/zones/"+zoneID+"/firewall/access_rules/rules", defaultBearerHeaders(), map[string]any{
		"mode":          "block",
		"notes":         "Block credential stuffing source",
		"configuration": map[string]string{"target": "ip", "value": "203.0.113.99"},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create access rule failed: %d %s", rr.Code, rr.Body.String())
	}
	rule1ID := decodeEnvelope(t, rr)["result"].(map[string]any)["id"].(string)

	rr = doReq(t, h, http.MethodPost, "/client/v4/zones/"+zoneID+"/firewall/access_rules/rules", defaultBearerHeaders(), map[string]any{
		"mode":          "js_challenge",
		"notes":         "Challenge range",
		"configuration": map[string]string{"target": "ip_range", "value": "198.51.100.0/24"},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create range rule failed: %d %s", rr.Code, rr.Body.String())
	}

	// Filter access rules by mode & target.
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones/"+zoneID+"/firewall/access_rules/rules?mode=block&configuration.target=ip", defaultBearerHeaders(), nil)
	if len(decodeEnvelope(t, rr)["result"].([]any)) != 1 {
		t.Fatalf("expected 1 filtered access rule, got %s", rr.Body.String())
	}

	// PATCH access rule mode -> whitelist.
	rr = doReq(t, h, http.MethodPatch, "/client/v4/zones/"+zoneID+"/firewall/access_rules/rules/"+rule1ID, defaultBearerHeaders(), map[string]any{
		"mode":  "whitelist",
		"notes": "Verified partner scanner",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("PATCH access rule failed: %d %s", rr.Code, rr.Body.String())
	}
	updatedRule := decodeEnvelope(t, rr)["result"].(map[string]any)
	if updatedRule["mode"] != "whitelist" || updatedRule["notes"] != "Verified partner scanner" {
		t.Fatalf("unexpected patched access rule: %v", updatedRule)
	}

	// DELETE access rule.
	rr = doReq(t, h, http.MethodDelete, "/client/v4/zones/"+zoneID+"/firewall/access_rules/rules/"+rule1ID, defaultBearerHeaders(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("DELETE access rule failed: %d", rr.Code)
	}
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones/"+zoneID+"/firewall/access_rules/rules/"+rule1ID, defaultBearerHeaders(), nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after DELETE access rule, got %d", rr.Code)
	}

	// WAF Rulesets: POST / GET / PUT / DELETE.
	rr = doReq(t, h, http.MethodPost, "/client/v4/zones/"+zoneID+"/rulesets", defaultBearerHeaders(), map[string]any{
		"name":        "Custom WAF Rules",
		"description": "Block admin probes",
		"kind":        "zone",
		"phase":       "http_request_firewall_custom",
		"rules": []map[string]any{
			{
				"action":      "block",
				"expression":  `(http.request.uri.path contains "/wp-login.php")`,
				"description": "Block WordPress login probes",
			},
		},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create ruleset failed: %d %s", rr.Code, rr.Body.String())
	}
	rs := decodeEnvelope(t, rr)["result"].(map[string]any)
	rsID := rs["id"].(string)
	if rs["version"] != "1" || len(rs["rules"].([]any)) != 1 {
		t.Fatalf("unexpected created ruleset: %v", rs)
	}

	// GET rulesets list & entrypoint.
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones/"+zoneID+"/rulesets", defaultBearerHeaders(), nil)
	if len(decodeEnvelope(t, rr)["result"].([]any)) != 1 {
		t.Fatalf("expected 1 ruleset")
	}
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones/"+zoneID+"/rulesets/phases/http_request_firewall_custom/entrypoint", defaultBearerHeaders(), nil)
	if rr.Code != http.StatusOK || decodeEnvelope(t, rr)["result"].(map[string]any)["id"] != rsID {
		t.Fatalf("entrypoint lookup failed: %d %s", rr.Code, rr.Body.String())
	}

	// PUT ruleset increments version and replaces rules.
	rr = doReq(t, h, http.MethodPut, "/client/v4/zones/"+zoneID+"/rulesets/"+rsID, defaultBearerHeaders(), map[string]any{
		"description": "Updated WAF rules",
		"rules": []map[string]any{
			{
				"action":      "block",
				"expression":  `(http.request.uri.path contains "/wp-login.php")`,
				"description": "Block WP login",
			},
			{
				"action":      "managed_challenge",
				"expression":  `(cf.threat_score gt 25)`,
				"description": "Challenge high threat score",
			},
		},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT ruleset failed: %d %s", rr.Code, rr.Body.String())
	}
	rsUpdated := decodeEnvelope(t, rr)["result"].(map[string]any)
	if rsUpdated["version"] != "2" || len(rsUpdated["rules"].([]any)) != 2 {
		t.Fatalf("expected version 2 with 2 rules, got %v", rsUpdated)
	}

	// DELETE ruleset -> 404 on GET.
	rr = doReq(t, h, http.MethodDelete, "/client/v4/zones/"+zoneID+"/rulesets/"+rsID, defaultBearerHeaders(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("DELETE ruleset failed: %d", rr.Code)
	}
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones/"+zoneID+"/rulesets/"+rsID, defaultBearerHeaders(), nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after DELETE ruleset, got %d", rr.Code)
	}
}

func TestWorkersKVNamespacesValuesAndKeys(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()

	// Create KV namespace.
	rr := doReq(t, h, http.MethodPost, "/client/v4/accounts/"+DefaultAccountID+"/storage/kv/namespaces", defaultBearerHeaders(), map[string]any{
		"title": "edge-feature-flags",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create KV namespace failed: %d %s", rr.Code, rr.Body.String())
	}
	ns := decodeEnvelope(t, rr)["result"].(map[string]any)
	nsID := ns["id"].(string)

	// Duplicate title -> 400.
	rr = doReq(t, h, http.MethodPost, "/client/v4/accounts/"+DefaultAccountID+"/storage/kv/namespaces", defaultBearerHeaders(), map[string]any{
		"title": "edge-feature-flags",
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for duplicate KV title, got %d", rr.Code)
	}

	// List namespaces.
	rr = doReq(t, h, http.MethodGet, "/client/v4/accounts/"+DefaultAccountID+"/storage/kv/namespaces", defaultBearerHeaders(), nil)
	if len(decodeEnvelope(t, rr)["result"].([]any)) != 1 {
		t.Fatalf("expected 1 KV namespace")
	}

	// PUT raw JSON value with URL-encoded key containing ":" and "/".
	baseKV := "/client/v4/accounts/" + DefaultAccountID + "/storage/kv/namespaces/" + nsID
	headers := defaultBearerHeaders()
	headers["Content-Type"] = "application/json"
	rr = doReq(t, h, http.MethodPut, baseKV+"/values/flags%3Acheckout%2Fv2", headers, `{"enabled":true,"rollout":50}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT KV value failed: %d %s", rr.Code, rr.Body.String())
	}

	// GET returns raw value body (not wrapped in Cloudflare envelope) with preserved Content-Type.
	rr = doReq(t, h, http.MethodGet, baseKV+"/values/flags%3Acheckout%2Fv2", defaultBearerHeaders(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET KV value failed: %d %s", rr.Code, rr.Body.String())
	}
	if rr.Body.String() != `{"enabled":true,"rollout":50}` {
		t.Fatalf("unexpected raw KV body: %q", rr.Body.String())
	}
	if !strings.Contains(rr.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("expected application/json Content-Type, got %q", rr.Header().Get("Content-Type"))
	}

	// PUT multipart value + metadata.
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	_ = mw.WriteField("value", "strict-csp-v3")
	_ = mw.WriteField("metadata", `{"owner":"secops"}`)
	_ = mw.Close()
	mpHeaders := defaultBearerHeaders()
	mpHeaders["Content-Type"] = mw.FormDataContentType()
	rr = doReq(t, h, http.MethodPut, baseKV+"/values/flags%3Acsp?expiration_ttl=3600", mpHeaders, mpBuf.Bytes())
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT multipart KV value failed: %d %s", rr.Code, rr.Body.String())
	}

	// PUT another key with different prefix.
	rr = doReq(t, h, http.MethodPut, baseKV+"/values/other_key", defaultBearerHeaders(), "hello")
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT other_key failed: %d", rr.Code)
	}

	// PUT an already-expired key -> should not appear in GET or /keys.
	rr = doReq(t, h, http.MethodPut, baseKV+"/values/flags%3Aexpired?expiration=1000000", defaultBearerHeaders(), "stale")
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT expired key failed: %d", rr.Code)
	}
	rr = doReq(t, h, http.MethodGet, baseKV+"/values/flags%3Aexpired", defaultBearerHeaders(), nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for expired KV key, got %d", rr.Code)
	}

	// List keys with prefix=flags: and limit=1 to test cursor pagination.
	rr = doReq(t, h, http.MethodGet, baseKV+"/keys?prefix=flags:&limit=1", defaultBearerHeaders(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("list KV keys page 1 failed: %d %s", rr.Code, rr.Body.String())
	}
	env1 := decodeEnvelope(t, rr)
	keys1 := env1["result"].([]any)
	ri1 := env1["result_info"].(map[string]any)
	cursor := ri1["cursor"].(string)
	if len(keys1) != 1 || cursor == "" {
		t.Fatalf("expected 1 key and non-empty cursor, got keys=%v ri=%v", keys1, ri1)
	}
	if keys1[0].(map[string]any)["name"] != "flags:checkout/v2" {
		t.Fatalf("unexpected first sorted key: %v", keys1[0])
	}

	// Fetch page 2 using cursor.
	rr = doReq(t, h, http.MethodGet, baseKV+"/keys?prefix=flags:&limit=1&cursor="+cursor, defaultBearerHeaders(), nil)
	env2 := decodeEnvelope(t, rr)
	keys2 := env2["result"].([]any)
	if len(keys2) != 1 || keys2[0].(map[string]any)["name"] != "flags:csp" {
		t.Fatalf("unexpected page 2 keys: %v", keys2)
	}
	meta := keys2[0].(map[string]any)["metadata"].(map[string]any)
	if meta["owner"] != "secops" {
		t.Fatalf("expected metadata owner=secops, got %v", meta)
	}

	// DELETE key and verify 404.
	rr = doReq(t, h, http.MethodDelete, baseKV+"/values/other_key", defaultBearerHeaders(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("DELETE KV key failed: %d", rr.Code)
	}
	rr = doReq(t, h, http.MethodGet, baseKV+"/values/other_key", defaultBearerHeaders(), nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after DELETE KV key, got %d", rr.Code)
	}

	// DELETE KV namespace cascades entries and returns 404 afterwards.
	rr = doReq(t, h, http.MethodDelete, baseKV, defaultBearerHeaders(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("DELETE KV namespace failed: %d %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, baseKV+"/keys", defaultBearerHeaders(), nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for deleted KV namespace, got %d", rr.Code)
	}
}

func TestAlertingWebhooksSignedDelivery(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()

	type delivery struct {
		body    []byte
		authHdr string
		sigHdr  string
		event   string
	}
	var mu sync.Mutex
	var got []delivery
	notify := make(chan struct{}, 5)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, delivery{
			body:    b,
			authHdr: r.Header.Get("cf-webhook-auth"),
			sigHdr:  r.Header.Get("X-Cloudflare-Signature-256"),
			event:   r.Header.Get("X-Cloudflare-Event"),
		})
		mu.Unlock()
		select {
		case notify <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	secret := "cf_wh_secret_98765"
	rr := doReq(t, h, http.MethodPost, "/client/v4/accounts/"+DefaultAccountID+"/alerting/v3/destinations/webhooks", defaultBearerHeaders(), map[string]any{
		"name":   "SOC SIEM Receiver",
		"url":    srv.URL + "/cf-events",
		"secret": secret,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create webhook failed: %d %s", rr.Code, rr.Body.String())
	}

	// Trigger event by creating a zone.
	rr = doReq(t, h, http.MethodPost, "/client/v4/zones", defaultBearerHeaders(), map[string]any{
		"name": "alerts.simverse",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create zone failed: %d", rr.Code)
	}

	select {
	case <-notify:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for Cloudflare webhook delivery")
	}

	mu.Lock()
	ev := got[0]
	mu.Unlock()

	if ev.authHdr != secret {
		t.Fatalf("expected cf-webhook-auth=%q, got %q", secret, ev.authHdr)
	}
	wantSig := "sha256=" + saasutil.HMACSHA256Hex(secret, ev.body)
	if ev.sigHdr != wantSig {
		t.Fatalf("X-Cloudflare-Signature-256 mismatch: got %q, want %q", ev.sigHdr, wantSig)
	}
	if ev.event != "zone.created" {
		t.Fatalf("expected X-Cloudflare-Event=zone.created, got %q", ev.event)
	}
}

func TestSeedCustomCredentialsAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"tokens": []map[string]any{
			{
				"id":    "tok-leaked-cf-01",
				"name":  "Leaked Build Token",
				"token": "cf_custom_seeded_token_42",
			},
		},
		"api_keys": []map[string]any{
			{
				"email": "secops@acme.simverse",
				"key":   "secops_global_api_key_99",
			},
		},
		"zones": []map[string]any{
			{
				"id":     "z0000000000000000000000000000001",
				"name":   "corp.simverse",
				"status": "active",
				"dns_records": []map[string]any{
					{
						"id":      "dns00000000000000000000000000001",
						"type":    "A",
						"name":    "www",
						"content": "198.51.100.10",
						"proxied": true,
					},
				},
				"access_rules": []map[string]any{
					{
						"mode":          "block",
						"notes":         "Seeded blocklist",
						"configuration": map[string]string{"target": "country", "value": "XX"},
					},
				},
				"rulesets": []map[string]any{
					{
						"name":  "Seeded WAF",
						"kind":  "zone",
						"phase": "http_request_firewall_custom",
						"rules": []map[string]any{
							{"action": "block", "expression": `(http.host eq "bad.corp.simverse")`},
						},
					},
				},
			},
		},
		"kv_namespaces": []map[string]any{
			{
				"id":    "kv000000000000000000000000000001",
				"title": "seeded-config",
				"values": map[string]string{
					"maintenance_mode": "false",
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	// Custom seeded Bearer token authenticates.
	rr := doReq(t, h, http.MethodGet, "/client/v4/zones", bearerHeaders("cf_custom_seeded_token_42"), nil)
	if rr.Code != http.StatusOK || len(decodeEnvelope(t, rr)["result"].([]any)) != 1 {
		t.Fatalf("expected 1 seeded zone with seeded Bearer token, got %d: %s", rr.Code, rr.Body.String())
	}

	// Custom seeded Global API Key authenticates.
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones/z0000000000000000000000000000001/dns_records", globalKeyHeaders("secops@acme.simverse", "secops_global_api_key_99"), nil)
	if rr.Code != http.StatusOK || len(decodeEnvelope(t, rr)["result"].([]any)) != 1 {
		t.Fatalf("expected 1 seeded DNS record with seeded Global API Key, got %d: %s", rr.Code, rr.Body.String())
	}

	// Verify seeded KV entry.
	rr = doReq(t, h, http.MethodGet, "/client/v4/accounts/"+DefaultAccountID+"/storage/kv/namespaces/kv000000000000000000000000000001/values/maintenance_mode", defaultBearerHeaders(), nil)
	if rr.Code != http.StatusOK || rr.Body.String() != "false" {
		t.Fatalf("expected seeded KV value 'false', got %d: %q", rr.Code, rr.Body.String())
	}

	// Revoke seeded leaked token via DELETE /client/v4/user/tokens/{id} -> immediately 401.
	rr = doReq(t, h, http.MethodDelete, "/client/v4/user/tokens/tok-leaked-cf-01", defaultGlobalKeyHeaders(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("revoke seeded token failed: %d %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones", bearerHeaders("cf_custom_seeded_token_42"), nil)
	assertCFAuthError(t, rr)

	// Reset clears all seeded state and restores built-in defaults.
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("reset failed: %v", err)
	}
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones", defaultBearerHeaders(), nil)
	if rr.Code != http.StatusOK || len(decodeEnvelope(t, rr)["result"].([]any)) != 0 {
		t.Fatalf("expected 0 zones after Reset, got %d: %s", rr.Code, rr.Body.String())
	}
	// Seeded Global API Key should no longer authenticate after Reset.
	rr = doReq(t, h, http.MethodGet, "/client/v4/zones", globalKeyHeaders("secops@acme.simverse", "secops_global_api_key_99"), nil)
	assertCFAuthError(t, rr)
}

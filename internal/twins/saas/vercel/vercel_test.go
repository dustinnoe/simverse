package vercel

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func newTestTwin(t *testing.T) *Twin {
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
	return tw
}

func doReq(t *testing.T, tw *Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			rdr = strings.NewReader(v)
		case []byte:
			rdr = bytes.NewReader(v)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			rdr = bytes.NewReader(b)
		}
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != nil && headers["Content-Type"] == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, req)
	return rec
}

func bearerHeaders(tok string) map[string]string {
	return map[string]string{
		"Authorization": "Bearer " + tok,
	}
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON (%d): %v; body=%s", rec.Code, err, rec.Body.String())
	}
	return out
}

func assertVercelUnauthorized(t *testing.T, name string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("%s: status = %d, want 401; body=%s", name, rec.Code, rec.Body.String())
	}
	var errResp ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("%s: decode error JSON: %v; body=%s", name, err, rec.Body.String())
	}
	if errResp.Error.Code != "forbidden" || errResp.Error.Message != "Not authorized" {
		t.Fatalf("%s: error = %+v, want {code:forbidden message:\"Not authorized\"}", name, errResp.Error)
	}
}

func TestMetadataAndHealth(t *testing.T) {
	tw := newTestTwin(t)
	if tw.Name() != "vercel" {
		t.Fatalf("Name() = %q, want vercel", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "vercel.simverse" || hosts[1] != "api.vercel.simverse" {
		t.Fatalf("Hostnames() = %v, want [vercel.simverse api.vercel.simverse]", hosts)
	}

	for _, path := range []string{"/", "/health"} {
		rec := doReq(t, tw, http.MethodGet, path, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", path, rec.Code)
		}
		m := decodeMap(t, rec)
		if m["status"] != "ok" || m["service"] != "vercel" {
			t.Fatalf("GET %s body = %v", path, m)
		}
	}
}

func TestAuthenticationAndRevocation(t *testing.T) {
	tw := newTestTwin(t)

	// Missing Authorization header
	assertVercelUnauthorized(t, "missing auth on /v2/user", doReq(t, tw, http.MethodGet, "/v2/user", nil, nil))
	assertVercelUnauthorized(t, "missing auth on /v9/projects", doReq(t, tw, http.MethodGet, "/v9/projects", nil, nil))
	assertVercelUnauthorized(t, "missing auth on /v13/deployments", doReq(t, tw, http.MethodGet, "/v13/deployments", nil, nil))
	assertVercelUnauthorized(t, "missing auth on /v1/webhooks", doReq(t, tw, http.MethodGet, "/v1/webhooks", nil, nil))

	// Wrong schemes: raw token, Token scheme, Basic auth
	assertVercelUnauthorized(t, "raw token without Bearer", doReq(t, tw, http.MethodGet, "/v2/user", nil, map[string]string{
		"Authorization": DefaultAccessToken,
	}))
	assertVercelUnauthorized(t, "Token scheme", doReq(t, tw, http.MethodGet, "/v2/user", nil, map[string]string{
		"Authorization": "Token " + DefaultAccessToken,
	}))
	assertVercelUnauthorized(t, "Basic scheme", doReq(t, tw, http.MethodGet, "/v2/user", nil, map[string]string{
		"Authorization": "Basic dXNlcjpwYXNz",
	}))

	// Unknown Bearer token
	assertVercelUnauthorized(t, "unknown token", doReq(t, tw, http.MethodGet, "/v2/user", nil, bearerHeaders("vercel_unknown_token")))

	// Valid built-in default token
	rec := doReq(t, tw, http.MethodGet, "/v2/user", nil, bearerHeaders(DefaultAccessToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v2/user with default token = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	userResp := decodeMap(t, rec)
	userObj, ok := userResp["user"].(map[string]any)
	if !ok || userObj["id"] != defaultUserID || userObj["username"] != defaultUsername {
		t.Fatalf("unexpected /v2/user body: %v", userResp)
	}

	// Seed custom credential and expired credential
	if err := tw.Seed(context.Background(), map[string]any{
		"tokens": []string{"vercel_seeded_custom_token"},
		"credentials": []map[string]any{
			{
				"id":         "expired-cred",
				"kind":       "bearer",
				"token":      "vercel_expired_token",
				"expires_at": time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339),
			},
		},
	}); err != nil {
		t.Fatalf("seed custom tokens: %v", err)
	}

	rec = doReq(t, tw, http.MethodGet, "/v2/user", nil, bearerHeaders("vercel_seeded_custom_token"))
	if rec.Code != http.StatusOK {
		t.Fatalf("seeded token status = %d, want 200", rec.Code)
	}
	assertVercelUnauthorized(t, "expired token", doReq(t, tw, http.MethodGet, "/v2/user", nil, bearerHeaders("vercel_expired_token")))

	// Revoke custom token -> 401
	revoked, err := tw.AuthStore().RevokeByToken(context.Background(), "vercel_seeded_custom_token")
	if err != nil || !revoked {
		t.Fatalf("RevokeByToken = (%v, %v), want (true, nil)", revoked, err)
	}
	assertVercelUnauthorized(t, "revoked token", doReq(t, tw, http.MethodGet, "/v2/user", nil, bearerHeaders("vercel_seeded_custom_token")))
}

func TestOAuth2TokenExchange(t *testing.T) {
	tw := newTestTwin(t)

	// Invalid client credentials -> 401
	rec := doReq(t, tw, http.MethodPost, "/v2/oauth/access_token", map[string]any{
		"grant_type":    "authorization_code",
		"client_id":     DefaultOAuthClientID,
		"client_secret": "wrong-secret",
		"code":          "code-123",
	}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid oauth client status = %d, want 401", rec.Code)
	}

	// Valid authorization_code exchange -> 200 with minted Bearer access token
	rec = doReq(t, tw, http.MethodPost, "/v2/oauth/access_token", map[string]any{
		"grant_type":    "authorization_code",
		"client_id":     DefaultOAuthClientID,
		"client_secret": DefaultOAuthClientSecret,
		"code":          "code-abc",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("oauth exchange status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	tok, _ := m["access_token"].(string)
	if !strings.HasPrefix(tok, "vcp_sim_") {
		t.Fatalf("access_token = %q, want vcp_sim_ prefix", tok)
	}
	if m["user_id"] != defaultUserID {
		t.Fatalf("user_id = %v, want %s", m["user_id"], defaultUserID)
	}

	// Use minted OAuth Bearer token against /v2/user
	userRec := doReq(t, tw, http.MethodGet, "/v2/user", nil, bearerHeaders(tok))
	if userRec.Code != http.StatusOK {
		t.Fatalf("GET /v2/user with minted oauth token = %d, want 200", userRec.Code)
	}
}

func TestProjectsCRUDAndTeamScoping(t *testing.T) {
	tw := newTestTwin(t)
	h := bearerHeaders(DefaultAccessToken)

	// Seed a team so ?slug= and ?teamId= resolve to the same team
	if err := tw.Seed(context.Background(), map[string]any{
		"teams": []map[string]any{
			{"id": "team_acme", "slug": "acme", "name": "Acme Engineering"},
		},
	}); err != nil {
		t.Fatalf("seed team: %v", err)
	}

	// Missing name -> 400
	rec := doReq(t, tw, http.MethodPost, "/v9/projects", map[string]any{}, h)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("create project empty name status = %d, want 400", rec.Code)
	}

	// Create personal project via /v9/projects
	rec = doReq(t, tw, http.MethodPost, "/v9/projects", map[string]any{
		"name":        "web-portal",
		"framework":   "nextjs",
		"nodeVersion": "22.x",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v9/projects status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	proj := decodeMap(t, rec)
	projID, _ := proj["id"].(string)
	if !strings.HasPrefix(projID, "prj_") {
		t.Fatalf("project id = %q, want prj_ prefix", projID)
	}

	// Duplicate project name in same scope -> 409
	rec = doReq(t, tw, http.MethodPost, "/v9/projects", map[string]any{"name": "web-portal"}, h)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate project status = %d, want 409", rec.Code)
	}

	// Create team-scoped project via /v10/projects?slug=acme (same name allowed in different scope!)
	rec = doReq(t, tw, http.MethodPost, "/v10/projects?slug=acme", map[string]any{
		"name":      "web-portal",
		"framework": "vite",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v10/projects?slug=acme status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	teamProj := decodeMap(t, rec)
	teamProjID, _ := teamProj["id"].(string)
	if teamProj["teamId"] != "team_acme" {
		t.Fatalf("team project teamId = %v, want team_acme", teamProj["teamId"])
	}

	// List personal projects -> only personal project
	rec = doReq(t, tw, http.MethodGet, "/v9/projects?search=web", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v9/projects status = %d, want 200", rec.Code)
	}
	listResp := decodeMap(t, rec)
	items := listResp["projects"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["id"] != projID {
		t.Fatalf("personal projects = %v, want only %s", items, projID)
	}

	// List team projects via ?teamId=team_acme -> only team project
	rec = doReq(t, tw, http.MethodGet, "/v10/projects?teamId=team_acme", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v10/projects?teamId=team_acme status = %d, want 200", rec.Code)
	}
	teamItems := decodeMap(t, rec)["projects"].([]any)
	if len(teamItems) != 1 || teamItems[0].(map[string]any)["id"] != teamProjID {
		t.Fatalf("team projects = %v, want only %s", teamItems, teamProjID)
	}

	// Fetch by name and PATCH
	rec = doReq(t, tw, http.MethodGet, "/v9/projects/web-portal", nil, h)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["id"] != projID {
		t.Fatalf("GET by name failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, tw, http.MethodPatch, "/v9/projects/"+projID, map[string]any{
		"buildCommand":    "npm run build:prod",
		"outputDirectory": ".next",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH project status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	patched := decodeMap(t, rec)
	if patched["buildCommand"] != "npm run build:prod" || patched["outputDirectory"] != ".next" {
		t.Fatalf("unexpected patched project: %v", patched)
	}

	// Delete personal project -> 204, then GET -> 404
	rec = doReq(t, tw, http.MethodDelete, "/v9/projects/"+projID, nil, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE project status = %d, want 204", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/v9/projects/"+projID, nil, h)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET deleted project status = %d, want 404", rec.Code)
	}
}

func TestEnvironmentVariablesCRUD(t *testing.T) {
	tw := newTestTwin(t)
	h := bearerHeaders(DefaultAccessToken)

	// Create project
	rec := doReq(t, tw, http.MethodPost, "/v9/projects", map[string]any{"name": "checkout-ui"}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create project status = %d", rec.Code)
	}
	projID := decodeMap(t, rec)["id"].(string)

	// Invalid target -> 400
	rec = doReq(t, tw, http.MethodPost, "/v10/projects/"+projID+"/env", map[string]any{
		"key":    "API_URL",
		"value":  "https://api.example.com",
		"target": []string{"invalid-env"},
		"type":   "plain",
	}, h)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid env target status = %d, want 400", rec.Code)
	}

	// Create single env var via /v10/projects/{name}/env
	rec = doReq(t, tw, http.MethodPost, "/v10/projects/checkout-ui/env", map[string]any{
		"key":    "DATABASE_URL",
		"value":  "postgres://db.simverse/prod",
		"target": []string{"production", "preview"},
		"type":   "encrypted",
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST env status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	ev := decodeMap(t, rec)
	envID := ev["id"].(string)
	if !strings.HasPrefix(envID, "env_") || ev["key"] != "DATABASE_URL" {
		t.Fatalf("unexpected created env: %v", ev)
	}

	// Duplicate without upsert -> 409
	rec = doReq(t, tw, http.MethodPost, "/v10/projects/"+projID+"/env", map[string]any{
		"key":    "DATABASE_URL",
		"value":  "postgres://new",
		"target": []string{"production"},
		"type":   "encrypted",
	}, h)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate env status = %d, want 409", rec.Code)
	}

	// Upsert updates existing env var
	rec = doReq(t, tw, http.MethodPost, "/v10/projects/"+projID+"/env?upsert=true", map[string]any{
		"key":    "DATABASE_URL",
		"value":  "postgres://db.simverse/prod-v2",
		"target": []string{"production", "preview"},
		"type":   "encrypted",
	}, h)
	if rec.Code != http.StatusCreated || decodeMap(t, rec)["value"] != "postgres://db.simverse/prod-v2" {
		t.Fatalf("upsert env failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Batch create via /v9 alias
	rec = doReq(t, tw, http.MethodPost, "/v9/projects/"+projID+"/env", []map[string]any{
		{"key": "PUBLIC_STAGE", "value": "dev", "target": []string{"development"}, "type": "plain"},
		{"key": "STRIPE_PK", "value": "pk_test_123", "target": []string{"production"}, "type": "plain"},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("batch create env status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	batchResp := decodeMap(t, rec)
	if len(batchResp["created"].([]any)) != 2 {
		t.Fatalf("batch created count = %d, want 2", len(batchResp["created"].([]any)))
	}

	// List filtered by target=development
	rec = doReq(t, tw, http.MethodGet, "/v10/projects/"+projID+"/env?target=development", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET env list status = %d", rec.Code)
	}
	envs := decodeMap(t, rec)["envs"].([]any)
	if len(envs) != 1 || envs[0].(map[string]any)["key"] != "PUBLIC_STAGE" {
		t.Fatalf("filtered envs = %v, want only PUBLIC_STAGE", envs)
	}

	// PATCH env var
	rec = doReq(t, tw, http.MethodPatch, "/v9/projects/"+projID+"/env/"+envID, map[string]any{
		"value":   "postgres://db.simverse/rotated",
		"comment": "rotated secret",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH env status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	patched := decodeMap(t, rec)
	if patched["value"] != "postgres://db.simverse/rotated" || patched["comment"] != "rotated secret" {
		t.Fatalf("unexpected patched env: %v", patched)
	}

	// DELETE env var
	rec = doReq(t, tw, http.MethodDelete, "/v9/projects/"+projID+"/env/"+envID, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE env status = %d, want 200", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/v9/projects/"+projID+"/env/"+envID, nil, h)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET deleted env status = %d, want 404", rec.Code)
	}
}

func TestProjectDomainsCRUD(t *testing.T) {
	tw := newTestTwin(t)
	h := bearerHeaders(DefaultAccessToken)

	rec := doReq(t, tw, http.MethodPost, "/v9/projects", map[string]any{"name": "marketing-site"}, h)
	projID := decodeMap(t, rec)["id"].(string)

	// Invalid domain -> 400
	rec = doReq(t, tw, http.MethodPost, "/v9/projects/"+projID+"/domains", map[string]any{"name": "invalid"}, h)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid domain status = %d, want 400", rec.Code)
	}

	// Add domain
	unverified := false
	rec = doReq(t, tw, http.MethodPost, "/v9/projects/marketing-site/domains", map[string]any{
		"name":     "www.acme.simverse",
		"verified": unverified,
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST domain status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	dom := decodeMap(t, rec)
	if dom["name"] != "www.acme.simverse" || dom["apexName"] != "acme.simverse" || dom["verified"] != false {
		t.Fatalf("unexpected domain: %v", dom)
	}

	// Duplicate domain -> 409
	rec = doReq(t, tw, http.MethodPost, "/v9/projects/"+projID+"/domains", map[string]any{"name": "www.acme.simverse"}, h)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate domain status = %d, want 409", rec.Code)
	}

	// Verify domain
	rec = doReq(t, tw, http.MethodPost, "/v9/projects/"+projID+"/domains/www.acme.simverse/verify", nil, h)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["verified"] != true {
		t.Fatalf("verify domain failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// List & get domain
	rec = doReq(t, tw, http.MethodGet, "/v9/projects/"+projID+"/domains?verified=true", nil, h)
	if rec.Code != http.StatusOK || len(decodeMap(t, rec)["domains"].([]any)) != 1 {
		t.Fatalf("list domains failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, tw, http.MethodGet, "/v9/projects/"+projID+"/domains/www.acme.simverse", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("get domain status = %d, want 200", rec.Code)
	}

	// Delete domain
	rec = doReq(t, tw, http.MethodDelete, "/v9/projects/"+projID+"/domains/www.acme.simverse", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete domain status = %d, want 200", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/v9/projects/"+projID+"/domains/www.acme.simverse", nil, h)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("get deleted domain status = %d, want 404", rec.Code)
	}
}

func TestDeploymentsAndSignedWebhooks(t *testing.T) {
	tw := newTestTwin(t)
	h := bearerHeaders(DefaultAccessToken)

	type receivedEvent struct {
		EventType string
		Signature string
		Body      []byte
		Envelope  WebhookEventEnvelope
	}
	var mu sync.Mutex
	var events []receivedEvent

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var env WebhookEventEnvelope
		_ = json.Unmarshal(body, &env)
		mu.Lock()
		events = append(events, receivedEvent{
			EventType: env.Type,
			Signature: r.Header.Get("x-vercel-signature"),
			Body:      body,
			Envelope:  env,
		})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Create project
	rec := doReq(t, tw, http.MethodPost, "/v9/projects", map[string]any{"name": "payments-web"}, h)
	projID := decodeMap(t, rec)["id"].(string)

	// Create webhook subscribed to deployment events
	webhookSecret := "vercel_test_hmac_secret_42"
	rec = doReq(t, tw, http.MethodPost, "/v1/webhooks", map[string]any{
		"url":        srv.URL,
		"events":     []string{"deployment.created", "deployment.succeeded", "deployment.canceled"},
		"projectIds": []string{projID},
		"secret":     webhookSecret,
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/webhooks status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	hook := decodeMap(t, rec)
	hookID := hook["id"].(string)
	if !strings.HasPrefix(hookID, "hook_") {
		t.Fatalf("hook id = %q, want hook_ prefix", hookID)
	}

	// List & get webhook
	rec = doReq(t, tw, http.MethodGet, "/v1/webhooks", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/webhooks status = %d", rec.Code)
	}
	var hookList []Webhook
	if err := json.Unmarshal(rec.Body.Bytes(), &hookList); err != nil || len(hookList) != 1 {
		t.Fatalf("GET /v1/webhooks list = %v, err=%v", hookList, err)
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/webhooks/"+hookID, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/webhooks/%s status = %d", hookID, rec.Code)
	}

	// 1) Create READY deployment -> should fire deployment.created AND deployment.succeeded
	rec = doReq(t, tw, http.MethodPost, "/v13/deployments", map[string]any{
		"name":       "payments-web",
		"project":    projID,
		"target":     "production",
		"readyState": "READY",
		"meta":       map[string]string{"gitCommitSha": "abc1234"},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v13/deployments status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	dep1 := decodeMap(t, rec)
	dep1ID := dep1["id"].(string)
	if !strings.HasPrefix(dep1ID, "dpl_") || dep1["readyState"] != "READY" {
		t.Fatalf("unexpected deployment: %v", dep1)
	}
	if depURL, _ := dep1["url"].(string); !strings.HasSuffix(depURL, ".vercel.simverse") {
		t.Fatalf("unexpected deployment url: %q", depURL)
	}

	// 2) Create BUILDING deployment -> fires deployment.created, then cancel via PATCH /v12/deployments/{id}/cancel -> CANCELED + deployment.canceled
	rec = doReq(t, tw, http.MethodPost, "/v13/deployments", map[string]any{
		"name":       "payments-web",
		"project":    projID,
		"target":     "preview",
		"readyState": "BUILDING",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST building deployment status = %d", rec.Code)
	}
	dep2ID := decodeMap(t, rec)["id"].(string)

	rec = doReq(t, tw, http.MethodPatch, "/v12/deployments/"+dep2ID+"/cancel", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH cancel deployment status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	canceledDep := decodeMap(t, rec)
	if canceledDep["readyState"] != "CANCELED" || canceledDep["state"] != "CANCELED" {
		t.Fatalf("expected CANCELED state, got %v", canceledDep)
	}

	// Wait briefly for async webhook deliveries (4 events total: created+succeeded, created, canceled)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(events)
		mu.Unlock()
		if n >= 4 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	mu.Lock()
	gotEvents := append([]receivedEvent(nil), events...)
	mu.Unlock()

	if len(gotEvents) != 4 {
		t.Fatalf("received %d webhook events, want 4", len(gotEvents))
	}
	counts := map[string]int{}
	for _, ev := range gotEvents {
		counts[ev.EventType]++
		wantSig := saasutil.HMACSHA1Hex(webhookSecret, ev.Body)
		if ev.Signature != wantSig {
			t.Fatalf("event %s x-vercel-signature = %q, want %q", ev.EventType, ev.Signature, wantSig)
		}
	}
	if counts["deployment.created"] != 2 || counts["deployment.succeeded"] != 1 || counts["deployment.canceled"] != 1 {
		t.Fatalf("unexpected event counts: %v", counts)
	}

	// Filter deployments via GET /v6/deployments?state=CANCELED&projectId=...
	rec = doReq(t, tw, http.MethodGet, "/v6/deployments?projectId="+projID+"&state=CANCELED", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v6/deployments status = %d", rec.Code)
	}
	deps := decodeMap(t, rec)["deployments"].([]any)
	if len(deps) != 1 || deps[0].(map[string]any)["id"] != dep2ID {
		t.Fatalf("filtered deployments = %v, want only %s", deps, dep2ID)
	}

	// Get & Delete deployment
	rec = doReq(t, tw, http.MethodGet, "/v13/deployments/"+dep1ID, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v13/deployments/%s status = %d", dep1ID, rec.Code)
	}
	rec = doReq(t, tw, http.MethodDelete, "/v13/deployments/"+dep1ID, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /v13/deployments/%s status = %d", dep1ID, rec.Code)
	}
	delResp := decodeMap(t, rec)
	if delResp["uid"] != dep1ID || delResp["state"] != "DELETED" {
		t.Fatalf("unexpected delete deployment response: %v", delResp)
	}
	rec = doReq(t, tw, http.MethodGet, "/v13/deployments/"+dep1ID, nil, h)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET deleted deployment status = %d, want 404", rec.Code)
	}

	// Delete webhook -> 204
	rec = doReq(t, tw, http.MethodDelete, "/v1/webhooks/"+hookID, nil, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE webhook status = %d, want 204", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/webhooks/"+hookID, nil, h)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET deleted webhook status = %d, want 404", rec.Code)
	}

	// Verify webhook deliveries were recorded
	deliveries, err := tw.WebhookDeliveries(context.Background())
	if err != nil {
		t.Fatalf("WebhookDeliveries: %v", err)
	}
	if len(deliveries) < 4 {
		t.Fatalf("recorded deliveries = %d, want >= 4", len(deliveries))
	}
}

func TestSeedAndReset(t *testing.T) {
	tw := newTestTwin(t)
	ctx := context.Background()

	seedData := map[string]any{
		"tokens": []string{"vercel_scenario_token_99"},
		"user": map[string]any{
			"id":       "usr_alice",
			"username": "alice",
			"name":     "Alice Chen",
			"email":    "alice@acme.simverse",
		},
		"teams": []map[string]any{
			{"id": "team_sec", "slug": "secops", "name": "SecOps Team"},
		},
		"projects": []map[string]any{
			{
				"id":        "prj_portal",
				"name":      "secops-portal",
				"framework": "nextjs",
				"teamSlug":  "secops",
				"env": []map[string]any{
					{
						"id":     "env_jwt",
						"key":    "JWT_SECRET",
						"value":  "super-secret-value",
						"target": []string{"production"},
						"type":   "encrypted",
					},
				},
				"domains": []map[string]any{
					{"name": "portal.acme.simverse", "verified": true},
				},
			},
		},
		"deployments": []map[string]any{
			{
				"id":         "dpl_initial_01",
				"project":    "prj_portal",
				"target":     "production",
				"readyState": "READY",
			},
		},
		"webhooks": []map[string]any{
			{
				"id":       "hook_audit",
				"url":      "https://collector.simverse/vercel",
				"events":   []string{"deployment.created"},
				"teamSlug": "secops",
				"secret":   "seed_secret",
			},
		},
	}

	if err := tw.Seed(ctx, seedData); err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	h := bearerHeaders("vercel_scenario_token_99")

	// Verify seeded user
	rec := doReq(t, tw, http.MethodGet, "/v2/user", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v2/user status = %d", rec.Code)
	}
	if decodeMap(t, rec)["user"].(map[string]any)["username"] != "alice" {
		t.Fatalf("expected seeded user alice, got %s", rec.Body.String())
	}

	// Verify seeded project, env, domain, deployment, webhook via ?slug=secops
	rec = doReq(t, tw, http.MethodGet, "/v9/projects/secops-portal?slug=secops", nil, h)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["id"] != "prj_portal" {
		t.Fatalf("seeded project check failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, tw, http.MethodGet, "/v10/projects/prj_portal/env?teamId=team_sec", nil, h)
	if rec.Code != http.StatusOK || len(decodeMap(t, rec)["envs"].([]any)) != 1 {
		t.Fatalf("seeded envs check failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, tw, http.MethodGet, "/v9/projects/prj_portal/domains?teamId=team_sec", nil, h)
	if rec.Code != http.StatusOK || len(decodeMap(t, rec)["domains"].([]any)) != 1 {
		t.Fatalf("seeded domains check failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, tw, http.MethodGet, "/v13/deployments/dpl_initial_01?slug=secops", nil, h)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["readyState"] != "READY" {
		t.Fatalf("seeded deployment check failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/webhooks/hook_audit?teamId=team_sec", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("seeded webhook check failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Reset clears seeded token and domain records, default token still works
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	assertVercelUnauthorized(t, "seeded token after reset", doReq(t, tw, http.MethodGet, "/v2/user", nil, h))

	defaultH := bearerHeaders(DefaultAccessToken)
	rec = doReq(t, tw, http.MethodGet, "/v9/projects/prj_portal", nil, defaultH)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("seeded project after reset status = %d, want 404", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/v2/user", nil, defaultH)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["user"].(map[string]any)["id"] != defaultUserID {
		t.Fatalf("default user after reset failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

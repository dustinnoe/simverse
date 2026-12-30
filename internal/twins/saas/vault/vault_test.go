package vault

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
)

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://:memory:")
	if err != nil {
		t.Fatalf("open memory store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func newTestTwin(t *testing.T) (*Twin, *core.TelemetryBus) {
	t.Helper()
	tw := New("simverse", newTestStore(t))
	bus := core.NewTelemetryBus(200)
	tw.SetTelemetryBus(bus)
	return tw, bus
}

func doReq(t *testing.T, h http.Handler, method, target string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		switch b := body.(type) {
		case string:
			rdr = strings.NewReader(b)
		default:
			raw, err := json.Marshal(b)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			rdr = bytes.NewReader(raw)
		}
	}
	req := httptest.NewRequest(method, target, rdr)
	if body != nil && (headers == nil || headers["Content-Type"] == "") {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func vaultTokenHdr(tok string) map[string]string {
	return map[string]string{"X-Vault-Token": tok}
}

func bearerHdr(tok string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + tok}
}

func assertVaultErrorStatus(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int) vaultErrorResponse {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("expected status %d, got %d: %s", wantStatus, rec.Code, rec.Body.String())
	}
	var env vaultErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode vault error JSON: %v (%s)", err, rec.Body.String())
	}
	return env
}

func hasSecurityAction(bus *core.TelemetryBus, action string) bool {
	events := bus.Query(core.TelemetryFilter{Source: "vault", Category: "security", Limit: 100})
	for _, ev := range events {
		if a, ok := ev.Fields["action"].(string); ok && a == action {
			return true
		}
	}
	return false
}

func TestMetadataHealthAndMounts(t *testing.T) {
	tw, _ := newTestTwin(t)

	if tw.Name() != "vault" {
		t.Fatalf("expected name vault, got %q", tw.Name())
	}
	wantHosts := []string{"vault.simverse", "secrets.simverse"}
	if got := tw.Hostnames(); !slices.Equal(got, wantHosts) {
		t.Fatalf("expected hostnames %v, got %v", wantHosts, got)
	}

	h := tw.Handler()

	// Unauthenticated /v1/sys/health -> 200 active
	rec := doReq(t, h, http.MethodGet, "https://vault.simverse/v1/sys/health", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /v1/sys/health, got %d: %s", rec.Code, rec.Body.String())
	}
	var health map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if health["initialized"] != true || health["sealed"] != false {
		t.Fatalf("unexpected health payload: %+v", health)
	}

	// Unauthenticated /v1/sys/seal-status -> 200
	rec = doReq(t, h, http.MethodGet, "https://vault.simverse/v1/sys/seal-status", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /v1/sys/seal-status, got %d", rec.Code)
	}

	// Authenticated /v1/sys/mounts -> lists secret/, pki/, transit/
	rec = doReq(t, h, http.MethodGet, "https://vault.simverse/v1/sys/mounts", nil, vaultTokenHdr(DefaultRootToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /v1/sys/mounts, got %d: %s", rec.Code, rec.Body.String())
	}
	var mountsResp struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &mountsResp); err != nil {
		t.Fatalf("decode mounts: %v", err)
	}
	for _, m := range []string{"secret/", "pki/", "transit/", "sys/"} {
		if _, ok := mountsResp.Data[m]; !ok {
			t.Fatalf("expected mount %q in %+v", m, mountsResp.Data)
		}
	}
}

func TestAuthTokensAppRoleAndRevocation(t *testing.T) {
	tw, bus := newTestTwin(t)
	h := tw.Handler()

	// Missing token -> 403
	rec := doReq(t, h, http.MethodGet, "https://vault.simverse/v1/sys/mounts", nil, nil)
	errResp := assertVaultErrorStatus(t, rec, http.StatusForbidden)
	if len(errResp.Errors) == 0 {
		t.Fatalf("expected non-empty errors slice on missing token")
	}

	// Invalid token -> 403
	rec = doReq(t, h, http.MethodGet, "https://vault.simverse/v1/auth/token/lookup-self", nil, vaultTokenHdr("hvs.bogus"))
	assertVaultErrorStatus(t, rec, http.StatusForbidden)

	// Default root token works with both X-Vault-Token and Authorization: Bearer
	for _, hdrs := range []map[string]string{vaultTokenHdr(DefaultRootToken), bearerHdr(DefaultRootToken)} {
		rec = doReq(t, h, http.MethodGet, "https://vault.simverse/v1/auth/token/lookup-self", nil, hdrs)
		if rec.Code != http.StatusOK {
			t.Fatalf("lookup-self expected 200 with %v, got %d: %s", hdrs, rec.Code, rec.Body.String())
		}
		var resp struct {
			Data map[string]any `json:"data"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp.Data["id"] != DefaultRootToken || resp.Data["display_name"] != "root" {
			t.Fatalf("unexpected lookup-self data: %+v", resp.Data)
		}
	}

	// AppRole login with invalid credentials -> 403
	rec = doReq(t, h, http.MethodPost, "https://vault.simverse/v1/auth/approle/login", map[string]any{
		"role_id":   DefaultAppRoleID,
		"secret_id": "wrong-secret",
	}, nil)
	assertVaultErrorStatus(t, rec, http.StatusForbidden)

	// AppRole login with default credentials -> returns client_token
	rec = doReq(t, h, http.MethodPost, "https://vault.simverse/v1/auth/approle/login", map[string]any{
		"role_id":   DefaultAppRoleID,
		"secret_id": DefaultAppRoleSecretID,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("approle login expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var loginResp struct {
		Auth struct {
			ClientToken string   `json:"client_token"`
			Policies    []string `json:"policies"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &loginResp); err != nil {
		t.Fatalf("decode approle login: %v", err)
	}
	if !strings.HasPrefix(loginResp.Auth.ClientToken, "hvs.") {
		t.Fatalf("expected hvs. client_token, got %q", loginResp.Auth.ClientToken)
	}

	// AppRole token works via Bearer auth
	rec = doReq(t, h, http.MethodGet, "https://vault.simverse/v1/auth/token/lookup-self", nil, bearerHdr(loginResp.Auth.ClientToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for approle token lookup-self, got %d", rec.Code)
	}

	// Create child token via POST /v1/auth/token/create
	rec = doReq(t, h, http.MethodPost, "https://vault.simverse/v1/auth/token/create", map[string]any{
		"policies":     []string{"ci-deploy"},
		"display_name": "ci-runner",
		"ttl":          "1h",
		"meta":         map[string]string{"env": "prod"},
	}, vaultTokenHdr(DefaultRootToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("token create expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var createResp struct {
		Auth struct {
			ClientToken string   `json:"client_token"`
			Policies    []string `json:"policies"`
		} `json:"auth"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &createResp)
	ciTok := createResp.Auth.ClientToken
	if ciTok == "" || !slices.Equal(createResp.Auth.Policies, []string{"ci-deploy"}) {
		t.Fatalf("unexpected token create response: %+v", createResp)
	}

	// Revoke ciTok via POST /v1/auth/token/revoke -> 204 + telemetry
	rec = doReq(t, h, http.MethodPost, "https://vault.simverse/v1/auth/token/revoke", map[string]any{
		"token": ciTok,
	}, vaultTokenHdr(DefaultRootToken))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("token revoke expected 204, got %d: %s", rec.Code, rec.Body.String())
	}
	if !hasSecurityAction(bus, "token_revoke") {
		t.Fatalf("expected security telemetry event for token_revoke")
	}

	// Revoked token is rejected with 403
	rec = doReq(t, h, http.MethodGet, "https://vault.simverse/v1/auth/token/lookup-self", nil, vaultTokenHdr(ciTok))
	assertVaultErrorStatus(t, rec, http.StatusForbidden)

	// Self-revoke the AppRole token via POST /v1/auth/token/revoke-self -> 204 + telemetry
	rec = doReq(t, h, http.MethodPost, "https://vault.simverse/v1/auth/token/revoke-self", nil, vaultTokenHdr(loginResp.Auth.ClientToken))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("token revoke-self expected 204, got %d: %s", rec.Code, rec.Body.String())
	}
	if !hasSecurityAction(bus, "token_revoke_self") {
		t.Fatalf("expected security telemetry event for token_revoke_self")
	}
	rec = doReq(t, h, http.MethodGet, "https://vault.simverse/v1/auth/token/lookup-self", nil, vaultTokenHdr(loginResp.Auth.ClientToken))
	assertVaultErrorStatus(t, rec, http.StatusForbidden)
}

func TestSystemSealUnsealAndTelemetry(t *testing.T) {
	tw, bus := newTestTwin(t)
	h := tw.Handler()
	auth := vaultTokenHdr(DefaultRootToken)

	// Seal Vault -> 204 + telemetry
	rec := doReq(t, h, http.MethodPost, "https://vault.simverse/v1/sys/seal", nil, auth)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 from /v1/sys/seal, got %d: %s", rec.Code, rec.Body.String())
	}
	if !hasSecurityAction(bus, "seal") {
		t.Fatalf("expected security telemetry event for seal")
	}

	// /v1/sys/health returns 503 with sealed: true
	rec = doReq(t, h, http.MethodGet, "https://vault.simverse/v1/sys/health", nil, nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 from /v1/sys/health when sealed, got %d", rec.Code)
	}
	var health map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &health)
	if health["sealed"] != true {
		t.Fatalf("expected sealed=true in health response: %+v", health)
	}

	// /v1/sys/seal-status returns 200 with sealed: true
	rec = doReq(t, h, http.MethodGet, "https://vault.simverse/v1/sys/seal-status", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /v1/sys/seal-status, got %d", rec.Code)
	}
	var ss map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &ss)
	if ss["sealed"] != true {
		t.Fatalf("expected sealed=true in seal-status: %+v", ss)
	}

	// All engine & auth requests return 503 while sealed
	sealedChecks := []struct {
		method string
		path   string
		body   any
		hdrs   map[string]string
	}{
		{http.MethodGet, "/v1/sys/mounts", nil, auth},
		{http.MethodPost, "/v1/secret/data/app/db", map[string]any{"data": map[string]any{"k": "v"}}, auth},
		{http.MethodGet, "/v1/pki/ca/pem", nil, nil},
		{http.MethodPost, "/v1/pki/issue/web", map[string]any{"common_name": "a.simverse"}, auth},
		{http.MethodPost, "/v1/transit/keys/app", nil, auth},
		{http.MethodPost, "/v1/auth/approle/login", map[string]any{"role_id": DefaultAppRoleID, "secret_id": DefaultAppRoleSecretID}, nil},
	}
	for _, sc := range sealedChecks {
		rec = doReq(t, h, sc.method, "https://vault.simverse"+sc.path, sc.body, sc.hdrs)
		assertVaultErrorStatus(t, rec, http.StatusServiceUnavailable)
	}

	// Unseal with invalid key -> 400
	rec = doReq(t, h, http.MethodPost, "https://vault.simverse/v1/sys/unseal", map[string]any{
		"key": "wrong-unseal-key",
	}, nil)
	assertVaultErrorStatus(t, rec, http.StatusBadRequest)

	// Unseal with default key (unauthenticated) -> 200 + telemetry
	rec = doReq(t, h, http.MethodPost, "https://vault.simverse/v1/sys/unseal", map[string]any{
		"key": DefaultUnsealKey,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /v1/sys/unseal, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &ss)
	if ss["sealed"] != false {
		t.Fatalf("expected sealed=false after unseal: %+v", ss)
	}
	if !hasSecurityAction(bus, "unseal") {
		t.Fatalf("expected security telemetry event for unseal")
	}

	// Health returns 200 again and engines work
	rec = doReq(t, h, http.MethodGet, "https://vault.simverse/v1/sys/health", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /v1/sys/health after unseal, got %d", rec.Code)
	}
}

func TestKVv2Engine(t *testing.T) {
	tw, bus := newTestTwin(t)
	h := tw.Handler()
	auth := vaultTokenHdr(DefaultRootToken)

	// Write v1
	rec := doReq(t, h, http.MethodPost, "https://vault.simverse/v1/secret/data/prod/db", map[string]any{
		"data": map[string]any{"username": "app", "password": "v1-password"},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("KV write v1 expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var writeResp struct {
		Data struct {
			Version int `json:"version"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &writeResp)
	if writeResp.Data.Version != 1 {
		t.Fatalf("expected version 1, got %d", writeResp.Data.Version)
	}
	if !hasSecurityAction(bus, "secret_write") {
		t.Fatalf("expected secret_write telemetry event")
	}

	// CAS mismatch fails with 400
	rec = doReq(t, h, http.MethodPost, "https://vault.simverse/v1/secret/data/prod/db", map[string]any{
		"options": map[string]any{"cas": 99},
		"data":    map[string]any{"username": "app", "password": "bad-cas"},
	}, auth)
	assertVaultErrorStatus(t, rec, http.StatusBadRequest)

	// Write v2 with valid CAS=1
	rec = doReq(t, h, http.MethodPost, "https://vault.simverse/v1/secret/data/prod/db", map[string]any{
		"options": map[string]any{"cas": 1},
		"data":    map[string]any{"username": "app", "password": "v2-password"},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("KV write v2 expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &writeResp)
	if writeResp.Data.Version != 2 {
		t.Fatalf("expected version 2, got %d", writeResp.Data.Version)
	}

	// Write sibling secret for listing tests
	rec = doReq(t, h, http.MethodPost, "https://vault.simverse/v1/secret/data/prod/api", map[string]any{
		"data": map[string]any{"key": "api-123"},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("KV write sibling expected 200, got %d", rec.Code)
	}

	// Read latest (v2) and explicit ?version=1
	rec = doReq(t, h, http.MethodGet, "https://vault.simverse/v1/secret/data/prod/db", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("KV get latest expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var readResp struct {
		Data struct {
			Data     map[string]any `json:"data"`
			Metadata struct {
				Version   int  `json:"version"`
				Destroyed bool `json:"destroyed"`
			} `json:"metadata"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &readResp)
	if readResp.Data.Data["password"] != "v2-password" || readResp.Data.Metadata.Version != 2 {
		t.Fatalf("unexpected v2 read: %+v", readResp)
	}

	rec = doReq(t, h, http.MethodGet, "https://vault.simverse/v1/secret/data/prod/db?version=1", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("KV get v1 expected 200, got %d", rec.Code)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &readResp)
	if readResp.Data.Data["password"] != "v1-password" || readResp.Data.Metadata.Version != 1 {
		t.Fatalf("unexpected v1 read: %+v", readResp)
	}

	// Metadata GET
	rec = doReq(t, h, http.MethodGet, "https://vault.simverse/v1/secret/metadata/prod/db", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("KV metadata get expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var metaResp struct {
		Data struct {
			CurrentVersion int            `json:"current_version"`
			Versions       map[string]any `json:"versions"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &metaResp)
	if metaResp.Data.CurrentVersion != 2 || len(metaResp.Data.Versions) != 2 {
		t.Fatalf("unexpected metadata: %+v", metaResp)
	}

	// List top-level via LIST method and subfolder via ?list=true
	rec = doReq(t, h, "LIST", "https://vault.simverse/v1/secret/metadata/", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("KV LIST root expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &listResp)
	if !slices.Equal(listResp.Data.Keys, []string{"prod/"}) {
		t.Fatalf("expected root keys [prod/], got %v", listResp.Data.Keys)
	}

	rec = doReq(t, h, http.MethodGet, "https://vault.simverse/v1/secret/metadata/prod?list=true", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("KV list prod expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &listResp)
	if !slices.Equal(listResp.Data.Keys, []string{"api", "db"}) {
		t.Fatalf("expected prod keys [api db], got %v", listResp.Data.Keys)
	}

	// Soft delete latest (v2) via DELETE /v1/secret/data/prod/db
	rec = doReq(t, h, http.MethodDelete, "https://vault.simverse/v1/secret/data/prod/db", nil, auth)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("KV delete expected 204, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://vault.simverse/v1/secret/data/prod/db", nil, auth)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after soft delete of latest, got %d", rec.Code)
	}
	// Undelete v2
	rec = doReq(t, h, http.MethodPost, "https://vault.simverse/v1/secret/undelete/prod/db", map[string]any{
		"versions": []int{2},
	}, auth)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("KV undelete expected 204, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://vault.simverse/v1/secret/data/prod/db", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 after undelete, got %d", rec.Code)
	}

	// Destroy v1 permanently
	rec = doReq(t, h, http.MethodPost, "https://vault.simverse/v1/secret/destroy/prod/db", map[string]any{
		"versions": []int{1},
	}, auth)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("KV destroy expected 204, got %d", rec.Code)
	}
	if !hasSecurityAction(bus, "secret_destroy") {
		t.Fatalf("expected secret_destroy telemetry event")
	}
	rec = doReq(t, h, http.MethodGet, "https://vault.simverse/v1/secret/data/prod/db?version=1", nil, auth)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for destroyed v1, got %d", rec.Code)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &readResp)
	if !readResp.Data.Metadata.Destroyed {
		t.Fatalf("expected destroyed=true in v1 metadata, got %+v", readResp)
	}
	// v2 still readable
	rec = doReq(t, h, http.MethodGet, "https://vault.simverse/v1/secret/data/prod/db?version=2", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected v2 still readable after destroying v1, got %d", rec.Code)
	}
}

func TestPKIEngineRealX509AndRevocation(t *testing.T) {
	tw, bus := newTestTwin(t)
	h := tw.Handler()
	auth := vaultTokenHdr(DefaultRootToken)

	// Unauthenticated CA PEM fetch
	rec := doReq(t, h, http.MethodGet, "https://vault.simverse/v1/pki/ca/pem", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/pki/ca/pem expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	caPEM := rec.Body.Bytes()
	caBlock, _ := pem.Decode(caPEM)
	if caBlock == nil {
		t.Fatalf("invalid CA PEM: %s", string(caPEM))
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	if !caCert.IsCA {
		t.Fatalf("expected CA cert to have IsCA=true")
	}

	// Issue real signed leaf certificate
	rec = doReq(t, h, http.MethodPost, "https://vault.simverse/v1/pki/issue/web-servers", map[string]any{
		"common_name": "api.simverse",
		"alt_names":   "www.simverse, edge.simverse",
		"ip_sans":     "10.10.0.50",
		"ttl":         "24h",
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/pki/issue/web-servers expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var issueResp struct {
		Data struct {
			Certificate    string   `json:"certificate"`
			IssuingCA      string   `json:"issuing_ca"`
			CAChain        []string `json:"ca_chain"`
			PrivateKey     string   `json:"private_key"`
			PrivateKeyType string   `json:"private_key_type"`
			SerialNumber   string   `json:"serial_number"`
			Expiration     int64    `json:"expiration"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &issueResp); err != nil {
		t.Fatalf("decode pki issue: %v", err)
	}
	if issueResp.Data.SerialNumber == "" || issueResp.Data.PrivateKey == "" || issueResp.Data.Expiration == 0 {
		t.Fatalf("incomplete pki issue response: %+v", issueResp.Data)
	}
	if !hasSecurityAction(bus, "pki_issue") {
		t.Fatalf("expected pki_issue telemetry event")
	}

	// Parse and cryptographically verify leaf cert against CA cert
	leafBlock, _ := pem.Decode([]byte(issueResp.Data.Certificate))
	if leafBlock == nil {
		t.Fatalf("invalid leaf cert PEM")
	}
	leafCert, err := x509.ParseCertificate(leafBlock.Bytes)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}
	if leafCert.Subject.CommonName != "api.simverse" {
		t.Fatalf("expected CN api.simverse, got %q", leafCert.Subject.CommonName)
	}
	for _, wantDNS := range []string{"api.simverse", "www.simverse", "edge.simverse"} {
		if !slices.Contains(leafCert.DNSNames, wantDNS) {
			t.Fatalf("expected DNS SAN %q in %v", wantDNS, leafCert.DNSNames)
		}
	}
	keyBlock, _ := pem.Decode([]byte(issueResp.Data.PrivateKey))
	if keyBlock == nil {
		t.Fatalf("invalid private key PEM")
	}
	if _, err := x509.ParseECPrivateKey(keyBlock.Bytes); err != nil {
		t.Fatalf("parse EC private key: %v", err)
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatalf("failed to add CA PEM to pool")
	}
	if _, err := leafCert.Verify(x509.VerifyOptions{
		Roots:   roots,
		DNSName: "www.simverse",
	}); err != nil {
		t.Fatalf("leaf cert failed X.509 verification against Vault CA: %v", err)
	}

	// List certs via GET /v1/pki/certs?list=true
	rec = doReq(t, h, http.MethodGet, "https://vault.simverse/v1/pki/certs?list=true", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/pki/certs?list=true expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &listResp)
	if !slices.Contains(listResp.Data.Keys, issueResp.Data.SerialNumber) {
		t.Fatalf("expected issued serial %q in %v", issueResp.Data.SerialNumber, listResp.Data.Keys)
	}

	// Revoke certificate
	rec = doReq(t, h, http.MethodPost, "https://vault.simverse/v1/pki/revoke", map[string]any{
		"serial_number": issueResp.Data.SerialNumber,
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/pki/revoke expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var revResp struct {
		Data struct {
			RevocationTime        int64  `json:"revocation_time"`
			RevocationTimeRFC3339 string `json:"revocation_time_rfc3339"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &revResp)
	if revResp.Data.RevocationTime == 0 || revResp.Data.RevocationTimeRFC3339 == "" {
		t.Fatalf("expected revocation timestamps, got %+v", revResp.Data)
	}
	if !hasSecurityAction(bus, "pki_revoke") {
		t.Fatalf("expected pki_revoke telemetry event")
	}

	// Reading cert shows revoked=true
	rec = doReq(t, h, http.MethodGet, "https://vault.simverse/v1/pki/cert/"+issueResp.Data.SerialNumber, nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/pki/cert/{serial} expected 200, got %d", rec.Code)
	}
	var certResp struct {
		Data struct {
			Revoked        bool  `json:"revoked"`
			RevocationTime int64 `json:"revocation_time"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &certResp)
	if !certResp.Data.Revoked || certResp.Data.RevocationTime == 0 {
		t.Fatalf("expected revoked cert state, got %+v", certResp.Data)
	}
}

func TestTransitEngineAESGCMAndRotation(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	auth := vaultTokenHdr(DefaultRootToken)

	// Create transit key
	rec := doReq(t, h, http.MethodPost, "https://vault.simverse/v1/transit/keys/payments", map[string]any{
		"type": "aes256-gcm96",
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("create transit key expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	plainRaw := "card-4111-1111-1111-1111"
	plainB64 := base64.StdEncoding.EncodeToString([]byte(plainRaw))

	// Encrypt twice under v1 -> distinct ciphertexts with vault:v1: prefix
	enc := func(keyName, pt, ctx string) string {
		t.Helper()
		payload := map[string]any{"plaintext": pt}
		if ctx != "" {
			payload["context"] = ctx
		}
		r := doReq(t, h, http.MethodPost, "https://vault.simverse/v1/transit/encrypt/"+keyName, payload, auth)
		if r.Code != http.StatusOK {
			t.Fatalf("encrypt expected 200, got %d: %s", r.Code, r.Body.String())
		}
		var out struct {
			Data struct {
				Ciphertext string `json:"ciphertext"`
			} `json:"data"`
		}
		_ = json.Unmarshal(r.Body.Bytes(), &out)
		return out.Data.Ciphertext
	}

	ctV1A := enc("payments", plainB64, "")
	ctV1B := enc("payments", plainB64, "")
	if !strings.HasPrefix(ctV1A, "vault:v1:") || !strings.HasPrefix(ctV1B, "vault:v1:") {
		t.Fatalf("expected vault:v1: prefix, got %q and %q", ctV1A, ctV1B)
	}
	if ctV1A == ctV1B {
		t.Fatalf("expected unique random nonces per encryption")
	}

	// Rotate key -> v2
	rec = doReq(t, h, http.MethodPost, "https://vault.simverse/v1/transit/keys/payments/rotate", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var keyResp struct {
		Data struct {
			LatestVersion int `json:"latest_version"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &keyResp)
	if keyResp.Data.LatestVersion != 2 {
		t.Fatalf("expected latest_version=2, got %d", keyResp.Data.LatestVersion)
	}

	// Encrypt under v2
	ctV2 := enc("payments", plainB64, "")
	if !strings.HasPrefix(ctV2, "vault:v2:") {
		t.Fatalf("expected vault:v2: prefix, got %q", ctV2)
	}

	// Decrypt BOTH v1 and v2 ciphertexts
	for _, ct := range []string{ctV1A, ctV2} {
		rec = doReq(t, h, http.MethodPost, "https://vault.simverse/v1/transit/decrypt/payments", map[string]any{
			"ciphertext": ct,
		}, auth)
		if rec.Code != http.StatusOK {
			t.Fatalf("decrypt %q expected 200, got %d: %s", ct, rec.Code, rec.Body.String())
		}
		var decResp struct {
			Data struct {
				Plaintext string `json:"plaintext"`
			} `json:"data"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &decResp)
		if decResp.Data.Plaintext != plainB64 {
			t.Fatalf("plaintext mismatch: want %q, got %q", plainB64, decResp.Data.Plaintext)
		}
	}

	// Rewrap v1 -> v2
	rec = doReq(t, h, http.MethodPost, "https://vault.simverse/v1/transit/rewrap/payments", map[string]any{
		"ciphertext": ctV1A,
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("rewrap expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var rewrapResp struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &rewrapResp)
	if !strings.HasPrefix(rewrapResp.Data.Ciphertext, "vault:v2:") {
		t.Fatalf("expected rewrapped vault:v2:, got %q", rewrapResp.Data.Ciphertext)
	}

	// Tampered ciphertext fails AES-GCM authentication with 400
	tampered := ctV2[:len(ctV2)-2] + "AA"
	if tampered == ctV2 {
		tampered = ctV2[:len(ctV2)-2] + "BB"
	}
	rec = doReq(t, h, http.MethodPost, "https://vault.simverse/v1/transit/decrypt/payments", map[string]any{
		"ciphertext": tampered,
	}, auth)
	assertVaultErrorStatus(t, rec, http.StatusBadRequest)
}

func TestPersistenceReloadSeedResetAndNilStore(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	tw1 := New("simverse", st)

	// Empty seed succeeds cleanly
	if err := tw1.Seed(ctx, map[string]any{}); err != nil {
		t.Fatalf("empty seed failed: %v", err)
	}

	// Full seed with custom credentials, secrets, transit key, PKI cert
	err := tw1.Seed(ctx, map[string]any{
		"root_token": "hvs.custom-seeded-root",
		"unseal_key": "custom-unseal-42",
		"tokens": []any{
			map[string]any{
				"token":        "hvs.ci-seeded",
				"display_name": "ci",
				"policies":     []string{"ci-read"},
			},
		},
		"approles": []map[string]any{
			{
				"role_name": "payments-svc",
				"role_id":   "pay-role",
				"secret_id": "pay-secret",
				"policies":  []string{"payments"},
			},
		},
		"secrets": map[string]any{
			"app/stripe": map[string]any{"api_key": "sk_live_seeded"},
		},
		"transit_keys": []string{"pii-key"},
		"pki_certs": []map[string]any{
			{"role": "internal", "common_name": "db.internal.simverse"},
		},
	})
	if err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	// Fetch CA PEM and encrypt with transit key on tw1
	caBefore := doReq(t, tw1.Handler(), http.MethodGet, "https://vault.simverse/v1/pki/ca/pem", nil, nil).Body.String()
	encRec := doReq(t, tw1.Handler(), http.MethodPost, "https://vault.simverse/v1/transit/encrypt/pii-key", map[string]any{
		"plaintext": base64.StdEncoding.EncodeToString([]byte("ssn-123-45-6789")),
	}, vaultTokenHdr("hvs.custom-seeded-root"))
	if encRec.Code != http.StatusOK {
		t.Fatalf("encrypt before reload expected 200, got %d: %s", encRec.Code, encRec.Body.String())
	}
	var encOut struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	_ = json.Unmarshal(encRec.Body.Bytes(), &encOut)

	// Reload: construct brand-new Twin over the same store
	tw2 := New("simverse", st)
	h2 := tw2.Handler()

	// CA PEM matches identically across reload
	caAfter := doReq(t, h2, http.MethodGet, "https://vault.simverse/v1/pki/ca/pem", nil, nil).Body.String()
	if caBefore != caAfter {
		t.Fatalf("expected persisted PKI CA to survive reload")
	}

	// Seeded token, AppRole, KV secret, and transit key all survive reload
	rec := doReq(t, h2, http.MethodGet, "https://vault.simverse/v1/secret/data/app/stripe", nil, vaultTokenHdr("hvs.ci-seeded"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected seeded secret after reload, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, h2, http.MethodPost, "https://vault.simverse/v1/auth/approle/login", map[string]any{
		"role_id":   "pay-role",
		"secret_id": "pay-secret",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected seeded approle login after reload, got %d", rec.Code)
	}

	rec = doReq(t, h2, http.MethodPost, "https://vault.simverse/v1/transit/decrypt/pii-key", map[string]any{
		"ciphertext": encOut.Data.Ciphertext,
	}, vaultTokenHdr("hvs.custom-seeded-root"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected transit decrypt after reload, got %d: %s", rec.Code, rec.Body.String())
	}

	// Seal and unseal using custom seeded unseal_key
	rec = doReq(t, h2, http.MethodPost, "https://vault.simverse/v1/sys/seal", nil, vaultTokenHdr("hvs.custom-seeded-root"))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("seal expected 204, got %d", rec.Code)
	}
	rec = doReq(t, h2, http.MethodPost, "https://vault.simverse/v1/sys/unseal", map[string]any{"key": DefaultUnsealKey}, nil)
	assertVaultErrorStatus(t, rec, http.StatusBadRequest)
	rec = doReq(t, h2, http.MethodPost, "https://vault.simverse/v1/sys/unseal", map[string]any{"key": "custom-unseal-42"}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("unseal with seeded key expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// Reset wipes seeded records and restores defaults
	if err := tw2.Reset(ctx); err != nil {
		t.Fatalf("reset failed: %v", err)
	}
	rec = doReq(t, h2, http.MethodGet, "https://vault.simverse/v1/secret/data/app/stripe", nil, vaultTokenHdr(DefaultRootToken))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after reset, got %d", rec.Code)
	}
	rec = doReq(t, h2, http.MethodGet, "https://vault.simverse/v1/auth/token/lookup-self", nil, vaultTokenHdr("hvs.custom-seeded-root"))
	assertVaultErrorStatus(t, rec, http.StatusForbidden)

	// Works cleanly when store is nil (in-memory mode)
	memTwin := New("", nil)
	if !slices.Equal(memTwin.Hostnames(), []string{"vault.simverse", "secrets.simverse"}) {
		t.Fatalf("expected default tld simverse, got %v", memTwin.Hostnames())
	}
	if err := memTwin.Seed(ctx, map[string]any{
		"secrets": map[string]any{"mem/key": map[string]any{"val": "ok"}},
	}); err != nil {
		t.Fatalf("nil-store seed failed: %v", err)
	}
	rec = doReq(t, memTwin.Handler(), http.MethodGet, "https://vault.simverse/v1/secret/data/mem/key", nil, vaultTokenHdr(DefaultRootToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("nil-store KV read expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if err := memTwin.Reset(ctx); err != nil {
		t.Fatalf("nil-store reset failed: %v", err)
	}
	rec = doReq(t, memTwin.Handler(), http.MethodGet, "https://vault.simverse/v1/secret/data/mem/key", nil, vaultTokenHdr(DefaultRootToken))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("nil-store KV read after reset expected 404, got %d", rec.Code)
	}
}

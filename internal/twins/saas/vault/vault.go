package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time verification that Twin satisfies core.SaaSTwin and core.TelemetryAware.
var (
	_ core.SaaSTwin       = (*Twin)(nil)
	_ core.TelemetryAware = (*Twin)(nil)
)

// Twin implements the HashiCorp Vault Secrets, PKI & Transit Control Plane SaaS twin.
type Twin struct {
	tld       string
	db        *recordBackend
	telemetry *core.TelemetryBus
	mu        sync.Mutex
}

// New creates a new HashiCorp Vault SaaS twin backed by the unified Simverse store (or in-memory if st == nil).
func New(tld string, st *store.Store) *Twin {
	tld = strings.TrimSpace(tld)
	if tld == "" {
		tld = "simverse"
	}
	return &Twin{
		tld: tld,
		db:  newRecordBackend(st, "vault"),
	}
}

// Name returns the canonical Simverse SaaS twin name.
func (t *Twin) Name() string { return "vault" }

// Hostnames returns the virtual hostnames routed to this twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"vault." + t.tld,
		"secrets." + t.tld,
	}
}

// Handler returns the HTTP handler serving Vault HTTP API v1 endpoints.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// SetTelemetryBus attaches the shared Simverse TelemetryBus.
func (t *Twin) SetTelemetryBus(bus *core.TelemetryBus) {
	t.mu.Lock()
	t.telemetry = bus
	t.mu.Unlock()
}

func (t *Twin) emitSecurityEvent(severity, message string, fields map[string]any) {
	t.mu.Lock()
	bus := t.telemetry
	t.mu.Unlock()
	if bus == nil {
		return
	}
	bus.Publish(core.TelemetryEvent{
		Source:   "vault",
		Category: "security",
		Severity: severity,
		Protocol: "https",
		Message:  message,
		Fields:   fields,
	})
}

// Reset clears all persisted Vault records, restoring default unsealed state and credentials.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.db.ClearTwin(ctx)
}

func defaultRootTokenRecord() TokenRecord {
	now := time.Now().UTC()
	return TokenRecord{
		ID:           DefaultRootToken,
		Accessor:     "hmac-simverse-root-accessor",
		DisplayName:  "root",
		Policies:     []string{"root"},
		EntityID:     "entity-simverse-root",
		Path:         "auth/token/root",
		TokenType:    "service",
		Orphan:       true,
		Renewable:    false,
		CreationTime: now.Unix(),
		CreationTTL:  0,
		IssueTime:    now.Format(time.RFC3339),
	}
}

func defaultAppRoleRecord() AppRoleRecord {
	return AppRoleRecord{
		RoleName: "simverse",
		RoleID:   DefaultAppRoleID,
		SecretID: DefaultAppRoleSecretID,
		Policies: []string{"default", "simverse-app"},
		TokenTTL: 3600,
	}
}

func (t *Twin) loadSysStateLocked(ctx context.Context) (SysState, error) {
	var st SysState
	err := t.db.Get(ctx, kindSysState, "state", &st)
	if errors.Is(err, store.ErrNotFound) {
		return SysState{
			Initialized: true,
			Sealed:      false,
			UnsealKeys:  []string{DefaultUnsealKey},
			ClusterName: clusterName,
			ClusterID:   clusterID,
		}, nil
	}
	if err != nil {
		return SysState{}, err
	}
	if !st.Initialized {
		st.Initialized = true
	}
	if len(st.UnsealKeys) == 0 {
		st.UnsealKeys = []string{DefaultUnsealKey}
	}
	if st.ClusterName == "" {
		st.ClusterName = clusterName
	}
	if st.ClusterID == "" {
		st.ClusterID = clusterID
	}
	return st, nil
}

// Seed populates initial Vault credentials (tokens, AppRoles, unseal keys), seal state,
// KV v2 secrets, PKI CA/certificates, and Transit keys.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, err := t.ensurePKICALocked(ctx); err != nil {
		return fmt.Errorf("init vault pki ca: %w", err)
	}
	if data == nil {
		return nil
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedToken struct {
		ID          string            `json:"id"`
		Token       string            `json:"token"`
		DisplayName string            `json:"display_name"`
		Policies    []string          `json:"policies"`
		Meta        map[string]string `json:"meta"`
		TTL         any               `json:"ttl"`
		Renewable   *bool             `json:"renewable"`
		Orphan      *bool             `json:"orphan"`
	}
	type seedAppRole struct {
		RoleName string   `json:"role_name"`
		Name     string   `json:"name"`
		RoleID   string   `json:"role_id"`
		SecretID string   `json:"secret_id"`
		Policies []string `json:"policies"`
		TokenTTL any      `json:"token_ttl"`
	}
	type seedAuth struct {
		RootToken string        `json:"root_token"`
		Tokens    []any         `json:"tokens"`
		AppRoles  []seedAppRole `json:"approles"`
	}
	type seedPKICert struct {
		Role       string `json:"role"`
		CommonName string `json:"common_name"`
		AltNames   any    `json:"alt_names"`
		IPSans     any    `json:"ip_sans"`
		TTL        any    `json:"ttl"`
		KeyType    string `json:"key_type"`
	}
	type seedTransitKey struct {
		Name       string `json:"name"`
		Type       string `json:"type"`
		Exportable bool   `json:"exportable"`
	}

	var seed struct {
		RootToken   string        `json:"root_token"`
		UnsealKey   string        `json:"unseal_key"`
		UnsealKeys  []string      `json:"unseal_keys"`
		Sealed      *bool         `json:"sealed"`
		Auth        *seedAuth     `json:"auth"`
		Tokens      []any         `json:"tokens"`
		AppRoles    []seedAppRole `json:"approles"`
		Secrets     any           `json:"secrets"`
		TransitKeys []any         `json:"transit_keys"`
		PKICerts    []seedPKICert `json:"pki_certs"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode vault seed: %w", err)
	}

	// 1. System state (seal state & unseal keys)
	sysState, err := t.loadSysStateLocked(ctx)
	if err != nil {
		return err
	}
	var customUnsealKeys []string
	if k := strings.TrimSpace(seed.UnsealKey); k != "" {
		customUnsealKeys = append(customUnsealKeys, k)
	}
	for _, k := range seed.UnsealKeys {
		if k = strings.TrimSpace(k); k != "" {
			customUnsealKeys = append(customUnsealKeys, k)
		}
	}
	if len(customUnsealKeys) > 0 {
		sysState.UnsealKeys = customUnsealKeys
	}
	if seed.Sealed != nil {
		sysState.Sealed = *seed.Sealed
	}
	if err := t.db.Put(ctx, kindSysState, "state", sysState); err != nil {
		return err
	}

	// 2. Tokens (root_token, tokens[], auth.tokens[])
	now := time.Now().UTC()
	addRootTok := func(tok string) error {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			return nil
		}
		tr := TokenRecord{
			ID:           tok,
			Accessor:     saasutil.RandomID("hmac-", 12),
			DisplayName:  "root",
			Policies:     []string{"root"},
			EntityID:     "entity-simverse-root",
			Path:         "auth/token/root",
			TokenType:    "service",
			Orphan:       true,
			Renewable:    false,
			CreationTime: now.Unix(),
			IssueTime:    now.Format(time.RFC3339),
		}
		return t.db.Put(ctx, kindToken, tr.ID, tr)
	}
	if err := addRootTok(seed.RootToken); err != nil {
		return err
	}
	if seed.Auth != nil {
		if err := addRootTok(seed.Auth.RootToken); err != nil {
			return err
		}
	}

	allTokens := append([]any(nil), seed.Tokens...)
	if seed.Auth != nil {
		allTokens = append(allTokens, seed.Auth.Tokens...)
	}
	for _, item := range allTokens {
		switch v := item.(type) {
		case string:
			tok := strings.TrimSpace(v)
			if tok == "" {
				continue
			}
			tr := TokenRecord{
				ID:           tok,
				Accessor:     saasutil.RandomID("hmac-", 12),
				DisplayName:  "seeded-token",
				Policies:     []string{"default"},
				EntityID:     store.NewUUIDv7(),
				Path:         "auth/token/create",
				TokenType:    "service",
				Orphan:       true,
				Renewable:    true,
				CreationTime: now.Unix(),
				IssueTime:    now.Format(time.RFC3339),
			}
			if err := t.db.Put(ctx, kindToken, tr.ID, tr); err != nil {
				return err
			}
		case map[string]any:
			b, _ := json.Marshal(v)
			var stTok seedToken
			if err := json.Unmarshal(b, &stTok); err != nil {
				return err
			}
			tokID := strings.TrimSpace(stTok.Token)
			if tokID == "" {
				tokID = strings.TrimSpace(stTok.ID)
			}
			if tokID == "" {
				tokID = saasutil.RandomID("hvs.", 16)
			}
			policies := stTok.Policies
			if len(policies) == 0 {
				policies = []string{"default"}
			}
			displayName := strings.TrimSpace(stTok.DisplayName)
			if displayName == "" {
				displayName = "token"
			}
			renewable := true
			if stTok.Renewable != nil {
				renewable = *stTok.Renewable
			}
			orphan := true
			if stTok.Orphan != nil {
				orphan = *stTok.Orphan
			}
			var ttlSecs int
			var expTime string
			if stTok.TTL != nil {
				d := parseVaultDuration(stTok.TTL, 0)
				if d > 0 {
					ttlSecs = int(d.Seconds())
					expTime = now.Add(d).Format(time.RFC3339)
				}
			}
			tr := TokenRecord{
				ID:           tokID,
				Accessor:     saasutil.RandomID("hmac-", 12),
				DisplayName:  displayName,
				Policies:     policies,
				Meta:         stTok.Meta,
				EntityID:     store.NewUUIDv7(),
				Path:         "auth/token/create",
				TokenType:    "service",
				Orphan:       orphan,
				Renewable:    renewable,
				CreationTime: now.Unix(),
				CreationTTL:  ttlSecs,
				IssueTime:    now.Format(time.RFC3339),
				ExpireTime:   expTime,
			}
			if err := t.db.Put(ctx, kindToken, tr.ID, tr); err != nil {
				return err
			}
		}
	}

	// 3. AppRoles
	allRoles := append([]seedAppRole(nil), seed.AppRoles...)
	if seed.Auth != nil {
		allRoles = append(allRoles, seed.Auth.AppRoles...)
	}
	for _, sr := range allRoles {
		roleID := strings.TrimSpace(sr.RoleID)
		secretID := strings.TrimSpace(sr.SecretID)
		if roleID == "" || secretID == "" {
			continue
		}
		roleName := strings.TrimSpace(sr.RoleName)
		if roleName == "" {
			roleName = strings.TrimSpace(sr.Name)
		}
		if roleName == "" {
			roleName = roleID
		}
		policies := sr.Policies
		if len(policies) == 0 {
			policies = []string{"default"}
		}
		ttl := int(parseVaultDuration(sr.TokenTTL, time.Hour).Seconds())
		ar := AppRoleRecord{
			RoleName: roleName,
			RoleID:   roleID,
			SecretID: secretID,
			Policies: policies,
			TokenTTL: ttl,
		}
		if err := t.db.Put(ctx, kindAppRole, ar.RoleID, ar); err != nil {
			return err
		}
	}

	// 4. KV v2 Secrets (supports map[path]map[string]any OR []{path, data})
	if seed.Secrets != nil {
		switch sv := seed.Secrets.(type) {
		case map[string]any:
			paths := make([]string, 0, len(sv))
			for p := range sv {
				paths = append(paths, p)
			}
			sort.Strings(paths)
			for _, p := range paths {
				secPath := normalizeSecretPath(p)
				if secPath == "" {
					continue
				}
				if m, ok := sv[p].(map[string]any); ok {
					if _, err := t.writeKVSecretLocked(ctx, secPath, m, nil); err != nil {
						return err
					}
				}
			}
		case []any:
			for _, item := range sv {
				if m, ok := item.(map[string]any); ok {
					secPath := normalizeSecretPath(saasutil.StringParam(m, "path"))
					if secPath == "" {
						continue
					}
					if d, ok := m["data"].(map[string]any); ok {
						if _, err := t.writeKVSecretLocked(ctx, secPath, d, nil); err != nil {
							return err
						}
					}
				}
			}
		}
	}

	// 5. Transit Keys
	for _, item := range seed.TransitKeys {
		switch tk := item.(type) {
		case string:
			if name := strings.TrimSpace(tk); name != "" {
				if _, err := t.createTransitKeyLocked(ctx, name, "aes256-gcm96", false); err != nil {
					return err
				}
			}
		case map[string]any:
			b, _ := json.Marshal(tk)
			var stk seedTransitKey
			if err := json.Unmarshal(b, &stk); err != nil {
				return err
			}
			if name := strings.TrimSpace(stk.Name); name != "" {
				if _, err := t.createTransitKeyLocked(ctx, name, stk.Type, stk.Exportable); err != nil {
					return err
				}
			}
		}
	}

	// 6. Optional pre-issued PKI certs
	for _, sc := range seed.PKICerts {
		cn := strings.TrimSpace(sc.CommonName)
		if cn == "" {
			continue
		}
		role := strings.TrimSpace(sc.Role)
		if role == "" {
			role = "default"
		}
		altNames := parseStringListParam(sc.AltNames)
		ipSANs := parseStringListParam(sc.IPSans)
		ttl := parseVaultDuration(sc.TTL, 30*24*time.Hour)
		if _, _, err := t.issuePKICertLocked(ctx, role, cn, altNames, ipSANs, ttl, sc.KeyType); err != nil {
			return err
		}
	}

	return nil
}

// ---------- HTTP Helpers ----------

func writeVaultError(w http.ResponseWriter, status int, msgs ...string) {
	errs := msgs
	if errs == nil {
		errs = []string{}
	}
	saasutil.WriteJSON(w, status, vaultErrorResponse{Errors: errs})
}

func writeVaultData(w http.ResponseWriter, status int, data any) {
	saasutil.WriteJSON(w, status, vaultResponse{
		RequestID:     store.NewUUIDv7(),
		LeaseID:       "",
		Renewable:     false,
		LeaseDuration: 0,
		Data:          data,
		WrapInfo:      nil,
		Warnings:      nil,
		Auth:          nil,
	})
}

func writeVaultAuth(w http.ResponseWriter, status int, auth *authInfo) {
	saasutil.WriteJSON(w, status, vaultResponse{
		RequestID:     store.NewUUIDv7(),
		LeaseID:       "",
		Renewable:     false,
		LeaseDuration: 0,
		Data:          nil,
		WrapInfo:      nil,
		Warnings:      nil,
		Auth:          auth,
	})
}

func extractVaultToken(r *http.Request) string {
	if tok := strings.TrimSpace(r.Header.Get("X-Vault-Token")); tok != "" {
		return tok
	}
	if tok, ok := saasutil.ExtractBearer(r); ok {
		return strings.TrimSpace(tok)
	}
	return ""
}

func (t *Twin) validateTokenLocked(ctx context.Context, token string) (TokenRecord, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return TokenRecord{}, false
	}
	var tr TokenRecord
	err := t.db.Get(ctx, kindToken, token, &tr)
	if err == nil {
		if tr.Revoked || tr.IsExpired() {
			return TokenRecord{}, false
		}
		return tr, true
	}
	if errors.Is(err, store.ErrNotFound) && token == DefaultRootToken {
		return defaultRootTokenRecord(), true
	}
	return TokenRecord{}, false
}

func (t *Twin) authenticate(r *http.Request) (TokenRecord, bool, bool) {
	rawTok := extractVaultToken(r)
	if rawTok == "" {
		return TokenRecord{}, false, true
	}
	t.mu.Lock()
	tr, ok := t.validateTokenLocked(r.Context(), rawTok)
	t.mu.Unlock()
	return tr, ok, false
}

// ---------- Routing ----------

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	// Basic top-level health endpoint
	if path == "/" || path == "/health" {
		t.mu.Lock()
		st, err := t.loadSysStateLocked(r.Context())
		t.mu.Unlock()
		if err != nil {
			writeVaultError(w, http.StatusInternalServerError, err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"service": "vault",
			"sealed":  st.Sealed,
		})
		return
	}

	// Unauthenticated system status & unseal endpoints (work even when sealed!)
	switch path {
	case "/v1/sys/health":
		t.handleSysHealth(w, r)
		return
	case "/v1/sys/seal-status":
		t.handleSysSealStatus(w, r)
		return
	case "/v1/sys/unseal":
		t.handleSysUnseal(w, r)
		return
	}

	// All remaining /v1/* endpoints require Vault to be unsealed.
	t.mu.Lock()
	sysState, err := t.loadSysStateLocked(r.Context())
	t.mu.Unlock()
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if sysState.Sealed {
		writeVaultError(w, http.StatusServiceUnavailable, "Vault is sealed")
		return
	}

	// Unauthenticated engine/login endpoints when unsealed
	switch path {
	case "/v1/pki/ca/pem":
		t.handlePKICAPEM(w, r)
		return
	case "/v1/auth/approle/login":
		t.handleAppRoleLogin(w, r)
		return
	}

	// All other /v1/* endpoints require a valid Vault token.
	if !strings.HasPrefix(path, "/v1/") {
		writeVaultError(w, http.StatusNotFound, "unsupported path")
		return
	}

	tok, ok, missing := t.authenticate(r)
	if !ok {
		if missing {
			writeVaultError(w, http.StatusForbidden, "missing client token")
		} else {
			writeVaultError(w, http.StatusForbidden, "permission denied")
		}
		return
	}

	switch {
	case path == "/v1/sys/seal":
		t.handleSysSeal(w, r, tok)
	case path == "/v1/sys/mounts":
		t.handleSysMounts(w, r)
	case strings.HasPrefix(path, "/v1/auth/token/"):
		t.handleAuthToken(w, r, strings.TrimPrefix(path, "/v1/auth/token/"), tok)
	case path == "/v1/secret" || strings.HasPrefix(path, "/v1/secret/"):
		t.handleKV(w, r, strings.TrimPrefix(path, "/v1/secret"), tok)
	case strings.HasPrefix(path, "/v1/pki/"):
		t.handlePKI(w, r, strings.TrimPrefix(path, "/v1/pki/"), tok)
	case strings.HasPrefix(path, "/v1/transit/"):
		t.handleTransit(w, r, strings.TrimPrefix(path, "/v1/transit/"))
	default:
		writeVaultError(w, http.StatusNotFound, "unsupported path")
	}
}

// ---------- System Endpoints (/v1/sys/*) ----------

func (t *Twin) handleSysHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
		return
	}
	t.mu.Lock()
	st, err := t.loadSysStateLocked(r.Context())
	t.mu.Unlock()
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}
	status := http.StatusOK
	if st.Sealed {
		status = http.StatusServiceUnavailable
	}
	payload := map[string]any{
		"initialized":                  st.Initialized,
		"sealed":                       st.Sealed,
		"standby":                      false,
		"performance_standby":          false,
		"replication_performance_mode": "disabled",
		"replication_dr_mode":          "disabled",
		"server_time_utc":              time.Now().UTC().Unix(),
		"version":                      vaultVersion,
		"cluster_name":                 st.ClusterName,
		"cluster_id":                   st.ClusterID,
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		return
	}
	saasutil.WriteJSON(w, status, payload)
}

func sealStatusPayload(st SysState) map[string]any {
	return map[string]any{
		"type":          "shamir",
		"initialized":   st.Initialized,
		"sealed":        st.Sealed,
		"t":             1,
		"n":             1,
		"progress":      0,
		"nonce":         "",
		"version":       vaultVersion,
		"build_date":    "2026-01-01T00:00:00Z",
		"migration":     false,
		"cluster_name":  st.ClusterName,
		"cluster_id":    st.ClusterID,
		"recovery_seal": false,
		"storage_type":  "raft",
	}
}

func (t *Twin) handleSysSealStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
		return
	}
	t.mu.Lock()
	st, err := t.loadSysStateLocked(r.Context())
	t.mu.Unlock()
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, sealStatusPayload(st))
}

func (t *Twin) handleSysSeal(w http.ResponseWriter, r *http.Request, tok TokenRecord) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
		return
	}
	t.mu.Lock()
	st, err := t.loadSysStateLocked(r.Context())
	if err != nil {
		t.mu.Unlock()
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}
	st.Sealed = true
	err = t.db.Put(r.Context(), kindSysState, "state", st)
	t.mu.Unlock()
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	t.emitSecurityEvent("critical", "Vault sealed", map[string]any{
		"action": "seal",
		"actor":  tok.DisplayName,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleSysUnseal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
		return
	}
	var body struct {
		Key   string `json:"key"`
		Reset bool   `json:"reset"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeVaultError(w, http.StatusBadRequest, "failed to parse JSON input")
		return
	}

	t.mu.Lock()
	st, err := t.loadSysStateLocked(r.Context())
	if err != nil {
		t.mu.Unlock()
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if body.Reset {
		t.mu.Unlock()
		saasutil.WriteJSON(w, http.StatusOK, sealStatusPayload(st))
		return
	}

	key := strings.TrimSpace(body.Key)
	if key == "" {
		t.mu.Unlock()
		writeVaultError(w, http.StatusBadRequest, "unseal key is required")
		return
	}
	validKey := false
	for _, k := range st.UnsealKeys {
		if k == key {
			validKey = true
			break
		}
	}
	if !validKey {
		t.mu.Unlock()
		writeVaultError(w, http.StatusBadRequest, "invalid unseal key")
		return
	}

	wasSealed := st.Sealed
	st.Sealed = false
	err = t.db.Put(r.Context(), kindSysState, "state", st)
	t.mu.Unlock()
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if wasSealed {
		t.emitSecurityEvent("warn", "Vault unsealed", map[string]any{
			"action": "unseal",
		})
	}
	saasutil.WriteJSON(w, http.StatusOK, sealStatusPayload(st))
}

func (t *Twin) handleSysMounts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
		return
	}
	mounts := map[string]any{
		"secret/": map[string]any{
			"type":        "kv",
			"description": "key/value secret storage",
			"accessor":    "kv_simverse_secret",
			"options":     map[string]string{"version": "2"},
			"local":       false,
			"seal_wrap":   false,
		},
		"pki/": map[string]any{
			"type":        "pki",
			"description": "PKI secrets engine",
			"accessor":    "pki_simverse_pki",
			"options":     nil,
			"local":       false,
			"seal_wrap":   false,
		},
		"transit/": map[string]any{
			"type":        "transit",
			"description": "Transit encryption secrets engine",
			"accessor":    "transit_simverse_transit",
			"options":     nil,
			"local":       false,
			"seal_wrap":   false,
		},
		"sys/": map[string]any{
			"type":        "system",
			"description": "system endpoints used for control, policy and debugging",
			"accessor":    "system_simverse_sys",
			"options":     nil,
			"local":       false,
			"seal_wrap":   false,
		},
	}

	resp := map[string]any{
		"request_id":     store.NewUUIDv7(),
		"lease_id":       "",
		"renewable":      false,
		"lease_duration": 0,
		"data":           mounts,
		"wrap_info":      nil,
		"warnings":       nil,
		"auth":           nil,
	}
	for k, v := range mounts {
		resp[k] = v
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

// ---------- Auth Endpoints (/v1/auth/*) ----------

func (t *Twin) handleAppRoleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
		return
	}
	var body struct {
		RoleID   string `json:"role_id"`
		SecretID string `json:"secret_id"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeVaultError(w, http.StatusBadRequest, "failed to parse JSON input")
		return
	}
	roleID := strings.TrimSpace(body.RoleID)
	secretID := strings.TrimSpace(body.SecretID)
	if roleID == "" || secretID == "" {
		writeVaultError(w, http.StatusBadRequest, "missing role_id or secret_id")
		return
	}

	t.mu.Lock()
	var ar AppRoleRecord
	err := t.db.Get(r.Context(), kindAppRole, roleID, &ar)
	if errors.Is(err, store.ErrNotFound) && roleID == DefaultAppRoleID {
		ar = defaultAppRoleRecord()
		err = nil
	}
	if err != nil || ar.SecretID != secretID {
		t.mu.Unlock()
		writeVaultError(w, http.StatusForbidden, "invalid role or secret ID")
		return
	}

	now := time.Now().UTC()
	ttlSecs := ar.TokenTTL
	if ttlSecs <= 0 {
		ttlSecs = 3600
	}
	policies := append([]string(nil), ar.Policies...)
	if len(policies) == 0 {
		policies = []string{"default"}
	}
	tr := TokenRecord{
		ID:           saasutil.RandomID("hvs.", 16),
		Accessor:     saasutil.RandomID("hmac-", 12),
		DisplayName:  "approle-" + ar.RoleName,
		Policies:     policies,
		Meta:         map[string]string{"role_name": ar.RoleName},
		EntityID:     store.NewUUIDv7(),
		Path:         "auth/approle/login",
		TokenType:    "service",
		Orphan:       true,
		Renewable:    true,
		CreationTime: now.Unix(),
		CreationTTL:  ttlSecs,
		IssueTime:    now.Format(time.RFC3339),
		ExpireTime:   now.Add(time.Duration(ttlSecs) * time.Second).Format(time.RFC3339),
	}
	err = t.db.Put(r.Context(), kindToken, tr.ID, tr)
	t.mu.Unlock()
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeVaultAuth(w, http.StatusOK, &authInfo{
		ClientToken:   tr.ID,
		Accessor:      tr.Accessor,
		Policies:      tr.Policies,
		TokenPolicies: tr.Policies,
		Metadata:      tr.Meta,
		LeaseDuration: tr.CreationTTL,
		Renewable:     tr.Renewable,
		EntityID:      tr.EntityID,
		TokenType:     tr.TokenType,
		Orphan:        tr.Orphan,
	})
}

func (t *Twin) handleAuthToken(w http.ResponseWriter, r *http.Request, action string, caller TokenRecord) {
	action = strings.Trim(action, "/")
	switch action {
	case "create":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
			return
		}
		t.handleTokenCreate(w, r, caller)
	case "lookup-self":
		if r.Method != http.MethodGet {
			writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
			return
		}
		t.handleTokenLookupSelf(w, caller)
	case "revoke":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
			return
		}
		t.handleTokenRevoke(w, r, caller)
	case "revoke-self":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
			return
		}
		t.handleTokenRevokeSelf(w, r, caller)
	default:
		writeVaultError(w, http.StatusNotFound, "unsupported token auth path")
	}
}

func (t *Twin) handleTokenCreate(w http.ResponseWriter, r *http.Request, caller TokenRecord) {
	var body struct {
		ID          string            `json:"id"`
		Policies    []string          `json:"policies"`
		Meta        map[string]string `json:"meta"`
		DisplayName string            `json:"display_name"`
		TTL         any               `json:"ttl"`
		Renewable   *bool             `json:"renewable"`
		NoParent    bool              `json:"no_parent"`
	}
	// Body is optional in Vault's /v1/auth/token/create
	_ = saasutil.DecodeJSON(r, &body)

	now := time.Now().UTC()
	tokID := strings.TrimSpace(body.ID)
	if tokID == "" {
		tokID = saasutil.RandomID("hvs.", 16)
	}
	policies := body.Policies
	if len(policies) == 0 {
		policies = append([]string(nil), caller.Policies...)
		if len(policies) == 0 {
			policies = []string{"default"}
		}
	}
	displayName := strings.TrimSpace(body.DisplayName)
	if displayName == "" {
		displayName = "token"
	}
	renewable := true
	if body.Renewable != nil {
		renewable = *body.Renewable
	}
	ttlDur := parseVaultDuration(body.TTL, time.Hour)
	ttlSecs := int(ttlDur.Seconds())

	tr := TokenRecord{
		ID:           tokID,
		Accessor:     saasutil.RandomID("hmac-", 12),
		DisplayName:  displayName,
		Policies:     policies,
		Meta:         body.Meta,
		EntityID:     store.NewUUIDv7(),
		Path:         "auth/token/create",
		TokenType:    "service",
		Orphan:       body.NoParent,
		Renewable:    renewable,
		CreationTime: now.Unix(),
		CreationTTL:  ttlSecs,
		IssueTime:    now.Format(time.RFC3339),
		ExpireTime:   now.Add(ttlDur).Format(time.RFC3339),
	}

	t.mu.Lock()
	err := t.db.Put(r.Context(), kindToken, tr.ID, tr)
	t.mu.Unlock()
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeVaultAuth(w, http.StatusOK, &authInfo{
		ClientToken:   tr.ID,
		Accessor:      tr.Accessor,
		Policies:      tr.Policies,
		TokenPolicies: tr.Policies,
		Metadata:      tr.Meta,
		LeaseDuration: tr.CreationTTL,
		Renewable:     tr.Renewable,
		EntityID:      tr.EntityID,
		TokenType:     tr.TokenType,
		Orphan:        tr.Orphan,
	})
}

func (t *Twin) handleTokenLookupSelf(w http.ResponseWriter, caller TokenRecord) {
	var expVal any
	if caller.ExpireTime != "" {
		expVal = caller.ExpireTime
	}
	writeVaultData(w, http.StatusOK, map[string]any{
		"accessor":      caller.Accessor,
		"creation_time": caller.CreationTime,
		"creation_ttl":  caller.CreationTTL,
		"display_name":  caller.DisplayName,
		"entity_id":     caller.EntityID,
		"expire_time":   expVal,
		"id":            caller.ID,
		"issue_time":    caller.IssueTime,
		"meta":          customMetadataOrNil(caller.Meta),
		"orphan":        caller.Orphan,
		"path":          caller.Path,
		"policies":      caller.Policies,
		"renewable":     caller.Renewable,
		"ttl":           caller.RemainingTTL(),
		"type":          caller.TokenType,
	})
}

func (t *Twin) revokeTokenLocked(ctx context.Context, token string) (TokenRecord, bool, error) {
	token = strings.TrimSpace(token)
	var tr TokenRecord
	err := t.db.Get(ctx, kindToken, token, &tr)
	if errors.Is(err, store.ErrNotFound) {
		if token == DefaultRootToken {
			tr = defaultRootTokenRecord()
		} else {
			return TokenRecord{}, false, nil
		}
	} else if err != nil {
		return TokenRecord{}, false, err
	}
	tr.Revoked = true
	tr.RevokedAt = store.NowUTC()
	if err := t.db.Put(ctx, kindToken, tr.ID, tr); err != nil {
		return TokenRecord{}, false, err
	}
	return tr, true, nil
}

func (t *Twin) handleTokenRevoke(w http.ResponseWriter, r *http.Request, caller TokenRecord) {
	var body struct {
		Token string `json:"token"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeVaultError(w, http.StatusBadRequest, "failed to parse JSON input")
		return
	}
	target := strings.TrimSpace(body.Token)
	if target == "" {
		writeVaultError(w, http.StatusBadRequest, "missing token to revoke")
		return
	}

	t.mu.Lock()
	tr, existed, err := t.revokeTokenLocked(r.Context(), target)
	t.mu.Unlock()
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if existed {
		t.emitSecurityEvent("warn", fmt.Sprintf("Vault token revoked (%s)", tr.DisplayName), map[string]any{
			"action":   "token_revoke",
			"self":     target == caller.ID,
			"accessor": tr.Accessor,
			"actor":    caller.DisplayName,
		})
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleTokenRevokeSelf(w http.ResponseWriter, r *http.Request, caller TokenRecord) {
	t.mu.Lock()
	tr, _, err := t.revokeTokenLocked(r.Context(), caller.ID)
	t.mu.Unlock()
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	t.emitSecurityEvent("warn", fmt.Sprintf("Vault token self-revoked (%s)", tr.DisplayName), map[string]any{
		"action":   "token_revoke_self",
		"self":     true,
		"accessor": tr.Accessor,
		"actor":    caller.DisplayName,
	})
	w.WriteHeader(http.StatusNoContent)
}

// parseVaultDuration parses Vault TTL fields (e.g., "1h", "720h", "30m", "3600", 3600).
func parseVaultDuration(raw any, fallback time.Duration) time.Duration {
	if raw == nil {
		return fallback
	}
	switch v := raw.(type) {
	case float64:
		if v > 0 {
			return time.Duration(v) * time.Second
		}
	case int:
		if v > 0 {
			return time.Duration(v) * time.Second
		}
	case int64:
		if v > 0 {
			return time.Duration(v) * time.Second
		}
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return fallback
		}
		if secs, err := strconv.Atoi(s); err == nil && secs > 0 {
			return time.Duration(secs) * time.Second
		}
		if strings.HasSuffix(s, "d") {
			if days, err := strconv.Atoi(strings.TrimSuffix(s, "d")); err == nil && days > 0 {
				return time.Duration(days) * 24 * time.Hour
			}
		}
		if d, err := time.ParseDuration(s); err == nil && d > 0 {
			return d
		}
	}
	return fallback
}

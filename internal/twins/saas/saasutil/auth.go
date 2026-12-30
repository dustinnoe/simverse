package saasutil

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
)

// AuthKind identifies the credential mechanism used by a SaaS twin.
const (
	AuthKindBearer       = "bearer"
	AuthKindAPIKey       = "api_key"
	AuthKindBasic        = "basic"
	AuthKindOAuthAccess  = "oauth_access"
	AuthKindOAuthRefresh = "oauth_refresh"
	AuthKindOAuthClient  = "oauth_client"
	AuthKindBot          = "bot"
	AuthKindSSWS         = "ssws"
	AuthKindToken        = "token"
	AuthKindShippo       = "shippo"
	AuthKindPrivateToken = "private_token"
	AuthKindShopify      = "shopify"
	AuthKindCMA          = "cma"
	AuthKindCDA          = "cda"
	AuthKindCPA          = "cpa"
	AuthKindKeyToken     = "key_token"
)

const authRecordKind = "auth_cred"

// Credential represents a persisted or default SaaS authentication credential.
type Credential struct {
	ID           string            `json:"id" yaml:"id"`
	Kind         string            `json:"kind" yaml:"kind"`
	Token        string            `json:"token,omitempty" yaml:"token,omitempty"`
	Username     string            `json:"username,omitempty" yaml:"username,omitempty"`
	Password     string            `json:"password,omitempty" yaml:"password,omitempty"`
	Key          string            `json:"key,omitempty" yaml:"key,omitempty"`
	ClientID     string            `json:"client_id,omitempty" yaml:"client_id,omitempty"`
	ClientSecret string            `json:"client_secret,omitempty" yaml:"client_secret,omitempty"`
	Owner        string            `json:"owner,omitempty" yaml:"owner,omitempty"`
	Email        string            `json:"email,omitempty" yaml:"email,omitempty"`
	Scopes       []string          `json:"scopes,omitempty" yaml:"scopes,omitempty"`
	TenantID     string            `json:"tenant_id,omitempty" yaml:"tenant_id,omitempty"`
	ExpiresAt    string            `json:"expires_at,omitempty" yaml:"expires_at,omitempty"`
	Revoked      bool              `json:"revoked,omitempty" yaml:"revoked,omitempty"`
	RevokedAt    string            `json:"revoked_at,omitempty" yaml:"revoked_at,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty" yaml:"metadata,omitempty"`
	CreatedAt    string            `json:"created_at,omitempty" yaml:"created_at,omitempty"`
}

// IsExpired reports whether the credential has a non-empty RFC3339 ExpiresAt in the past.
func (c Credential) IsExpired() bool {
	if strings.TrimSpace(c.ExpiresAt) == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, c.ExpiresAt)
	if err != nil {
		return false
	}
	return time.Now().UTC().After(t)
}

// AuthStore manages per-twin credentials (seeded, minted via OAuth2, and built-in defaults)
// backed by store.RecordRepository so snapshots, rollbacks, and resets stay consistent.
type AuthStore struct {
	repo     *store.RecordRepository
	defaults []Credential
}

// NewAuthStore creates an AuthStore backed by repo with the provided built-in default credentials.
func NewAuthStore(repo *store.RecordRepository, defaults []Credential) *AuthStore {
	cp := make([]Credential, len(defaults))
	copy(cp, defaults)
	return &AuthStore{
		repo:     repo,
		defaults: cp,
	}
}

// Put saves or updates a credential in persistent storage.
func (a *AuthStore) Put(ctx context.Context, cred Credential) error {
	if cred.ID == "" {
		cred.ID = store.NewUUIDv7()
	}
	if cred.CreatedAt == "" {
		cred.CreatedAt = store.NowUTC()
	}
	return a.repo.Put(ctx, authRecordKind, cred.ID, cred)
}

// ListStored returns all persisted credentials for this twin.
func (a *AuthStore) ListStored(ctx context.Context) ([]Credential, error) {
	recs, err := a.repo.List(ctx, authRecordKind)
	if err != nil {
		return nil, err
	}
	out := make([]Credential, 0, len(recs))
	for _, rec := range recs {
		var c Credential
		if err := json.Unmarshal(rec.Payload, &c); err == nil {
			out = append(out, c)
		}
	}
	return out, nil
}

// ListEffective returns stored credentials merged with defaults (stored entries with the
// same ID override defaults, so revoking a default credential persists).
func (a *AuthStore) ListEffective(ctx context.Context) ([]Credential, error) {
	stored, err := a.ListStored(ctx)
	if err != nil {
		return nil, err
	}
	seenID := make(map[string]bool, len(stored))
	seenToken := make(map[string]bool, len(stored))
	for _, c := range stored {
		if c.ID != "" {
			seenID[c.ID] = true
		}
		if c.Token != "" {
			seenToken[c.Token] = true
		}
	}
	out := append([]Credential(nil), stored...)
	for _, d := range a.defaults {
		if (d.ID != "" && seenID[d.ID]) || (d.Token != "" && seenToken[d.Token]) {
			continue
		}
		out = append(out, d)
	}
	return out, nil
}

// SeedFromMap ingests standard auth seed fields from a scenario's SaaS config map:
// "tokens", "api_keys", "oauth_clients", "credentials", or nested "auth": {...}.
func (a *AuthStore) SeedFromMap(ctx context.Context, data map[string]any, defaultTokenKind string) error {
	if data == nil {
		return nil
	}
	if defaultTokenKind == "" {
		defaultTokenKind = AuthKindBearer
	}
	if authBlock, ok := data["auth"].(map[string]any); ok {
		if err := a.SeedFromMap(ctx, authBlock, defaultTokenKind); err != nil {
			return err
		}
	}

	ingest := func(key, fallbackKind string) error {
		raw, ok := data[key]
		if !ok || raw == nil {
			return nil
		}
		b, err := json.Marshal(raw)
		if err != nil {
			return err
		}
		var list []Credential
		if err := json.Unmarshal(b, &list); err != nil {
			// Also allow []string shorthand for tokens/api_keys.
			var strList []string
			if err2 := json.Unmarshal(b, &strList); err2 != nil {
				return err
			}
			for _, s := range strList {
				s = strings.TrimSpace(s)
				if s == "" {
					continue
				}
				list = append(list, Credential{
					Kind:  fallbackKind,
					Token: s,
					Owner: "simverse-user",
				})
			}
		}
		for _, c := range list {
			if c.Kind == "" {
				c.Kind = fallbackKind
			}
			if c.Owner == "" {
				c.Owner = "simverse-user"
			}
			if err := a.Put(ctx, c); err != nil {
				return err
			}
		}
		return nil
	}

	if err := ingest("credentials", defaultTokenKind); err != nil {
		return err
	}
	if err := ingest("tokens", defaultTokenKind); err != nil {
		return err
	}
	if err := ingest("api_keys", AuthKindAPIKey); err != nil {
		return err
	}
	if err := ingest("oauth_clients", AuthKindOAuthClient); err != nil {
		return err
	}
	return nil
}

// ValidateToken verifies a single token string against effective credentials matching any of allowedKinds.
// If allowedKinds is empty, any non-client credential kind matches.
func (a *AuthStore) ValidateToken(ctx context.Context, token string, allowedKinds ...string) (Credential, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return Credential{}, false
	}
	creds, err := a.ListEffective(ctx)
	if err != nil {
		return Credential{}, false
	}
	kindOK := func(k string) bool {
		if len(allowedKinds) == 0 {
			return k != AuthKindOAuthClient && k != AuthKindOAuthRefresh
		}
		for _, want := range allowedKinds {
			if strings.EqualFold(k, want) {
				return true
			}
		}
		return false
	}
	for _, c := range creds {
		if !kindOK(c.Kind) {
			continue
		}
		if c.Token == token {
			if c.Revoked || c.IsExpired() {
				return c, false
			}
			return c, true
		}
	}
	return Credential{}, false
}

// ValidateBasic verifies HTTP Basic Auth username/password against effective credentials.
// Matches either exact (Username, Password) or (Username == Key && Password == Token) or
// (Token == user && pass == "") for API-key-as-username providers (Stripe, Greenhouse, BambooHR).
func (a *AuthStore) ValidateBasic(ctx context.Context, user, pass string, allowKeyAsUser, allowKeyAsPass bool) (Credential, bool) {
	creds, err := a.ListEffective(ctx)
	if err != nil {
		return Credential{}, false
	}
	for _, c := range creds {
		matched := false
		switch {
		case c.Username != "" && c.Password != "" && c.Username == user && c.Password == pass:
			matched = true
		case c.Username != "" && c.Token != "" && c.Username == user && c.Token == pass:
			matched = true
		case c.Email != "" && c.Token != "" && (user == c.Email || user == c.Email+"/token") && pass == c.Token:
			matched = true
		case c.ClientID != "" && c.ClientSecret != "" && c.ClientID == user && c.ClientSecret == pass:
			matched = true
		case allowKeyAsUser && c.Token != "" && user == c.Token:
			matched = true
		case allowKeyAsPass && c.Token != "" && pass == c.Token:
			matched = true
		}
		if matched {
			if c.Revoked || c.IsExpired() {
				return c, false
			}
			return c, true
		}
	}
	return Credential{}, false
}

// ValidateKeyPair verifies a two-part credential (e.g. Trello key+token, Cloudflare email+key).
func (a *AuthStore) ValidateKeyPair(ctx context.Context, key, token string, allowedKinds ...string) (Credential, bool) {
	key = strings.TrimSpace(key)
	token = strings.TrimSpace(token)
	if key == "" || token == "" {
		return Credential{}, false
	}
	creds, err := a.ListEffective(ctx)
	if err != nil {
		return Credential{}, false
	}
	for _, c := range creds {
		if len(allowedKinds) > 0 {
			ok := false
			for _, w := range allowedKinds {
				if strings.EqualFold(c.Kind, w) {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		if (c.Key == key || c.Email == key || c.Username == key) && c.Token == token {
			if c.Revoked || c.IsExpired() {
				return c, false
			}
			return c, true
		}
	}
	return Credential{}, false
}

// RevokeByToken marks all matching credentials as revoked.
func (a *AuthStore) RevokeByToken(ctx context.Context, token string) (bool, error) {
	creds, err := a.ListEffective(ctx)
	if err != nil {
		return false, err
	}
	revoked := false
	for _, c := range creds {
		if c.Token == token || c.ID == token {
			c.Revoked = true
			c.RevokedAt = store.NowUTC()
			if err := a.Put(ctx, c); err != nil {
				return false, err
			}
			revoked = true
		}
	}
	return revoked, nil
}

// OAuthTokenOptions customizes the standard RFC 6749 OAuth 2.0 token endpoint behavior.
type OAuthTokenOptions struct {
	TokenPrefix    string
	RefreshPrefix  string
	DefaultScope   string
	ExpiresIn      int
	AllowedGrants  []string // defaults to client_credentials, authorization_code, refresh_token
	ExtraFields    func(req map[string]any, access, refresh string) map[string]any
}

// HandleOAuth2Token processes standard RFC 6749 token exchange requests (form-encoded or JSON),
// validating client credentials (via HTTP Basic or request params) and minting persistent access
// and refresh tokens stored in AuthStore.
func (a *AuthStore) HandleOAuth2Token(w http.ResponseWriter, r *http.Request, opts OAuthTokenOptions) {
	if r.Method != http.MethodPost {
		WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"error":             "invalid_request",
			"error_description": "token endpoint requires POST",
		})
		return
	}
	params, err := ParseFormOrJSON(r)
	if err != nil {
		WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "malformed token request body",
		})
		return
	}
	// Merge query params as fallback (Zoom S2S OAuth passes grant_type & account_id in query).
	for k, vals := range r.URL.Query() {
		if _, exists := params[k]; !exists && len(vals) > 0 {
			params[k] = vals[0]
		}
	}

	grantType := StringParam(params, "grant_type")
	if grantType == "" {
		WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "grant_type is required",
		})
		return
	}

	allowed := opts.AllowedGrants
	if len(allowed) == 0 {
		allowed = []string{"client_credentials", "authorization_code", "refresh_token"}
	}
	grantOK := false
	for _, g := range allowed {
		if g == grantType {
			grantOK = true
			break
		}
	}
	if !grantOK {
		WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "unsupported_grant_type",
			"error_description": "unsupported grant_type: " + grantType,
		})
		return
	}

	clientID := StringParam(params, "client_id")
	clientSecret := StringParam(params, "client_secret")
	if basicUser, basicPass, ok := ExtractBasic(r); ok {
		if clientID == "" {
			clientID = basicUser
		}
		if clientSecret == "" {
			clientSecret = basicPass
		}
	}

	ctx := r.Context()
	var owner string
	var tenantID string

	switch grantType {
	case "urn:ietf:params:oauth:grant-type:jwt-bearer":
		assertion := StringParam(params, "assertion")
		if assertion == "" {
			WriteJSON(w, http.StatusBadRequest, map[string]any{
				"error":             "invalid_grant",
				"error_description": "assertion JWT is required",
			})
			return
		}
		owner = "jwt-service-account"
	case "refresh_token":
		rt := StringParam(params, "refresh_token")
		cred, ok := a.ValidateToken(ctx, rt, AuthKindOAuthRefresh)
		if !ok {
			WriteJSON(w, http.StatusBadRequest, map[string]any{
				"error":             "invalid_grant",
				"error_description": "invalid or revoked refresh_token",
			})
			return
		}
		owner = cred.Owner
		tenantID = cred.TenantID
	default:
		// Validate OAuth client_id + client_secret against AuthStore.
		if clientID == "" {
			WriteJSON(w, http.StatusUnauthorized, map[string]any{
				"error":             "invalid_client",
				"error_description": "client_id and client_secret are required",
			})
			return
		}
		creds, err := a.ListEffective(ctx)
		if err != nil {
			WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
			return
		}
		var matched *Credential
		for i := range creds {
			c := &creds[i]
			if c.Kind == AuthKindOAuthClient && c.ClientID == clientID && (c.ClientSecret == "" || c.ClientSecret == clientSecret) {
				matched = c
				break
			}
		}
		if matched == nil || matched.Revoked || matched.IsExpired() {
			WriteJSON(w, http.StatusUnauthorized, map[string]any{
				"error":             "invalid_client",
				"error_description": "invalid client credentials",
			})
			return
		}
		owner = matched.Owner
		tenantID = matched.TenantID
		if grantType == "authorization_code" && StringParam(params, "code") == "" {
			WriteJSON(w, http.StatusBadRequest, map[string]any{
				"error":             "invalid_grant",
				"error_description": "authorization code is required",
			})
			return
		}
	}

	expiresIn := opts.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 3600
	}
	scope := StringParam(params, "scope")
	if scope == "" {
		scope = opts.DefaultScope
	}
	if owner == "" {
		owner = "simverse-oauth"
	}

	tokPrefix := opts.TokenPrefix
	if tokPrefix == "" {
		tokPrefix = "sim_at_"
	}
	refPrefix := opts.RefreshPrefix
	if refPrefix == "" {
		refPrefix = "sim_rt_"
	}

	accessTok := RandomID(tokPrefix, 16)
	refreshTok := RandomID(refPrefix, 16)
	expAt := time.Now().UTC().Add(time.Duration(expiresIn) * time.Second).Format(time.RFC3339)

	var scopes []string
	if scope != "" {
		scopes = strings.Fields(scope)
	}

	_ = a.Put(ctx, Credential{
		ID:        store.NewUUIDv7(),
		Kind:      AuthKindOAuthAccess,
		Token:     accessTok,
		Owner:     owner,
		TenantID:  tenantID,
		Scopes:    scopes,
		ExpiresAt: expAt,
	})
	_ = a.Put(ctx, Credential{
		ID:       store.NewUUIDv7(),
		Kind:     AuthKindOAuthRefresh,
		Token:    refreshTok,
		Owner:    owner,
		TenantID: tenantID,
		Scopes:   scopes,
	})

	resp := map[string]any{
		"access_token":  accessTok,
		"token_type":    "Bearer",
		"expires_in":    expiresIn,
		"refresh_token": refreshTok,
	}
	if scope != "" {
		resp["scope"] = scope
	}
	if opts.ExtraFields != nil {
		for k, v := range opts.ExtraFields(params, accessTok, refreshTok) {
			resp[k] = v
		}
	}
	WriteJSON(w, http.StatusOK, resp)
}

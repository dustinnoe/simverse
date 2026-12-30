package salesforce

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time verification that Twin satisfies core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

const (
	// DefaultAccessToken is the built-in Salesforce OAuth 2.0 Bearer access token / session ID.
	DefaultAccessToken = "00DSimverse!SalesforceAccessToken"
	// DefaultOAuthClientID is the built-in Connected App consumer key (client_id).
	DefaultOAuthClientID = "simverse-sf-client"
	// DefaultOAuthClientSecret is the built-in Connected App consumer secret (client_secret).
	DefaultOAuthClientSecret = "simverse-sf-secret"
	// DefaultOrgID is the built-in 18-character Salesforce Organization ID.
	DefaultOrgID = "00D000000000001AAA"
	// DefaultUserID is the built-in 18-character Salesforce User ID.
	DefaultUserID = "005000000000001AAA"
	// DefaultUsername is the built-in Salesforce admin username.
	DefaultUsername = "admin@acme.simverse"
	// DefaultPassword is the built-in Salesforce admin password for OAuth2 password grant.
	DefaultPassword = "SimversePassword123!"
	// DefaultAPIVersion is the latest REST API version advertised by the twin.
	DefaultAPIVersion = "v61.0"
)

const (
	kindSObject      = "sobject"
	kindCustomObject = "custom_object"
	kindWebhook      = "webhook"
	kindCounter      = "counter"
)

var apiVersionRe = regexp.MustCompile(`^v\d+\.\d+$`)

// APIError matches the official Salesforce REST API error item schema.
// Salesforce REST API endpoints always return errors as a JSON array of APIError objects.
type APIError struct {
	Message   string   `json:"message"`
	ErrorCode string   `json:"errorCode"`
	Fields    []string `json:"fields,omitempty"`
}

// WebhookConfig configures an outbound webhook subscription for sObject lifecycle events.
type WebhookConfig struct {
	ID     string   `json:"id" yaml:"id"`
	URL    string   `json:"url" yaml:"url"`
	Secret string   `json:"secret,omitempty" yaml:"secret,omitempty"`
	Events []string `json:"events,omitempty" yaml:"events,omitempty"`
	Active bool     `json:"active" yaml:"active"`
}

// Twin implements the Salesforce REST API and OAuth 2.0 SaaS twin
// (salesforce.<tld>, login.salesforce.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

func defaultCredentials() []saasutil.Credential {
	return []saasutil.Credential{
		{
			ID:       "default-sf-access-token",
			Kind:     saasutil.AuthKindBearer,
			Token:    DefaultAccessToken,
			Owner:    DefaultUsername,
			Username: DefaultUsername,
			Password: DefaultPassword,
			Email:    DefaultUsername,
			TenantID: DefaultOrgID,
			Scopes:   []string{"api", "full", "refresh_token", "openid", "profile", "email"},
			Metadata: map[string]string{
				"user_id": DefaultUserID,
				"name":    "Simverse Admin",
			},
		},
		{
			ID:           "default-sf-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        DefaultUsername,
			Email:        DefaultUsername,
			TenantID:     DefaultOrgID,
			Scopes:       []string{"api", "full", "refresh_token", "openid"},
		},
	}
}

// New creates a new Salesforce SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("salesforce")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse SaaS twin name.
func (t *Twin) Name() string { return "salesforce" }

// Hostnames returns the virtual hostnames routed to the Salesforce twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"salesforce." + t.tld,
		"login.salesforce." + t.tld,
	}
}

// Handler returns the HTTP handler for the Salesforce twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset wipes all persisted Salesforce records from the store, restoring built-in defaults.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// WebhookDeliveries returns all recorded outbound webhook deliveries for inspection.
func (t *Twin) WebhookDeliveries(ctx context.Context) ([]saasutil.WebhookDelivery, error) {
	return t.webhooks.ListDeliveries(ctx)
}

// Seed populates initial Salesforce credentials, standard and custom sObject records,
// custom object definitions, and outbound webhook subscriptions.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}

	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed salesforce auth: %w", err)
	}

	// Seed custom object metadata definitions.
	if rawCO, ok := data["custom_objects"]; ok && rawCO != nil {
		b, err := json.Marshal(rawCO)
		if err != nil {
			return fmt.Errorf("marshal custom_objects: %w", err)
		}
		var defs []CustomObjectDef
		if err := json.Unmarshal(b, &defs); err != nil {
			return fmt.Errorf("unmarshal custom_objects: %w", err)
		}
		for _, def := range defs {
			if strings.TrimSpace(def.Name) == "" {
				continue
			}
			if !strings.HasSuffix(strings.ToLower(def.Name), "__c") {
				def.Name += "__c"
			}
			if def.Label == "" {
				def.Label = strings.TrimSuffix(def.Name, "__c")
			}
			if def.LabelPlural == "" {
				def.LabelPlural = def.Label + "s"
			}
			if def.KeyPrefix == "" {
				def.KeyPrefix = keyPrefixForType(def.Name)
			}
			if err := t.repo.Put(ctx, kindCustomObject, strings.ToLower(def.Name), def); err != nil {
				return err
			}
		}
	}

	// Seed standard sObject lists under convenient plural keys.
	standardSeedKeys := map[string]string{
		"accounts":      "Account",
		"Accounts":      "Account",
		"contacts":      "Contact",
		"Contacts":      "Contact",
		"leads":         "Lead",
		"Leads":         "Lead",
		"opportunities": "Opportunity",
		"Opportunities": "Opportunity",
		"cases":         "Case",
		"Cases":         "Case",
		"tasks":         "Task",
		"Tasks":         "Task",
	}
	for key, objType := range standardSeedKeys {
		raw, ok := data[key]
		if !ok || raw == nil {
			continue
		}
		if err := t.seedSObjectSliceLocked(ctx, objType, raw); err != nil {
			return err
		}
	}

	// Seed arbitrary sObject map: sobjects: { Account: [...], Custom__c: [...] }
	for _, mapKey := range []string{"sobjects", "records"} {
		raw, ok := data[mapKey]
		if !ok || raw == nil {
			continue
		}
		b, err := json.Marshal(raw)
		if err != nil {
			return fmt.Errorf("marshal %s: %w", mapKey, err)
		}
		var byType map[string]any
		if err := json.Unmarshal(b, &byType); err != nil {
			return fmt.Errorf("unmarshal %s: %w", mapKey, err)
		}
		for objType, listRaw := range byType {
			if err := t.seedSObjectSliceLocked(ctx, objType, listRaw); err != nil {
				return err
			}
		}
	}

	// Seed outbound webhooks.
	if rawHooks, ok := data["webhooks"]; ok && rawHooks != nil {
		b, err := json.Marshal(rawHooks)
		if err != nil {
			return fmt.Errorf("marshal webhooks: %w", err)
		}
		var hooks []WebhookConfig
		if err := json.Unmarshal(b, &hooks); err != nil {
			return fmt.Errorf("unmarshal webhooks: %w", err)
		}
		var rawList []map[string]any
		_ = json.Unmarshal(b, &rawList)
		for i := range hooks {
			h := hooks[i]
			if strings.TrimSpace(h.URL) == "" {
				continue
			}
			if h.ID == "" {
				h.ID = store.NewUUIDv7()
			}
			if len(h.Events) == 0 {
				h.Events = []string{"*"}
			}
			// Default active to true unless explicitly set to false in YAML/JSON.
			h.Active = true
			if i < len(rawList) {
				if v, exists := rawList[i]["active"]; exists {
					if activeBool, ok := v.(bool); ok {
						h.Active = activeBool
					}
				}
			}
			if err := t.repo.Put(ctx, kindWebhook, h.ID, h); err != nil {
				return err
			}
		}
	}

	return nil
}

func (t *Twin) seedSObjectSliceLocked(ctx context.Context, objType string, raw any) error {
	canonType, ok := t.resolveObjectTypeLocked(ctx, objType, true)
	if !ok {
		return fmt.Errorf("unsupported sObject type in seed: %s", objType)
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return fmt.Errorf("marshal %s records: %w", canonType, err)
	}
	var items []map[string]any
	if err := json.Unmarshal(b, &items); err != nil {
		return fmt.Errorf("unmarshal %s records: %w", canonType, err)
	}
	for _, fields := range items {
		if fields == nil {
			continue
		}
		if _, err := t.upsertSeedRecordLocked(ctx, canonType, fields); err != nil {
			return err
		}
	}
	return nil
}

func (t *Twin) instanceURL() string {
	return "https://salesforce." + t.tld
}

func (t *Twin) loginURL() string {
	return "https://login.salesforce." + t.tld
}

func writeSFError(w http.ResponseWriter, status int, errorCode, message string, fields ...string) {
	item := APIError{
		Message:   message,
		ErrorCode: errorCode,
	}
	if len(fields) > 0 {
		item.Fields = fields
	}
	saasutil.WriteJSON(w, status, []APIError{item})
}

func writeInvalidSession(w http.ResponseWriter) {
	writeSFError(w, http.StatusUnauthorized, "INVALID_SESSION_ID", "Session expired or invalid")
}

func (t *Twin) requireBearer(w http.ResponseWriter, r *http.Request) (saasutil.Credential, bool) {
	tok, ok := saasutil.ExtractBearer(r)
	if !ok {
		writeInvalidSession(w)
		return saasutil.Credential{}, false
	}
	cred, valid := t.auth.ValidateToken(r.Context(), tok, saasutil.AuthKindBearer, saasutil.AuthKindOAuthAccess)
	if !valid {
		writeInvalidSession(w)
		return saasutil.Credential{}, false
	}
	return cred, true
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	trimmed := strings.TrimSuffix(path, "/")
	if trimmed == "" {
		trimmed = "/"
	}

	// OAuth 2.0 endpoints (served on both login.salesforce.<tld> and salesforce.<tld>).
	switch trimmed {
	case "/services/oauth2/token":
		t.handleOAuth2Token(w, r)
		return
	case "/services/oauth2/revoke":
		t.handleOAuth2Revoke(w, r)
		return
	case "/services/oauth2/userinfo":
		t.handleOAuth2UserInfo(w, r)
		return
	case "/services/data":
		if r.Method != http.MethodGet {
			writeSFError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "HTTP Method '"+r.Method+"' not allowed")
			return
		}
		t.handleVersions(w, r)
		return
	}

	// Versioned Salesforce REST API: /services/data/v{version}/...
	if strings.HasPrefix(trimmed, "/services/data/") {
		rest := strings.TrimPrefix(trimmed, "/services/data/")
		parts := strings.Split(rest, "/")
		version := parts[0]
		if !apiVersionRe.MatchString(version) {
			writeSFError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource does not exist")
			return
		}

		// Every versioned REST API endpoint strictly enforces Bearer OAuth authentication.
		if _, ok := t.requireBearer(w, r); !ok {
			return
		}

		subParts := parts[1:]
		if len(subParts) == 0 {
			if r.Method != http.MethodGet {
				writeSFError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "HTTP Method '"+r.Method+"' not allowed")
				return
			}
			t.handleVersionResources(w, version)
			return
		}

		switch subParts[0] {
		case "sobjects":
			t.routeSObjects(w, r, version, subParts[1:])
			return
		case "query", "queryAll":
			t.handleQuery(w, r, version, subParts[1:])
			return
		case "composite":
			t.handleComposite(w, r, version, subParts[1:])
			return
		case "limits":
			if r.Method != http.MethodGet {
				writeSFError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "HTTP Method '"+r.Method+"' not allowed")
				return
			}
			t.handleLimits(w)
			return
		default:
			writeSFError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource does not exist")
			return
		}
	}

	writeSFError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource does not exist")
}

func (t *Twin) handleVersions(w http.ResponseWriter, _ *http.Request) {
	versions := []map[string]string{
		{"label": "Summer '23", "url": "/services/data/v58.0", "version": "58.0"},
		{"label": "Winter '24", "url": "/services/data/v59.0", "version": "59.0"},
		{"label": "Spring '24", "url": "/services/data/v60.0", "version": "60.0"},
		{"label": "Summer '24", "url": "/services/data/v61.0", "version": "61.0"},
		{"label": "Winter '25", "url": "/services/data/v62.0", "version": "62.0"},
	}
	saasutil.WriteJSON(w, http.StatusOK, versions)
}

func (t *Twin) handleVersionResources(w http.ResponseWriter, version string) {
	prefix := "/services/data/" + version
	saasutil.WriteJSON(w, http.StatusOK, map[string]string{
		"sobjects":  prefix + "/sobjects",
		"query":     prefix + "/query",
		"queryAll":  prefix + "/queryAll",
		"composite": prefix + "/composite",
		"limits":    prefix + "/limits",
	})
}

func (t *Twin) handleLimits(w http.ResponseWriter) {
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"DailyApiRequests": map[string]int{
			"Max":       100000,
			"Remaining": 99850,
		},
		"DataStorageMB": map[string]int{
			"Max":       10240,
			"Remaining": 10200,
		},
		"DailyBulkApiRequests": map[string]int{
			"Max":       10000,
			"Remaining": 10000,
		},
	})
}

// handleOAuth2Token implements Salesforce's POST /services/oauth2/token endpoint supporting
// client_credentials, authorization_code, refresh_token, and password grant types.
func (t *Twin) handleOAuth2Token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		saasutil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"error":             "invalid_request",
			"error_description": "token endpoint requires POST",
		})
		return
	}

	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "malformed token request body",
		})
		return
	}
	for k, vals := range r.URL.Query() {
		if _, exists := params[k]; !exists && len(vals) > 0 {
			params[k] = vals[0]
		}
	}

	grantType := saasutil.StringParam(params, "grant_type")
	if grantType == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "grant_type is required",
		})
		return
	}

	clientID := saasutil.StringParam(params, "client_id")
	clientSecret := saasutil.StringParam(params, "client_secret")
	if basicUser, basicPass, ok := saasutil.ExtractBasic(r); ok {
		if clientID == "" {
			clientID = basicUser
		}
		if clientSecret == "" {
			clientSecret = basicPass
		}
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	validateClient := func() (*saasutil.Credential, bool) {
		if clientID == "" {
			return nil, false
		}
		creds, err := t.auth.ListEffective(ctx)
		if err != nil {
			return nil, false
		}
		for i := range creds {
			c := &creds[i]
			if c.Kind == saasutil.AuthKindOAuthClient && c.ClientID == clientID && (c.ClientSecret == "" || c.ClientSecret == clientSecret) {
				if c.Revoked || c.IsExpired() {
					return nil, false
				}
				return c, true
			}
		}
		return nil, false
	}

	owner := DefaultUsername
	email := DefaultUsername
	orgID := DefaultOrgID
	userID := DefaultUserID
	sigSecret := clientSecret
	issueRefresh := false

	switch grantType {
	case "client_credentials":
		client, ok := validateClient()
		if !ok {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"error":             "invalid_client",
				"error_description": "invalid client credentials",
			})
			return
		}
		if client.Owner != "" {
			owner = client.Owner
		}
		if client.Email != "" {
			email = client.Email
		}
		if client.TenantID != "" {
			orgID = client.TenantID
		}
		if sigSecret == "" {
			sigSecret = client.ClientSecret
		}

	case "authorization_code":
		client, ok := validateClient()
		if !ok {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"error":             "invalid_client",
				"error_description": "invalid client credentials",
			})
			return
		}
		code := saasutil.StringParam(params, "code")
		if code == "" {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"error":             "invalid_grant",
				"error_description": "expired authorization code",
			})
			return
		}
		if client.Owner != "" {
			owner = client.Owner
		}
		if client.Email != "" {
			email = client.Email
		}
		if client.TenantID != "" {
			orgID = client.TenantID
		}
		if sigSecret == "" {
			sigSecret = client.ClientSecret
		}
		issueRefresh = true

	case "password":
		client, ok := validateClient()
		if !ok {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"error":             "invalid_client",
				"error_description": "invalid client credentials",
			})
			return
		}
		username := saasutil.StringParam(params, "username")
		password := saasutil.StringParam(params, "password")
		if username == "" || password == "" {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"error":             "invalid_grant",
				"error_description": "authentication failure",
			})
			return
		}
		// If a user credential exists for this username/email, verify its password.
		creds, _ := t.auth.ListEffective(ctx)
		for _, c := range creds {
			if c.Password == "" {
				continue
			}
			if strings.EqualFold(c.Username, username) || strings.EqualFold(c.Email, username) {
				if c.Revoked || c.IsExpired() || c.Password != password {
					saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
						"error":             "invalid_grant",
						"error_description": "authentication failure",
					})
					return
				}
				if c.TenantID != "" {
					orgID = c.TenantID
				}
				if uid := c.Metadata["user_id"]; uid != "" {
					userID = uid
				}
				break
			}
		}
		owner = username
		if strings.Contains(username, "@") {
			email = username
		}
		if client.TenantID != "" && orgID == "" {
			orgID = client.TenantID
		}
		if sigSecret == "" {
			sigSecret = client.ClientSecret
		}
		issueRefresh = true

	case "refresh_token":
		rt := saasutil.StringParam(params, "refresh_token")
		if rt == "" {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"error":             "invalid_grant",
				"error_description": "expired access/refresh token",
			})
			return
		}
		// Validate client credentials if supplied (Salesforce requires client_id for refresh_token).
		if clientID != "" {
			client, ok := validateClient()
			if !ok {
				saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
					"error":             "invalid_client",
					"error_description": "invalid client credentials",
				})
				return
			}
			if sigSecret == "" {
				sigSecret = client.ClientSecret
			}
		}
		cred, valid := t.auth.ValidateToken(ctx, rt, saasutil.AuthKindOAuthRefresh)
		if !valid {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"error":             "invalid_grant",
				"error_description": "expired access/refresh token",
			})
			return
		}
		if cred.Owner != "" {
			owner = cred.Owner
		}
		if cred.Email != "" {
			email = cred.Email
		}
		if cred.TenantID != "" {
			orgID = cred.TenantID
		}
		if uid := cred.Metadata["user_id"]; uid != "" {
			userID = uid
		}

	default:
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "unsupported_grant_type",
			"error_description": "grant type not supported",
		})
		return
	}

	scope := saasutil.StringParam(params, "scope")
	if scope == "" {
		scope = "api full refresh_token openid"
	}

	// Mint realistic Salesforce-formatted OAuth access token.
	orgPrefix := orgID
	if len(orgPrefix) > 15 {
		orgPrefix = orgPrefix[:15]
	}
	accessTok := saasutil.RandomID(orgPrefix+"!", 18)
	expAt := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)

	_ = t.auth.Put(ctx, saasutil.Credential{
		ID:        store.NewUUIDv7(),
		Kind:      saasutil.AuthKindOAuthAccess,
		Token:     accessTok,
		Owner:     owner,
		Email:     email,
		TenantID:  orgID,
		Scopes:    strings.Fields(scope),
		ExpiresAt: expAt,
		Metadata: map[string]string{
			"user_id": userID,
		},
	})

	var refreshTok string
	if issueRefresh {
		refreshTok = saasutil.RandomID("5Aep", 20)
		_ = t.auth.Put(ctx, saasutil.Credential{
			ID:       store.NewUUIDv7(),
			Kind:     saasutil.AuthKindOAuthRefresh,
			Token:    refreshTok,
			Owner:    owner,
			Email:    email,
			TenantID: orgID,
			Scopes:   strings.Fields(scope),
			Metadata: map[string]string{
				"user_id": userID,
			},
		})
	}

	idURL := fmt.Sprintf("%s/id/%s/%s", t.loginURL(), orgID, userID)
	issuedAt := strconv.FormatInt(time.Now().UTC().UnixMilli(), 10)
	if sigSecret == "" {
		sigSecret = DefaultOAuthClientSecret
	}
	signature := saasutil.HMACSHA256Base64(sigSecret, []byte(idURL+issuedAt))

	resp := map[string]any{
		"access_token": accessTok,
		"instance_url": t.instanceURL(),
		"id":           idURL,
		"token_type":   "Bearer",
		"issued_at":    issuedAt,
		"signature":    signature,
		"scope":        scope,
	}
	if refreshTok != "" {
		resp["refresh_token"] = refreshTok
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

// handleOAuth2Revoke implements Salesforce's POST/GET /services/oauth2/revoke endpoint.
func (t *Twin) handleOAuth2Revoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		saasutil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"error":             "invalid_request",
			"error_description": "revoke endpoint requires POST or GET",
		})
		return
	}

	var token string
	if r.Method == http.MethodPost {
		params, err := saasutil.ParseFormOrJSON(r)
		if err != nil {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"error":             "invalid_request",
				"error_description": "malformed revoke request body",
			})
			return
		}
		token = saasutil.StringParam(params, "token")
	}
	if token == "" {
		token = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	if token == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "token parameter is required",
		})
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if _, err := t.auth.RevokeByToken(r.Context(), token); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{
			"error":             "server_error",
			"error_description": err.Error(),
		})
		return
	}
	w.WriteHeader(http.StatusOK)
}

// handleOAuth2UserInfo implements Salesforce's GET/POST /services/oauth2/userinfo endpoint.
func (t *Twin) handleOAuth2UserInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeSFError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "HTTP Method '"+r.Method+"' not allowed")
		return
	}

	cred, ok := t.requireBearer(w, r)
	if !ok {
		return
	}

	orgID := cred.TenantID
	if orgID == "" {
		orgID = DefaultOrgID
	}
	userID := DefaultUserID
	if cred.Metadata != nil && cred.Metadata["user_id"] != "" {
		userID = cred.Metadata["user_id"]
	}
	username := cred.Username
	if username == "" {
		username = cred.Owner
	}
	if username == "" {
		username = DefaultUsername
	}
	email := cred.Email
	if email == "" {
		email = username
	}
	displayName := "Simverse Admin"
	if cred.Metadata != nil && cred.Metadata["name"] != "" {
		displayName = cred.Metadata["name"]
	} else if username != DefaultUsername {
		displayName = username
	}

	givenName := displayName
	familyName := ""
	if parts := strings.Fields(displayName); len(parts) >= 2 {
		givenName = parts[0]
		familyName = strings.Join(parts[1:], " ")
	}

	sub := fmt.Sprintf("%s/id/%s/%s", t.loginURL(), orgID, userID)
	inst := t.instanceURL()
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"sub":                sub,
		"user_id":            userID,
		"organization_id":    orgID,
		"preferred_username": username,
		"nickname":           strings.Split(username, "@")[0],
		"name":               displayName,
		"email":              email,
		"email_verified":     true,
		"given_name":         givenName,
		"family_name":        familyName,
		"zoneinfo":           "America/Los_Angeles",
		"locale":             "en_US",
		"active":             true,
		"user_type":          "STANDARD",
		"language":           "en_US",
		"urls": map[string]string{
			"enterprise": inst + "/services/Soap/c/{version}/" + orgID,
			"rest":       inst + "/services/data/v{version}/",
			"sobjects":   inst + "/services/data/v{version}/sobjects/",
			"query":      inst + "/services/data/v{version}/query/",
			"profile":    inst + "/" + userID,
		},
	})
}

func (t *Twin) dispatchWebhookLocked(ctx context.Context, objType, action, recordID string, fields map[string]any) {
	recs, err := t.repo.List(ctx, kindWebhook)
	if err != nil || len(recs) == 0 {
		return
	}
	eventName := objType + "." + action
	payloadObj := map[string]any{
		"event":          eventName,
		"sobject":        objType,
		"action":         action,
		"recordId":       recordID,
		"organizationId": DefaultOrgID,
		"timestamp":      sfTimestampNow(),
		"record":         fields,
	}
	payload, err := json.Marshal(payloadObj)
	if err != nil {
		return
	}

	for _, rec := range recs {
		var hook WebhookConfig
		if err := json.Unmarshal(rec.Payload, &hook); err != nil {
			continue
		}
		if !hook.Active || hook.URL == "" {
			continue
		}
		if !webhookMatches(hook.Events, objType, eventName) {
			continue
		}
		headers := map[string]string{
			"X-Salesforce-Event":           eventName,
			"X-Salesforce-Organization-Id": DefaultOrgID,
		}
		if hook.Secret != "" {
			headers["X-Salesforce-Signature"] = saasutil.HMACSHA256Base64(hook.Secret, payload)
		}
		t.webhooks.DispatchAsync(hook.ID, eventName, hook.URL, payload, headers)
	}
}

func webhookMatches(events []string, objType, eventName string) bool {
	if len(events) == 0 {
		return true
	}
	for _, ev := range events {
		ev = strings.TrimSpace(ev)
		if ev == "*" || strings.EqualFold(ev, eventName) || strings.EqualFold(ev, objType) || strings.EqualFold(ev, objType+".*") {
			return true
		}
	}
	return false
}

func sfTimestampNow() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000+0000")
}

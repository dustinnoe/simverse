package servicenow

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

const (
	// DefaultUsername is the built-in ServiceNow HTTP Basic Auth and OAuth password-grant username.
	DefaultUsername = "admin"
	// DefaultPassword is the built-in ServiceNow HTTP Basic Auth and OAuth password-grant password.
	DefaultPassword = "simverse"
	// DefaultBearerToken is the built-in ServiceNow OAuth 2.0 Bearer access token.
	DefaultBearerToken = "simverse-snow-token"
	// DefaultOAuthClientID is the built-in OAuth 2.0 client_id for POST /oauth_token.do.
	DefaultOAuthClientID = "simverse-snow-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 client_secret for POST /oauth_token.do.
	DefaultOAuthClientSecret = "simverse-snow-secret"
	// DefaultOAuthScope is the default OAuth 2.0 scope minted by /oauth_token.do.
	DefaultOAuthScope = "useraccount"
)

type snowErrorEnvelope struct {
	Error  snowErrorBody `json:"error"`
	Status string        `json:"status"`
}

type snowErrorBody struct {
	Message string `json:"message"`
	Detail  string `json:"detail"`
}

func writeSnowError(w http.ResponseWriter, status int, message, detail string) {
	saasutil.WriteJSON(w, status, snowErrorEnvelope{
		Error: snowErrorBody{
			Message: message,
			Detail:  detail,
		},
		Status: "failure",
	})
}

func writeUnauthorized(w http.ResponseWriter, detail string) {
	w.Header().Set("WWW-Authenticate", `Basic realm="ServiceNow"`)
	if detail == "" {
		detail = "Required to provide Auth information"
	}
	writeSnowError(w, http.StatusUnauthorized, "User Not Authenticated", detail)
}

func writeNotFoundRecord(w http.ResponseWriter) {
	writeSnowError(w, http.StatusNotFound, "No Record found", "Record doesn't exist or ACL restricts the record retrieval")
}

func writeNotFoundURI(w http.ResponseWriter, path string) {
	writeSnowError(w, http.StatusNotFound, "Requested URI does not represent any resource", path)
}

func writeBadRequest(w http.ResponseWriter, detail string) {
	writeSnowError(w, http.StatusBadRequest, "Invalid request", detail)
}

func writeMethodNotAllowed(w http.ResponseWriter, method string) {
	writeSnowError(w, http.StatusMethodNotAllowed, "Method not Supported", "HTTP method "+method+" is not supported on this resource")
}

func (t *Twin) defaultCredentials() []saasutil.Credential {
	email := "admin@acme." + t.tld
	return []saasutil.Credential{
		{
			ID:       "default-snow-basic",
			Kind:     saasutil.AuthKindBasic,
			Username: DefaultUsername,
			Password: DefaultPassword,
			Owner:    DefaultUsername,
			Email:    email,
		},
		{
			ID:     "default-snow-bearer",
			Kind:   saasutil.AuthKindBearer,
			Token:  DefaultBearerToken,
			Owner:  DefaultUsername,
			Email:  email,
			Scopes: []string{DefaultOAuthScope},
		},
		{
			ID:           "default-snow-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        DefaultUsername,
			Email:        email,
			Scopes:       []string{DefaultOAuthScope},
		},
	}
}

func (t *Twin) putCredential(ctx context.Context, cred saasutil.Credential) error {
	if cred.ID == "" {
		cred.ID = store.NewUUIDv7()
	}
	if cred.CreatedAt == "" {
		cred.CreatedAt = store.NowUTC()
	}
	return t.db.Put(ctx, kindAuthCred, cred.ID, cred)
}

func (t *Twin) listEffectiveCredentials(ctx context.Context) ([]saasutil.Credential, error) {
	recs, err := t.db.List(ctx, kindAuthCred)
	if err != nil {
		return nil, err
	}
	stored := make([]saasutil.Credential, 0, len(recs))
	seenID := make(map[string]bool, len(recs))
	seenToken := make(map[string]bool, len(recs))
	for _, rec := range recs {
		var c saasutil.Credential
		if err := json.Unmarshal(rec.Payload, &c); err == nil {
			stored = append(stored, c)
			if c.ID != "" {
				seenID[c.ID] = true
			}
			if c.Token != "" {
				seenToken[c.Token] = true
			}
		}
	}
	out := append([]saasutil.Credential(nil), stored...)
	for _, d := range t.defaultCredentials() {
		if (d.ID != "" && seenID[d.ID]) || (d.Token != "" && seenToken[d.Token]) {
			continue
		}
		out = append(out, d)
	}
	return out, nil
}

// RevokeCredential marks any credential matching tokenOrID as revoked.
func (t *Twin) RevokeCredential(ctx context.Context, tokenOrID string) (bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	creds, err := t.listEffectiveCredentials(ctx)
	if err != nil {
		return false, err
	}
	revoked := false
	for _, c := range creds {
		if c.Token == tokenOrID || c.ID == tokenOrID {
			c.Revoked = true
			c.RevokedAt = store.NowUTC()
			if err := t.putCredential(ctx, c); err != nil {
				return false, err
			}
			revoked = true
		}
	}
	return revoked, nil
}

func (t *Twin) seedCredentialsLocked(ctx context.Context, data map[string]any) error {
	if data == nil {
		return nil
	}
	if authBlock, ok := data["auth"].(map[string]any); ok {
		if err := t.seedCredentialsLocked(ctx, authBlock); err != nil {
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
		var list []saasutil.Credential
		if err := json.Unmarshal(b, &list); err != nil {
			var strList []string
			if err2 := json.Unmarshal(b, &strList); err2 != nil {
				return err
			}
			for _, s := range strList {
				s = strings.TrimSpace(s)
				if s == "" {
					continue
				}
				list = append(list, saasutil.Credential{
					Kind:  fallbackKind,
					Token: s,
					Owner: DefaultUsername,
				})
			}
		}
		for _, c := range list {
			if c.Kind == "" {
				switch {
				case c.ClientID != "":
					c.Kind = saasutil.AuthKindOAuthClient
				case c.Username != "" && c.Password != "":
					c.Kind = saasutil.AuthKindBasic
				default:
					c.Kind = fallbackKind
				}
			}
			if c.Owner == "" {
				if c.Username != "" {
					c.Owner = c.Username
				} else {
					c.Owner = DefaultUsername
				}
			}
			if err := t.putCredential(ctx, c); err != nil {
				return err
			}
		}
		return nil
	}

	if err := ingest("credentials", saasutil.AuthKindBearer); err != nil {
		return err
	}
	if err := ingest("tokens", saasutil.AuthKindBearer); err != nil {
		return err
	}
	if err := ingest("basic_credentials", saasutil.AuthKindBasic); err != nil {
		return err
	}
	if err := ingest("basic_auth", saasutil.AuthKindBasic); err != nil {
		return err
	}
	if err := ingest("oauth_clients", saasutil.AuthKindOAuthClient); err != nil {
		return err
	}
	return nil
}

func (t *Twin) validateBasic(ctx context.Context, user, pass string) (saasutil.Credential, bool) {
	if user == "" || pass == "" {
		return saasutil.Credential{}, false
	}
	creds, err := t.listEffectiveCredentials(ctx)
	if err != nil {
		return saasutil.Credential{}, false
	}
	for _, c := range creds {
		if c.Username != "" && c.Password != "" && c.Username == user && c.Password == pass {
			if c.Revoked || c.IsExpired() {
				return c, false
			}
			return c, true
		}
	}
	return saasutil.Credential{}, false
}

func (t *Twin) validateBearer(ctx context.Context, token string) (saasutil.Credential, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return saasutil.Credential{}, false
	}
	creds, err := t.listEffectiveCredentials(ctx)
	if err != nil {
		return saasutil.Credential{}, false
	}
	for _, c := range creds {
		if c.Kind != saasutil.AuthKindBearer && c.Kind != saasutil.AuthKindOAuthAccess {
			continue
		}
		if c.Token == token {
			if c.Revoked || c.IsExpired() {
				return c, false
			}
			return c, true
		}
	}
	return saasutil.Credential{}, false
}

func (t *Twin) validateOAuthClient(ctx context.Context, clientID, clientSecret string) (saasutil.Credential, bool) {
	if clientID == "" {
		return saasutil.Credential{}, false
	}
	creds, err := t.listEffectiveCredentials(ctx)
	if err != nil {
		return saasutil.Credential{}, false
	}
	for _, c := range creds {
		if c.Kind == saasutil.AuthKindOAuthClient && c.ClientID == clientID && (c.ClientSecret == "" || c.ClientSecret == clientSecret) {
			if c.Revoked || c.IsExpired() {
				return c, false
			}
			return c, true
		}
	}
	return saasutil.Credential{}, false
}

func (t *Twin) validateRefreshToken(ctx context.Context, token string) (saasutil.Credential, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return saasutil.Credential{}, false
	}
	creds, err := t.listEffectiveCredentials(ctx)
	if err != nil {
		return saasutil.Credential{}, false
	}
	for _, c := range creds {
		if c.Kind == saasutil.AuthKindOAuthRefresh && c.Token == token {
			if c.Revoked || c.IsExpired() {
				return c, false
			}
			return c, true
		}
	}
	return saasutil.Credential{}, false
}

func (t *Twin) authenticateAPI(r *http.Request) (actor string, ok bool, detail string) {
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if authHdr == "" {
		return "", false, "Required to provide Auth information"
	}

	ctx := r.Context()
	if user, pass, isBasic := saasutil.ExtractBasic(r); isBasic {
		cred, valid := t.validateBasic(ctx, user, pass)
		if !valid {
			return "", false, "Invalid username or password"
		}
		actor = cred.Username
		if actor == "" {
			actor = cred.Owner
		}
		if actor == "" {
			actor = DefaultUsername
		}
		return actor, true, ""
	}

	if tok, isBearer := saasutil.ExtractBearer(r); isBearer {
		cred, valid := t.validateBearer(ctx, tok)
		if !valid {
			return "", false, "Invalid or expired Bearer token"
		}
		actor = cred.Owner
		if actor == "" {
			actor = cred.Username
		}
		if actor == "" {
			actor = DefaultUsername
		}
		return actor, true, ""
	}

	return "", false, "Unsupported Authorization scheme; expected Basic or Bearer"
}

func (t *Twin) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, r.Method)
		return
	}
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "malformed token request body",
			"status":            "failure",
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
			"status":            "failure",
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
	var owner string

	switch grantType {
	case "client_credentials":
		clientCred, valid := t.validateOAuthClient(ctx, clientID, clientSecret)
		if !valid {
			saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
				"error":             "invalid_client",
				"error_description": "invalid client_id or client_secret",
				"status":            "failure",
			})
			return
		}
		owner = clientCred.Owner
	case "password":
		if _, valid := t.validateOAuthClient(ctx, clientID, clientSecret); !valid {
			saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
				"error":             "invalid_client",
				"error_description": "invalid client_id or client_secret",
				"status":            "failure",
			})
			return
		}
		username := saasutil.StringParam(params, "username")
		password := saasutil.StringParam(params, "password")
		userCred, valid := t.validateBasic(ctx, username, password)
		if !valid {
			saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
				"error":             "access_denied",
				"error_description": "invalid username or password",
				"status":            "failure",
			})
			return
		}
		owner = userCred.Username
		if owner == "" {
			owner = userCred.Owner
		}
	case "refresh_token":
		if clientID != "" {
			if _, valid := t.validateOAuthClient(ctx, clientID, clientSecret); !valid {
				saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
					"error":             "invalid_client",
					"error_description": "invalid client_id or client_secret",
					"status":            "failure",
				})
				return
			}
		}
		rt := saasutil.StringParam(params, "refresh_token")
		refCred, valid := t.validateRefreshToken(ctx, rt)
		if !valid {
			saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
				"error":             "invalid_grant",
				"error_description": "invalid or revoked refresh_token",
				"status":            "failure",
			})
			return
		}
		owner = refCred.Owner
	default:
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "unsupported_grant_type",
			"error_description": "unsupported grant_type: " + grantType,
			"status":            "failure",
		})
		return
	}

	if owner == "" {
		owner = DefaultUsername
	}
	scope := saasutil.StringParam(params, "scope")
	if scope == "" {
		scope = DefaultOAuthScope
	}
	const expiresIn = 1800
	accessTok := saasutil.RandomID("snow_at_", 16)
	refreshTok := saasutil.RandomID("snow_rt_", 16)
	expAt := time.Now().UTC().Add(time.Duration(expiresIn) * time.Second).Format(time.RFC3339)
	scopes := strings.Fields(scope)

	t.mu.Lock()
	_ = t.putCredential(ctx, saasutil.Credential{
		ID:        store.NewUUIDv7(),
		Kind:      saasutil.AuthKindOAuthAccess,
		Token:     accessTok,
		Owner:     owner,
		Scopes:    scopes,
		ExpiresAt: expAt,
	})
	_ = t.putCredential(ctx, saasutil.Credential{
		ID:     store.NewUUIDv7(),
		Kind:   saasutil.AuthKindOAuthRefresh,
		Token:  refreshTok,
		Owner:  owner,
		Scopes: scopes,
	})
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"access_token":  accessTok,
		"refresh_token": refreshTok,
		"token_type":    "Bearer",
		"scope":         scope,
		"expires_in":    expiresIn,
	})
}

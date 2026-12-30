package okta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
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
	// DefaultSSWSToken is the built-in Okta SSWS API token accepted by the twin.
	DefaultSSWSToken = "00simverse_okta_ssws_token"
	// DefaultOAuthClientID is the built-in OAuth 2.0 client_id for Okta Authorization Server endpoints.
	DefaultOAuthClientID = "simverse-okta-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 client_secret.
	DefaultOAuthClientSecret = "simverse-okta-secret"
	// DefaultAdminID is the built-in System Log actor ID for the default SSWS token.
	DefaultAdminID = "00usimverseadmin0001"
	// DefaultAdminEmail is the built-in System Log actor alternateId.
	DefaultAdminEmail = "admin@simverse.example"
	// DefaultAdminName is the built-in System Log actor displayName.
	DefaultAdminName = "Simverse Admin"
)

const (
	kindUser        = "user"
	kindSession     = "session"
	kindFactor      = "factor"
	kindGroup       = "group"
	kindGroupMember = "group_member"
	kindApp         = "app"
	kindAppUser     = "app_user"
	kindZone        = "zone"
	kindLog         = "log"
	kindEventHook   = "event_hook"
)

// Twin implements the Okta Management API v1 and OAuth 2.0 Authorization Server SaaS twin (okta.<tld>).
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
			ID:    "default-okta-ssws-token",
			Kind:  saasutil.AuthKindSSWS,
			Token: DefaultSSWSToken,
			Owner: DefaultAdminID,
			Email: DefaultAdminEmail,
			Scopes: []string{
				"okta.users.manage", "okta.groups.manage", "okta.apps.manage",
				"okta.zones.manage", "okta.logs.read", "okta.eventHooks.manage",
			},
			Metadata: map[string]string{
				"displayName": DefaultAdminName,
			},
		},
		{
			ID:           "default-okta-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        DefaultAdminID,
			Email:        DefaultAdminEmail,
			Scopes: []string{
				"okta.users.manage", "okta.groups.manage", "okta.apps.manage",
				"okta.zones.manage", "okta.logs.read", "okta.eventHooks.manage",
			},
			Metadata: map[string]string{
				"displayName": DefaultAdminName,
			},
		},
	}
}

// New creates a new Okta SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("okta")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse SaaS twin name.
func (t *Twin) Name() string { return "okta" }

// Hostnames returns the virtual hostnames routed to the Okta twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"okta." + t.tld,
	}
}

// Handler returns the HTTP handler for the Okta twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset wipes all persisted Okta records from the store, restoring built-in defaults.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// WebhookDeliveries returns all recorded outbound Event Hook delivery attempts.
func (t *Twin) WebhookDeliveries(ctx context.Context) ([]saasutil.WebhookDelivery, error) {
	return t.webhooks.ListDeliveries(ctx)
}

// Seed populates initial Okta credentials, users, factors, groups, applications, network zones,
// System Log entries, and Event Hooks from scenario configuration.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}

	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindSSWS); err != nil {
		return fmt.Errorf("seed okta auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedFactor struct {
		ID         string         `json:"id"`
		UserID     string         `json:"userId"`
		UserIDAlt  string         `json:"user_id"`
		Login      string         `json:"login"`
		FactorType string         `json:"factorType"`
		TypeAlt    string         `json:"factor_type"`
		Provider   string         `json:"provider"`
		VendorName string         `json:"vendorName"`
		Status     string         `json:"status"`
		Profile    map[string]any `json:"profile"`
	}
	type seedUser struct {
		ID             string           `json:"id"`
		Status         string           `json:"status"`
		Created        string           `json:"created"`
		Activated      *string          `json:"activated"`
		Profile        map[string]any   `json:"profile"`
		FirstName      string           `json:"firstName"`
		FirstNameSnake string           `json:"first_name"`
		LastName       string           `json:"lastName"`
		LastNameSnake  string           `json:"last_name"`
		Email          string           `json:"email"`
		Login          string           `json:"login"`
		Department     string           `json:"department"`
		Title          string           `json:"title"`
		Credentials    *UserCredentials `json:"credentials"`
		Factors        []seedFactor     `json:"factors"`
		ActiveSessions int              `json:"active_sessions"`
	}
	type seedGroup struct {
		ID          string       `json:"id"`
		Type        string       `json:"type"`
		Profile     GroupProfile `json:"profile"`
		Name        string       `json:"name"`
		Description string       `json:"description"`
		Members     []string     `json:"members"`
	}
	type seedApp struct {
		ID          string         `json:"id"`
		Name        string         `json:"name"`
		Label       string         `json:"label"`
		Status      string         `json:"status"`
		SignOnMode  string         `json:"signOnMode"`
		SignOnAlt   string         `json:"sign_on_mode"`
		Visibility  map[string]any `json:"visibility"`
		Credentials map[string]any `json:"credentials"`
		Settings    map[string]any `json:"settings"`
		Users       []any          `json:"users"`
	}
	type seedZone struct {
		ID        string         `json:"id"`
		Type      string         `json:"type"`
		Name      string         `json:"name"`
		Status    string         `json:"status"`
		Usage     string         `json:"usage"`
		System    bool           `json:"system"`
		Gateways  []any          `json:"gateways"`
		Proxies   []any          `json:"proxies"`
		Locations []ZoneLocation `json:"locations"`
		ASNs      []string       `json:"asns"`
		ProxyType string         `json:"proxyType"`
	}
	type seedEventHook struct {
		ID                 string           `json:"id"`
		Status             string           `json:"status"`
		Name               string           `json:"name"`
		VerificationStatus string           `json:"verificationStatus"`
		Events             any              `json:"events"`
		Channel            EventHookChannel `json:"channel"`
		URL                string           `json:"url"`
		URI                string           `json:"uri"`
		AuthHeader         string           `json:"auth_header"`
		AuthValue          string           `json:"auth_value"`
	}

	var seed struct {
		Users       []seedUser      `json:"users"`
		Factors     []seedFactor    `json:"factors"`
		Groups      []seedGroup     `json:"groups"`
		Apps        []seedApp       `json:"apps"`
		Zones       []seedZone      `json:"zones"`
		Logs        []LogEvent      `json:"logs"`
		EventHooks  []seedEventHook `json:"event_hooks"`
		EventHooks2 []seedEventHook `json:"eventHooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode okta seed: %w", err)
	}

	now := store.NowUTC()

	// 1. Seed Users (and nested factors / sessions).
	for _, su := range seed.Users {
		u := User{
			ID:          strings.TrimSpace(su.ID),
			Status:      strings.ToUpper(strings.TrimSpace(su.Status)),
			Created:     su.Created,
			Activated:   su.Activated,
			LastUpdated: now,
			Profile:     cloneMap(su.Profile),
			Credentials: su.Credentials,
		}
		if u.ID == "" {
			u.ID = newUserID()
		}
		if u.Created == "" {
			u.Created = now
		}
		if u.Status == "" {
			u.Status = "ACTIVE"
		}
		if u.Status == "ACTIVE" && u.Activated == nil {
			u.Activated = strPtr(u.Created)
		}
		if u.StatusChanged == nil {
			u.StatusChanged = strPtr(u.Created)
		}
		if u.Profile == nil {
			u.Profile = map[string]any{}
		}
		if v := firstNonEmpty(su.FirstName, su.FirstNameSnake); v != "" && profileStr(u.Profile, "firstName") == "" {
			u.Profile["firstName"] = v
		}
		if v := firstNonEmpty(su.LastName, su.LastNameSnake); v != "" && profileStr(u.Profile, "lastName") == "" {
			u.Profile["lastName"] = v
		}
		if su.Email != "" && profileStr(u.Profile, "email") == "" {
			u.Profile["email"] = su.Email
		}
		if su.Login != "" && profileStr(u.Profile, "login") == "" {
			u.Profile["login"] = su.Login
		}
		if profileStr(u.Profile, "login") == "" && profileStr(u.Profile, "email") != "" {
			u.Profile["login"] = profileStr(u.Profile, "email")
		}
		if profileStr(u.Profile, "email") == "" && profileStr(u.Profile, "login") != "" {
			u.Profile["email"] = profileStr(u.Profile, "login")
		}
		if su.Department != "" && profileStr(u.Profile, "department") == "" {
			u.Profile["department"] = su.Department
		}
		if su.Title != "" && profileStr(u.Profile, "title") == "" {
			u.Profile["title"] = su.Title
		}
		if err := t.repo.Put(ctx, kindUser, u.ID, u); err != nil {
			return err
		}

		for _, sf := range su.Factors {
			fType := firstNonEmpty(sf.FactorType, sf.TypeAlt, "token:software:totp")
			f := Factor{
				ID:          firstNonEmpty(sf.ID, newFactorID(fType)),
				FactorType:  fType,
				Provider:    firstNonEmpty(sf.Provider, "OKTA"),
				VendorName:  sf.VendorName,
				Status:      firstNonEmpty(strings.ToUpper(sf.Status), "ACTIVE"),
				Created:     now,
				LastUpdated: now,
				Profile:     cloneMap(sf.Profile),
			}
			if err := t.repo.Put(ctx, kindFactor, factorKey(u.ID, f.ID), storedFactor{UserID: u.ID, Factor: f}); err != nil {
				return err
			}
		}

		sessCount := su.ActiveSessions
		if sessCount <= 0 && u.Status == "ACTIVE" {
			sessCount = 1
		}
		for i := 0; i < sessCount; i++ {
			sess := UserSession{
				ID:        saasutil.RandomID("idx", 8),
				UserID:    u.ID,
				CreatedAt: now,
			}
			if err := t.repo.Put(ctx, kindSession, sessionKey(u.ID, sess.ID), sess); err != nil {
				return err
			}
		}
	}

	// 2. Seed top-level Factors.
	for _, sf := range seed.Factors {
		ref := firstNonEmpty(sf.UserID, sf.UserIDAlt, sf.Login)
		u, found, err := t.findUserLocked(ctx, ref)
		if err != nil {
			return err
		}
		uid := ref
		if found {
			uid = u.ID
		}
		if uid == "" {
			continue
		}
		fType := firstNonEmpty(sf.FactorType, sf.TypeAlt, "token:software:totp")
		f := Factor{
			ID:          firstNonEmpty(sf.ID, newFactorID(fType)),
			FactorType:  fType,
			Provider:    firstNonEmpty(sf.Provider, "OKTA"),
			VendorName:  sf.VendorName,
			Status:      firstNonEmpty(strings.ToUpper(sf.Status), "ACTIVE"),
			Created:     now,
			LastUpdated: now,
			Profile:     cloneMap(sf.Profile),
		}
		if err := t.repo.Put(ctx, kindFactor, factorKey(uid, f.ID), storedFactor{UserID: uid, Factor: f}); err != nil {
			return err
		}
	}

	// 3. Seed Groups & Memberships.
	for _, sg := range seed.Groups {
		g := Group{
			ID:                    firstNonEmpty(sg.ID, newGroupID()),
			Created:               now,
			LastUpdated:           now,
			LastMembershipUpdated: now,
			ObjectClass:           []string{"okta:user_group"},
			Type:                  firstNonEmpty(strings.ToUpper(sg.Type), "OKTA_GROUP"),
			Profile: GroupProfile{
				Name:        firstNonEmpty(sg.Profile.Name, sg.Name),
				Description: firstNonEmpty(sg.Profile.Description, sg.Description),
			},
		}
		if err := t.repo.Put(ctx, kindGroup, g.ID, g); err != nil {
			return err
		}
		for _, memberRef := range sg.Members {
			u, found, err := t.findUserLocked(ctx, memberRef)
			if err != nil {
				return err
			}
			uid := memberRef
			if found {
				uid = u.ID
			}
			if uid == "" {
				continue
			}
			if err := t.repo.Put(ctx, kindGroupMember, groupMemberKey(g.ID, uid), groupMembership{
				GroupID: g.ID,
				UserID:  uid,
				AddedAt: now,
			}); err != nil {
				return err
			}
		}
	}

	// 4. Seed Applications & App Users.
	for _, sa := range seed.Apps {
		signOn := firstNonEmpty(strings.ToUpper(sa.SignOnMode), strings.ToUpper(sa.SignOnAlt), "OPENID_CONNECT")
		a := Application{
			ID:          firstNonEmpty(sa.ID, newAppID()),
			Name:        firstNonEmpty(sa.Name, defaultAppNameForSignOn(signOn)),
			Label:       sa.Label,
			Status:      firstNonEmpty(strings.ToUpper(sa.Status), "ACTIVE"),
			Created:     now,
			LastUpdated: now,
			SignOnMode:  signOn,
			Visibility:  cloneMap(sa.Visibility),
			Credentials: cloneMap(sa.Credentials),
			Settings:    cloneMap(sa.Settings),
		}
		if err := t.repo.Put(ctx, kindApp, a.ID, a); err != nil {
			return err
		}
		for _, rawU := range sa.Users {
			var au AppUser
			switch v := rawU.(type) {
			case string:
				u, found, _ := t.findUserLocked(ctx, v)
				uid := v
				if found {
					uid = u.ID
				}
				au = AppUser{
					ID:            uid,
					Created:       now,
					LastUpdated:   now,
					Scope:         "USER",
					Status:        "ACTIVE",
					StatusChanged: now,
					SyncState:     "DISABLED",
				}
			case map[string]any:
				b, _ := json.Marshal(v)
				_ = json.Unmarshal(b, &au)
				if u, found, _ := t.findUserLocked(ctx, au.ID); found {
					au.ID = u.ID
				}
				if au.Created == "" {
					au.Created = now
				}
				if au.LastUpdated == "" {
					au.LastUpdated = now
				}
				if au.Scope == "" {
					au.Scope = "USER"
				}
				if au.Status == "" {
					au.Status = "ACTIVE"
				}
			}
			if au.ID != "" {
				if err := t.repo.Put(ctx, kindAppUser, appUserKey(a.ID, au.ID), storedAppUser{AppID: a.ID, AppUser: au}); err != nil {
					return err
				}
			}
		}
	}

	// 5. Seed Network Zones.
	for _, sz := range seed.Zones {
		z := NetworkZone{
			ID:          firstNonEmpty(sz.ID, newZoneID()),
			Type:        firstNonEmpty(strings.ToUpper(sz.Type), "IP"),
			Name:        sz.Name,
			Status:      firstNonEmpty(strings.ToUpper(sz.Status), "ACTIVE"),
			Usage:       firstNonEmpty(strings.ToUpper(sz.Usage), "POLICY"),
			System:      sz.System,
			Created:     now,
			LastUpdated: now,
			Gateways:    parseSeedZoneAddresses(sz.Gateways),
			Proxies:     parseSeedZoneAddresses(sz.Proxies),
			Locations:   sz.Locations,
			ASNs:        sz.ASNs,
			ProxyType:   sz.ProxyType,
		}
		if err := t.repo.Put(ctx, kindZone, z.ID, z); err != nil {
			return err
		}
	}

	// 6. Seed System Logs.
	for _, ev := range seed.Logs {
		if ev.UUID == "" {
			ev.UUID = store.NewUUIDv7()
		}
		if ev.Published == "" {
			ev.Published = now
		}
		if ev.Version == "" {
			ev.Version = "0"
		}
		if ev.Severity == "" {
			ev.Severity = "INFO"
		}
		if ev.Outcome.Result == "" {
			ev.Outcome.Result = "SUCCESS"
		}
		if err := t.repo.Put(ctx, kindLog, ev.UUID, ev); err != nil {
			return err
		}
	}

	// 7. Seed Event Hooks.
	allHooks := append(seed.EventHooks, seed.EventHooks2...)
	for _, sh := range allHooks {
		h := EventHook{
			ID:                 firstNonEmpty(sh.ID, newHookID()),
			Status:             firstNonEmpty(strings.ToUpper(sh.Status), "ACTIVE"),
			Name:               firstNonEmpty(sh.Name, "Event Hook"),
			VerificationStatus: firstNonEmpty(strings.ToUpper(sh.VerificationStatus), "VERIFIED"),
			Channel:            sh.Channel,
			Created:            now,
			LastUpdated:        now,
			CreatedBy:          DefaultAdminID,
		}
		if h.Channel.Type == "" {
			h.Channel.Type = "HTTP"
		}
		if h.Channel.Version == "" {
			h.Channel.Version = "1.0.0"
		}
		if h.Channel.Config.URI == "" {
			h.Channel.Config.URI = firstNonEmpty(sh.URI, sh.URL)
		}
		if h.Channel.Config.AuthScheme == nil && sh.AuthValue != "" {
			h.Channel.Config.AuthScheme = &EventHookAuthScheme{
				Type:  "HEADER",
				Key:   firstNonEmpty(sh.AuthHeader, "Authorization"),
				Value: sh.AuthValue,
			}
		}
		h.Events = parseSeedHookEvents(sh.Events)
		if err := t.repo.Put(ctx, kindEventHook, h.ID, h); err != nil {
			return err
		}
	}

	return nil
}

// serveHTTP routes OAuth 2.0 Authorization Server and Management API v1 requests.
func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	// OAuth 2.0 Authorization Server routes:
	//   /oauth2/{authServerId}/v1/token | /revoke | /introspect
	//   /oauth2/v1/token | /revoke | /introspect
	if strings.HasPrefix(path, "/oauth2/") {
		t.routeOAuth2(w, r)
		return
	}

	// Management API v1 routes require SSWS or OAuth Bearer authentication.
	if strings.HasPrefix(path, "/api/v1/") || path == "/api/v1" {
		cred, ok := t.authenticate(r)
		if !ok {
			writeOktaError(w, http.StatusUnauthorized, "E0000011", "Invalid token provided", nil)
			return
		}
		t.routeAPIv1(w, r, cred)
		return
	}

	writeOktaError(w, http.StatusNotFound, "E0000007", "Not found: "+path, nil)
}

// authenticate verifies either "Authorization: SSWS <api_token>" or "Authorization: Bearer <oauth_token>".
func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, bool) {
	scheme, token := saasutil.ParseAuthHeader(r)
	if token == "" {
		return saasutil.Credential{}, false
	}
	ctx := r.Context()
	switch {
	case strings.EqualFold(scheme, "SSWS"):
		return t.auth.ValidateToken(ctx, token, saasutil.AuthKindSSWS, saasutil.AuthKindAPIKey)
	case strings.EqualFold(scheme, "Bearer"):
		return t.auth.ValidateToken(ctx, token, saasutil.AuthKindBearer, saasutil.AuthKindOAuthAccess)
	default:
		return saasutil.Credential{}, false
	}
}

// routeOAuth2 dispatches Okta OAuth 2.0 Authorization Server endpoints.
func (t *Twin) routeOAuth2(w http.ResponseWriter, r *http.Request) {
	trimmed := strings.Trim(strings.TrimPrefix(r.URL.Path, "/oauth2/"), "/")
	parts := strings.Split(trimmed, "/")

	var authServerID, action string
	switch {
	case len(parts) == 2 && parts[0] == "v1":
		authServerID = ""
		action = parts[1]
	case len(parts) == 3 && parts[1] == "v1":
		authServerID = parts[0]
		action = parts[2]
	default:
		writeOktaError(w, http.StatusNotFound, "E0000007", "Not found: "+r.URL.Path, nil)
		return
	}

	switch action {
	case "token":
		t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
			TokenPrefix:   "eyJraWQi.sim_okta_at_",
			RefreshPrefix: "sim_okta_rt_",
			DefaultScope:  "okta.users.manage okta.groups.manage okta.apps.manage okta.zones.manage okta.logs.read okta.eventHooks.manage",
			ExpiresIn:     3600,
			AllowedGrants: []string{
				"client_credentials",
				"authorization_code",
				"refresh_token",
				"urn:ietf:params:oauth:grant-type:jwt-bearer",
			},
		})
	case "revoke":
		t.handleOAuth2Revoke(w, r)
	case "introspect":
		t.handleOAuth2Introspect(w, r, authServerID)
	default:
		writeOktaError(w, http.StatusNotFound, "E0000007", "Not found: "+r.URL.Path, nil)
	}
}

func (t *Twin) validateOAuthClient(r *http.Request, params map[string]any) (saasutil.Credential, bool) {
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
	if clientID == "" {
		return saasutil.Credential{}, false
	}
	creds, err := t.auth.ListEffective(r.Context())
	if err != nil {
		return saasutil.Credential{}, false
	}
	for _, c := range creds {
		if c.Kind == saasutil.AuthKindOAuthClient && c.ClientID == clientID && (c.ClientSecret == "" || c.ClientSecret == clientSecret) {
			if c.Revoked || c.IsExpired() {
				return saasutil.Credential{}, false
			}
			return c, true
		}
	}
	return saasutil.Credential{}, false
}

func (t *Twin) handleOAuth2Revoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		saasutil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"error":             "invalid_request",
			"error_description": "revoke endpoint requires POST",
		})
		return
	}
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "malformed revoke request body",
		})
		return
	}
	for k, vals := range r.URL.Query() {
		if _, exists := params[k]; !exists && len(vals) > 0 {
			params[k] = vals[0]
		}
	}

	client, ok := t.validateOAuthClient(r, params)
	if !ok {
		saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
			"error":             "invalid_client",
			"error_description": "The client secret supplied for a confidential client is invalid.",
		})
		return
	}

	tok := saasutil.StringParam(params, "token")
	if tok == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "The request is missing the required 'token' parameter.",
		})
		return
	}

	t.mu.Lock()
	revoked, err := t.auth.RevokeByToken(r.Context(), tok)
	if err == nil && revoked {
		t.recordLogLocked(r.Context(), r, client, "app.oauth2.token.revoke", "Revoke OAuth 2.0 token", "INFO", "SUCCESS", "", []LogTarget{
			{ID: client.ClientID, Type: "AppInstance", DisplayName: client.ClientID},
		})
	}
	t.mu.Unlock()
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	// RFC 7009 / Okta returns 200 OK with empty body.
	w.WriteHeader(http.StatusOK)
}

func (t *Twin) handleOAuth2Introspect(w http.ResponseWriter, r *http.Request, authServerID string) {
	if r.Method != http.MethodPost {
		saasutil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"error":             "invalid_request",
			"error_description": "introspect endpoint requires POST",
		})
		return
	}
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "malformed introspect request body",
		})
		return
	}
	for k, vals := range r.URL.Query() {
		if _, exists := params[k]; !exists && len(vals) > 0 {
			params[k] = vals[0]
		}
	}

	client, ok := t.validateOAuthClient(r, params)
	if !ok {
		saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
			"error":             "invalid_client",
			"error_description": "The client secret supplied for a confidential client is invalid.",
		})
		return
	}

	tok := saasutil.StringParam(params, "token")
	if tok == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "The request is missing the required 'token' parameter.",
		})
		return
	}

	cred, valid := t.auth.ValidateToken(r.Context(), tok, saasutil.AuthKindOAuthAccess, saasutil.AuthKindOAuthRefresh, saasutil.AuthKindBearer)
	if !valid {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}

	iss := t.baseURL()
	aud := iss
	if authServerID != "" {
		iss = fmt.Sprintf("%s/oauth2/%s", t.baseURL(), authServerID)
		aud = "api://" + authServerID
	}

	var iat int64
	if ts, err := time.Parse(time.RFC3339, cred.CreatedAt); err == nil {
		iat = ts.Unix()
	} else {
		iat = time.Now().UTC().Unix()
	}
	exp := iat + 3600
	if ts, err := time.Parse(time.RFC3339, cred.ExpiresAt); err == nil {
		exp = ts.Unix()
	}

	sub := firstNonEmpty(cred.Email, cred.Owner, client.ClientID)
	resp := map[string]any{
		"active":     true,
		"scope":      strings.Join(cred.Scopes, " "),
		"username":   sub,
		"exp":        exp,
		"iat":        iat,
		"sub":        sub,
		"aud":        aud,
		"iss":        iss,
		"jti":        cred.ID,
		"token_type": "Bearer",
		"client_id":  client.ClientID,
		"uid":        firstNonEmpty(cred.Owner, DefaultAdminID),
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

// routeAPIv1 dispatches authenticated Okta Management API v1 requests.
func (t *Twin) routeAPIv1(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	trimmed := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1"), "/")
	if trimmed == "" {
		writeOktaError(w, http.StatusNotFound, "E0000007", "Not found: "+r.URL.Path, nil)
		return
	}
	parts := splitPathSegments(trimmed)

	switch parts[0] {
	case "users":
		t.routeUsers(w, r, cred, parts[1:])
	case "groups":
		t.routeGroups(w, r, cred, parts[1:])
	case "apps":
		t.routeApps(w, r, cred, parts[1:])
	case "zones":
		t.routeZones(w, r, cred, parts[1:])
	case "logs":
		t.routeLogs(w, r, cred, parts[1:])
	case "eventHooks":
		t.routeEventHooks(w, r, cred, parts[1:])
	default:
		writeOktaError(w, http.StatusNotFound, "E0000007", "Not found: "+r.URL.Path, nil)
	}
}

// recordLogLocked persists a System Log entry and asynchronously dispatches matching Event Hooks.
// Caller must hold t.mu.
func (t *Twin) recordLogLocked(
	ctx context.Context,
	r *http.Request,
	cred saasutil.Credential,
	eventType, displayMessage, severity, outcomeResult, outcomeReason string,
	targets []LogTarget,
) LogEvent {
	now := store.NowUTC()
	actorID := firstNonEmpty(cred.Owner, DefaultAdminID)
	actorAlt := firstNonEmpty(cred.Email, cred.ClientID, DefaultAdminEmail)
	actorName := DefaultAdminName
	if cred.Metadata != nil && cred.Metadata["displayName"] != "" {
		actorName = cred.Metadata["displayName"]
	} else if cred.Email != "" {
		actorName = cred.Email
	}

	var clientInfo *LogClient
	if r != nil {
		ip := r.RemoteAddr
		if host, _, err := net.SplitHostPort(ip); err == nil {
			ip = host
		}
		clientInfo = &LogClient{
			IPAddress: ip,
			UserAgent: &LogUserAgent{RawUserAgent: r.UserAgent()},
		}
	}

	ev := LogEvent{
		UUID:           store.NewUUIDv7(),
		Published:      now,
		EventType:      eventType,
		Version:        "0",
		Severity:       firstNonEmpty(severity, "INFO"),
		DisplayMessage: displayMessage,
		Actor: LogActor{
			ID:          actorID,
			Type:        "User",
			AlternateID: actorAlt,
			DisplayName: actorName,
		},
		Client: clientInfo,
		Outcome: LogOutcome{
			Result: firstNonEmpty(outcomeResult, "SUCCESS"),
			Reason: outcomeReason,
		},
		Target: targets,
	}

	_ = t.repo.Put(ctx, kindLog, ev.UUID, ev)
	t.dispatchEventHooksLocked(ctx, ev)
	return ev
}

func (t *Twin) dispatchEventHooksLocked(ctx context.Context, ev LogEvent) {
	recs, err := t.repo.List(ctx, kindEventHook)
	if err != nil || len(recs) == 0 {
		return
	}
	for _, rec := range recs {
		var hook EventHook
		if err := json.Unmarshal(rec.Payload, &hook); err != nil {
			continue
		}
		if !strings.EqualFold(hook.Status, "ACTIVE") {
			continue
		}
		if hook.Channel.Config.URI == "" {
			continue
		}
		if !hookMatchesEvent(hook.Events.Items, ev.EventType) {
			continue
		}

		envelope := map[string]any{
			"eventType":          "com.okta.event_hook",
			"eventTypeVersion":   "1.0",
			"cloudEventsVersion": "0.1",
			"source":             fmt.Sprintf("%s/api/v1/eventHooks/%s", t.baseURL(), hook.ID),
			"eventId":            store.NewUUIDv7(),
			"eventTime":          ev.Published,
			"contentType":        "application/json",
			"data": map[string]any{
				"events": []LogEvent{ev},
			},
		}
		payloadBytes, err := json.Marshal(envelope)
		if err != nil {
			continue
		}

		headers := map[string]string{
			"User-Agent": "Okta-Event-Hook/1.0 (Simverse)",
		}
		for _, hdr := range hook.Channel.Config.Headers {
			if strings.TrimSpace(hdr.Key) != "" {
				headers[hdr.Key] = hdr.Value
			}
		}
		if as := hook.Channel.Config.AuthScheme; as != nil && strings.TrimSpace(as.Key) != "" {
			headers[as.Key] = as.Value
			if as.Value != "" {
				headers["X-Okta-Event-Hook-Signature"] = saasutil.HMACSHA256Hex(as.Value, payloadBytes)
			}
		}
		t.webhooks.DispatchAsync(hook.ID, ev.EventType, hook.Channel.Config.URI, payloadBytes, headers)
	}
}

func hookMatchesEvent(items []string, eventType string) bool {
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "*" || strings.EqualFold(item, eventType) {
			return true
		}
	}
	return false
}

// Shared error, pagination, and helper utilities.

func writeOktaError(w http.ResponseWriter, status int, code, summary string, causes []ErrorCause) {
	if causes == nil {
		causes = []ErrorCause{}
	}
	saasutil.WriteJSON(w, status, ErrorResponse{
		ErrorCode:    code,
		ErrorSummary: summary,
		ErrorLink:    code,
		ErrorID:      newErrorID(),
		ErrorCauses:  causes,
	})
}

func writeValidationError(w http.ResponseWriter, field, msg string) {
	summary := "Api validation failed"
	if field != "" {
		summary = "Api validation failed: " + field
	}
	causes := []ErrorCause{}
	if msg != "" {
		causes = append(causes, ErrorCause{ErrorSummary: msg})
	}
	writeOktaError(w, http.StatusBadRequest, "E0000001", summary, causes)
}

func writeNotFoundError(w http.ResponseWriter, resourceType, id string) {
	summary := fmt.Sprintf("Not found: Resource not found: %s (%s)", id, resourceType)
	writeOktaError(w, http.StatusNotFound, "E0000007", summary, nil)
}

func writeMethodNotAllowed(w http.ResponseWriter) {
	writeOktaError(w, http.StatusMethodNotAllowed, "E0000022", "The endpoint does not support the provided HTTP method", nil)
}

func parseRequestFilter(r *http.Request) (filterExpr, filterExpr, error) {
	var fExpr, sExpr filterExpr
	var err error
	if f := strings.TrimSpace(r.URL.Query().Get("filter")); f != "" {
		fExpr, err = parseFilter(f)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid filter parameter: %w", err)
		}
	}
	if s := strings.TrimSpace(r.URL.Query().Get("search")); s != "" {
		sExpr, err = parseFilter(s)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid search parameter: %w", err)
		}
	}
	return fExpr, sExpr, nil
}

func paginateWithAfter[T any](items []T, after string, limit int, idOf func(T) string) ([]T, string) {
	start := 0
	if after != "" {
		for i, item := range items {
			if idOf(item) == after {
				start = i + 1
				break
			}
		}
	}
	page, hasMore := saasutil.PaginateSlice(items, start, limit)
	nextAfter := ""
	if hasMore && len(page) > 0 {
		nextAfter = idOf(page[len(page)-1])
	}
	return page, nextAfter
}

func (t *Twin) setPaginationLinks(w http.ResponseWriter, r *http.Request, nextAfter string, limit int) {
	selfQ := r.URL.Query()
	selfURL := t.baseURL() + r.URL.Path
	if enc := selfQ.Encode(); enc != "" {
		selfURL += "?" + enc
	}
	links := []string{fmt.Sprintf(`<%s>; rel="self"`, selfURL)}
	if nextAfter != "" {
		nextQ := r.URL.Query()
		nextQ.Set("after", nextAfter)
		nextQ.Set("limit", strconv.Itoa(limit))
		nextURL := t.baseURL() + r.URL.Path + "?" + nextQ.Encode()
		links = append(links, fmt.Sprintf(`<%s>; rel="next"`, nextURL))
	}
	w.Header().Set("Link", strings.Join(links, ", "))
}

func splitPathSegments(trimmed string) []string {
	raw := strings.Split(trimmed, "/")
	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		if seg == "" {
			continue
		}
		if dec, err := url.PathUnescape(seg); err == nil {
			out = append(out, dec)
		} else {
			out = append(out, seg)
		}
	}
	return out
}

func factorKey(userID, factorID string) string      { return userID + "/" + factorID }
func sessionKey(userID, sessionID string) string    { return userID + "/" + sessionID }
func groupMemberKey(groupID, userID string) string  { return groupID + "/" + userID }
func appUserKey(appID, userID string) string        { return appID + "/" + userID }

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func cloneMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func defaultAppNameForSignOn(signOnMode string) string {
	switch strings.ToUpper(signOnMode) {
	case "OPENID_CONNECT":
		return "oidc_client"
	case "SAML_2_0":
		return "saml_2_0"
	case "BOOKMARK":
		return "bookmark"
	case "BROWSER_PLUGIN":
		return "template_swa"
	default:
		return "custom_app"
	}
}

func parseSeedZoneAddresses(raw []any) []ZoneAddress {
	if len(raw) == 0 {
		return nil
	}
	out := make([]ZoneAddress, 0, len(raw))
	for _, item := range raw {
		switch v := item.(type) {
		case string:
			v = strings.TrimSpace(v)
			if v == "" {
				continue
			}
			addrType := "CIDR"
			if strings.Contains(v, "-") {
				addrType = "RANGE"
			}
			out = append(out, ZoneAddress{Type: addrType, Value: v})
		case map[string]any:
			var za ZoneAddress
			b, _ := json.Marshal(v)
			_ = json.Unmarshal(b, &za)
			if za.Value != "" {
				if za.Type == "" {
					za.Type = "CIDR"
				}
				out = append(out, za)
			}
		}
	}
	return out
}

func parseSeedHookEvents(raw any) EventHookEvents {
	res := EventHookEvents{Type: "EVENT_TYPE"}
	if raw == nil {
		return res
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return res
	}
	var structured EventHookEvents
	if err := json.Unmarshal(b, &structured); err == nil && (len(structured.Items) > 0 || structured.Type != "") {
		if structured.Type == "" {
			structured.Type = "EVENT_TYPE"
		}
		return structured
	}
	var list []string
	if err := json.Unmarshal(b, &list); err == nil {
		res.Items = list
	}
	return res
}

func isNotFound(err error) bool {
	return errors.Is(err, store.ErrNotFound)
}

package cloudflare

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time check that Twin implements core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

// Twin implements the Cloudflare REST API v4 SaaS twin (cloudflare.<tld>, api.cloudflare.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

// New creates a new Cloudflare SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	if strings.TrimSpace(tld) == "" {
		tld = "simverse"
	}
	repo := st.NewRepository("cloudflare")
	defaults := []saasutil.Credential{
		{
			ID:       DefaultAPITokenID,
			Kind:     saasutil.AuthKindBearer,
			Token:    DefaultAPIToken,
			Owner:    DefaultAuthEmail,
			Email:    DefaultAuthEmail,
			TenantID: DefaultAccountID,
			Scopes:   []string{"zone:edit", "dns:edit", "firewall:edit", "workers_kv:edit", "tokens:edit"},
			Metadata: map[string]string{
				"name": "Simverse Default API Token",
			},
		},
		{
			ID:       DefaultGlobalAPIKeyID,
			Kind:     saasutil.AuthKindAPIKey,
			Key:      DefaultAuthEmail,
			Email:    DefaultAuthEmail,
			Token:    DefaultGlobalAPIKey,
			Owner:    DefaultAuthEmail,
			TenantID: DefaultAccountID,
			Scopes:   []string{"global"},
			Metadata: map[string]string{
				"name": "Simverse Default Global API Key",
			},
		},
	}
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaults),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the twin's canonical Simverse identifier.
func (t *Twin) Name() string { return "cloudflare" }

// Hostnames returns the virtual hostnames routed to this twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"cloudflare." + t.tld,
		"api.cloudflare." + t.tld,
	}
}

// Handler returns the HTTP handler serving the Cloudflare REST API v4.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset clears all persisted Cloudflare domain records and credentials.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// AuthStore exposes the twin's persistent credential store for inspection and testing.
func (t *Twin) AuthStore() *saasutil.AuthStore {
	return t.auth
}

// WebhookDeliveries returns all recorded outbound webhook deliveries for inspection.
func (t *Twin) WebhookDeliveries(ctx context.Context) ([]saasutil.WebhookDelivery, error) {
	return t.webhooks.ListDeliveries(ctx)
}

// Seed populates initial Cloudflare credentials, accounts, tokens, zones, DNS records,
// firewall access rules, rulesets, Workers KV namespaces/entries, and webhook destinations.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}

	// 1. Seed credentials via saasutil.AuthStore.
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed cloudflare auth: %w", err)
	}

	// Normalize seeded API keys where scenario YAML placed the global key in `key` rather than `token`.
	if storedCreds, err := t.auth.ListStored(ctx); err == nil {
		for _, c := range storedCreds {
			changed := false
			if strings.EqualFold(c.Kind, saasutil.AuthKindAPIKey) || strings.EqualFold(c.Kind, saasutil.AuthKindKeyToken) {
				if c.Email != "" && c.Token == "" && c.Key != "" {
					c.Token = c.Key
					c.Key = c.Email
					changed = true
				} else if c.Email != "" && c.Key == "" {
					c.Key = c.Email
					changed = true
				}
			}
			if changed {
				if err := t.auth.Put(ctx, c); err != nil {
					return fmt.Errorf("normalize seeded cloudflare credential: %w", err)
				}
			}
		}
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedToken struct {
		ID         string         `json:"id"`
		Name       string         `json:"name"`
		Token      string         `json:"token"`
		Value      string         `json:"value"`
		Status     string         `json:"status"`
		AccountID  string         `json:"account_id"`
		TenantID   string         `json:"tenant_id"`
		Owner      string         `json:"owner"`
		NotBefore  string         `json:"not_before"`
		ExpiresOn  string         `json:"expires_on"`
		ExpiresAt  string         `json:"expires_at"`
		Policies   []TokenPolicy  `json:"policies"`
		Condition  map[string]any `json:"condition"`
		Revoked    bool           `json:"revoked"`
	}
	type seedDNSRecord struct {
		ID       string   `json:"id"`
		ZoneID   string   `json:"zone_id"`
		ZoneName string   `json:"zone_name"`
		Name     string   `json:"name"`
		Type     string   `json:"type"`
		Content  string   `json:"content"`
		Proxied  bool     `json:"proxied"`
		TTL      int      `json:"ttl"`
		Priority *int     `json:"priority"`
		Comment  string   `json:"comment"`
		Tags     []string `json:"tags"`
	}
	type seedAccessRule struct {
		ID            string           `json:"id"`
		ZoneID        string           `json:"zone_id"`
		ZoneName      string           `json:"zone_name"`
		Mode          string           `json:"mode"`
		Notes         string           `json:"notes"`
		Paused        bool             `json:"paused"`
		Configuration AccessRuleConfig `json:"configuration"`
	}
	type seedRuleset struct {
		ID          string        `json:"id"`
		ZoneID      string        `json:"zone_id"`
		ZoneName    string        `json:"zone_name"`
		Name        string        `json:"name"`
		Description string        `json:"description"`
		Kind        string        `json:"kind"`
		Phase       string        `json:"phase"`
		Version     string        `json:"version"`
		Rules       []RulesetRule `json:"rules"`
	}
	type seedZone struct {
		ID                  string             `json:"id"`
		Name                string             `json:"name"`
		Status              string             `json:"status"`
		Paused              bool               `json:"paused"`
		Type                string             `json:"type"`
		AccountID           string             `json:"account_id"`
		Account             *AccountRef        `json:"account"`
		NameServers         []string           `json:"name_servers"`
		DNSRecords          []seedDNSRecord    `json:"dns_records"`
		AccessRules         []seedAccessRule   `json:"access_rules"`
		FirewallAccessRules []seedAccessRule   `json:"firewall_access_rules"`
		Rulesets            []seedRuleset      `json:"rulesets"`
	}
	type seedKVEntry struct {
		Key         string         `json:"key"`
		Value       string         `json:"value"`
		ContentType string         `json:"content_type"`
		Expiration  int64          `json:"expiration"`
		Metadata    map[string]any `json:"metadata"`
	}
	type seedKVNamespace struct {
		ID        string          `json:"id"`
		AccountID string          `json:"account_id"`
		Title     string          `json:"title"`
		Values    json.RawMessage `json:"values"`
	}
	type seedWebhook struct {
		ID        string `json:"id"`
		AccountID string `json:"account_id"`
		Name      string `json:"name"`
		URL       string `json:"url"`
		Secret    string `json:"secret"`
	}

	var seed struct {
		Accounts            []Account         `json:"accounts"`
		Tokens              json.RawMessage   `json:"tokens"`
		Zones               []seedZone        `json:"zones"`
		DNSRecords          []seedDNSRecord   `json:"dns_records"`
		AccessRules         []seedAccessRule  `json:"access_rules"`
		FirewallAccessRules []seedAccessRule  `json:"firewall_access_rules"`
		Rulesets            []seedRuleset     `json:"rulesets"`
		KVNamespaces        []seedKVNamespace `json:"kv_namespaces"`
		Webhooks            []seedWebhook     `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode cloudflare seed: %w", err)
	}

	now := store.NowUTC()

	// Seed accounts.
	for _, acct := range seed.Accounts {
		if acct.ID == "" {
			acct.ID = newCFID()
		}
		if acct.Name == "" {
			acct.Name = "Account " + acct.ID[:8]
		}
		if acct.Type == "" {
			acct.Type = "standard"
		}
		if acct.CreatedOn == "" {
			acct.CreatedOn = now
		}
		if err := t.repo.Put(ctx, kindAccount, acct.ID, acct); err != nil {
			return err
		}
	}

	// Mirror seeded tokens into kindToken so GET/DELETE /user/tokens and /accounts/{id}/tokens see them.
	if len(seed.Tokens) > 0 && string(seed.Tokens) != "null" {
		var tokList []seedToken
		if err := json.Unmarshal(seed.Tokens, &tokList); err != nil {
			var strList []string
			if err2 := json.Unmarshal(seed.Tokens, &strList); err2 == nil {
				for i, s := range strList {
					s = strings.TrimSpace(s)
					if s == "" {
						continue
					}
					tokList = append(tokList, seedToken{
						Name:  fmt.Sprintf("Seeded Token %d", i+1),
						Token: s,
					})
				}
			}
		}
		storedCreds, _ := t.auth.ListStored(ctx)
		for _, st := range tokList {
			secret := firstNonEmpty(st.Token, st.Value)
			tokID := st.ID
			if tokID == "" && secret != "" {
				for _, c := range storedCreds {
					if c.Token == secret {
						tokID = c.ID
						break
					}
				}
			}
			if tokID == "" {
				tokID = newCFID()
			}
			status := firstNonEmpty(st.Status, "active")
			if st.Revoked {
				status = "disabled"
			}
			acctID := firstNonEmpty(st.AccountID, st.TenantID)
			exp := firstNonEmpty(st.ExpiresOn, st.ExpiresAt)
			rec := storedToken{
				Token: APIToken{
					ID:         tokID,
					Name:       firstNonEmpty(st.Name, "API Token"),
					Status:     status,
					IssuedOn:   now,
					ModifiedOn: now,
					NotBefore:  st.NotBefore,
					ExpiresOn:  exp,
					Policies:   nonNilPolicies(st.Policies),
					Condition:  st.Condition,
				},
				Secret:    secret,
				AccountID: acctID,
				Owner:     firstNonEmpty(st.Owner, DefaultAuthEmail),
			}
			if err := t.repo.Put(ctx, kindToken, rec.Token.ID, rec); err != nil {
				return err
			}
			if secret != "" {
				_ = t.auth.Put(ctx, saasutil.Credential{
					ID:        tokID,
					Kind:      saasutil.AuthKindBearer,
					Token:     secret,
					Owner:     rec.Owner,
					TenantID:  acctID,
					ExpiresAt: exp,
					Revoked:   st.Revoked || status == "disabled",
				})
			}
		}
	}

	zoneByName := map[string]Zone{}
	saveZoneRecord := func(sr seedDNSRecord, z Zone) error {
		recType := strings.ToUpper(strings.TrimSpace(sr.Type))
		if recType == "" {
			recType = "A"
		}
		name := normalizeDNSName(sr.Name, z.Name)
		ttl := sr.TTL
		if ttl <= 0 {
			ttl = 1
		}
		rec := DNSRecord{
			ID:         firstNonEmpty(sr.ID, newCFID()),
			ZoneID:     z.ID,
			ZoneName:   z.Name,
			Name:       name,
			Type:       recType,
			Content:    sr.Content,
			Proxiable:  isProxiableType(recType),
			Proxied:    sr.Proxied,
			TTL:        ttl,
			Locked:     false,
			Priority:   sr.Priority,
			Comment:    sr.Comment,
			Tags:       nonNilStrings(sr.Tags),
			Meta:       map[string]any{"auto_added": false},
			CreatedOn:  now,
			ModifiedOn: now,
		}
		return t.repo.Put(ctx, kindDNSRecord, rec.ID, rec)
	}
	saveAccessRule := func(ar seedAccessRule, z Zone) error {
		rule := FirewallAccessRule{
			ID:            firstNonEmpty(ar.ID, newCFID()),
			Paused:        ar.Paused,
			Mode:          firstNonEmpty(ar.Mode, "block"),
			Notes:         ar.Notes,
			AllowedModes:  allowedAccessRuleModes(),
			Configuration: ar.Configuration,
			Scope: AccessRuleScope{
				ID:   z.ID,
				Name: z.Name,
				Type: "zone",
			},
			CreatedOn:  now,
			ModifiedOn: now,
		}
		return t.repo.Put(ctx, kindAccessRule, rule.ID, rule)
	}
	saveRuleset := func(rs seedRuleset, z Zone) error {
		rules := normalizeRulesetRules(rs.Rules, now)
		item := Ruleset{
			ID:          firstNonEmpty(rs.ID, newCFID()),
			ZoneID:      z.ID,
			Name:        firstNonEmpty(rs.Name, "default"),
			Description: rs.Description,
			Kind:        firstNonEmpty(rs.Kind, "zone"),
			Phase:       firstNonEmpty(rs.Phase, "http_request_firewall_custom"),
			Version:     firstNonEmpty(rs.Version, "1"),
			Source:      "firewall_custom",
			LastUpdated: now,
			Rules:       rules,
		}
		return t.repo.Put(ctx, kindRuleset, item.ID, item)
	}

	// Seed zones and nested resources.
	for _, sz := range seed.Zones {
		acctRef := AccountRef{ID: DefaultAccountID, Name: DefaultAccountName}
		if sz.Account != nil {
			if sz.Account.ID != "" {
				acctRef.ID = sz.Account.ID
			}
			if sz.Account.Name != "" {
				acctRef.Name = sz.Account.Name
			}
		} else if sz.AccountID != "" {
			acctRef.ID = sz.AccountID
			if a, err := t.getAccount(ctx, sz.AccountID); err == nil {
				acctRef.Name = a.Name
			}
		}
		ns := sz.NameServers
		if len(ns) == 0 {
			ns = []string{"ns1.cloudflare." + t.tld, "ns2.cloudflare." + t.tld}
		}
		z := Zone{
			ID:              firstNonEmpty(sz.ID, newCFID()),
			Name:            strings.ToLower(strings.TrimSpace(sz.Name)),
			Status:          firstNonEmpty(sz.Status, "active"),
			Paused:          sz.Paused,
			Type:            firstNonEmpty(sz.Type, "full"),
			DevelopmentMode: 0,
			NameServers:     ns,
			CreatedOn:       now,
			ModifiedOn:      now,
			ActivatedOn:     now,
			Account:         acctRef,
			Plan:            defaultPlan(),
		}
		if err := t.repo.Put(ctx, kindZone, z.ID, z); err != nil {
			return err
		}
		zoneByName[z.Name] = z

		for _, dr := range sz.DNSRecords {
			if err := saveZoneRecord(dr, z); err != nil {
				return err
			}
		}
		for _, ar := range sz.AccessRules {
			if err := saveAccessRule(ar, z); err != nil {
				return err
			}
		}
		for _, ar := range sz.FirewallAccessRules {
			if err := saveAccessRule(ar, z); err != nil {
				return err
			}
		}
		for _, rs := range sz.Rulesets {
			if err := saveRuleset(rs, z); err != nil {
				return err
			}
		}
	}

	resolveSeedZone := func(zoneID, zoneName string) (Zone, error) {
		if zoneID != "" {
			if z, err := t.getZone(ctx, zoneID); err == nil {
				return z, nil
			}
		}
		if zoneName != "" {
			if z, ok := zoneByName[strings.ToLower(strings.TrimSpace(zoneName))]; ok {
				return z, nil
			}
			for _, z := range t.listZones(ctx) {
				if strings.EqualFold(z.Name, zoneName) {
					return z, nil
				}
			}
		}
		return Zone{}, fmt.Errorf("zone %q/%q not found", zoneID, zoneName)
	}

	// Top-level DNS records, access rules, rulesets.
	for _, dr := range seed.DNSRecords {
		z, err := resolveSeedZone(dr.ZoneID, dr.ZoneName)
		if err != nil {
			return fmt.Errorf("seed dns_record %q: %w", dr.Name, err)
		}
		if err := saveZoneRecord(dr, z); err != nil {
			return err
		}
	}
	for _, ar := range append(seed.AccessRules, seed.FirewallAccessRules...) {
		z, err := resolveSeedZone(ar.ZoneID, ar.ZoneName)
		if err != nil {
			return fmt.Errorf("seed access_rule: %w", err)
		}
		if err := saveAccessRule(ar, z); err != nil {
			return err
		}
	}
	for _, rs := range seed.Rulesets {
		z, err := resolveSeedZone(rs.ZoneID, rs.ZoneName)
		if err != nil {
			return fmt.Errorf("seed ruleset %q: %w", rs.Name, err)
		}
		if err := saveRuleset(rs, z); err != nil {
			return err
		}
	}

	// Seed Workers KV namespaces and optional initial key-value pairs.
	for _, ns := range seed.KVNamespaces {
		acctID := firstNonEmpty(ns.AccountID, DefaultAccountID)
		nsID := firstNonEmpty(ns.ID, newCFID())
		rec := storedKVNamespace{
			Namespace: KVNamespace{
				ID:                  nsID,
				AccountID:           acctID,
				Title:               firstNonEmpty(ns.Title, "kv-"+nsID[:8]),
				SupportsURLEncoding: true,
			},
			AccountID: acctID,
		}
		if err := t.repo.Put(ctx, kindKVNamespace, nsID, rec); err != nil {
			return err
		}
		if len(ns.Values) > 0 && string(ns.Values) != "null" {
			var kvMap map[string]string
			if err := json.Unmarshal(ns.Values, &kvMap); err == nil {
				for k, v := range kvMap {
					entry := storedKVEntry{
						NamespaceID: nsID,
						AccountID:   acctID,
						Key:         k,
						ValueBase64: base64.StdEncoding.EncodeToString([]byte(v)),
						ContentType: "text/plain; charset=utf-8",
						UpdatedOn:   now,
					}
					if err := t.repo.Put(ctx, kindKVEntry, kvEntryKey(nsID, k), entry); err != nil {
						return err
					}
				}
			} else {
				var entries []seedKVEntry
				if err := json.Unmarshal(ns.Values, &entries); err == nil {
					for _, e := range entries {
						if e.Key == "" {
							continue
						}
						entry := storedKVEntry{
							NamespaceID: nsID,
							AccountID:   acctID,
							Key:         e.Key,
							ValueBase64: base64.StdEncoding.EncodeToString([]byte(e.Value)),
							ContentType: firstNonEmpty(e.ContentType, "text/plain; charset=utf-8"),
							Expiration:  e.Expiration,
							Metadata:    e.Metadata,
							UpdatedOn:   now,
						}
						if err := t.repo.Put(ctx, kindKVEntry, kvEntryKey(nsID, e.Key), entry); err != nil {
							return err
						}
					}
				}
			}
		}
	}

	// Seed webhook destinations.
	for _, wh := range seed.Webhooks {
		if strings.TrimSpace(wh.URL) == "" {
			continue
		}
		acctID := firstNonEmpty(wh.AccountID, DefaultAccountID)
		whID := firstNonEmpty(wh.ID, newCFID())
		rec := storedWebhook{
			Destination: WebhookDestination{
				ID:        whID,
				AccountID: acctID,
				Name:      firstNonEmpty(wh.Name, "Webhook "+whID[:8]),
				URL:       strings.TrimSpace(wh.URL),
				Type:      "generic",
				CreatedAt: now,
			},
			AccountID: acctID,
			Secret:    wh.Secret,
		}
		if err := t.repo.Put(ctx, kindWebhook, whID, rec); err != nil {
			return err
		}
	}

	return nil
}

// ---------- HTTP Routing & Authentication ----------

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	rawPath := r.URL.Path
	if rawPath == "/health" && r.Method == http.MethodGet {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"service": "cloudflare",
		})
		return
	}

	if !strings.HasPrefix(rawPath, "/client/v4/") && rawPath != "/client/v4" {
		writeCFError(w, http.StatusNotFound, 7000, "No route for that URI")
		return
	}

	// Strictly authenticate all /client/v4/* endpoints before routing.
	cred, ok := t.authenticate(w, r)
	if !ok {
		return
	}

	// Special handling for Workers KV values/{key} so URL-encoded keys (including slashes) are preserved.
	escapedPath := r.URL.EscapedPath()
	if strings.HasPrefix(escapedPath, "/client/v4/accounts/") && strings.Contains(escapedPath, "/storage/kv/namespaces/") && strings.Contains(escapedPath, "/values/") {
		if t.tryRouteKVValue(w, r, escapedPath) {
			return
		}
	}

	path := strings.TrimRight(rawPath, "/")
	sub := strings.TrimPrefix(path, "/client/v4")
	segs := splitSegments(sub)
	if len(segs) == 0 {
		writeCFError(w, http.StatusNotFound, 7000, "No route for that URI")
		return
	}

	switch segs[0] {
	case "user":
		t.routeUser(w, r, cred, segs[1:])
	case "accounts":
		t.routeAccounts(w, r, cred, segs[1:])
	case "zones":
		t.routeZones(w, r, cred, segs[1:])
	default:
		writeCFError(w, http.StatusNotFound, 7000, "No route for that URI")
	}
}

// authenticate enforces Cloudflare's two documented authentication schemes:
//  1. Scoped API Token: Authorization: Bearer <api_token>
//  2. Global API Key:   X-Auth-Email: <email> AND X-Auth-Key: <global_api_key>
func (t *Twin) authenticate(w http.ResponseWriter, r *http.Request) (saasutil.Credential, bool) {
	ctx := r.Context()

	rawAuth := strings.TrimSpace(r.Header.Get("Authorization"))
	if rawAuth != "" {
		token, ok := saasutil.ExtractBearer(r)
		if !ok {
			// Wrong Authorization scheme (e.g., Basic, Token, or missing scheme).
			writeCFAuthError(w)
			return saasutil.Credential{}, false
		}
		cred, valid := t.auth.ValidateToken(ctx, token, saasutil.AuthKindBearer, saasutil.AuthKindToken)
		if !valid {
			writeCFAuthError(w)
			return saasutil.Credential{}, false
		}
		return cred, true
	}

	email := strings.TrimSpace(r.Header.Get("X-Auth-Email"))
	apiKey := strings.TrimSpace(r.Header.Get("X-Auth-Key"))
	if email == "" || apiKey == "" {
		writeCFAuthError(w)
		return saasutil.Credential{}, false
	}

	cred, valid := t.auth.ValidateKeyPair(ctx, email, apiKey, saasutil.AuthKindAPIKey, saasutil.AuthKindKeyToken)
	if !valid {
		writeCFAuthError(w)
		return saasutil.Credential{}, false
	}
	return cred, true
}

// ---------- User & Token Routes ----------

func (t *Twin) routeUser(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, segs []string) {
	if len(segs) == 0 {
		if r.Method == http.MethodGet {
			writeCFSuccess(w, http.StatusOK, map[string]any{
				"id":         "7c5dae5552338874e5053f2534d2767a",
				"email":      firstNonEmpty(cred.Email, DefaultAuthEmail),
				"username":   "simverse-admin",
				"first_name": "Simverse",
				"last_name":  "Admin",
				"suspended":  false,
			}, nil)
			return
		}
		writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
		return
	}

	if segs[0] != "tokens" {
		writeCFError(w, http.StatusNotFound, 7000, "No route for that URI")
		return
	}

	t.routeTokens(w, r, cred, "", segs[1:])
}

func (t *Twin) routeTokens(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, accountID string, segs []string) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	// GET .../tokens/verify
	if len(segs) == 1 && segs[0] == "verify" {
		if r.Method != http.MethodGet {
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
			return
		}
		res := map[string]any{
			"id":     cred.ID,
			"status": "active",
		}
		if st, err := t.getStoredToken(ctx, cred.ID); err == nil {
			if st.Token.NotBefore != "" {
				res["not_before"] = st.Token.NotBefore
			}
			if st.Token.ExpiresOn != "" {
				res["expires_on"] = st.Token.ExpiresOn
			}
		} else if cred.ExpiresAt != "" {
			res["expires_on"] = cred.ExpiresAt
		}
		writeCFSuccess(w, http.StatusOK, res, nil, APIMessage{
			Code:    10000,
			Message: "This API Token is valid and active",
			Type:    nil,
		})
		return
	}

	// .../tokens
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListTokens(ctx, w, r, accountID)
		case http.MethodPost:
			t.handleCreateToken(ctx, w, r, cred, accountID)
		default:
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
		}
		return
	}

	// .../tokens/{id}
	if len(segs) == 1 {
		tokID := segs[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetToken(ctx, w, accountID, tokID)
		case http.MethodPut:
			t.handleUpdateToken(ctx, w, r, accountID, tokID)
		case http.MethodDelete:
			t.handleDeleteToken(ctx, w, accountID, tokID)
		default:
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
		}
		return
	}

	writeCFError(w, http.StatusNotFound, 7000, "No route for that URI")
}

func (t *Twin) handleListTokens(ctx context.Context, w http.ResponseWriter, r *http.Request, accountID string) {
	statusFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
	tokens := t.listTokens(ctx, accountID)

	filtered := make([]APIToken, 0, len(tokens))
	for _, st := range tokens {
		if st.Deleted {
			continue
		}
		if statusFilter != "" && !strings.EqualFold(st.Token.Status, statusFilter) {
			continue
		}
		tok := st.Token
		tok.Value = "" // Never expose plaintext token secret on list
		filtered = append(filtered, tok)
	}

	page, perPage := parsePagination(r, 20, 100)
	paged, info := paginateCF(filtered, page, perPage)
	writeCFSuccess(w, http.StatusOK, paged, info)
}

func (t *Twin) handleCreateToken(ctx context.Context, w http.ResponseWriter, r *http.Request, cred saasutil.Credential, accountID string) {
	var body struct {
		Name      string         `json:"name"`
		Status    string         `json:"status"`
		Policies  []TokenPolicy  `json:"policies"`
		Condition map[string]any `json:"condition"`
		NotBefore string         `json:"not_before"`
		ExpiresOn string         `json:"expires_on"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeCFError(w, http.StatusBadRequest, 1000, "Invalid JSON request body")
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		writeCFError(w, http.StatusBadRequest, 1000, "Token name is required")
		return
	}
	status := strings.ToLower(strings.TrimSpace(body.Status))
	if status == "" {
		status = "active"
	}
	if status != "active" && status != "disabled" {
		writeCFError(w, http.StatusBadRequest, 1000, "Invalid token status: must be active or disabled")
		return
	}

	now := store.NowUTC()
	tokID := newCFID()
	secretVal := saasutil.RandomID("cf_tok_", 20)

	policies := nonNilPolicies(body.Policies)
	for i := range policies {
		if policies[i].ID == "" {
			policies[i].ID = newCFID()
		}
		if policies[i].Effect == "" {
			policies[i].Effect = "allow"
		}
	}

	rec := storedToken{
		Token: APIToken{
			ID:         tokID,
			Name:       name,
			Status:     status,
			IssuedOn:   now,
			ModifiedOn: now,
			NotBefore:  strings.TrimSpace(body.NotBefore),
			ExpiresOn:  strings.TrimSpace(body.ExpiresOn),
			Policies:   policies,
			Condition:  body.Condition,
		},
		Secret:    secretVal,
		AccountID: accountID,
		Owner:     firstNonEmpty(cred.Email, cred.Owner, DefaultAuthEmail),
	}

	if err := t.repo.Put(ctx, kindToken, tokID, rec); err != nil {
		writeCFError(w, http.StatusInternalServerError, 1000, "Failed to persist token")
		return
	}

	if err := t.auth.Put(ctx, saasutil.Credential{
		ID:        tokID,
		Kind:      saasutil.AuthKindBearer,
		Token:     secretVal,
		Owner:     rec.Owner,
		Email:     rec.Owner,
		TenantID:  firstNonEmpty(accountID, DefaultAccountID),
		ExpiresAt: rec.Token.ExpiresOn,
		Revoked:   status == "disabled",
		Metadata:  map[string]string{"name": name},
	}); err != nil {
		writeCFError(w, http.StatusInternalServerError, 1000, "Failed to register token credential")
		return
	}

	respTok := rec.Token
	respTok.Value = secretVal
	t.dispatchWebhookEvent(ctx, firstNonEmpty(accountID, DefaultAccountID), "token.created", map[string]any{
		"id":         tokID,
		"name":       name,
		"account_id": accountID,
	})
	writeCFSuccess(w, http.StatusOK, respTok, nil)
}

func (t *Twin) handleGetToken(ctx context.Context, w http.ResponseWriter, accountID, tokID string) {
	st, err := t.findTokenInScope(ctx, accountID, tokID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 1000, "Token not found")
		return
	}
	tok := st.Token
	tok.Value = ""
	writeCFSuccess(w, http.StatusOK, tok, nil)
}

func (t *Twin) handleUpdateToken(ctx context.Context, w http.ResponseWriter, r *http.Request, accountID, tokID string) {
	st, err := t.findTokenInScope(ctx, accountID, tokID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 1000, "Token not found")
		return
	}
	var body struct {
		Name      *string        `json:"name"`
		Status    *string        `json:"status"`
		Policies  []TokenPolicy  `json:"policies"`
		Condition map[string]any `json:"condition"`
		NotBefore *string        `json:"not_before"`
		ExpiresOn *string        `json:"expires_on"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeCFError(w, http.StatusBadRequest, 1000, "Invalid JSON request body")
		return
	}
	if body.Name != nil && strings.TrimSpace(*body.Name) != "" {
		st.Token.Name = strings.TrimSpace(*body.Name)
	}
	if body.Status != nil {
		s := strings.ToLower(strings.TrimSpace(*body.Status))
		if s != "active" && s != "disabled" {
			writeCFError(w, http.StatusBadRequest, 1000, "Invalid token status")
			return
		}
		st.Token.Status = s
	}
	if body.Policies != nil {
		st.Token.Policies = body.Policies
	}
	if body.Condition != nil {
		st.Token.Condition = body.Condition
	}
	if body.NotBefore != nil {
		st.Token.NotBefore = strings.TrimSpace(*body.NotBefore)
	}
	if body.ExpiresOn != nil {
		st.Token.ExpiresOn = strings.TrimSpace(*body.ExpiresOn)
	}
	st.Token.ModifiedOn = store.NowUTC()

	if err := t.repo.Put(ctx, kindToken, st.Token.ID, st); err != nil {
		writeCFError(w, http.StatusInternalServerError, 1000, "Failed to update token")
		return
	}

	// Synchronize status/expiration with AuthStore.
	if creds, err := t.auth.ListEffective(ctx); err == nil {
		for _, c := range creds {
			if c.ID == tokID {
				c.Revoked = st.Token.Status == "disabled"
				c.ExpiresAt = st.Token.ExpiresOn
				_ = t.auth.Put(ctx, c)
				break
			}
		}
	}

	tok := st.Token
	tok.Value = ""
	writeCFSuccess(w, http.StatusOK, tok, nil)
}

func (t *Twin) handleDeleteToken(ctx context.Context, w http.ResponseWriter, accountID, tokID string) {
	st, err := t.findTokenInScope(ctx, accountID, tokID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 1000, "Token not found")
		return
	}

	// Mark deleted in token repository (tombstone ensures even default token disappears).
	st.Deleted = true
	st.Token.Status = "disabled"
	st.Token.ModifiedOn = store.NowUTC()
	if err := t.repo.Put(ctx, kindToken, st.Token.ID, st); err != nil {
		writeCFError(w, http.StatusInternalServerError, 1000, "Failed to delete token")
		return
	}

	// Immediately revoke in AuthStore by ID and by secret value.
	_, _ = t.auth.RevokeByToken(ctx, tokID)
	if st.Secret != "" {
		_, _ = t.auth.RevokeByToken(ctx, st.Secret)
	}

	t.dispatchWebhookEvent(ctx, firstNonEmpty(accountID, DefaultAccountID), "token.revoked", map[string]any{
		"id":         tokID,
		"account_id": accountID,
	})
	writeCFSuccess(w, http.StatusOK, map[string]any{"id": tokID}, nil)
}

func (t *Twin) getStoredToken(ctx context.Context, id string) (storedToken, error) {
	var st storedToken
	err := t.repo.Get(ctx, kindToken, id, &st)
	return st, err
}

func (t *Twin) defaultUserToken() storedToken {
	return storedToken{
		Token: APIToken{
			ID:         DefaultAPITokenID,
			Name:       "Simverse Default API Token",
			Status:     "active",
			IssuedOn:   "2025-01-01T00:00:00Z",
			ModifiedOn: "2025-01-01T00:00:00Z",
			Policies: []TokenPolicy{
				{
					ID:     "cf000000000000000000000000000010",
					Effect: "allow",
					Resources: map[string]string{
						"com.cloudflare.api.account.*": "*",
					},
					PermissionGroups: []PermissionGroup{
						{ID: "82e64a83756745bbbb1c9c2701bf816b", Name: "Zone Edit"},
						{ID: "4755a26eedb94da69e1066d98aa820be", Name: "DNS Write"},
					},
				},
			},
		},
		Secret:    DefaultAPIToken,
		AccountID: "",
		Owner:     DefaultAuthEmail,
	}
}

func (t *Twin) listTokens(ctx context.Context, accountID string) []storedToken {
	recs, err := t.repo.List(ctx, kindToken)
	if err != nil {
		return nil
	}
	out := make([]storedToken, 0, len(recs)+1)
	seenDefault := false
	for _, rec := range recs {
		var st storedToken
		if err := json.Unmarshal(rec.Payload, &st); err != nil {
			continue
		}
		if st.Token.ID == DefaultAPITokenID {
			seenDefault = true
		}
		if st.AccountID == accountID {
			out = append(out, st)
		}
	}
	if accountID == "" && !seenDefault {
		out = append([]storedToken{t.defaultUserToken()}, out...)
	}
	return out
}

func (t *Twin) findTokenInScope(ctx context.Context, accountID, tokID string) (storedToken, error) {
	if st, err := t.getStoredToken(ctx, tokID); err == nil {
		if st.Deleted || st.AccountID != accountID {
			return storedToken{}, store.ErrNotFound
		}
		return st, nil
	}
	if accountID == "" && tokID == DefaultAPITokenID {
		return t.defaultUserToken(), nil
	}
	return storedToken{}, store.ErrNotFound
}

// ---------- Account Routes ----------

func (t *Twin) routeAccounts(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, segs []string) {
	ctx := r.Context()

	// GET /client/v4/accounts
	if len(segs) == 0 {
		if r.Method != http.MethodGet {
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
			return
		}
		t.mu.Lock()
		accts := t.listAccounts(ctx)
		t.mu.Unlock()
		page, perPage := parsePagination(r, 20, 100)
		paged, info := paginateCF(accts, page, perPage)
		writeCFSuccess(w, http.StatusOK, paged, info)
		return
	}

	accountID := segs[0]

	// GET /client/v4/accounts/{account_id}
	if len(segs) == 1 {
		if r.Method != http.MethodGet {
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
			return
		}
		t.mu.Lock()
		acct, err := t.getAccount(ctx, accountID)
		t.mu.Unlock()
		if err != nil {
			writeCFError(w, http.StatusNotFound, 1003, "Account not found")
			return
		}
		writeCFSuccess(w, http.StatusOK, acct, nil)
		return
	}

	switch segs[1] {
	case "tokens":
		t.routeTokens(w, r, cred, accountID, segs[2:])
	case "storage":
		if len(segs) >= 4 && segs[2] == "kv" && segs[3] == "namespaces" {
			t.routeKVNamespaces(w, r, accountID, segs[4:])
			return
		}
		writeCFError(w, http.StatusNotFound, 7000, "No route for that URI")
	case "alerting":
		if len(segs) >= 5 && segs[2] == "v3" && segs[3] == "destinations" && segs[4] == "webhooks" {
			t.routeWebhooks(w, r, accountID, segs[5:])
			return
		}
		writeCFError(w, http.StatusNotFound, 7000, "No route for that URI")
	default:
		writeCFError(w, http.StatusNotFound, 7000, "No route for that URI")
	}
}

func (t *Twin) listAccounts(ctx context.Context) []Account {
	recs, _ := t.repo.List(ctx, kindAccount)
	out := make([]Account, 0, len(recs)+1)
	seenDefault := false
	for _, rec := range recs {
		var a Account
		if err := json.Unmarshal(rec.Payload, &a); err == nil {
			if a.ID == DefaultAccountID {
				seenDefault = true
			}
			out = append(out, a)
		}
	}
	if !seenDefault {
		out = append([]Account{{
			ID:        DefaultAccountID,
			Name:      DefaultAccountName,
			Type:      "standard",
			CreatedOn: "2025-01-01T00:00:00Z",
		}}, out...)
	}
	return out
}

func (t *Twin) getAccount(ctx context.Context, accountID string) (Account, error) {
	var a Account
	if err := t.repo.Get(ctx, kindAccount, accountID, &a); err == nil {
		return a, nil
	}
	if accountID == DefaultAccountID {
		return Account{
			ID:        DefaultAccountID,
			Name:      DefaultAccountName,
			Type:      "standard",
			CreatedOn: "2025-01-01T00:00:00Z",
		}, nil
	}
	return Account{}, store.ErrNotFound
}

// ---------- Alerting v3 Webhook Destinations ----------

func (t *Twin) routeWebhooks(w http.ResponseWriter, r *http.Request, accountID string, segs []string) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			list := t.listWebhooks(ctx, accountID)
			out := make([]WebhookDestination, 0, len(list))
			for _, sw := range list {
				out = append(out, sw.Destination)
			}
			writeCFSuccess(w, http.StatusOK, out, nil)
		case http.MethodPost:
			var body struct {
				Name   string `json:"name"`
				URL    string `json:"url"`
				Secret string `json:"secret"`
			}
			if err := saasutil.DecodeJSON(r, &body); err != nil {
				writeCFError(w, http.StatusBadRequest, 1000, "Invalid JSON request body")
				return
			}
			name := strings.TrimSpace(body.Name)
			targetURL := strings.TrimSpace(body.URL)
			if name == "" || targetURL == "" {
				writeCFError(w, http.StatusBadRequest, 1000, "name and url are required")
				return
			}
			parsed, err := url.Parse(targetURL)
			if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
				writeCFError(w, http.StatusBadRequest, 1000, "Invalid webhook URL")
				return
			}
			whID := newCFID()
			rec := storedWebhook{
				Destination: WebhookDestination{
					ID:        whID,
					AccountID: accountID,
					Name:      name,
					URL:       targetURL,
					Type:      "generic",
					CreatedAt: store.NowUTC(),
				},
				AccountID: accountID,
				Secret:    body.Secret,
			}
			if err := t.repo.Put(ctx, kindWebhook, whID, rec); err != nil {
				writeCFError(w, http.StatusInternalServerError, 1000, "Failed to persist webhook")
				return
			}
			writeCFSuccess(w, http.StatusOK, map[string]any{"id": whID}, nil)
		default:
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
		}
		return
	}

	if len(segs) == 1 {
		whID := segs[0]
		var sw storedWebhook
		if err := t.repo.Get(ctx, kindWebhook, whID, &sw); err != nil || sw.AccountID != accountID {
			writeCFError(w, http.StatusNotFound, 1000, "Webhook destination not found")
			return
		}
		switch r.Method {
		case http.MethodGet:
			writeCFSuccess(w, http.StatusOK, sw.Destination, nil)
		case http.MethodPut:
			var body struct {
				Name   string `json:"name"`
				URL    string `json:"url"`
				Secret string `json:"secret"`
			}
			if err := saasutil.DecodeJSON(r, &body); err != nil {
				writeCFError(w, http.StatusBadRequest, 1000, "Invalid JSON request body")
				return
			}
			if strings.TrimSpace(body.Name) != "" {
				sw.Destination.Name = strings.TrimSpace(body.Name)
			}
			if strings.TrimSpace(body.URL) != "" {
				sw.Destination.URL = strings.TrimSpace(body.URL)
			}
			if body.Secret != "" {
				sw.Secret = body.Secret
			}
			_ = t.repo.Put(ctx, kindWebhook, whID, sw)
			writeCFSuccess(w, http.StatusOK, map[string]any{"id": whID}, nil)
		case http.MethodDelete:
			_, _ = t.repo.Delete(ctx, kindWebhook, whID)
			writeCFSuccess(w, http.StatusOK, map[string]any{"id": whID}, nil)
		default:
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
		}
		return
	}

	writeCFError(w, http.StatusNotFound, 7000, "No route for that URI")
}

func (t *Twin) listWebhooks(ctx context.Context, accountID string) []storedWebhook {
	recs, _ := t.repo.List(ctx, kindWebhook)
	out := make([]storedWebhook, 0, len(recs))
	for _, rec := range recs {
		var sw storedWebhook
		if err := json.Unmarshal(rec.Payload, &sw); err == nil {
			if accountID == "" || sw.AccountID == accountID {
				out = append(out, sw)
			}
		}
	}
	return out
}

func (t *Twin) dispatchWebhookEvent(ctx context.Context, accountID, alertType string, data map[string]any) {
	hooks := t.listWebhooks(ctx, accountID)
	if len(hooks) == 0 {
		return
	}
	payloadObj := map[string]any{
		"text":       fmt.Sprintf("Cloudflare event: %s", alertType),
		"alert_type": alertType,
		"account_id": accountID,
		"timestamp":  store.NowUTC(),
		"data":       data,
	}
	payload, err := json.Marshal(payloadObj)
	if err != nil {
		return
	}
	for _, sw := range hooks {
		headers := map[string]string{
			"X-Cloudflare-Event": alertType,
		}
		if sw.Secret != "" {
			headers["cf-webhook-auth"] = sw.Secret
			headers["X-Cloudflare-Signature-256"] = "sha256=" + saasutil.HMACSHA256Hex(sw.Secret, payload)
		}
		t.webhooks.DispatchAsync(sw.Destination.ID, alertType, sw.Destination.URL, payload, headers)
	}
}

// ---------- Shared Helpers ----------

func splitSegments(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	raw := strings.Split(p, "/")
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func parsePagination(r *http.Request, defaultPerPage, maxPerPage int) (int, int) {
	page := saasutil.IntQuery(r, "page", 1, 100000)
	if page < 1 {
		page = 1
	}
	perPage := saasutil.IntQuery(r, "per_page", defaultPerPage, maxPerPage)
	if perPage < 1 {
		perPage = defaultPerPage
	}
	return page, perPage
}

func paginateCF[T any](items []T, page, perPage int) ([]T, ResultInfo) {
	total := len(items)
	totalPages := 0
	if total > 0 {
		totalPages = (total + perPage - 1) / perPage
	}
	offset := (page - 1) * perPage
	paged, _ := saasutil.PaginateSlice(items, offset, perPage)
	return paged, ResultInfo{
		Page:       page,
		PerPage:    perPage,
		Count:      len(paged),
		TotalCount: total,
		TotalPages: totalPages,
	}
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func nonNilPolicies(in []TokenPolicy) []TokenPolicy {
	if in == nil {
		return []TokenPolicy{}
	}
	return in
}

func incrementVersion(v string) string {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 1 {
		return "2"
	}
	return strconv.Itoa(n + 1)
}

func sortByString[T any](items []T, keyFn func(T) string) {
	sort.Slice(items, func(i, j int) bool {
		return keyFn(items[i]) < keyFn(items[j])
	})
}

func isNotFound(err error) bool {
	return errors.Is(err, store.ErrNotFound)
}

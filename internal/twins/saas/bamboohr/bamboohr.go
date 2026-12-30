package bamboohr

import (
	"context"
	"encoding/json"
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

// Compile-time verification that Twin satisfies core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

// Twin implements the high-fidelity BambooHR REST API v1 SaaS twin
// (bamboohr.<tld>, api.bamboohr.<tld>).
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
			ID:     "default-bamboohr-api-key",
			Kind:   saasutil.AuthKindAPIKey,
			Token:  DefaultAPIKey,
			Owner:  "BambooHR Admin",
			Scopes: []string{"employees", "time_off", "webhooks"},
		},
		{
			ID:     "default-bamboohr-oauth-token",
			Kind:   saasutil.AuthKindOAuthAccess,
			Token:  DefaultOAuthToken,
			Owner:  "BambooHR OAuth User",
			Scopes: []string{"employees", "time_off", "webhooks"},
		},
		{
			ID:           "default-bamboohr-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        "Simverse BambooHR OAuth App",
			Scopes:       []string{"employees", "time_off", "webhooks"},
		},
	}
}

// New creates a new BambooHR SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	tld = strings.TrimSpace(tld)
	if tld == "" {
		tld = "simverse"
	}
	repo := st.NewRepository("bamboohr")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse SaaS twin name.
func (t *Twin) Name() string { return "bamboohr" }

// Hostnames returns the virtual hostnames routed to the BambooHR twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"bamboohr." + t.tld,
		"api.bamboohr." + t.tld,
	}
}

// Handler returns the HTTP handler for the BambooHR REST API v1 and OAuth 2.0 endpoints.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset clears all persisted BambooHR records, returning the twin to built-in defaults.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// AuthStore exposes the twin's persistent credential store for inspection and revocation.
func (t *Twin) AuthStore() *saasutil.AuthStore {
	return t.auth
}

// WebhookDeliveries returns all recorded outbound webhook delivery attempts.
func (t *Twin) WebhookDeliveries(ctx context.Context) ([]saasutil.WebhookDelivery, error) {
	return t.webhooks.ListDeliveries(ctx)
}

// Seed populates initial credentials, employees, time-off requests, holidays, and webhooks.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed bamboohr auth: %w", err)
	}

	if domain := saasutil.StringParam(data, "company_domain"); domain != "" {
		if err := t.repo.Put(ctx, kindConfig, "default", TwinConfig{CompanyDomain: domain}); err != nil {
			return err
		}
	} else if domain := saasutil.StringParam(data, "companyDomain"); domain != "" {
		if err := t.repo.Put(ctx, kindConfig, "default", TwinConfig{CompanyDomain: domain}); err != nil {
			return err
		}
	}

	counters := t.loadCountersLocked(ctx)
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)
	nowNano := now.UnixNano()

	// Seed employees.
	if rawEmps, ok := data["employees"]; ok && rawEmps != nil {
		b, err := json.Marshal(rawEmps)
		if err != nil {
			return fmt.Errorf("marshal seed employees: %w", err)
		}
		var empMaps []map[string]any
		if err := json.Unmarshal(b, &empMaps); err != nil {
			return fmt.Errorf("decode seed employees: %w", err)
		}
		for _, m := range empMaps {
			emp := buildSeedEmployee(m, &counters, nowStr, nowNano)
			if err := t.repo.Put(ctx, kindEmployee, emp.ID, emp); err != nil {
				return err
			}
		}
	}

	// Seed time-off requests.
	if rawTO, ok := data["time_off_requests"]; ok && rawTO != nil {
		b, err := json.Marshal(rawTO)
		if err != nil {
			return fmt.Errorf("marshal seed time_off_requests: %w", err)
		}
		var toMaps []map[string]any
		if err := json.Unmarshal(b, &toMaps); err != nil {
			return fmt.Errorf("decode seed time_off_requests: %w", err)
		}
		for _, m := range toMaps {
			req, err := t.buildSeedTimeOffLocked(ctx, m, &counters, now)
			if err != nil {
				return err
			}
			if err := t.repo.Put(ctx, kindTimeOffRequest, req.ID, req); err != nil {
				return err
			}
		}
	}

	// Seed holidays.
	if rawHol, ok := data["holidays"]; ok && rawHol != nil {
		b, err := json.Marshal(rawHol)
		if err != nil {
			return fmt.Errorf("marshal seed holidays: %w", err)
		}
		var hols []Holiday
		if err := json.Unmarshal(b, &hols); err != nil {
			return fmt.Errorf("decode seed holidays: %w", err)
		}
		for _, h := range hols {
			if h.ID == "" {
				h.ID = strconv.FormatInt(counters.NextHolidayID, 10)
				counters.NextHolidayID++
			} else if n, err := strconv.ParseInt(h.ID, 10, 64); err == nil && n >= counters.NextHolidayID {
				counters.NextHolidayID = n + 1
			}
			if h.End == "" {
				h.End = h.Start
			}
			if err := t.repo.Put(ctx, kindHoliday, h.ID, h); err != nil {
				return err
			}
		}
	}

	// Seed webhooks.
	if rawWH, ok := data["webhooks"]; ok && rawWH != nil {
		b, err := json.Marshal(rawWH)
		if err != nil {
			return fmt.Errorf("marshal seed webhooks: %w", err)
		}
		var whMaps []map[string]any
		if err := json.Unmarshal(b, &whMaps); err != nil {
			return fmt.Errorf("decode seed webhooks: %w", err)
		}
		for _, m := range whMaps {
			wh := buildSeedWebhook(m, &counters, nowStr)
			if err := t.repo.Put(ctx, kindWebhook, wh.ID, wh); err != nil {
				return err
			}
		}
	}

	return t.saveCountersLocked(ctx, counters)
}

func (t *Twin) loadCompanyDomainLocked(ctx context.Context) string {
	var cfg TwinConfig
	if err := t.repo.Get(ctx, kindConfig, "default", &cfg); err == nil && strings.TrimSpace(cfg.CompanyDomain) != "" {
		return strings.TrimSpace(cfg.CompanyDomain)
	}
	return DefaultCompanyDomain
}

func (t *Twin) loadCountersLocked(ctx context.Context) Counters {
	var c Counters
	if err := t.repo.Get(ctx, kindCounters, "default", &c); err != nil {
		return defaultCounters()
	}
	def := defaultCounters()
	if c.NextEmployeeID == 0 {
		c.NextEmployeeID = def.NextEmployeeID
	}
	if c.NextTimeOffID == 0 {
		c.NextTimeOffID = def.NextTimeOffID
	}
	if c.NextHolidayID == 0 {
		c.NextHolidayID = def.NextHolidayID
	}
	if c.NextWebhookID == 0 {
		c.NextWebhookID = def.NextWebhookID
	}
	return c
}

func (t *Twin) saveCountersLocked(ctx context.Context, c Counters) error {
	return t.repo.Put(ctx, kindCounters, "default", c)
}

// serveHTTP dispatches health checks, OAuth 2.0 token requests, and authenticated REST API v1 routes.
func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	// Unauthenticated service health probe.
	if r.Method == http.MethodGet && (path == "/" || path == "/health") {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"service":     "simverse-bamboohr",
			"status":      "ok",
			"api_version": "v1",
		})
		return
	}

	// BambooHR OAuth 2.0 token endpoints:
	// - POST /token.php (documented BambooHR OAuth endpoint, e.g. /token.php?request=token)
	// - POST /oauth/token
	// - POST /api/gateway.php/{companyDomain}/oauth/token
	if isOAuthTokenPath(path) {
		t.handleOAuthToken(w, r)
		return
	}

	companyDomain, apiPath, ok := parseBambooAPIPath(path)
	if !ok {
		writeBambooError(w, http.StatusNotFound, "Not Found", "Resource not found.")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	cred, authed := t.authenticate(r)
	if !authed {
		writeAuthError(w, "Invalid or missing authentication credentials.")
		return
	}

	if companyDomain == "" {
		companyDomain = t.loadCompanyDomainLocked(r.Context())
	}

	t.routeAPIv1(w, r, cred, companyDomain, apiPath)
}

func isOAuthTokenPath(path string) bool {
	trimmed := strings.TrimSuffix(path, "/")
	if trimmed == "/token.php" || trimmed == "/oauth/token" {
		return true
	}
	if strings.HasPrefix(trimmed, "/api/gateway.php/") && strings.HasSuffix(trimmed, "/oauth/token") {
		rest := strings.TrimPrefix(trimmed, "/api/gateway.php/")
		rest = strings.TrimSuffix(rest, "/oauth/token")
		return rest != "" && !strings.Contains(rest, "/")
	}
	return false
}

// parseBambooAPIPath parses both:
//   - /api/gateway.php/{companyDomain}/v1/...
//   - /v1/... (alias)
//
// It returns (companyDomain, relPathWithoutV1Prefix, ok).
func parseBambooAPIPath(path string) (string, string, bool) {
	if strings.HasPrefix(path, "/api/gateway.php/") {
		rest := strings.TrimPrefix(path, "/api/gateway.php/")
		idx := strings.Index(rest, "/")
		if idx <= 0 {
			return "", "", false
		}
		domain := strings.TrimSpace(rest[:idx])
		sub := rest[idx:]
		if domain == "" {
			return "", "", false
		}
		if sub == "/v1" || sub == "/v1/" {
			return domain, "/", true
		}
		if strings.HasPrefix(sub, "/v1/") {
			return domain, strings.TrimPrefix(sub, "/v1"), true
		}
		return "", "", false
	}

	if path == "/v1" || path == "/v1/" {
		return "", "/", true
	}
	if strings.HasPrefix(path, "/v1/") {
		return "", strings.TrimPrefix(path, "/v1"), true
	}
	return "", "", false
}

func (t *Twin) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
		TokenPrefix:   "bhr_at_",
		RefreshPrefix: "bhr_rt_",
		DefaultScope:  "employees time_off webhooks",
		ExpiresIn:     3600,
		AllowedGrants: []string{"authorization_code", "client_credentials", "refresh_token"},
	})
}

// authenticate enforces BambooHR's two documented authentication schemes:
//  1. HTTP Basic Auth: <api_key>:x (API key as username, any password such as "x")
//  2. OAuth 2.0 Bearer: Authorization: Bearer <oauth_token>
func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, bool) {
	scheme, _ := saasutil.ParseAuthHeader(r)
	if scheme == "" {
		return saasutil.Credential{}, false
	}
	ctx := r.Context()

	switch {
	case strings.EqualFold(scheme, "Basic"):
		user, pass, ok := saasutil.ExtractBasic(r)
		if !ok || strings.TrimSpace(user) == "" {
			return saasutil.Credential{}, false
		}
		return t.validateBasicAPIKey(ctx, user, pass)

	case strings.EqualFold(scheme, "Bearer"):
		tok, ok := saasutil.ExtractBearer(r)
		if !ok {
			return saasutil.Credential{}, false
		}
		return t.auth.ValidateToken(ctx, tok, saasutil.AuthKindOAuthAccess, saasutil.AuthKindBearer)

	default:
		return saasutil.Credential{}, false
	}
}

func (t *Twin) validateBasicAPIKey(ctx context.Context, user, pass string) (saasutil.Credential, bool) {
	creds, err := t.auth.ListEffective(ctx)
	if err != nil {
		return saasutil.Credential{}, false
	}
	for _, c := range creds {
		matched := false
		switch c.Kind {
		case saasutil.AuthKindAPIKey, saasutil.AuthKindToken:
			// BambooHR uses the API key as the HTTP Basic username and any string (e.g. "x") as password.
			if c.Token != "" && c.Token == user {
				matched = true
			}
		case saasutil.AuthKindBasic:
			if c.Username != "" && c.Password != "" && c.Username == user && c.Password == pass {
				matched = true
			} else if c.Token != "" && c.Token == user {
				matched = true
			}
		}
		if matched {
			if c.Revoked || c.IsExpired() {
				return c, false
			}
			return c, true
		}
	}
	return saasutil.Credential{}, false
}

func writeAuthError(w http.ResponseWriter, msg string) {
	w.Header().Set("WWW-Authenticate", `Basic realm="BambooHR"`)
	writeBambooError(w, http.StatusUnauthorized, "Unauthorized", msg)
}

func writeBambooError(w http.ResponseWriter, status int, errCode, message string) {
	if message == "" {
		message = http.StatusText(status)
	}
	w.Header().Set("X-BambooHR-Error-Message", message)
	saasutil.WriteJSON(w, status, ErrorEnvelope{
		Error:   errCode,
		Message: message,
		Errors: []ErrorDetailItem{
			{
				Error:   errCode,
				Message: message,
			},
		},
	})
}

func (t *Twin) routeAPIv1(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, companyDomain, apiPath string) {
	trimmed := strings.Trim(apiPath, "/")
	if trimmed == "" {
		writeBambooError(w, http.StatusNotFound, "Not Found", "API endpoint not found.")
		return
	}
	parts := strings.Split(trimmed, "/")

	switch parts[0] {
	case "employees":
		t.routeEmployees(w, r, cred, companyDomain, parts[1:])
	case "time_off":
		t.routeTimeOff(w, r, cred, companyDomain, parts[1:])
	case "webhooks":
		t.routeWebhooks(w, r, cred, companyDomain, parts[1:])
	case "meta":
		t.routeMeta(w, r, parts[1:])
	default:
		writeBambooError(w, http.StatusNotFound, "Not Found", fmt.Sprintf("Endpoint %s not found.", r.URL.Path))
	}
}

func (t *Twin) routeMeta(w http.ResponseWriter, r *http.Request, parts []string) {
	if r.Method != http.MethodGet {
		writeBambooError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Only GET is supported for metadata endpoints.")
		return
	}
	if len(parts) == 1 && parts[0] == "fields" {
		saasutil.WriteJSON(w, http.StatusOK, AllFieldCatalog())
		return
	}
	if len(parts) == 2 && parts[0] == "time_off" && parts[1] == "types" {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"timeOffTypes": StandardTimeOffTypes(),
		})
		return
	}
	writeBambooError(w, http.StatusNotFound, "Not Found", "Metadata endpoint not found.")
}

func (t *Twin) locationURL(r *http.Request, companyDomain, relPath string) string {
	host := strings.TrimSpace(r.Host)
	if host == "" {
		host = "api.bamboohr." + t.tld
	}
	scheme := "https"
	if r.TLS == nil && (strings.HasPrefix(host, "127.0.0.1") || strings.HasPrefix(host, "localhost")) {
		scheme = "http"
	}
	if !strings.HasPrefix(relPath, "/") {
		relPath = "/" + relPath
	}
	return fmt.Sprintf("%s://%s/api/gateway.php/%s/v1%s", scheme, host, companyDomain, relPath)
}

// Persistence helpers (caller holds t.mu).

func (t *Twin) listEmployeesLocked(ctx context.Context) ([]Employee, error) {
	recs, err := t.repo.List(ctx, kindEmployee)
	if err != nil {
		return nil, err
	}
	out := make([]Employee, 0, len(recs))
	for _, rec := range recs {
		var emp Employee
		if err := json.Unmarshal(rec.Payload, &emp); err == nil {
			if emp.Fields == nil {
				emp.Fields = map[string]string{}
			}
			out = append(out, emp)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return compareIDStrings(out[i].ID, out[j].ID)
	})
	return out, nil
}

func (t *Twin) getEmployeeLocked(ctx context.Context, id string) (Employee, error) {
	var emp Employee
	err := t.repo.Get(ctx, kindEmployee, id, &emp)
	if err == nil && emp.Fields == nil {
		emp.Fields = map[string]string{}
	}
	return emp, err
}

func (t *Twin) listTimeOffRequestsLocked(ctx context.Context) ([]TimeOffRequest, error) {
	recs, err := t.repo.List(ctx, kindTimeOffRequest)
	if err != nil {
		return nil, err
	}
	out := make([]TimeOffRequest, 0, len(recs))
	for _, rec := range recs {
		var req TimeOffRequest
		if err := json.Unmarshal(rec.Payload, &req); err == nil {
			out = append(out, req)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Start != out[j].Start {
			return out[i].Start < out[j].Start
		}
		return compareIDStrings(out[i].ID, out[j].ID)
	})
	return out, nil
}

func (t *Twin) getTimeOffRequestLocked(ctx context.Context, id string) (TimeOffRequest, error) {
	var req TimeOffRequest
	err := t.repo.Get(ctx, kindTimeOffRequest, id, &req)
	return req, err
}

func (t *Twin) listHolidaysLocked(ctx context.Context) ([]Holiday, error) {
	recs, err := t.repo.List(ctx, kindHoliday)
	if err != nil {
		return nil, err
	}
	out := make([]Holiday, 0, len(recs))
	for _, rec := range recs {
		var h Holiday
		if err := json.Unmarshal(rec.Payload, &h); err == nil {
			out = append(out, h)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Start != out[j].Start {
			return out[i].Start < out[j].Start
		}
		return compareIDStrings(out[i].ID, out[j].ID)
	})
	return out, nil
}

func (t *Twin) listWebhooksLocked(ctx context.Context) ([]Webhook, error) {
	recs, err := t.repo.List(ctx, kindWebhook)
	if err != nil {
		return nil, err
	}
	out := make([]Webhook, 0, len(recs))
	for _, rec := range recs {
		var wh Webhook
		if err := json.Unmarshal(rec.Payload, &wh); err == nil {
			out = append(out, wh)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return compareIDStrings(out[i].ID, out[j].ID)
	})
	return out, nil
}

func (t *Twin) getWebhookLocked(ctx context.Context, id string) (Webhook, error) {
	var wh Webhook
	err := t.repo.Get(ctx, kindWebhook, id, &wh)
	return wh, err
}

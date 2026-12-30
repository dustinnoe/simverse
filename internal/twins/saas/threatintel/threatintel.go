package threatintel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time verification that Twin satisfies core.SaaSTwin and core.TelemetryAware.
var (
	_ core.SaaSTwin       = (*Twin)(nil)
	_ core.TelemetryAware = (*Twin)(nil)
)

// Twin implements the Threat Intelligence & IOC Enrichment control-plane SaaS twin
// (VirusTotal API v3, AbuseIPDB API v2, and runtime IOC management API).
type Twin struct {
	tld     string
	backend *recordBackend
	auth    *authManager

	mu        sync.Mutex
	telMu     sync.RWMutex
	telemetry *core.TelemetryBus
}

func defaultCredentials() []saasutil.Credential {
	return []saasutil.Credential{
		{
			ID:    "default-vt-api-key",
			Kind:  authKindVT,
			Token: DefaultVirusTotalAPIKey,
			Owner: "simverse-soc-vt",
			Email: "soc@simverse.local",
			Metadata: map[string]string{
				"provider": "virustotal",
			},
		},
		{
			ID:    "default-abuseipdb-api-key",
			Kind:  authKindAbuseIPDB,
			Token: DefaultAbuseIPDBAPIKey,
			Owner: "simverse-soc-abuseipdb",
			Email: "soc@simverse.local",
			Metadata: map[string]string{
				"provider": "abuseipdb",
			},
		},
	}
}

// New creates a new Threat Intelligence SaaS twin backed by the unified Simverse store.
// When st is nil, the twin operates cleanly using an in-memory record store.
func New(tld string, st *store.Store) *Twin {
	tld = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(tld), "."))
	if tld == "" {
		tld = "simverse"
	}
	backend := newRecordBackend(st, "threatintel")
	return &Twin{
		tld:     tld,
		backend: backend,
		auth:    newAuthManager(backend, defaultCredentials()),
	}
}

// Name returns the canonical Simverse SaaS twin name.
func (t *Twin) Name() string { return "threatintel" }

// Hostnames returns the virtual hostnames routed to this twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"threatintel." + t.tld,
		"virustotal." + t.tld,
		"abuseipdb." + t.tld,
	}
}

// Handler returns the HTTP handler serving VirusTotal v3, AbuseIPDB v2, and indicator management routes.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// SetTelemetryBus attaches a shared TelemetryBus to this twin (implements core.TelemetryAware).
func (t *Twin) SetTelemetryBus(bus *core.TelemetryBus) {
	t.telMu.Lock()
	t.telemetry = bus
	t.telMu.Unlock()
}

func (t *Twin) emitTelemetry(category, severity, protocol, message string, fields map[string]any) {
	t.telMu.RLock()
	bus := t.telemetry
	t.telMu.RUnlock()
	if bus == nil {
		return
	}
	bus.Publish(core.TelemetryEvent{
		Source:   t.Name(),
		Category: category,
		Severity: severity,
		Protocol: protocol,
		Message:  message,
		Fields:   fields,
	})
}

func (t *Twin) vtBaseURL() string {
	return "https://virustotal." + t.tld + "/api/v3"
}

func (t *Twin) ensureBootstrappedLocked(ctx context.Context) error {
	var meta twinMeta
	err := t.backend.Get(ctx, kindMeta, "state", &meta)
	if err == nil && meta.Bootstrapped {
		return nil
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}

	for _, ip := range defaultIPIndicators() {
		var existing IPIndicator
		if err := t.backend.Get(ctx, kindIP, ip.IP, &existing); errors.Is(err, store.ErrNotFound) {
			if err := t.backend.Put(ctx, kindIP, ip.IP, ip); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
	}

	for _, dom := range defaultDomainIndicators(t.tld) {
		var existing DomainIndicator
		if err := t.backend.Get(ctx, kindDomain, dom.Domain, &existing); errors.Is(err, store.ErrNotFound) {
			if err := t.backend.Put(ctx, kindDomain, dom.Domain, dom); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
	}

	for _, f := range defaultFileIndicators() {
		var existing FileIndicator
		if err := t.backend.Get(ctx, kindFile, f.SHA256, &existing); errors.Is(err, store.ErrNotFound) {
			if err := t.backend.Put(ctx, kindFile, f.SHA256, f); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
	}

	return t.backend.Put(ctx, kindMeta, "state", twinMeta{Bootstrapped: true})
}

// Reset clears all persisted ThreatIntel records and credentials and restores baseline pre-seeded indicators.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.backend.ClearTwin(ctx); err != nil {
		return err
	}
	return t.ensureBootstrappedLocked(ctx)
}

// Seed populates custom credentials, indicators (IPs, domains, files, URLs), and analyst comments.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if err := t.ensureBootstrappedLocked(ctx); err != nil {
		return fmt.Errorf("bootstrap threatintel defaults: %w", err)
	}
	if len(data) == 0 {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data); err != nil {
		return fmt.Errorf("seed threatintel auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedEntry struct {
		UpsertIndicatorRequest
		IP   string `json:"ip"`
		URL  string `json:"url"`
		Hash string `json:"hash"`
	}
	type seedComment struct {
		Collection string `json:"collection"`
		ID         string `json:"id"`
		ResourceID string `json:"resource_id"`
		Text       string `json:"text"`
		Author     string `json:"author"`
	}
	var seed struct {
		IPs         []seedEntry   `json:"ips"`
		IPAddresses []seedEntry   `json:"ip_addresses"`
		Domains     []seedEntry   `json:"domains"`
		Files       []seedEntry   `json:"files"`
		URLs        []seedEntry   `json:"urls"`
		Indicators  []seedEntry   `json:"indicators"`
		Comments    []seedComment `json:"comments"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode threatintel seed: %w", err)
	}

	applyEntry := func(defaultType string, e seedEntry) error {
		req := e.UpsertIndicatorRequest
		if req.Type == "" {
			req.Type = defaultType
		}
		if req.Value == "" {
			switch {
			case e.IP != "":
				req.Value = e.IP
			case e.URL != "":
				req.Value = e.URL
			case e.Hash != "":
				req.Value = e.Hash
			case req.SHA256 != "" && (req.Type == "file" || req.Type == "hash"):
				req.Value = req.SHA256
			case req.Domain != "" && req.Type == "domain":
				req.Value = req.Domain
			}
		}
		_, _, _, err := t.upsertIndicatorLocked(ctx, req)
		return err
	}

	for _, e := range append(seed.IPs, seed.IPAddresses...) {
		if err := applyEntry("ip", e); err != nil {
			return fmt.Errorf("seed ip indicator: %w", err)
		}
	}
	for _, e := range seed.Domains {
		if err := applyEntry("domain", e); err != nil {
			return fmt.Errorf("seed domain indicator: %w", err)
		}
	}
	for _, e := range seed.Files {
		if err := applyEntry("file", e); err != nil {
			return fmt.Errorf("seed file indicator: %w", err)
		}
	}
	for _, e := range seed.URLs {
		if err := applyEntry("url", e); err != nil {
			return fmt.Errorf("seed url indicator: %w", err)
		}
	}
	for _, e := range seed.Indicators {
		if err := applyEntry("", e); err != nil {
			return fmt.Errorf("seed indicator: %w", err)
		}
	}
	for _, sc := range seed.Comments {
		resID := strings.TrimSpace(sc.ID)
		if resID == "" {
			resID = strings.TrimSpace(sc.ResourceID)
		}
		if sc.Collection == "" || resID == "" || strings.TrimSpace(sc.Text) == "" {
			continue
		}
		author := strings.TrimSpace(sc.Author)
		if author == "" {
			author = "simverse-seed"
		}
		if _, err := t.createCommentLocked(ctx, sc.Collection, resID, sc.Text, author); err != nil {
			return fmt.Errorf("seed comment: %w", err)
		}
	}

	return nil
}

// ---------- Authentication helpers ----------

func (t *Twin) authenticateVT(r *http.Request) (saasutil.Credential, bool) {
	ctx := r.Context()
	key := strings.TrimSpace(r.Header.Get("x-apikey"))
	if key == "" {
		if tok, ok := saasutil.ExtractBearer(r); ok {
			key = tok
		}
	}
	if key == "" {
		return saasutil.Credential{}, false
	}
	return t.auth.ValidateToken(ctx, key, authKindVT, saasutil.AuthKindAPIKey, saasutil.AuthKindBearer, saasutil.AuthKindToken)
}

func (t *Twin) authenticateAbuseIPDB(r *http.Request) (saasutil.Credential, bool) {
	ctx := r.Context()
	key := strings.TrimSpace(r.Header.Get("Key"))
	if key == "" {
		key = strings.TrimSpace(r.Header.Get("x-apikey"))
	}
	if key == "" {
		if tok, ok := saasutil.ExtractBearer(r); ok {
			key = tok
		}
	}
	if key == "" {
		return saasutil.Credential{}, false
	}
	return t.auth.ValidateToken(ctx, key, authKindAbuseIPDB, saasutil.AuthKindAPIKey, saasutil.AuthKindBearer, saasutil.AuthKindToken)
}

func (t *Twin) authenticateAny(r *http.Request) (saasutil.Credential, bool) {
	ctx := r.Context()
	key := strings.TrimSpace(r.Header.Get("x-apikey"))
	if key == "" {
		key = strings.TrimSpace(r.Header.Get("Key"))
	}
	if key == "" {
		if tok, ok := saasutil.ExtractBearer(r); ok {
			key = tok
		}
	}
	if key == "" {
		return saasutil.Credential{}, false
	}
	return t.auth.ValidateToken(ctx, key, authKindVT, authKindAbuseIPDB, saasutil.AuthKindAPIKey, saasutil.AuthKindBearer, saasutil.AuthKindToken)
}

// ---------- Error helpers ----------

func writeVTError(w http.ResponseWriter, status int, code, message string) {
	saasutil.WriteJSON(w, status, vtErrorEnvelope{
		Error: vtErrorBody{
			Code:    code,
			Message: message,
		},
	})
}

func writeAbuseError(w http.ResponseWriter, status int, detail string) {
	saasutil.WriteJSON(w, status, abuseErrorEnvelope{
		Errors: []abuseErrorItem{
			{
				Detail: detail,
				Status: status,
			},
		},
	})
}

// ---------- HTTP Router ----------

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if path == "/" || path == "/health" {
		if r.Method != http.MethodGet {
			saasutil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"service": "threatintel",
		})
		return
	}

	switch {
	case strings.HasPrefix(path, "/api/v3/"):
		t.serveVTv3(w, r)
	case strings.HasPrefix(path, "/api/v2/"):
		t.serveAbuseIPDBv2(w, r)
	case path == "/api/v1/indicators" || strings.HasPrefix(path, "/api/v1/indicators/"):
		t.serveAdminAPI(w, r)
	default:
		writeVTError(w, http.StatusNotFound, "NotFoundError", "Endpoint not found")
	}
}

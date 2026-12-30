package siem

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time interface verification.
var (
	_ core.SaaSTwin       = (*Twin)(nil)
	_ core.TelemetryAware = (*Twin)(nil)
	_ core.ClosableTwin   = (*Twin)(nil)
)

// Twin implements the Simverse SIEM & Log Analytics Control Plane SaaS twin
// (Splunk HEC + Search API + Saved Searches + SIEM REST API).
type Twin struct {
	tld   string
	store *recordStore
	auth  *authBackend

	mu        sync.Mutex
	telemetry *core.TelemetryBus
	unsub     func()
}

type authPrincipal struct {
	cred   saasutil.Credential
	scheme string // "splunk", "bearer", "basic"
	actor  string
}

func defaultCredentials() []saasutil.Credential {
	return []saasutil.Credential{
		{
			ID:    "default-siem-hec-token",
			Kind:  AuthKindHEC,
			Token: DefaultHECToken,
			Owner: "splunk-hec",
		},
		{
			ID:    "default-siem-bearer-token",
			Kind:  saasutil.AuthKindBearer,
			Token: DefaultBearerToken,
			Owner: "admin",
		},
		{
			ID:       "default-siem-basic-admin",
			Kind:     saasutil.AuthKindBasic,
			Username: DefaultBasicUser,
			Password: DefaultBasicPassword,
			Owner:    "admin",
		},
	}
}

// New creates a new SIEM SaaS twin backed by st.NewRepository("siem") when st != nil,
// or an isolated in-memory fallback store when st == nil.
func New(tld string, st *store.Store) *Twin {
	tld = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(tld), "."))
	if tld == "" {
		tld = "simverse"
	}
	var repo *store.RecordRepository
	if st != nil {
		repo = st.NewRepository("siem")
	}
	rs := newRecordStore(repo)
	return &Twin{
		tld:   tld,
		store: rs,
		auth:  newAuthBackend(repo, rs, defaultCredentials()),
	}
}

// Name returns the canonical Simverse SaaS twin name.
func (t *Twin) Name() string { return "siem" }

// Hostnames returns the virtual hostnames routed to this twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"siem." + t.tld,
		"splunk." + t.tld,
		"hec.splunk." + t.tld,
	}
}

// Handler returns the HTTP handler serving Splunk HEC, Splunk Search/Saved Searches, and /api/v1/* endpoints.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// AuthStore exposes the underlying saasutil.AuthStore when backed by a persistent store (nil if st == nil).
func (t *Twin) AuthStore() *saasutil.AuthStore {
	return t.auth.auth
}

// SetTelemetryBus implements core.TelemetryAware. It unsubscribes any previous TelemetryBus
// subscription and subscribes to bus so every emitted core.TelemetryEvent is automatically
// ingested into the "simverse" index and evaluated against active detection rules.
func (t *Twin) SetTelemetryBus(bus *core.TelemetryBus) {
	t.mu.Lock()
	oldUnsub := t.unsub
	t.unsub = nil
	t.telemetry = bus
	t.mu.Unlock()

	if oldUnsub != nil {
		oldUnsub()
	}
	if bus == nil {
		return
	}

	sub := bus.Subscribe(t.onTelemetryEvent)

	t.mu.Lock()
	if t.telemetry == bus {
		t.unsub = sub
		t.mu.Unlock()
		return
	}
	t.mu.Unlock()
	// Another SetTelemetryBus or Close call raced with Subscribe; clean up immediately.
	sub()
}

// Close implements core.ClosableTwin, cleanly unsubscribing from the active TelemetryBus.
func (t *Twin) Close(ctx context.Context) error {
	t.mu.Lock()
	oldUnsub := t.unsub
	t.unsub = nil
	t.telemetry = nil
	t.mu.Unlock()

	if oldUnsub != nil {
		oldUnsub()
	}
	return nil
}

// Reset clears all persisted SIEM events, search jobs, saved searches, alerts, custom indexes,
// and seeded/revoked credentials.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.store.ClearTwin(ctx)
}

// Seed deterministically populates credentials, custom indexes, saved searches (detection rules),
// events, alerts, and search jobs.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if len(data) == 0 {
		return nil
	}

	if err := t.auth.SeedFromMap(ctx, data); err != nil {
		return fmt.Errorf("seed siem auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedSavedSearch struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		Search       string `json:"search"`
		Description  string `json:"description"`
		CronSchedule string `json:"cron_schedule"`
		Severity     string `json:"severity"`
		Enabled      *bool  `json:"enabled"`
		Disabled     *bool  `json:"disabled"`
		AlertTrack   *bool  `json:"alert.track"`
		Actions      string `json:"actions"`
		CreatedAt    string `json:"created_at"`
		UpdatedAt    string `json:"updated_at"`
	}

	type seedEvent struct {
		ID         string         `json:"id"`
		Time       float64        `json:"time"`
		Timestamp  string         `json:"_time"`
		Index      string         `json:"index"`
		Host       string         `json:"host"`
		Source     string         `json:"source"`
		Sourcetype string         `json:"sourcetype"`
		Category   string         `json:"category"`
		Severity   string         `json:"severity"`
		Protocol   string         `json:"protocol"`
		Raw        string         `json:"_raw"`
		RawAlt     string         `json:"raw"`
		Message    string         `json:"message"`
		Event      any            `json:"event"`
		Fields     map[string]any `json:"fields"`
	}

	var seed struct {
		Indexes        []any             `json:"indexes"`
		SavedSearches  []seedSavedSearch `json:"saved_searches"`
		Rules          []seedSavedSearch `json:"rules"`
		DetectionRules []seedSavedSearch `json:"detection_rules"`
		Events         []seedEvent       `json:"events"`
		Alerts         []Alert           `json:"alerts"`
		SearchJobs     []SearchJob       `json:"search_jobs"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode siem seed: %w", err)
	}

	meta := t.loadMetaLocked(ctx)
	now := store.NowUTC()

	// Seed custom indexes
	for _, idxItem := range seed.Indexes {
		var name string
		switch v := idxItem.(type) {
		case string:
			name = strings.TrimSpace(v)
		case map[string]any:
			name = saasutil.StringParam(v, "name")
		}
		if name == "" {
			continue
		}
		if err := t.store.Put(ctx, kindIndex, strings.ToLower(name), indexRecord{
			Name:      name,
			CreatedAt: now,
		}); err != nil {
			return err
		}
	}

	// Seed saved searches / detection rules
	allRules := make([]seedSavedSearch, 0, len(seed.SavedSearches)+len(seed.Rules)+len(seed.DetectionRules))
	allRules = append(allRules, seed.SavedSearches...)
	allRules = append(allRules, seed.Rules...)
	allRules = append(allRules, seed.DetectionRules...)
	for _, sr := range allRules {
		name := strings.TrimSpace(sr.Name)
		query := strings.TrimSpace(sr.Search)
		if name == "" || query == "" {
			continue
		}
		enabled := true
		if sr.Enabled != nil {
			enabled = *sr.Enabled
		}
		if sr.Disabled != nil && *sr.Disabled {
			enabled = false
		}
		alertTrack := true
		if sr.AlertTrack != nil {
			alertTrack = *sr.AlertTrack
		}
		ss := SavedSearch{
			ID:           sr.ID,
			Name:         name,
			Search:       query,
			Description:  sr.Description,
			CronSchedule: sr.CronSchedule,
			Severity:     normalizeSeverity(sr.Severity, ""),
			Enabled:      enabled,
			Disabled:     !enabled,
			AlertTrack:   alertTrack,
			Actions:      sr.Actions,
			CreatedAt:    sr.CreatedAt,
			UpdatedAt:    sr.UpdatedAt,
		}
		if ss.ID == "" {
			ss.ID = saasutil.RandomID("ss_", 8)
		}
		if ss.CreatedAt == "" {
			ss.CreatedAt = now
		}
		if ss.UpdatedAt == "" {
			ss.UpdatedAt = now
		}
		if err := t.store.Put(ctx, kindSavedSearch, savedSearchKey(ss.Name), ss); err != nil {
			return err
		}
	}

	// Seed events
	for _, se := range seed.Events {
		meta.EventSeq++
		ev := Event{
			ID:         se.ID,
			Time:       se.Time,
			Timestamp:  se.Timestamp,
			Index:      strings.TrimSpace(se.Index),
			Host:       strings.TrimSpace(se.Host),
			Source:     strings.TrimSpace(se.Source),
			Sourcetype: strings.TrimSpace(se.Sourcetype),
			Category:   strings.ToLower(strings.TrimSpace(se.Category)),
			Severity:   normalizeSeverity(se.Severity, "info"),
			Protocol:   strings.ToLower(strings.TrimSpace(se.Protocol)),
			Raw:        se.Raw,
			Event:      se.Event,
			Fields:     se.Fields,
			Seq:        meta.EventSeq,
		}
		if ev.ID == "" {
			ev.ID = fmt.Sprintf("evt-%06d", meta.EventSeq)
		}
		if ev.Raw == "" {
			ev.Raw = se.RawAlt
		}
		if ev.Raw == "" {
			ev.Raw = se.Message
		}
		if ev.Raw == "" && ev.Event != nil {
			ev.Raw = stringifyEventPayload(ev.Event)
		}
		if ev.Index == "" {
			ev.Index = DefaultHECIndex
		}
		if ev.Host == "" {
			ev.Host = "seed"
		}
		if ev.Source == "" {
			ev.Source = "seed"
		}
		if ev.Sourcetype == "" {
			ev.Sourcetype = "_json"
		}
		applyEventTimestamps(&ev, time.Now().UTC())
		if err := t.store.Put(ctx, kindEvent, ev.ID, ev); err != nil {
			return err
		}
	}

	// Seed alerts
	for _, a := range seed.Alerts {
		if a.ID == "" {
			a.ID = saasutil.RandomID("alert_", 8)
		}
		if a.Title == "" {
			a.Title = a.RuleName
		}
		if a.Title == "" {
			a.Title = "Seeded SIEM Alert"
		}
		a.Severity = normalizeSeverity(a.Severity, "medium")
		a.Status = normalizeAlertStatus(a.Status)
		if a.CreatedAt == "" {
			a.CreatedAt = now
		}
		if a.UpdatedAt == "" {
			a.UpdatedAt = a.CreatedAt
		}
		if err := t.store.Put(ctx, kindAlert, a.ID, a); err != nil {
			return err
		}
	}

	// Seed search jobs
	for _, job := range seed.SearchJobs {
		if job.SID == "" {
			meta.JobSeq++
			job.SID = fmt.Sprintf("%d.%d", time.Now().UTC().Unix(), meta.JobSeq)
		}
		if job.DispatchState == "" {
			job.DispatchState = "DONE"
			job.IsDone = true
		}
		if job.CreatedAt == "" {
			job.CreatedAt = now
		}
		if err := t.store.Put(ctx, kindSearchJob, job.SID, job); err != nil {
			return err
		}
	}

	return t.saveMetaLocked(ctx, meta)
}

// ---------- TelemetryBus Live Subscription ----------

func (t *Twin) onTelemetryEvent(ev core.TelemetryEvent) {
	// Never re-ingest SIEM's own internally emitted alert telemetry events.
	if ev.Fields != nil {
		if internal, ok := ev.Fields["_siem_internal"].(bool); ok && internal {
			return
		}
	}

	ctx := context.Background()
	ts := ev.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	src := strings.TrimSpace(ev.Source)
	if src == "" {
		src = "simverse"
	}
	host := src
	if ev.Fields != nil {
		if h, ok := ev.Fields["host"].(string); ok && strings.TrimSpace(h) != "" {
			host = strings.TrimSpace(h)
		} else if h, ok := ev.Fields["hostname"].(string); ok && strings.TrimSpace(h) != "" {
			host = strings.TrimSpace(h)
		}
	}
	cat := strings.ToLower(strings.TrimSpace(ev.Category))
	if cat == "" {
		cat = "telemetry"
	}
	sev := normalizeSeverity(ev.Severity, "info")

	fieldsCopy := make(map[string]any, len(ev.Fields))
	for k, v := range ev.Fields {
		fieldsCopy[k] = v
	}

	siemEvent := Event{
		ID:         strings.TrimSpace(ev.ID),
		Time:       formatEpoch(ts),
		Timestamp:  ts.Format(time.RFC3339Nano),
		Index:      TelemetryIndex,
		Host:       host,
		Source:     src,
		Sourcetype: "simverse:" + cat,
		Category:   cat,
		Severity:   sev,
		Protocol:   strings.ToLower(strings.TrimSpace(ev.Protocol)),
		Raw:        ev.Message,
		Fields:     fieldsCopy,
		Event: map[string]any{
			"id":       ev.ID,
			"source":   src,
			"category": cat,
			"severity": sev,
			"protocol": ev.Protocol,
			"message":  ev.Message,
			"fields":   fieldsCopy,
		},
	}

	t.mu.Lock()
	fired, bus, _ := t.ingestEventsLocked(ctx, []Event{siemEvent})
	t.mu.Unlock()

	t.emitAlertTelemetry(bus, fired)
}

func (t *Twin) emitAlertTelemetry(bus *core.TelemetryBus, alerts []Alert) {
	if bus == nil || len(alerts) == 0 {
		return
	}
	for _, a := range alerts {
		bus.Publish(core.TelemetryEvent{
			Source:   "siem",
			Category: "security",
			Severity: a.Severity,
			Message:  fmt.Sprintf("SIEM alert triggered [%s]: %s", a.Title, a.Message),
			Fields: map[string]any{
				"alert_id":       a.ID,
				"rule_id":        a.RuleID,
				"rule_name":      a.RuleName,
				"event_id":       a.EventID,
				"index":          a.Index,
				"host":           a.Host,
				"_siem_internal": true,
			},
		})
	}
}

// ---------- Persistence Helpers ----------

func (t *Twin) loadMetaLocked(ctx context.Context) twinMeta {
	var m twinMeta
	if err := t.store.Get(ctx, kindMeta, "state", &m); err != nil {
		return twinMeta{}
	}
	return m
}

func (t *Twin) saveMetaLocked(ctx context.Context, m twinMeta) error {
	return t.store.Put(ctx, kindMeta, "state", m)
}

func (t *Twin) listEventsLocked(ctx context.Context) ([]Event, error) {
	recs, err := t.store.List(ctx, kindEvent)
	if err != nil {
		return nil, err
	}
	out := make([]Event, 0, len(recs))
	for _, r := range recs {
		var ev Event
		if err := json.Unmarshal(r.Payload, &ev); err == nil {
			out = append(out, ev)
		}
	}
	return out, nil
}

func (t *Twin) listSavedSearchesLocked(ctx context.Context) ([]SavedSearch, error) {
	recs, err := t.store.List(ctx, kindSavedSearch)
	if err != nil {
		return nil, err
	}
	out := make([]SavedSearch, 0, len(recs))
	for _, r := range recs {
		var ss SavedSearch
		if err := json.Unmarshal(r.Payload, &ss); err == nil {
			out = append(out, ss)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (t *Twin) listAlertsLocked(ctx context.Context) ([]Alert, error) {
	recs, err := t.store.List(ctx, kindAlert)
	if err != nil {
		return nil, err
	}
	out := make([]Alert, 0, len(recs))
	for _, r := range recs {
		var a Alert
		if err := json.Unmarshal(r.Payload, &a); err == nil {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt == out[j].CreatedAt {
			return out[i].ID > out[j].ID
		}
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out, nil
}

func (t *Twin) listSearchJobsLocked(ctx context.Context) ([]SearchJob, error) {
	recs, err := t.store.List(ctx, kindSearchJob)
	if err != nil {
		return nil, err
	}
	out := make([]SearchJob, 0, len(recs))
	for _, r := range recs {
		var job SearchJob
		if err := json.Unmarshal(r.Payload, &job); err == nil {
			out = append(out, job)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt == out[j].CreatedAt {
			return out[i].SID > out[j].SID
		}
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out, nil
}

// ingestEventsLocked persists incoming events and evaluates all active saved search rules.
// Caller must hold t.mu.
func (t *Twin) ingestEventsLocked(ctx context.Context, events []Event) ([]Alert, *core.TelemetryBus, error) {
	meta := t.loadMetaLocked(ctx)
	rules, err := t.listSavedSearchesLocked(ctx)
	if err != nil {
		return nil, nil, err
	}

	type compiledRule struct {
		rule  SavedSearch
		query splQuery
	}
	activeRules := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		if r.Disabled || !r.Enabled || strings.TrimSpace(r.Search) == "" {
			continue
		}
		activeRules = append(activeRules, compiledRule{
			rule:  r,
			query: parseSPL(r.Search),
		})
	}

	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	var fired []Alert

	for _, ev := range events {
		meta.EventSeq++
		ev.Seq = meta.EventSeq
		if ev.ID == "" {
			ev.ID = fmt.Sprintf("evt-%06d-%s", meta.EventSeq, saasutil.RandomID("", 4))
		} else {
			// Ensure uniqueness if the same TelemetryEvent ID is ever re-emitted.
			var existing Event
			if err := t.store.Get(ctx, kindEvent, ev.ID, &existing); err == nil {
				ev.ID = fmt.Sprintf("%s-%d", ev.ID, meta.EventSeq)
			}
		}
		if ev.Index == "" {
			ev.Index = DefaultHECIndex
		}
		if ev.Host == "" {
			ev.Host = "hec"
		}
		if ev.Source == "" {
			ev.Source = "http:hec"
		}
		if ev.Sourcetype == "" {
			ev.Sourcetype = "httpevent"
		}
		ev.Severity = normalizeSeverity(ev.Severity, "info")
		applyEventTimestamps(&ev, now)

		if err := t.store.Put(ctx, kindEvent, ev.ID, ev); err != nil {
			return nil, nil, err
		}

		for _, cr := range activeRules {
			if cr.query.matchEvent(ev) {
				sev := cr.rule.Severity
				if sev == "" {
					sev = ev.Severity
				}
				sev = normalizeSeverity(sev, "medium")
				alert := Alert{
					ID:          saasutil.RandomID("alert_", 8),
					Title:       cr.rule.Name,
					Description: cr.rule.Description,
					RuleID:      cr.rule.ID,
					RuleName:    cr.rule.Name,
					Search:      cr.rule.Search,
					Severity:    sev,
					Status:      "open",
					Source:      ev.Source,
					Index:       ev.Index,
					Host:        ev.Host,
					EventID:     ev.ID,
					Message:     ev.Raw,
					Fields:      ev.Fields,
					CreatedAt:   nowStr,
					UpdatedAt:   nowStr,
				}
				if err := t.store.Put(ctx, kindAlert, alert.ID, alert); err != nil {
					return nil, nil, err
				}
				fired = append(fired, alert)
			}
		}
	}

	if err := t.saveMetaLocked(ctx, meta); err != nil {
		return nil, nil, err
	}
	return fired, t.telemetry, nil
}

// ---------- Authentication Helpers ----------

func (t *Twin) authenticateHEC(w http.ResponseWriter, r *http.Request) (*authPrincipal, bool) {
	rawAuth := strings.TrimSpace(r.Header.Get("Authorization"))
	if rawAuth == "" {
		saasutil.WriteJSON(w, http.StatusUnauthorized, hecResponse{
			Text: "Token is required",
			Code: 2,
		})
		return nil, false
	}
	tok, ok := saasutil.ExtractSchemeToken(r, "Splunk")
	if !ok {
		saasutil.WriteJSON(w, http.StatusForbidden, hecResponse{
			Text: "Invalid token",
			Code: 4,
		})
		return nil, false
	}
	cred, valid := t.auth.ValidateToken(r.Context(), tok, AuthKindHEC)
	if !valid {
		saasutil.WriteJSON(w, http.StatusForbidden, hecResponse{
			Text: "Invalid token",
			Code: 4,
		})
		return nil, false
	}
	actor := cred.Owner
	if actor == "" {
		actor = "splunk-hec"
	}
	return &authPrincipal{cred: cred, scheme: "splunk", actor: actor}, true
}

func (t *Twin) authenticateManagement(w http.ResponseWriter, r *http.Request, isSplunkPath bool) (*authPrincipal, bool) {
	ctx := r.Context()
	if user, pass, ok := saasutil.ExtractBasic(r); ok {
		if cred, valid := t.auth.ValidateBasic(ctx, user, pass); valid {
			actor := cred.Username
			if actor == "" {
				actor = cred.Owner
			}
			if actor == "" {
				actor = user
			}
			return &authPrincipal{cred: cred, scheme: "basic", actor: actor}, true
		}
		writeManagementUnauthorized(w, isSplunkPath)
		return nil, false
	}
	if tok, ok := saasutil.ExtractBearer(r); ok {
		if cred, valid := t.auth.ValidateToken(ctx, tok, saasutil.AuthKindBearer, saasutil.AuthKindAPIKey, saasutil.AuthKindOAuthAccess); valid {
			actor := cred.Owner
			if actor == "" {
				actor = "admin"
			}
			return &authPrincipal{cred: cred, scheme: "bearer", actor: actor}, true
		}
		writeManagementUnauthorized(w, isSplunkPath)
		return nil, false
	}
	writeManagementUnauthorized(w, isSplunkPath)
	return nil, false
}

func writeManagementUnauthorized(w http.ResponseWriter, isSplunkPath bool) {
	w.Header().Set("WWW-Authenticate", `Basic realm="/splunk"`)
	if isSplunkPath {
		saasutil.WriteJSON(w, http.StatusUnauthorized, splunkErrorEnvelope{
			Messages: []splunkMessage{
				{Type: "WARN", Text: "call not properly authenticated"},
			},
		})
		return
	}
	saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
		"error":   "unauthorized",
		"message": "call not properly authenticated",
	})
}

func writeSplunkError(w http.ResponseWriter, status int, msgType, text string) {
	saasutil.WriteJSON(w, status, splunkErrorEnvelope{
		Messages: []splunkMessage{
			{Type: msgType, Text: text},
		},
	})
}

func writeAPIError(w http.ResponseWriter, status int, code, message string) {
	saasutil.WriteJSON(w, status, map[string]any{
		"error":   code,
		"message": message,
	})
}

// ---------- HTTP Router ----------

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := normalizeSplunkPath(r.URL.Path)

	// Unauthenticated root & health probes
	if (path == "/" || path == "/health") && r.Method == http.MethodGet {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"service": "siem",
			"name":    "siem",
		})
		return
	}

	// Splunk HEC endpoints (/services/collector*)
	if path == "/services/collector" || strings.HasPrefix(path, "/services/collector/") {
		t.routeHEC(w, r, path)
		return
	}

	// Splunk Search API (/services/search*)
	if strings.HasPrefix(path, "/services/search") {
		if _, ok := t.authenticateManagement(w, r, true); !ok {
			return
		}
		t.routeSearch(w, r, path)
		return
	}

	// Splunk Saved Searches / Detection Rules (/services/saved*)
	if strings.HasPrefix(path, "/services/saved") {
		if _, ok := t.authenticateManagement(w, r, true); !ok {
			return
		}
		t.routeSavedSearches(w, r, path)
		return
	}

	// SIEM REST API (/api/v1/*)
	if strings.HasPrefix(path, "/api/v1/") || path == "/api/v1" {
		principal, ok := t.authenticateManagement(w, r, false)
		if !ok {
			return
		}
		t.routeAPIv1(w, r, path, principal)
		return
	}

	writeAPIError(w, http.StatusNotFound, "not_found", "endpoint not found: "+r.URL.Path)
}

func normalizeSplunkPath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "/"
	}
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	// Support Splunk namespaced paths /servicesNS/<owner>/<app>/... -> /services/...
	if strings.HasPrefix(p, "/servicesNS/") {
		parts := strings.SplitN(strings.TrimPrefix(p, "/servicesNS/"), "/", 3)
		if len(parts) == 3 {
			return "/services/" + parts[2]
		}
	}
	return p
}

// ---------- Splunk HEC Handlers ----------

func (t *Twin) routeHEC(w http.ResponseWriter, r *http.Request, path string) {
	switch path {
	case "/services/collector/health", "/services/collector/health/1.0":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			saasutil.WriteJSON(w, http.StatusMethodNotAllowed, hecResponse{Text: "Method not allowed", Code: 8})
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, hecResponse{
			Text: "HEC is healthy",
			Code: 17,
		})
		return

	case "/services/collector", "/services/collector/event", "/services/collector/event/1.0":
		if r.Method != http.MethodPost {
			saasutil.WriteJSON(w, http.StatusMethodNotAllowed, hecResponse{Text: "Method not allowed", Code: 8})
			return
		}
		if _, ok := t.authenticateHEC(w, r); !ok {
			return
		}
		t.handleHECEvent(w, r)
		return

	case "/services/collector/raw", "/services/collector/raw/1.0":
		if r.Method != http.MethodPost {
			saasutil.WriteJSON(w, http.StatusMethodNotAllowed, hecResponse{Text: "Method not allowed", Code: 8})
			return
		}
		if _, ok := t.authenticateHEC(w, r); !ok {
			return
		}
		t.handleHECRaw(w, r)
		return

	default:
		saasutil.WriteJSON(w, http.StatusNotFound, hecResponse{Text: "Endpoint not found", Code: 404})
	}
}

func (t *Twin) handleHECEvent(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, hecResponse{Text: "Error reading body", Code: 6})
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		saasutil.WriteJSON(w, http.StatusBadRequest, hecResponse{Text: "No data", Code: 5})
		return
	}

	q := r.URL.Query()
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	events := make([]Event, 0, 4)

	for {
		var rawObj map[string]any
		err := dec.Decode(&rawObj)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			saasutil.WriteJSON(w, http.StatusBadRequest, hecResponse{Text: "Invalid data format", Code: 6})
			return
		}
		if rawObj == nil {
			continue
		}
		ev := hecMapToEvent(rawObj, q)
		events = append(events, ev)
	}

	if len(events) == 0 {
		saasutil.WriteJSON(w, http.StatusBadRequest, hecResponse{Text: "No data", Code: 5})
		return
	}

	t.mu.Lock()
	fired, bus, err := t.ingestEventsLocked(r.Context(), events)
	var ackPtr *uint64
	if err == nil && (strings.TrimSpace(r.Header.Get("X-Splunk-Request-Channel")) != "" || strings.TrimSpace(q.Get("channel")) != "") {
		meta := t.loadMetaLocked(r.Context())
		meta.AckSeq++
		_ = t.saveMetaLocked(r.Context(), meta)
		ack := meta.AckSeq
		ackPtr = &ack
	}
	t.mu.Unlock()

	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, hecResponse{Text: "Internal server error", Code: 8})
		return
	}
	t.emitAlertTelemetry(bus, fired)

	saasutil.WriteJSON(w, http.StatusOK, hecResponse{
		Text:           "Success",
		Code:           0,
		AckID:          ackPtr,
		EventsIngested: len(events),
	})
}

func (t *Twin) handleHECRaw(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, hecResponse{Text: "Error reading body", Code: 6})
		return
	}
	text := strings.ReplaceAll(string(body), "\r\n", "\n")
	lines := strings.Split(text, "\n")

	q := r.URL.Query()
	idx := firstNonEmpty(q.Get("index"), DefaultHECIndex)
	src := firstNonEmpty(q.Get("source"), "http:raw")
	st := firstNonEmpty(q.Get("sourcetype"), "httpevent")
	host := firstNonEmpty(q.Get("host"), "hec")
	sev := normalizeSeverity(q.Get("severity"), "info")
	cat := strings.ToLower(strings.TrimSpace(q.Get("category")))
	if cat == "" {
		cat = "hec_raw"
	}

	events := make([]Event, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		events = append(events, Event{
			Index:      idx,
			Host:       host,
			Source:     src,
			Sourcetype: st,
			Category:   cat,
			Severity:   sev,
			Raw:        line,
			Event:      line,
		})
	}
	if len(events) == 0 {
		saasutil.WriteJSON(w, http.StatusBadRequest, hecResponse{Text: "No data", Code: 5})
		return
	}

	t.mu.Lock()
	fired, bus, err := t.ingestEventsLocked(r.Context(), events)
	var ackPtr *uint64
	if err == nil && (strings.TrimSpace(r.Header.Get("X-Splunk-Request-Channel")) != "" || strings.TrimSpace(q.Get("channel")) != "") {
		meta := t.loadMetaLocked(r.Context())
		meta.AckSeq++
		_ = t.saveMetaLocked(r.Context(), meta)
		ack := meta.AckSeq
		ackPtr = &ack
	}
	t.mu.Unlock()

	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, hecResponse{Text: "Internal server error", Code: 8})
		return
	}
	t.emitAlertTelemetry(bus, fired)

	saasutil.WriteJSON(w, http.StatusOK, hecResponse{
		Text:           "Success",
		Code:           0,
		AckID:          ackPtr,
		EventsIngested: len(events),
	})
}

func hecMapToEvent(m map[string]any, q url.Values) Event {
	ev := Event{
		Index:      firstNonEmpty(saasutil.StringParam(m, "index"), q.Get("index"), DefaultHECIndex),
		Host:       firstNonEmpty(saasutil.StringParam(m, "host"), q.Get("host"), "hec"),
		Source:     firstNonEmpty(saasutil.StringParam(m, "source"), q.Get("source"), "http:hec"),
		Sourcetype: firstNonEmpty(saasutil.StringParam(m, "sourcetype"), q.Get("sourcetype")),
	}

	if rawTime, ok := m["time"]; ok && rawTime != nil {
		ev.Time = parseFloatTimestamp(rawTime)
	}

	if f, ok := m["fields"].(map[string]any); ok && len(f) > 0 {
		ev.Fields = make(map[string]any, len(f))
		for k, v := range f {
			ev.Fields[k] = v
		}
	}

	payload, hasEvent := m["event"]
	if hasEvent && payload != nil {
		ev.Event = payload
		ev.Raw = stringifyEventPayload(payload)
		if ev.Sourcetype == "" {
			if _, isObj := payload.(map[string]any); isObj {
				ev.Sourcetype = "_json"
			} else {
				ev.Sourcetype = "httpevent"
			}
		}
	} else {
		ev.Event = m
		ev.Raw = stringifyEventPayload(m)
		if ev.Sourcetype == "" {
			ev.Sourcetype = "_json"
		}
	}

	// Extract severity, category, protocol from fields, event object, top-level, or query params.
	evMap, _ := ev.Event.(map[string]any)
	sev := firstNonEmpty(
		saasutil.StringParam(ev.Fields, "severity"),
		saasutil.StringParam(ev.Fields, "level"),
		saasutil.StringParam(evMap, "severity"),
		saasutil.StringParam(evMap, "level"),
		saasutil.StringParam(m, "severity"),
		q.Get("severity"),
	)
	ev.Severity = normalizeSeverity(sev, "info")

	cat := firstNonEmpty(
		saasutil.StringParam(ev.Fields, "category"),
		saasutil.StringParam(evMap, "category"),
		saasutil.StringParam(m, "category"),
		q.Get("category"),
		"hec",
	)
	ev.Category = strings.ToLower(cat)

	proto := firstNonEmpty(
		saasutil.StringParam(ev.Fields, "protocol"),
		saasutil.StringParam(evMap, "protocol"),
		saasutil.StringParam(m, "protocol"),
		q.Get("protocol"),
	)
	ev.Protocol = strings.ToLower(proto)

	return ev
}

// ---------- Splunk Search API Handlers ----------

func (t *Twin) routeSearch(w http.ResponseWriter, r *http.Request, path string) {
	switch {
	case path == "/services/search/jobs":
		switch r.Method {
		case http.MethodGet:
			t.handleListSearchJobs(w, r)
		case http.MethodPost:
			t.handleCreateSearchJob(w, r)
		default:
			writeSplunkError(w, http.StatusMethodNotAllowed, "ERROR", "Method not allowed")
		}
		return

	case path == "/services/search/jobs/export":
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			writeSplunkError(w, http.StatusMethodNotAllowed, "ERROR", "Method not allowed")
			return
		}
		t.handleSearchExport(w, r)
		return

	case strings.HasPrefix(path, "/services/search/jobs/"):
		rest := strings.TrimPrefix(path, "/services/search/jobs/")
		if strings.HasSuffix(rest, "/results") {
			sid := strings.TrimSuffix(rest, "/results")
			if r.Method != http.MethodGet {
				writeSplunkError(w, http.StatusMethodNotAllowed, "ERROR", "Method not allowed")
				return
			}
			t.handleGetSearchJobResults(w, r, sid)
			return
		}
		sid := rest
		if strings.Contains(sid, "/") {
			writeSplunkError(w, http.StatusNotFound, "ERROR", "Search job endpoint not found")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleGetSearchJob(w, r, sid)
		case http.MethodDelete:
			t.handleDeleteSearchJob(w, r, sid)
		default:
			writeSplunkError(w, http.StatusMethodNotAllowed, "ERROR", "Method not allowed")
		}
		return
	}
	writeSplunkError(w, http.StatusNotFound, "ERROR", "Search endpoint not found")
}

func (t *Twin) handleListSearchJobs(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	jobs, err := t.listSearchJobsLocked(r.Context())
	t.mu.Unlock()
	if err != nil {
		writeSplunkError(w, http.StatusInternalServerError, "ERROR", "Failed to list search jobs")
		return
	}
	entries := make([]map[string]any, 0, len(jobs))
	for _, job := range jobs {
		entries = append(entries, searchJobEntry(job))
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"entry": entries,
		"jobs":  jobsWithoutResults(jobs),
	})
}

func (t *Twin) handleCreateSearchJob(w http.ResponseWriter, r *http.Request) {
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeSplunkError(w, http.StatusBadRequest, "ERROR", "Malformed search job request")
		return
	}
	query := firstNonEmpty(saasutil.StringParam(params, "search"), r.URL.Query().Get("search"))
	if query == "" {
		writeSplunkError(w, http.StatusBadRequest, "ERROR", "Empty search parameter")
		return
	}
	earliest := firstNonEmpty(saasutil.StringParam(params, "earliest_time"), r.URL.Query().Get("earliest_time"))
	latest := firstNonEmpty(saasutil.StringParam(params, "latest_time"), r.URL.Query().Get("latest_time"))

	start := time.Now()
	t.mu.Lock()
	events, err := t.listEventsLocked(r.Context())
	if err != nil {
		t.mu.Unlock()
		writeSplunkError(w, http.StatusInternalServerError, "ERROR", "Failed to scan events")
		return
	}
	results, eventCount := executeSPL(query, events)

	meta := t.loadMetaLocked(r.Context())
	meta.JobSeq++
	sid := fmt.Sprintf("%d.%d", time.Now().UTC().Unix(), meta.JobSeq)

	job := SearchJob{
		SID:           sid,
		Search:        query,
		EarliestTime:  earliest,
		LatestTime:    latest,
		DispatchState: "DONE",
		IsDone:        true,
		IsFailed:      false,
		EventCount:    eventCount,
		ResultCount:   len(results),
		ScanCount:     len(events),
		RunDuration:   time.Since(start).Seconds(),
		CreatedAt:     store.NowUTC(),
		Results:       results,
	}
	if err := t.store.Put(r.Context(), kindSearchJob, job.SID, job); err != nil {
		t.mu.Unlock()
		writeSplunkError(w, http.StatusInternalServerError, "ERROR", "Failed to persist search job")
		return
	}
	_ = t.saveMetaLocked(r.Context(), meta)
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusCreated, map[string]any{
		"sid":           job.SID,
		"dispatchState": job.DispatchState,
		"isDone":        job.IsDone,
		"eventCount":    job.EventCount,
		"resultCount":   job.ResultCount,
		"scanCount":     job.ScanCount,
		"entry":         []map[string]any{searchJobEntry(job)},
	})
}

func (t *Twin) handleGetSearchJob(w http.ResponseWriter, r *http.Request, sid string) {
	t.mu.Lock()
	var job SearchJob
	err := t.store.Get(r.Context(), kindSearchJob, sid, &job)
	t.mu.Unlock()
	if errors.Is(err, store.ErrNotFound) {
		writeSplunkError(w, http.StatusNotFound, "ERROR", "Unknown sid: "+sid)
		return
	}
	if err != nil {
		writeSplunkError(w, http.StatusInternalServerError, "ERROR", "Failed to load search job")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"sid":           job.SID,
		"search":        job.Search,
		"dispatchState": job.DispatchState,
		"isDone":        job.IsDone,
		"isFailed":      job.IsFailed,
		"eventCount":    job.EventCount,
		"resultCount":   job.ResultCount,
		"scanCount":     job.ScanCount,
		"runDuration":   job.RunDuration,
		"created_at":    job.CreatedAt,
		"entry":         []map[string]any{searchJobEntry(job)},
	})
}

func (t *Twin) handleDeleteSearchJob(w http.ResponseWriter, r *http.Request, sid string) {
	t.mu.Lock()
	deleted, err := t.store.Delete(r.Context(), kindSearchJob, sid)
	t.mu.Unlock()
	if err != nil {
		writeSplunkError(w, http.StatusInternalServerError, "ERROR", "Failed to delete search job")
		return
	}
	if !deleted {
		writeSplunkError(w, http.StatusNotFound, "ERROR", "Unknown sid: "+sid)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"messages": []splunkMessage{{Type: "INFO", Text: "Search job cancelled."}},
	})
}

func (t *Twin) handleGetSearchJobResults(w http.ResponseWriter, r *http.Request, sid string) {
	t.mu.Lock()
	var job SearchJob
	err := t.store.Get(r.Context(), kindSearchJob, sid, &job)
	t.mu.Unlock()
	if errors.Is(err, store.ErrNotFound) {
		writeSplunkError(w, http.StatusNotFound, "ERROR", "Unknown sid: "+sid)
		return
	}
	if err != nil {
		writeSplunkError(w, http.StatusInternalServerError, "ERROR", "Failed to load search job results")
		return
	}

	offset := saasutil.IntQuery(r, "offset", 0, 1000000)
	count := saasutil.IntQuery(r, "count", 100, 10000)
	if count == 0 {
		count = len(job.Results)
		if count == 0 {
			count = 100
		}
	}
	page, _ := saasutil.PaginateSlice(job.Results, offset, count)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"sid":          job.SID,
		"preview":      false,
		"init_offset":  offset,
		"result_count": len(job.Results),
		"results":      page,
		"messages":     []splunkMessage{},
	})
}

func (t *Twin) handleSearchExport(w http.ResponseWriter, r *http.Request) {
	var params map[string]any
	if r.Method == http.MethodPost {
		var err error
		params, err = saasutil.ParseFormOrJSON(r)
		if err != nil {
			writeSplunkError(w, http.StatusBadRequest, "ERROR", "Malformed export request")
			return
		}
	}
	query := firstNonEmpty(saasutil.StringParam(params, "search"), r.URL.Query().Get("search"))
	if query == "" {
		writeSplunkError(w, http.StatusBadRequest, "ERROR", "Empty search parameter")
		return
	}

	offset := saasutil.IntQuery(r, "offset", 0, 1000000)
	count := saasutil.IntQuery(r, "count", 1000, 10000)
	if v := saasutil.StringParam(params, "count"); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil && parsed > 0 {
			count = parsed
		}
	}
	if v := r.URL.Query().Get("limit"); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil && parsed > 0 {
			count = parsed
		}
	}

	t.mu.Lock()
	events, err := t.listEventsLocked(r.Context())
	t.mu.Unlock()
	if err != nil {
		writeSplunkError(w, http.StatusInternalServerError, "ERROR", "Failed to scan events")
		return
	}

	results, eventCount := executeSPL(query, events)
	page, _ := saasutil.PaginateSlice(results, offset, count)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"preview":      false,
		"init_offset":  offset,
		"event_count":  eventCount,
		"result_count": len(results),
		"results":      page,
		"messages":     []splunkMessage{},
	})
}

func searchJobEntry(job SearchJob) map[string]any {
	return map[string]any{
		"name": job.SID,
		"id":   "/services/search/jobs/" + job.SID,
		"content": map[string]any{
			"sid":           job.SID,
			"search":        job.Search,
			"earliest_time": job.EarliestTime,
			"latest_time":   job.LatestTime,
			"dispatchState": job.DispatchState,
			"isDone":        job.IsDone,
			"isFailed":      job.IsFailed,
			"eventCount":    job.EventCount,
			"resultCount":   job.ResultCount,
			"scanCount":     job.ScanCount,
			"runDuration":   job.RunDuration,
		},
	}
}

func jobsWithoutResults(jobs []SearchJob) []SearchJob {
	out := make([]SearchJob, len(jobs))
	for i, j := range jobs {
		j.Results = nil
		out[i] = j
	}
	return out
}

// ---------- Saved Searches / Detection Rules Handlers ----------

func (t *Twin) routeSavedSearches(w http.ResponseWriter, r *http.Request, path string) {
	if path == "/services/saved/searches" {
		switch r.Method {
		case http.MethodGet:
			t.handleListSavedSearches(w, r)
		case http.MethodPost:
			t.handleCreateSavedSearch(w, r)
		default:
			writeSplunkError(w, http.StatusMethodNotAllowed, "ERROR", "Method not allowed")
		}
		return
	}
	if strings.HasPrefix(path, "/services/saved/searches/") {
		rawName := strings.TrimPrefix(path, "/services/saved/searches/")
		name, err := url.PathUnescape(rawName)
		if err != nil {
			name = rawName
		}
		switch r.Method {
		case http.MethodGet:
			t.handleGetSavedSearch(w, r, name)
		case http.MethodDelete:
			t.handleDeleteSavedSearch(w, r, name)
		default:
			writeSplunkError(w, http.StatusMethodNotAllowed, "ERROR", "Method not allowed")
		}
		return
	}
	writeSplunkError(w, http.StatusNotFound, "ERROR", "Saved search endpoint not found")
}

func (t *Twin) handleListSavedSearches(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	list, err := t.listSavedSearchesLocked(r.Context())
	t.mu.Unlock()
	if err != nil {
		writeSplunkError(w, http.StatusInternalServerError, "ERROR", "Failed to list saved searches")
		return
	}
	entries := make([]map[string]any, 0, len(list))
	for _, ss := range list {
		entries = append(entries, savedSearchEntry(ss))
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"entry":          entries,
		"saved_searches": list,
		"count":          len(list),
	})
}

func (t *Twin) handleCreateSavedSearch(w http.ResponseWriter, r *http.Request) {
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeSplunkError(w, http.StatusBadRequest, "ERROR", "Malformed saved search request")
		return
	}
	name := saasutil.StringParam(params, "name")
	search := saasutil.StringParam(params, "search")
	if name == "" {
		writeSplunkError(w, http.StatusBadRequest, "ERROR", "Saved search name is required")
		return
	}
	if search == "" {
		writeSplunkError(w, http.StatusBadRequest, "ERROR", "Saved search query (search) is required")
		return
	}

	enabled := true
	if rawEn, exists := params["enabled"]; exists && rawEn != nil {
		enabled = parseBool(rawEn, true)
	}
	if rawDis, exists := params["disabled"]; exists && rawDis != nil {
		if parseBool(rawDis, false) {
			enabled = false
		}
	}
	alertTrack := true
	if rawAT, exists := params["alert.track"]; exists && rawAT != nil {
		alertTrack = parseBool(rawAT, true)
	}

	key := savedSearchKey(name)
	now := store.NowUTC()

	t.mu.Lock()
	var existing SavedSearch
	if err := t.store.Get(r.Context(), kindSavedSearch, key, &existing); err == nil {
		t.mu.Unlock()
		writeSplunkError(w, http.StatusConflict, "ERROR", fmt.Sprintf("Saved search %q already exists", name))
		return
	}
	ss := SavedSearch{
		ID:           saasutil.RandomID("ss_", 8),
		Name:         name,
		Search:       search,
		Description:  saasutil.StringParam(params, "description"),
		CronSchedule: saasutil.StringParam(params, "cron_schedule"),
		Severity:     normalizeSeverity(saasutil.StringParam(params, "severity"), ""),
		Enabled:      enabled,
		Disabled:     !enabled,
		AlertTrack:   alertTrack,
		Actions:      saasutil.StringParam(params, "actions"),
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := t.store.Put(r.Context(), kindSavedSearch, key, ss); err != nil {
		t.mu.Unlock()
		writeSplunkError(w, http.StatusInternalServerError, "ERROR", "Failed to save search")
		return
	}
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusCreated, map[string]any{
		"id":           ss.ID,
		"name":         ss.Name,
		"search":       ss.Search,
		"enabled":      ss.Enabled,
		"disabled":     ss.Disabled,
		"severity":     ss.Severity,
		"saved_search": ss,
		"entry":        []map[string]any{savedSearchEntry(ss)},
	})
}

func (t *Twin) handleGetSavedSearch(w http.ResponseWriter, r *http.Request, name string) {
	t.mu.Lock()
	ss, found, err := t.findSavedSearchLocked(r.Context(), name)
	t.mu.Unlock()
	if err != nil {
		writeSplunkError(w, http.StatusInternalServerError, "ERROR", "Failed to load saved search")
		return
	}
	if !found {
		writeSplunkError(w, http.StatusNotFound, "ERROR", fmt.Sprintf("Saved search %q not found", name))
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"id":           ss.ID,
		"name":         ss.Name,
		"search":       ss.Search,
		"enabled":      ss.Enabled,
		"saved_search": ss,
		"entry":        []map[string]any{savedSearchEntry(ss)},
	})
}

func (t *Twin) handleDeleteSavedSearch(w http.ResponseWriter, r *http.Request, name string) {
	t.mu.Lock()
	ss, found, err := t.findSavedSearchLocked(r.Context(), name)
	if err == nil && found {
		_, err = t.store.Delete(r.Context(), kindSavedSearch, savedSearchKey(ss.Name))
	}
	t.mu.Unlock()
	if err != nil {
		writeSplunkError(w, http.StatusInternalServerError, "ERROR", "Failed to delete saved search")
		return
	}
	if !found {
		writeSplunkError(w, http.StatusNotFound, "ERROR", fmt.Sprintf("Saved search %q not found", name))
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"messages": []splunkMessage{{Type: "INFO", Text: "Saved search deleted."}},
	})
}

func (t *Twin) findSavedSearchLocked(ctx context.Context, nameOrID string) (SavedSearch, bool, error) {
	var ss SavedSearch
	if err := t.store.Get(ctx, kindSavedSearch, savedSearchKey(nameOrID), &ss); err == nil {
		return ss, true, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return SavedSearch{}, false, err
	}
	all, err := t.listSavedSearchesLocked(ctx)
	if err != nil {
		return SavedSearch{}, false, err
	}
	for _, item := range all {
		if item.ID == nameOrID || strings.EqualFold(item.Name, nameOrID) {
			return item, true, nil
		}
	}
	return SavedSearch{}, false, nil
}

func savedSearchKey(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func savedSearchEntry(ss SavedSearch) map[string]any {
	return map[string]any{
		"name": ss.Name,
		"id":   "/services/saved/searches/" + url.PathEscape(ss.Name),
		"content": map[string]any{
			"id":            ss.ID,
			"search":        ss.Search,
			"description":   ss.Description,
			"cron_schedule": ss.CronSchedule,
			"severity":      ss.Severity,
			"enabled":       ss.Enabled,
			"disabled":      ss.Disabled,
			"alert.track":   ss.AlertTrack,
			"actions":       ss.Actions,
		},
	}
}

// ---------- SIEM REST API (/api/v1/*) Handlers ----------

func (t *Twin) routeAPIv1(w http.ResponseWriter, r *http.Request, path string, principal *authPrincipal) {
	switch {
	case path == "/api/v1/events":
		if r.Method != http.MethodGet {
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			return
		}
		t.handleAPIGetEvents(w, r)
		return

	case path == "/api/v1/indexes":
		if r.Method != http.MethodGet {
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			return
		}
		t.handleAPIGetIndexes(w, r)
		return

	case path == "/api/v1/alerts":
		switch r.Method {
		case http.MethodGet:
			t.handleAPIListAlerts(w, r)
		case http.MethodPost:
			t.handleAPICreateAlert(w, r)
		default:
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		}
		return

	case strings.HasPrefix(path, "/api/v1/alerts/"):
		rest := strings.TrimPrefix(path, "/api/v1/alerts/")
		if strings.HasSuffix(rest, "/acknowledge") {
			id := strings.TrimSuffix(rest, "/acknowledge")
			if r.Method != http.MethodPost {
				writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			t.handleAPIAcknowledgeAlert(w, r, id, principal)
			return
		}
		if strings.HasSuffix(rest, "/close") {
			id := strings.TrimSuffix(rest, "/close")
			if r.Method != http.MethodPost {
				writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			t.handleAPICloseAlert(w, r, id, principal)
			return
		}
		if strings.Contains(rest, "/") {
			writeAPIError(w, http.StatusNotFound, "not_found", "alert endpoint not found")
			return
		}
		if r.Method != http.MethodGet {
			writeAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			return
		}
		t.handleAPIGetAlert(w, r, rest)
		return
	}

	writeAPIError(w, http.StatusNotFound, "not_found", "endpoint not found: "+path)
}

func (t *Twin) handleAPIGetEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	idxFilter := strings.TrimSpace(q.Get("index"))
	srcFilter := strings.TrimSpace(q.Get("source"))
	stFilter := strings.TrimSpace(q.Get("sourcetype"))
	hostFilter := strings.TrimSpace(q.Get("host"))
	catFilter := strings.TrimSpace(q.Get("category"))
	sevFilter := strings.TrimSpace(q.Get("severity"))
	textFilter := strings.TrimSpace(q.Get("q"))
	limit := saasutil.IntQuery(r, "limit", 100, 10000)
	offset := saasutil.IntQuery(r, "offset", 0, 1000000)

	t.mu.Lock()
	events, err := t.listEventsLocked(r.Context())
	t.mu.Unlock()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "failed to load events")
		return
	}

	sortEventsNewestFirst(events)
	filtered := make([]Event, 0, len(events))
	for _, ev := range events {
		if idxFilter != "" && !strings.EqualFold(ev.Index, idxFilter) {
			continue
		}
		if srcFilter != "" && !strings.EqualFold(ev.Source, srcFilter) {
			continue
		}
		if stFilter != "" && !strings.EqualFold(ev.Sourcetype, stFilter) {
			continue
		}
		if hostFilter != "" && !strings.EqualFold(ev.Host, hostFilter) {
			continue
		}
		if catFilter != "" && !strings.EqualFold(ev.Category, catFilter) {
			continue
		}
		if sevFilter != "" && !strings.EqualFold(ev.Severity, sevFilter) {
			continue
		}
		if textFilter != "" && !matchesFreeText(ev, textFilter) {
			continue
		}
		filtered = append(filtered, ev)
	}

	page, _ := saasutil.PaginateSlice(filtered, offset, limit)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"events": page,
		"count":  len(page),
		"total":  len(filtered),
	})
}

func (t *Twin) handleAPIGetIndexes(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	events, err := t.listEventsLocked(r.Context())
	idxRecs, idxErr := t.store.List(r.Context(), kindIndex)
	t.mu.Unlock()
	if err != nil || idxErr != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "failed to load indexes")
		return
	}

	byName := map[string]*IndexInfo{
		DefaultHECIndex: {Name: DefaultHECIndex},
		TelemetryIndex:  {Name: TelemetryIndex},
	}
	for _, rec := range idxRecs {
		var ir indexRecord
		if err := json.Unmarshal(rec.Payload, &ir); err == nil && ir.Name != "" {
			if _, ok := byName[ir.Name]; !ok {
				byName[ir.Name] = &IndexInfo{Name: ir.Name}
			}
		}
	}

	for _, ev := range events {
		name := ev.Index
		if name == "" {
			name = DefaultHECIndex
		}
		info, ok := byName[name]
		if !ok {
			info = &IndexInfo{Name: name}
			byName[name] = info
		}
		info.EventCount++
		if ev.Timestamp != "" {
			if info.EarliestTime == "" || ev.Timestamp < info.EarliestTime {
				info.EarliestTime = ev.Timestamp
			}
			if info.LatestTime == "" || ev.Timestamp > info.LatestTime {
				info.LatestTime = ev.Timestamp
			}
		}
	}

	list := make([]IndexInfo, 0, len(byName))
	for _, info := range byName {
		list = append(list, *info)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"indexes": list,
		"count":   len(list),
	})
}

func (t *Twin) handleAPIListAlerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	statusFilter := strings.TrimSpace(q.Get("status"))
	sevFilter := strings.TrimSpace(q.Get("severity"))
	ruleFilter := strings.TrimSpace(q.Get("rule_name"))
	srcFilter := strings.TrimSpace(q.Get("source"))
	limit := saasutil.IntQuery(r, "limit", 100, 10000)
	offset := saasutil.IntQuery(r, "offset", 0, 1000000)

	t.mu.Lock()
	alerts, err := t.listAlertsLocked(r.Context())
	t.mu.Unlock()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "failed to load alerts")
		return
	}

	filtered := make([]Alert, 0, len(alerts))
	for _, a := range alerts {
		if statusFilter != "" && !strings.EqualFold(a.Status, statusFilter) {
			continue
		}
		if sevFilter != "" && !strings.EqualFold(a.Severity, sevFilter) {
			continue
		}
		if ruleFilter != "" && !strings.EqualFold(a.RuleName, ruleFilter) {
			continue
		}
		if srcFilter != "" && !strings.EqualFold(a.Source, srcFilter) {
			continue
		}
		filtered = append(filtered, a)
	}

	page, _ := saasutil.PaginateSlice(filtered, offset, limit)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"alerts": page,
		"count":  len(page),
		"total":  len(filtered),
	})
}

func (t *Twin) handleAPICreateAlert(w http.ResponseWriter, r *http.Request) {
	var req Alert
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", "invalid JSON payload")
		return
	}
	req.Title = strings.TrimSpace(req.Title)
	if req.Title == "" {
		req.Title = strings.TrimSpace(req.Message)
	}
	if req.Title == "" {
		writeAPIError(w, http.StatusBadRequest, "bad_request", "title is required")
		return
	}

	now := store.NowUTC()
	if req.ID == "" {
		req.ID = saasutil.RandomID("alert_", 8)
	}
	req.Severity = normalizeSeverity(req.Severity, "medium")
	req.Status = normalizeAlertStatus(req.Status)
	req.CreatedAt = now
	req.UpdatedAt = now

	t.mu.Lock()
	err := t.store.Put(r.Context(), kindAlert, req.ID, req)
	bus := t.telemetry
	t.mu.Unlock()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "failed to create alert")
		return
	}
	t.emitAlertTelemetry(bus, []Alert{req})

	saasutil.WriteJSON(w, http.StatusCreated, req)
}

func (t *Twin) handleAPIGetAlert(w http.ResponseWriter, r *http.Request, id string) {
	t.mu.Lock()
	var alert Alert
	err := t.store.Get(r.Context(), kindAlert, id, &alert)
	t.mu.Unlock()
	if errors.Is(err, store.ErrNotFound) {
		writeAPIError(w, http.StatusNotFound, "not_found", "alert not found")
		return
	}
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "failed to load alert")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, alert)
}

func (t *Twin) handleAPIAcknowledgeAlert(w http.ResponseWriter, r *http.Request, id string, principal *authPrincipal) {
	var body struct {
		Actor string `json:"actor"`
		Owner string `json:"owner"`
		Note  string `json:"note"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	}

	actor := firstNonEmpty(body.Actor, body.Owner)
	if actor == "" && principal != nil {
		actor = principal.actor
	}
	if actor == "" {
		actor = "admin"
	}

	t.mu.Lock()
	var alert Alert
	err := t.store.Get(r.Context(), kindAlert, id, &alert)
	if errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAPIError(w, http.StatusNotFound, "not_found", "alert not found")
		return
	}
	if err != nil {
		t.mu.Unlock()
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "failed to load alert")
		return
	}
	if alert.Status == "closed" {
		t.mu.Unlock()
		writeAPIError(w, http.StatusConflict, "conflict", "cannot acknowledge a closed alert")
		return
	}

	now := store.NowUTC()
	alert.Status = "acknowledged"
	alert.AcknowledgedBy = actor
	alert.AcknowledgedAt = now
	if strings.TrimSpace(body.Note) != "" {
		alert.Note = strings.TrimSpace(body.Note)
	}
	alert.UpdatedAt = now

	if err := t.store.Put(r.Context(), kindAlert, alert.ID, alert); err != nil {
		t.mu.Unlock()
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "failed to update alert")
		return
	}
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, alert)
}

func (t *Twin) handleAPICloseAlert(w http.ResponseWriter, r *http.Request, id string, principal *authPrincipal) {
	var body struct {
		Actor      string `json:"actor"`
		Owner      string `json:"owner"`
		Resolution string `json:"resolution"`
		Note       string `json:"note"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	}

	actor := firstNonEmpty(body.Actor, body.Owner)
	if actor == "" && principal != nil {
		actor = principal.actor
	}
	if actor == "" {
		actor = "admin"
	}

	t.mu.Lock()
	var alert Alert
	err := t.store.Get(r.Context(), kindAlert, id, &alert)
	if errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAPIError(w, http.StatusNotFound, "not_found", "alert not found")
		return
	}
	if err != nil {
		t.mu.Unlock()
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "failed to load alert")
		return
	}

	now := store.NowUTC()
	alert.Status = "closed"
	alert.ClosedBy = actor
	alert.ClosedAt = now
	if strings.TrimSpace(body.Resolution) != "" {
		alert.Resolution = strings.TrimSpace(body.Resolution)
	}
	if strings.TrimSpace(body.Note) != "" {
		alert.Note = strings.TrimSpace(body.Note)
	}
	alert.UpdatedAt = now

	if err := t.store.Put(r.Context(), kindAlert, alert.ID, alert); err != nil {
		t.mu.Unlock()
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "failed to update alert")
		return
	}
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, alert)
}

// ---------- Normalization Helpers ----------

func applyEventTimestamps(ev *Event, fallback time.Time) {
	switch {
	case ev.Time > 0 && ev.Timestamp == "":
		ev.Timestamp = timeFromEpoch(ev.Time).Format(time.RFC3339Nano)
	case ev.Time <= 0 && ev.Timestamp != "":
		if parsed, err := time.Parse(time.RFC3339Nano, ev.Timestamp); err == nil {
			ev.Time = formatEpoch(parsed)
		} else if parsed, err := time.Parse(time.RFC3339, ev.Timestamp); err == nil {
			ev.Time = formatEpoch(parsed)
		} else {
			ev.Time = formatEpoch(fallback)
		}
	case ev.Time <= 0 && ev.Timestamp == "":
		ev.Time = formatEpoch(fallback)
		ev.Timestamp = fallback.UTC().Format(time.RFC3339Nano)
	}
}

func parseFloatTimestamp(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case string:
		s := strings.TrimSpace(x)
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return f
		}
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return formatEpoch(t)
		}
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return formatEpoch(t)
		}
	}
	return 0
}

func stringifyEventPayload(v any) string {
	switch x := v.(type) {
	case string:
		return x
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return fmt.Sprint(x)
		}
		return string(b)
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func normalizeSeverity(s, fallback string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return fallback
	}
	switch s {
	case "warning":
		return "warn"
	case "err":
		return "error"
	case "crit":
		return "critical"
	default:
		return s
	}
}

func normalizeAlertStatus(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "acknowledged", "ack":
		return "acknowledged"
	case "closed", "resolved":
		return "closed"
	default:
		return "open"
	}
}

func parseBool(v any, def bool) bool {
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x != 0
	case int:
		return x != 0
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
	}
	return def
}

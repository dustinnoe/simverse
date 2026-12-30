package servicenow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time interface assertions.
var (
	_ core.SaaSTwin       = (*Twin)(nil)
	_ core.TelemetryAware = (*Twin)(nil)
)

const (
	kindMeta     = "meta"
	kindAuthCred = "auth_cred"
	kindTablePfx = "table:"
)

// Twin implements the ServiceNow ITSM, Change Management, and Enterprise CMDB SaaS twin.
type Twin struct {
	tld string
	db  recordBackend

	mu        sync.Mutex
	telemetry *core.TelemetryBus
}

type twinMeta struct {
	Bootstrapped bool           `json:"bootstrapped"`
	Counters     map[string]int `json:"counters,omitempty"`
}

// recordBackend abstracts store.RecordRepository so the twin persists to SQLite/PostgreSQL
// when st != nil and operates cleanly in-memory when st == nil.
type recordBackend interface {
	Put(ctx context.Context, kind, key string, value any) error
	Get(ctx context.Context, kind, key string, dest any) error
	List(ctx context.Context, kind string) ([]store.Record, error)
	Delete(ctx context.Context, kind, key string) (bool, error)
	ClearTwin(ctx context.Context) error
}

type memBackend struct {
	mu      sync.RWMutex
	records map[string]map[string]store.Record
	seq     int64
}

func newMemBackend() *memBackend {
	return &memBackend{
		records: make(map[string]map[string]store.Record),
	}
}

func (m *memBackend) Put(_ context.Context, kind, key string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	now := store.NowUTC()

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.records[kind] == nil {
		m.records[kind] = make(map[string]store.Record)
	}
	if existing, ok := m.records[kind][key]; ok {
		existing.Payload = json.RawMessage(raw)
		existing.UpdatedAt = now
		m.records[kind][key] = existing
		return nil
	}
	m.seq++
	m.records[kind][key] = store.Record{
		ID:        fmt.Sprintf("mem-%012d", m.seq),
		Twin:      "servicenow",
		Kind:      kind,
		Key:       key,
		Payload:   json.RawMessage(raw),
		CreatedAt: now,
		UpdatedAt: now,
	}
	return nil
}

func (m *memBackend) Get(_ context.Context, kind, key string, dest any) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	bucket := m.records[kind]
	if bucket == nil {
		return store.ErrNotFound
	}
	rec, ok := bucket[key]
	if !ok {
		return store.ErrNotFound
	}
	return json.Unmarshal(rec.Payload, dest)
}

func (m *memBackend) List(_ context.Context, kind string) ([]store.Record, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	bucket := m.records[kind]
	if len(bucket) == 0 {
		return []store.Record{}, nil
	}
	out := make([]store.Record, 0, len(bucket))
	for _, rec := range bucket {
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].Key < out[j].Key
	})
	return out, nil
}

func (m *memBackend) Delete(_ context.Context, kind, key string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	bucket := m.records[kind]
	if bucket == nil {
		return false, nil
	}
	if _, ok := bucket[key]; !ok {
		return false, nil
	}
	delete(bucket, key)
	return true, nil
}

func (m *memBackend) ClearTwin(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records = make(map[string]map[string]store.Record)
	m.seq = 0
	return nil
}

// New creates a new ServiceNow SaaS twin backed by the unified Simverse store.
// When st is nil, the twin operates cleanly with an in-memory record store.
func New(tld string, st *store.Store) *Twin {
	tld = strings.TrimSpace(tld)
	if tld == "" {
		tld = "simverse"
	}
	var db recordBackend
	if st != nil {
		db = st.NewRepository("servicenow")
	} else {
		db = newMemBackend()
	}
	return &Twin{
		tld: tld,
		db:  db,
	}
}

// Name returns the canonical Simverse SaaS twin name.
func (t *Twin) Name() string { return "servicenow" }

// Hostnames returns the virtual hostnames routed to this twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"servicenow." + t.tld,
		"snow." + t.tld,
	}
}

// Handler returns the HTTP handler serving ServiceNow Table API, Stats API, and OAuth 2.0 endpoints.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// SetTelemetryBus implements core.TelemetryAware.
func (t *Twin) SetTelemetryBus(bus *core.TelemetryBus) {
	t.mu.Lock()
	t.telemetry = bus
	t.mu.Unlock()
}

// Reset clears all persisted ServiceNow records, counters, and credentials.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.db.ClearTwin(ctx)
}

func (t *Twin) emitAudit(severity, message string, fields map[string]any) {
	t.mu.Lock()
	bus := t.telemetry
	t.mu.Unlock()
	if bus == nil {
		return
	}
	if severity == "" {
		severity = "info"
	}
	bus.Publish(core.TelemetryEvent{
		Timestamp: time.Now().UTC(),
		Source:    t.Name(),
		Category:  "audit",
		Severity:  severity,
		Protocol:  "https",
		Message:   message,
		Fields:    fields,
	})
}

func snowNow() string {
	return time.Now().UTC().Format("2006-01-02 15:04:05")
}

func newSysID() string {
	return saasutil.RandomID("", 16)
}

// isCMDBTable reports whether table is the base cmdb_ci table or any cmdb_ci_* subclass.
func isCMDBTable(table string) bool {
	return table == "cmdb_ci" || strings.HasPrefix(table, "cmdb_ci_")
}

// storageKindForTable maps a logical ServiceNow table name to its repository kind.
// All cmdb_ci* subclasses share table:cmdb_ci and are differentiated by sys_class_name.
func storageKindForTable(table string) string {
	if isCMDBTable(table) {
		return kindTablePfx + "cmdb_ci"
	}
	return kindTablePfx + table
}

func normalizeTableName(raw string) string {
	t := strings.ToLower(strings.TrimSpace(raw))
	if t == "" {
		return ""
	}
	for _, r := range t {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_') {
			return ""
		}
	}
	return t
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if len(path) > 1 {
		path = strings.TrimRight(path, "/")
	}

	// Unauthenticated health endpoints.
	if (path == "/" || path == "/health") && r.Method == http.MethodGet {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"service": "servicenow",
		})
		return
	}

	// OAuth 2.0 token issuance endpoint.
	if path == "/oauth_token.do" {
		t.handleOAuthToken(w, r)
		return
	}

	// Authenticate all /api/now/* requests.
	if strings.HasPrefix(path, "/api/now/") {
		actor, ok, detail := t.authenticateAPI(r)
		if !ok {
			writeUnauthorized(w, detail)
			return
		}

		// Table API: /api/now/table/{tableName} and /api/now/table/{tableName}/{sys_id}
		if strings.HasPrefix(path, "/api/now/table/") {
			rest := strings.TrimPrefix(path, "/api/now/table/")
			parts := strings.Split(rest, "/")
			switch len(parts) {
			case 1:
				table := normalizeTableName(parts[0])
				if table == "" {
					writeBadRequest(w, "Invalid table name")
					return
				}
				t.handleTableCollection(w, r, actor, table)
				return
			case 2:
				table := normalizeTableName(parts[0])
				sysID := strings.TrimSpace(parts[1])
				if table == "" || sysID == "" {
					writeBadRequest(w, "Invalid table name or sys_id")
					return
				}
				t.handleTableRecord(w, r, actor, table, sysID)
				return
			default:
				writeNotFoundURI(w, path)
				return
			}
		}

		// Stats API: /api/now/stats/{tableName}
		if strings.HasPrefix(path, "/api/now/stats/") {
			rest := strings.TrimPrefix(path, "/api/now/stats/")
			if strings.Contains(rest, "/") {
				writeNotFoundURI(w, path)
				return
			}
			table := normalizeTableName(rest)
			if table == "" {
				writeBadRequest(w, "Invalid table name")
				return
			}
			t.handleStats(w, r, table)
			return
		}

		writeNotFoundURI(w, path)
		return
	}

	writeNotFoundURI(w, path)
}

func (t *Twin) loadMetaLocked(ctx context.Context) (twinMeta, error) {
	var meta twinMeta
	err := t.db.Get(ctx, kindMeta, "state", &meta)
	if err == nil {
		if meta.Counters == nil {
			meta.Counters = make(map[string]int)
		}
		return meta, nil
	}
	if errors.Is(err, store.ErrNotFound) {
		return twinMeta{Counters: make(map[string]int)}, nil
	}
	return twinMeta{}, err
}

func (t *Twin) saveMetaLocked(ctx context.Context, meta twinMeta) error {
	if meta.Counters == nil {
		meta.Counters = make(map[string]int)
	}
	return t.db.Put(ctx, kindMeta, "state", meta)
}

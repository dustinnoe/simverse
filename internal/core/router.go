package core

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
)

const maxAuditBodyBytes = 16 * 1024

// Router multiplexes HTTP/HTTPS traffic across registered SaaS twins, Device HTTP
// management interfaces, and the optional admin.<TLD> control plane.
type Router struct {
	registry *Registry
	faults   *FaultEngine
	store    *store.Store
	admin    http.Handler
	logger   *slog.Logger
}

// NewRouter creates a Host/SNI multiplexing HTTP handler.
func NewRouter(registry *Registry, faults *FaultEngine, st *store.Store, admin http.Handler, logger *slog.Logger) *Router {
	if logger == nil {
		logger = slog.Default()
	}
	return &Router{
		registry: registry,
		faults:   faults,
		store:    st,
		admin:    admin,
		logger:   logger,
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Flush() {
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// ServeHTTP resolves the destination twin via Host header / TLS SNI, runs fault
// injection and audit logging, and dispatches to the target twin handler.
func (rt *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := normalizeHost(r.Host)
	if host == "" && r.TLS != nil {
		host = normalizeHost(r.TLS.ServerName)
	}

	// Route admin.<TLD> or /_admin paths directly to control plane without twin audit noise.
	if rt.admin != nil && (host == "admin."+rt.registry.TLD() || strings.HasPrefix(r.URL.Path, "/_admin")) {
		rt.admin.ServeHTTP(w, r)
		return
	}

	// Dispatch SaaS twin by Host/SNI.
	if twin, ok := rt.registry.LookupSaaSByHost(host); ok {
		rt.dispatchHTTP(twin.Name(), twin.Handler(), w, r)
		return
	}

	// Dispatch Device twin management HTTP/HTTPS by hostname or IP.
	if dev, ok := rt.registry.LookupDeviceByHost(host); ok {
		rt.dispatchHTTP(dev.ID(), http.HandlerFunc(dev.HandleHTTP), w, r)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":   "no simverse twin registered for host",
		"host":    host,
		"tld":     rt.registry.TLD(),
		"message": "check GET /_admin/twins for active SaaS and network device hostnames",
	})
}

func (rt *Router) dispatchHTTP(twinName string, handler http.Handler, w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	bodySnapshot := snapshotRequestBody(r)
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}

	var faultApplied string
	if rt.faults != nil {
		handled, desc := rt.faults.ApplyHTTP(r.Context(), twinName, rec, r)
		faultApplied = desc
		if handled {
			rt.recordAudit(twinName, r, bodySnapshot, rec.status, time.Since(start), faultApplied)
			return
		}
	}

	handler.ServeHTTP(rec, r)
	rt.recordAudit(twinName, r, bodySnapshot, rec.status, time.Since(start), faultApplied)
}

func (rt *Router) recordAudit(twin string, r *http.Request, body string, status int, dur time.Duration, fault string) {
	if rt.store == nil {
		return
	}
	proto := "http"
	if r.TLS != nil {
		proto = "https"
	}
	hdrs := make(map[string]string, len(r.Header))
	for k, vals := range r.Header {
		if strings.EqualFold(k, "Authorization") {
			hdrs[k] = redactAuthHeader(strings.Join(vals, ", "))
			continue
		}
		hdrs[k] = strings.Join(vals, ", ")
	}
	entry := store.AuditEntry{
		Protocol:       proto,
		Twin:           twin,
		Method:         r.Method,
		Host:           r.Host,
		Path:           r.URL.Path,
		Query:          r.URL.RawQuery,
		RemoteAddr:     r.RemoteAddr,
		RequestHeaders: hdrs,
		RequestBody:    body,
		StatusCode:     status,
		DurationMs:     dur.Milliseconds(),
		FaultApplied:   fault,
	}
	if err := rt.store.RecordAudit(r.Context(), entry); err != nil {
		rt.logger.Warn("failed to record audit entry", "twin", twin, "err", err)
	}
}

func snapshotRequestBody(r *http.Request) string {
	if r.Body == nil {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxAuditBodyBytes+1))
	if err != nil {
		return ""
	}
	// Restore full stream for downstream twin handler.
	if len(raw) <= maxAuditBodyBytes {
		r.Body = io.NopCloser(bytes.NewReader(raw))
		return string(raw)
	}
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(raw), r.Body))
	return string(raw[:maxAuditBodyBytes]) + "...[truncated]"
}

func redactAuthHeader(v string) string {
	parts := strings.SplitN(strings.TrimSpace(v), " ", 2)
	if len(parts) == 2 && len(parts[1]) > 6 {
		return parts[0] + " " + parts[1][:4] + "…"
	}
	return "[present]"
}

package core

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/version"
)

// Seeder applies a YAML/JSON scenario payload to all active twins.
type Seeder interface {
	SeedBytes(ctx context.Context, raw []byte) (map[string]any, error)
}

// WGConfigProvider supplies the WireGuard client profile for GET /_admin/wg-client.conf.
type WGConfigProvider interface {
	ClientConfig() string
	Enabled() bool
}

// AdminHandler implements the Simverse /_admin control plane API.
type AdminHandler struct {
	registry *Registry
	store    *store.Store
	faults   *FaultEngine
	ca       *CA
	seeder   Seeder
	wg       WGConfigProvider
	mux      *http.ServeMux
}

// NewAdminHandler creates the /_admin HTTP handler.
func NewAdminHandler(registry *Registry, st *store.Store, faults *FaultEngine, ca *CA, seeder Seeder, wg WGConfigProvider) *AdminHandler {
	a := &AdminHandler{
		registry: registry,
		store:    st,
		faults:   faults,
		ca:       ca,
		seeder:   seeder,
		wg:       wg,
		mux:      http.NewServeMux(),
	}

	a.mux.HandleFunc("/_admin/health", a.handleHealth)
	a.mux.HandleFunc("/_admin/twins", a.handleTwins)
	a.mux.HandleFunc("/_admin/reset", a.handleReset)
	a.mux.HandleFunc("/_admin/seed", a.handleSeed)
	a.mux.HandleFunc("/_admin/faults", a.handleFaults)
	a.mux.HandleFunc("/_admin/snapshot", a.handleSnapshot)
	a.mux.HandleFunc("/_admin/rollback", a.handleRollback)
	a.mux.HandleFunc("/_admin/audit", a.handleAudit)
	a.mux.HandleFunc("/_admin/ca.pem", a.handleCAPEM)
	a.mux.HandleFunc("/_admin/wg-client.conf", a.handleWGClientConf)
	return a
}

// SetSeeder wires the scenario seeder after construction if needed.
func (a *AdminHandler) SetSeeder(s Seeder) {
	a.seeder = s
}

// SetWGProvider wires the WireGuard provider after construction if needed.
func (a *AdminHandler) SetWGProvider(wg WGConfigProvider) {
	a.wg = wg
}

func (a *AdminHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mux.ServeHTTP(w, r)
}

func (a *AdminHandler) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	saas, devs := a.registry.Summaries()
	wgEnabled := a.wg != nil && a.wg.Enabled()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "ok",
		"version":           version.Version,
		"tld":               a.registry.TLD(),
		"dialect":           a.store.Dialect(),
		"saas_twin_count":   len(saas),
		"device_twin_count": len(devs),
		"wireguard_enabled": wgEnabled,
	})
}

func (a *AdminHandler) handleTwins(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	saas, devs := a.registry.Summaries()
	writeJSON(w, http.StatusOK, map[string]any{
		"tld":     a.registry.TLD(),
		"saas":    saas,
		"devices": devs,
	})
}

func (a *AdminHandler) handleReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "use POST /_admin/reset")
		return
	}
	if err := a.registry.ResetAll(r.Context()); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if a.faults != nil {
		a.faults.Clear()
	}
	if r.URL.Query().Get("clear_audit") == "true" && a.store != nil {
		_ = a.store.ClearAudit(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "reset",
	})
}

func (a *AdminHandler) handleSeed(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "use POST /_admin/seed")
		return
	}
	if a.seeder == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "scenario seeder not configured")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	summary, err := a.seeder.SeedBytes(r.Context(), raw)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "seeded",
		"summary": summary,
	})
}

func (a *AdminHandler) handleFaults(w http.ResponseWriter, r *http.Request) {
	if a.faults == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "fault engine not enabled")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"faults": a.faults.List(),
		})
	case http.MethodPost:
		var rule FaultRule
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid fault JSON: "+err.Error())
			return
		}
		if err := a.faults.Set(rule); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "applied",
			"rule":   rule,
			"faults": a.faults.List(),
		})
	case http.MethodDelete:
		twin := r.URL.Query().Get("twin")
		prefix := r.URL.Query().Get("path_prefix")
		removed := a.faults.Delete(twin, prefix)
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "cleared",
			"removed": removed,
			"faults":  a.faults.List(),
		})
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (a *AdminHandler) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	if a.store == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "store not configured")
		return
	}
	switch r.Method {
	case http.MethodGet:
		snaps, err := a.store.ListSnapshots(r.Context())
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"snapshots": snaps})
	case http.MethodPost:
		var req struct {
			Name string `json:"name"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if strings.TrimSpace(req.Name) == "" {
			req.Name = r.URL.Query().Get("name")
		}
		if strings.TrimSpace(req.Name) == "" {
			req.Name = "default"
		}
		meta, err := a.store.SaveSnapshot(r.Context(), req.Name)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":   "saved",
			"snapshot": meta,
		})
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (a *AdminHandler) handleRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "use POST /_admin/rollback")
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if strings.TrimSpace(req.Name) == "" {
		req.Name = r.URL.Query().Get("name")
	}
	if strings.TrimSpace(req.Name) == "" {
		req.Name = "default"
	}
	meta, err := a.store.RestoreSnapshot(r.Context(), req.Name)
	if errors.Is(err, store.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "snapshot not found: "+req.Name)
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "rolled_back",
		"snapshot": meta,
	})
}

func (a *AdminHandler) handleAudit(w http.ResponseWriter, r *http.Request) {
	if a.store == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "store not configured")
		return
	}
	switch r.Method {
	case http.MethodGet:
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		filter := store.AuditFilter{
			Twin:     r.URL.Query().Get("twin"),
			Method:   r.URL.Query().Get("method"),
			Protocol: r.URL.Query().Get("protocol"),
			PathLike: r.URL.Query().Get("path"),
			Limit:    limit,
		}
		entries, err := a.store.ListAudit(r.Context(), filter)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"count":   len(entries),
			"entries": entries,
		})
	case http.MethodDelete:
		if err := a.store.ClearAudit(r.Context()); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "cleared"})
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (a *AdminHandler) handleCAPEM(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if a.ca == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "CA not initialized")
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="simverse-ca.pem"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(a.ca.RootCertPEM())
}

func (a *AdminHandler) handleWGClientConf(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if a.wg == nil || !a.wg.Enabled() {
		writeJSONError(w, http.StatusServiceUnavailable, "embedded WireGuard is disabled")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="simverse-wg.conf"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(a.wg.ClientConfig()))
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{
		"error":  http.StatusText(status),
		"detail": message,
	})
}

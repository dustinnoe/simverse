package core

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/version"
)

// Seeder applies a YAML/JSON scenario payload to all active twins.
type Seeder interface {
	SeedBytes(ctx context.Context, raw []byte) (map[string]any, error)
}

// UnloadDeviceResult summarizes resources cleaned up when unloading a DeviceTwin.
type UnloadDeviceResult struct {
	ID            string `json:"id"`
	Vendor        string `json:"vendor"`
	IP            string `json:"ip"`
	Hostname      string `json:"hostname"`
	FaultsRemoved int    `json:"faults_removed"`
	StatePurged   bool   `json:"state_purged"`
	AuditPurged   bool   `json:"audit_purged"`
}

// UnloadSaaSResult summarizes resources cleaned up when unloading a SaaSTwin.
type UnloadSaaSResult struct {
	Name          string   `json:"name"`
	Hostnames     []string `json:"hostnames"`
	FaultsRemoved int      `json:"faults_removed"`
	StatePurged   bool     `json:"state_purged"`
	AuditPurged   bool     `json:"audit_purged"`
}

// TwinManager orchestrates dynamic runtime loading and unloading of Device and SaaS twins.
type TwinManager interface {
	LoadDeviceBytes(ctx context.Context, raw []byte, overrideID string, replace bool) (DeviceSummary, error)
	UnloadDevice(ctx context.Context, id string, purgeAudit bool) (UnloadDeviceResult, error)
	UnloadDevices(ctx context.Context, ids []string, vendor string, all bool, purgeAudit bool) ([]UnloadDeviceResult, error)
	LoadSaaSBytes(ctx context.Context, raw []byte, replace bool) (SaaSSummary, error)
	UnloadSaaS(ctx context.Context, name string, purgeAudit bool) (UnloadSaaSResult, error)
}

// WGConfigProvider supplies the WireGuard client profile for GET /_admin/wg-client.conf.
type WGConfigProvider interface {
	ClientConfig() string
	Enabled() bool
}

// TUNStatusProvider reports direct local TUN adapter state for GET /_admin/health.
type TUNStatusProvider interface {
	Enabled() bool
	InterfaceName() string
}

// AdminHandler implements the Simverse /_admin control plane API.
type AdminHandler struct {
	registry *Registry
	store    *store.Store
	faults    *FaultEngine
	topology  *TopologyEngine
	telemetry *TelemetryBus
	ca        *CA
	seeder   Seeder
	twins    TwinManager
	wg       WGConfigProvider
	tun      TUNStatusProvider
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
	if tm, ok := seeder.(TwinManager); ok {
		a.twins = tm
	}

	a.mux.HandleFunc("/_admin/health", a.handleHealth)
	a.mux.HandleFunc("/_admin/twins", a.handleTwins)
	a.mux.HandleFunc("/_admin/twins/devices", a.handleTwinDevices)
	a.mux.HandleFunc("/_admin/twins/devices/{id}", a.handleTwinDeviceByID)
	a.mux.HandleFunc("/_admin/twins/saas", a.handleTwinSaaS)
	a.mux.HandleFunc("/_admin/twins/saas/{name}", a.handleTwinSaaSByName)
	a.mux.HandleFunc("/_admin/reset", a.handleReset)
	a.mux.HandleFunc("/_admin/seed", a.handleSeed)
	a.mux.HandleFunc("/_admin/faults", a.handleFaults)
	a.mux.HandleFunc("/_admin/network", a.handleNetwork)
	a.mux.HandleFunc("/_admin/network/latency", a.handleNetworkLatency)
	a.mux.HandleFunc("/_admin/network/links/{id}", a.handleNetworkLink)
	a.mux.HandleFunc("/_admin/network/trace", a.handleNetworkTrace)
	a.mux.HandleFunc("/_admin/snapshot", a.handleSnapshot)
	a.mux.HandleFunc("/_admin/rollback", a.handleRollback)
	a.mux.HandleFunc("/_admin/audit", a.handleAudit)
	a.mux.HandleFunc("/_admin/events", a.handleEvents)
	a.mux.HandleFunc("/_admin/ca.pem", a.handleCAPEM)
	a.mux.HandleFunc("/_admin/wg-client.conf", a.handleWGClientConf)
	return a
}

// SetSeeder wires the scenario seeder after construction if needed.
func (a *AdminHandler) SetSeeder(s Seeder) {
	a.seeder = s
	if tm, ok := s.(TwinManager); ok {
		a.twins = tm
	}
}

// SetTwinManager wires the dynamic twin lifecycle manager explicitly if separate from Seeder.
func (a *AdminHandler) SetTwinManager(tm TwinManager) {
	a.twins = tm
}

// SetWGProvider wires the WireGuard provider after construction if needed.
func (a *AdminHandler) SetWGProvider(wg WGConfigProvider) {
	a.wg = wg
}

// SetTUNProvider wires the direct local TUN status provider after construction.
func (a *AdminHandler) SetTUNProvider(tp TUNStatusProvider) {
	a.tun = tp
}

// SetTopology wires the virtual network TopologyEngine for /_admin/network* endpoints.
func (a *AdminHandler) SetTopology(t *TopologyEngine) {
	a.topology = t
}

// SetTelemetryBus wires the shared TelemetryBus for /_admin/events endpoints.
func (a *AdminHandler) SetTelemetryBus(bus *TelemetryBus) {
	a.telemetry = bus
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
	tunEnabled := a.tun != nil && a.tun.Enabled()
	resp := map[string]any{
		"status":            "ok",
		"version":           version.Version,
		"tld":               a.registry.TLD(),
		"dialect":           a.store.Dialect(),
		"saas_twin_count":   len(saas),
		"device_twin_count": len(devs),
		"wireguard_enabled": wgEnabled,
		"tun_enabled":       tunEnabled,
		"topology_active":   a.topology != nil && a.topology.Active(),
	}
	if tunEnabled {
		resp["tun_interface"] = a.tun.InterfaceName()
	}
	writeJSON(w, http.StatusOK, resp)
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

func (a *AdminHandler) handleTwinDevices(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		_, devs := a.registry.Summaries()
		writeJSON(w, http.StatusOK, map[string]any{
			"count":   len(devs),
			"devices": devs,
		})

	case http.MethodPost:
		if a.twins == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "dynamic twin manager not configured")
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "failed to read request body")
			return
		}
		replace := strings.EqualFold(r.URL.Query().Get("replace"), "true")
		summary, err := a.twins.LoadDeviceBytes(r.Context(), raw, "", replace)
		if err != nil {
			writeTwinManagerError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"status": "loaded",
			"device": summary,
		})

	case http.MethodDelete:
		if a.twins == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "dynamic twin manager not configured")
			return
		}
		var req struct {
			IDs []string `json:"ids"`
		}
		if r.Body != nil {
			raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			if err != nil {
				writeJSONError(w, http.StatusBadRequest, "failed to read request body")
				return
			}
			if len(strings.TrimSpace(string(raw))) > 0 {
				if err := json.Unmarshal(raw, &req); err != nil {
					writeJSONError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
					return
				}
			}
		}
		vendor := strings.TrimSpace(r.URL.Query().Get("vendor"))
		all := strings.EqualFold(r.URL.Query().Get("all"), "true")
		purgeAudit := strings.EqualFold(r.URL.Query().Get("purge_audit"), "true")
		if len(req.IDs) == 0 && vendor == "" && !all {
			writeJSONError(w, http.StatusBadRequest, "specify ids in request body, ?vendor=..., or ?all=true to unload devices")
			return
		}
		results, err := a.twins.UnloadDevices(r.Context(), req.IDs, vendor, all, purgeAudit)
		if err != nil {
			writeTwinManagerError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "unloaded",
			"count":   len(results),
			"devices": results,
		})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (a *AdminHandler) handleTwinDeviceByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "device id must not be empty")
		return
	}

	switch r.Method {
	case http.MethodGet:
		summary, ok := a.registry.DeviceSummaryByID(id)
		if !ok {
			writeJSONError(w, http.StatusNotFound, "device twin not found: "+id)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"device": summary,
		})

	case http.MethodPut:
		if a.twins == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "dynamic twin manager not configured")
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "failed to read request body")
			return
		}
		summary, err := a.twins.LoadDeviceBytes(r.Context(), raw, id, true)
		if err != nil {
			writeTwinManagerError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "loaded",
			"device": summary,
		})

	case http.MethodDelete:
		if a.twins == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "dynamic twin manager not configured")
			return
		}
		purgeAudit := strings.EqualFold(r.URL.Query().Get("purge_audit"), "true")
		res, err := a.twins.UnloadDevice(r.Context(), id, purgeAudit)
		if err != nil {
			writeTwinManagerError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "unloaded",
			"device": res,
		})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (a *AdminHandler) handleTwinSaaS(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		saas, _ := a.registry.Summaries()
		writeJSON(w, http.StatusOK, map[string]any{
			"count": len(saas),
			"saas":  saas,
		})

	case http.MethodPost:
		if a.twins == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "dynamic twin manager not configured")
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "failed to read request body")
			return
		}
		replace := strings.EqualFold(r.URL.Query().Get("replace"), "true")
		summary, err := a.twins.LoadSaaSBytes(r.Context(), raw, replace)
		if err != nil {
			writeTwinManagerError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"status": "loaded",
			"saas":   summary,
		})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (a *AdminHandler) handleTwinSaaSByName(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		writeJSONError(w, http.StatusBadRequest, "saas twin name must not be empty")
		return
	}

	switch r.Method {
	case http.MethodGet:
		twin, ok := a.registry.LookupSaaSByName(name)
		if !ok {
			writeJSONError(w, http.StatusNotFound, "saas twin not found: "+name)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"saas": SaaSSummary{
				Name:      twin.Name(),
				Hostnames: twin.Hostnames(),
			},
		})

	case http.MethodDelete:
		if a.twins == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "dynamic twin manager not configured")
			return
		}
		purgeAudit := strings.EqualFold(r.URL.Query().Get("purge_audit"), "true")
		res, err := a.twins.UnloadSaaS(r.Context(), name, purgeAudit)
		if err != nil {
			writeTwinManagerError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "unloaded",
			"saas":   res,
		})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func writeTwinManagerError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrConflict):
		writeJSONError(w, http.StatusConflict, err.Error())
	case errors.Is(err, ErrNotFound):
		writeJSONError(w, http.StatusNotFound, err.Error())
	default:
		writeJSONError(w, http.StatusBadRequest, err.Error())
	}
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
	if a.topology != nil {
		_ = a.topology.ResetOverrides()
	}
	if r.URL.Query().Get("clear_audit") == "true" && a.store != nil {
		_ = a.store.ClearAudit(r.Context())
	}
	if r.URL.Query().Get("clear_events") == "true" && a.telemetry != nil {
		a.telemetry.Clear()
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

func (a *AdminHandler) handleNetwork(w http.ResponseWriter, r *http.Request) {
	if a.topology == nil {
		writeJSON(w, http.StatusOK, TopologySummary{Active: false})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, a.topology.Summary())
	case http.MethodDelete:
		a.topology.Clear()
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "cleared",
			"network": a.topology.Summary(),
		})
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (a *AdminHandler) handleNetworkLatency(w http.ResponseWriter, r *http.Request) {
	if a.topology == nil || !a.topology.Active() {
		writeJSONError(w, http.StatusNotFound, "no active network topology")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"latency": a.topology.Summary().Latency,
		})
	case http.MethodPost, http.MethodPatch, http.MethodPut:
		var upd LatencyUpdate
		if err := json.NewDecoder(r.Body).Decode(&upd); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid latency JSON: "+err.Error())
			return
		}
		summary, err := a.topology.SetLatency(upd)
		if err != nil {
			writeTwinManagerError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "updated",
			"latency": summary,
		})
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (a *AdminHandler) handleNetworkLink(w http.ResponseWriter, r *http.Request) {
	if a.topology == nil || !a.topology.Active() {
		writeJSONError(w, http.StatusNotFound, "no active network topology")
		return
	}
	linkID := strings.TrimSpace(r.PathValue("id"))
	if linkID == "" {
		writeJSONError(w, http.StatusBadRequest, "link id must not be empty")
		return
	}
	switch r.Method {
	case http.MethodPost, http.MethodPatch, http.MethodPut:
		var upd LinkUpdate
		if err := json.NewDecoder(r.Body).Decode(&upd); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid link update JSON: "+err.Error())
			return
		}
		link, err := a.topology.UpdateLink(linkID, upd)
		if err != nil {
			writeTwinManagerError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "updated",
			"link":   link,
		})
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (a *AdminHandler) handleNetworkTrace(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "use GET /_admin/network/trace?dst=<ip>")
		return
	}
	if a.topology == nil || !a.topology.Active() {
		writeJSONError(w, http.StatusNotFound, "no active network topology")
		return
	}
	dstRaw := strings.TrimSpace(r.URL.Query().Get("dst"))
	if dstRaw == "" {
		writeJSONError(w, http.StatusBadRequest, "dst query parameter is required (IP or hostname)")
		return
	}
	dstIP, ok := a.resolveTraceAddr(dstRaw)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "could not resolve destination: "+dstRaw)
		return
	}
	var srcIP netip.Addr
	if srcRaw := strings.TrimSpace(r.URL.Query().Get("src")); srcRaw != "" {
		var okSrc bool
		srcIP, okSrc = a.resolveTraceAddr(srcRaw)
		if !okSrc {
			writeJSONError(w, http.StatusBadRequest, "could not resolve source: "+srcRaw)
			return
		}
	}
	writeJSON(w, http.StatusOK, a.topology.Trace(srcIP, dstIP))
}

func (a *AdminHandler) resolveTraceAddr(raw string) (netip.Addr, bool) {
	if ip, err := netip.ParseAddr(raw); err == nil {
		return ip.Unmap(), true
	}
	if a.registry != nil {
		if dev, ok := a.registry.LookupDeviceByHost(raw); ok && dev.IP().IsValid() {
			return dev.IP().Unmap(), true
		}
		if dev, ok := a.registry.LookupDeviceByID(raw); ok && dev.IP().IsValid() {
			return dev.IP().Unmap(), true
		}
	}
	return netip.Addr{}, false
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
	if a.registry != nil {
		a.registry.NotifyDevicesChanged()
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

func (a *AdminHandler) handleEvents(w http.ResponseWriter, r *http.Request) {
	bus := a.telemetry
	if bus == nil && a.registry != nil {
		bus = a.registry.TelemetryBus()
	}
	if bus == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "telemetry bus not configured")
		return
	}
	switch r.Method {
	case http.MethodGet:
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		events := bus.Query(TelemetryFilter{
			Source:   r.URL.Query().Get("source"),
			Category: r.URL.Query().Get("category"),
			Severity: r.URL.Query().Get("severity"),
			Limit:    limit,
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"count":  len(events),
			"events": events,
		})
	case http.MethodPost:
		var ev TelemetryEvent
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid event JSON: "+err.Error())
			return
		}
		published := bus.Publish(ev)
		writeJSON(w, http.StatusCreated, map[string]any{
			"status": "published",
			"event":  published,
		})
	case http.MethodDelete:
		bus.Clear()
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

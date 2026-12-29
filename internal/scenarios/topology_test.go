package scenarios

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
)

func TestEnterpriseNetworkScenario_LoadTraceAdminAndReset(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite://:memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	reg := core.NewRegistry("simverse")
	faults := core.NewFaultEngine()
	topo := core.NewTopologyEngine()
	loader := NewLoader(reg, st, faults)
	loader.SetTopology(topo)

	cidr := netip.MustParsePrefix("10.10.0.0/16")
	loader.SetDeviceCIDR(cidr)
	srvIP, cliIP := core.DeriveTunnelIPs(cidr)
	loader.SetReservedIPs(srvIP, cliIP)

	scenarioPath := filepath.Join("..", "..", "examples", "scenarios", "enterprise-network.yaml")
	summary, err := loader.LoadFile(ctx, scenarioPath)
	if err != nil {
		t.Fatalf("load enterprise-network.yaml: %v", err)
	}
	if summary["scenario"] != "enterprise-network" {
		t.Fatalf("scenario name = %v, want enterprise-network", summary["scenario"])
	}
	if !topo.Active() {
		t.Fatalf("expected topology engine to be active")
	}

	topoSum := topo.Summary()
	if len(topoSum.Subnets) != 5 {
		t.Fatalf("subnets = %d, want 5", len(topoSum.Subnets))
	}
	if len(topoSum.Links) != 7 {
		t.Fatalf("links = %d, want 7", len(topoSum.Links))
	}
	if topoSum.Ingress == nil || topoSum.Ingress.Device != "fw-edge01" || topoSum.Ingress.IP != "10.10.254.1" {
		t.Fatalf("unexpected ingress: %+v", topoSum.Ingress)
	}

	// Verify multi-hop traces through /_admin/network* endpoints.
	admin := core.NewAdminHandler(reg, st, faults, nil, loader, nil)
	admin.SetTopology(topo)

	// 1. GET /_admin/health reports topology_active=true
	rec := httptest.NewRecorder()
	admin.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_admin/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /_admin/health status = %d", rec.Code)
	}
	var health map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if health["topology_active"] != true {
		t.Fatalf("expected topology_active=true, got %v", health["topology_active"])
	}

	// 2. GET /_admin/network/trace?dst=10.10.40.20 (5 hops to db01)
	rec = httptest.NewRecorder()
	admin.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_admin/network/trace?dst=10.10.40.20", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET trace status = %d: %s", rec.Code, rec.Body.String())
	}
	var dbTrace core.TraceResult
	if err := json.Unmarshal(rec.Body.Bytes(), &dbTrace); err != nil {
		t.Fatalf("decode trace: %v", err)
	}
	if !dbTrace.Reachable || len(dbTrace.Hops) != 5 {
		t.Fatalf("unexpected db01 trace: reachable=%v hops=%+v", dbTrace.Reachable, dbTrace.Hops)
	}
	if dbTrace.Hops[4].Switch != "sw-db01" || dbTrace.Hops[4].SubnetID != "prod-db" {
		t.Fatalf("expected final hop via sw-db01 on prod-db, got %+v", dbTrace.Hops[4])
	}

	// 3. POST /_admin/network/latency disables latency -> trace RTT becomes 0ms while keeping 5 hops
	rec = httptest.NewRecorder()
	admin.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/_admin/network/latency", bytes.NewBufferString(`{"enabled":false}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST latency status = %d: %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	admin.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_admin/network/trace?dst=ws-branch01", nil))
	var branchTrace core.TraceResult
	if err := json.Unmarshal(rec.Body.Bytes(), &branchTrace); err != nil {
		t.Fatalf("decode branch trace: %v", err)
	}
	if !branchTrace.Reachable || len(branchTrace.Hops) != 5 {
		t.Fatalf("unexpected branch trace: %+v", branchTrace)
	}
	if branchTrace.Hops[4].EstimatedRTT != 0 {
		t.Fatalf("expected 0ms RTT when latency disabled, got %v", branchTrace.Hops[4].EstimatedRTT)
	}

	// 4. PATCH /_admin/network/links/core-to-wan down -> failover to 6 hops via rtr-hq01
	rec = httptest.NewRecorder()
	admin.ServeHTTP(rec, httptest.NewRequest(http.MethodPatch, "/_admin/network/links/core-to-wan", bytes.NewBufferString(`{"up":false}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH link status = %d: %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	admin.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_admin/network/trace?dst=10.10.50.20", nil))
	var failoverTrace core.TraceResult
	if err := json.Unmarshal(rec.Body.Bytes(), &failoverTrace); err != nil {
		t.Fatalf("decode failover trace: %v", err)
	}
	if !failoverTrace.Reachable || len(failoverTrace.Hops) != 6 || failoverTrace.Hops[2].Device != "rtr-hq01" {
		t.Fatalf("expected 6-hop failover via rtr-hq01, got %+v", failoverTrace)
	}

	// 5. POST /_admin/reset restores baseline link + latency overrides
	rec = httptest.NewRecorder()
	admin.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/_admin/reset", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /_admin/reset status = %d", rec.Code)
	}
	restored := topo.Trace(netip.Addr{}, netip.MustParseAddr("10.10.50.20"))
	if !restored.Reachable || len(restored.Hops) != 5 || !restored.LatencyEnabled {
		t.Fatalf("expected baseline 5-hop latency-enabled path after reset, got %+v", restored)
	}

	// 6. Verify rtr-core01 received auto-populated topology interfaces from the loader
	coreIfaces := topo.DeviceInterfaces("rtr-core01")
	if len(coreIfaces) != 4 {
		t.Fatalf("rtr-core01 topology interfaces = %d, want 4", len(coreIfaces))
	}

	// 7. Loading a flat scenario with reset_first clears the topology back to flat mode
	flatYAML := []byte("name: flat\nreset_first: true\nprune_devices: true\ndevices:\n  - id: fw01\n    vendor: paloalto\n    ip: 10.10.0.1\n")
	if _, err := loader.SeedBytes(ctx, flatYAML); err != nil {
		t.Fatalf("seed flat scenario: %v", err)
	}
	if topo.Active() {
		t.Fatalf("expected flat scenario with reset_first to clear routed topology")
	}
}

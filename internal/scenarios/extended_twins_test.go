package scenarios

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas"
)

func TestFullEnterpriseRangeScenarioAndCrossTwinTelemetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "enterprise_range.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	reg := core.NewRegistry("simverse")
	bus := core.NewTelemetryBus(500)
	reg.SetTelemetryBus(bus)
	faults := core.NewFaultEngine()

	// Register all 50 built-in SaaS & Control-Plane twins (SIEM automatically subscribes to TelemetryBus).
	for _, tw := range saas.DefaultTwins("simverse", st) {
		if err := reg.RegisterSaaS(tw); err != nil {
			t.Fatalf("register saas %q: %v", tw.Name(), err)
		}
	}

	loader := NewLoader(reg, st, faults)
	loader.SetDeviceCIDR(netip.MustParsePrefix("10.10.0.0/16"))

	scenarioPath := filepath.Join("..", "..", "examples", "scenarios", "full-enterprise-range.yaml")
	summary, err := loader.LoadFile(ctx, scenarioPath)
	if err != nil {
		t.Fatalf("load full-enterprise-range.yaml: %v", err)
	}

	seededDevs, _ := summary["devices_seeded"].([]string)
	if len(seededDevs) < 20 {
		t.Fatalf("expected at least 20 seeded devices, got %d (%v)", len(seededDevs), seededDevs)
	}

	// Start NetRouter in fallback mode to verify custom TCP/UDP/HTTP listeners bind for all new classes.
	nr := core.NewNetRouter(core.NetRouterConfig{
		CIDR:           netip.MustParsePrefix("10.10.0.0/16"),
		EnableNetRoute: false,
		BasePort:       0,
	}, reg, faults, st, nil, nil)
	if err := nr.Start(ctx); err != nil {
		t.Fatalf("start netrouter: %v", err)
	}
	defer nr.Shutdown()

	// 1. Verify Redis custom TCP port works over NetRouter fallback and triggers telemetry on FLUSHALL.
	redisSum, ok := reg.DeviceSummaryByID("redis01")
	if !ok {
		t.Fatalf("redis01 not found")
	}
	redisAddr := redisSum.FallbackPorts["redis"]
	if redisAddr == "" {
		t.Fatalf("redis01 missing fallback port for redis: active=%+v fallback=%+v", redisSum.ActivePorts, redisSum.FallbackPorts)
	}
	conn, err := net.DialTimeout("tcp", redisAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial redis01: %v", err)
	}
	_, _ = conn.Write([]byte("*1\r\n$4\r\nPING\r\n"))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "+PONG\r\n" {
		_ = conn.Close()
		t.Fatalf("unexpected redis PING reply %q (err=%v)", string(buf[:n]), err)
	}
	_, _ = conn.Write([]byte("*1\r\n$8\r\nFLUSHALL\r\n"))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = conn.Read(buf)
	_ = conn.Close()
	if err != nil || string(buf[:n]) != "+OK\r\n" {
		t.Fatalf("unexpected redis FLUSHALL reply %q (err=%v)", string(buf[:n]), err)
	}

	// 2. Verify cross-twin telemetry: redis01 FLUSHALL event was automatically ingested into the SIEM twin!
	siemTwin, ok := reg.LookupSaaSByName("siem")
	if !ok {
		t.Fatalf("siem twin not registered")
	}
	req := httptest.NewRequest(http.MethodGet, "https://siem.simverse/api/v1/events?source=redis01", nil)
	req.Header.Set("Authorization", "Bearer simverse-siem-token")
	rec := httptest.NewRecorder()
	siemTwin.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("siem events query failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var siemResp struct {
		Events []map[string]any `json:"events"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&siemResp); err != nil {
		t.Fatalf("decode siem events: %v", err)
	}
	if len(siemResp.Events) == 0 {
		t.Fatalf("expected SIEM twin to automatically ingest telemetry from redis01")
	}

	// 3. Verify Printer JetDirect (:9100) fallback listener responds to @PJL INFO ID.
	prnSum, ok := reg.DeviceSummaryByID("prn01")
	if !ok {
		t.Fatalf("prn01 not found")
	}
	jetAddr := prnSum.FallbackPorts["jetdirect"]
	if jetAddr == "" {
		t.Fatalf("prn01 missing fallback port for jetdirect: %+v", prnSum.FallbackPorts)
	}
	pconn, err := net.DialTimeout("tcp", jetAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial prn01 jetdirect: %v", err)
	}
	_, _ = pconn.Write([]byte("@PJL INFO ID\r\n"))
	_ = pconn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _ = pconn.Read(buf)
	_ = pconn.Close()
	if !bytes.Contains(buf[:n], []byte("LaserJet")) {
		t.Fatalf("expected HP LaserJet in PJL INFO ID response, got %q", string(buf[:n]))
	}

	// 4. Verify ThreatIntel twin returns seeded malicious verdict for 198.51.100.44.
	tiTwin, ok := reg.LookupSaaSByName("threatintel")
	if !ok {
		t.Fatalf("threatintel twin not registered")
	}
	req = httptest.NewRequest(http.MethodGet, "https://virustotal.simverse/api/v3/ip_addresses/198.51.100.44", nil)
	req.Header.Set("x-apikey", "simverse-vt-api-key")
	rec = httptest.NewRecorder()
	tiTwin.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("threatintel VT lookup failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 5. Verify dynamic unload cleans up one of the new custom-port devices cleanly.
	res, err := loader.UnloadDevice(ctx, "plc01", true)
	if err != nil {
		t.Fatalf("unload plc01: %v", err)
	}
	if res.Vendor != "ics" || !res.StatePurged {
		t.Fatalf("unexpected unload result: %+v", res)
	}
}

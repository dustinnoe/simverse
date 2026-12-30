package core

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
)

type stubCustomPortDevice struct {
	id       string
	ip       netip.Addr
	hostname string
	bus      *TelemetryBus
}

func (s *stubCustomPortDevice) ID() string          { return s.id }
func (s *stubCustomPortDevice) Vendor() string      { return "stub_custom" }
func (s *stubCustomPortDevice) IP() netip.Addr      { return s.ip }
func (s *stubCustomPortDevice) Hostname() string    { return s.hostname }
func (s *stubCustomPortDevice) ServiceEnabled(string) bool { return false }
func (s *stubCustomPortDevice) HandleSSH(context.Context, net.Conn) error { return nil }
func (s *stubCustomPortDevice) HandleSNMP(context.Context, []byte) ([]byte, error) { return nil, nil }
func (s *stubCustomPortDevice) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("fallback-http"))
}
func (s *stubCustomPortDevice) Seed(context.Context, map[string]any) error { return nil }
func (s *stubCustomPortDevice) Reset(context.Context) error                { return nil }
func (s *stubCustomPortDevice) SetTelemetryBus(bus *TelemetryBus)          { s.bus = bus }

func (s *stubCustomPortDevice) CustomPorts() []CustomPort {
	return []CustomPort{
		{Name: "echo_tcp", Network: "tcp", Port: 5020},
		{Name: "echo_udp", Network: "udp", Port: 5021},
		{Name: "web_http", Network: "http", Port: 8080},
	}
}

func (s *stubCustomPortDevice) HandleCustomTCP(_ context.Context, port uint16, conn net.Conn) error {
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil && err != io.EOF {
		return err
	}
	_, _ = conn.Write(append([]byte("tcp:"), buf[:n]...))
	if s.bus != nil {
		s.bus.Publish(TelemetryEvent{
			Source:   s.id,
			Category: "iot",
			Severity: "info",
			Protocol: "echo_tcp",
			Message:  "tcp echo handled",
		})
	}
	return nil
}

func (s *stubCustomPortDevice) HandleCustomUDP(_ context.Context, _ uint16, _ net.Addr, pkt []byte) ([]byte, error) {
	return append([]byte("udp:"), pkt...), nil
}

func (s *stubCustomPortDevice) HandleCustomHTTP(port uint16, w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"device": s.id,
		"port":   port,
		"path":   r.URL.Path,
	})
}

func TestCustomPortsDispatchAndFallback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, "sqlite://:memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	reg := NewRegistry("simverse")
	bus := NewTelemetryBus(64)
	reg.SetTelemetryBus(bus)
	faults := NewFaultEngine()

	dev := &stubCustomPortDevice{
		id:       "custom01",
		ip:       netip.MustParseAddr("10.10.0.77"),
		hostname: "custom01.net.simverse",
	}
	if err := reg.RegisterDevice(dev); err != nil {
		t.Fatalf("register device: %v", err)
	}
	if dev.bus != bus {
		t.Fatalf("expected Registry to wire TelemetryBus into TelemetryAware device")
	}

	nr := NewNetRouter(NetRouterConfig{
		CIDR:           netip.MustParsePrefix("10.10.0.0/16"),
		EnableNetRoute: false,
		BasePort:       0,
	}, reg, faults, st, nil, nil)
	if err := nr.Start(ctx); err != nil {
		t.Fatalf("start netrouter: %v", err)
	}
	defer nr.Shutdown()

	sum, ok := reg.DeviceSummaryByID("custom01")
	if !ok {
		t.Fatalf("device summary missing")
	}
	if sum.ActivePorts["echo_tcp"] != 5020 || sum.ActivePorts["echo_udp"] != 5021 || sum.ActivePorts["web_http"] != 8080 {
		t.Fatalf("unexpected active ports: %+v", sum.ActivePorts)
	}

	// 1. Test custom TCP fallback listener
	tcpAddr := sum.FallbackPorts["echo_tcp"]
	if tcpAddr == "" {
		t.Fatalf("missing fallback port for echo_tcp: %+v", sum.FallbackPorts)
	}
	conn, err := net.DialTimeout("tcp", tcpAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial custom tcp: %v", err)
	}
	_, _ = conn.Write([]byte("ping"))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	reply := make([]byte, 32)
	n, err := conn.Read(reply)
	_ = conn.Close()
	if err != nil || string(reply[:n]) != "tcp:ping" {
		t.Fatalf("unexpected tcp reply %q (err=%v)", string(reply[:n]), err)
	}

	// 2. Test custom UDP fallback listener
	udpAddr := sum.FallbackPorts["echo_udp"]
	if udpAddr == "" {
		t.Fatalf("missing fallback port for echo_udp")
	}
	uconn, err := net.DialTimeout("udp", udpAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial custom udp: %v", err)
	}
	_, _ = uconn.Write([]byte("hello"))
	_ = uconn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = uconn.Read(reply)
	_ = uconn.Close()
	if err != nil || string(reply[:n]) != "udp:hello" {
		t.Fatalf("unexpected udp reply %q (err=%v)", string(reply[:n]), err)
	}

	// 3. Test custom HTTP fallback listener
	httpAddr := sum.FallbackPorts["web_http"]
	if httpAddr == "" {
		t.Fatalf("missing fallback port for web_http")
	}
	resp, err := http.Get("http://" + httpAddr + "/status")
	if err != nil {
		t.Fatalf("http get custom port: %v", err)
	}
	defer resp.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode custom http json: %v", err)
	}
	if body["device"] != "custom01" || body["path"] != "/status" {
		t.Fatalf("unexpected custom http body: %+v", body)
	}

	// 4. Verify telemetry event was published during TCP handling
	evts := bus.Query(TelemetryFilter{Source: "custom01", Category: "iot"})
	if len(evts) == 0 {
		t.Fatalf("expected telemetry event from custom01")
	}
}

func TestTelemetryBusAndAdminEventsEndpoint(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite://:memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	reg := NewRegistry("simverse")
	bus := NewTelemetryBus(5)
	reg.SetTelemetryBus(bus)

	var received []string
	unsub := bus.Subscribe(func(ev TelemetryEvent) {
		received = append(received, ev.Message)
	})
	defer unsub()

	admin := NewAdminHandler(reg, st, NewFaultEngine(), nil, nil, nil)
	admin.SetTelemetryBus(bus)

	// POST /_admin/events
	payload := `{"source":"plc01","category":"ics","severity":"warn","message":"coil 1 forced"}`
	req := httptest.NewRequest(http.MethodPost, "/_admin/events", bytes.NewBufferString(payload))
	rec := httptest.NewRecorder()
	admin.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	if len(received) != 1 || received[0] != "coil 1 forced" {
		t.Fatalf("expected subscriber to receive event, got %v", received)
	}

	// GET /_admin/events?source=plc01
	req = httptest.NewRequest(http.MethodGet, "/_admin/events?source=plc01&category=ics", nil)
	rec = httptest.NewRecorder()
	admin.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var out struct {
		Count  int              `json:"count"`
		Events []TelemetryEvent `json:"events"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
		t.Fatalf("decode events: %v", err)
	}
	if out.Count != 1 || out.Events[0].Source != "plc01" {
		t.Fatalf("unexpected events query: %+v", out)
	}

	// DELETE /_admin/events
	req = httptest.NewRequest(http.MethodDelete, "/_admin/events", nil)
	rec = httptest.NewRecorder()
	admin.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on delete, got %d", rec.Code)
	}
	if len(bus.Query(TelemetryFilter{})) != 0 {
		t.Fatalf("expected events cleared")
	}
}

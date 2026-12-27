package core

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// echoDevice is a stub DeviceTwin whose HandleSSH acts as a line-echo TCP server
// so tests can hold established connections open across dynamic load/unload events.
type echoDevice struct {
	id         string
	ip         netip.Addr
	host       string
	hookMu     sync.Mutex
	hook       func()
	connOpened chan struct{}
	connClosed chan struct{}
}

func newEchoDevice(id, ipStr, host string) *echoDevice {
	return &echoDevice{
		id:         id,
		ip:         netip.MustParseAddr(ipStr),
		host:       host,
		connOpened: make(chan struct{}, 8),
		connClosed: make(chan struct{}, 8),
	}
}

func (e *echoDevice) ID() string                                         { return e.id }
func (e *echoDevice) Vendor() string                                     { return "echo" }
func (e *echoDevice) IP() netip.Addr                                     { return e.ip }
func (e *echoDevice) Hostname() string                                   { return e.host }
func (e *echoDevice) HandleSNMP(context.Context, []byte) ([]byte, error) { return nil, nil }
func (e *echoDevice) HandleHTTP(w http.ResponseWriter, r *http.Request)  { w.WriteHeader(200) }
func (e *echoDevice) Seed(context.Context, map[string]any) error         { return nil }
func (e *echoDevice) Reset(context.Context) error                        { return nil }
func (e *echoDevice) SetServiceChangeHook(fn func()) {
	e.hookMu.Lock()
	e.hook = fn
	e.hookMu.Unlock()
}
func (e *echoDevice) hasHook() bool {
	e.hookMu.Lock()
	defer e.hookMu.Unlock()
	return e.hook != nil
}
func (e *echoDevice) ServiceEnabled(proto string) bool { return proto == "ssh" }

func (e *echoDevice) HandleSSH(ctx context.Context, conn net.Conn) error {
	e.connOpened <- struct{}{}
	defer func() { e.connClosed <- struct{}{} }()

	r := bufio.NewReader(conn)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil
		}
		if _, err := io.WriteString(conn, e.id+":"+line); err != nil {
			return nil
		}
	}
}

func TestWireGuardInPlaceAddRemoveAndActiveConnTeardown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewRegistry("simverse")
	devA := newEchoDevice("deva", "10.10.0.10", "deva.net.simverse")
	if err := reg.RegisterDevice(devA); err != nil {
		t.Fatalf("register devA: %v", err)
	}

	wgSrv, err := NewWireGuardServer(WGConfig{
		Enabled:            true,
		ListenPort:         0,
		AllowEphemeralPort: true,
		DeviceCIDR:         netip.MustParsePrefix("10.10.0.0/16"),
		DataDir:            t.TempDir(),
	}, reg, nil, nil, nil)
	if err != nil {
		t.Fatalf("new wg server: %v", err)
	}
	if err := wgSrv.Start(ctx); err != nil {
		t.Fatalf("start wg server: %v", err)
	}
	defer wgSrv.Shutdown()

	tnetBefore := wgSrv.Net()
	if !tnetBefore.HasAddr(netip.MustParseAddr("10.10.0.10")) {
		t.Fatalf("expected 10.10.0.10 assigned to gVisor NIC 1")
	}

	// Open a persistent connection to devA that must survive devB add & remove.
	connA, err := tnetBefore.DialContext(ctx, "tcp", "10.10.0.10:22")
	if err != nil {
		t.Fatalf("dial devA: %v", err)
	}
	defer connA.Close()
	assertEcho(t, connA, "ping1\n", "deva:ping1\n")

	// Dynamically add devB at 10.10.0.11 while WireGuard is running.
	devB := newEchoDevice("devb", "10.10.0.11", "devb.net.simverse")
	if err := reg.RegisterDevice(devB); err != nil {
		t.Fatalf("register devB: %v", err)
	}
	if !devB.hasHook() {
		t.Fatalf("expected devB service hook to be attached on register")
	}

	// Netstack instance must NOT have been recreated (zero tunnel restart).
	if wgSrv.Net() != tnetBefore {
		t.Fatalf("expected WireGuard netstack to update in-place without restarting")
	}
	if !tnetBefore.HasAddr(netip.MustParseAddr("10.10.0.11")) {
		t.Fatalf("expected 10.10.0.11 added to gVisor NIC 1")
	}

	// Existing connection to devA must remain intact.
	assertEcho(t, connA, "ping2\n", "deva:ping2\n")

	// Establish an active connection to devB.
	connB, err := tnetBefore.DialContext(ctx, "tcp", "10.10.0.11:22")
	if err != nil {
		t.Fatalf("dial devB: %v", err)
	}
	defer connB.Close()
	assertEcho(t, connB, "hello\n", "devb:hello\n")

	// Unload devB dynamically.
	if _, ok := reg.UnregisterDevice("devb"); !ok {
		t.Fatalf("expected UnregisterDevice(devb) to succeed")
	}

	// Hook must be detached.
	if devB.hasHook() {
		t.Fatalf("expected devB service hook to be detached on unregister")
	}

	// Active server handler for devB must exit immediately (connection force-closed).
	select {
	case <-devB.connClosed:
	case <-time.After(1 * time.Second):
		t.Fatalf("timed out waiting for active devB connection handler to terminate on unload")
	}

	// Client side of connB must observe EOF/error immediately.
	_ = connB.SetReadDeadline(time.Now().Add(1 * time.Second))
	buf := make([]byte, 16)
	if n, err := connB.Read(buf); err == nil {
		t.Fatalf("expected connB read to fail after unload, got %d bytes", n)
	}

	// IP 10.10.0.11 must be completely stripped from gVisor NIC 1.
	if tnetBefore.HasAddr(netip.MustParseAddr("10.10.0.11")) {
		t.Fatalf("expected 10.10.0.11 to be removed from gVisor NIC 1 after unload")
	}
	// Gateway IP and devA IP must still be present.
	if !tnetBefore.HasAddr(netip.MustParseAddr("10.10.254.1")) || !tnetBefore.HasAddr(netip.MustParseAddr("10.10.0.10")) {
		t.Fatalf("expected gateway and devA IPs to remain on gVisor NIC 1")
	}

	// Dialing the unloaded IP must fail.
	dialCtx, dialCancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer dialCancel()
	if c, err := tnetBefore.DialContext(dialCtx, "tcp", "10.10.0.11:22"); err == nil {
		_ = c.Close()
		t.Fatalf("expected dial to unloaded 10.10.0.11:22 to fail")
	}

	// Existing connection to devA must STILL work after devB's removal!
	assertEcho(t, connA, "ping3\n", "deva:ping3\n")

	// Re-adding a brand-new device on the recycled IP 10.10.0.11 must work cleanly.
	devC := newEchoDevice("devc", "10.10.0.11", "devc.net.simverse")
	if err := reg.RegisterDevice(devC); err != nil {
		t.Fatalf("register devC on recycled IP: %v", err)
	}
	if !tnetBefore.HasAddr(netip.MustParseAddr("10.10.0.11")) {
		t.Fatalf("expected recycled IP 10.10.0.11 to be re-added to gVisor NIC 1")
	}
	connC, err := tnetBefore.DialContext(ctx, "tcp", "10.10.0.11:22")
	if err != nil {
		t.Fatalf("dial devC on recycled IP: %v", err)
	}
	defer connC.Close()
	assertEcho(t, connC, "reborn\n", "devc:reborn\n")
}

func TestNetRouterFallbackDynamicLoadUnload(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewRegistry("simverse")
	devA := newEchoDevice("deva", "10.10.0.10", "deva.net.simverse")
	if err := reg.RegisterDevice(devA); err != nil {
		t.Fatalf("register devA: %v", err)
	}

	nr := NewNetRouter(NetRouterConfig{
		CIDR:           netip.MustParsePrefix("10.10.0.0/16"),
		EnableNetRoute: false,
		BasePort:       0,
	}, reg, nil, nil, nil, nil)
	if err := nr.Start(ctx); err != nil {
		t.Fatalf("start netrouter: %v", err)
	}
	defer nr.Shutdown()

	sumA, ok := reg.DeviceSummaryByID("deva")
	if !ok || sumA.FallbackPorts["ssh"] == "" {
		t.Fatalf("expected devA fallback SSH port, got %+v", sumA)
	}
	addrA := sumA.FallbackPorts["ssh"]

	// Dynamically add devB AFTER NetRouter.Start() in fallback mode.
	devB := newEchoDevice("devb", "10.10.0.11", "devb.net.simverse")
	if err := reg.RegisterDevice(devB); err != nil {
		t.Fatalf("register devB: %v", err)
	}
	sumB, ok := reg.DeviceSummaryByID("devb")
	if !ok || sumB.FallbackPorts["ssh"] == "" {
		t.Fatalf("expected dynamic devB to receive fallback SSH port, got %+v", sumB)
	}
	addrB := sumB.FallbackPorts["ssh"]

	// Connect to both devA and devB.
	connA, err := net.DialTimeout("tcp", addrA, time.Second)
	if err != nil {
		t.Fatalf("dial fallback devA %s: %v", addrA, err)
	}
	defer connA.Close()
	assertEcho(t, connA, "a1\n", "deva:a1\n")

	connB, err := net.DialTimeout("tcp", addrB, time.Second)
	if err != nil {
		t.Fatalf("dial fallback devB %s: %v", addrB, err)
	}
	defer connB.Close()
	assertEcho(t, connB, "b1\n", "devb:b1\n")

	// Unload devB: active connection must close immediately and port must stop listening.
	if _, ok := reg.UnregisterDevice("devb"); !ok {
		t.Fatalf("unregister devb failed")
	}
	select {
	case <-devB.connClosed:
	case <-time.After(1 * time.Second):
		t.Fatalf("timed out waiting for fallback devB handler to close on unload")
	}

	if c, err := net.DialTimeout("tcp", addrB, 300*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatalf("expected fallback port %s to refuse connections after unload", addrB)
	}

	// devA's fallback port must remain untouched and its connection still alive.
	sumA2, _ := reg.DeviceSummaryByID("deva")
	if sumA2.FallbackPorts["ssh"] != addrA {
		t.Fatalf("expected devA fallback port %s to stay stable, got %s", addrA, sumA2.FallbackPorts["ssh"])
	}
	assertEcho(t, connA, "a2\n", "deva:a2\n")
}

func TestRegistryConflictAndConcurrentLoadUnload(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reg := NewRegistry("simverse")
	nr := NewNetRouter(NetRouterConfig{
		CIDR:           netip.MustParsePrefix("10.10.0.0/16"),
		EnableNetRoute: false,
	}, reg, nil, nil, nil, nil)
	if err := nr.Start(ctx); err != nil {
		t.Fatalf("start netrouter: %v", err)
	}
	defer nr.Shutdown()

	wgSrv, err := NewWireGuardServer(WGConfig{
		Enabled:            true,
		ListenPort:         0,
		AllowEphemeralPort: true,
		DeviceCIDR:         netip.MustParsePrefix("10.10.0.0/16"),
		DataDir:            t.TempDir(),
	}, reg, nr, nil, nil)
	if err != nil {
		t.Fatalf("new wg: %v", err)
	}
	if err := wgSrv.Start(ctx); err != nil {
		t.Fatalf("start wg: %v", err)
	}
	defer wgSrv.Shutdown()

	d1 := newEchoDevice("d1", "10.10.1.1", "d1.net.simverse")
	if err := reg.RegisterDevice(d1); err != nil {
		t.Fatalf("register d1: %v", err)
	}
	// Duplicate IP with different ID must return ErrConflict.
	if err := reg.RegisterDevice(newEchoDevice("d2", "10.10.1.1", "d2.net.simverse")); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate IP, got %v", err)
	}
	// Duplicate hostname with different ID must return ErrConflict.
	if err := reg.RegisterDevice(newEchoDevice("d2", "10.10.1.2", "d1.net.simverse")); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate hostname, got %v", err)
	}
	reg.UnregisterDevice("d1")

	// Rapid concurrent load/unload cycles under -race.
	var wg sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				id := fmt.Sprintf("w%d-n%d", w, i)
				ip := fmt.Sprintf("10.10.%d.%d", 20+w, 10+i)
				dev := newEchoDevice(id, ip, id+".net.simverse")
				if err := reg.RegisterDevice(dev); err != nil {
					t.Errorf("concurrent register %s: %v", id, err)
					return
				}
				if _, ok := reg.UnregisterDevice(id); !ok {
					t.Errorf("concurrent unregister %s returned false", id)
					return
				}
			}
		}(worker)
	}
	wg.Wait()

	if got := len(reg.DeviceTwins()); got != 0 {
		t.Fatalf("expected 0 remaining devices after concurrent cycles, got %d", got)
	}
	// Only the WireGuard server gateway IP should remain on NIC 1.
	addrs := wgSrv.Net().Addrs()
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddr("10.10.254.1") {
		t.Fatalf("expected only gateway IP remaining on gVisor NIC 1, got %v", addrs)
	}
}

func assertEcho(t *testing.T, conn net.Conn, send, want string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, send); err != nil {
		t.Fatalf("write %q: %v", strings.TrimSpace(send), err)
	}
	got, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read echo for %q: %v", strings.TrimSpace(send), err)
	}
	if got != want {
		t.Fatalf("echo mismatch: got %q, want %q", got, want)
	}
}

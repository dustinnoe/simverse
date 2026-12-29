package core

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// pipeTUN connects two endpoints via channels so a test can simulate a real host OS
// TCP/IP stack exchanging raw IPv4 packets with TUNServer without admin privileges.
type pipeTUN struct {
	name      string
	rx        chan []byte
	tx        chan []byte
	events    chan tun.Event
	closedCh  chan struct{}
	closeOnce sync.Once
}

func newPipeTUNPair() (*pipeTUN, *pipeTUN) {
	aToB := make(chan []byte, 256)
	bToA := make(chan []byte, 256)
	a := &pipeTUN{name: "simverse-test0", rx: bToA, tx: aToB, events: make(chan tun.Event, 4), closedCh: make(chan struct{})}
	b := &pipeTUN{name: "simverse-host0", rx: aToB, tx: bToA, events: make(chan tun.Event, 4), closedCh: make(chan struct{})}
	a.events <- tun.EventUp
	b.events <- tun.EventUp
	return a, b
}

func (p *pipeTUN) File() *os.File           { return nil }
func (p *pipeTUN) Events() <-chan tun.Event { return p.events }
func (p *pipeTUN) MTU() (int, error)        { return tunMTU, nil }
func (p *pipeTUN) Name() (string, error)    { return p.name, nil }
func (p *pipeTUN) BatchSize() int           { return 1 }

func (p *pipeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case pkt := <-p.rx:
		n := copy(bufs[0][offset:], pkt)
		sizes[0] = n
		return 1, nil
	case <-p.closedCh:
		return 0, os.ErrClosed
	}
}

func (p *pipeTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		pkt := append([]byte(nil), b[offset:]...)
		select {
		case p.tx <- pkt:
		case <-p.closedCh:
			return 0, os.ErrClosed
		}
	}
	return len(bufs), nil
}

func (p *pipeTUN) Close() error {
	p.closeOnce.Do(func() {
		close(p.closedCh)
		close(p.events)
	})
	return nil
}

type echoSSHTwin struct {
	id       string
	ip       netip.Addr
	hostname string
	banner   string
}

func (e *echoSSHTwin) ID() string       { return e.id }
func (e *echoSSHTwin) Vendor() string   { return "linux" }
func (e *echoSSHTwin) IP() netip.Addr   { return e.ip }
func (e *echoSSHTwin) Hostname() string { return e.hostname }
func (e *echoSSHTwin) HandleSSH(_ context.Context, conn net.Conn) error {
	_, _ = io.WriteString(conn, e.banner)
	return conn.Close()
}
func (e *echoSSHTwin) HandleSNMP(_ context.Context, _ []byte) ([]byte, error) { return nil, nil }
func (e *echoSSHTwin) HandleHTTP(w http.ResponseWriter, _ *http.Request)      { http.NotFound(w, nil) }
func (e *echoSSHTwin) Seed(_ context.Context, _ map[string]any) error         { return nil }
func (e *echoSSHTwin) Reset(_ context.Context) error                          { return nil }

func TestTUNServer_EndToEndTCPForwardingAndDynamicSync(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cidr := netip.MustParsePrefix("10.10.0.0/16")
	reg := NewRegistry("simverse")
	dev1 := &echoSSHTwin{
		id:       "web01",
		ip:       netip.MustParseAddr("10.10.0.20"),
		hostname: "web01.prod.simverse",
		banner:   "HELLO-WEB01\n",
	}
	if err := reg.RegisterDevice(dev1); err != nil {
		t.Fatalf("register web01: %v", err)
	}

	serverSideTUN, hostSideTUN := newPipeTUNPair()
	defer hostSideTUN.Close()

	tunSrv := NewTUNServer(TUNConfig{
		Enabled:    true,
		Name:       "simverse-test0",
		DeviceCIDR: cidr,
	}, reg, nil, nil, nil)
	tunSrv.openTUN = func(_ context.Context, _ TUNConfig, _, _ netip.Addr) (tun.Device, string, error) {
		return serverSideTUN, "simverse-test0", nil
	}

	if err := tunSrv.Start(ctx); err != nil {
		t.Fatalf("start TUNServer: %v", err)
	}
	defer tunSrv.Shutdown()

	if !tunSrv.Enabled() || tunSrv.InterfaceName() != "simverse-test0" {
		t.Fatalf("unexpected TUN state: enabled=%v iface=%q", tunSrv.Enabled(), tunSrv.InterfaceName())
	}

	// Simulate the host OS TCP/IP stack attached to the other end of the TUN adapter.
	_, hostStack, err := createWGNet([]netip.Addr{tunSrv.HostIP()}, tunMTU)
	if err != nil {
		t.Fatalf("create host stack: %v", err)
	}
	defer hostStack.Close()

	// Pump packets between hostStack and hostSideTUN.
	go func() {
		bufs := [][]byte{make([]byte, tunPacketOffset+tunMaxPacket)}
		sizes := []int{0}
		for {
			n, err := hostStack.Read(bufs, sizes, tunPacketOffset)
			if err != nil {
				return
			}
			if n > 0 && sizes[0] > 0 {
				if _, err := hostSideTUN.Write([][]byte{bufs[0][:tunPacketOffset+sizes[0]]}, tunPacketOffset); err != nil {
					return
				}
			}
		}
	}()
	go func() {
		bufs := [][]byte{make([]byte, tunPacketOffset+tunMaxPacket)}
		sizes := []int{0}
		for {
			n, err := hostSideTUN.Read(bufs, sizes, tunPacketOffset)
			if err != nil {
				return
			}
			if n > 0 && sizes[0] > 0 {
				if _, err := hostStack.Write([][]byte{bufs[0][:tunPacketOffset+sizes[0]]}, tunPacketOffset); err != nil {
					return
				}
			}
		}
	}()

	dialAndRead := func(addr string) (string, error) {
		dCtx, dCancel := context.WithTimeout(ctx, 3*time.Second)
		defer dCancel()
		conn, err := hostStack.DialContext(dCtx, "tcp", addr)
		if err != nil {
			return "", err
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		raw, err := io.ReadAll(conn)
		return string(raw), err
	}

	// 1. Reach initial device web01 (10.10.0.20:22) over the simulated OS TUN link.
	got, err := dialAndRead("10.10.0.20:22")
	if err != nil {
		t.Fatalf("dial web01 over TUN failed: %v", err)
	}
	if got != "HELLO-WEB01\n" {
		t.Fatalf("expected %q, got %q", "HELLO-WEB01\n", got)
	}

	// 2. Dynamically register a second device (10.10.0.21) and verify TUNServer reconciles in-place.
	dev2 := &echoSSHTwin{
		id:       "db01",
		ip:       netip.MustParseAddr("10.10.0.21"),
		hostname: "db01.prod.simverse",
		banner:   "HELLO-DB01\n",
	}
	if err := reg.RegisterDevice(dev2); err != nil {
		t.Fatalf("register db01: %v", err)
	}

	got2, err := dialAndRead("10.10.0.21:22")
	if err != nil {
		t.Fatalf("dial dynamically added db01 over TUN failed: %v", err)
	}
	if got2 != "HELLO-DB01\n" {
		t.Fatalf("expected %q, got %q", "HELLO-DB01\n", got2)
	}
}

func TestPrefixMaskString(t *testing.T) {
	cases := map[int]string{
		8:  "255.0.0.0",
		16: "255.255.0.0",
		24: "255.255.255.0",
		32: "255.255.255.255",
	}
	for bits, want := range cases {
		if got := prefixMaskString(bits); got != want {
			t.Errorf("prefixMaskString(%d) = %q, want %q", bits, got, want)
		}
	}
}

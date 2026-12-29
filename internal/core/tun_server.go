package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

const (
	tunMTU          = 1420
	tunPacketOffset = 16 // Leaves headroom for macOS 4-byte AF header and Linux 10-byte virtio header
	tunMaxPacket    = 65535
)

// TUNConfig configures Simverse's direct local OS TUN adapter + gVisor netstack.
type TUNConfig struct {
	Enabled    bool
	Name       string // Desired interface name (default: "simverse"; auto-assigned "utunN" on macOS)
	DeviceCIDR netip.Prefix
	DataDir    string
	WintunDLL  string // Optional explicit path to wintun.dll on Windows
	Ports      NetstackPorts
}

// TUNServer attaches a local OS TUN device (Wintun on Windows, /dev/net/tun on Linux,
// utun on macOS) directly to Simverse's gVisor userspace netstack so the host OS can
// reach virtual device IPs (e.g., 10.10.0.1, 10.10.0.10, 10.10.0.20) natively without
// running a separate WireGuard client.
type TUNServer struct {
	cfg      TUNConfig
	registry *Registry
	logger   *slog.Logger
	host     *netstackHost

	serverIP netip.Addr
	hostIP   netip.Addr

	// openTUN can be overridden in unit tests to inject an in-memory tun.Device.
	openTUN func(ctx context.Context, cfg TUNConfig, hostIP, serverIP netip.Addr) (tun.Device, string, error)

	mu        sync.Mutex
	osTUN     tun.Device
	tnet      *WGNet
	ifaceName string
	running   bool
	pumpWG    sync.WaitGroup
}

// NewTUNServer creates a direct local TUN server backed by the shared gVisor netstack.
func NewTUNServer(cfg TUNConfig, registry *Registry, nr *NetRouter, ca *CA, logger *slog.Logger) *TUNServer {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.Name == "" {
		cfg.Name = "simverse"
	}
	serverIP, hostIP := deriveTUNIPs(cfg.DeviceCIDR)
	return &TUNServer{
		cfg:      cfg,
		registry: registry,
		logger:   logger,
		host:     newNetstackHost("tun", cfg.Ports, registry, nr, ca, logger, serverIP, hostIP),
		serverIP: serverIP,
		hostIP:   hostIP,
		openTUN:  openPlatformTUN,
	}
}

// Enabled reports whether direct TUN mode is currently active.
func (t *TUNServer) Enabled() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.running
}

// InterfaceName returns the active OS TUN interface name (e.g. "simverse" or "utun4").
func (t *TUNServer) InterfaceName() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.ifaceName
}

// HostIP returns the IPv4 address assigned to the host side of the TUN interface.
func (t *TUNServer) HostIP() netip.Addr {
	return t.hostIP
}

// ReservedIPs returns the gateway and host TUN IPs reserved inside DeviceCIDR.
func (t *TUNServer) ReservedIPs() []netip.Addr {
	return []netip.Addr{t.serverIP, t.hostIP}
}

// Net returns the underlying gVisor userspace netstack handle (used in tests and diagnostics).
func (t *TUNServer) Net() *WGNet {
	return t.host.Net()
}

// SetTopology attaches an optional multi-hop TopologyEngine to the TUN netstack.
func (t *TUNServer) SetTopology(topo *TopologyEngine) {
	t.host.SetTopology(topo)
}

// Start creates and configures the OS TUN interface, brings up the gVisor netstack,
// binds all device twin listeners, and starts bidirectional packet forwarding.
func (t *TUNServer) Start(ctx context.Context) error {
	if !t.cfg.Enabled {
		return nil
	}

	osTUN, actualName, err := t.openTUN(ctx, t.cfg, t.hostIP, t.serverIP)
	if err != nil {
		return err
	}

	localAddrs, seen := t.host.initialAddrs()
	_, tnet, err := createWGNet(localAddrs, tunMTU)
	if err != nil {
		_ = osTUN.Close()
		return fmt.Errorf("create tun netstack: %w", err)
	}

	t.mu.Lock()
	t.osTUN = osTUN
	t.tnet = tnet
	t.ifaceName = actualName
	t.running = true
	t.mu.Unlock()

	t.host.attach(ctx, tnet, seen)

	// Start bidirectional packet pumps between OS TUN and gVisor WGNet.
	t.pumpWG.Add(2)
	go t.pumpOSToNetstack(osTUN, tnet)
	go t.pumpNetstackToOS(osTUN, tnet)

	devCount := 0
	if t.registry != nil {
		devCount = len(t.registry.DeviceTwins())
	}
	t.logger.Info("embedded local TUN netstack active (no WireGuard client required)",
		"interface", actualName,
		"cidr", t.cfg.DeviceCIDR.String(),
		"host_ip", t.hostIP.String(),
		"gateway_ip", t.serverIP.String(),
		"devices", devCount,
	)
	return nil
}

// SyncDevices reconciles virtual device IPs and listeners in-place without recreating the TUN interface.
func (t *TUNServer) SyncDevices() {
	t.host.SyncDevices()
}

// Shutdown stops listeners, closes the OS TUN adapter and gVisor netstack, and waits for packet pumps to exit.
func (t *TUNServer) Shutdown() {
	t.host.Shutdown()

	t.mu.Lock()
	osTUN := t.osTUN
	tnet := t.tnet
	t.osTUN = nil
	t.tnet = nil
	t.running = false
	t.mu.Unlock()

	if tnet != nil {
		_ = tnet.Close()
	}
	if osTUN != nil {
		_ = osTUN.Close()
	}
	t.pumpWG.Wait()
}

func (t *TUNServer) pumpOSToNetstack(osTUN tun.Device, tnet *WGNet) {
	defer t.pumpWG.Done()

	batch := osTUN.BatchSize()
	if batch < 1 {
		batch = 1
	}
	bufs := make([][]byte, batch)
	for i := range bufs {
		bufs[i] = make([]byte, tunPacketOffset+tunMaxPacket)
	}
	sizes := make([]int, batch)
	writeBatch := make([][]byte, 0, batch)

	for {
		n, err := osTUN.Read(bufs, sizes, tunPacketOffset)
		if n > 0 {
			writeBatch = writeBatch[:0]
			for i := 0; i < n; i++ {
				if sizes[i] <= 0 {
					continue
				}
				pkt := bufs[i][:tunPacketOffset+sizes[i]]
				// Only forward IPv4/IPv6 packets; ignore OS noise if any.
				ver := pkt[tunPacketOffset] >> 4
				if ver == 4 || ver == 6 {
					writeBatch = append(writeBatch, pkt)
				}
			}
			if len(writeBatch) > 0 {
				if _, wErr := tnet.Write(writeBatch, tunPacketOffset); wErr != nil {
					if errors.Is(wErr, os.ErrClosed) {
						return
					}
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (t *TUNServer) pumpNetstackToOS(osTUN tun.Device, tnet *WGNet) {
	defer t.pumpWG.Done()

	bufs := [][]byte{make([]byte, tunPacketOffset+tunMaxPacket)}
	sizes := []int{0}
	out := make([][]byte, 1)

	for {
		n, err := tnet.Read(bufs, sizes, tunPacketOffset)
		if err != nil {
			return
		}
		if n > 0 && sizes[0] > 0 {
			out[0] = bufs[0][:tunPacketOffset+sizes[0]]
			if _, wErr := osTUN.Write(out, tunPacketOffset); wErr != nil {
				if errors.Is(wErr, os.ErrClosed) {
					return
				}
			}
		}
	}
}

func prefixMaskString(bits int) string {
	if bits <= 0 {
		return "0.0.0.0"
	}
	if bits > 32 {
		bits = 32
	}
	mask := ^uint32(0) << uint(32-bits)
	return fmt.Sprintf("%d.%d.%d.%d", byte(mask>>24), byte(mask>>16), byte(mask>>8), byte(mask))
}

// deriveTUNIPs picks the gateway IP and an unused host-side TUN IP inside prefix,
// avoiding collisions if an external tunnel (such as a lingering WireGuard interface)
// already holds the default client IP (e.g. 10.10.254.2).
func deriveTUNIPs(prefix netip.Prefix) (serverIP, hostIP netip.Addr) {
	serverIP, defaultHost := deriveTunnelIPs(prefix)
	if !prefix.Addr().Is4() {
		return serverIP, defaultHost
	}

	inUse := make(map[netip.Addr]bool)
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if addr, ok := netip.AddrFromSlice(ipNet.IP); ok {
					inUse[addr.Unmap()] = true
				}
			}
		}
	}

	if !inUse[defaultHost] {
		return serverIP, defaultHost
	}

	b := defaultHost.As4()
	for last := int(b[3]) + 1; last <= 250; last++ {
		cand := netip.AddrFrom4([4]byte{b[0], b[1], b[2], byte(last)})
		if prefix.Contains(cand) && cand != serverIP && !inUse[cand] {
			return serverIP, cand
		}
	}
	return serverIP, defaultHost
}

package core

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

// WGConfig configures the embedded userspace WireGuard + gVisor netstack server.
type WGConfig struct {
	Enabled            bool
	ListenPort         int
	AllowEphemeralPort bool // When true and ListenPort == 0, bind UDP :0 (useful in tests)
	Endpoint           string
	DeviceCIDR         netip.Prefix
	DataDir            string
	SSHPort            int
	SNMPPort           int
	HTTPSPort          int
	SMBPort            int
	WinRMHTTPPort      int
	WinRMHTTPSPort     int
	DCOMEpmapPort      int
	DCOMWMIPort        int
}

type wgKeyMaterial struct {
	ServerPrivB64 string `json:"server_priv_b64"`
	ServerPubB64  string `json:"server_pub_b64"`
	ClientPrivB64 string `json:"client_priv_b64"`
	ClientPubB64  string `json:"client_pub_b64"`
}

// WireGuardServer embeds wireguard-go + gVisor userspace netstack to expose
// dedicated virtual device IPs (e.g., 10.10.0.0/16) over a single UDP port.
// Device IPs and protocol listeners are added and removed in-place without restarting the tunnel.
type WireGuardServer struct {
	cfg      WGConfig
	registry *Registry
	logger   *slog.Logger
	host     *netstackHost

	keys     wgKeyMaterial
	serverIP netip.Addr
	clientIP netip.Addr

	mu    sync.Mutex
	wgDev *device.Device
}

// NewWireGuardServer prepares the embedded WireGuard server and loads/generates persistent keypairs.
func NewWireGuardServer(cfg WGConfig, registry *Registry, nr *NetRouter, ca *CA, logger *slog.Logger) (*WireGuardServer, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.ListenPort == 0 && !cfg.AllowEphemeralPort {
		cfg.ListenPort = 51820
	}
	if cfg.Endpoint == "" {
		cfg.Endpoint = fmt.Sprintf("127.0.0.1:%d", cfg.ListenPort)
	}

	keys, err := loadOrCreateWGKeys(cfg.DataDir)
	if err != nil {
		return nil, err
	}

	serverIP, clientIP := deriveTunnelIPs(cfg.DeviceCIDR)
	ports := NetstackPorts{
		SSHPort:        cfg.SSHPort,
		SNMPPort:       cfg.SNMPPort,
		HTTPSPort:      cfg.HTTPSPort,
		SMBPort:        cfg.SMBPort,
		WinRMHTTPPort:  cfg.WinRMHTTPPort,
		WinRMHTTPSPort: cfg.WinRMHTTPSPort,
		DCOMEpmapPort:  cfg.DCOMEpmapPort,
		DCOMWMIPort:    cfg.DCOMWMIPort,
	}

	return &WireGuardServer{
		cfg:      cfg,
		registry: registry,
		logger:   logger,
		host:     newNetstackHost("wg", ports, registry, nr, ca, logger, serverIP, clientIP),
		keys:     keys,
		serverIP: serverIP,
		clientIP: clientIP,
	}, nil
}

// Enabled reports whether WireGuard is configured and enabled.
func (w *WireGuardServer) Enabled() bool {
	return w.cfg.Enabled
}

// ReservedIPs returns the gateway and client tunnel IPs reserved inside DeviceCIDR.
func (w *WireGuardServer) ReservedIPs() []netip.Addr {
	return []netip.Addr{w.serverIP, w.clientIP}
}

// Start brings up the userspace WireGuard tunnel and binds virtual device protocol listeners
// on the embedded gVisor netstack.
func (w *WireGuardServer) Start(ctx context.Context) error {
	if !w.cfg.Enabled {
		return nil
	}

	localAddrs, seen := w.host.initialAddrs()
	tunDev, tnet, err := createWGNet(localAddrs, 1420)
	if err != nil {
		return fmt.Errorf("create wireguard netstack TUN: %w", err)
	}

	wgLogger := device.NewLogger(device.LogLevelError, "[simverse-wg] ")
	wgDev := device.NewDevice(tunDev, conn.NewDefaultBind(), wgLogger)

	serverPrivHex, err := b64ToHex(w.keys.ServerPrivB64)
	if err != nil {
		wgDev.Close()
		return err
	}
	clientPubHex, err := b64ToHex(w.keys.ClientPubB64)
	if err != nil {
		wgDev.Close()
		return err
	}

	ipcConfig := fmt.Sprintf(
		"private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=%s/32\n",
		serverPrivHex, w.cfg.ListenPort, clientPubHex, w.clientIP.String(),
	)
	if err := wgDev.IpcSet(ipcConfig); err != nil {
		wgDev.Close()
		return fmt.Errorf("configure wireguard IPC: %w", err)
	}
	if err := wgDev.Up(); err != nil {
		wgDev.Close()
		return fmt.Errorf("bring up wireguard device: %w", err)
	}

	w.mu.Lock()
	w.wgDev = wgDev
	w.mu.Unlock()

	w.host.attach(ctx, tnet, seen)

	w.logger.Info("embedded wireguard netstack active",
		"udp_port", w.cfg.ListenPort,
		"cidr", w.cfg.DeviceCIDR.String(),
		"gateway_ip", w.serverIP.String(),
		"client_ip", w.clientIP.String(),
		"devices", len(w.registry.DeviceTwins()),
	)
	return nil
}

// SyncDevices reconciles virtual IPs, active connections, and per-device listeners
// on the embedded gVisor netstack in-place without restarting the WireGuard tunnel.
func (w *WireGuardServer) SyncDevices() {
	w.host.SyncDevices()
}

// ClientConfig generates a standard WireGuard client profile for Windows/macOS/Linux.
func (w *WireGuardServer) ClientConfig() string {
	var b strings.Builder
	b.WriteString("# Simverse Embedded WireGuard Client Profile\n")
	b.WriteString("# Import into WireGuard for Windows/macOS/Linux to reach virtual device IPs directly.\n\n")
	b.WriteString("[Interface]\n")
	b.WriteString(fmt.Sprintf("PrivateKey = %s\n", w.keys.ClientPrivB64))
	b.WriteString(fmt.Sprintf("Address = %s/32\n", w.clientIP.String()))
	b.WriteString("\n[Peer]\n")
	b.WriteString(fmt.Sprintf("PublicKey = %s\n", w.keys.ServerPubB64))
	b.WriteString(fmt.Sprintf("Endpoint = %s\n", w.cfg.Endpoint))
	b.WriteString(fmt.Sprintf("AllowedIPs = %s\n", w.cfg.DeviceCIDR.String()))
	b.WriteString("PersistentKeepalive = 25\n")
	return b.String()
}

// Net returns the underlying gVisor userspace netstack handle (used in tests and diagnostics).
func (w *WireGuardServer) Net() *WGNet {
	return w.host.Net()
}

// SetTopology attaches an optional multi-hop TopologyEngine to the WireGuard netstack.
func (w *WireGuardServer) SetTopology(topo *TopologyEngine) {
	w.host.SetTopology(topo)
}

// Shutdown stops all userspace netstack listeners, closes active connections, and closes the WireGuard device.
func (w *WireGuardServer) Shutdown() {
	w.host.Shutdown()

	w.mu.Lock()
	wgDev := w.wgDev
	w.wgDev = nil
	w.mu.Unlock()

	if wgDev != nil {
		wgDev.Close()
	}
}

func deviceGroupKey(devID string, ip netip.Addr) string {
	return strings.ToLower(strings.TrimSpace(devID)) + "|" + ip.Unmap().String()
}

// DeriveTunnelIPs computes the reserved tunnel gateway IP and host/client peer IP for prefix.
func DeriveTunnelIPs(prefix netip.Prefix) (serverIP, clientIP netip.Addr) {
	return deriveTunnelIPs(prefix)
}

func deriveTunnelIPs(prefix netip.Prefix) (serverIP, clientIP netip.Addr) {
	addr := prefix.Masked().Addr()
	if addr.Is4() {
		b := addr.As4()
		// Place tunnel gateway and client near the top of the /16 (e.g. 10.10.254.1 & 10.10.254.2)
		// to keep 10.10.0.1+ clean for network device twins.
		if prefix.Bits() <= 16 {
			return netip.AddrFrom4([4]byte{b[0], b[1], 254, 1}),
				netip.AddrFrom4([4]byte{b[0], b[1], 254, 2})
		}
		return netip.AddrFrom4([4]byte{b[0], b[1], b[2], 253}),
			netip.AddrFrom4([4]byte{b[0], b[1], b[2], 254})
	}
	return netip.MustParseAddr("10.10.254.1"), netip.MustParseAddr("10.10.254.2")
}

func loadOrCreateWGKeys(dataDir string) (wgKeyMaterial, error) {
	var keyPath string
	if dataDir != "" {
		if err := os.MkdirAll(dataDir, 0o755); err != nil {
			return wgKeyMaterial{}, fmt.Errorf("create wg data dir: %w", err)
		}
		keyPath = filepath.Join(dataDir, "wg-keys.json")
		if raw, err := os.ReadFile(keyPath); err == nil {
			var km wgKeyMaterial
			if err := json.Unmarshal(raw, &km); err == nil && km.ServerPrivB64 != "" && km.ClientPrivB64 != "" {
				return km, nil
			}
		}
	}

	sPriv, sPub, err := generateCurve25519Keypair()
	if err != nil {
		return wgKeyMaterial{}, err
	}
	cPriv, cPub, err := generateCurve25519Keypair()
	if err != nil {
		return wgKeyMaterial{}, err
	}

	km := wgKeyMaterial{
		ServerPrivB64: base64.StdEncoding.EncodeToString(sPriv),
		ServerPubB64:  base64.StdEncoding.EncodeToString(sPub),
		ClientPrivB64: base64.StdEncoding.EncodeToString(cPriv),
		ClientPubB64:  base64.StdEncoding.EncodeToString(cPub),
	}

	if keyPath != "" {
		if raw, err := json.MarshalIndent(km, "", "  "); err == nil {
			_ = os.WriteFile(keyPath, raw, 0o600)
		}
	}
	return km, nil
}

func generateCurve25519Keypair() (priv, pub []byte, err error) {
	priv = make([]byte, curve25519.ScalarSize)
	if _, err := rand.Read(priv); err != nil {
		return nil, nil, fmt.Errorf("generate curve25519 key: %w", err)
	}
	// RFC 7748 clamping
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	pub, err = curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return nil, nil, fmt.Errorf("derive curve25519 pubkey: %w", err)
	}
	return priv, pub, nil
}

func b64ToHex(s string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return "", fmt.Errorf("decode base64 key: %w", err)
	}
	return hex.EncodeToString(raw), nil
}

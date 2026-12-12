package core

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// WGConfig configures the embedded userspace WireGuard + gVisor netstack server.
type WGConfig struct {
	Enabled    bool
	ListenPort int
	Endpoint   string
	DeviceCIDR netip.Prefix
	DataDir    string
	SSHPort    int
	SNMPPort   int
	HTTPSPort  int
}

type wgKeyMaterial struct {
	ServerPrivB64 string `json:"server_priv_b64"`
	ServerPubB64  string `json:"server_pub_b64"`
	ClientPrivB64 string `json:"client_priv_b64"`
	ClientPubB64  string `json:"client_pub_b64"`
}

// WireGuardServer embeds wireguard-go + gVisor userspace netstack to expose
// dedicated virtual device IPs (e.g., 10.10.0.0/16) over a single UDP port.
type WireGuardServer struct {
	cfg       WGConfig
	registry  *Registry
	netRouter *NetRouter
	ca        *CA
	logger    *slog.Logger

	keys      wgKeyMaterial
	serverIP  netip.Addr
	clientIP  netip.Addr
	mu        sync.Mutex
	wgDev     *device.Device
	tnet      *netstack.Net
	closers   []func()
	running   bool
}

// NewWireGuardServer prepares the embedded WireGuard server and loads/generates persistent keypairs.
func NewWireGuardServer(cfg WGConfig, registry *Registry, nr *NetRouter, ca *CA, logger *slog.Logger) (*WireGuardServer, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.ListenPort == 0 {
		cfg.ListenPort = 51820
	}
	if cfg.Endpoint == "" {
		cfg.Endpoint = fmt.Sprintf("127.0.0.1:%d", cfg.ListenPort)
	}
	if cfg.SSHPort == 0 {
		cfg.SSHPort = 22
	}
	if cfg.SNMPPort == 0 {
		cfg.SNMPPort = 161
	}
	if cfg.HTTPSPort == 0 {
		cfg.HTTPSPort = 443
	}

	keys, err := loadOrCreateWGKeys(cfg.DataDir)
	if err != nil {
		return nil, err
	}

	serverIP, clientIP := deriveTunnelIPs(cfg.DeviceCIDR)

	return &WireGuardServer{
		cfg:       cfg,
		registry:  registry,
		netRouter: nr,
		ca:        ca,
		logger:    logger,
		keys:      keys,
		serverIP:  serverIP,
		clientIP:  clientIP,
	}, nil
}

// Enabled reports whether WireGuard is configured and running (or enabled).
func (w *WireGuardServer) Enabled() bool {
	return w.cfg.Enabled
}

// Start brings up the userspace WireGuard tunnel and binds virtual device protocol listeners
// on the embedded gVisor netstack.
func (w *WireGuardServer) Start(ctx context.Context) error {
	if !w.cfg.Enabled {
		return nil
	}

	// Collect virtual IPs assigned to the userspace netstack: gateway + every registered DeviceTwin.
	localAddrs := []netip.Addr{w.serverIP}
	seen := map[netip.Addr]bool{w.serverIP: true}
	for _, dev := range w.registry.DeviceTwins() {
		if ip := dev.IP(); ip.IsValid() && !seen[ip] {
			localAddrs = append(localAddrs, ip)
			seen[ip] = true
		}
	}

	tunDev, tnet, err := netstack.CreateNetTUN(localAddrs, []netip.Addr{w.serverIP}, 1420)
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
	w.tnet = tnet
	w.running = true
	w.mu.Unlock()

	// Bind per-device protocol listeners inside the userspace netstack.
	for _, dev := range w.registry.DeviceTwins() {
		w.bindDeviceOnNetstack(ctx, tnet, dev)
	}

	w.logger.Info("embedded wireguard netstack active",
		"udp_port", w.cfg.ListenPort,
		"cidr", w.cfg.DeviceCIDR.String(),
		"gateway_ip", w.serverIP.String(),
		"client_ip", w.clientIP.String(),
		"devices", len(w.registry.DeviceTwins()),
	)
	return nil
}

func (w *WireGuardServer) bindDeviceOnNetstack(ctx context.Context, tnet *netstack.Net, dev DeviceTwin) {
	ip := dev.IP()
	if !ip.IsValid() {
		return
	}

	// SSH (:22)
	if sshLn, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(ip, uint16(w.cfg.SSHPort))); err == nil {
		w.mu.Lock()
		w.closers = append(w.closers, func() { _ = sshLn.Close() })
		w.mu.Unlock()
		go func(d DeviceTwin) {
			for {
				c, err := sshLn.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					w.netRouter.DispatchSSH(ctx, d, c)
				}()
			}
		}(dev)
	}

	// Device HTTPS (:443)
	if httpsLn, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(ip, uint16(w.cfg.HTTPSPort))); err == nil {
		devCopy := dev
		srv := &http.Server{
			Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				w.netRouter.DispatchDeviceHTTP(devCopy, rw, r)
			}),
			ReadHeaderTimeout: 10 * time.Second,
		}
		var ln = httpsLn
		var serveLn interface {
			Close() error
		} = httpsLn
		w.mu.Lock()
		w.closers = append(w.closers, func() {
			_ = srv.Close()
			_ = serveLn.Close()
		})
		w.mu.Unlock()
		go func() {
			if w.ca != nil {
				_ = srv.Serve(tls.NewListener(ln, w.ca.TLSConfig()))
			} else {
				_ = srv.Serve(ln)
			}
		}()
	}

	// SNMP (:161/udp)
	if snmpConn, err := tnet.ListenUDPAddrPort(netip.AddrPortFrom(ip, uint16(w.cfg.SNMPPort))); err == nil {
		w.mu.Lock()
		w.closers = append(w.closers, func() { _ = snmpConn.Close() })
		w.mu.Unlock()
		go func(d DeviceTwin) {
			buf := make([]byte, 65535)
			for {
				n, raddr, err := snmpConn.ReadFrom(buf)
				if err != nil {
					return
				}
				pdu := make([]byte, n)
				copy(pdu, buf[:n])
				go func(payload []byte) {
					resp, err := w.netRouter.DispatchSNMP(ctx, d, raddr.String(), payload)
					if err != nil || len(resp) == 0 {
						return
					}
					_, _ = snmpConn.WriteTo(resp, raddr)
				}(pdu)
			}
		}(dev)
	}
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

// Net returns the underlying gVisor userspace netstack handle (used in tests).
func (w *WireGuardServer) Net() *netstack.Net {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.tnet
}

// Shutdown stops all userspace netstack listeners and closes the WireGuard device.
func (w *WireGuardServer) Shutdown() {
	w.mu.Lock()
	closers := w.closers
	w.closers = nil
	wgDev := w.wgDev
	w.wgDev = nil
	w.running = false
	w.mu.Unlock()

	for _, fn := range closers {
		fn()
	}
	if wgDev != nil {
		wgDev.Close()
	}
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

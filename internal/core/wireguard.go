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
type WireGuardServer struct {
	cfg       WGConfig
	registry  *Registry
	netRouter *NetRouter
	ca        *CA
	logger    *slog.Logger

	keys     wgKeyMaterial
	serverIP netip.Addr
	clientIP netip.Addr

	mu              sync.Mutex
	runCtx          context.Context
	wgDev           *device.Device
	tnet            *netstack.Net
	boundIPs        map[netip.Addr]bool
	activeListeners map[string]func()
	running         bool
	observerAdded   bool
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
	if cfg.SSHPort == 0 {
		cfg.SSHPort = 22
	}
	if cfg.SNMPPort == 0 {
		cfg.SNMPPort = 161
	}
	if cfg.HTTPSPort == 0 {
		cfg.HTTPSPort = 443
	}
	if cfg.SMBPort == 0 {
		cfg.SMBPort = 445
	}
	if cfg.WinRMHTTPPort == 0 {
		cfg.WinRMHTTPPort = 5985
	}
	if cfg.WinRMHTTPSPort == 0 {
		cfg.WinRMHTTPSPort = 5986
	}
	if cfg.DCOMEpmapPort == 0 {
		cfg.DCOMEpmapPort = 135
	}
	if cfg.DCOMWMIPort == 0 {
		cfg.DCOMWMIPort = 49152
	}

	keys, err := loadOrCreateWGKeys(cfg.DataDir)
	if err != nil {
		return nil, err
	}

	serverIP, clientIP := deriveTunnelIPs(cfg.DeviceCIDR)

	return &WireGuardServer{
		cfg:             cfg,
		registry:        registry,
		netRouter:       nr,
		ca:              ca,
		logger:          logger,
		keys:            keys,
		serverIP:        serverIP,
		clientIP:        clientIP,
		boundIPs:        make(map[netip.Addr]bool),
		activeListeners: make(map[string]func()),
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

	w.mu.Lock()
	w.runCtx = ctx
	addObs := !w.observerAdded
	w.observerAdded = true
	w.mu.Unlock()

	if addObs && w.registry != nil {
		w.registry.AddDeviceObserver(func() {
			w.SyncDevices()
		})
	}

	return w.startNetstack(ctx)
}

func (w *WireGuardServer) startNetstack(ctx context.Context) error {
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
	w.boundIPs = seen
	w.activeListeners = make(map[string]func())
	w.running = true
	w.mu.Unlock()

	w.syncListenersLocked(ctx)

	w.logger.Info("embedded wireguard netstack active",
		"udp_port", w.cfg.ListenPort,
		"cidr", w.cfg.DeviceCIDR.String(),
		"gateway_ip", w.serverIP.String(),
		"client_ip", w.clientIP.String(),
		"devices", len(w.registry.DeviceTwins()),
	)
	return nil
}

// SyncDevices reconciles per-device listeners on the embedded gVisor netstack.
// If a brand-new device IP was registered after startup, the netstack is refreshed cleanly
// so the new IP is immediately reachable on its standard ports.
func (w *WireGuardServer) SyncDevices() {
	w.mu.Lock()
	if !w.running || w.tnet == nil {
		w.mu.Unlock()
		return
	}
	ctx := w.runCtx
	needsRestart := false
	for _, dev := range w.registry.DeviceTwins() {
		if ip := dev.IP(); ip.IsValid() && !w.boundIPs[ip] {
			needsRestart = true
			break
		}
	}
	w.mu.Unlock()

	if needsRestart {
		w.Shutdown()
		if err := w.startNetstack(ctx); err != nil {
			w.logger.Warn("failed to refresh embedded wireguard netstack for new device IP", "err", err)
		}
		return
	}

	w.syncListenersLocked(ctx)
}

func (w *WireGuardServer) syncListenersLocked(ctx context.Context) {
	desired := make(map[string]struct {
		dev   DeviceTwin
		proto string
	})
	for _, dev := range w.registry.DeviceTwins() {
		if !dev.IP().IsValid() {
			continue
		}
		for _, proto := range []string{"ssh", "smb", "winrm_http", "winrm_https", "dcom_epmap", "dcom_wmi", "https", "snmp"} {
			if !DeviceServiceEnabled(dev, proto) {
				continue
			}
			key := listenerKey(dev.ID(), dev.IP(), proto)
			desired[key] = struct {
				dev   DeviceTwin
				proto string
			}{dev: dev, proto: proto}
		}
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.running || w.tnet == nil {
		return
	}

	// Close disabled listeners immediately (producing genuine TCP RST on next probe).
	for key, closer := range w.activeListeners {
		if _, keep := desired[key]; !keep {
			closer()
			delete(w.activeListeners, key)
		}
	}

	// Bind newly enabled listeners.
	for key, item := range desired {
		if _, exists := w.activeListeners[key]; exists {
			continue
		}
		closer := w.bindProtocolOnNetstack(ctx, w.tnet, item.dev, item.proto)
		if closer != nil {
			w.activeListeners[key] = closer
		}
	}
}

func (w *WireGuardServer) bindProtocolOnNetstack(ctx context.Context, tnet *netstack.Net, dev DeviceTwin, proto string) func() {
	ip := dev.IP()
	if !ip.IsValid() {
		return nil
	}

	switch proto {
	case "ssh":
		sshLn, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(ip, uint16(w.cfg.SSHPort)))
		if err != nil {
			w.logger.Warn("wg netstack listen ssh failed", "device", dev.ID(), "ip", ip.String(), "err", err)
			return nil
		}
		go func(d DeviceTwin) {
			for {
				c, err := sshLn.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					if w.netRouter != nil {
						w.netRouter.DispatchSSH(ctx, d, c)
					} else {
						_ = d.HandleSSH(ctx, c)
					}
				}()
			}
		}(dev)
		return func() { _ = sshLn.Close() }

	case "smb":
		smbDev, ok := dev.(SMBTwin)
		if !ok {
			return nil
		}
		smbLn, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(ip, uint16(w.cfg.SMBPort)))
		if err != nil {
			w.logger.Warn("wg netstack listen smb failed", "device", dev.ID(), "ip", ip.String(), "err", err)
			return nil
		}
		go func(d DeviceTwin, sd SMBTwin) {
			for {
				c, err := smbLn.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					if w.netRouter != nil {
						w.netRouter.DispatchSMB(ctx, d, sd, c)
					} else {
						_ = sd.HandleSMB(ctx, c)
					}
				}()
			}
		}(dev, smbDev)
		return func() { _ = smbLn.Close() }

	case "dcom_epmap", "dcom_wmi":
		dcomDev, ok := dev.(DCOMTwin)
		if !ok {
			return nil
		}
		port := w.cfg.DCOMEpmapPort
		if proto == "dcom_wmi" {
			port = w.cfg.DCOMWMIPort
		}
		dcomLn, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(ip, uint16(port)))
		if err != nil {
			w.logger.Warn("wg netstack listen dcom failed", "device", dev.ID(), "ip", ip.String(), "port", port, "err", err)
			return nil
		}
		go func(d DeviceTwin, dd DCOMTwin, p int) {
			for {
				c, err := dcomLn.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					if w.netRouter != nil {
						w.netRouter.DispatchDCOM(ctx, d, dd, c, p)
					} else {
						_ = dd.HandleDCOM(ctx, c, p)
					}
				}()
			}
		}(dev, dcomDev, port)
		return func() { _ = dcomLn.Close() }

	case "winrm_http":
		winrmDev, ok := dev.(WinRMTwin)
		if !ok {
			return nil
		}
		ln, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(ip, uint16(w.cfg.WinRMHTTPPort)))
		if err != nil {
			w.logger.Warn("wg netstack listen winrm_http failed", "device", dev.ID(), "ip", ip.String(), "err", err)
			return nil
		}
		devCopy := dev
		srv := &http.Server{
			Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if w.netRouter != nil {
					w.netRouter.DispatchWinRM(devCopy, winrmDev, "winrm", rw, r)
				} else {
					winrmDev.HandleWinRM(rw, r)
				}
			}),
			ReadHeaderTimeout: 15 * time.Second,
		}
		go func() { _ = srv.Serve(ln) }()
		return func() {
			_ = srv.Close()
			_ = ln.Close()
		}

	case "winrm_https":
		winrmDev, ok := dev.(WinRMTwin)
		if !ok {
			return nil
		}
		ln, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(ip, uint16(w.cfg.WinRMHTTPSPort)))
		if err != nil {
			w.logger.Warn("wg netstack listen winrm_https failed", "device", dev.ID(), "ip", ip.String(), "err", err)
			return nil
		}
		devCopy := dev
		srv := &http.Server{
			Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if w.netRouter != nil {
					w.netRouter.DispatchWinRM(devCopy, winrmDev, "winrm_https", rw, r)
				} else {
					winrmDev.HandleWinRM(rw, r)
				}
			}),
			ReadHeaderTimeout: 15 * time.Second,
		}
		go func() {
			if w.ca != nil {
				_ = srv.Serve(tls.NewListener(ln, w.ca.TLSConfig()))
			} else {
				_ = srv.Serve(ln)
			}
		}()
		return func() {
			_ = srv.Close()
			_ = ln.Close()
		}

	case "https":
		httpsLn, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(ip, uint16(w.cfg.HTTPSPort)))
		if err != nil {
			return nil
		}
		devCopy := dev
		srv := &http.Server{
			Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if w.netRouter != nil {
					w.netRouter.DispatchDeviceHTTP(devCopy, rw, r)
				} else {
					devCopy.HandleHTTP(rw, r)
				}
			}),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			if w.ca != nil {
				_ = srv.Serve(tls.NewListener(httpsLn, w.ca.TLSConfig()))
			} else {
				_ = srv.Serve(httpsLn)
			}
		}()
		return func() {
			_ = srv.Close()
			_ = httpsLn.Close()
		}

	case "snmp":
		snmpConn, err := tnet.ListenUDPAddrPort(netip.AddrPortFrom(ip, uint16(w.cfg.SNMPPort)))
		if err != nil {
			return nil
		}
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
					var resp []byte
					var dErr error
					if w.netRouter != nil {
						resp, dErr = w.netRouter.DispatchSNMP(ctx, d, raddr.String(), payload)
					} else {
						resp, dErr = d.HandleSNMP(ctx, payload)
					}
					if dErr != nil || len(resp) == 0 {
						return
					}
					_, _ = snmpConn.WriteTo(resp, raddr)
				}(pdu)
			}
		}(dev)
		return func() { _ = snmpConn.Close() }

	default:
		return nil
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
	active := w.activeListeners
	w.activeListeners = make(map[string]func())
	wgDev := w.wgDev
	w.wgDev = nil
	w.tnet = nil
	w.running = false
	w.mu.Unlock()

	for _, fn := range active {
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

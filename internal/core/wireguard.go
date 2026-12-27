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
	"net"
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
	cfg       WGConfig
	registry  *Registry
	netRouter *NetRouter
	ca        *CA
	logger    *slog.Logger

	keys     wgKeyMaterial
	serverIP netip.Addr
	clientIP netip.Addr

	syncMu          sync.Mutex // Serializes Start / SyncDevices / Shutdown reconciliations
	mu              sync.Mutex
	runCtx          context.Context
	wgDev           *device.Device
	tnet            *WGNet
	boundIPs        map[netip.Addr]bool
	activeListeners map[string]func()
	devGroups       map[string]*deviceConnGroup // key: "<deviceID>|<ip>"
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
		devGroups:       make(map[string]*deviceConnGroup),
	}, nil
}

// Enabled reports whether WireGuard is configured and running (or enabled).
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

	w.syncMu.Lock()
	defer w.syncMu.Unlock()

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

	return w.startNetstackLocked(ctx)
}

func (w *WireGuardServer) startNetstackLocked(ctx context.Context) error {
	// Collect virtual IPs assigned to the userspace netstack: gateway + every registered DeviceTwin.
	localAddrs := []netip.Addr{w.serverIP}
	seen := map[netip.Addr]bool{w.serverIP: true}
	for _, dev := range w.registry.DeviceTwins() {
		ip := dev.IP().Unmap()
		if ip.IsValid() && ip != w.clientIP && !seen[ip] {
			localAddrs = append(localAddrs, ip)
			seen[ip] = true
		}
	}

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
	w.tnet = tnet
	w.boundIPs = seen
	w.activeListeners = make(map[string]func())
	w.devGroups = make(map[string]*deviceConnGroup)
	w.running = true
	w.mu.Unlock()

	w.reconcileLocked(ctx)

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
	w.syncMu.Lock()
	defer w.syncMu.Unlock()

	w.mu.Lock()
	if !w.running || w.tnet == nil {
		w.mu.Unlock()
		return
	}
	ctx := w.runCtx
	w.mu.Unlock()

	w.reconcileLocked(ctx)
}

func (w *WireGuardServer) reconcileLocked(ctx context.Context) {
	type desiredItem struct {
		dev   DeviceTwin
		proto string
	}

	desiredIPs := map[netip.Addr]bool{w.serverIP: true}
	desiredGroups := make(map[string]bool)
	desiredListeners := make(map[string]desiredItem)

	for _, dev := range w.registry.DeviceTwins() {
		ip := dev.IP().Unmap()
		if !ip.IsValid() || ip == w.clientIP {
			continue
		}
		desiredIPs[ip] = true
		desiredGroups[deviceGroupKey(dev.ID(), ip)] = true
		for _, proto := range []string{"ssh", "smb", "winrm_http", "winrm_https", "dcom_epmap", "dcom_wmi", "https", "snmp"} {
			if !DeviceServiceEnabled(dev, proto) {
				continue
			}
			key := listenerKey(dev.ID(), ip, proto)
			desiredListeners[key] = desiredItem{dev: dev, proto: proto}
		}
	}

	w.mu.Lock()
	tnet := w.tnet
	if !w.running || tnet == nil {
		w.mu.Unlock()
		return
	}

	// 1. Collect listeners to close (disabled services or removed devices).
	var listenersToClose []func()
	for key, closer := range w.activeListeners {
		if _, keep := desiredListeners[key]; !keep {
			listenersToClose = append(listenersToClose, closer)
			delete(w.activeListeners, key)
		}
	}

	// 2. Collect removed device connection groups to cancel and force-close.
	var groupsToClose []*deviceConnGroup
	for gKey, grp := range w.devGroups {
		if !desiredGroups[gKey] {
			groupsToClose = append(groupsToClose, grp)
			delete(w.devGroups, gKey)
		}
	}

	// 3. Collect removed IPs to strip from gVisor NIC 1 after sockets close.
	var ipsToRemove []netip.Addr
	for ip := range w.boundIPs {
		if ip == w.serverIP {
			continue
		}
		if !desiredIPs[ip] {
			ipsToRemove = append(ipsToRemove, ip)
			delete(w.boundIPs, ip)
		}
	}
	w.mu.Unlock()

	// Tear down removed listeners and established connections outside w.mu.
	for _, closer := range listenersToClose {
		closer()
	}
	for _, grp := range groupsToClose {
		grp.CloseAll()
	}
	for _, ip := range ipsToRemove {
		if err := tnet.RemoveAddr(ip); err != nil {
			w.logger.Warn("wg netstack failed to remove virtual IP", "ip", ip.String(), "err", err)
		}
	}

	// 4. Add any newly registered virtual IPs to gVisor NIC 1 in-place.
	w.mu.Lock()
	var ipsToAdd []netip.Addr
	for ip := range desiredIPs {
		if !w.boundIPs[ip] {
			ipsToAdd = append(ipsToAdd, ip)
		}
	}
	w.mu.Unlock()

	for _, ip := range ipsToAdd {
		if err := tnet.AddAddr(ip); err != nil {
			w.logger.Warn("wg netstack failed to add virtual IP", "ip", ip.String(), "err", err)
			continue
		}
		w.mu.Lock()
		w.boundIPs[ip] = true
		w.mu.Unlock()
	}

	// 5. Bind newly desired protocol listeners with per-device connection groups.
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.running || w.tnet == nil {
		return
	}

	for key, item := range desiredListeners {
		if _, exists := w.activeListeners[key]; exists {
			continue
		}
		ip := item.dev.IP().Unmap()
		if !w.boundIPs[ip] {
			continue
		}
		gKey := deviceGroupKey(item.dev.ID(), ip)
		grp := w.devGroups[gKey]
		if grp == nil {
			grp = newDeviceConnGroup(ctx)
			w.devGroups[gKey] = grp
		}
		closer := w.bindProtocolOnNetstack(grp, w.tnet, item.dev, item.proto)
		if closer != nil {
			w.activeListeners[key] = closer
		}
	}
}

func (w *WireGuardServer) bindProtocolOnNetstack(grp *deviceConnGroup, tnet *WGNet, dev DeviceTwin, proto string) func() {
	ip := dev.IP().Unmap()
	if !ip.IsValid() {
		return nil
	}
	devCtx := grp.Context()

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
				tc, ok := grp.Track(c)
				if !ok {
					continue
				}
				go func(conn net.Conn) {
					defer conn.Close()
					if w.netRouter != nil {
						w.netRouter.DispatchSSH(devCtx, d, conn)
					} else {
						_ = d.HandleSSH(devCtx, conn)
					}
				}(tc)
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
				tc, ok := grp.Track(c)
				if !ok {
					continue
				}
				go func(conn net.Conn) {
					defer conn.Close()
					if w.netRouter != nil {
						w.netRouter.DispatchSMB(devCtx, d, sd, conn)
					} else {
						_ = sd.HandleSMB(devCtx, conn)
					}
				}(tc)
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
				tc, ok := grp.Track(c)
				if !ok {
					continue
				}
				go func(conn net.Conn) {
					defer conn.Close()
					if w.netRouter != nil {
						w.netRouter.DispatchDCOM(devCtx, d, dd, conn, p)
					} else {
						_ = dd.HandleDCOM(devCtx, conn, p)
					}
				}(tc)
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
			BaseContext:       func(net.Listener) context.Context { return devCtx },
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
			BaseContext:       func(net.Listener) context.Context { return devCtx },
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
			BaseContext:       func(net.Listener) context.Context { return devCtx },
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
						resp, dErr = w.netRouter.DispatchSNMP(devCtx, d, raddr.String(), payload)
					} else {
						resp, dErr = d.HandleSNMP(devCtx, payload)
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

// Net returns the underlying gVisor userspace netstack handle (used in tests and diagnostics).
func (w *WireGuardServer) Net() *WGNet {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.tnet
}

// Shutdown stops all userspace netstack listeners, closes active connections, and closes the WireGuard device.
func (w *WireGuardServer) Shutdown() {
	w.syncMu.Lock()
	defer w.syncMu.Unlock()

	w.mu.Lock()
	active := w.activeListeners
	w.activeListeners = make(map[string]func())
	groups := w.devGroups
	w.devGroups = make(map[string]*deviceConnGroup)
	w.boundIPs = make(map[netip.Addr]bool)
	wgDev := w.wgDev
	w.wgDev = nil
	w.tnet = nil
	w.running = false
	w.mu.Unlock()

	for _, fn := range active {
		fn()
	}
	for _, grp := range groups {
		grp.CloseAll()
	}
	if wgDev != nil {
		wgDev.Close()
	}
}

func deviceGroupKey(devID string, ip netip.Addr) string {
	return strings.ToLower(strings.TrimSpace(devID)) + "|" + ip.Unmap().String()
}

// DeriveTunnelIPs computes the reserved WireGuard server gateway IP and client peer IP for prefix.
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

package core

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
)

// NetRouter dispatches L4/L7 device protocol traffic (SSH, SNMP, Device HTTPS, SMB, WinRM)
// to DeviceTwins using either Tier 1 Linux local-route dedicated-IP listeners or
// localhost port-offset fallback (for non-DedicatedIPOnly devices).
type NetRouter struct {
	cidr           netip.Prefix
	enableNetRoute bool
	sshPort        int
	snmpPort       int
	httpsPort      int
	smbPort        int
	winrmHTTPPort  int
	winrmHTTPSPort int
	dcomEpmapPort  int
	dcomWMIPort    int
	basePort       int

	registry *Registry
	faults   *FaultEngine
	store    *store.Store
	ca       *CA
	logger   *slog.Logger

	mu              sync.Mutex
	runCtx          context.Context
	activeListeners map[string]func() // key: "<deviceID>|<ip>|<proto>"
	closers         []func()
	tier1Mode       bool
	started         bool
}

// NetRouterConfig configures the NetRouter listeners.
type NetRouterConfig struct {
	CIDR           netip.Prefix
	EnableNetRoute bool
	SSHPort        int
	SNMPPort       int
	HTTPSPort      int
	SMBPort        int
	WinRMHTTPPort  int
	WinRMHTTPSPort int
	DCOMEpmapPort  int
	DCOMWMIPort    int
	BasePort       int
}

// NewNetRouter creates a device network dispatcher.
func NewNetRouter(cfg NetRouterConfig, registry *Registry, faults *FaultEngine, st *store.Store, ca *CA, logger *slog.Logger) *NetRouter {
	if logger == nil {
		logger = slog.Default()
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
	if cfg.BasePort == 0 {
		cfg.BasePort = 22000
	}
	return &NetRouter{
		cidr:            cfg.CIDR,
		enableNetRoute:  cfg.EnableNetRoute,
		sshPort:         cfg.SSHPort,
		snmpPort:        cfg.SNMPPort,
		httpsPort:       cfg.HTTPSPort,
		smbPort:         cfg.SMBPort,
		winrmHTTPPort:   cfg.WinRMHTTPPort,
		winrmHTTPSPort:  cfg.WinRMHTTPSPort,
		dcomEpmapPort:   cfg.DCOMEpmapPort,
		dcomWMIPort:     cfg.DCOMWMIPort,
		basePort:        cfg.BasePort,
		registry:        registry,
		faults:          faults,
		store:           st,
		ca:              ca,
		logger:          logger,
		activeListeners: make(map[string]func()),
	}
}

// Start attempts Tier 1 local route + dedicated-IP listeners on Linux when enabled,
// and falls back to per-device port-offset listeners on 127.0.0.1 for non-dedicated-IP devices otherwise.
func (nr *NetRouter) Start(ctx context.Context) error {
	nr.mu.Lock()
	nr.runCtx = ctx
	nr.started = true
	nr.mu.Unlock()

	if nr.registry != nil {
		nr.registry.AddDeviceObserver(func() {
			nr.SyncDevices()
		})
	}

	if nr.enableNetRoute && runtime.GOOS == "linux" {
		if err := nr.tryStartTier1(ctx); err == nil {
			nr.mu.Lock()
			nr.tier1Mode = true
			nr.mu.Unlock()
			nr.SyncDevices()
			nr.logger.Info("virtual device network active (Tier 1 local route)", "cidr", nr.cidr.String())
			return nil
		} else {
			nr.logger.Warn("Tier 1 local route unavailable; falling back to localhost port-offset addressing for compatible devices", "reason", err)
		}
	}

	return nr.startFallbackListeners(ctx)
}

// Tier1Active reports whether Linux kernel local-route dedicated-IP mode is active.
func (nr *NetRouter) Tier1Active() bool {
	nr.mu.Lock()
	defer nr.mu.Unlock()
	return nr.tier1Mode
}

// SyncDevices reconciles per-device dedicated-IP listeners when Tier 1 mode is active.
// Disabling a service (e.g., sshd) immediately closes its listener so probes receive TCP RST.
func (nr *NetRouter) SyncDevices() {
	nr.mu.Lock()
	if !nr.started || !nr.tier1Mode {
		nr.mu.Unlock()
		return
	}
	ctx := nr.runCtx
	nr.mu.Unlock()

	desired := make(map[string]struct {
		dev   DeviceTwin
		proto string
	})
	for _, dev := range nr.registry.DeviceTwins() {
		if !dev.IP().IsValid() {
			continue
		}
		for _, proto := range []string{"ssh", "snmp", "https", "smb", "winrm_http", "winrm_https", "dcom_epmap", "dcom_wmi"} {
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

	nr.mu.Lock()
	// Close any listeners that are no longer desired.
	for key, closer := range nr.activeListeners {
		if _, keep := desired[key]; !keep {
			closer()
			delete(nr.activeListeners, key)
		}
	}
	// Open newly desired listeners.
	for key, item := range desired {
		if _, exists := nr.activeListeners[key]; exists {
			continue
		}
		closer, err := nr.bindTier1Listener(ctx, item.dev, item.proto)
		if err != nil {
			nr.logger.Warn("failed to bind Tier 1 device listener",
				"device", item.dev.ID(), "ip", item.dev.IP().String(), "proto", item.proto, "err", err)
			continue
		}
		if closer != nil {
			nr.activeListeners[key] = closer
		}
	}
	nr.mu.Unlock()
}

// Shutdown closes all active device protocol listeners.
func (nr *NetRouter) Shutdown() {
	nr.mu.Lock()
	closers := nr.closers
	nr.closers = nil
	active := nr.activeListeners
	nr.activeListeners = make(map[string]func())
	nr.started = false
	nr.mu.Unlock()

	for _, fn := range closers {
		fn()
	}
	for _, fn := range active {
		fn()
	}
}

func (nr *NetRouter) tryStartTier1(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, "ip", "route", "add", "local", nr.cidr.String(), "dev", "lo")
	if out, err := cmd.CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if !strings.Contains(strings.ToLower(msg), "file exists") {
			return fmt.Errorf("ip route add local %s dev lo: %w (%s)", nr.cidr.String(), err, msg)
		}
	}
	return nil
}

func (nr *NetRouter) bindTier1Listener(ctx context.Context, dev DeviceTwin, proto string) (func(), error) {
	ipStr := dev.IP().String()
	switch proto {
	case "ssh":
		ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", ipStr, nr.sshPort))
		if err != nil {
			return nil, err
		}
		go nr.acceptSSHLoop(ctx, ln, dev)
		return func() { _ = ln.Close() }, nil

	case "smb":
		smbDev, ok := dev.(SMBTwin)
		if !ok {
			return nil, nil
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", ipStr, nr.smbPort))
		if err != nil {
			return nil, err
		}
		go nr.acceptSMBLoop(ctx, ln, dev, smbDev)
		return func() { _ = ln.Close() }, nil

	case "snmp":
		pc, err := net.ListenPacket("udp", fmt.Sprintf("%s:%d", ipStr, nr.snmpPort))
		if err != nil {
			return nil, err
		}
		go nr.acceptSNMPLoop(ctx, pc, dev)
		return func() { _ = pc.Close() }, nil

	case "https":
		ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", ipStr, nr.httpsPort))
		if err != nil {
			return nil, err
		}
		return nr.serveDeviceHTTPListener(dev, ln, true), nil

	case "winrm_http":
		winrmDev, ok := dev.(WinRMTwin)
		if !ok {
			return nil, nil
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", ipStr, nr.winrmHTTPPort))
		if err != nil {
			return nil, err
		}
		return nr.serveWinRMListener(dev, winrmDev, "winrm", ln, false), nil

	case "winrm_https":
		winrmDev, ok := dev.(WinRMTwin)
		if !ok {
			return nil, nil
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", ipStr, nr.winrmHTTPSPort))
		if err != nil {
			return nil, err
		}
		return nr.serveWinRMListener(dev, winrmDev, "winrm_https", ln, true), nil

	case "dcom_epmap":
		dcomDev, ok := dev.(DCOMTwin)
		if !ok {
			return nil, nil
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", ipStr, nr.dcomEpmapPort))
		if err != nil {
			return nil, err
		}
		go nr.acceptDCOMLoop(ctx, ln, dev, dcomDev, nr.dcomEpmapPort)
		return func() { _ = ln.Close() }, nil

	case "dcom_wmi":
		dcomDev, ok := dev.(DCOMTwin)
		if !ok {
			return nil, nil
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", ipStr, nr.dcomWMIPort))
		if err != nil {
			return nil, err
		}
		go nr.acceptDCOMLoop(ctx, ln, dev, dcomDev, nr.dcomWMIPort)
		return func() { _ = ln.Close() }, nil

	default:
		return nil, nil
	}
}

func (nr *NetRouter) serveDeviceHTTPListener(dev DeviceTwin, ln net.Listener, useTLS bool) func() {
	devCopy := dev
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nr.DispatchDeviceHTTP(devCopy, w, r)
		}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	serveLn := ln
	if useTLS && nr.ca != nil {
		serveLn = tls.NewListener(ln, nr.ca.TLSConfig())
	}
	go func() {
		_ = srv.Serve(serveLn)
	}()
	return func() {
		_ = srv.Close()
		_ = ln.Close()
	}
}

func (nr *NetRouter) serveWinRMListener(dev DeviceTwin, winrmDev WinRMTwin, proto string, ln net.Listener, useTLS bool) func() {
	devCopy := dev
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nr.DispatchWinRM(devCopy, winrmDev, proto, w, r)
		}),
		ReadHeaderTimeout: 15 * time.Second,
	}
	serveLn := ln
	if useTLS && nr.ca != nil {
		serveLn = tls.NewListener(ln, nr.ca.TLSConfig())
	}
	go func() {
		_ = srv.Serve(serveLn)
	}()
	return func() {
		_ = srv.Close()
		_ = ln.Close()
	}
}

func (nr *NetRouter) startFallbackListeners(ctx context.Context) error {
	devices := nr.registry.DeviceTwins()
	for idx, dev := range devices {
		// DedicatedIPOnly devices (such as Windows endpoints) never use alternate localhost ports;
		// they are exposed exclusively on their dedicated virtual IP (Tier 1 or Tier 2 WireGuard).
		if IsDedicatedIPOnly(dev) {
			nr.logger.Info("skipping localhost fallback ports for dedicated-IP device (use Tier 1 local route or Tier 2 WireGuard virtual IP)",
				"device", dev.ID(), "vendor", dev.Vendor(), "ip", dev.IP().String())
			continue
		}

		offset := nr.basePort + idx*10

		// Fallback SSH listener
		if DeviceServiceEnabled(dev, "ssh") {
			if sshLn, err := listenWithFallback("tcp", fmt.Sprintf("127.0.0.1:%d", offset)); err == nil {
				addr := sshLn.Addr().String()
				nr.registry.SetDeviceFallbackPort(dev.ID(), "ssh", addr)
				nr.mu.Lock()
				nr.closers = append(nr.closers, func() { _ = sshLn.Close() })
				nr.mu.Unlock()
				go nr.acceptSSHLoop(ctx, sshLn, dev)
			} else {
				nr.logger.Warn("failed to bind fallback SSH listener", "device", dev.ID(), "err", err)
			}
		}

		// Fallback Device HTTPS listener
		if DeviceServiceEnabled(dev, "https") {
			if httpsLn, err := listenWithFallback("tcp", fmt.Sprintf("127.0.0.1:%d", offset+1)); err == nil {
				addr := httpsLn.Addr().String()
				nr.registry.SetDeviceFallbackPort(dev.ID(), "https", addr)
				closer := nr.serveDeviceHTTPListener(dev, httpsLn, true)
				nr.mu.Lock()
				nr.closers = append(nr.closers, closer)
				nr.mu.Unlock()
			}
		}

		// Fallback SNMP UDP listener
		if DeviceServiceEnabled(dev, "snmp") {
			if snmpPC, err := listenPacketWithFallback("udp", fmt.Sprintf("127.0.0.1:%d", offset+2)); err == nil {
				addr := snmpPC.LocalAddr().String()
				nr.registry.SetDeviceFallbackPort(dev.ID(), "snmp", addr)
				nr.mu.Lock()
				nr.closers = append(nr.closers, func() { _ = snmpPC.Close() })
				nr.mu.Unlock()
				go nr.acceptSNMPLoop(ctx, snmpPC, dev)
			}
		}
	}
	return nil
}

func listenWithFallback(network, addr string) (net.Listener, error) {
	ln, err := net.Listen(network, addr)
	if err == nil {
		return ln, nil
	}
	return net.Listen(network, "127.0.0.1:0")
}

func listenPacketWithFallback(network, addr string) (net.PacketConn, error) {
	pc, err := net.ListenPacket(network, addr)
	if err == nil {
		return pc, nil
	}
	return net.ListenPacket(network, "127.0.0.1:0")
}

func (nr *NetRouter) acceptSSHLoop(ctx context.Context, ln net.Listener, pinned DeviceTwin) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			dev := pinned
			if dev == nil {
				dev = nr.resolveDeviceFromAddr(c.LocalAddr())
			}
			if dev == nil {
				nr.logger.Debug("ssh connection to unassigned virtual ip", "local_addr", c.LocalAddr().String())
				return
			}
			nr.DispatchSSH(ctx, dev, c)
		}(conn)
	}
}

func (nr *NetRouter) acceptSMBLoop(ctx context.Context, ln net.Listener, dev DeviceTwin, smbDev SMBTwin) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			nr.DispatchSMB(ctx, dev, smbDev, c)
		}(conn)
	}
}

func (nr *NetRouter) acceptSNMPLoop(ctx context.Context, pc net.PacketConn, pinned DeviceTwin) {
	buf := make([]byte, 65535)
	for {
		n, remoteAddr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		pdu := make([]byte, n)
		copy(pdu, buf[:n])
		go func(payload []byte, raddr net.Addr) {
			dev := pinned
			if dev == nil {
				dev = nr.resolveDeviceFromAddr(pc.LocalAddr())
				if dev == nil {
					for _, candidate := range nr.registry.DeviceTwins() {
						dev = candidate
						break
					}
				}
			}
			if dev == nil {
				return
			}
			resp, err := nr.DispatchSNMP(ctx, dev, raddr.String(), payload)
			if err != nil || len(resp) == 0 {
				return
			}
			_, _ = pc.WriteTo(resp, raddr)
		}(pdu, remoteAddr)
	}
}

func safeRemoteAddr(conn net.Conn) string {
	if conn == nil {
		return ""
	}
	if addr := conn.RemoteAddr(); addr != nil {
		return addr.String()
	}
	return ""
}

// DispatchSSH applies L4 fault injection, records an audit entry, and invokes dev.HandleSSH.
func (nr *NetRouter) DispatchSSH(ctx context.Context, dev DeviceTwin, conn net.Conn) {
	start := time.Now()
	remoteAddr := safeRemoteAddr(conn)
	var faultDesc string
	if nr.faults != nil {
		drop, desc := nr.faults.ApplyL4(ctx, dev.ID())
		faultDesc = desc
		if drop {
			nr.recordDeviceAudit(ctx, "ssh", dev, "CONNECT", "/ssh", remoteAddr, 503, time.Since(start), faultDesc)
			return
		}
	}
	err := dev.HandleSSH(ctx, conn)
	status := 200
	if err != nil {
		status = 500
	}
	nr.recordDeviceAudit(ctx, "ssh", dev, "CONNECT", "/ssh", remoteAddr, status, time.Since(start), faultDesc)
}

// DispatchSMB applies L4 fault injection, records an audit entry, and invokes smbDev.HandleSMB.
func (nr *NetRouter) DispatchSMB(ctx context.Context, dev DeviceTwin, smbDev SMBTwin, conn net.Conn) {
	start := time.Now()
	remoteAddr := safeRemoteAddr(conn)
	var faultDesc string
	if nr.faults != nil {
		drop, desc := nr.faults.ApplyL4(ctx, dev.ID())
		faultDesc = desc
		if drop {
			nr.recordDeviceAudit(ctx, "smb", dev, "CONNECT", "/smb", remoteAddr, 503, time.Since(start), faultDesc)
			return
		}
	}
	err := smbDev.HandleSMB(ctx, conn)
	status := 200
	if err != nil {
		status = 500
	}
	nr.recordDeviceAudit(ctx, "smb", dev, "CONNECT", "/smb", remoteAddr, status, time.Since(start), faultDesc)
}

func (nr *NetRouter) acceptDCOMLoop(ctx context.Context, ln net.Listener, dev DeviceTwin, dcomDev DCOMTwin, port int) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			nr.DispatchDCOM(ctx, dev, dcomDev, c, port)
		}(conn)
	}
}

// DispatchDCOM applies L4 fault injection, records an audit entry, and invokes dcomDev.HandleDCOM.
func (nr *NetRouter) DispatchDCOM(ctx context.Context, dev DeviceTwin, dcomDev DCOMTwin, conn net.Conn, port int) {
	start := time.Now()
	remoteAddr := safeRemoteAddr(conn)
	path := fmt.Sprintf("/dcom/%d", port)
	var faultDesc string
	if nr.faults != nil {
		drop, desc := nr.faults.ApplyL4(ctx, dev.ID())
		faultDesc = desc
		if drop {
			nr.recordDeviceAudit(ctx, "dcom", dev, "CONNECT", path, remoteAddr, 503, time.Since(start), faultDesc)
			return
		}
	}
	err := dcomDev.HandleDCOM(ctx, conn, port)
	status := 200
	if err != nil {
		status = 500
	}
	nr.recordDeviceAudit(ctx, "dcom", dev, "CONNECT", path, remoteAddr, status, time.Since(start), faultDesc)
}

// DispatchSNMP applies L4 fault injection, records an audit entry, and invokes dev.HandleSNMP.
func (nr *NetRouter) DispatchSNMP(ctx context.Context, dev DeviceTwin, remoteAddr string, pdu []byte) ([]byte, error) {
	start := time.Now()
	var faultDesc string
	if nr.faults != nil {
		drop, desc := nr.faults.ApplyL4(ctx, dev.ID())
		faultDesc = desc
		if drop {
			nr.recordDeviceAudit(ctx, "snmp", dev, "PDU", "/snmp", remoteAddr, 503, time.Since(start), faultDesc)
			return nil, nil
		}
	}
	resp, err := dev.HandleSNMP(ctx, pdu)
	status := 200
	if err != nil {
		status = 500
	}
	nr.recordDeviceAudit(ctx, "snmp", dev, "PDU", "/snmp", remoteAddr, status, time.Since(start), faultDesc)
	return resp, err
}

// DispatchDeviceHTTP applies HTTP fault injection, records an audit entry, and invokes dev.HandleHTTP.
func (nr *NetRouter) DispatchDeviceHTTP(dev DeviceTwin, w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	bodySnapshot := snapshotRequestBody(r)
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}

	var faultDesc string
	if nr.faults != nil {
		handled, desc := nr.faults.ApplyHTTP(r.Context(), dev.ID(), rec, r)
		faultDesc = desc
		if handled {
			nr.recordDeviceAudit(r.Context(), "https", dev, r.Method, r.URL.Path, r.RemoteAddr, rec.status, time.Since(start), faultDesc)
			return
		}
	}
	dev.HandleHTTP(rec, r)
	_ = bodySnapshot
	nr.recordDeviceAudit(r.Context(), "https", dev, r.Method, r.URL.Path, r.RemoteAddr, rec.status, time.Since(start), faultDesc)
}

// DispatchWinRM applies HTTP fault injection, records an audit entry, and invokes winrmDev.HandleWinRM.
func (nr *NetRouter) DispatchWinRM(dev DeviceTwin, winrmDev WinRMTwin, proto string, w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	bodySnapshot := snapshotRequestBody(r)
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}

	var faultDesc string
	if nr.faults != nil {
		handled, desc := nr.faults.ApplyHTTP(r.Context(), dev.ID(), rec, r)
		faultDesc = desc
		if handled {
			nr.recordDeviceAudit(r.Context(), proto, dev, r.Method, r.URL.Path, r.RemoteAddr, rec.status, time.Since(start), faultDesc)
			return
		}
	}
	winrmDev.HandleWinRM(rec, r)
	_ = bodySnapshot
	nr.recordDeviceAudit(r.Context(), proto, dev, r.Method, r.URL.Path, r.RemoteAddr, rec.status, time.Since(start), faultDesc)
}

func (nr *NetRouter) resolveDeviceFromAddr(addr net.Addr) DeviceTwin {
	if addr == nil {
		return nil
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return nil
	}
	dev, _ := nr.registry.LookupDeviceByIP(ip)
	return dev
}

func (nr *NetRouter) recordDeviceAudit(ctx context.Context, proto string, dev DeviceTwin, method, path, remoteAddr string, status int, dur time.Duration, fault string) {
	if nr.store == nil {
		return
	}
	_ = nr.store.RecordAudit(ctx, store.AuditEntry{
		Protocol:     proto,
		Twin:         dev.ID(),
		Method:       method,
		Host:         dev.IP().String(),
		Path:         path,
		RemoteAddr:   remoteAddr,
		StatusCode:   status,
		DurationMs:   dur.Milliseconds(),
		FaultApplied: fault,
	})
}

func listenerKey(devID string, ip netip.Addr, proto string) string {
	return strings.ToLower(devID) + "|" + ip.String() + "|" + proto
}

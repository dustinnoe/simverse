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

// NetRouter dispatches L4/L7 device protocol traffic (SSH, SNMP, Device HTTPS) to DeviceTwins
// using either Tier 1 Linux local-route + LocalAddr() dispatch or localhost port-offset fallback.
type NetRouter struct {
	cidr           netip.Prefix
	enableNetRoute bool
	sshPort        int
	snmpPort       int
	httpsPort      int
	basePort       int

	registry *Registry
	faults   *FaultEngine
	store    *store.Store
	ca       *CA
	logger   *slog.Logger

	mu        sync.Mutex
	closers   []func()
	tier1Mode bool
}

// NetRouterConfig configures the NetRouter listeners.
type NetRouterConfig struct {
	CIDR           netip.Prefix
	EnableNetRoute bool
	SSHPort        int
	SNMPPort       int
	HTTPSPort      int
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
	if cfg.BasePort == 0 {
		cfg.BasePort = 22000
	}
	return &NetRouter{
		cidr:           cfg.CIDR,
		enableNetRoute: cfg.EnableNetRoute,
		sshPort:        cfg.SSHPort,
		snmpPort:       cfg.SNMPPort,
		httpsPort:      cfg.HTTPSPort,
		basePort:       cfg.BasePort,
		registry:       registry,
		faults:         faults,
		store:          st,
		ca:             ca,
		logger:         logger,
	}
}

// Start attempts Tier 1 local route + wildcard listeners on Linux when enabled,
// and falls back to per-device port-offset listeners on 127.0.0.1 otherwise.
func (nr *NetRouter) Start(ctx context.Context) error {
	if nr.enableNetRoute && runtime.GOOS == "linux" {
		if err := nr.tryStartTier1(ctx); err == nil {
			nr.mu.Lock()
			nr.tier1Mode = true
			nr.mu.Unlock()
			nr.logger.Info("virtual device network active (Tier 1 local route)", "cidr", nr.cidr.String())
			return nil
		} else {
			nr.logger.Warn("Tier 1 local route unavailable; falling back to localhost port-offset addressing", "reason", err)
		}
	}

	return nr.startFallbackListeners(ctx)
}

// Tier1Active reports whether Linux kernel local-route LocalAddr() mode is active.
func (nr *NetRouter) Tier1Active() bool {
	nr.mu.Lock()
	defer nr.mu.Unlock()
	return nr.tier1Mode
}

// Shutdown closes all active device protocol listeners.
func (nr *NetRouter) Shutdown() {
	nr.mu.Lock()
	closers := nr.closers
	nr.closers = nil
	nr.mu.Unlock()
	for _, fn := range closers {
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

	sshLn, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", nr.sshPort))
	if err != nil {
		return fmt.Errorf("listen ssh :%d: %w", nr.sshPort, err)
	}
	snmpPC, err := net.ListenPacket("udp", fmt.Sprintf("0.0.0.0:%d", nr.snmpPort))
	if err != nil {
		_ = sshLn.Close()
		return fmt.Errorf("listen snmp :%d: %w", nr.snmpPort, err)
	}

	nr.mu.Lock()
	nr.closers = append(nr.closers,
		func() { _ = sshLn.Close() },
		func() { _ = snmpPC.Close() },
	)
	nr.mu.Unlock()

	go nr.acceptSSHLoop(ctx, sshLn, nil)
	go nr.acceptSNMPLoop(ctx, snmpPC, nil)
	return nil
}

func (nr *NetRouter) startFallbackListeners(ctx context.Context) error {
	devices := nr.registry.DeviceTwins()
	for idx, dev := range devices {
		offset := nr.basePort + idx*10

		// Fallback SSH listener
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

		// Fallback Device HTTPS listener
		if httpsLn, err := listenWithFallback("tcp", fmt.Sprintf("127.0.0.1:%d", offset+1)); err == nil {
			addr := httpsLn.Addr().String()
			nr.registry.SetDeviceFallbackPort(dev.ID(), "https", addr)
			var srv *http.Server
			devCopy := dev
			srv = &http.Server{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					nr.DispatchDeviceHTTP(devCopy, w, r)
				}),
				ReadHeaderTimeout: 10 * time.Second,
			}
			tlsLn := httpsLn
			if nr.ca != nil {
				tlsLn = tls.NewListener(httpsLn, nr.ca.TLSConfig())
			}
			nr.mu.Lock()
			nr.closers = append(nr.closers, func() { _ = srv.Close() })
			nr.mu.Unlock()
			go func() {
				_ = srv.Serve(tlsLn)
			}()
		}

		// Fallback SNMP UDP listener
		if snmpPC, err := listenPacketWithFallback("udp", fmt.Sprintf("127.0.0.1:%d", offset+2)); err == nil {
			addr := snmpPC.LocalAddr().String()
			nr.registry.SetDeviceFallbackPort(dev.ID(), "snmp", addr)
			nr.mu.Lock()
			nr.closers = append(nr.closers, func() { _ = snmpPC.Close() })
			nr.mu.Unlock()
			go nr.acceptSNMPLoop(ctx, snmpPC, dev)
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
				// Pick first registered device with SNMP or matching local IP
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

// DispatchSSH applies L4 fault injection, records an audit entry, and invokes dev.HandleSSH.
func (nr *NetRouter) DispatchSSH(ctx context.Context, dev DeviceTwin, conn net.Conn) {
	start := time.Now()
	var faultDesc string
	if nr.faults != nil {
		drop, desc := nr.faults.ApplyL4(ctx, dev.ID())
		faultDesc = desc
		if drop {
			nr.recordDeviceAudit(ctx, "ssh", dev, "CONNECT", "/ssh", conn.RemoteAddr().String(), 503, time.Since(start), faultDesc)
			return
		}
	}
	err := dev.HandleSSH(ctx, conn)
	status := 200
	if err != nil {
		status = 500
	}
	nr.recordDeviceAudit(ctx, "ssh", dev, "CONNECT", "/ssh", conn.RemoteAddr().String(), status, time.Since(start), faultDesc)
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

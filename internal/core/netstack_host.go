package core

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// NetstackPorts holds the virtual device protocol ports bound on the gVisor userspace netstack.
type NetstackPorts struct {
	SSHPort        int
	SNMPPort       int
	HTTPSPort      int
	SMBPort        int
	WinRMHTTPPort  int
	WinRMHTTPSPort int
	DCOMEpmapPort  int
	DCOMWMIPort    int
}

func (p NetstackPorts) withDefaults() NetstackPorts {
	if p.SSHPort == 0 {
		p.SSHPort = 22
	}
	if p.SNMPPort == 0 {
		p.SNMPPort = 161
	}
	if p.HTTPSPort == 0 {
		p.HTTPSPort = 443
	}
	if p.SMBPort == 0 {
		p.SMBPort = 445
	}
	if p.WinRMHTTPPort == 0 {
		p.WinRMHTTPPort = 5985
	}
	if p.WinRMHTTPSPort == 0 {
		p.WinRMHTTPSPort = 5986
	}
	if p.DCOMEpmapPort == 0 {
		p.DCOMEpmapPort = 135
	}
	if p.DCOMWMIPort == 0 {
		p.DCOMWMIPort = 49152
	}
	return p
}

// netstackHost manages virtual device IPs, protocol listeners, and connection groups
// on top of a WGNet gVisor netstack. Shared by both WireGuardServer and TUNServer.
type netstackHost struct {
	tag       string
	ports     NetstackPorts
	registry  *Registry
	netRouter *NetRouter
	topology  *TopologyEngine
	ca        *CA
	logger    *slog.Logger
	serverIP  netip.Addr
	clientIP  netip.Addr

	syncMu          sync.Mutex
	mu              sync.Mutex
	runCtx          context.Context
	tnet            *WGNet
	boundIPs        map[netip.Addr]bool
	activeListeners map[string]func()
	devGroups       map[string]*deviceConnGroup
	running         bool
	observerAdded   bool
	topoObsAdded    bool
}

func newNetstackHost(tag string, ports NetstackPorts, registry *Registry, nr *NetRouter, ca *CA, logger *slog.Logger, serverIP, clientIP netip.Addr) *netstackHost {
	if logger == nil {
		logger = slog.Default()
	}
	return &netstackHost{
		tag:             tag,
		ports:           ports.withDefaults(),
		registry:        registry,
		netRouter:       nr,
		ca:              ca,
		logger:          logger,
		serverIP:        serverIP,
		clientIP:        clientIP,
		boundIPs:        make(map[netip.Addr]bool),
		activeListeners: make(map[string]func()),
		devGroups:       make(map[string]*deviceConnGroup),
	}
}

// SetTopology wires a multi-hop TopologyEngine to this netstackHost and any live WGNet.
func (h *netstackHost) SetTopology(t *TopologyEngine) {
	h.syncMu.Lock()
	defer h.syncMu.Unlock()

	h.mu.Lock()
	h.topology = t
	tnet := h.tnet
	running := h.running
	ctx := h.runCtx
	addTopoObs := t != nil && !h.topoObsAdded
	if addTopoObs {
		h.topoObsAdded = true
	}
	h.mu.Unlock()

	if tnet != nil {
		tnet.SetTopology(t)
	}
	if addTopoObs {
		t.AddObserver(func() {
			h.SyncDevices()
		})
	}
	if running && tnet != nil {
		h.reconcileLocked(ctx)
	}
}

func (h *netstackHost) initialAddrs() ([]netip.Addr, map[netip.Addr]bool) {
	localAddrs := []netip.Addr{h.serverIP}
	seen := map[netip.Addr]bool{h.serverIP: true}
	if h.registry != nil {
		for _, dev := range h.registry.DeviceTwins() {
			ip := dev.IP().Unmap()
			if ip.IsValid() && ip != h.clientIP && !seen[ip] {
				localAddrs = append(localAddrs, ip)
				seen[ip] = true
			}
		}
	}
	h.mu.Lock()
	topo := h.topology
	h.mu.Unlock()
	if topo != nil {
		for _, ip := range topo.ExtraLocalIPs() {
			ip = ip.Unmap()
			if ip.IsValid() && ip != h.clientIP && !seen[ip] {
				localAddrs = append(localAddrs, ip)
				seen[ip] = true
			}
		}
	}
	return localAddrs, seen
}

func (h *netstackHost) attach(ctx context.Context, tnet *WGNet, initialBound map[netip.Addr]bool) {
	h.syncMu.Lock()
	defer h.syncMu.Unlock()

	h.mu.Lock()
	h.runCtx = ctx
	h.tnet = tnet
	h.boundIPs = initialBound
	h.activeListeners = make(map[string]func())
	h.devGroups = make(map[string]*deviceConnGroup)
	h.running = true
	topo := h.topology
	addObs := !h.observerAdded
	h.observerAdded = true
	addTopoObs := topo != nil && !h.topoObsAdded
	if addTopoObs {
		h.topoObsAdded = true
	}
	h.mu.Unlock()

	if topo != nil {
		tnet.SetTopology(topo)
	}
	if addObs && h.registry != nil {
		h.registry.AddDeviceObserver(func() {
			h.SyncDevices()
		})
	}
	if addTopoObs {
		topo.AddObserver(func() {
			h.SyncDevices()
		})
	}

	h.reconcileLocked(ctx)
}

func (h *netstackHost) SyncDevices() {
	h.syncMu.Lock()
	defer h.syncMu.Unlock()

	h.mu.Lock()
	if !h.running || h.tnet == nil {
		h.mu.Unlock()
		return
	}
	ctx := h.runCtx
	h.mu.Unlock()

	h.reconcileLocked(ctx)
}

func (h *netstackHost) Net() *WGNet {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.tnet
}

func (h *netstackHost) Shutdown() {
	h.syncMu.Lock()
	defer h.syncMu.Unlock()

	h.mu.Lock()
	active := h.activeListeners
	h.activeListeners = make(map[string]func())
	groups := h.devGroups
	h.devGroups = make(map[string]*deviceConnGroup)
	h.boundIPs = make(map[netip.Addr]bool)
	h.tnet = nil
	h.running = false
	h.mu.Unlock()

	for _, fn := range active {
		fn()
	}
	for _, grp := range groups {
		grp.CloseAll()
	}
}

func (h *netstackHost) reconcileLocked(ctx context.Context) {
	type desiredItem struct {
		dev        DeviceTwin
		proto      string
		customPort *CustomPort
	}

	desiredIPs := map[netip.Addr]bool{h.serverIP: true}
	desiredGroups := make(map[string]bool)
	desiredListeners := make(map[string]desiredItem)

	if h.registry != nil {
		for _, dev := range h.registry.DeviceTwins() {
			ip := dev.IP().Unmap()
			if !ip.IsValid() || ip == h.clientIP {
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
			for _, cp := range DeviceCustomPorts(dev) {
				cpCopy := cp
				key := customListenerKey(dev.ID(), ip, cpCopy)
				desiredListeners[key] = desiredItem{dev: dev, proto: cpCopy.Name, customPort: &cpCopy}
			}
		}
	}

	h.mu.Lock()
	topo := h.topology
	h.mu.Unlock()
	if topo != nil {
		for _, ip := range topo.ExtraLocalIPs() {
			ip = ip.Unmap()
			if ip.IsValid() && ip != h.clientIP {
				desiredIPs[ip] = true
			}
		}
	}

	h.mu.Lock()
	tnet := h.tnet
	if !h.running || tnet == nil {
		h.mu.Unlock()
		return
	}

	var listenersToClose []func()
	for key, closer := range h.activeListeners {
		if _, keep := desiredListeners[key]; !keep {
			listenersToClose = append(listenersToClose, closer)
			delete(h.activeListeners, key)
		}
	}

	var groupsToClose []*deviceConnGroup
	for gKey, grp := range h.devGroups {
		if !desiredGroups[gKey] {
			groupsToClose = append(groupsToClose, grp)
			delete(h.devGroups, gKey)
		}
	}

	var ipsToRemove []netip.Addr
	for ip := range h.boundIPs {
		if ip == h.serverIP {
			continue
		}
		if !desiredIPs[ip] {
			ipsToRemove = append(ipsToRemove, ip)
			delete(h.boundIPs, ip)
		}
	}
	h.mu.Unlock()

	for _, closer := range listenersToClose {
		closer()
	}
	for _, grp := range groupsToClose {
		grp.CloseAll()
	}
	for _, ip := range ipsToRemove {
		if err := tnet.RemoveAddr(ip); err != nil {
			h.logger.Warn(h.tag+" netstack failed to remove virtual IP", "ip", ip.String(), "err", err)
		}
	}

	h.mu.Lock()
	var ipsToAdd []netip.Addr
	for ip := range desiredIPs {
		if !h.boundIPs[ip] {
			ipsToAdd = append(ipsToAdd, ip)
		}
	}
	h.mu.Unlock()

	for _, ip := range ipsToAdd {
		if err := tnet.AddAddr(ip); err != nil {
			h.logger.Warn(h.tag+" netstack failed to add virtual IP", "ip", ip.String(), "err", err)
			continue
		}
		h.mu.Lock()
		h.boundIPs[ip] = true
		h.mu.Unlock()
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.running || h.tnet == nil {
		return
	}

	for key, item := range desiredListeners {
		if _, exists := h.activeListeners[key]; exists {
			continue
		}
		ip := item.dev.IP().Unmap()
		if !h.boundIPs[ip] {
			continue
		}
		gKey := deviceGroupKey(item.dev.ID(), ip)
		grp := h.devGroups[gKey]
		if grp == nil {
			grp = newDeviceConnGroup(ctx)
			h.devGroups[gKey] = grp
		}
		var closer func()
		if item.customPort != nil {
			closer = h.bindCustomPort(grp, h.tnet, item.dev, *item.customPort)
		} else {
			closer = h.bindProtocol(grp, h.tnet, item.dev, item.proto)
		}
		if closer != nil {
			h.activeListeners[key] = closer
		}
	}
}

func (h *netstackHost) bindProtocol(grp *deviceConnGroup, tnet *WGNet, dev DeviceTwin, proto string) func() {
	ip := dev.IP().Unmap()
	if !ip.IsValid() {
		return nil
	}
	devCtx := grp.Context()

	switch proto {
	case "ssh":
		sshLn, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(ip, uint16(h.ports.SSHPort)))
		if err != nil {
			h.logger.Warn(h.tag+" netstack listen ssh failed", "device", dev.ID(), "ip", ip.String(), "err", err)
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
					if h.netRouter != nil {
						h.netRouter.DispatchSSH(devCtx, d, conn)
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
		smbLn, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(ip, uint16(h.ports.SMBPort)))
		if err != nil {
			h.logger.Warn(h.tag+" netstack listen smb failed", "device", dev.ID(), "ip", ip.String(), "err", err)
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
					if h.netRouter != nil {
						h.netRouter.DispatchSMB(devCtx, d, sd, conn)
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
		port := h.ports.DCOMEpmapPort
		if proto == "dcom_wmi" {
			port = h.ports.DCOMWMIPort
		}
		dcomLn, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(ip, uint16(port)))
		if err != nil {
			h.logger.Warn(h.tag+" netstack listen dcom failed", "device", dev.ID(), "ip", ip.String(), "port", port, "err", err)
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
					if h.netRouter != nil {
						h.netRouter.DispatchDCOM(devCtx, d, dd, conn, p)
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
		ln, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(ip, uint16(h.ports.WinRMHTTPPort)))
		if err != nil {
			h.logger.Warn(h.tag+" netstack listen winrm_http failed", "device", dev.ID(), "ip", ip.String(), "err", err)
			return nil
		}
		devCopy := dev
		srv := &http.Server{
			Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if h.netRouter != nil {
					h.netRouter.DispatchWinRM(devCopy, winrmDev, "winrm", rw, r)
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
		ln, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(ip, uint16(h.ports.WinRMHTTPSPort)))
		if err != nil {
			h.logger.Warn(h.tag+" netstack listen winrm_https failed", "device", dev.ID(), "ip", ip.String(), "err", err)
			return nil
		}
		devCopy := dev
		srv := &http.Server{
			Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if h.netRouter != nil {
					h.netRouter.DispatchWinRM(devCopy, winrmDev, "winrm_https", rw, r)
				} else {
					winrmDev.HandleWinRM(rw, r)
				}
			}),
			BaseContext:       func(net.Listener) context.Context { return devCtx },
			ReadHeaderTimeout: 15 * time.Second,
		}
		go func() {
			if h.ca != nil {
				_ = srv.Serve(tls.NewListener(ln, h.ca.TLSConfig()))
			} else {
				_ = srv.Serve(ln)
			}
		}()
		return func() {
			_ = srv.Close()
			_ = ln.Close()
		}

	case "https":
		httpsLn, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(ip, uint16(h.ports.HTTPSPort)))
		if err != nil {
			return nil
		}
		devCopy := dev
		srv := &http.Server{
			Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if h.netRouter != nil {
					h.netRouter.DispatchDeviceHTTP(devCopy, rw, r)
				} else {
					devCopy.HandleHTTP(rw, r)
				}
			}),
			BaseContext:       func(net.Listener) context.Context { return devCtx },
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			if tlsCfg := DeviceTLSConfig(devCopy, h.ca); tlsCfg != nil {
				_ = srv.Serve(tls.NewListener(httpsLn, tlsCfg))
			} else {
				_ = srv.Serve(httpsLn)
			}
		}()
		return func() {
			_ = srv.Close()
			_ = httpsLn.Close()
		}

	case "snmp":
		snmpConn, err := tnet.ListenUDPAddrPort(netip.AddrPortFrom(ip, uint16(h.ports.SNMPPort)))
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
					if h.netRouter != nil {
						resp, dErr = h.netRouter.DispatchSNMP(devCtx, d, raddr.String(), payload)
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

func (h *netstackHost) bindCustomPort(grp *deviceConnGroup, tnet *WGNet, dev DeviceTwin, cp CustomPort) func() {
	ip := dev.IP().Unmap()
	if !ip.IsValid() || cp.Port == 0 {
		return nil
	}
	devCtx := grp.Context()

	switch cp.Network {
	case "tcp":
		tcpDev, ok := dev.(CustomTCPTwin)
		if !ok {
			return nil
		}
		ln, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(ip, cp.Port))
		if err != nil {
			h.logger.Warn(h.tag+" netstack listen custom tcp failed", "device", dev.ID(), "ip", ip.String(), "proto", cp.Name, "port", cp.Port, "err", err)
			return nil
		}
		go func(d DeviceTwin, td CustomTCPTwin, port CustomPort) {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				tc, ok := grp.Track(c)
				if !ok {
					continue
				}
				go func(conn net.Conn) {
					defer conn.Close()
					if h.netRouter != nil {
						h.netRouter.DispatchCustomTCP(devCtx, d, td, port, conn)
					} else {
						_ = td.HandleCustomTCP(devCtx, port.Port, conn)
					}
				}(tc)
			}
		}(dev, tcpDev, cp)
		return func() { _ = ln.Close() }

	case "udp":
		udpDev, ok := dev.(CustomUDPTwin)
		if !ok {
			return nil
		}
		pc, err := tnet.ListenUDPAddrPort(netip.AddrPortFrom(ip, cp.Port))
		if err != nil {
			h.logger.Warn(h.tag+" netstack listen custom udp failed", "device", dev.ID(), "ip", ip.String(), "proto", cp.Name, "port", cp.Port, "err", err)
			return nil
		}
		go func(d DeviceTwin, ud CustomUDPTwin, port CustomPort) {
			buf := make([]byte, 65535)
			for {
				n, raddr, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				pkt := make([]byte, n)
				copy(pkt, buf[:n])
				go func(payload []byte, remote net.Addr) {
					var resp []byte
					var dErr error
					if h.netRouter != nil {
						resp, dErr = h.netRouter.DispatchCustomUDP(devCtx, d, ud, port, remote, payload)
					} else {
						resp, dErr = ud.HandleCustomUDP(devCtx, port.Port, remote, payload)
					}
					if dErr != nil || len(resp) == 0 {
						return
					}
					_, _ = pc.WriteTo(resp, remote)
				}(pkt, raddr)
			}
		}(dev, udpDev, cp)
		return func() { _ = pc.Close() }

	case "http", "https":
		ln, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(ip, cp.Port))
		if err != nil {
			h.logger.Warn(h.tag+" netstack listen custom http failed", "device", dev.ID(), "ip", ip.String(), "proto", cp.Name, "port", cp.Port, "err", err)
			return nil
		}
		devCopy := dev
		portCopy := cp
		srv := &http.Server{
			Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if h.netRouter != nil {
					h.netRouter.DispatchCustomHTTP(devCopy, portCopy, rw, r)
				} else if hTwin, ok := devCopy.(CustomHTTPTwin); ok {
					hTwin.HandleCustomHTTP(portCopy.Port, rw, r)
				} else {
					devCopy.HandleHTTP(rw, r)
				}
			}),
			BaseContext:       func(net.Listener) context.Context { return devCtx },
			ReadHeaderTimeout: 15 * time.Second,
		}
		go func() {
			if portCopy.Network == "https" {
				if tlsCfg := DeviceTLSConfig(devCopy, h.ca); tlsCfg != nil {
					_ = srv.Serve(tls.NewListener(ln, tlsCfg))
					return
				}
			}
			_ = srv.Serve(ln)
		}()
		return func() {
			_ = srv.Close()
			_ = ln.Close()
		}

	default:
		return nil
	}
}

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

type fallbackListenerMeta struct {
	devID string
	proto string
}

// NetRouter dispatches L4/L7 device protocol traffic (SSH, SNMP, Device HTTPS, SMB, WinRM, DCOM)
// to DeviceTwins using either Tier 1 Linux per-device local routes or dynamic localhost port-offset
// fallback (for non-DedicatedIPOnly devices).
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

	syncMu          sync.Mutex // Serializes Start / SyncDevices / Shutdown reconciliations
	mu              sync.Mutex
	runCtx          context.Context
	activeListeners map[string]func()               // key: "<deviceID>|<ip>|<proto>"
	devGroups       map[string]*deviceConnGroup     // key: "<deviceID>|<ip>"
	managedRoutes   map[netip.Addr]bool             // Linux Tier 1 /32 (/128) routes installed by NetRouter
	fallbackSlots   map[string]int                  // normalized deviceID -> port slot index
	fallbackMeta    map[string]fallbackListenerMeta // listenerKey -> (devID, proto)
	skippedLogged   map[string]bool                 // DedicatedIPOnly devices already logged in fallback mode
	tier1Mode       bool
	started         bool
	observerAdded   bool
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
		devGroups:       make(map[string]*deviceConnGroup),
		managedRoutes:   make(map[netip.Addr]bool),
		fallbackSlots:   make(map[string]int),
		fallbackMeta:    make(map[string]fallbackListenerMeta),
		skippedLogged:   make(map[string]bool),
	}
}

// Start attempts Tier 1 per-device local routes + dedicated-IP listeners on Linux when enabled,
// and falls back to dynamic per-device port-offset listeners on 127.0.0.1 for non-dedicated-IP devices otherwise.
func (nr *NetRouter) Start(ctx context.Context) error {
	nr.syncMu.Lock()
	defer nr.syncMu.Unlock()

	nr.mu.Lock()
	nr.runCtx = ctx
	nr.started = true
	addObs := !nr.observerAdded
	nr.observerAdded = true
	nr.mu.Unlock()

	if addObs && nr.registry != nil {
		nr.registry.AddDeviceObserver(func() {
			nr.SyncDevices()
		})
	}

	if nr.enableNetRoute && runtime.GOOS == "linux" {
		if err := nr.probeTier1(ctx); err == nil {
			nr.mu.Lock()
			nr.tier1Mode = true
			nr.mu.Unlock()
			nr.syncTier1Locked(ctx)
			nr.logger.Info("virtual device network active (Tier 1 per-device local routes)", "cidr", nr.cidr.String())
			return nil
		} else {
			nr.logger.Warn("Tier 1 local route unavailable; falling back to localhost port-offset addressing for compatible devices", "reason", err)
		}
	}

	nr.syncFallbackLocked(ctx)
	return nil
}

// Tier1Active reports whether Linux kernel local-route dedicated-IP mode is active.
func (nr *NetRouter) Tier1Active() bool {
	nr.mu.Lock()
	defer nr.mu.Unlock()
	return nr.tier1Mode
}

// SyncDevices reconciles per-device listeners, routes, fallback ports, and active connections
// with the current Registry state. Disabling a service or unloading a device immediately closes
// its listeners and established connections.
func (nr *NetRouter) SyncDevices() {
	nr.syncMu.Lock()
	defer nr.syncMu.Unlock()

	nr.mu.Lock()
	if !nr.started {
		nr.mu.Unlock()
		return
	}
	ctx := nr.runCtx
	tier1 := nr.tier1Mode
	nr.mu.Unlock()

	if tier1 {
		nr.syncTier1Locked(ctx)
		return
	}
	nr.syncFallbackLocked(ctx)
}

func (nr *NetRouter) syncTier1Locked(ctx context.Context) {
	type desiredItem struct {
		dev        DeviceTwin
		proto      string
		customPort *CustomPort
	}

	desiredIPs := make(map[netip.Addr]bool)
	desiredGroups := make(map[string]bool)
	desiredListeners := make(map[string]desiredItem)

	for _, dev := range nr.registry.DeviceTwins() {
		ip := dev.IP().Unmap()
		if !ip.IsValid() {
			continue
		}
		desiredIPs[ip] = true
		desiredGroups[deviceGroupKey(dev.ID(), ip)] = true
		for _, proto := range []string{"ssh", "snmp", "https", "smb", "winrm_http", "winrm_https", "dcom_epmap", "dcom_wmi"} {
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

	nr.mu.Lock()
	// 1. Collect removed/disabled listeners.
	var listenersToClose []func()
	for key, closer := range nr.activeListeners {
		if _, keep := desiredListeners[key]; !keep {
			listenersToClose = append(listenersToClose, closer)
			delete(nr.activeListeners, key)
		}
	}

	// 2. Collect removed device connection groups.
	var groupsToClose []*deviceConnGroup
	for gKey, grp := range nr.devGroups {
		if !desiredGroups[gKey] {
			groupsToClose = append(groupsToClose, grp)
			delete(nr.devGroups, gKey)
		}
	}

	// 3. Collect removed per-device Linux local routes.
	var routesToDel []netip.Addr
	for ip := range nr.managedRoutes {
		if !desiredIPs[ip] {
			routesToDel = append(routesToDel, ip)
			delete(nr.managedRoutes, ip)
		}
	}
	nr.mu.Unlock()

	for _, closer := range listenersToClose {
		closer()
	}
	for _, grp := range groupsToClose {
		grp.CloseAll()
	}
	for _, ip := range routesToDel {
		if err := delHostRoute(ctx, ip); err != nil {
			nr.logger.Warn("failed to remove Tier 1 local route", "ip", ip.String(), "err", err)
		}
	}

	// 4. Add per-device Linux local routes for any newly loaded IPs before binding sockets.
	nr.mu.Lock()
	var routesToAdd []netip.Addr
	for ip := range desiredIPs {
		if !nr.managedRoutes[ip] {
			routesToAdd = append(routesToAdd, ip)
		}
	}
	nr.mu.Unlock()

	for _, ip := range routesToAdd {
		if _, err := addHostRoute(ctx, ip); err != nil {
			nr.logger.Warn("failed to add Tier 1 local route", "ip", ip.String(), "err", err)
			continue
		}
		nr.mu.Lock()
		nr.managedRoutes[ip] = true
		nr.mu.Unlock()
	}

	// 5. Bind newly desired Tier 1 listeners.
	nr.mu.Lock()
	defer nr.mu.Unlock()
	if !nr.started {
		return
	}
	for key, item := range desiredListeners {
		if _, exists := nr.activeListeners[key]; exists {
			continue
		}
		ip := item.dev.IP().Unmap()
		gKey := deviceGroupKey(item.dev.ID(), ip)
		grp := nr.devGroups[gKey]
		if grp == nil {
			grp = newDeviceConnGroup(ctx)
			nr.devGroups[gKey] = grp
		}
		var closer func()
		var err error
		if item.customPort != nil {
			closer, err = nr.bindTier1CustomListener(grp, item.dev, *item.customPort)
		} else {
			closer, err = nr.bindTier1Listener(grp, item.dev, item.proto)
		}
		if err != nil {
			nr.logger.Warn("failed to bind Tier 1 device listener",
				"device", item.dev.ID(), "ip", ip.String(), "proto", item.proto, "err", err)
			continue
		}
		if closer != nil {
			nr.activeListeners[key] = closer
		}
	}
}

func (nr *NetRouter) syncFallbackLocked(ctx context.Context) {
	type desiredItem struct {
		dev        DeviceTwin
		proto      string
		customPort *CustomPort
		customIdx  int
	}

	desiredDevIDs := make(map[string]bool)
	desiredGroups := make(map[string]bool)
	desiredListeners := make(map[string]desiredItem)

	for _, dev := range nr.registry.DeviceTwins() {
		id := strings.ToLower(strings.TrimSpace(dev.ID()))
		if IsDedicatedIPOnly(dev) {
			nr.mu.Lock()
			alreadyLogged := nr.skippedLogged[id]
			nr.skippedLogged[id] = true
			nr.mu.Unlock()
			if !alreadyLogged {
				nr.logger.Info("skipping localhost fallback ports for dedicated-IP device (use Tier 1 local route or Tier 2 WireGuard virtual IP)",
					"device", dev.ID(), "vendor", dev.Vendor(), "ip", dev.IP().String())
			}
			continue
		}

		ip := dev.IP().Unmap()
		desiredDevIDs[id] = true
		desiredGroups[deviceGroupKey(dev.ID(), ip)] = true
		for _, proto := range []string{"ssh", "https", "snmp"} {
			if !DeviceServiceEnabled(dev, proto) {
				continue
			}
			key := listenerKey(dev.ID(), ip, proto)
			desiredListeners[key] = desiredItem{dev: dev, proto: proto}
		}
		for idx, cp := range DeviceCustomPorts(dev) {
			cpCopy := cp
			key := customListenerKey(dev.ID(), ip, cpCopy)
			desiredListeners[key] = desiredItem{dev: dev, proto: cpCopy.Name, customPort: &cpCopy, customIdx: idx}
		}
	}

	nr.mu.Lock()
	// 1. Collect removed/disabled fallback listeners.
	var listenersToClose []func()
	var removedMeta []fallbackListenerMeta
	for key, closer := range nr.activeListeners {
		if _, keep := desiredListeners[key]; !keep {
			listenersToClose = append(listenersToClose, closer)
			delete(nr.activeListeners, key)
			if meta, ok := nr.fallbackMeta[key]; ok {
				removedMeta = append(removedMeta, meta)
				delete(nr.fallbackMeta, key)
			}
		}
	}

	// 2. Collect removed device connection groups.
	var groupsToClose []*deviceConnGroup
	for gKey, grp := range nr.devGroups {
		if !desiredGroups[gKey] {
			groupsToClose = append(groupsToClose, grp)
			delete(nr.devGroups, gKey)
		}
	}

	// 3. Release fallback port slots and skip logs for unloaded devices.
	for id := range nr.fallbackSlots {
		if !desiredDevIDs[id] {
			delete(nr.fallbackSlots, id)
		}
	}
	for id := range nr.skippedLogged {
		if _, ok := nr.registry.LookupDeviceByID(id); !ok {
			delete(nr.skippedLogged, id)
		}
	}
	nr.mu.Unlock()

	for _, closer := range listenersToClose {
		closer()
	}
	for _, grp := range groupsToClose {
		grp.CloseAll()
	}
	for _, meta := range removedMeta {
		nr.registry.DeleteDeviceFallbackPort(meta.devID, meta.proto)
	}

	// 4. Bind newly desired fallback listeners using stable per-device port slots.
	nr.mu.Lock()
	defer nr.mu.Unlock()
	if !nr.started {
		return
	}

	for key, item := range desiredListeners {
		if _, exists := nr.activeListeners[key]; exists {
			continue
		}
		dev := item.dev
		id := strings.ToLower(strings.TrimSpace(dev.ID()))
		slot := nr.allocFallbackSlotLocked(id)
		offset := nr.basePort + slot*10

		gKey := deviceGroupKey(dev.ID(), dev.IP().Unmap())
		grp := nr.devGroups[gKey]
		if grp == nil {
			grp = newDeviceConnGroup(ctx)
			nr.devGroups[gKey] = grp
		}

		var closer func()
		var addr string
		var err error
		if item.customPort != nil {
			closer, addr, err = nr.bindFallbackCustomListener(grp, dev, *item.customPort, offset+3+item.customIdx)
		} else {
			closer, addr, err = nr.bindFallbackListener(grp, dev, item.proto, offset)
		}
		if err != nil {
			nr.logger.Warn("failed to bind fallback device listener",
				"device", dev.ID(), "proto", item.proto, "err", err)
			continue
		}
		if closer != nil {
			nr.activeListeners[key] = closer
			nr.fallbackMeta[key] = fallbackListenerMeta{devID: dev.ID(), proto: item.proto}
			nr.registry.SetDeviceFallbackPort(dev.ID(), item.proto, addr)
		}
	}
}

func (nr *NetRouter) allocFallbackSlotLocked(devID string) int {
	if slot, ok := nr.fallbackSlots[devID]; ok {
		return slot
	}
	used := make(map[int]bool, len(nr.fallbackSlots))
	for _, s := range nr.fallbackSlots {
		used[s] = true
	}
	for slot := 0; ; slot++ {
		if !used[slot] {
			nr.fallbackSlots[devID] = slot
			return slot
		}
	}
}

func (nr *NetRouter) bindFallbackListener(grp *deviceConnGroup, dev DeviceTwin, proto string, offset int) (func(), string, error) {
	switch proto {
	case "ssh":
		ln, err := listenWithFallback("tcp", fmt.Sprintf("127.0.0.1:%d", offset))
		if err != nil {
			return nil, "", err
		}
		go nr.acceptSSHLoop(grp, ln, dev)
		return func() { _ = ln.Close() }, ln.Addr().String(), nil

	case "https":
		ln, err := listenWithFallback("tcp", fmt.Sprintf("127.0.0.1:%d", offset+1))
		if err != nil {
			return nil, "", err
		}
		closer := nr.serveDeviceHTTPListener(grp, dev, ln, true)
		return closer, ln.Addr().String(), nil

	case "snmp":
		pc, err := listenPacketWithFallback("udp", fmt.Sprintf("127.0.0.1:%d", offset+2))
		if err != nil {
			return nil, "", err
		}
		go nr.acceptSNMPLoop(grp, pc, dev)
		return func() { _ = pc.Close() }, pc.LocalAddr().String(), nil

	default:
		return nil, "", nil
	}
}

func (nr *NetRouter) bindFallbackCustomListener(grp *deviceConnGroup, dev DeviceTwin, cp CustomPort, targetPort int) (func(), string, error) {
	switch cp.Network {
	case "tcp":
		tcpDev, ok := dev.(CustomTCPTwin)
		if !ok {
			return nil, "", nil
		}
		ln, err := listenWithFallback("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort))
		if err != nil {
			return nil, "", err
		}
		go nr.acceptCustomTCPLoop(grp, ln, dev, tcpDev, cp)
		return func() { _ = ln.Close() }, ln.Addr().String(), nil

	case "udp":
		udpDev, ok := dev.(CustomUDPTwin)
		if !ok {
			return nil, "", nil
		}
		pc, err := listenPacketWithFallback("udp", fmt.Sprintf("127.0.0.1:%d", targetPort))
		if err != nil {
			return nil, "", err
		}
		go nr.acceptCustomUDPLoop(grp, pc, dev, udpDev, cp)
		return func() { _ = pc.Close() }, pc.LocalAddr().String(), nil

	case "http":
		ln, err := listenWithFallback("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort))
		if err != nil {
			return nil, "", err
		}
		closer := nr.serveCustomHTTPListener(grp, dev, cp, ln, false)
		return closer, ln.Addr().String(), nil

	case "https":
		ln, err := listenWithFallback("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort))
		if err != nil {
			return nil, "", err
		}
		closer := nr.serveCustomHTTPListener(grp, dev, cp, ln, true)
		return closer, ln.Addr().String(), nil

	default:
		return nil, "", nil
	}
}

// Shutdown closes all active device protocol listeners, terminates established connections,
// and removes any Linux Tier 1 local host routes installed by NetRouter.
func (nr *NetRouter) Shutdown() {
	nr.syncMu.Lock()
	defer nr.syncMu.Unlock()

	nr.mu.Lock()
	active := nr.activeListeners
	nr.activeListeners = make(map[string]func())
	groups := nr.devGroups
	nr.devGroups = make(map[string]*deviceConnGroup)
	routes := nr.managedRoutes
	nr.managedRoutes = make(map[netip.Addr]bool)
	meta := nr.fallbackMeta
	nr.fallbackMeta = make(map[string]fallbackListenerMeta)
	nr.fallbackSlots = make(map[string]int)
	nr.skippedLogged = make(map[string]bool)
	nr.started = false
	nr.mu.Unlock()

	for _, fn := range active {
		fn()
	}
	for _, grp := range groups {
		grp.CloseAll()
	}
	if nr.registry != nil {
		for _, m := range meta {
			nr.registry.DeleteDeviceFallbackPort(m.devID, m.proto)
		}
	}
	if len(routes) > 0 {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		for ip := range routes {
			_ = delHostRoute(cleanupCtx, ip)
		}
	}
}

func (nr *NetRouter) probeTier1(ctx context.Context) error {
	probeIP := nr.probeIP()
	if !probeIP.IsValid() {
		return fmt.Errorf("no valid probe IP in CIDR %s", nr.cidr.String())
	}
	added, err := addHostRoute(ctx, probeIP)
	if err != nil {
		return err
	}
	if added {
		_ = delHostRoute(ctx, probeIP)
	}
	return nil
}

func (nr *NetRouter) probeIP() netip.Addr {
	if nr.registry != nil {
		if devs := nr.registry.DeviceTwins(); len(devs) > 0 && devs[0].IP().IsValid() {
			return devs[0].IP().Unmap()
		}
	}
	base := nr.cidr.Masked().Addr()
	if base.Is4() {
		b := base.As4()
		return netip.AddrFrom4([4]byte{b[0], b[1], b[2], 1})
	}
	return base
}

func hostRoutePrefix(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is4() {
		return ip.String() + "/32"
	}
	return ip.String() + "/128"
}

func addHostRoute(ctx context.Context, ip netip.Addr) (added bool, err error) {
	prefix := hostRoutePrefix(ip)
	cmd := exec.CommandContext(ctx, "ip", "route", "add", "local", prefix, "dev", "lo")
	if out, err := cmd.CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if strings.Contains(strings.ToLower(msg), "file exists") {
			return false, nil
		}
		return false, fmt.Errorf("ip route add local %s dev lo: %w (%s)", prefix, err, msg)
	}
	return true, nil
}

func delHostRoute(ctx context.Context, ip netip.Addr) error {
	prefix := hostRoutePrefix(ip)
	cmd := exec.CommandContext(ctx, "ip", "route", "del", "local", prefix, "dev", "lo")
	if out, err := cmd.CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "no such process") || strings.Contains(lower, "not found") {
			return nil
		}
		return fmt.Errorf("ip route del local %s dev lo: %w (%s)", prefix, err, msg)
	}
	return nil
}

func (nr *NetRouter) bindTier1Listener(grp *deviceConnGroup, dev DeviceTwin, proto string) (func(), error) {
	ipStr := dev.IP().Unmap().String()
	switch proto {
	case "ssh":
		ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", ipStr, nr.sshPort))
		if err != nil {
			return nil, err
		}
		go nr.acceptSSHLoop(grp, ln, dev)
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
		go nr.acceptSMBLoop(grp, ln, dev, smbDev)
		return func() { _ = ln.Close() }, nil

	case "snmp":
		pc, err := net.ListenPacket("udp", fmt.Sprintf("%s:%d", ipStr, nr.snmpPort))
		if err != nil {
			return nil, err
		}
		go nr.acceptSNMPLoop(grp, pc, dev)
		return func() { _ = pc.Close() }, nil

	case "https":
		ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", ipStr, nr.httpsPort))
		if err != nil {
			return nil, err
		}
		return nr.serveDeviceHTTPListener(grp, dev, ln, true), nil

	case "winrm_http":
		winrmDev, ok := dev.(WinRMTwin)
		if !ok {
			return nil, nil
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", ipStr, nr.winrmHTTPPort))
		if err != nil {
			return nil, err
		}
		return nr.serveWinRMListener(grp, dev, winrmDev, "winrm", ln, false), nil

	case "winrm_https":
		winrmDev, ok := dev.(WinRMTwin)
		if !ok {
			return nil, nil
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", ipStr, nr.winrmHTTPSPort))
		if err != nil {
			return nil, err
		}
		return nr.serveWinRMListener(grp, dev, winrmDev, "winrm_https", ln, true), nil

	case "dcom_epmap":
		dcomDev, ok := dev.(DCOMTwin)
		if !ok {
			return nil, nil
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", ipStr, nr.dcomEpmapPort))
		if err != nil {
			return nil, err
		}
		go nr.acceptDCOMLoop(grp, ln, dev, dcomDev, nr.dcomEpmapPort)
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
		go nr.acceptDCOMLoop(grp, ln, dev, dcomDev, nr.dcomWMIPort)
		return func() { _ = ln.Close() }, nil

	default:
		return nil, nil
	}
}

func (nr *NetRouter) bindTier1CustomListener(grp *deviceConnGroup, dev DeviceTwin, cp CustomPort) (func(), error) {
	ipStr := dev.IP().Unmap().String()
	addr := fmt.Sprintf("%s:%d", ipStr, cp.Port)
	switch cp.Network {
	case "tcp":
		tcpDev, ok := dev.(CustomTCPTwin)
		if !ok {
			return nil, nil
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, err
		}
		go nr.acceptCustomTCPLoop(grp, ln, dev, tcpDev, cp)
		return func() { _ = ln.Close() }, nil

	case "udp":
		udpDev, ok := dev.(CustomUDPTwin)
		if !ok {
			return nil, nil
		}
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return nil, err
		}
		go nr.acceptCustomUDPLoop(grp, pc, dev, udpDev, cp)
		return func() { _ = pc.Close() }, nil

	case "http":
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, err
		}
		return nr.serveCustomHTTPListener(grp, dev, cp, ln, false), nil

	case "https":
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, err
		}
		return nr.serveCustomHTTPListener(grp, dev, cp, ln, true), nil

	default:
		return nil, nil
	}
}

func (nr *NetRouter) serveCustomHTTPListener(grp *deviceConnGroup, dev DeviceTwin, cp CustomPort, ln net.Listener, useTLS bool) func() {
	devCopy := dev
	devCtx := grp.Context()
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nr.DispatchCustomHTTP(devCopy, cp, w, r)
		}),
		BaseContext:       func(net.Listener) context.Context { return devCtx },
		ReadHeaderTimeout: 15 * time.Second,
	}
	serveLn := ln
	if useTLS {
		if tlsCfg := DeviceTLSConfig(devCopy, nr.ca); tlsCfg != nil {
			serveLn = tls.NewListener(ln, tlsCfg)
		}
	}
	go func() {
		_ = srv.Serve(serveLn)
	}()
	return func() {
		_ = srv.Close()
		_ = ln.Close()
	}
}

func (nr *NetRouter) acceptCustomTCPLoop(grp *deviceConnGroup, ln net.Listener, dev DeviceTwin, tcpDev CustomTCPTwin, cp CustomPort) {
	devCtx := grp.Context()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		tc, ok := grp.Track(conn)
		if !ok {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			nr.DispatchCustomTCP(devCtx, dev, tcpDev, cp, c)
		}(tc)
	}
}

func (nr *NetRouter) acceptCustomUDPLoop(grp *deviceConnGroup, pc net.PacketConn, dev DeviceTwin, udpDev CustomUDPTwin, cp CustomPort) {
	devCtx := grp.Context()
	buf := make([]byte, 65535)
	for {
		n, remoteAddr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go func(payload []byte, raddr net.Addr) {
			resp, err := nr.DispatchCustomUDP(devCtx, dev, udpDev, cp, raddr, payload)
			if err != nil || len(resp) == 0 {
				return
			}
			_, _ = pc.WriteTo(resp, raddr)
		}(pkt, remoteAddr)
	}
}

// DispatchCustomTCP applies L4 fault injection, records an audit entry, and invokes tcpDev.HandleCustomTCP.
func (nr *NetRouter) DispatchCustomTCP(ctx context.Context, dev DeviceTwin, tcpDev CustomTCPTwin, cp CustomPort, conn net.Conn) {
	start := time.Now()
	remoteAddr := safeRemoteAddr(conn)
	path := fmt.Sprintf("/%s/%d", cp.Name, cp.Port)
	var faultDesc string
	if nr.faults != nil {
		drop, desc := nr.faults.ApplyL4(ctx, dev.ID())
		faultDesc = desc
		if drop {
			nr.recordDeviceAudit(ctx, cp.Name, dev, "CONNECT", path, remoteAddr, 503, time.Since(start), faultDesc)
			return
		}
	}
	err := tcpDev.HandleCustomTCP(ctx, cp.Port, conn)
	status := 200
	if err != nil {
		status = 500
	}
	nr.recordDeviceAudit(ctx, cp.Name, dev, "CONNECT", path, remoteAddr, status, time.Since(start), faultDesc)
}

// DispatchCustomUDP applies L4 fault injection, records an audit entry, and invokes udpDev.HandleCustomUDP.
func (nr *NetRouter) DispatchCustomUDP(ctx context.Context, dev DeviceTwin, udpDev CustomUDPTwin, cp CustomPort, remoteAddr net.Addr, pkt []byte) ([]byte, error) {
	start := time.Now()
	raddr := ""
	if remoteAddr != nil {
		raddr = remoteAddr.String()
	}
	path := fmt.Sprintf("/%s/%d", cp.Name, cp.Port)
	var faultDesc string
	if nr.faults != nil {
		drop, desc := nr.faults.ApplyL4(ctx, dev.ID())
		faultDesc = desc
		if drop {
			nr.recordDeviceAudit(ctx, cp.Name, dev, "DGRAM", path, raddr, 503, time.Since(start), faultDesc)
			return nil, nil
		}
	}
	resp, err := udpDev.HandleCustomUDP(ctx, cp.Port, remoteAddr, pkt)
	status := 200
	if err != nil {
		status = 500
	}
	nr.recordDeviceAudit(ctx, cp.Name, dev, "DGRAM", path, raddr, status, time.Since(start), faultDesc)
	return resp, err
}

// DispatchCustomHTTP applies HTTP fault injection, records an audit entry, and invokes CustomHTTPTwin or HandleHTTP.
func (nr *NetRouter) DispatchCustomHTTP(dev DeviceTwin, cp CustomPort, w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	bodySnapshot := snapshotRequestBody(r)
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}

	var faultDesc string
	if nr.faults != nil {
		handled, desc := nr.faults.ApplyHTTP(r.Context(), dev.ID(), rec, r)
		faultDesc = desc
		if handled {
			nr.recordDeviceAudit(r.Context(), cp.Name, dev, r.Method, r.URL.Path, r.RemoteAddr, rec.status, time.Since(start), faultDesc)
			return
		}
	}
	if hTwin, ok := dev.(CustomHTTPTwin); ok {
		hTwin.HandleCustomHTTP(cp.Port, rec, r)
	} else {
		dev.HandleHTTP(rec, r)
	}
	_ = bodySnapshot
	nr.recordDeviceAudit(r.Context(), cp.Name, dev, r.Method, r.URL.Path, r.RemoteAddr, rec.status, time.Since(start), faultDesc)
}

func (nr *NetRouter) serveDeviceHTTPListener(grp *deviceConnGroup, dev DeviceTwin, ln net.Listener, useTLS bool) func() {
	devCopy := dev
	devCtx := grp.Context()
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nr.DispatchDeviceHTTP(devCopy, w, r)
		}),
		BaseContext:       func(net.Listener) context.Context { return devCtx },
		ReadHeaderTimeout: 10 * time.Second,
	}
	serveLn := ln
	if useTLS {
		if tlsCfg := DeviceTLSConfig(devCopy, nr.ca); tlsCfg != nil {
			serveLn = tls.NewListener(ln, tlsCfg)
		}
	}
	go func() {
		_ = srv.Serve(serveLn)
	}()
	return func() {
		_ = srv.Close()
		_ = ln.Close()
	}
}

func (nr *NetRouter) serveWinRMListener(grp *deviceConnGroup, dev DeviceTwin, winrmDev WinRMTwin, proto string, ln net.Listener, useTLS bool) func() {
	devCopy := dev
	devCtx := grp.Context()
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nr.DispatchWinRM(devCopy, winrmDev, proto, w, r)
		}),
		BaseContext:       func(net.Listener) context.Context { return devCtx },
		ReadHeaderTimeout: 15 * time.Second,
	}
	serveLn := ln
	if useTLS {
		if tlsCfg := DeviceTLSConfig(devCopy, nr.ca); tlsCfg != nil {
			serveLn = tls.NewListener(ln, tlsCfg)
		}
	}
	go func() {
		_ = srv.Serve(serveLn)
	}()
	return func() {
		_ = srv.Close()
		_ = ln.Close()
	}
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

func (nr *NetRouter) acceptSSHLoop(grp *deviceConnGroup, ln net.Listener, pinned DeviceTwin) {
	devCtx := grp.Context()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		tc, ok := grp.Track(conn)
		if !ok {
			continue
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
			nr.DispatchSSH(devCtx, dev, c)
		}(tc)
	}
}

func (nr *NetRouter) acceptSMBLoop(grp *deviceConnGroup, ln net.Listener, dev DeviceTwin, smbDev SMBTwin) {
	devCtx := grp.Context()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		tc, ok := grp.Track(conn)
		if !ok {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			nr.DispatchSMB(devCtx, dev, smbDev, c)
		}(tc)
	}
}

func (nr *NetRouter) acceptSNMPLoop(grp *deviceConnGroup, pc net.PacketConn, pinned DeviceTwin) {
	devCtx := grp.Context()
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
			resp, err := nr.DispatchSNMP(devCtx, dev, raddr.String(), payload)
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

func (nr *NetRouter) acceptDCOMLoop(grp *deviceConnGroup, ln net.Listener, dev DeviceTwin, dcomDev DCOMTwin, port int) {
	devCtx := grp.Context()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		tc, ok := grp.Track(conn)
		if !ok {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			nr.DispatchDCOM(devCtx, dev, dcomDev, c, port)
		}(tc)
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
	return strings.ToLower(strings.TrimSpace(devID)) + "|" + ip.Unmap().String() + "|" + proto
}

func customListenerKey(devID string, ip netip.Addr, cp CustomPort) string {
	return fmt.Sprintf("%s|%s|custom:%s:%s:%d", strings.ToLower(strings.TrimSpace(devID)), ip.Unmap().String(), cp.Name, cp.Network, cp.Port)
}

package core

import (
	"container/heap"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// NetworkTopologySpec defines a multi-hop L3/L2 virtual network topology inside a scenario.
type NetworkTopologySpec struct {
	Latency     LatencyConfig    `yaml:"latency,omitempty" json:"latency,omitempty"`
	Ingress     IngressSpec      `yaml:"ingress" json:"ingress"`
	Routing     RoutingConfig    `yaml:"routing,omitempty" json:"routing,omitempty"`
	TransitPool string           `yaml:"transit_pool,omitempty" json:"transit_pool,omitempty"`
	Subnets     []SubnetSpec     `yaml:"subnets,omitempty" json:"subnets,omitempty"`
	Links       []LinkSpec       `yaml:"links,omitempty" json:"links,omitempty"`
	Routes      []StaticRouteSpec `yaml:"routes,omitempty" json:"routes,omitempty"`
	VirtualHops []VirtualHopSpec `yaml:"virtual_hops,omitempty" json:"virtual_hops,omitempty"`
}

// LatencyConfig controls simulated propagation and switching latency across topology links.
// Setting Enabled=false or Scale=0 disables all delay queues for maximum simulation speed
// while preserving multi-hop traceroute paths and TTL decrement behavior.
type LatencyConfig struct {
	Enabled      *bool    `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Scale        *float64 `yaml:"scale,omitempty" json:"scale,omitempty"`
	DefaultHopMs float64  `yaml:"default_hop_ms,omitempty" json:"default_hop_ms,omitempty"`
}

// IngressSpec defines the edge device and interface where traffic from the host OS
// (TUN adapter or WireGuard tunnel) enters the simulated topology.
type IngressSpec struct {
	Device    string  `yaml:"device" json:"device"`
	Interface string  `yaml:"interface,omitempty" json:"interface,omitempty"`
	IP        string  `yaml:"ip,omitempty" json:"ip,omitempty"` // IP or CIDR, e.g. "10.10.254.1/24"
	LatencyMs float64 `yaml:"latency_ms,omitempty" json:"latency_ms,omitempty"`
	JitterMs  float64 `yaml:"jitter_ms,omitempty" json:"jitter_ms,omitempty"`
}

// RoutingConfig controls how L3 node forwarding tables (FIBs) are computed.
type RoutingConfig struct {
	Mode             string `yaml:"mode,omitempty" json:"mode,omitempty"` // "auto" (default) | "static"
	EnforceFirewalls bool   `yaml:"enforce_firewalls,omitempty" json:"enforce_firewalls,omitempty"`
}

// SubnetSpec defines an access or server subnet attached to a gateway router/firewall
// and an optional L2/L3 switch.
type SubnetSpec struct {
	ID      string            `yaml:"id" json:"id"`
	CIDR    string            `yaml:"cidr" json:"cidr"`
	VLAN    int               `yaml:"vlan,omitempty" json:"vlan,omitempty"`
	Zone    string            `yaml:"zone,omitempty" json:"zone,omitempty"`
	Gateway GatewaySpec       `yaml:"gateway" json:"gateway"`
	Switch  *SwitchAttachSpec `yaml:"switch,omitempty" json:"switch,omitempty"`
}

// GatewaySpec identifies the L3 device interface serving as a subnet's default gateway.
type GatewaySpec struct {
	Device    string `yaml:"device" json:"device"`
	Interface string `yaml:"interface,omitempty" json:"interface,omitempty"`
	IP        string `yaml:"ip" json:"ip"`
}

// SwitchAttachSpec binds a switch device to a subnet. Pure L2 switches do not decrement
// IP TTL (matching real Ethernet switches) but contribute switching latency and link state.
type SwitchAttachSpec struct {
	Device     string  `yaml:"device" json:"device"`
	UplinkPort string  `yaml:"uplink_port,omitempty" json:"uplink_port,omitempty"`
	LatencyMs  float64 `yaml:"latency_ms,omitempty" json:"latency_ms,omitempty"`
	JitterMs   float64 `yaml:"jitter_ms,omitempty" json:"jitter_ms,omitempty"`
	Up         *bool   `yaml:"up,omitempty" json:"up,omitempty"`
}

// LinkSpec connects two L3 nodes (routers, firewalls, or L3 switches) over a point-to-point transit link.
type LinkSpec struct {
	ID        string           `yaml:"id" json:"id"`
	CIDR      string           `yaml:"cidr,omitempty" json:"cidr,omitempty"`
	A         LinkEndpointSpec `yaml:"a" json:"a"`
	B         LinkEndpointSpec `yaml:"b" json:"b"`
	LatencyMs float64          `yaml:"latency_ms,omitempty" json:"latency_ms,omitempty"`
	JitterMs  float64          `yaml:"jitter_ms,omitempty" json:"jitter_ms,omitempty"`
	LossPct   float64          `yaml:"loss_pct,omitempty" json:"loss_pct,omitempty"`
	Cost      int              `yaml:"cost,omitempty" json:"cost,omitempty"`
	Up        *bool            `yaml:"up,omitempty" json:"up,omitempty"`
}

// LinkEndpointSpec identifies one side of a point-to-point transit link.
type LinkEndpointSpec struct {
	Device    string `yaml:"device" json:"device"`
	Interface string `yaml:"interface,omitempty" json:"interface,omitempty"`
	IP        string `yaml:"ip,omitempty" json:"ip,omitempty"`
}

// StaticRouteSpec defines an explicit static route entry installed on a specific L3 device.
type StaticRouteSpec struct {
	Device  string `yaml:"device" json:"device"`
	Prefix  string `yaml:"prefix" json:"prefix"`
	NextHop string `yaml:"next_hop" json:"next_hop"`
	Metric  int    `yaml:"metric,omitempty" json:"metric,omitempty"`
}

// VirtualHopSpec defines an optional lightweight unmanaged L3 router hop (e.g. an ISP or
// stealth hop) that participates in routing/traceroute without requiring a full DeviceTwin.
type VirtualHopSpec struct {
	ID          string `yaml:"id" json:"id"`
	Hostname    string `yaml:"hostname,omitempty" json:"hostname,omitempty"`
	RespondICMP *bool  `yaml:"respond_icmp,omitempty" json:"respond_icmp,omitempty"`
	InitialTTL  uint8  `yaml:"initial_ttl,omitempty" json:"initial_ttl,omitempty"`
}

// DeviceNetMeta supplies device identity and optional scenario-level topology hints
// when compiling a NetworkTopologySpec.
type DeviceNetMeta struct {
	ID         string
	Vendor     string
	Hostname   string
	IP         netip.Addr
	Role       string // firewall | router | switch_l2 | switch_l3 | host (optional; inferred if empty)
	Subnet     string // optional explicit subnet ID
	SwitchPort string // optional switch access port label
}

// TopologyInterfaceInfo describes a compiled network interface assigned to a device
// by the active topology (used to sync twin CLI/SNMP interface views and API summaries).
type TopologyInterfaceInfo struct {
	Name        string       `json:"name"`
	IP          netip.Addr   `json:"ip"`
	Prefix      netip.Prefix `json:"prefix"`
	Zone        string       `json:"zone,omitempty"`
	Description string       `json:"description,omitempty"`
	PeerDevice  string       `json:"peer_device,omitempty"`
	LinkID      string       `json:"link_id,omitempty"`
	SubnetID    string       `json:"subnet_id,omitempty"`
	AdminUp     bool         `json:"admin_up"`
}

// LatencyUpdate mutates runtime latency parameters via /_admin/network/latency.
type LatencyUpdate struct {
	Enabled      *bool    `json:"enabled,omitempty"`
	Scale        *float64 `json:"scale,omitempty"`
	DefaultHopMs *float64 `json:"default_hop_ms,omitempty"`
}

// LinkUpdate mutates a link's live operational state via /_admin/network/links/{id}.
type LinkUpdate struct {
	Up        *bool    `json:"up,omitempty"`
	LatencyMs *float64 `json:"latency_ms,omitempty"`
	JitterMs  *float64 `json:"jitter_ms,omitempty"`
	LossPct   *float64 `json:"loss_pct,omitempty"`
	Cost      *int     `json:"cost,omitempty"`
}

// TraceHop describes one hop in a dry-run topology path trace (GET /_admin/network/trace).
type TraceHop struct {
	Hop          int     `json:"hop"`
	Device       string  `json:"device"`
	Role         string  `json:"role"`
	IP           string  `json:"ip"`
	Hostname     string  `json:"hostname,omitempty"`
	LinkID       string  `json:"link_id,omitempty"`
	SubnetID     string  `json:"subnet_id,omitempty"`
	Switch       string  `json:"switch,omitempty"`
	OneWayMs     float64 `json:"one_way_ms"`
	EstimatedRTT float64 `json:"estimated_rtt_ms"`
	Stealth      bool    `json:"stealth,omitempty"`
}

// TraceResult describes the simulated hop-by-hop L3 route to a destination IP.
type TraceResult struct {
	Source         string     `json:"source"`
	Destination    string     `json:"destination"`
	Reachable      bool       `json:"reachable"`
	Error          string     `json:"error,omitempty"`
	LatencyEnabled bool       `json:"latency_enabled"`
	LatencyScale   float64    `json:"latency_scale"`
	Hops           []TraceHop `json:"hops"`
}

// TopologySummary is returned by GET /_admin/network.
type TopologySummary struct {
	Active       bool                       `json:"active"`
	Latency      LatencySummary             `json:"latency"`
	RoutingMode  string                     `json:"routing_mode,omitempty"`
	Ingress      *IngressSummary            `json:"ingress,omitempty"`
	Subnets      []SubnetSummary            `json:"subnets,omitempty"`
	Links        []LinkSummary              `json:"links,omitempty"`
	Nodes        []NodeSummary              `json:"nodes,omitempty"`
	ExtraLocalIP int                        `json:"extra_local_ips,omitempty"`
	Routes       map[string][]RouteSummary  `json:"routes,omitempty"`
}

type LatencySummary struct {
	Enabled      bool    `json:"enabled"`
	Scale        float64 `json:"scale"`
	DefaultHopMs float64 `json:"default_hop_ms"`
}

type IngressSummary struct {
	Device    string  `json:"device"`
	Interface string  `json:"interface,omitempty"`
	IP        string  `json:"ip"`
	LatencyMs float64 `json:"latency_ms"`
}

type SubnetSummary struct {
	ID        string   `json:"id"`
	CIDR      string   `json:"cidr"`
	VLAN      int      `json:"vlan,omitempty"`
	Zone      string   `json:"zone,omitempty"`
	Gateway   string   `json:"gateway"`
	GatewayIP string   `json:"gateway_ip"`
	Switch    string   `json:"switch,omitempty"`
	SwitchUp  bool     `json:"switch_up,omitempty"`
	Devices   []string `json:"devices,omitempty"`
}

type LinkSummary struct {
	ID        string  `json:"id"`
	CIDR      string  `json:"cidr"`
	A         string  `json:"a"`
	AIP       string  `json:"a_ip"`
	B         string  `json:"b"`
	BIP       string  `json:"b_ip"`
	LatencyMs float64 `json:"latency_ms"`
	JitterMs  float64 `json:"jitter_ms,omitempty"`
	LossPct   float64 `json:"loss_pct,omitempty"`
	Cost      int     `json:"cost"`
	Up        bool    `json:"up"`
}

type NodeSummary struct {
	ID         string                  `json:"id"`
	Role       string                  `json:"role"`
	Vendor     string                  `json:"vendor,omitempty"`
	Hostname   string                  `json:"hostname,omitempty"`
	MgmtIP     string                  `json:"mgmt_ip,omitempty"`
	InitialTTL uint8                   `json:"initial_ttl"`
	Unmanaged  bool                    `json:"unmanaged,omitempty"`
	Interfaces []TopologyInterfaceInfo `json:"interfaces,omitempty"`
}

type RouteSummary struct {
	Prefix   string `json:"prefix"`
	NextHop  string `json:"next_hop,omitempty"`
	NextNode string `json:"next_node,omitempty"`
	LinkID   string `json:"link_id,omitempty"`
	Direct   bool   `json:"direct,omitempty"`
	ToHost   bool   `json:"to_host,omitempty"`
	Metric   int    `json:"metric,omitempty"`
}

// --- Internal immutable compiled graph ---

type topoNode struct {
	id          string
	role        string // firewall | router | switch_l3 | switch_l2 | host
	vendor      string
	hostname    string
	mgmtIP      netip.Addr
	initialTTL  uint8
	respondICMP bool
	unmanaged   bool
	subnetID    string // non-empty for endpoints/switches attached to a subnet
	switchPort  string
	interfaces  []TopologyInterfaceInfo
	allIPs      map[netip.Addr]bool
	fib         []fibEntry
}

func (n *topoNode) isL3() bool {
	switch n.role {
	case "firewall", "router", "switch_l3":
		return true
	default:
		return false
	}
}

type topoLink struct {
	id        string
	cidr      netip.Prefix
	aNode     string
	aIface    string
	aIP       netip.Addr
	bNode     string
	bIface    string
	bIP       netip.Addr
	latencyMs float64
	jitterMs  float64
	lossPct   float64
	cost      int
	up        bool
}

func (l *topoLink) otherEnd(nodeID string) (peerNode string, localIP, peerIP netip.Addr, ok bool) {
	if l.aNode == nodeID {
		return l.bNode, l.aIP, l.bIP, true
	}
	if l.bNode == nodeID {
		return l.aNode, l.bIP, l.aIP, true
	}
	return "", netip.Addr{}, netip.Addr{}, false
}

type topoSubnet struct {
	id           string
	cidr         netip.Prefix
	vlan         int
	zone         string
	gatewayNode  string
	gatewayIface string
	gatewayIP    netip.Addr
	switchNode   string
	uplinkPort   string
	switchLatMs  float64
	switchJitMs  float64
	switchUp     bool
	members      []string
}

type fibEntry struct {
	prefix   netip.Prefix
	nextNode string
	nextHop  netip.Addr
	linkID   string
	subnetID string
	direct   bool
	toHost   bool
	metric   int
}

type compiledTopology struct {
	latencyEnabled bool
	latencyScale   float64
	defaultHopMs   float64
	routingMode    string

	ingressNode  string
	ingressIface string
	ingressIP    netip.Addr
	ingressLatMs float64
	ingressJitMs float64

	nodes       map[string]*topoNode
	links       map[string]*topoLink
	linksOrder  []string
	subnets     map[string]*topoSubnet
	subnetsOrd  []string
	ipToNode    map[netip.Addr]*topoNode
	ipToHost    map[netip.Addr]string
	extraLocal  []netip.Addr // all topology interface IPs that gVisor should answer ICMP/UDP on
}

// TopologyEngine holds the live compiled virtual network topology and provides lock-free
// packet forwarding, runtime latency/link controls, reverse DNS lookups, and trace inspection.
type TopologyEngine struct {
	current atomic.Pointer[compiledTopology]

	mu         sync.Mutex
	baseSpec   *NetworkTopologySpec
	activeSpec *NetworkTopologySpec
	deviceMeta map[string]DeviceNetMeta
	observers  []func()
}

// NewTopologyEngine creates an initially inactive (flat-mode) TopologyEngine.
func NewTopologyEngine() *TopologyEngine {
	return &TopologyEngine{
		deviceMeta: make(map[string]DeviceNetMeta),
	}
}

// Active reports whether a routed network topology is currently loaded.
func (e *TopologyEngine) Active() bool {
	return e != nil && e.current.Load() != nil
}

// AddObserver registers a callback invoked whenever the topology is loaded, cleared, or modified.
func (e *TopologyEngine) AddObserver(fn func()) {
	if e == nil || fn == nil {
		return
	}
	e.mu.Lock()
	e.observers = append(e.observers, fn)
	e.mu.Unlock()
}

func (e *TopologyEngine) notifyObservers() {
	e.mu.Lock()
	obs := slices.Clone(e.observers)
	e.mu.Unlock()
	for _, fn := range obs {
		fn()
	}
}

// Apply validates and compiles spec together with device metadata and atomically swaps it live.
func (e *TopologyEngine) Apply(spec *NetworkTopologySpec, devices []DeviceNetMeta) error {
	if spec == nil {
		e.Clear()
		return nil
	}

	specCopy := cloneTopologySpec(spec)
	metaMap := make(map[string]DeviceNetMeta, len(devices))
	for _, d := range devices {
		key := normalizeID(d.ID)
		if key != "" {
			d.ID = key
			metaMap[key] = d
		}
	}

	compiled, err := compileTopology(specCopy, metaMap)
	if err != nil {
		return err
	}

	e.mu.Lock()
	e.baseSpec = cloneTopologySpec(specCopy)
	e.activeSpec = specCopy
	e.deviceMeta = metaMap
	e.current.Store(compiled)
	e.mu.Unlock()

	e.notifyObservers()
	return nil
}

// Clear disables the routed topology and returns Simverse to flat networking mode.
func (e *TopologyEngine) Clear() {
	if e == nil {
		return
	}
	e.mu.Lock()
	wasActive := e.current.Swap(nil) != nil
	e.baseSpec = nil
	e.activeSpec = nil
	e.deviceMeta = make(map[string]DeviceNetMeta)
	e.mu.Unlock()
	if wasActive {
		e.notifyObservers()
	}
}

// ResetOverrides restores link and latency settings back to the loaded scenario's baseline spec.
func (e *TopologyEngine) ResetOverrides() error {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	if e.baseSpec == nil {
		e.mu.Unlock()
		return nil
	}
	specCopy := cloneTopologySpec(e.baseSpec)
	compiled, err := compileTopology(specCopy, e.deviceMeta)
	if err != nil {
		e.mu.Unlock()
		return err
	}
	e.activeSpec = specCopy
	e.current.Store(compiled)
	e.mu.Unlock()
	e.notifyObservers()
	return nil
}

// SetLatency updates runtime latency controls without tearing down active tunnels or twins.
func (e *TopologyEngine) SetLatency(upd LatencyUpdate) (LatencySummary, error) {
	if e == nil {
		return LatencySummary{}, fmt.Errorf("topology engine not initialized")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.activeSpec == nil {
		return LatencySummary{}, fmt.Errorf("%w: no active network topology loaded", ErrNotFound)
	}
	if upd.Scale != nil && *upd.Scale < 0 {
		return LatencySummary{}, fmt.Errorf("latency scale must be >= 0")
	}
	if upd.DefaultHopMs != nil && *upd.DefaultHopMs < 0 {
		return LatencySummary{}, fmt.Errorf("default_hop_ms must be >= 0")
	}
	nextSpec := cloneTopologySpec(e.activeSpec)
	if upd.Enabled != nil {
		v := *upd.Enabled
		nextSpec.Latency.Enabled = &v
	}
	if upd.Scale != nil {
		v := *upd.Scale
		nextSpec.Latency.Scale = &v
	}
	if upd.DefaultHopMs != nil {
		nextSpec.Latency.DefaultHopMs = *upd.DefaultHopMs
	}
	compiled, err := compileTopology(nextSpec, e.deviceMeta)
	if err != nil {
		return LatencySummary{}, err
	}
	e.activeSpec = nextSpec
	e.current.Store(compiled)
	return LatencySummary{
		Enabled:      compiled.latencyEnabled,
		Scale:        compiled.latencyScale,
		DefaultHopMs: compiled.defaultHopMs,
	}, nil
}

// UpdateLink mutates a transit link's live state (up/down, latency, jitter, loss, cost)
// and atomically recomputes routing tables so failover happens immediately.
func (e *TopologyEngine) UpdateLink(linkID string, upd LinkUpdate) (LinkSummary, error) {
	if e == nil {
		return LinkSummary{}, fmt.Errorf("topology engine not initialized")
	}
	key := normalizeID(linkID)
	e.mu.Lock()
	if e.activeSpec == nil {
		e.mu.Unlock()
		return LinkSummary{}, fmt.Errorf("%w: no active network topology loaded", ErrNotFound)
	}
	nextSpec := cloneTopologySpec(e.activeSpec)
	found := -1
	for i := range nextSpec.Links {
		if normalizeID(nextSpec.Links[i].ID) == key {
			found = i
			break
		}
	}
	if found < 0 {
		e.mu.Unlock()
		return LinkSummary{}, fmt.Errorf("%w: topology link %q not found", ErrNotFound, linkID)
	}
	if upd.LatencyMs != nil && *upd.LatencyMs < 0 {
		e.mu.Unlock()
		return LinkSummary{}, fmt.Errorf("latency_ms must be >= 0")
	}
	if upd.JitterMs != nil && *upd.JitterMs < 0 {
		e.mu.Unlock()
		return LinkSummary{}, fmt.Errorf("jitter_ms must be >= 0")
	}
	if upd.LossPct != nil && (*upd.LossPct < 0 || *upd.LossPct > 100) {
		e.mu.Unlock()
		return LinkSummary{}, fmt.Errorf("loss_pct must be between 0 and 100")
	}
	if upd.Cost != nil && *upd.Cost <= 0 {
		e.mu.Unlock()
		return LinkSummary{}, fmt.Errorf("cost must be > 0")
	}
	if upd.Up != nil {
		v := *upd.Up
		nextSpec.Links[found].Up = &v
	}
	if upd.LatencyMs != nil {
		nextSpec.Links[found].LatencyMs = *upd.LatencyMs
	}
	if upd.JitterMs != nil {
		nextSpec.Links[found].JitterMs = *upd.JitterMs
	}
	if upd.LossPct != nil {
		nextSpec.Links[found].LossPct = *upd.LossPct
	}
	if upd.Cost != nil {
		nextSpec.Links[found].Cost = *upd.Cost
	}

	compiled, err := compileTopology(nextSpec, e.deviceMeta)
	if err != nil {
		e.mu.Unlock()
		return LinkSummary{}, err
	}
	e.activeSpec = nextSpec
	e.current.Store(compiled)
	link := compiled.links[key]
	e.mu.Unlock()

	e.notifyObservers()
	return linkToSummary(link), nil
}

// ExtraLocalIPs returns all router/firewall/gateway/transit interface IPs in the active
// topology so WGNet can answer ICMP/UDP probes on every hop interface.
func (e *TopologyEngine) ExtraLocalIPs() []netip.Addr {
	if e == nil {
		return nil
	}
	g := e.current.Load()
	if g == nil {
		return nil
	}
	return slices.Clone(g.extraLocal)
}

// LookupHostnameByIP resolves any topology interface IP (including transit /30 and gateway IPs)
// to a DNS hostname for reverse PTR lookups during traceroute.
func (e *TopologyEngine) LookupHostnameByIP(ip netip.Addr) (string, bool) {
	if e == nil {
		return "", false
	}
	g := e.current.Load()
	if g == nil {
		return "", false
	}
	h, ok := g.ipToHost[ip.Unmap()]
	return h, ok && h != ""
}

// DeviceInterfaces returns the compiled topology interfaces for a device ID,
// used by the scenario loader to auto-populate device CLI/SNMP interface tables.
func (e *TopologyEngine) DeviceInterfaces(deviceID string) []TopologyInterfaceInfo {
	if e == nil {
		return nil
	}
	g := e.current.Load()
	if g == nil {
		return nil
	}
	node, ok := g.nodes[normalizeID(deviceID)]
	if !ok {
		return nil
	}
	return slices.Clone(node.interfaces)
}

// Summary returns a JSON-serializable snapshot of the active topology, links, subnets, and FIBs.
func (e *TopologyEngine) Summary() TopologySummary {
	if e == nil {
		return TopologySummary{Active: false}
	}
	g := e.current.Load()
	if g == nil {
		return TopologySummary{Active: false}
	}

	subnets := make([]SubnetSummary, 0, len(g.subnetsOrd))
	for _, sid := range g.subnetsOrd {
		sub := g.subnets[sid]
		subnets = append(subnets, SubnetSummary{
			ID:        sub.id,
			CIDR:      sub.cidr.String(),
			VLAN:      sub.vlan,
			Zone:      sub.zone,
			Gateway:   sub.gatewayNode,
			GatewayIP: sub.gatewayIP.String(),
			Switch:    sub.switchNode,
			SwitchUp:  sub.switchUp,
			Devices:   slices.Clone(sub.members),
		})
	}

	links := make([]LinkSummary, 0, len(g.linksOrder))
	for _, lid := range g.linksOrder {
		links = append(links, linkToSummary(g.links[lid]))
	}

	nodeIDs := make([]string, 0, len(g.nodes))
	for id := range g.nodes {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)

	nodes := make([]NodeSummary, 0, len(nodeIDs))
	routes := make(map[string][]RouteSummary)
	for _, id := range nodeIDs {
		n := g.nodes[id]
		var mgmt string
		if n.mgmtIP.IsValid() {
			mgmt = n.mgmtIP.String()
		}
		nodes = append(nodes, NodeSummary{
			ID:         n.id,
			Role:       n.role,
			Vendor:     n.vendor,
			Hostname:   n.hostname,
			MgmtIP:     mgmt,
			InitialTTL: n.initialTTL,
			Unmanaged:  n.unmanaged,
			Interfaces: slices.Clone(n.interfaces),
		})
		if n.isL3() && len(n.fib) > 0 {
			rs := make([]RouteSummary, 0, len(n.fib))
			for _, f := range n.fib {
				var nh string
				if f.nextHop.IsValid() {
					nh = f.nextHop.String()
				}
				rs = append(rs, RouteSummary{
					Prefix:   f.prefix.String(),
					NextHop:  nh,
					NextNode: f.nextNode,
					LinkID:   f.linkID,
					Direct:   f.direct,
					ToHost:   f.toHost,
					Metric:   f.metric,
				})
			}
			routes[n.id] = rs
		}
	}

	return TopologySummary{
		Active: true,
		Latency: LatencySummary{
			Enabled:      g.latencyEnabled,
			Scale:        g.latencyScale,
			DefaultHopMs: g.defaultHopMs,
		},
		RoutingMode: g.routingMode,
		Ingress: &IngressSummary{
			Device:    g.ingressNode,
			Interface: g.ingressIface,
			IP:        g.ingressIP.String(),
			LatencyMs: g.ingressLatMs,
		},
		Subnets:      subnets,
		Links:        links,
		Nodes:        nodes,
		ExtraLocalIP: len(g.extraLocal),
		Routes:       routes,
	}
}

// Trace computes the deterministic hop-by-hop L3 path from ingress (or an optional source IP)
// to dstIP, returning each hop's IP, hostname, link, and estimated RTT.
func (e *TopologyEngine) Trace(srcIP, dstIP netip.Addr) TraceResult {
	res := TraceResult{
		Source:      "host-ingress",
		Destination: dstIP.Unmap().String(),
	}
	if srcIP.IsValid() {
		res.Source = srcIP.Unmap().String()
	}
	if e == nil {
		res.Error = "no active network topology"
		return res
	}
	g := e.current.Load()
	if g == nil {
		res.Error = "no active network topology"
		return res
	}
	res.LatencyEnabled = g.latencyEnabled
	res.LatencyScale = g.latencyScale

	dst := dstIP.Unmap()
	if !dst.IsValid() {
		res.Error = "invalid destination IP"
		return res
	}

	// Determine starting L3 node and initial hop IP/delay.
	currID := g.ingressNode
	ingressIP := g.ingressIP
	oneWayMs := g.effectiveMs(g.ingressLatMs)
	startSwitch := ""

	if srcIP.IsValid() {
		if srcNode, ok := g.ipToNode[srcIP.Unmap()]; ok {
			if srcNode.isL3() {
				currID = srcNode.id
				ingressIP = srcIP.Unmap()
				oneWayMs = 0
			} else if srcNode.subnetID != "" {
				if sub, ok := g.subnets[srcNode.subnetID]; ok {
					if sub.switchNode != "" && !sub.switchUp {
						res.Error = fmt.Sprintf("source subnet switch %q is down", sub.switchNode)
						return res
					}
					currID = sub.gatewayNode
					ingressIP = sub.gatewayIP
					oneWayMs = g.effectiveMs(sub.switchLatMs)
					startSwitch = sub.switchNode
				}
			}
		}
	}

	const maxHops = 64
	hopNum := 0
	visited := make(map[string]int)

	for step := 0; step < maxHops; step++ {
		node := g.nodes[currID]
		if node == nil {
			res.Error = fmt.Sprintf("missing node %q", currID)
			return res
		}

		// Local delivery to this L3 node itself?
		if node.allIPs[dst] {
			hopNum++
			res.Hops = append(res.Hops, TraceHop{
				Hop:          hopNum,
				Device:       node.id,
				Role:         node.role,
				IP:           dst.String(),
				Hostname:     g.ipToHost[dst],
				Switch:       startSwitch,
				OneWayMs:     roundMs(oneWayMs),
				EstimatedRTT: roundMs(oneWayMs * 2),
				Stealth:      !node.respondICMP,
			})
			res.Reachable = true
			return res
		}

		// Record intermediate L3 hop (except if we started directly on this L3 node via srcIP).
		if !(step == 0 && srcIP.IsValid() && g.ipToNode[srcIP.Unmap()] == node) {
			hopNum++
			res.Hops = append(res.Hops, TraceHop{
				Hop:          hopNum,
				Device:       node.id,
				Role:         node.role,
				IP:           ingressIP.String(),
				Hostname:     g.ipToHost[ingressIP],
				Switch:       startSwitch,
				OneWayMs:     roundMs(oneWayMs),
				EstimatedRTT: roundMs(oneWayMs * 2),
				Stealth:      !node.respondICMP,
			})
			startSwitch = ""
		}

		// Directly attached subnet?
		if sub := g.attachedSubnetFor(node.id, dst); sub != nil {
			if sub.switchNode != "" && !sub.switchUp {
				res.Error = fmt.Sprintf("subnet %q switch %q is down", sub.id, sub.switchNode)
				return res
			}
			oneWayMs += g.effectiveMs(sub.switchLatMs)
			if target, ok := g.ipToNode[dst]; ok {
				hopNum++
				res.Hops = append(res.Hops, TraceHop{
					Hop:          hopNum,
					Device:       target.id,
					Role:         target.role,
					IP:           dst.String(),
					Hostname:     g.ipToHost[dst],
					SubnetID:     sub.id,
					Switch:       sub.switchNode,
					OneWayMs:     roundMs(oneWayMs),
					EstimatedRTT: roundMs(oneWayMs * 2),
				})
				res.Reachable = true
				return res
			}
			res.Error = fmt.Sprintf("host %s not found on subnet %q", dst.String(), sub.id)
			return res
		}

		visited[node.id]++
		if visited[node.id] > 2 {
			res.Error = fmt.Sprintf("routing loop detected at %q", node.id)
			return res
		}

		route, ok := node.lookupFIB(dst)
		if !ok || route.toHost || route.nextNode == "" {
			res.Error = fmt.Sprintf("no route to %s from %q", dst.String(), node.id)
			return res
		}
		link := g.links[route.linkID]
		if link == nil || !link.up {
			res.Error = fmt.Sprintf("link %q is down at %q", route.linkID, node.id)
			return res
		}
		oneWayMs += g.effectiveMs(link.latencyMs)
		currID = route.nextNode
		ingressIP = route.nextHop
		if len(res.Hops) > 0 {
			res.Hops[len(res.Hops)-1].LinkID = link.id
		}
	}

	res.Error = "max hop limit exceeded"
	return res
}

// --- Compilation & Dijkstra FIB Solver ---

func compileTopology(spec *NetworkTopologySpec, meta map[string]DeviceNetMeta) (*compiledTopology, error) {
	if spec == nil {
		return nil, fmt.Errorf("topology spec is nil")
	}

	latEnabled := true
	if spec.Latency.Enabled != nil {
		latEnabled = *spec.Latency.Enabled
	}
	latScale := 1.0
	if spec.Latency.Scale != nil {
		latScale = *spec.Latency.Scale
	}
	if latScale < 0 {
		return nil, fmt.Errorf("network.latency.scale must be >= 0")
	}
	if spec.Latency.DefaultHopMs < 0 {
		return nil, fmt.Errorf("network.latency.default_hop_ms must be >= 0")
	}

	routingMode := strings.ToLower(strings.TrimSpace(spec.Routing.Mode))
	if routingMode == "" {
		routingMode = "auto"
	}
	if routingMode != "auto" && routingMode != "static" {
		return nil, fmt.Errorf("unsupported network.routing.mode %q (expected auto or static)", spec.Routing.Mode)
	}

	ingressDev := normalizeID(spec.Ingress.Device)
	if ingressDev == "" {
		return nil, fmt.Errorf("network.ingress.device is required")
	}

	g := &compiledTopology{
		latencyEnabled: latEnabled,
		latencyScale:   latScale,
		defaultHopMs:   spec.Latency.DefaultHopMs,
		routingMode:    routingMode,
		ingressNode:    ingressDev,
		ingressIface:   strings.TrimSpace(spec.Ingress.Interface),
		ingressLatMs:   spec.Ingress.LatencyMs,
		ingressJitMs:   spec.Ingress.JitterMs,
		nodes:          make(map[string]*topoNode),
		links:          make(map[string]*topoLink),
		subnets:        make(map[string]*topoSubnet),
		ipToNode:       make(map[netip.Addr]*topoNode),
		ipToHost:       make(map[netip.Addr]string),
	}

	ensureNode := func(id string) *topoNode {
		key := normalizeID(id)
		if key == "" {
			return nil
		}
		if n, ok := g.nodes[key]; ok {
			return n
		}
		m, hasMeta := meta[key]
		n := &topoNode{
			id:          key,
			role:        strings.ToLower(strings.TrimSpace(m.Role)),
			vendor:      strings.ToLower(strings.TrimSpace(m.Vendor)),
			hostname:    strings.TrimSpace(m.Hostname),
			mgmtIP:      m.IP.Unmap(),
			initialTTL:  defaultInitialTTLForVendor(m.Vendor),
			respondICMP: true,
			unmanaged:   !hasMeta,
			subnetID:    normalizeID(m.Subnet),
			switchPort:  strings.TrimSpace(m.SwitchPort),
			allIPs:      make(map[netip.Addr]bool),
		}
		if n.hostname == "" {
			n.hostname = key + ".net.simverse"
		}
		g.nodes[key] = n
		return n
	}

	// Register explicit virtual hops first.
	for _, vh := range spec.VirtualHops {
		id := normalizeID(vh.ID)
		if id == "" {
			return nil, fmt.Errorf("network.virtual_hops entry requires id")
		}
		n := ensureNode(id)
		if n.role == "" {
			n.role = "router"
		}
		if strings.TrimSpace(vh.Hostname) != "" {
			n.hostname = strings.TrimSpace(vh.Hostname)
		}
		if vh.RespondICMP != nil {
			n.respondICMP = *vh.RespondICMP
		}
		if vh.InitialTTL > 0 {
			n.initialTTL = vh.InitialTTL
		}
	}

	// Register all known devices from scenario/registry.
	for id := range meta {
		ensureNode(id)
	}

	// Helper to claim an IP for a node and record interface metadata.
	addInterface := func(n *topoNode, iface TopologyInterfaceInfo) error {
		ip := iface.IP.Unmap()
		if !ip.IsValid() {
			return fmt.Errorf("node %q interface %q has invalid IP", n.id, iface.Name)
		}
		if owner, exists := g.ipToNode[ip]; exists && owner.id != n.id {
			return fmt.Errorf("IP %s is assigned to both %q and %q", ip.String(), owner.id, n.id)
		}
		g.ipToNode[ip] = n
		g.ipToHost[ip] = n.hostname
		n.allIPs[ip] = true
		// Deduplicate identical interface name + IP entries.
		for i := range n.interfaces {
			if strings.EqualFold(n.interfaces[i].Name, iface.Name) && n.interfaces[i].IP == ip {
				return nil
			}
		}
		n.interfaces = append(n.interfaces, iface)
		return nil
	}

	// 1. Ingress node + interface
	inNode := ensureNode(ingressDev)
	if inNode.role == "" {
		inNode.role = inferL3Role(inNode.vendor)
	}
	ingressIP, ingressPrefix, err := parseIPOrPrefix(spec.Ingress.IP, inNode.mgmtIP, 24)
	if err != nil {
		return nil, fmt.Errorf("network.ingress.ip: %w", err)
	}
	g.ingressIP = ingressIP
	if g.ingressIface == "" {
		g.ingressIface = "eth0"
	}
	if err := addInterface(inNode, TopologyInterfaceInfo{
		Name:        g.ingressIface,
		IP:          ingressIP,
		Prefix:      ingressPrefix,
		Zone:        "untrust",
		Description: "Simverse-Ingress",
		AdminUp:     true,
	}); err != nil {
		return nil, err
	}

	// Optional transit pool for auto-allocating /30 links when link IPs are omitted.
	var transitAlloc *slash30Allocator
	if strings.TrimSpace(spec.TransitPool) != "" {
		poolPfx, err := netip.ParsePrefix(strings.TrimSpace(spec.TransitPool))
		if err != nil || !poolPfx.Addr().Is4() {
			return nil, fmt.Errorf("invalid network.transit_pool %q", spec.TransitPool)
		}
		transitAlloc = newSlash30Allocator(poolPfx)
	}

	// 2. Transit links
	for idx, ls := range spec.Links {
		lid := normalizeID(ls.ID)
		if lid == "" {
			lid = fmt.Sprintf("link-%d", idx+1)
		}
		if _, dup := g.links[lid]; dup {
			return nil, fmt.Errorf("duplicate network link id %q", ls.ID)
		}
		aID := normalizeID(ls.A.Device)
		bID := normalizeID(ls.B.Device)
		if aID == "" || bID == "" || aID == bID {
			return nil, fmt.Errorf("network link %q must connect two distinct devices", lid)
		}
		if ls.LatencyMs < 0 || ls.JitterMs < 0 {
			return nil, fmt.Errorf("network link %q latency/jitter must be >= 0", lid)
		}
		if ls.LossPct < 0 || ls.LossPct > 100 {
			return nil, fmt.Errorf("network link %q loss_pct must be between 0 and 100", lid)
		}

		aNode := ensureNode(aID)
		bNode := ensureNode(bID)
		if aNode.role == "" {
			aNode.role = inferL3Role(aNode.vendor)
		}
		if bNode.role == "" {
			bNode.role = inferL3Role(bNode.vendor)
		}

		var linkPfx netip.Prefix
		var aIP, bIP netip.Addr
		if strings.TrimSpace(ls.A.IP) == "" && strings.TrimSpace(ls.B.IP) == "" {
			if transitAlloc == nil {
				return nil, fmt.Errorf("network link %q omits endpoint IPs and no network.transit_pool is configured", lid)
			}
			var allocErr error
			linkPfx, aIP, bIP, allocErr = transitAlloc.next()
			if allocErr != nil {
				return nil, fmt.Errorf("network link %q allocate transit IPs: %w", lid, allocErr)
			}
		} else {
			if strings.TrimSpace(ls.CIDR) != "" {
				var pErr error
				linkPfx, pErr = netip.ParsePrefix(strings.TrimSpace(ls.CIDR))
				if pErr != nil {
					return nil, fmt.Errorf("network link %q invalid cidr %q: %w", lid, ls.CIDR, pErr)
				}
				linkPfx = linkPfx.Masked()
			}
			var errA, errB error
			aIP, _, errA = parseIPOrPrefix(ls.A.IP, netip.Addr{}, 30)
			if errA != nil {
				return nil, fmt.Errorf("network link %q a.ip: %w", lid, errA)
			}
			bIP, _, errB = parseIPOrPrefix(ls.B.IP, netip.Addr{}, 30)
			if errB != nil {
				return nil, fmt.Errorf("network link %q b.ip: %w", lid, errB)
			}
			if !linkPfx.IsValid() {
				linkPfx = netip.PrefixFrom(aIP, 30).Masked()
			}
			if !linkPfx.Contains(aIP) || !linkPfx.Contains(bIP) {
				return nil, fmt.Errorf("network link %q endpoint IPs (%s, %s) must be inside %s", lid, aIP, bIP, linkPfx)
			}
		}

		aIface := strings.TrimSpace(ls.A.Interface)
		if aIface == "" {
			aIface = "link-" + lid + "-a"
		}
		bIface := strings.TrimSpace(ls.B.Interface)
		if bIface == "" {
			bIface = "link-" + lid + "-b"
		}

		up := true
		if ls.Up != nil {
			up = *ls.Up
		}
		cost := ls.Cost
		if cost <= 0 {
			cost = 10
		}
		latMs := ls.LatencyMs
		if latMs == 0 && g.defaultHopMs > 0 {
			latMs = g.defaultHopMs
		}

		tl := &topoLink{
			id:        lid,
			cidr:      linkPfx,
			aNode:     aNode.id,
			aIface:    aIface,
			aIP:       aIP,
			bNode:     bNode.id,
			bIface:    bIface,
			bIP:       bIP,
			latencyMs: latMs,
			jitterMs:  ls.JitterMs,
			lossPct:   ls.LossPct,
			cost:      cost,
			up:        up,
		}
		g.links[lid] = tl
		g.linksOrder = append(g.linksOrder, lid)

		if err := addInterface(aNode, TopologyInterfaceInfo{
			Name:        aIface,
			IP:          aIP,
			Prefix:      netip.PrefixFrom(aIP, linkPfx.Bits()),
			Description: "Link-" + lid + "-to-" + bNode.id,
			PeerDevice:  bNode.id,
			LinkID:      lid,
			AdminUp:     up,
		}); err != nil {
			return nil, err
		}
		if err := addInterface(bNode, TopologyInterfaceInfo{
			Name:        bIface,
			IP:          bIP,
			Prefix:      netip.PrefixFrom(bIP, linkPfx.Bits()),
			Description: "Link-" + lid + "-to-" + aNode.id,
			PeerDevice:  aNode.id,
			LinkID:      lid,
			AdminUp:     up,
		}); err != nil {
			return nil, err
		}
	}

	// 3. Subnets (gateway + optional switch)
	for _, ss := range spec.Subnets {
		sid := normalizeID(ss.ID)
		if sid == "" {
			return nil, fmt.Errorf("network subnet entry requires id")
		}
		if _, dup := g.subnets[sid]; dup {
			return nil, fmt.Errorf("duplicate network subnet id %q", ss.ID)
		}
		pfx, err := netip.ParsePrefix(strings.TrimSpace(ss.CIDR))
		if err != nil {
			return nil, fmt.Errorf("network subnet %q invalid cidr %q: %w", sid, ss.CIDR, err)
		}
		pfx = pfx.Masked()
		gwDev := normalizeID(ss.Gateway.Device)
		if gwDev == "" {
			return nil, fmt.Errorf("network subnet %q requires gateway.device", sid)
		}
		gwIP, _, err := parseIPOrPrefix(ss.Gateway.IP, netip.Addr{}, pfx.Bits())
		if err != nil {
			return nil, fmt.Errorf("network subnet %q invalid gateway.ip %q: %w", sid, ss.Gateway.IP, err)
		}
		if !pfx.Contains(gwIP) {
			return nil, fmt.Errorf("network subnet %q gateway IP %s is outside %s", sid, gwIP, pfx)
		}
		gwNode := ensureNode(gwDev)
		if gwNode.role == "" {
			gwNode.role = inferL3Role(gwNode.vendor)
		}
		gwIface := strings.TrimSpace(ss.Gateway.Interface)
		if gwIface == "" {
			gwIface = "gw-" + sid
		}

		sub := &topoSubnet{
			id:           sid,
			cidr:         pfx,
			vlan:         ss.VLAN,
			zone:         strings.TrimSpace(ss.Zone),
			gatewayNode:  gwNode.id,
			gatewayIface: gwIface,
			gatewayIP:    gwIP,
			switchUp:     true,
		}
		if ss.Switch != nil && strings.TrimSpace(ss.Switch.Device) != "" {
			swNode := ensureNode(ss.Switch.Device)
			if swNode.role == "" {
				swNode.role = "switch_l2"
			}
			swNode.subnetID = sid
			sub.switchNode = swNode.id
			sub.uplinkPort = strings.TrimSpace(ss.Switch.UplinkPort)
			sub.switchLatMs = ss.Switch.LatencyMs
			sub.switchJitMs = ss.Switch.JitterMs
			if ss.Switch.Up != nil {
				sub.switchUp = *ss.Switch.Up
			}
		}

		g.subnets[sid] = sub
		g.subnetsOrd = append(g.subnetsOrd, sid)

		if err := addInterface(gwNode, TopologyInterfaceInfo{
			Name:        gwIface,
			IP:          gwIP,
			Prefix:      netip.PrefixFrom(gwIP, pfx.Bits()),
			Zone:        sub.zone,
			Description: "Gateway-" + sid,
			SubnetID:    sid,
			AdminUp:     true,
		}); err != nil {
			return nil, err
		}
	}

	// 4. Register every device's primary management IP and infer subnet membership for endpoints/switches.
	nodeIDs := make([]string, 0, len(g.nodes))
	for id := range g.nodes {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)

	for _, id := range nodeIDs {
		n := g.nodes[id]
		if n.role == "" {
			n.role = "host"
		}
		if n.mgmtIP.IsValid() {
			if owner, exists := g.ipToNode[n.mgmtIP]; exists && owner.id != n.id {
				return nil, fmt.Errorf("device %q IP %s conflicts with %q", n.id, n.mgmtIP, owner.id)
			}
			g.ipToNode[n.mgmtIP] = n
			g.ipToHost[n.mgmtIP] = n.hostname
			n.allIPs[n.mgmtIP] = true

			// Attach non-L3 devices to their explicit or CIDR-matched subnet.
			if !n.isL3() {
				if n.subnetID != "" {
					sub, ok := g.subnets[n.subnetID]
					if !ok {
						return nil, fmt.Errorf("device %q references unknown subnet %q", n.id, n.subnetID)
					}
					if !sub.cidr.Contains(n.mgmtIP) {
						return nil, fmt.Errorf("device %q IP %s is outside subnet %q (%s)", n.id, n.mgmtIP, sub.id, sub.cidr)
					}
					sub.members = append(sub.members, n.id)
				} else {
					for _, sid := range g.subnetsOrd {
						sub := g.subnets[sid]
						if sub.cidr.Contains(n.mgmtIP) {
							n.subnetID = sub.id
							sub.members = append(sub.members, n.id)
							break
						}
					}
				}
			}
		}
	}

	// Collect all topology IPs so WGNet can bind every router/firewall interface IP for ICMP/UDP probes.
	extraSet := make(map[netip.Addr]bool)
	for ip, n := range g.ipToNode {
		if n.isL3() {
			extraSet[ip] = true
		}
	}
	for ip := range extraSet {
		g.extraLocal = append(g.extraLocal, ip)
	}
	sort.Slice(g.extraLocal, func(i, j int) bool { return g.extraLocal[i].Less(g.extraLocal[j]) })

	// 5. Compute L3 Forwarding Tables (FIBs)
	if err := g.buildFIBs(spec.Routes); err != nil {
		return nil, err
	}

	return g, nil
}

func (g *compiledTopology) buildFIBs(staticRoutes []StaticRouteSpec) error {
	// Adjacency list of active L3 links.
	type edge struct {
		linkID   string
		toNode   string
		nextHop  netip.Addr
		cost     int
	}
	adj := make(map[string][]edge)
	for _, lid := range g.linksOrder {
		l := g.links[lid]
		if !l.up {
			continue
		}
		adj[l.aNode] = append(adj[l.aNode], edge{linkID: l.id, toNode: l.bNode, nextHop: l.bIP, cost: l.cost})
		adj[l.bNode] = append(adj[l.bNode], edge{linkID: l.id, toNode: l.aNode, nextHop: l.aIP, cost: l.cost})
	}

	// Pre-index all prefixes owned by each L3 node (subnets + transit links + any extra mgmt /32).
	type ownedPrefix struct {
		prefix   netip.Prefix
		subnetID string
		linkID   string
	}
	nodeOwned := make(map[string][]ownedPrefix)
	for _, sid := range g.subnetsOrd {
		sub := g.subnets[sid]
		nodeOwned[sub.gatewayNode] = append(nodeOwned[sub.gatewayNode], ownedPrefix{
			prefix:   sub.cidr,
			subnetID: sub.id,
		})
	}
	for _, lid := range g.linksOrder {
		l := g.links[lid]
		if !l.up {
			continue
		}
		nodeOwned[l.aNode] = append(nodeOwned[l.aNode], ownedPrefix{prefix: l.cidr, linkID: l.id})
		nodeOwned[l.bNode] = append(nodeOwned[l.bNode], ownedPrefix{prefix: l.cidr, linkID: l.id})
	}

	// Build each L3 node's FIB.
	for _, n := range g.nodes {
		if !n.isL3() {
			continue
		}
		fibByPrefix := make(map[netip.Prefix]fibEntry)
		setRoute := func(fe fibEntry, force bool) {
			if existing, exists := fibByPrefix[fe.prefix]; exists && !force {
				if existing.direct || existing.metric <= fe.metric {
					return
				}
			}
			fibByPrefix[fe.prefix] = fe
		}

		// Directly connected subnets and links.
		for _, op := range nodeOwned[n.id] {
			setRoute(fibEntry{
				prefix:   op.prefix,
				subnetID: op.subnetID,
				linkID:   op.linkID,
				direct:   true,
				metric:   0,
			}, true)
		}
		// Direct host egress on the ingress device.
		if n.id == g.ingressNode {
			setRoute(fibEntry{
				prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{0, 0, 0, 0}), 0),
				toHost: true,
				direct: true,
				metric: 0,
			}, true)
		}

		// Auto-routing via Dijkstra weighted shortest-path tree.
		if g.routingMode == "auto" {
			dist := map[string]int{n.id: 0}
			firstHop := make(map[string]edge)
			pq := &dijkstraHeap{{node: n.id, dist: 0}}
			heap.Init(pq)

			for pq.Len() > 0 {
				cur := heap.Pop(pq).(dijkstraItem)
				if cur.dist > dist[cur.node] {
					continue
				}
				for _, e := range adj[cur.node] {
					nd := cur.dist + e.cost
					prev, seen := dist[e.toNode]
					if !seen || nd < prev {
						dist[e.toNode] = nd
						if cur.node == n.id {
							firstHop[e.toNode] = e
						} else {
							firstHop[e.toNode] = firstHop[cur.node]
						}
						heap.Push(pq, dijkstraItem{node: e.toNode, dist: nd})
					}
				}
			}

			// Install shortest-path routes to every reachable remote L3 node's subnets, links, and IPs.
			for remoteID, d := range dist {
				if remoteID == n.id {
					continue
				}
				fh := firstHop[remoteID]
				for _, op := range nodeOwned[remoteID] {
					setRoute(fibEntry{
						prefix:   op.prefix,
						nextNode: fh.toNode,
						nextHop:  fh.nextHop,
						linkID:   fh.linkID,
						metric:   d,
					}, false)
				}
				remoteNode := g.nodes[remoteID]
				if remoteNode != nil {
					for ip := range remoteNode.allIPs {
						bits := 32
						if ip.Is6() {
							bits = 128
						}
						setRoute(fibEntry{
							prefix:   netip.PrefixFrom(ip, bits),
							nextNode: fh.toNode,
							nextHop:  fh.nextHop,
							linkID:   fh.linkID,
							metric:   d,
						}, false)
					}
				}
				// Default return path back to the host via ingressNode.
				if remoteID == g.ingressNode {
					setRoute(fibEntry{
						prefix:   netip.PrefixFrom(netip.AddrFrom4([4]byte{0, 0, 0, 0}), 0),
						nextNode: fh.toNode,
						nextHop:  fh.nextHop,
						linkID:   fh.linkID,
						metric:   d,
					}, false)
				}
			}
		}

		n.fib = make([]fibEntry, 0, len(fibByPrefix))
		for _, fe := range fibByPrefix {
			n.fib = append(n.fib, fe)
		}
		sortFIB(n.fib)
	}

	// Apply explicit static route overrides.
	for _, sr := range staticRoutes {
		devID := normalizeID(sr.Device)
		node, ok := g.nodes[devID]
		if !ok || !node.isL3() {
			return fmt.Errorf("static route references unknown or non-L3 device %q", sr.Device)
		}
		pfx, err := netip.ParsePrefix(strings.TrimSpace(sr.Prefix))
		if err != nil {
			return fmt.Errorf("static route on %q invalid prefix %q: %w", sr.Device, sr.Prefix, err)
		}
		pfx = pfx.Masked()
		nhIP, err := netip.ParseAddr(strings.TrimSpace(sr.NextHop))
		if err != nil {
			return fmt.Errorf("static route on %q invalid next_hop %q: %w", sr.Device, sr.NextHop, err)
		}
		nhIP = nhIP.Unmap()

		// Find the connected link whose remote IP matches next_hop.
		var matchedLink *topoLink
		var nextNode string
		for _, lid := range g.linksOrder {
			l := g.links[lid]
			if peer, _, peerIP, connected := l.otherEnd(node.id); connected && peerIP == nhIP {
				matchedLink = l
				nextNode = peer
				break
			}
		}
		if matchedLink == nil {
			return fmt.Errorf("static route on %q next_hop %s is not directly reachable on any connected link", sr.Device, nhIP)
		}
		if !matchedLink.up {
			continue
		}

		fe := fibEntry{
			prefix:   pfx,
			nextNode: nextNode,
			nextHop:  nhIP,
			linkID:   matchedLink.id,
			metric:   sr.Metric,
		}
		replaced := false
		for i := range node.fib {
			if node.fib[i].prefix == pfx {
				node.fib[i] = fe
				replaced = true
				break
			}
		}
		if !replaced {
			node.fib = append(node.fib, fe)
		}
		sortFIB(node.fib)
	}

	return nil
}

func sortFIB(fib []fibEntry) {
	sort.Slice(fib, func(i, j int) bool {
		if fib[i].prefix.Bits() != fib[j].prefix.Bits() {
			return fib[i].prefix.Bits() > fib[j].prefix.Bits()
		}
		return fib[i].prefix.Addr().Less(fib[j].prefix.Addr())
	})
}

func (n *topoNode) lookupFIB(dst netip.Addr) (fibEntry, bool) {
	for _, fe := range n.fib {
		if fe.prefix.Contains(dst) {
			return fe, true
		}
	}
	return fibEntry{}, false
}

func (g *compiledTopology) attachedSubnetFor(gatewayNodeID string, dst netip.Addr) *topoSubnet {
	var best *topoSubnet
	for _, sid := range g.subnetsOrd {
		sub := g.subnets[sid]
		if sub.gatewayNode != gatewayNodeID {
			continue
		}
		if sub.cidr.Contains(dst) {
			if best == nil || sub.cidr.Bits() > best.cidr.Bits() {
				best = sub
			}
		}
	}
	return best
}

func (g *compiledTopology) effectiveMs(rawMs float64) float64 {
	if !g.latencyEnabled || g.latencyScale <= 0 || rawMs <= 0 {
		return 0
	}
	return rawMs * g.latencyScale
}

// --- Helper utilities ---

func normalizeID(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func inferL3Role(vendor string) string {
	switch strings.ToLower(strings.TrimSpace(vendor)) {
	case "paloalto", "fortinet":
		return "firewall"
	default:
		return "router"
	}
}

func defaultInitialTTLForVendor(vendor string) uint8 {
	switch strings.ToLower(strings.TrimSpace(vendor)) {
	case "windows":
		return 128
	case "cisco_ios", "f5_bigip":
		return 255
	default:
		return 64
	}
}

func parseIPOrPrefix(raw string, fallback netip.Addr, defaultBits int) (netip.Addr, netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		if !fallback.IsValid() {
			return netip.Addr{}, netip.Prefix{}, fmt.Errorf("missing IP address")
		}
		return fallback.Unmap(), netip.PrefixFrom(fallback.Unmap(), defaultBits), nil
	}
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Addr{}, netip.Prefix{}, err
		}
		return pfx.Addr().Unmap(), pfx, nil
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, netip.Prefix{}, err
	}
	ip = ip.Unmap()
	return ip, netip.PrefixFrom(ip, defaultBits), nil
}

func linkToSummary(l *topoLink) LinkSummary {
	return LinkSummary{
		ID:        l.id,
		CIDR:      l.cidr.String(),
		A:         l.aNode,
		AIP:       l.aIP.String(),
		B:         l.bNode,
		BIP:       l.bIP.String(),
		LatencyMs: l.latencyMs,
		JitterMs:  l.jitterMs,
		LossPct:   l.lossPct,
		Cost:      l.cost,
		Up:        l.up,
	}
}

func roundMs(v float64) float64 {
	return math.Round(v*100) / 100
}

func cloneTopologySpec(s *NetworkTopologySpec) *NetworkTopologySpec {
	if s == nil {
		return nil
	}
	cp := *s
	if s.Latency.Enabled != nil {
		v := *s.Latency.Enabled
		cp.Latency.Enabled = &v
	}
	if s.Latency.Scale != nil {
		v := *s.Latency.Scale
		cp.Latency.Scale = &v
	}
	if len(s.Subnets) > 0 {
		cp.Subnets = make([]SubnetSpec, len(s.Subnets))
		for i, sub := range s.Subnets {
			cp.Subnets[i] = sub
			if sub.Switch != nil {
				swCopy := *sub.Switch
				if sub.Switch.Up != nil {
					v := *sub.Switch.Up
					swCopy.Up = &v
				}
				cp.Subnets[i].Switch = &swCopy
			}
		}
	}
	if len(s.Links) > 0 {
		cp.Links = make([]LinkSpec, len(s.Links))
		for i, l := range s.Links {
			cp.Links[i] = l
			if l.Up != nil {
				v := *l.Up
				cp.Links[i].Up = &v
			}
		}
	}
	if len(s.Routes) > 0 {
		cp.Routes = append([]StaticRouteSpec(nil), s.Routes...)
	}
	if len(s.VirtualHops) > 0 {
		cp.VirtualHops = make([]VirtualHopSpec, len(s.VirtualHops))
		for i, vh := range s.VirtualHops {
			cp.VirtualHops[i] = vh
			if vh.RespondICMP != nil {
				v := *vh.RespondICMP
				cp.VirtualHops[i].RespondICMP = &v
			}
		}
	}
	return &cp
}

// --- /30 Transit Pool Allocator ---

type slash30Allocator struct {
	pool netip.Prefix
	cur  uint32
	end  uint32
}

func newSlash30Allocator(pool netip.Prefix) *slash30Allocator {
	m := pool.Masked()
	b := m.Addr().As4()
	base := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	size := uint32(1) << uint(32-m.Bits())
	return &slash30Allocator{
		pool: m,
		cur:  base,
		end:  base + size,
	}
}

func (a *slash30Allocator) next() (netip.Prefix, netip.Addr, netip.Addr, error) {
	if a.cur+4 > a.end {
		return netip.Prefix{}, netip.Addr{}, netip.Addr{}, fmt.Errorf("transit_pool %s exhausted", a.pool)
	}
	netAddr := u32ToAddr4(a.cur)
	ipA := u32ToAddr4(a.cur + 1)
	ipB := u32ToAddr4(a.cur + 2)
	a.cur += 4
	return netip.PrefixFrom(netAddr, 30), ipA, ipB, nil
}

func u32ToAddr4(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// --- Dijkstra Min-Heap ---

type dijkstraItem struct {
	node string
	dist int
}

type dijkstraHeap []dijkstraItem

func (h dijkstraHeap) Len() int           { return len(h) }
func (h dijkstraHeap) Less(i, j int) bool { return h[i].dist < h[j].dist }
func (h dijkstraHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *dijkstraHeap) Push(x any)        { *h = append(*h, x.(dijkstraItem)) }
func (h *dijkstraHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

// Suppress unused import warning if time is only used in sibling topology files.
var _ = time.Millisecond

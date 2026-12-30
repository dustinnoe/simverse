package scenarios

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/devices/ad_dc"
	"github.com/dustinnoe/simverse/internal/twins/devices/arista"
	"github.com/dustinnoe/simverse/internal/twins/devices/aruba"
	"github.com/dustinnoe/simverse/internal/twins/devices/bmc"
	"github.com/dustinnoe/simverse/internal/twins/devices/cisco_ios"
	"github.com/dustinnoe/simverse/internal/twins/devices/compute"
	"github.com/dustinnoe/simverse/internal/twins/devices/database"
	"github.com/dustinnoe/simverse/internal/twins/devices/f5_bigip"
	"github.com/dustinnoe/simverse/internal/twins/devices/facility"
	"github.com/dustinnoe/simverse/internal/twins/devices/fortinet"
	"github.com/dustinnoe/simverse/internal/twins/devices/ics"
	"github.com/dustinnoe/simverse/internal/twins/devices/iot"
	"github.com/dustinnoe/simverse/internal/twins/devices/juniper"
	"github.com/dustinnoe/simverse/internal/twins/devices/linux"
	"github.com/dustinnoe/simverse/internal/twins/devices/macos"
	"github.com/dustinnoe/simverse/internal/twins/devices/netservices"
	"github.com/dustinnoe/simverse/internal/twins/devices/paloalto"
	"github.com/dustinnoe/simverse/internal/twins/devices/printer"
	"github.com/dustinnoe/simverse/internal/twins/devices/storage"
	"github.com/dustinnoe/simverse/internal/twins/devices/webapp"
	"github.com/dustinnoe/simverse/internal/twins/devices/windows"
	"github.com/dustinnoe/simverse/internal/twins/saas"
	"gopkg.in/yaml.v3"
)

// Scenario defines the top-level YAML/JSON schema for seeding Simverse.
type Scenario struct {
	Name          string                    `yaml:"name" json:"name"`
	Description   string                    `yaml:"description,omitempty" json:"description,omitempty"`
	ResetFirst    bool                      `yaml:"reset_first,omitempty" json:"reset_first,omitempty"`
	PruneDevices  bool                      `yaml:"prune_devices,omitempty" json:"prune_devices,omitempty"`
	RemoveDevices []string                  `yaml:"remove_devices,omitempty" json:"remove_devices,omitempty"`
	Network       *core.NetworkTopologySpec `yaml:"network,omitempty" json:"network,omitempty"`
	SaaS          map[string]map[string]any `yaml:"saas,omitempty" json:"saas,omitempty"`
	Devices       []DeviceSpec              `yaml:"devices,omitempty" json:"devices,omitempty"`
	Faults        []core.FaultRule          `yaml:"faults,omitempty" json:"faults,omitempty"`
}

// DeviceSpec configures a network device twin inside a scenario or dynamic load request.
type DeviceSpec struct {
	ID         string         `yaml:"id" json:"id"`
	Vendor     string         `yaml:"vendor" json:"vendor"` // paloalto | cisco_ios | f5_bigip | fortinet | linux | windows
	Role       string         `yaml:"role,omitempty" json:"role,omitempty"`               // firewall | router | switch_l2 | switch_l3 | host
	Subnet     string         `yaml:"subnet,omitempty" json:"subnet,omitempty"`           // optional topology subnet ID
	SwitchPort string         `yaml:"switch_port,omitempty" json:"switch_port,omitempty"` // optional switch access port
	IP         string         `yaml:"ip" json:"ip"`
	Hostname   string         `yaml:"hostname,omitempty" json:"hostname,omitempty"`
	Config     map[string]any `yaml:"config,omitempty" json:"config,omitempty"`
}

// SaaSSpec configures a built-in SaaS twin for dynamic loading via /_admin/twins/saas.
type SaaSSpec struct {
	Name   string         `yaml:"name" json:"name"` // github | jira | slack
	Config map[string]any `yaml:"config,omitempty" json:"config,omitempty"`
}

// Loader parses YAML/JSON scenarios and orchestrates dynamic loading and unloading
// of SaaS twins, Device twins, and Fault rules.
type Loader struct {
	registry        *core.Registry
	store           *store.Store
	faults          *core.FaultEngine
	topology        *core.TopologyEngine
	ca              *core.CA
	deviceCIDR      netip.Prefix
	reservedIPs     map[netip.Addr]bool
	tunnelGatewayIP netip.Addr

	mu sync.Mutex
}

// NewLoader creates a scenario loader and dynamic twin manager bound to the active core services.
func NewLoader(registry *core.Registry, st *store.Store, faults *core.FaultEngine) *Loader {
	return &Loader{
		registry:    registry,
		store:       st,
		faults:      faults,
		reservedIPs: make(map[netip.Addr]bool),
	}
}

// SetCA wires the TLS Root CA so unloaded twin IPs and hostnames are evicted from the cert cache.
func (l *Loader) SetCA(ca *core.CA) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ca = ca
}

// SetDeviceCIDR configures the virtual device subnet used to validate dynamically loaded device IPs.
func (l *Loader) SetDeviceCIDR(cidr netip.Prefix) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.deviceCIDR = cidr
}

// SetTopology wires the virtual network TopologyEngine so scenarios with a `network:` block
// compile and activate multi-hop routing and optional link latency automatically.
func (l *Loader) SetTopology(t *core.TopologyEngine) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.topology = t
}

// SetReservedIPs registers IP addresses (e.g., WireGuard tunnel gateway/client IPs) that
// must never be assigned to a DeviceTwin in flat mode. When a routed scenario designates
// an explicit network.ingress device matching the tunnel gateway IP (ips[0]), that edge
// device is permitted to claim the gateway IP.
func (l *Loader) SetReservedIPs(ips ...netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reservedIPs = make(map[netip.Addr]bool, len(ips))
	l.tunnelGatewayIP = netip.Addr{}
	for idx, ip := range ips {
		ip = ip.Unmap()
		if ip.IsValid() {
			l.reservedIPs[ip] = true
			if idx == 0 {
				l.tunnelGatewayIP = ip
			}
		}
	}
}

// LoadFile reads a YAML or JSON scenario file from disk and applies it.
func (l *Loader) LoadFile(ctx context.Context, path string) (map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read scenario %q: %w", path, err)
	}
	return l.SeedBytes(ctx, raw)
}

// SeedBytes parses YAML or JSON scenario bytes and applies them across all twins.
func (l *Loader) SeedBytes(ctx context.Context, raw []byte) (map[string]any, error) {
	var sc Scenario
	// YAML is a superset of JSON; unmarshal YAML then normalize map[any]any via JSON round-trip.
	if err := yaml.Unmarshal(raw, &sc); err != nil {
		return nil, fmt.Errorf("parse scenario YAML/JSON: %w", err)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if sc.ResetFirst {
		if err := l.registry.ResetAll(ctx); err != nil {
			return nil, err
		}
		if l.faults != nil {
			l.faults.Clear()
		}
		if sc.Network == nil && l.topology != nil {
			l.topology.Clear()
		}
	}

	unloadedDevices := make([]string, 0)
	for _, id := range sc.RemoveDevices {
		res, err := l.unloadDeviceLocked(ctx, id, false)
		if err == nil {
			unloadedDevices = append(unloadedDevices, res.ID)
		}
	}

	if sc.PruneDevices {
		keep := make(map[string]bool, len(sc.Devices))
		for _, spec := range sc.Devices {
			keep[strings.ToLower(strings.TrimSpace(spec.ID))] = true
		}
		for _, existing := range l.registry.DeviceTwins() {
			key := strings.ToLower(strings.TrimSpace(existing.ID()))
			if !keep[key] {
				if res, err := l.unloadDeviceLocked(ctx, existing.ID(), false); err == nil {
					unloadedDevices = append(unloadedDevices, res.ID)
				}
			}
		}
	}

	seededSaaS := make([]string, 0, len(sc.SaaS))
	for twinName, data := range sc.SaaS {
		lookupName := twinName
		if canon := saas.CanonicalName(twinName); canon != "" {
			lookupName = canon
		}
		twin, ok := l.registry.LookupSaaSByName(lookupName)
		if !ok {
			if created, err := l.instantiateSaaS(lookupName); err == nil {
				if regErr := l.registry.RegisterSaaS(created); regErr == nil {
					twin = created
					ok = true
				}
			}
		}
		if !ok {
			return nil, fmt.Errorf("unknown saas twin in scenario: %q", twinName)
		}
		norm, err := normalizeMap(data)
		if err != nil {
			return nil, fmt.Errorf("normalize saas %q seed: %w", twinName, err)
		}
		if err := twin.Seed(ctx, norm); err != nil {
			return nil, fmt.Errorf("seed saas twin %q: %w", twinName, err)
		}
		seededSaaS = append(seededSaaS, twin.Name())
	}

	// Determine if the routed topology explicitly assigns the tunnel gateway IP to its ingress edge device.
	var ingressDevID string
	var allowIngressGW netip.Addr
	if sc.Network != nil && l.tunnelGatewayIP.IsValid() {
		ingressDevID = strings.ToLower(strings.TrimSpace(sc.Network.Ingress.Device))
		if ingressDevID != "" {
			allowIngressGW = l.tunnelGatewayIP
		}
	}

	seededDevices := make([]string, 0, len(sc.Devices))
	specByID := make(map[string]DeviceSpec, len(sc.Devices))
	for _, spec := range sc.Devices {
		specByID[strings.ToLower(strings.TrimSpace(spec.ID))] = spec
		allowGW := netip.Addr{}
		if allowIngressGW.IsValid() && strings.EqualFold(strings.TrimSpace(spec.ID), ingressDevID) {
			allowGW = allowIngressGW
		}
		dev, ok := l.registry.LookupDeviceByID(spec.ID)
		if ok && l.deviceSpecChanged(dev, spec) {
			if _, err := l.unloadDeviceLocked(ctx, spec.ID, false); err != nil {
				return nil, err
			}
			ok = false
		}
		if !ok {
			created, err := l.loadNewDeviceLocked(ctx, spec, allowGW)
			if err != nil {
				return nil, err
			}
			dev = created
		} else if len(spec.Config) > 0 {
			norm, err := normalizeMap(spec.Config)
			if err != nil {
				return nil, fmt.Errorf("normalize device %q seed: %w", spec.ID, err)
			}
			if err := dev.Seed(ctx, norm); err != nil {
				return nil, fmt.Errorf("seed device twin %q: %w", spec.ID, err)
			}
		}
		seededDevices = append(seededDevices, dev.ID())
	}

	if sc.Network != nil && l.topology != nil {
		allDevs := l.registry.DeviceTwins()
		metas := make([]core.DeviceNetMeta, 0, len(allDevs))
		for _, dev := range allDevs {
			key := strings.ToLower(strings.TrimSpace(dev.ID()))
			sp := specByID[key]
			metas = append(metas, core.DeviceNetMeta{
				ID:         dev.ID(),
				Vendor:     dev.Vendor(),
				Hostname:   dev.Hostname(),
				IP:         dev.IP().Unmap(),
				Role:       sp.Role,
				Subnet:     sp.Subnet,
				SwitchPort: sp.SwitchPort,
			})
		}
		if err := l.topology.Apply(sc.Network, metas); err != nil {
			return nil, fmt.Errorf("apply scenario network topology: %w", err)
		}
		// Auto-populate network device CLI/SNMP interfaces from the compiled topology
		// unless the scenario explicitly provided custom config.interfaces.
		for _, spec := range sc.Devices {
			if hasExplicitInterfaces(spec.Config) {
				continue
			}
			dev, ok := l.registry.LookupDeviceByID(spec.ID)
			if !ok {
				continue
			}
			ifaces := l.topology.DeviceInterfaces(dev.ID())
			if len(ifaces) == 0 {
				continue
			}
			synth := synthesizeVendorInterfaces(dev.Vendor(), ifaces)
			if len(synth) == 0 {
				continue
			}
			merged := make(map[string]any, len(spec.Config)+1)
			for k, v := range spec.Config {
				merged[k] = v
			}
			merged["interfaces"] = synth
			norm, err := normalizeMap(merged)
			if err != nil {
				return nil, fmt.Errorf("normalize device %q topology interfaces: %w", spec.ID, err)
			}
			if err := dev.Seed(ctx, norm); err != nil {
				return nil, fmt.Errorf("seed device %q topology interfaces: %w", spec.ID, err)
			}
		}
	}

	if len(seededDevices) > 0 {
		l.registry.NotifyDevicesChanged()
	}

	if l.faults != nil {
		for _, rule := range sc.Faults {
			if err := l.faults.Set(rule); err != nil {
				return nil, fmt.Errorf("apply scenario fault rule: %w", err)
			}
		}
	}

	sort.Strings(unloadedDevices)
	result := map[string]any{
		"scenario":         sc.Name,
		"saas_seeded":      seededSaaS,
		"devices_seeded":   seededDevices,
		"devices_unloaded": unloadedDevices,
		"faults_applied":   len(sc.Faults),
	}
	if l.topology != nil && l.topology.Active() {
		result["network_topology"] = l.topology.Summary()
	}
	return result, nil
}

// LoadDeviceBytes parses a JSON or YAML DeviceSpec and dynamically loads the device twin.
func (l *Loader) LoadDeviceBytes(ctx context.Context, raw []byte, overrideID string, replace bool) (core.DeviceSummary, error) {
	var spec DeviceSpec
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		return core.DeviceSummary{}, fmt.Errorf("parse device spec YAML/JSON: %w", err)
	}
	if strings.TrimSpace(overrideID) != "" {
		spec.ID = strings.TrimSpace(overrideID)
	}
	return l.LoadDevice(ctx, spec, replace)
}

// LoadDevice dynamically instantiates, registers, seeds, and brings a single DeviceTwin online.
func (l *Loader) LoadDevice(ctx context.Context, spec DeviceSpec, replace bool) (core.DeviceSummary, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	id := strings.TrimSpace(spec.ID)
	if id == "" {
		return core.DeviceSummary{}, fmt.Errorf("device spec requires id")
	}
	spec.ID = id

	// Validate spec before unloading any existing twin so invalid requests leave live state untouched.
	ip, host, vendor, err := l.validateDeviceSpecLocked(spec, netip.Addr{})
	if err != nil {
		return core.DeviceSummary{}, err
	}

	if existing, exists := l.registry.LookupDeviceByID(id); exists {
		if !replace {
			return core.DeviceSummary{}, fmt.Errorf("%w: device twin %q already exists (pass replace=true or use PUT)", core.ErrConflict, existing.ID())
		}
		// Check whether the requested IP or hostname conflicts with a *different* device before unloading.
		if other, ok := l.registry.LookupDeviceByIP(ip); ok && !strings.EqualFold(other.ID(), id) {
			return core.DeviceSummary{}, fmt.Errorf("%w: IP %s is already assigned to device %q", core.ErrConflict, ip.String(), other.ID())
		}
		if host != "" {
			if other, ok := l.registry.LookupDeviceByHost(host); ok && !strings.EqualFold(other.ID(), id) {
				return core.DeviceSummary{}, fmt.Errorf("%w: hostname %q is already assigned to device %q", core.ErrConflict, host, other.ID())
			}
			if otherSaaS, ok := l.registry.LookupSaaSByHost(host); ok {
				return core.DeviceSummary{}, fmt.Errorf("%w: hostname %q is already assigned to SaaS twin %q", core.ErrConflict, host, otherSaaS.Name())
			}
		}
		if _, err := l.unloadDeviceLocked(ctx, id, false); err != nil {
			return core.DeviceSummary{}, err
		}
	}
	_ = vendor

	dev, err := l.loadNewDeviceLocked(ctx, spec, netip.Addr{})
	if err != nil {
		return core.DeviceSummary{}, err
	}
	l.registry.NotifyDevicesChanged()

	summary, _ := l.registry.DeviceSummaryByID(dev.ID())
	return summary, nil
}

// UnloadDevice cleanly removes a running DeviceTwin, tears down its network listeners,
// active connections, routes/WireGuard IP, DNS entry, TLS cert cache, fault rules, and persisted state.
func (l *Loader) UnloadDevice(ctx context.Context, id string, purgeAudit bool) (core.UnloadDeviceResult, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.unloadDeviceLocked(ctx, id, purgeAudit)
}

// UnloadDevices cleanly unloads multiple DeviceTwins matching ids, vendor, or all=true.
func (l *Loader) UnloadDevices(ctx context.Context, ids []string, vendor string, all bool, purgeAudit bool) ([]core.UnloadDeviceResult, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	targetIDs := make([]string, 0)
	seen := make(map[string]bool)
	addTarget := func(id string) {
		key := strings.ToLower(strings.TrimSpace(id))
		if key != "" && !seen[key] {
			seen[key] = true
			targetIDs = append(targetIDs, key)
		}
	}

	if all {
		for _, dev := range l.registry.DeviceTwins() {
			addTarget(dev.ID())
		}
	} else {
		for _, id := range ids {
			addTarget(id)
		}
		if v := canonicalVendor(vendor); v != "" {
			for _, dev := range l.registry.DeviceTwins() {
				if strings.EqualFold(dev.Vendor(), v) {
					addTarget(dev.ID())
				}
			}
		}
	}

	sort.Strings(targetIDs)
	results := make([]core.UnloadDeviceResult, 0, len(targetIDs))
	for _, id := range targetIDs {
		res, err := l.unloadDeviceLocked(ctx, id, purgeAudit)
		if err != nil {
			continue
		}
		results = append(results, res)
	}
	return results, nil
}

// LoadSaaSBytes parses a JSON or YAML SaaSSpec and dynamically loads a built-in SaaS twin.
func (l *Loader) LoadSaaSBytes(ctx context.Context, raw []byte, replace bool) (core.SaaSSummary, error) {
	var spec SaaSSpec
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		return core.SaaSSummary{}, fmt.Errorf("parse saas spec YAML/JSON: %w", err)
	}
	return l.LoadSaaS(ctx, spec, replace)
}

// LoadSaaS dynamically instantiates, registers, and optionally seeds a built-in SaaS twin.
func (l *Loader) LoadSaaS(ctx context.Context, spec SaaSSpec, replace bool) (core.SaaSSummary, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	name := strings.ToLower(strings.TrimSpace(spec.Name))
	if name == "" {
		return core.SaaSSummary{}, fmt.Errorf("saas spec requires name")
	}
	if canon := saas.CanonicalName(name); canon != "" {
		name = canon
	}

	if _, exists := l.registry.LookupSaaSByName(name); exists {
		if !replace {
			return core.SaaSSummary{}, fmt.Errorf("%w: saas twin %q already exists (pass replace=true)", core.ErrConflict, name)
		}
		if _, err := l.unloadSaaSLocked(ctx, name, false); err != nil {
			return core.SaaSSummary{}, err
		}
	}

	if l.store != nil {
		_ = l.store.NewRepository(name).ClearTwin(ctx)
	}

	twin, err := l.instantiateSaaS(name)
	if err != nil {
		return core.SaaSSummary{}, err
	}
	if err := l.registry.RegisterSaaS(twin); err != nil {
		return core.SaaSSummary{}, err
	}
	if len(spec.Config) > 0 {
		norm, err := normalizeMap(spec.Config)
		if err != nil {
			_, _ = l.unloadSaaSLocked(ctx, name, false)
			return core.SaaSSummary{}, fmt.Errorf("normalize saas %q seed: %w", name, err)
		}
		if err := twin.Seed(ctx, norm); err != nil {
			_, _ = l.unloadSaaSLocked(ctx, name, false)
			return core.SaaSSummary{}, fmt.Errorf("seed saas twin %q: %w", name, err)
		}
	}

	hosts := append([]string(nil), twin.Hostnames()...)
	sort.Strings(hosts)
	return core.SaaSSummary{
		Name:      twin.Name(),
		Hostnames: hosts,
	}, nil
}

// UnloadSaaS cleanly removes a registered SaaS twin, its DNS/router bindings, CA cache entries,
// fault rules, and persisted twin records.
func (l *Loader) UnloadSaaS(ctx context.Context, name string, purgeAudit bool) (core.UnloadSaaSResult, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if canon := saas.CanonicalName(name); canon != "" {
		name = canon
	}
	return l.unloadSaaSLocked(ctx, name, purgeAudit)
}

func (l *Loader) unloadSaaSLocked(ctx context.Context, name string, purgeAudit bool) (core.UnloadSaaSResult, error) {
	twin, ok := l.registry.UnregisterSaaS(name)
	if !ok {
		return core.UnloadSaaSResult{}, fmt.Errorf("%w: saas twin %q is not registered", core.ErrNotFound, name)
	}
	if closable, ok := twin.(core.ClosableTwin); ok {
		_ = closable.Close(ctx)
	}
	faultsRemoved := 0
	if l.faults != nil {
		faultsRemoved = l.faults.Delete(twin.Name(), "")
	}
	hosts := append([]string(nil), twin.Hostnames()...)
	sort.Strings(hosts)
	if l.ca != nil {
		l.ca.Evict(hosts...)
	}
	statePurged := false
	if l.store != nil {
		if err := l.store.NewRepository(twin.Name()).ClearTwin(ctx); err == nil {
			statePurged = true
		}
	}
	auditPurged := false
	if purgeAudit && l.store != nil {
		if err := l.store.ClearAuditForTwin(ctx, twin.Name()); err == nil {
			auditPurged = true
		}
	}
	return core.UnloadSaaSResult{
		Name:          twin.Name(),
		Hostnames:     hosts,
		FaultsRemoved: faultsRemoved,
		StatePurged:   statePurged,
		AuditPurged:   auditPurged,
	}, nil
}

func (l *Loader) unloadDeviceLocked(ctx context.Context, id string, purgeAudit bool) (core.UnloadDeviceResult, error) {
	dev, ok := l.registry.UnregisterDevice(id)
	if !ok {
		return core.UnloadDeviceResult{}, fmt.Errorf("%w: device twin %q is not registered", core.ErrNotFound, id)
	}

	if closable, ok := dev.(core.ClosableTwin); ok {
		_ = closable.Close(ctx)
	}

	faultsRemoved := 0
	if l.faults != nil {
		faultsRemoved = l.faults.Delete(dev.ID(), "")
	}

	if l.ca != nil {
		l.ca.Evict(dev.IP().Unmap().String(), dev.Hostname())
	}

	statePurged := false
	if l.store != nil {
		if err := l.store.NewRepository("device:" + dev.ID()).ClearTwin(ctx); err == nil {
			statePurged = true
		}
	}

	auditPurged := false
	if purgeAudit && l.store != nil {
		if err := l.store.ClearAuditForTwin(ctx, dev.ID()); err == nil {
			auditPurged = true
		}
	}

	return core.UnloadDeviceResult{
		ID:            dev.ID(),
		Vendor:        dev.Vendor(),
		IP:            dev.IP().Unmap().String(),
		Hostname:      dev.Hostname(),
		FaultsRemoved: faultsRemoved,
		StatePurged:   statePurged,
		AuditPurged:   auditPurged,
	}, nil
}

func (l *Loader) loadNewDeviceLocked(ctx context.Context, spec DeviceSpec, allowReservedIP netip.Addr) (core.DeviceTwin, error) {
	ip, host, vendor, err := l.validateDeviceSpecLocked(spec, allowReservedIP)
	if err != nil {
		return nil, err
	}

	// Ensure a newly loaded device starts with pristine state (never inheriting leftover rows).
	if l.store != nil {
		_ = l.store.NewRepository("device:" + strings.TrimSpace(spec.ID)).ClearTwin(ctx)
	}

	created, err := l.instantiateDevice(strings.TrimSpace(spec.ID), vendor, ip, host)
	if err != nil {
		return nil, err
	}
	if err := l.registry.RegisterDevice(created); err != nil {
		if l.store != nil {
			_ = l.store.NewRepository("device:" + created.ID()).ClearTwin(ctx)
		}
		return nil, err
	}

	if len(spec.Config) > 0 {
		norm, err := normalizeMap(spec.Config)
		if err != nil {
			_, _ = l.unloadDeviceLocked(ctx, created.ID(), false)
			return nil, fmt.Errorf("normalize device %q seed: %w", spec.ID, err)
		}
		if err := created.Seed(ctx, norm); err != nil {
			_, _ = l.unloadDeviceLocked(ctx, created.ID(), false)
			return nil, fmt.Errorf("seed device twin %q: %w", spec.ID, err)
		}
	}
	return created, nil
}

func (l *Loader) deviceSpecChanged(existing core.DeviceTwin, spec DeviceSpec) bool {
	if v := canonicalVendor(spec.Vendor); v != "" && !strings.EqualFold(v, existing.Vendor()) {
		return true
	}
	if rawIP := strings.TrimSpace(spec.IP); rawIP != "" {
		if ip, err := netip.ParseAddr(rawIP); err == nil && ip.Unmap() != existing.IP().Unmap() {
			return true
		}
	}
	if host := strings.TrimSpace(spec.Hostname); host != "" {
		if !strings.EqualFold(strings.TrimSuffix(host, "."), strings.TrimSuffix(existing.Hostname(), ".")) {
			return true
		}
	}
	return false
}

func (l *Loader) validateDeviceSpecLocked(spec DeviceSpec, allowReservedIP netip.Addr) (netip.Addr, string, string, error) {
	id := strings.TrimSpace(spec.ID)
	if id == "" {
		return netip.Addr{}, "", "", fmt.Errorf("device spec requires id")
	}
	vendor := canonicalVendor(spec.Vendor)
	if vendor == "" {
		return netip.Addr{}, "", "", fmt.Errorf("unsupported device vendor %q for device %q", spec.Vendor, id)
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(spec.IP))
	if err != nil {
		return netip.Addr{}, "", "", fmt.Errorf("device %q invalid IP %q: %w", id, spec.IP, err)
	}
	ip = ip.Unmap()
	if l.deviceCIDR.IsValid() {
		if !l.deviceCIDR.Contains(ip) {
			return netip.Addr{}, "", "", fmt.Errorf("device %q IP %s is outside configured device CIDR %s", id, ip.String(), l.deviceCIDR.String())
		}
		if ip.Is4() && l.deviceCIDR.Bits() < 31 {
			netAddr := l.deviceCIDR.Masked().Addr()
			bcast := ipv4Broadcast(l.deviceCIDR)
			if ip == netAddr || ip == bcast {
				return netip.Addr{}, "", "", fmt.Errorf("device %q IP %s is a reserved network/broadcast address in %s", id, ip.String(), l.deviceCIDR.String())
			}
		}
	}
	if l.reservedIPs[ip] && (!allowReservedIP.IsValid() || ip != allowReservedIP.Unmap()) {
		return netip.Addr{}, "", "", fmt.Errorf("device %q IP %s is reserved for the WireGuard tunnel", id, ip.String())
	}

	host := strings.TrimSpace(spec.Hostname)
	if host == "" {
		host = fmt.Sprintf("%s.net.%s", id, l.registry.TLD())
	}
	return ip, host, vendor, nil
}

func (l *Loader) instantiateDevice(id, vendor string, ip netip.Addr, host string) (core.DeviceTwin, error) {
	switch vendor {
	case "paloalto":
		return paloalto.New(id, ip, host, l.store), nil
	case "cisco_ios":
		return cisco_ios.New(id, ip, host, l.store), nil
	case "f5_bigip":
		return f5_bigip.New(id, ip, host, l.store), nil
	case "fortinet":
		return fortinet.New(id, ip, host, l.store), nil
	case "juniper":
		return juniper.New(id, ip, host, l.store), nil
	case "arista":
		return arista.New(id, ip, host, l.store), nil
	case "aruba":
		return aruba.New(id, ip, host, l.store), nil
	case "windows":
		return windows.New(id, ip, host, l.store), nil
	case "linux":
		return linux.New(id, ip, host, l.store), nil
	case "macos":
		return macos.New(id, ip, host, l.store), nil
	case "iot":
		return iot.New(id, ip, host, l.store), nil
	case "ics":
		return ics.New(id, ip, host, l.store), nil
	case "bmc":
		return bmc.New(id, ip, host, l.store), nil
	case "printer":
		return printer.New(id, ip, host, l.store), nil
	case "facility":
		return facility.New(id, ip, host, l.store), nil
	case "database":
		return database.New(id, ip, host, l.store), nil
	case "ad_dc":
		return ad_dc.New(id, ip, host, l.store), nil
	case "netservices":
		return netservices.New(id, ip, host, l.store), nil
	case "compute":
		return compute.New(id, ip, host, l.store), nil
	case "storage":
		return storage.New(id, ip, host, l.store), nil
	case "webapp":
		return webapp.New(id, ip, host, l.store), nil
	default:
		return nil, fmt.Errorf("unsupported device vendor %q for device %q", vendor, id)
	}
}

func (l *Loader) instantiateSaaS(name string) (core.SaaSTwin, error) {
	return saas.NewByName(name, l.registry.TLD(), l.store)
}

func canonicalVendor(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "paloalto", "panos", "pan-os":
		return "paloalto"
	case "cisco_ios", "cisco", "ios", "ios_xe", "ios-xe", "cisco_ios_xe",
		"nxos", "nx-os", "cisco_nxos", "asa", "cisco_asa",
		"ios_xr", "ios-xr", "cisco_ios_xr", "ftd", "cisco_ftd", "firepower",
		"viptela", "cisco_viptela", "sdwan", "ise", "cisco_ise",
		"asyncos", "cisco_asyncos", "esa", "wsa", "sma", "wlc", "cisco_wlc":
		return "cisco_ios"
	case "f5_bigip", "f5", "bigip", "big-ip", "bigiq", "big-iq", "tmos":
		return "f5_bigip"
	case "fortinet", "fortigate", "fortios", "fortimanager", "fortianalyzer", "fortiweb", "fortiswitch":
		return "fortinet"
	case "juniper", "junos", "srx", "mx", "ex", "qfx":
		return "juniper"
	case "arista", "arista_eos", "eos", "veos", "ceos":
		return "arista"
	case "aruba", "hpe_aruba", "aruba_cx", "arubaos", "arubaos_cx", "arubaos_switch", "clearpass", "cppm":
		return "aruba"
	case "windows", "win", "win10", "win11", "windows_client":
		return "windows"
	case "linux", "ubuntu", "debian", "rhel", "centos", "rocky", "alpine":
		return "linux"
	case "macos", "mac", "osx", "darwin", "apple", "macbook":
		return "macos"
	case "iot", "iot_camera", "axis", "hikvision", "mqtt", "bacnet", "bms", "smart_building", "badge":
		return "iot"
	case "ics", "ot", "plc", "scada", "hmi", "modbus", "siemens", "s7", "rockwell", "allen_bradley", "modicon":
		return "ics"
	case "bmc", "idrac", "dell_idrac", "ilo", "hpe_ilo", "ipmi", "redfish", "supermicro", "xcc", "oob":
		return "bmc"
	case "printer", "mfp", "jetdirect", "ipp", "hp_printer", "canon", "ricoh", "xerox":
		return "printer"
	case "facility", "ups", "pdu", "apc", "eaton", "raritan", "voip", "sip", "pbx", "asterisk", "cucm", "poly", "yealink":
		return "facility"
	case "database", "db", "postgres", "postgresql", "mysql", "mariadb", "redis", "elasticsearch", "opensearch", "mssql", "sqlserver":
		return "database"
	case "ad_dc", "ad", "active_directory", "dc", "domain_controller", "ldap", "openldap", "kerberos":
		return "ad_dc"
	case "netservices", "mail", "smtp", "imap", "postfix", "proxy", "squid", "radius", "freeradius", "tacacs", "aaa", "ipam", "ddi", "infoblox":
		return "netservices"
	case "compute", "hypervisor", "vmware", "vcenter", "esxi", "proxmox", "kubernetes", "k8s", "docker":
		return "compute"
	case "storage", "nas", "san", "netapp", "ontap", "synology", "minio", "s3", "backup", "veeam":
		return "storage"
	case "webapp", "web", "nginx", "apache", "iis", "tomcat", "grafana", "jenkins", "http_app":
		return "webapp"
	default:
		return ""
	}
}

func ipv4Broadcast(prefix netip.Prefix) netip.Addr {
	addr := prefix.Masked().Addr().As4()
	hostBits := 32 - prefix.Bits()
	mask := uint32((1 << hostBits) - 1)
	v := uint32(addr[0])<<24 | uint32(addr[1])<<16 | uint32(addr[2])<<8 | uint32(addr[3])
	v |= mask
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

func normalizeMap(in map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func hasExplicitInterfaces(cfg map[string]any) bool {
	if len(cfg) == 0 {
		return false
	}
	_, ok := cfg["interfaces"]
	return ok
}

func prefixToDottedMask(bits int) string {
	if bits <= 0 {
		return "0.0.0.0"
	}
	if bits > 32 {
		bits = 32
	}
	mask := ^uint32(0) << uint(32-bits)
	return fmt.Sprintf("%d.%d.%d.%d", byte(mask>>24), byte(mask>>16), byte(mask>>8), byte(mask))
}

func synthesizeVendorInterfaces(vendor string, ifaces []core.TopologyInterfaceInfo) []map[string]any {
	switch strings.ToLower(strings.TrimSpace(vendor)) {
	case "cisco_ios":
		out := make([]map[string]any, 0, len(ifaces))
		for i, inf := range ifaces {
			out = append(out, map[string]any{
				"index":       i + 1,
				"name":        inf.Name,
				"ip_address":  inf.IP.String(),
				"subnet_mask": prefixToDottedMask(inf.Prefix.Bits()),
				"admin_up":    inf.AdminUp,
				"description": inf.Description,
			})
		}
		return out

	case "paloalto":
		out := make([]map[string]any, 0, len(ifaces))
		for i, inf := range ifaces {
			zone := inf.Zone
			if zone == "" {
				zone = "trust"
			}
			out = append(out, map[string]any{
				"id":         16 + i,
				"name":       inf.Name,
				"zone":       zone,
				"vsys":       1,
				"forwarding": "vr:default",
				"ip_address": fmt.Sprintf("%s/%d", inf.IP.String(), inf.Prefix.Bits()),
				"speed":      "1000/full/up",
				"admin_up":   inf.AdminUp,
			})
		}
		return out

	case "fortinet":
		out := make([]map[string]any, 0, len(ifaces))
		for i, inf := range ifaces {
			role := "lan"
			if strings.EqualFold(inf.Zone, "untrust") || strings.EqualFold(inf.Zone, "wan") {
				role = "wan"
			} else if strings.EqualFold(inf.Zone, "dmz") {
				role = "dmz"
			}
			out = append(out, map[string]any{
				"index":       i + 1,
				"name":        inf.Name,
				"ip_address":  inf.IP.String(),
				"subnet_mask": prefixToDottedMask(inf.Prefix.Bits()),
				"admin_up":    inf.AdminUp,
				"role":        role,
				"allowaccess": "ping https ssh snmp",
			})
		}
		return out

	default:
		return nil
	}
}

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
	"github.com/dustinnoe/simverse/internal/twins/devices/cisco_ios"
	"github.com/dustinnoe/simverse/internal/twins/devices/linux"
	"github.com/dustinnoe/simverse/internal/twins/devices/paloalto"
	"github.com/dustinnoe/simverse/internal/twins/devices/windows"
	"github.com/dustinnoe/simverse/internal/twins/saas/github"
	"github.com/dustinnoe/simverse/internal/twins/saas/jira"
	"github.com/dustinnoe/simverse/internal/twins/saas/slack"
	"gopkg.in/yaml.v3"
)

// Scenario defines the top-level YAML/JSON schema for seeding Simverse.
type Scenario struct {
	Name          string                    `yaml:"name" json:"name"`
	Description   string                    `yaml:"description,omitempty" json:"description,omitempty"`
	ResetFirst    bool                      `yaml:"reset_first,omitempty" json:"reset_first,omitempty"`
	PruneDevices  bool                      `yaml:"prune_devices,omitempty" json:"prune_devices,omitempty"`
	RemoveDevices []string                  `yaml:"remove_devices,omitempty" json:"remove_devices,omitempty"`
	SaaS          map[string]map[string]any `yaml:"saas,omitempty" json:"saas,omitempty"`
	Devices       []DeviceSpec              `yaml:"devices,omitempty" json:"devices,omitempty"`
	Faults        []core.FaultRule          `yaml:"faults,omitempty" json:"faults,omitempty"`
}

// DeviceSpec configures a network device twin inside a scenario or dynamic load request.
type DeviceSpec struct {
	ID       string         `yaml:"id" json:"id"`
	Vendor   string         `yaml:"vendor" json:"vendor"` // paloalto | cisco_ios | linux | windows
	IP       string         `yaml:"ip" json:"ip"`
	Hostname string         `yaml:"hostname,omitempty" json:"hostname,omitempty"`
	Config   map[string]any `yaml:"config,omitempty" json:"config,omitempty"`
}

// SaaSSpec configures a built-in SaaS twin for dynamic loading via /_admin/twins/saas.
type SaaSSpec struct {
	Name   string         `yaml:"name" json:"name"` // github | jira | slack
	Config map[string]any `yaml:"config,omitempty" json:"config,omitempty"`
}

// Loader parses YAML/JSON scenarios and orchestrates dynamic loading and unloading
// of SaaS twins, Device twins, and Fault rules.
type Loader struct {
	registry    *core.Registry
	store       *store.Store
	faults      *core.FaultEngine
	ca          *core.CA
	deviceCIDR  netip.Prefix
	reservedIPs map[netip.Addr]bool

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

// SetReservedIPs registers IP addresses (e.g., WireGuard tunnel gateway/client IPs) that
// must never be assigned to a DeviceTwin.
func (l *Loader) SetReservedIPs(ips ...netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reservedIPs = make(map[netip.Addr]bool, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.IsValid() {
			l.reservedIPs[ip] = true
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
		twin, ok := l.registry.LookupSaaSByName(twinName)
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
		seededSaaS = append(seededSaaS, twinName)
	}

	seededDevices := make([]string, 0, len(sc.Devices))
	for _, spec := range sc.Devices {
		dev, ok := l.registry.LookupDeviceByID(spec.ID)
		if ok && l.deviceSpecChanged(dev, spec) {
			if _, err := l.unloadDeviceLocked(ctx, spec.ID, false); err != nil {
				return nil, err
			}
			ok = false
		}
		if !ok {
			created, err := l.loadNewDeviceLocked(ctx, spec)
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
	return map[string]any{
		"scenario":         sc.Name,
		"saas_seeded":      seededSaaS,
		"devices_seeded":   seededDevices,
		"devices_unloaded": unloadedDevices,
		"faults_applied":   len(sc.Faults),
	}, nil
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
	ip, host, vendor, err := l.validateDeviceSpecLocked(spec)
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

	dev, err := l.loadNewDeviceLocked(ctx, spec)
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

func (l *Loader) loadNewDeviceLocked(ctx context.Context, spec DeviceSpec) (core.DeviceTwin, error) {
	ip, host, vendor, err := l.validateDeviceSpecLocked(spec)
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

func (l *Loader) validateDeviceSpecLocked(spec DeviceSpec) (netip.Addr, string, string, error) {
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
	if l.reservedIPs[ip] {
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
	case "windows":
		return windows.New(id, ip, host, l.store), nil
	case "linux":
		return linux.New(id, ip, host, l.store), nil
	default:
		return nil, fmt.Errorf("unsupported device vendor %q for device %q", vendor, id)
	}
}

func (l *Loader) instantiateSaaS(name string) (core.SaaSTwin, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "github":
		return github.New(l.registry.TLD(), l.store), nil
	case "jira":
		return jira.New(l.registry.TLD(), l.store), nil
	case "slack":
		return slack.New(l.registry.TLD(), l.store), nil
	default:
		return nil, fmt.Errorf("unsupported saas twin %q (supported: github, jira, slack)", name)
	}
}

func canonicalVendor(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "paloalto", "panos":
		return "paloalto"
	case "cisco_ios", "cisco", "ios":
		return "cisco_ios"
	case "windows", "win", "win10", "win11", "windows_client":
		return "windows"
	case "linux", "ubuntu", "debian", "rhel", "centos", "rocky", "alpine":
		return "linux"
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

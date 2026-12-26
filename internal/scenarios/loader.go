package scenarios

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/devices/cisco_ios"
	"github.com/dustinnoe/simverse/internal/twins/devices/linux"
	"github.com/dustinnoe/simverse/internal/twins/devices/paloalto"
	"github.com/dustinnoe/simverse/internal/twins/devices/windows"
	"gopkg.in/yaml.v3"
)

// Scenario defines the top-level YAML/JSON schema for seeding Simverse.
type Scenario struct {
	Name        string                    `yaml:"name" json:"name"`
	Description string                    `yaml:"description,omitempty" json:"description,omitempty"`
	ResetFirst  bool                      `yaml:"reset_first,omitempty" json:"reset_first,omitempty"`
	SaaS        map[string]map[string]any `yaml:"saas,omitempty" json:"saas,omitempty"`
	Devices     []DeviceSpec              `yaml:"devices,omitempty" json:"devices,omitempty"`
	Faults      []core.FaultRule          `yaml:"faults,omitempty" json:"faults,omitempty"`
}

// DeviceSpec configures a network device twin inside a scenario.
type DeviceSpec struct {
	ID       string         `yaml:"id" json:"id"`
	Vendor   string         `yaml:"vendor" json:"vendor"` // paloalto | cisco_ios | linux | windows
	IP       string         `yaml:"ip" json:"ip"`
	Hostname string         `yaml:"hostname,omitempty" json:"hostname,omitempty"`
	Config   map[string]any `yaml:"config,omitempty" json:"config,omitempty"`
}

// Loader parses YAML/JSON scenarios and seeds SaaS twins, Device twins, and Fault rules.
type Loader struct {
	registry *core.Registry
	store    *store.Store
	faults   *core.FaultEngine
}

// NewLoader creates a scenario loader bound to the active registry, store, and fault engine.
func NewLoader(registry *core.Registry, st *store.Store, faults *core.FaultEngine) *Loader {
	return &Loader{
		registry: registry,
		store:    st,
		faults:   faults,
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

	if sc.ResetFirst {
		if err := l.registry.ResetAll(ctx); err != nil {
			return nil, err
		}
		if l.faults != nil {
			l.faults.Clear()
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
		if !ok {
			created, err := l.instantiateDevice(spec)
			if err != nil {
				return nil, err
			}
			if err := l.registry.RegisterDevice(created); err != nil {
				return nil, err
			}
			dev = created
		}
		if len(spec.Config) > 0 {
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

	return map[string]any{
		"scenario":       sc.Name,
		"saas_seeded":    seededSaaS,
		"devices_seeded": seededDevices,
		"faults_applied": len(sc.Faults),
	}, nil
}

func (l *Loader) instantiateDevice(spec DeviceSpec) (core.DeviceTwin, error) {
	if strings.TrimSpace(spec.ID) == "" {
		return nil, fmt.Errorf("device spec requires id")
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(spec.IP))
	if err != nil {
		return nil, fmt.Errorf("device %q invalid IP %q: %w", spec.ID, spec.IP, err)
	}
	host := strings.TrimSpace(spec.Hostname)
	if host == "" {
		host = fmt.Sprintf("%s.net.%s", spec.ID, l.registry.TLD())
	}
	switch strings.ToLower(strings.TrimSpace(spec.Vendor)) {
	case "paloalto", "panos":
		return paloalto.New(spec.ID, ip, host, l.store), nil
	case "cisco_ios", "cisco", "ios":
		return cisco_ios.New(spec.ID, ip, host, l.store), nil
	case "windows", "win", "win10", "win11", "windows_client":
		return windows.New(spec.ID, ip, host, l.store), nil
	case "linux", "ubuntu", "debian", "rhel", "centos", "rocky", "alpine":
		return linux.New(spec.ID, ip, host, l.store), nil
	default:
		return nil, fmt.Errorf("unsupported device vendor %q for device %q", spec.Vendor, spec.ID)
	}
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

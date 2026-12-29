package arista

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
)

// Interface models an Arista EOS switch interface.
type Interface struct {
	Index       int    `json:"index"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	IPAddress   string `json:"ip_address,omitempty"`
	PrefixLen   int    `json:"prefix_len,omitempty"`
	MACAddress  string `json:"mac_address,omitempty"`
	Speed       string `json:"speed,omitempty"`
	AdminUp     bool   `json:"admin_up"`
	OperUp      bool   `json:"oper_up"`
}

// StaticRoute models an EOS static IP route.
type StaticRoute struct {
	Destination string `json:"destination"`
	NextHop     string `json:"next_hop"`
	Interface   string `json:"interface,omitempty"`
}

// SSHConfig holds SSH daemon settings.
type SSHConfig struct {
	ServerVersion string `json:"server_version,omitempty"`
	ShellMode     string `json:"shell_mode,omitempty"` // cli | bash
}

// SNMPConfig holds SNMP daemon settings.
type SNMPConfig struct {
	Enabled     *bool  `json:"enabled,omitempty"`
	Community   string `json:"community,omitempty"`
	SysContact  string `json:"sys_contact,omitempty"`
	SysLocation string `json:"sys_location,omitempty"`
	SysObjectID string `json:"sys_object_id,omitempty"`
}

// ServicesConfig toggles protocol listeners.
type ServicesConfig struct {
	SSH   *bool `json:"ssh,omitempty"`
	HTTPS *bool `json:"https,omitempty"`
	HTTP  *bool `json:"http,omitempty"`
	SNMP  *bool `json:"snmp,omitempty"`
}

// TLSConfig toggles appliance certificate generation.
type TLSConfig struct {
	ApplianceCert bool `json:"appliance_cert,omitempty"`
}

// DeviceState is the persisted SQLite record for an Arista EOS twin.
type DeviceState struct {
	Profile       string         `json:"profile"`
	Model         string         `json:"model"`
	HardwareRev   string         `json:"hardware_rev"`
	Version       string         `json:"version"`
	InternalBuild string         `json:"internal_build"`
	Architecture  string         `json:"architecture"`
	Hostname      string         `json:"hostname"`
	Serial        string         `json:"serial"`
	SystemMAC     string         `json:"system_mac"`
	Username      string         `json:"username"`
	Password      string         `json:"password"`
	Community     string         `json:"community"`
	Interfaces    []Interface    `json:"interfaces"`
	StaticRoutes  []StaticRoute  `json:"static_routes,omitempty"`
	SSH           SSHConfig      `json:"ssh"`
	SNMP          SNMPConfig     `json:"snmp"`
	Services      ServicesConfig `json:"services"`
	TLS           TLSConfig      `json:"tls"`
}

type seedConfig struct {
	Profile      string          `json:"profile"`
	Model        string          `json:"model"`
	Version      string          `json:"version"`
	Hostname     string          `json:"hostname"`
	Serial       string          `json:"serial"`
	ShellMode    string          `json:"shell_mode"`
	Username     string          `json:"username"`
	Password     string          `json:"password"`
	Community    string          `json:"community"`
	Interfaces   []Interface     `json:"interfaces"`
	StaticRoutes []StaticRoute   `json:"static_routes"`
	SSH          *SSHConfig      `json:"ssh"`
	SNMP         *SNMPConfig     `json:"snmp"`
	Services     *ServicesConfig `json:"services"`
	TLS          *TLSConfig      `json:"tls"`
}

func decodeSeed(data map[string]any) (seedConfig, error) {
	var cfg seedConfig
	if len(data) == 0 {
		return cfg, nil
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return cfg, fmt.Errorf("marshal arista seed: %w", err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("unmarshal arista seed: %w", err)
	}
	return cfg, nil
}

func (s DeviceState) effectiveProfile() DeviceProfile {
	return InferProfile(s.Profile, s.Model)
}

func (s DeviceState) effectiveVersion() string {
	if v := strings.TrimSpace(s.Version); v != "" {
		return v
	}
	return s.effectiveProfile().DefaultVersion
}

func (s DeviceState) effectiveBuild() string {
	if b := strings.TrimSpace(s.InternalBuild); b != "" {
		return b
	}
	return s.effectiveProfile().InternalBuild
}

func (s DeviceState) effectiveShellMode() string {
	switch strings.ToLower(strings.TrimSpace(s.SSH.ShellMode)) {
	case ShellModeBash:
		return ShellModeBash
	case ShellModeCLI:
		return ShellModeCLI
	default:
		if m := s.effectiveProfile().DefaultShellMode; m != "" {
			return m
		}
		return ShellModeCLI
	}
}

func (s DeviceState) effectiveSSHVersion() string {
	if v := strings.TrimSpace(s.SSH.ServerVersion); v != "" {
		return v
	}
	if v := s.effectiveProfile().SSHServerVersion; v != "" {
		return v
	}
	return "SSH-2.0-OpenSSH_8.0"
}

func (s DeviceState) effectiveCommunity() string {
	if c := strings.TrimSpace(s.SNMP.Community); c != "" {
		return c
	}
	if c := strings.TrimSpace(s.Community); c != "" {
		return c
	}
	return "public"
}

func (s DeviceState) sysDescr() string {
	return fmt.Sprintf("Arista Networks EOS version %s running on an Arista Networks %s", s.effectiveVersion(), s.Model)
}

func boolPtr(b bool) *bool { return &b }

func deterministicSerial(id, prefix string) string {
	sum := sha256.Sum256([]byte("simverse-arista-serial:" + id))
	if prefix == "" {
		prefix = "JPE"
	}
	// Standard 11-character Arista serial (e.g. JPE24150912)
	digits := make([]byte, 8)
	for i := 0; i < 8; i++ {
		digits[i] = '0' + (sum[i] % 10)
	}
	return prefix + string(digits)
}

func deterministicMAC(id string, index int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("simverse-arista-mac:%s:%d", id, index)))
	// Arista Networks OUI 28:99:3a
	return fmt.Sprintf("2899.3a%02x.%02x%02x", sum[0], sum[1], byte((int(sum[2])+index)&0xff))
}

func (t *Twin) baselineState() DeviceState {
	return t.baselineStateForProfile(builtinProfiles["dcs-7050sx3-48yc8"])
}

func (t *Twin) baselineStateForProfile(p DeviceProfile) DeviceState {
	shortHost := strings.SplitN(t.hostname, ".", 2)[0]
	if shortHost == "" {
		shortHost = t.id
	}

	ifaces := make([]Interface, len(p.DefaultInterfaces))
	for i, def := range p.DefaultInterfaces {
		iface := def
		if iface.Index == 0 {
			iface.Index = i + 1
		}
		if i == 0 && iface.IPAddress == "" && t.ip.IsValid() {
			iface.IPAddress = t.ip.Unmap().String()
			if iface.PrefixLen == 0 {
				iface.PrefixLen = 16
			}
		}
		if iface.MACAddress == "" {
			iface.MACAddress = deterministicMAC(t.id, iface.Index)
		}
		if iface.Speed == "" {
			iface.Speed = "10Gbps"
		}
		ifaces[i] = iface
	}

	routes := []StaticRoute{
		{Destination: "0.0.0.0/0", NextHop: "10.10.254.1", Interface: ifaces[0].Name},
	}

	return DeviceState{
		Profile:       p.Name,
		Model:         p.Model,
		HardwareRev:   p.HardwareRev,
		Version:       p.DefaultVersion,
		InternalBuild: p.InternalBuild,
		Architecture:  p.Architecture,
		Hostname:      shortHost,
		Serial:        deterministicSerial(t.id, p.SerialPrefix),
		SystemMAC:     deterministicMAC(t.id, 0),
		Username:      "admin",
		Password:      "simverse",
		Community:     "public",
		Interfaces:    ifaces,
		StaticRoutes:  routes,
		SSH: SSHConfig{
			ServerVersion: p.SSHServerVersion,
			ShellMode:     p.DefaultShellMode,
		},
		SNMP: SNMPConfig{
			Enabled:     boolPtr(true),
			Community:   "public",
			SysContact:  "netops@simverse.local",
			SysLocation: "Simverse Spine-Leaf Pod 1",
			SysObjectID: p.SysObjectID,
		},
		Services: ServicesConfig{
			SSH:   boolPtr(true),
			HTTPS: boolPtr(true),
			HTTP:  boolPtr(false),
			SNMP:  boolPtr(true),
		},
	}
}

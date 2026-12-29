package aruba

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
)

// Interface models an Aruba switch/controller/appliance network interface.
type Interface struct {
	Index       int    `json:"index"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	IPAddress   string `json:"ip_address,omitempty"`
	PrefixLen   int    `json:"prefix_len,omitempty"`
	MACAddress  string `json:"mac_address,omitempty"`
	AdminUp     bool   `json:"admin_up"`
	OperUp      bool   `json:"oper_up"`
}

// SSHConfig holds SSH daemon settings.
type SSHConfig struct {
	ServerVersion string `json:"server_version,omitempty"`
	PressAnyKey   bool   `json:"press_any_key,omitempty"` // AOS-S "Press any key to continue" post-login prompt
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

// DeviceState is the persisted SQLite record for an HPE Aruba twin.
type DeviceState struct {
	Profile       string         `json:"profile"`
	ProductFamily string         `json:"product_family"`
	Model         string         `json:"model"`
	ShortModel    string         `json:"short_model"`
	PartNumber    string         `json:"part_number"`
	Version       string         `json:"version"`
	BuildDate     string         `json:"build_date"`
	Hostname      string         `json:"hostname"`
	Serial        string         `json:"serial"`
	BaseMAC       string         `json:"base_mac"`
	Username      string         `json:"username"`
	Password      string         `json:"password"`
	Community     string         `json:"community"`
	Interfaces    []Interface    `json:"interfaces"`
	InstalledHotfixes []string   `json:"installed_hotfixes,omitempty"`
	SSH           SSHConfig      `json:"ssh"`
	SNMP          SNMPConfig     `json:"snmp"`
	Services      ServicesConfig `json:"services"`
	TLS           TLSConfig      `json:"tls"`
}

type seedConfig struct {
	Profile           string          `json:"profile"`
	ProductFamily     string          `json:"product_family"`
	Model             string          `json:"model"`
	Version           string          `json:"version"`
	Hostname          string          `json:"hostname"`
	Serial            string          `json:"serial"`
	Username          string          `json:"username"`
	Password          string          `json:"password"`
	Community         string          `json:"community"`
	Interfaces        []Interface     `json:"interfaces"`
	InstalledHotfixes []string        `json:"installed_hotfixes"`
	SSH               *SSHConfig      `json:"ssh"`
	SNMP              *SNMPConfig     `json:"snmp"`
	Services          *ServicesConfig `json:"services"`
	TLS               *TLSConfig      `json:"tls"`
}

func decodeSeed(data map[string]any) (seedConfig, error) {
	var cfg seedConfig
	if len(data) == 0 {
		return cfg, nil
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return cfg, fmt.Errorf("marshal aruba seed: %w", err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("unmarshal aruba seed: %w", err)
	}
	return cfg, nil
}

func (s DeviceState) effectiveProfile() DeviceProfile {
	return InferProfile(s.Profile, s.ProductFamily, s.Model)
}

func (s DeviceState) effectiveFamily() string {
	if f := NormalizeFamily(s.ProductFamily); f != "" {
		return f
	}
	return s.effectiveProfile().ProductFamily
}

func (s DeviceState) effectiveVersion() string {
	if v := strings.TrimSpace(s.Version); v != "" {
		return v
	}
	return s.effectiveProfile().DefaultVersion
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
	switch s.effectiveFamily() {
	case FamilyArubaCX:
		return fmt.Sprintf("Aruba %s %s", s.Model, s.effectiveVersion())
	case FamilyArubaSwitch:
		return fmt.Sprintf("%s, revision %s, ROM %s", s.Model, s.effectiveVersion(), "WC.16.01.0008")
	case FamilyArubaOS:
		return fmt.Sprintf("ArubaOS (MODEL: %s), Version %s", s.ShortModel, s.effectiveVersion())
	case FamilyArubaCPPM:
		return fmt.Sprintf("ClearPass Policy Manager %s (%s)", s.effectiveVersion(), s.ShortModel)
	default:
		return fmt.Sprintf("Aruba %s %s", s.Model, s.effectiveVersion())
	}
}

func boolPtr(b bool) *bool { return &b }

func deterministicSerial(id, prefix string) string {
	sum := sha256.Sum256([]byte("simverse-aruba-serial:" + id))
	const alpha = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	if prefix == "" {
		prefix = "SG14"
	}
	// Standard 10-character HPE/Aruba serial (e.g. SG14K9204F)
	suffix := make([]byte, 6)
	for i := 0; i < 6; i++ {
		suffix[i] = alpha[int(sum[i])%len(alpha)]
	}
	return prefix + string(suffix)
}

func deterministicMAC(id string, index int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("simverse-aruba-mac:%s:%d", id, index)))
	// Aruba Networks OUI 00:0b:86
	return fmt.Sprintf("00:0b:86:%02x:%02x:%02x", sum[0], sum[1], byte((int(sum[2])+index)&0xff))
}

func (t *Twin) baselineState() DeviceState {
	return t.baselineStateForProfile(builtinProfiles["cx-6300m"])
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
		ifaces[i] = iface
	}

	var hotfixes []string
	if p.ProductFamily == FamilyArubaCPPM {
		hotfixes = []string{
			"ClearPass 6.11.6 Cumulative Patch (2024-03-04)",
		}
	}

	return DeviceState{
		Profile:           p.Name,
		ProductFamily:     p.ProductFamily,
		Model:             p.Model,
		ShortModel:        p.ShortModel,
		PartNumber:        p.PartNumber,
		Version:           p.DefaultVersion,
		BuildDate:         p.BuildDate,
		Hostname:          shortHost,
		Serial:            deterministicSerial(t.id, p.SerialPrefix),
		BaseMAC:           deterministicMAC(t.id, 0),
		Username:          "admin",
		Password:          "simverse",
		Community:         "public",
		Interfaces:        ifaces,
		InstalledHotfixes: hotfixes,
		SSH:               SSHConfig{ServerVersion: p.SSHServerVersion},
		SNMP: SNMPConfig{
			Enabled:     boolPtr(true),
			Community:   "public",
			SysContact:  "netops@simverse.local",
			SysLocation: "Simverse Campus Closet B",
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

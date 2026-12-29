package juniper

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
)

// Interface models a logical/physical Junos interface entry.
type Interface struct {
	Index       int    `json:"index"`
	Name        string `json:"name"`
	Physical    string `json:"physical"`
	Description string `json:"description,omitempty"`
	IPAddress   string `json:"ip_address,omitempty"`
	PrefixLen   int    `json:"prefix_len,omitempty"`
	MACAddress  string `json:"mac_address,omitempty"`
	Zone        string `json:"zone,omitempty"`
	AdminUp     bool   `json:"admin_up"`
	OperUp      bool   `json:"oper_up"`
}

// SecurityPolicy models a Junos SRX security policy rule.
type SecurityPolicy struct {
	Name        string `json:"name"`
	FromZone    string `json:"from_zone"`
	ToZone      string `json:"to_zone"`
	SourceAddr  string `json:"source_address"`
	DestAddr    string `json:"destination_address"`
	Application string `json:"application"`
	Action      string `json:"action"` // permit | deny | reject
}

// StaticRoute models a Junos routing-options static route.
type StaticRoute struct {
	Destination string `json:"destination"`
	NextHop     string `json:"next_hop"`
	Interface   string `json:"interface,omitempty"`
}

// SSHConfig holds SSH daemon settings.
type SSHConfig struct {
	ServerVersion string `json:"server_version,omitempty"`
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

// DeviceState is the persisted SQLite record for a Juniper Junos OS twin.
type DeviceState struct {
	Profile          string           `json:"profile"`
	ProductFamily    string           `json:"product_family"`
	Model            string           `json:"model"`
	FRUModel         string           `json:"fru_model"`
	ChassisDesc      string           `json:"chassis_desc"`
	Version          string           `json:"version"`
	BuildDate        string           `json:"build_date"`
	BuildTimestamp   string           `json:"build_timestamp"`
	Hostname         string           `json:"hostname"`
	Serial           string           `json:"serial"`
	PartNumber       string           `json:"part_number"`
	Username         string           `json:"username"`
	Password         string           `json:"password"`
	Community        string           `json:"community"`
	Interfaces       []Interface      `json:"interfaces"`
	SecurityPolicies []SecurityPolicy `json:"security_policies,omitempty"`
	StaticRoutes     []StaticRoute    `json:"static_routes,omitempty"`
	ExtraSetLines    []string         `json:"extra_set_lines,omitempty"`
	SSH              SSHConfig        `json:"ssh"`
	SNMP             SNMPConfig       `json:"snmp"`
	Services         ServicesConfig   `json:"services"`
	TLS              TLSConfig        `json:"tls"`
}

type seedConfig struct {
	Profile          string           `json:"profile"`
	ProductFamily    string           `json:"product_family"`
	Model            string           `json:"model"`
	Version          string           `json:"version"`
	BuildDate        string           `json:"build_date"`
	Hostname         string           `json:"hostname"`
	Serial           string           `json:"serial"`
	Username         string           `json:"username"`
	Password         string           `json:"password"`
	Community        string           `json:"community"`
	Interfaces       []Interface      `json:"interfaces"`
	SecurityPolicies []SecurityPolicy `json:"security_policies"`
	StaticRoutes     []StaticRoute    `json:"static_routes"`
	SSH              *SSHConfig       `json:"ssh"`
	SNMP             *SNMPConfig      `json:"snmp"`
	Services         *ServicesConfig  `json:"services"`
	TLS              *TLSConfig       `json:"tls"`
}

func decodeSeed(data map[string]any) (seedConfig, error) {
	var cfg seedConfig
	if len(data) == 0 {
		return cfg, nil
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return cfg, fmt.Errorf("marshal juniper seed: %w", err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("unmarshal juniper seed: %w", err)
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

func (s DeviceState) effectiveBuildDate() string {
	if d := strings.TrimSpace(s.BuildDate); d != "" {
		return d
	}
	return s.effectiveProfile().BuildDate
}

func (s DeviceState) effectiveBuildTimestamp() string {
	if ts := strings.TrimSpace(s.BuildTimestamp); ts != "" {
		return ts
	}
	if d := strings.TrimSpace(s.BuildDate); d != "" {
		return d + " 08:00:00 UTC"
	}
	return s.effectiveProfile().BuildTimestamp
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
	role := "internet router"
	if s.effectiveFamily() == FamilyEX || s.effectiveFamily() == FamilyQFX {
		role = "Ethernet Switch"
	}
	return fmt.Sprintf("Juniper Networks, Inc. %s %s, kernel JUNOS %s, Build date: %s Copyright (c) 1996-2024 Juniper Networks, Inc.",
		s.Model, role, s.effectiveVersion(), s.effectiveBuildTimestamp())
}

func boolPtr(b bool) *bool { return &b }

func deterministicSerial(id, prefix string) string {
	sum := sha256.Sum256([]byte("simverse-juniper-serial:" + id))
	const alpha = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	if prefix == "" {
		prefix = "CV02"
	}
	// Standard 12-character Juniper chassis serial (e.g. CV0224AF0194)
	suffix := make([]byte, 8)
	for i := 0; i < 8; i++ {
		suffix[i] = alpha[int(sum[i])%len(alpha)]
	}
	return prefix + string(suffix)
}

func deterministicMAC(id string, index int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("simverse-juniper-mac:%s:%d", id, index)))
	// Juniper Networks OUI 00:05:85
	return fmt.Sprintf("00:05:85:%02x:%02x:%02x", sum[0], sum[1], byte((int(sum[2])+index)&0xff))
}

func (t *Twin) baselineState() DeviceState {
	return t.baselineStateForProfile(builtinProfiles["srx300"])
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
		if iface.Physical == "" {
			iface.Physical = strings.SplitN(iface.Name, ".", 2)[0]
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

	var policies []SecurityPolicy
	if p.ProductFamily == FamilySRX {
		policies = []SecurityPolicy{
			{
				Name:        "trust-to-untrust",
				FromZone:    "trust",
				ToZone:      "untrust",
				SourceAddr:  "any",
				DestAddr:    "any",
				Application: "any",
				Action:      "permit",
			},
			{
				Name:        "default-deny",
				FromZone:    "untrust",
				ToZone:      "trust",
				SourceAddr:  "any",
				DestAddr:    "any",
				Application: "any",
				Action:      "deny",
			},
		}
	}

	routes := []StaticRoute{
		{Destination: "0.0.0.0/0", NextHop: "10.10.254.1", Interface: ifaces[0].Name},
	}

	return DeviceState{
		Profile:          p.Name,
		ProductFamily:    p.ProductFamily,
		Model:            p.Model,
		FRUModel:         p.FRUModel,
		ChassisDesc:      p.ChassisDesc,
		Version:          p.DefaultVersion,
		BuildDate:        p.BuildDate,
		BuildTimestamp:   p.BuildTimestamp,
		Hostname:         shortHost,
		Serial:           deterministicSerial(t.id, p.SerialPrefix),
		PartNumber:       p.PartNumber,
		Username:         "admin",
		Password:         "simverse",
		Community:        "public",
		Interfaces:       ifaces,
		SecurityPolicies: policies,
		StaticRoutes:     routes,
		SSH:              SSHConfig{ServerVersion: p.SSHServerVersion},
		SNMP: SNMPConfig{
			Enabled:     boolPtr(true),
			Community:   "public",
			SysContact:  "noc@simverse.local",
			SysLocation: "Simverse Lab Rack A",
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

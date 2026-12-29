package juniper

import (
	"sort"
	"strings"
)

// Product family constants for Juniper Junos OS appliances.
const (
	FamilySRX = "srx"
	FamilyMX  = "mx"
	FamilyEX  = "ex"
	FamilyQFX = "qfx"
)

// DeviceProfile captures coherent hardware/virtual defaults for a Juniper Junos OS platform.
type DeviceProfile struct {
	Name              string
	ProductFamily     string // srx | mx | ex | qfx
	Model             string // lowercase Junos CLI model, e.g. "srx300", "mx204", "ex4300-48p"
	FRUModel          string // uppercase hardware model, e.g. "SRX300", "MX204"
	ChassisDesc       string // JUNIPER-MIB jnxBoxDescr, e.g. "Juniper SRX300 Internet Router"
	DefaultVersion    string // e.g. "22.4R3-S2.11"
	BuildDate         string // YYYY-MM-DD, e.g. "2024-05-10"
	BuildTimestamp    string // YYYY-MM-DD HH:MM:SS UTC
	SerialPrefix      string // 4-char Juniper serial prefix
	PartNumber        string // Juniper chassis part number
	MemoryMB          int
	SysObjectID       string // JUNIPER-MIB jnxProducts OID (.1.3.6.1.4.1.2636.1.1.1.*)
	SSHServerVersion  string
	DefaultInterfaces []Interface
}

var builtinProfiles = map[string]DeviceProfile{
	// -------------------------------------------------------------------------
	// SRX Series Services Gateways / Firewalls
	// -------------------------------------------------------------------------
	"srx300": {
		Name:             "srx300",
		ProductFamily:    FamilySRX,
		Model:            "srx300",
		FRUModel:         "SRX300",
		ChassisDesc:      "Juniper SRX300 Internet Router",
		DefaultVersion:   "22.4R3-S2.11",
		BuildDate:        "2024-05-10",
		BuildTimestamp:   "2024-05-10 08:12:44 UTC",
		SerialPrefix:     "CV02",
		PartNumber:       "750-060711",
		MemoryMB:         4096,
		SysObjectID:      ".1.3.6.1.4.1.2636.1.1.1.2.114",
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "fxp0.0", Physical: "fxp0", Description: "Management", AdminUp: true, OperUp: true},
			{Index: 2, Name: "ge-0/0/0.0", Physical: "ge-0/0/0", Description: "Untrust-WAN", IPAddress: "198.51.100.10", PrefixLen: 24, Zone: "untrust", AdminUp: true, OperUp: true},
			{Index: 3, Name: "ge-0/0/1.0", Physical: "ge-0/0/1", Description: "Trust-LAN", IPAddress: "192.168.10.1", PrefixLen: 24, Zone: "trust", AdminUp: true, OperUp: true},
			{Index: 4, Name: "ge-0/0/2.0", Physical: "ge-0/0/2", Description: "DMZ", IPAddress: "172.16.10.1", PrefixLen: 24, Zone: "dmz", AdminUp: true, OperUp: true},
		},
	},
	"srx1500": {
		Name:             "srx1500",
		ProductFamily:    FamilySRX,
		Model:            "srx1500",
		FRUModel:         "SRX1500",
		ChassisDesc:      "Juniper SRX1500 Internet Router",
		DefaultVersion:   "23.2R2-S1.3",
		BuildDate:        "2024-06-21",
		BuildTimestamp:   "2024-06-21 11:30:12 UTC",
		SerialPrefix:     "DN18",
		PartNumber:       "750-059530",
		MemoryMB:         16384,
		SysObjectID:      ".1.3.6.1.4.1.2636.1.1.1.2.112",
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "fxp0.0", Physical: "fxp0", Description: "OOB-Management", AdminUp: true, OperUp: true},
			{Index: 2, Name: "ge-0/0/0.0", Physical: "ge-0/0/0", Description: "Edge-Uplink", IPAddress: "203.0.113.15", PrefixLen: 24, Zone: "untrust", AdminUp: true, OperUp: true},
			{Index: 3, Name: "xe-0/0/16.0", Physical: "xe-0/0/16", Description: "Core-Trust-10G", IPAddress: "10.20.0.1", PrefixLen: 24, Zone: "trust", AdminUp: true, OperUp: true},
			{Index: 4, Name: "xe-0/0/17.0", Physical: "xe-0/0/17", Description: "DMZ-10G", IPAddress: "172.16.20.1", PrefixLen: 24, Zone: "dmz", AdminUp: true, OperUp: true},
		},
	},
	"vsrx3": {
		Name:             "vsrx3",
		ProductFamily:    FamilySRX,
		Model:            "vsrx3",
		FRUModel:         "VSRX3",
		ChassisDesc:      "Juniper VSRX3 Internet Router",
		DefaultVersion:   "22.4R3-S2.11",
		BuildDate:        "2024-05-10",
		BuildTimestamp:   "2024-05-10 08:12:44 UTC",
		SerialPrefix:     "VM64",
		PartNumber:       "BUILTIN",
		MemoryMB:         8192,
		SysObjectID:      ".1.3.6.1.4.1.2636.1.1.1.2.129",
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "fxp0.0", Physical: "fxp0", Description: "Management", AdminUp: true, OperUp: true},
			{Index: 2, Name: "ge-0/0/0.0", Physical: "ge-0/0/0", Description: "Cloud-Untrust", IPAddress: "198.51.100.30", PrefixLen: 24, Zone: "untrust", AdminUp: true, OperUp: true},
			{Index: 3, Name: "ge-0/0/1.0", Physical: "ge-0/0/1", Description: "VPC-Trust", IPAddress: "10.30.0.1", PrefixLen: 24, Zone: "trust", AdminUp: true, OperUp: true},
		},
	},

	// -------------------------------------------------------------------------
	// MX Series Universal Routing Platforms
	// -------------------------------------------------------------------------
	"mx204": {
		Name:             "mx204",
		ProductFamily:    FamilyMX,
		Model:            "mx204",
		FRUModel:         "MX204",
		ChassisDesc:      "Juniper MX204 Internet Router",
		DefaultVersion:   "22.4R3-S1.6",
		BuildDate:        "2024-03-15",
		BuildTimestamp:   "2024-03-15 14:22:09 UTC",
		SerialPrefix:     "JN12",
		PartNumber:       "750-069579",
		MemoryMB:         32768,
		SysObjectID:      ".1.3.6.1.4.1.2636.1.1.1.2.138",
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "fxp0.0", Physical: "fxp0", Description: "Management", AdminUp: true, OperUp: true},
			{Index: 2, Name: "et-0/0/0.0", Physical: "et-0/0/0", Description: "Transit-ISP-A", IPAddress: "203.0.113.2", PrefixLen: 30, AdminUp: true, OperUp: true},
			{Index: 3, Name: "et-0/0/1.0", Physical: "et-0/0/1", Description: "Core-Backbone", IPAddress: "10.40.0.1", PrefixLen: 30, AdminUp: true, OperUp: true},
			{Index: 4, Name: "lo0.0", Physical: "lo0", Description: "Router-ID", IPAddress: "10.255.0.1", PrefixLen: 32, AdminUp: true, OperUp: true},
		},
	},
	"mx480": {
		Name:             "mx480",
		ProductFamily:    FamilyMX,
		Model:            "mx480",
		FRUModel:         "MX480",
		ChassisDesc:      "Juniper MX480 Internet Router",
		DefaultVersion:   "21.4R3-S5.4",
		BuildDate:        "2023-11-18",
		BuildTimestamp:   "2023-11-18 09:45:10 UTC",
		SerialPrefix:     "JN14",
		PartNumber:       "740-017343",
		MemoryMB:         65536,
		SysObjectID:      ".1.3.6.1.4.1.2636.1.1.1.2.25",
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "fxp0.0", Physical: "fxp0", Description: "OOB-Management", AdminUp: true, OperUp: true},
			{Index: 2, Name: "xe-0/0/0.0", Physical: "xe-0/0/0", Description: "Peering-IX", IPAddress: "198.51.100.48", PrefixLen: 24, AdminUp: true, OperUp: true},
			{Index: 3, Name: "et-1/0/0.0", Physical: "et-1/0/0", Description: "MPLS-Core-West", IPAddress: "10.50.0.1", PrefixLen: 30, AdminUp: true, OperUp: true},
			{Index: 4, Name: "lo0.0", Physical: "lo0", Description: "Loopback0", IPAddress: "10.255.0.2", PrefixLen: 32, AdminUp: true, OperUp: true},
		},
	},

	// -------------------------------------------------------------------------
	// EX & QFX Series Ethernet Switches
	// -------------------------------------------------------------------------
	"ex4300": {
		Name:             "ex4300",
		ProductFamily:    FamilyEX,
		Model:            "ex4300-48p",
		FRUModel:         "EX4300-48P",
		ChassisDesc:      "Juniper EX4300-48P Ethernet Switch",
		DefaultVersion:   "21.4R3-S5.4",
		BuildDate:        "2023-11-18",
		BuildTimestamp:   "2023-11-18 09:45:10 UTC",
		SerialPrefix:     "PE37",
		PartNumber:       "750-044903",
		MemoryMB:         2048,
		SysObjectID:      ".1.3.6.1.4.1.2636.1.1.1.2.63",
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "vme.0", Physical: "vme", Description: "Management", AdminUp: true, OperUp: true},
			{Index: 2, Name: "ge-0/0/0.0", Physical: "ge-0/0/0", Description: "Access-Floor2", AdminUp: true, OperUp: true},
			{Index: 3, Name: "xe-0/2/0.0", Physical: "xe-0/2/0", Description: "Uplink-Dist-10G", AdminUp: true, OperUp: true},
			{Index: 4, Name: "irb.10", Physical: "irb", Description: "VLAN10-Corp", IPAddress: "10.60.10.1", PrefixLen: 24, AdminUp: true, OperUp: true},
		},
	},
	"qfx5120": {
		Name:             "qfx5120",
		ProductFamily:    FamilyQFX,
		Model:            "qfx5120-48y-8c",
		FRUModel:         "QFX5120-48Y-8C",
		ChassisDesc:      "Juniper QFX5120-48Y-8C Ethernet Switch",
		DefaultVersion:   "22.4R3-S1.6",
		BuildDate:        "2024-03-15",
		BuildTimestamp:   "2024-03-15 14:22:09 UTC",
		SerialPrefix:     "VF37",
		PartNumber:       "750-080643",
		MemoryMB:         16384,
		SysObjectID:      ".1.3.6.1.4.1.2636.1.1.1.4.82.22",
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "em0.0", Physical: "em0", Description: "OOB-Mgmt", AdminUp: true, OperUp: true},
			{Index: 2, Name: "xe-0/0/0.0", Physical: "xe-0/0/0", Description: "Server-Leaf-01", AdminUp: true, OperUp: true},
			{Index: 3, Name: "et-0/0/48.0", Physical: "et-0/0/48", Description: "Spine-100G-A", IPAddress: "10.70.0.1", PrefixLen: 31, AdminUp: true, OperUp: true},
			{Index: 4, Name: "lo0.0", Physical: "lo0", Description: "VTEP-Loopback", IPAddress: "10.255.1.1", PrefixLen: 32, AdminUp: true, OperUp: true},
		},
	},
}

// ProfileNames returns all built-in profile identifiers sorted alphabetically.
func ProfileNames() []string {
	names := make([]string, 0, len(builtinProfiles))
	for k := range builtinProfiles {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// LookupProfile returns a built-in profile by normalized key.
func LookupProfile(name string) (DeviceProfile, bool) {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" {
		return DeviceProfile{}, false
	}
	if p, ok := builtinProfiles[key]; ok {
		return p, true
	}
	switch key {
	case "srx", "srx-300":
		return builtinProfiles["srx300"], true
	case "srx-1500":
		return builtinProfiles["srx1500"], true
	case "vsrx", "vsrx-3":
		return builtinProfiles["vsrx3"], true
	case "mx", "mx-204":
		return builtinProfiles["mx204"], true
	case "mx-480":
		return builtinProfiles["mx480"], true
	case "ex", "ex-4300", "ex4300-48p":
		return builtinProfiles["ex4300"], true
	case "qfx", "qfx-5120", "qfx5120-48y-8c":
		return builtinProfiles["qfx5120"], true
	}
	return DeviceProfile{}, false
}

// InferProfile selects the best matching built-in profile from explicit profile, family, or model hints.
func InferProfile(profile, family, model string) DeviceProfile {
	if p, ok := LookupProfile(profile); ok {
		return p
	}
	m := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.Contains(m, "srx1500"):
		return builtinProfiles["srx1500"]
	case strings.Contains(m, "vsrx"):
		return builtinProfiles["vsrx3"]
	case strings.Contains(m, "srx"):
		return builtinProfiles["srx300"]
	case strings.Contains(m, "mx480"):
		return builtinProfiles["mx480"]
	case strings.Contains(m, "mx"):
		return builtinProfiles["mx204"]
	case strings.Contains(m, "qfx"):
		return builtinProfiles["qfx5120"]
	case strings.Contains(m, "ex"):
		return builtinProfiles["ex4300"]
	}
	switch NormalizeFamily(family) {
	case FamilyMX:
		return builtinProfiles["mx204"]
	case FamilyEX:
		return builtinProfiles["ex4300"]
	case FamilyQFX:
		return builtinProfiles["qfx5120"]
	default:
		return builtinProfiles["srx300"]
	}
}

// NormalizeFamily canonicalizes Juniper product family aliases.
func NormalizeFamily(f string) string {
	switch strings.ToLower(strings.TrimSpace(f)) {
	case "srx", "firewall", "security":
		return FamilySRX
	case "mx", "router":
		return FamilyMX
	case "ex", "switch":
		return FamilyEX
	case "qfx":
		return FamilyQFX
	default:
		return ""
	}
}

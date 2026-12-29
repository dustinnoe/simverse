package arista

import (
	"sort"
	"strings"
)

// Shell mode constants for Arista EOS SSH sessions.
const (
	ShellModeCLI  = "cli"
	ShellModeBash = "bash"
)

// DeviceProfile captures coherent hardware/virtual defaults for an Arista EOS platform.
type DeviceProfile struct {
	Name              string
	Model             string // e.g., "DCS-7050SX3-48YC8", "vEOS-lab", "cEOSLab"
	HardwareRev       string // e.g., "12.01"
	DefaultVersion    string // e.g., "4.31.2F"
	InternalBuild     string // e.g., "34812091"
	Architecture      string // x86_64
	SerialPrefix      string // 3-char Arista serial prefix, e.g., "JPE"
	MemoryKB          int
	SysObjectID       string // ARISTA-PRODUCTS-MIB (.1.3.6.1.4.1.30065.1.3011.*)
	SSHServerVersion  string
	DefaultShellMode  string // cli | bash
	DefaultInterfaces []Interface
}

var builtinProfiles = map[string]DeviceProfile{
	"dcs-7050sx3-48yc8": {
		Name:             "dcs-7050sx3-48yc8",
		Model:            "DCS-7050SX3-48YC8",
		HardwareRev:      "12.01",
		DefaultVersion:   "4.31.2F",
		InternalBuild:    "35481920",
		Architecture:     "x86_64",
		SerialPrefix:     "JPE",
		MemoryKB:         8152412,
		SysObjectID:      ".1.3.6.1.4.1.30065.1.3011.7050.3282.48",
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultShellMode: ShellModeCLI,
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "Management1", Description: "OOB-Mgmt", AdminUp: true, OperUp: true, Speed: "1Gbps"},
			{Index: 2, Name: "Ethernet1", Description: "Server-Leaf-01", AdminUp: true, OperUp: true, Speed: "25Gbps"},
			{Index: 3, Name: "Ethernet49/1", Description: "Spine-01-100G", IPAddress: "10.80.0.1", PrefixLen: 31, AdminUp: true, OperUp: true, Speed: "100Gbps"},
			{Index: 4, Name: "Loopback0", Description: "VTEP-RouterID", IPAddress: "10.255.10.1", PrefixLen: 32, AdminUp: true, OperUp: true, Speed: "10Gbps"},
		},
	},
	"dcs-7280cr3-32p4": {
		Name:             "dcs-7280cr3-32p4",
		Model:            "DCS-7280CR3-32P4",
		HardwareRev:      "11.02",
		DefaultVersion:   "4.30.5M",
		InternalBuild:    "34102815",
		Architecture:     "x86_64",
		SerialPrefix:     "SSJ",
		MemoryKB:         32864120,
		SysObjectID:      ".1.3.6.1.4.1.30065.1.3011.7280.3282.32",
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultShellMode: ShellModeCLI,
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "Management1", Description: "OOB-Mgmt", AdminUp: true, OperUp: true, Speed: "1Gbps"},
			{Index: 2, Name: "Ethernet1/1", Description: "DCI-Edge-100G", IPAddress: "198.51.100.80", PrefixLen: 30, AdminUp: true, OperUp: true, Speed: "100Gbps"},
			{Index: 3, Name: "Ethernet33/1", Description: "Core-400G", IPAddress: "10.81.0.1", PrefixLen: 31, AdminUp: true, OperUp: true, Speed: "400Gbps"},
			{Index: 4, Name: "Loopback0", Description: "Router-ID", IPAddress: "10.255.10.2", PrefixLen: 32, AdminUp: true, OperUp: true, Speed: "10Gbps"},
		},
	},
	"dcs-7060cx-32s": {
		Name:             "dcs-7060cx-32s",
		Model:            "DCS-7060CX-32S",
		HardwareRev:      "02.11",
		DefaultVersion:   "4.29.4M",
		InternalBuild:    "32914088",
		Architecture:     "x86_64",
		SerialPrefix:     "JAS",
		MemoryKB:         8152412,
		SysObjectID:      ".1.3.6.1.4.1.30065.1.3011.7060.3282.32",
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultShellMode: ShellModeCLI,
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "Management1", Description: "OOB-Mgmt", AdminUp: true, OperUp: true, Speed: "1Gbps"},
			{Index: 2, Name: "Ethernet1/1", Description: "Leaf-01-100G", IPAddress: "10.82.0.1", PrefixLen: 31, AdminUp: true, OperUp: true, Speed: "100Gbps"},
			{Index: 3, Name: "Ethernet2/1", Description: "Leaf-02-100G", IPAddress: "10.82.0.3", PrefixLen: 31, AdminUp: true, OperUp: true, Speed: "100Gbps"},
		},
	},
	"dcs-720xp-48y6": {
		Name:             "dcs-720xp-48y6",
		Model:            "CCS-720XP-48Y6",
		HardwareRev:      "11.00",
		DefaultVersion:   "4.31.1F",
		InternalBuild:    "34991204",
		Architecture:     "x86_64",
		SerialPrefix:     "XTH",
		MemoryKB:         4096000,
		SysObjectID:      ".1.3.6.1.4.1.30065.1.3011.720.3282.48",
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultShellMode: ShellModeCLI,
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "Management1", Description: "Campus-Mgmt", AdminUp: true, OperUp: true, Speed: "1Gbps"},
			{Index: 2, Name: "Ethernet1", Description: "AP-Floor1-PoE", AdminUp: true, OperUp: true, Speed: "2.5Gbps"},
			{Index: 3, Name: "Ethernet49", Description: "Dist-Uplink-25G", AdminUp: true, OperUp: true, Speed: "25Gbps"},
			{Index: 4, Name: "Vlan10", Description: "Corp-Users", IPAddress: "10.83.10.1", PrefixLen: 24, AdminUp: true, OperUp: true, Speed: "10Gbps"},
		},
	},
	"veos-lab": {
		Name:             "veos-lab",
		Model:            "vEOS-lab",
		HardwareRev:      "00.00",
		DefaultVersion:   "4.31.2F",
		InternalBuild:    "35481920",
		Architecture:     "x86_64",
		SerialPrefix:     "VEO",
		MemoryKB:         4048120,
		SysObjectID:      ".1.3.6.1.4.1.30065.1.3011.1",
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultShellMode: ShellModeCLI,
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "Management1", Description: "Lab-Mgmt", AdminUp: true, OperUp: true, Speed: "1Gbps"},
			{Index: 2, Name: "Ethernet1", Description: "Peer-A", IPAddress: "10.84.0.1", PrefixLen: 30, AdminUp: true, OperUp: true, Speed: "10Gbps"},
			{Index: 3, Name: "Ethernet2", Description: "Peer-B", IPAddress: "10.84.0.5", PrefixLen: 30, AdminUp: true, OperUp: true, Speed: "10Gbps"},
		},
	},
	"ceos-lab": {
		Name:             "ceos-lab",
		Model:            "cEOSLab",
		HardwareRev:      "00.00",
		DefaultVersion:   "4.30.3M",
		InternalBuild:    "33804112",
		Architecture:     "x86_64",
		SerialPrefix:     "CEO",
		MemoryKB:         4048120,
		SysObjectID:      ".1.3.6.1.4.1.30065.1.3011.2",
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultShellMode: ShellModeBash,
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "Management0", Description: "Container-Mgmt", AdminUp: true, OperUp: true, Speed: "1Gbps"},
			{Index: 2, Name: "Ethernet1", Description: "Fabric-Link-1", IPAddress: "10.85.0.1", PrefixLen: 31, AdminUp: true, OperUp: true, Speed: "10Gbps"},
		},
	},
}

// ProfileNames returns all built-in Arista EOS profile identifiers sorted alphabetically.
func ProfileNames() []string {
	names := make([]string, 0, len(builtinProfiles))
	for k := range builtinProfiles {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// LookupProfile resolves a built-in profile by normalized key or common alias.
func LookupProfile(name string) (DeviceProfile, bool) {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" {
		return DeviceProfile{}, false
	}
	if p, ok := builtinProfiles[key]; ok {
		return p, true
	}
	switch key {
	case "7050", "7050sx3", "dcs-7050":
		return builtinProfiles["dcs-7050sx3-48yc8"], true
	case "7280", "7280cr3", "dcs-7280":
		return builtinProfiles["dcs-7280cr3-32p4"], true
	case "7060", "7060cx", "dcs-7060":
		return builtinProfiles["dcs-7060cx-32s"], true
	case "720xp", "ccs-720xp-48y6":
		return builtinProfiles["dcs-720xp-48y6"], true
	case "veos":
		return builtinProfiles["veos-lab"], true
	case "ceos":
		return builtinProfiles["ceos-lab"], true
	}
	return DeviceProfile{}, false
}

// InferProfile selects the closest built-in Arista EOS profile.
func InferProfile(profile, model string) DeviceProfile {
	if p, ok := LookupProfile(profile); ok {
		return p
	}
	m := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.Contains(m, "7280"):
		return builtinProfiles["dcs-7280cr3-32p4"]
	case strings.Contains(m, "7060"):
		return builtinProfiles["dcs-7060cx-32s"]
	case strings.Contains(m, "720xp"):
		return builtinProfiles["dcs-720xp-48y6"]
	case strings.Contains(m, "veos"):
		return builtinProfiles["veos-lab"]
	case strings.Contains(m, "ceos"):
		return builtinProfiles["ceos-lab"]
	default:
		return builtinProfiles["dcs-7050sx3-48yc8"]
	}
}

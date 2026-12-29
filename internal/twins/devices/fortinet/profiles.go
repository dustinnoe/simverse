package fortinet

import (
	"sort"
	"strings"
)

// Product family constants supported by the Fortinet FortiOS twin.
const (
	FamilyFortiGate     = "fortigate"
	FamilyFortiManager  = "fortimanager"
	FamilyFortiAnalyzer = "fortianalyzer"
	FamilyFortiWeb      = "fortiweb"
	FamilyFortiSwitch   = "fortiswitch"
)

// DeviceProfile captures coherent hardware/virtual appliance defaults for a Fortinet
// platform running FortiOS (FortiGate, FortiManager, FortiAnalyzer, FortiWeb, FortiSwitch).
type DeviceProfile struct {
	Name              string
	ProductFamily     string // fortigate | fortimanager | fortianalyzer | fortiweb | fortiswitch
	Model             string // e.g., "FortiGate-100F", "FortiGate-VM64", "FortiManager-VM64"
	PlatformType      string // e.g., "FG100F", "FMG-VM64", "FAZ-VM64"
	DefaultVersion    string // e.g., "7.4.4"
	DefaultBuild      string // e.g., "2662"
	DefaultDate       string // YYMMDD build date, e.g., "240515"
	ReleaseTag        string // e.g., "GA.F" or "GA"
	SerialPrefix      string // 6-char Fortinet hardware/VM prefix, e.g., "FG100F"
	PartNumber        string // e.g., "P24680-04"
	CPU               string
	Processors        int
	MemoryKB          int
	SysObjectID       string // FORTINET-FORTIGATE-MIB / FORTINET-CORE-MIB OID
	SSHServerVersion  string
	DefaultInterfaces []Interface
	DefaultSSLVPN     bool
}

var builtinProfiles = map[string]DeviceProfile{
	// -------------------------------------------------------------------------
	// FortiGate Hardware Firewalls
	// -------------------------------------------------------------------------
	"fg-60f": {
		Name:             "fg-60f",
		ProductFamily:    FamilyFortiGate,
		Model:            "FortiGate-60F",
		PlatformType:     "FGT60F",
		DefaultVersion:   "7.4.3",
		DefaultBuild:     "2573",
		DefaultDate:      "240201",
		ReleaseTag:       "GA.F",
		SerialPrefix:     "FGT60F",
		PartNumber:       "P24151-04",
		CPU:              "Fortinet SoC4 ARMv8",
		Processors:       4,
		MemoryKB:         2097152,
		SysObjectID:      ".1.3.6.1.4.1.12356.101.1.608",
		SSHServerVersion: "SSH-2.0-SSH",
		DefaultSSLVPN:    true,
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "wan1", Alias: "ISP-Primary", Mode: "static", AdminUp: true, AllowAccess: "ping https ssh snmp", Role: "wan"},
			{Index: 2, Name: "wan2", Alias: "ISP-Backup", IPAddress: "198.51.100.2", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "wan"},
			{Index: 3, Name: "internal1", Alias: "LAN-Corp", IPAddress: "192.168.10.1", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping https ssh", Role: "lan"},
			{Index: 4, Name: "dmz", Alias: "DMZ", IPAddress: "172.16.10.1", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "dmz"},
		},
	},
	"fg-100f": {
		Name:             "fg-100f",
		ProductFamily:    FamilyFortiGate,
		Model:            "FortiGate-100F",
		PlatformType:     "FG100F",
		DefaultVersion:   "7.4.4",
		DefaultBuild:     "2662",
		DefaultDate:      "240515",
		ReleaseTag:       "GA.F",
		SerialPrefix:     "FG100F",
		PartNumber:       "P24680-04",
		CPU:              "Fortinet SoC4 NP6XLite",
		Processors:       4,
		MemoryKB:         4194304,
		SysObjectID:      ".1.3.6.1.4.1.12356.101.1.1006",
		SSHServerVersion: "SSH-2.0-SSH",
		DefaultSSLVPN:    true,
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt", Alias: "Management", Mode: "static", AdminUp: true, AllowAccess: "ping https ssh snmp", Role: "undefined"},
			{Index: 2, Name: "wan1", Alias: "Uplink-WAN1", IPAddress: "203.0.113.10", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "wan"},
			{Index: 3, Name: "port1", Alias: "Internal-LAN", IPAddress: "10.20.1.1", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping https ssh", Role: "lan"},
			{Index: 4, Name: "dmz", Alias: "DMZ-Services", IPAddress: "172.16.20.1", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "dmz"},
		},
	},
	"fg-200f": {
		Name:             "fg-200f",
		ProductFamily:    FamilyFortiGate,
		Model:            "FortiGate-200F",
		PlatformType:     "FG200F",
		DefaultVersion:   "7.2.7",
		DefaultBuild:     "1577",
		DefaultDate:      "240131",
		ReleaseTag:       "GA.M",
		SerialPrefix:     "FG200F",
		PartNumber:       "P25112-03",
		CPU:              "Intel(R) Xeon(R) D-1528 / NP6XLite",
		Processors:       6,
		MemoryKB:         8388608,
		SysObjectID:      ".1.3.6.1.4.1.12356.101.1.2007",
		SSHServerVersion: "SSH-2.0-SSH",
		DefaultSSLVPN:    true,
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt", Alias: "Management", Mode: "static", AdminUp: true, AllowAccess: "ping https ssh snmp", Role: "undefined"},
			{Index: 2, Name: "ha", Alias: "HA-Heartbeat", IPAddress: "169.254.0.1", SubnetMask: "255.255.255.252", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "undefined"},
			{Index: 3, Name: "port1", Alias: "WAN-Edge", IPAddress: "198.51.100.20", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "wan"},
			{Index: 4, Name: "port2", Alias: "Core-LAN", IPAddress: "10.30.0.1", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping https ssh", Role: "lan"},
		},
	},
	"fg-600f": {
		Name:             "fg-600f",
		ProductFamily:    FamilyFortiGate,
		Model:            "FortiGate-600F",
		PlatformType:     "FG600F",
		DefaultVersion:   "7.2.8",
		DefaultBuild:     "1639",
		DefaultDate:      "240402",
		ReleaseTag:       "GA.M",
		SerialPrefix:     "FG600F",
		PartNumber:       "P26801-02",
		CPU:              "Intel(R) Xeon(R) / NP7",
		Processors:       8,
		MemoryKB:         16777216,
		SysObjectID:      ".1.3.6.1.4.1.12356.101.1.6006",
		SSHServerVersion: "SSH-2.0-SSH",
		DefaultSSLVPN:    true,
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt", Alias: "Management", Mode: "static", AdminUp: true, AllowAccess: "ping https ssh snmp", Role: "undefined"},
			{Index: 2, Name: "ha", Alias: "HA-Sync", IPAddress: "169.254.1.1", SubnetMask: "255.255.255.252", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "undefined"},
			{Index: 3, Name: "port1", Alias: "DC-Transit", IPAddress: "10.40.0.1", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "lan"},
			{Index: 4, Name: "port2", Alias: "Edge-Border", IPAddress: "203.0.113.60", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "wan"},
		},
	},
	"fg-1800f": {
		Name:             "fg-1800f",
		ProductFamily:    FamilyFortiGate,
		Model:            "FortiGate-1800F",
		PlatformType:     "FG180F",
		DefaultVersion:   "7.4.3",
		DefaultBuild:     "2573",
		DefaultDate:      "240201",
		ReleaseTag:       "GA.F",
		SerialPrefix:     "FG180F",
		PartNumber:       "P25777-03",
		CPU:              "Intel(R) Xeon(R) Silver 4216 / NP7",
		Processors:       16,
		MemoryKB:         33554432,
		SysObjectID:      ".1.3.6.1.4.1.12356.101.1.18004",
		SSHServerVersion: "SSH-2.0-SSH",
		DefaultSSLVPN:    false,
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt1", Alias: "OOB-Mgmt", Mode: "static", AdminUp: true, AllowAccess: "ping https ssh snmp", Role: "undefined"},
			{Index: 2, Name: "mgmt2", Alias: "HA-Mgmt", IPAddress: "169.254.2.1", SubnetMask: "255.255.255.252", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "undefined"},
			{Index: 3, Name: "port1", Alias: "Spine-A", IPAddress: "10.50.0.1", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "lan"},
			{Index: 4, Name: "port2", Alias: "Spine-B", IPAddress: "10.50.1.1", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "lan"},
		},
	},
	"fg-3000f": {
		Name:             "fg-3000f",
		ProductFamily:    FamilyFortiGate,
		Model:            "FortiGate-3000F",
		PlatformType:     "FG3K0F",
		DefaultVersion:   "7.0.14",
		DefaultBuild:     "0601",
		DefaultDate:      "240205",
		ReleaseTag:       "GA.M",
		SerialPrefix:     "FG3K0F",
		PartNumber:       "P26990-01",
		CPU:              "Intel(R) Xeon(R) Gold 6248 / Dual NP7",
		Processors:       32,
		MemoryKB:         67108864,
		SysObjectID:      ".1.3.6.1.4.1.12356.101.1.30006",
		SSHServerVersion: "SSH-2.0-SSH",
		DefaultSSLVPN:    false,
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt1", Alias: "OOB-Mgmt", Mode: "static", AdminUp: true, AllowAccess: "ping https ssh snmp", Role: "undefined"},
			{Index: 2, Name: "port1", Alias: "Core-100G-A", IPAddress: "10.60.0.1", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "lan"},
			{Index: 3, Name: "port2", Alias: "Core-100G-B", IPAddress: "10.60.1.1", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "lan"},
		},
	},

	// -------------------------------------------------------------------------
	// FortiGate Virtual Firewalls
	// -------------------------------------------------------------------------
	"fg-vm64": {
		Name:             "fg-vm64",
		ProductFamily:    FamilyFortiGate,
		Model:            "FortiGate-VM64",
		PlatformType:     "FGVM64",
		DefaultVersion:   "7.4.3",
		DefaultBuild:     "2573",
		DefaultDate:      "240201",
		ReleaseTag:       "GA.F",
		SerialPrefix:     "FGVM02",
		PartNumber:       "P00000-00",
		CPU:              "Intel(R) Xeon(R) Platinum 8375C CPU @ 2.90GHz",
		Processors:       4,
		MemoryKB:         8388608,
		SysObjectID:      ".1.3.6.1.4.1.12356.101.1.10004",
		SSHServerVersion: "SSH-2.0-SSH",
		DefaultSSLVPN:    true,
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "port1", Alias: "Management", Mode: "static", AdminUp: true, AllowAccess: "ping https ssh snmp", Role: "undefined"},
			{Index: 2, Name: "port2", Alias: "Trust-Inside", IPAddress: "10.70.0.1", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "lan"},
			{Index: 3, Name: "port3", Alias: "Untrust-Outside", IPAddress: "198.51.100.70", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "wan"},
		},
	},
	"fg-vm64-aws": {
		Name:             "fg-vm64-aws",
		ProductFamily:    FamilyFortiGate,
		Model:            "FortiGate-VM64-AWS",
		PlatformType:     "FGVMAW",
		DefaultVersion:   "7.2.7",
		DefaultBuild:     "1577",
		DefaultDate:      "240131",
		ReleaseTag:       "GA.M",
		SerialPrefix:     "FGVMAW",
		PartNumber:       "P00000-00",
		CPU:              "Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz",
		Processors:       4,
		MemoryKB:         8388608,
		SysObjectID:      ".1.3.6.1.4.1.12356.101.1.10004",
		SSHServerVersion: "SSH-2.0-SSH",
		DefaultSSLVPN:    true,
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "port1", Alias: "Public-ENI", Mode: "static", AdminUp: true, AllowAccess: "ping https ssh snmp", Role: "wan"},
			{Index: 2, Name: "port2", Alias: "Private-VPC", IPAddress: "10.80.0.1", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "lan"},
		},
	},

	// -------------------------------------------------------------------------
	// FortiManager / FortiAnalyzer / FortiWeb / FortiSwitch
	// -------------------------------------------------------------------------
	"fmg-vm64": {
		Name:             "fmg-vm64",
		ProductFamily:    FamilyFortiManager,
		Model:            "FortiManager-VM64",
		PlatformType:     "FMG-VM64",
		DefaultVersion:   "7.4.2",
		DefaultBuild:     "2422",
		DefaultDate:      "240123",
		ReleaseTag:       "GA",
		SerialPrefix:     "FMG-VM",
		PartNumber:       "P00000-00",
		CPU:              "Intel(R) Xeon(R) Gold 6248R CPU @ 3.00GHz",
		Processors:       4,
		MemoryKB:         16777216,
		SysObjectID:      ".1.3.6.1.4.1.12356.103.1.10001",
		SSHServerVersion: "SSH-2.0-SSH",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "port1", Alias: "Management", Mode: "static", AdminUp: true, AllowAccess: "ping https ssh snmp", Role: "undefined"},
			{Index: 2, Name: "port2", Alias: "FMG-Sync", IPAddress: "10.90.0.1", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "undefined"},
		},
	},
	"faz-vm64": {
		Name:             "faz-vm64",
		ProductFamily:    FamilyFortiAnalyzer,
		Model:            "FortiAnalyzer-VM64",
		PlatformType:     "FAZ-VM64",
		DefaultVersion:   "7.4.2",
		DefaultBuild:     "2422",
		DefaultDate:      "240123",
		ReleaseTag:       "GA",
		SerialPrefix:     "FAZ-VM",
		PartNumber:       "P00000-00",
		CPU:              "Intel(R) Xeon(R) Gold 6248R CPU @ 3.00GHz",
		Processors:       8,
		MemoryKB:         33554432,
		SysObjectID:      ".1.3.6.1.4.1.12356.104.1.10001",
		SSHServerVersion: "SSH-2.0-SSH",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "port1", Alias: "Management", Mode: "static", AdminUp: true, AllowAccess: "ping https ssh snmp", Role: "undefined"},
			{Index: 2, Name: "port2", Alias: "Log-Ingest", IPAddress: "10.91.0.1", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "undefined"},
		},
	},
	"fwb-vm64": {
		Name:             "fwb-vm64",
		ProductFamily:    FamilyFortiWeb,
		Model:            "FortiWeb-VM",
		PlatformType:     "FVVM64",
		DefaultVersion:   "7.4.2",
		DefaultBuild:     "0575",
		DefaultDate:      "240219",
		ReleaseTag:       "GA",
		SerialPrefix:     "FVVM02",
		PartNumber:       "P00000-00",
		CPU:              "Intel(R) Xeon(R) Silver 4314 CPU @ 2.40GHz",
		Processors:       4,
		MemoryKB:         8388608,
		SysObjectID:      ".1.3.6.1.4.1.12356.107.1.10001",
		SSHServerVersion: "SSH-2.0-SSH",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "port1", Alias: "Management", Mode: "static", AdminUp: true, AllowAccess: "ping https ssh snmp", Role: "undefined"},
			{Index: 2, Name: "port2", Alias: "WAF-VIP", IPAddress: "10.92.0.1", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "undefined"},
		},
	},
	"fsw-1048e": {
		Name:             "fsw-1048e",
		ProductFamily:    FamilyFortiSwitch,
		Model:            "FortiSwitch-1048E",
		PlatformType:     "FS1048E",
		DefaultVersion:   "7.4.2",
		DefaultBuild:     "0827",
		DefaultDate:      "240118",
		ReleaseTag:       "GA",
		SerialPrefix:     "S1048E",
		PartNumber:       "P21890-02",
		CPU:              "Intel(R) Atom(TM) C2558 @ 2.40GHz",
		Processors:       4,
		MemoryKB:         4194304,
		SysObjectID:      ".1.3.6.1.4.1.12356.106.1.10481",
		SSHServerVersion: "SSH-2.0-SSH",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt", Alias: "OOB-Mgmt", Mode: "static", AdminUp: true, AllowAccess: "ping https ssh snmp", Role: "undefined"},
			{Index: 2, Name: "internal", Alias: "Switch-SVI", IPAddress: "10.93.0.1", SubnetMask: "255.255.255.0", Mode: "static", AdminUp: true, AllowAccess: "ping", Role: "lan"},
			{Index: 3, Name: "port1", Alias: "Uplink-40G", IPAddress: "0.0.0.0", SubnetMask: "0.0.0.0", Mode: "static", AdminUp: true, Role: "lan"},
		},
	},
}

// ProfileNames returns all built-in Fortinet profile names sorted alphabetically.
func ProfileNames() []string {
	out := make([]string, 0, len(builtinProfiles))
	for k := range builtinProfiles {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// LookupProfile resolves a built-in Fortinet profile by name (case-insensitive, '_' -> '-').
func LookupProfile(name string) (DeviceProfile, bool) {
	norm := strings.ToLower(strings.TrimSpace(name))
	if norm == "" {
		return DeviceProfile{}, false
	}
	if p, ok := builtinProfiles[norm]; ok {
		return p, true
	}
	norm = strings.ReplaceAll(norm, "_", "-")
	if p, ok := builtinProfiles[norm]; ok {
		return p, true
	}
	aliases := map[string]string{
		"fortigate":        "fg-100f",
		"fortigate-60f":    "fg-60f",
		"fortigate-100f":   "fg-100f",
		"fortigate-200f":   "fg-200f",
		"fortigate-600f":   "fg-600f",
		"fortigate-1800f":  "fg-1800f",
		"fortigate-3000f":  "fg-3000f",
		"fortigate-vm":     "fg-vm64",
		"fortigate-vm64":   "fg-vm64",
		"fortimanager":     "fmg-vm64",
		"fortimanager-vm":  "fmg-vm64",
		"fortianalyzer":    "faz-vm64",
		"fortianalyzer-vm": "faz-vm64",
		"fortiweb":         "fwb-vm64",
		"fortiweb-vm":      "fwb-vm64",
		"fortiswitch":      "fsw-1048e",
	}
	if mapped, ok := aliases[norm]; ok {
		return builtinProfiles[mapped], true
	}
	return DeviceProfile{}, false
}

// NormalizeFamily canonicalizes a Fortinet product family string.
func NormalizeFamily(f string) string {
	switch strings.ToLower(strings.TrimSpace(f)) {
	case "fortigate", "fortios", "fg", "fgt":
		return FamilyFortiGate
	case "fortimanager", "fmg":
		return FamilyFortiManager
	case "fortianalyzer", "faz":
		return FamilyFortiAnalyzer
	case "fortiweb", "fwb":
		return FamilyFortiWeb
	case "fortiswitch", "fsw":
		return FamilyFortiSwitch
	default:
		return ""
	}
}

// InferProfile selects the best built-in profile from explicit profile, family, or model hints.
func InferProfile(profile, family, model string) DeviceProfile {
	if p, ok := LookupProfile(profile); ok {
		return p
	}
	lowModel := strings.ToLower(strings.TrimSpace(model))
	if lowModel != "" {
		if p, ok := LookupProfile(lowModel); ok {
			return p
		}
		switch {
		case strings.Contains(lowModel, "fortimanager") || strings.Contains(lowModel, "fmg"):
			return builtinProfiles["fmg-vm64"]
		case strings.Contains(lowModel, "fortianalyzer") || strings.Contains(lowModel, "faz"):
			return builtinProfiles["faz-vm64"]
		case strings.Contains(lowModel, "fortiweb") || strings.Contains(lowModel, "fwb"):
			return builtinProfiles["fwb-vm64"]
		case strings.Contains(lowModel, "fortiswitch") || strings.Contains(lowModel, "fsw"):
			return builtinProfiles["fsw-1048e"]
		case strings.Contains(lowModel, "vm"):
			return builtinProfiles["fg-vm64"]
		}
	}
	switch NormalizeFamily(family) {
	case FamilyFortiManager:
		return builtinProfiles["fmg-vm64"]
	case FamilyFortiAnalyzer:
		return builtinProfiles["faz-vm64"]
	case FamilyFortiWeb:
		return builtinProfiles["fwb-vm64"]
	case FamilyFortiSwitch:
		return builtinProfiles["fsw-1048e"]
	default:
		return builtinProfiles["fg-100f"]
	}
}

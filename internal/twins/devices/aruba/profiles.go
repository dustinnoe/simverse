package aruba

import (
	"sort"
	"strings"
)

// Product family constants for HPE Aruba networking and security appliances.
const (
	FamilyArubaCX     = "aruba_cx"     // ArubaOS-CX switches (6300M, 8360)
	FamilyArubaSwitch = "aruba_switch" // ArubaOS-Switch / ProCurve (2930F, 5406R)
	FamilyArubaOS     = "aruba_os"     // ArubaOS Mobility Controllers & Instant APs
	FamilyArubaCPPM   = "aruba_cppm"   // Aruba ClearPass Policy Manager
)

// DeviceProfile captures coherent defaults for an HPE Aruba appliance.
type DeviceProfile struct {
	Name              string
	ProductFamily     string // aruba_cx | aruba_switch | aruba_os | aruba_cppm
	Model             string // Full product description
	ShortModel        string // Model identifier used in AOS/CPPM version banners (e.g. "Aruba7210", "515", "C2000")
	PartNumber        string // HPE SKU (e.g. "JL658A")
	DefaultVersion    string // e.g. "FL.10.13.1010", "WC.16.11.0014", "8.10.0.9", "6.11.6.256414"
	BuildDate         string
	SerialPrefix      string
	SysObjectID       string
	SSHServerVersion  string
	DefaultInterfaces []Interface
}

var builtinProfiles = map[string]DeviceProfile{
	// -------------------------------------------------------------------------
	// ArubaOS-CX Switches
	// -------------------------------------------------------------------------
	"cx-6300m": {
		Name:             "cx-6300m",
		ProductFamily:    FamilyArubaCX,
		Model:            "JL658A 6300M 24SR5 CL6 PoE 4SFP56 Swch",
		ShortModel:       "6300M",
		PartNumber:       "JL658A",
		DefaultVersion:   "FL.10.13.1010",
		BuildDate:        "2024-02-28",
		SerialPrefix:     "SG14",
		SysObjectID:      ".1.3.6.1.4.1.47196.4.1.1.1.12",
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt", Description: "OOB-Management", AdminUp: true, OperUp: true},
			{Index: 2, Name: "1/1/1", Description: "Access-PoE-01", AdminUp: true, OperUp: true},
			{Index: 3, Name: "1/1/25", Description: "Uplink-Core-25G", AdminUp: true, OperUp: true},
			{Index: 4, Name: "vlan10", Description: "Corp-Data", IPAddress: "10.90.10.1", PrefixLen: 24, AdminUp: true, OperUp: true},
		},
	},
	"cx-8360": {
		Name:             "cx-8360",
		ProductFamily:    FamilyArubaCX,
		Model:            "JL700A 8360-32Y4C Swch",
		ShortModel:       "8360",
		PartNumber:       "JL700A",
		DefaultVersion:   "LL.10.12.1000",
		BuildDate:        "2023-11-15",
		SerialPrefix:     "TW21",
		SysObjectID:      ".1.3.6.1.4.1.47196.4.1.1.1.20",
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt", Description: "OOB-Management", AdminUp: true, OperUp: true},
			{Index: 2, Name: "1/1/1", Description: "DC-Leaf-01", IPAddress: "10.91.0.1", PrefixLen: 31, AdminUp: true, OperUp: true},
			{Index: 3, Name: "1/1/33", Description: "VSX-ISL-100G", IPAddress: "10.91.255.1", PrefixLen: 31, AdminUp: true, OperUp: true},
		},
	},

	// -------------------------------------------------------------------------
	// ArubaOS-Switch (ProCurve / Provision)
	// -------------------------------------------------------------------------
	"aos-s-2930f": {
		Name:             "aos-s-2930f",
		ProductFamily:    FamilyArubaSwitch,
		Model:            "Aruba JL254A 2930F-48G-4SFP+ Switch",
		ShortModel:       "2930F-48G-4SFP+",
		PartNumber:       "JL254A",
		DefaultVersion:   "WC.16.11.0014",
		BuildDate:        "2024-01-19",
		SerialPrefix:     "CN84",
		SysObjectID:      ".1.3.6.1.4.1.11.2.3.7.11.181",
		SSHServerVersion: "SSH-2.0-Mocana SSH 6.3",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "DEFAULT_VLAN", Description: "Mgmt-VLAN1", AdminUp: true, OperUp: true},
			{Index: 2, Name: "1", Description: "Workstation-Port1", AdminUp: true, OperUp: true},
			{Index: 3, Name: "49", Description: "Trunk-Uplink-10G", AdminUp: true, OperUp: true},
		},
	},
	"aos-s-5406r": {
		Name:             "aos-s-5406r",
		ProductFamily:    FamilyArubaSwitch,
		Model:            "Aruba J9850A 5406R zl2 Switch",
		ShortModel:       "5406R zl2",
		PartNumber:       "J9850A",
		DefaultVersion:   "KB.16.11.0014",
		BuildDate:        "2024-01-19",
		SerialPrefix:     "SG67",
		SysObjectID:      ".1.3.6.1.4.1.11.2.3.7.11.160",
		SSHServerVersion: "SSH-2.0-Mocana SSH 6.3",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "DEFAULT_VLAN", Description: "Core-Mgmt", AdminUp: true, OperUp: true},
			{Index: 2, Name: "A1", Description: "Dist-Downlink-A1", AdminUp: true, OperUp: true},
			{Index: 3, Name: "B1", Description: "Core-Uplink-B1", AdminUp: true, OperUp: true},
		},
	},

	// -------------------------------------------------------------------------
	// ArubaOS Mobility Controller & Instant Access Point
	// -------------------------------------------------------------------------
	"mc-7210": {
		Name:             "mc-7210",
		ProductFamily:    FamilyArubaOS,
		Model:            "Aruba7210",
		ShortModel:       "Aruba7210",
		PartNumber:       "JW743A",
		DefaultVersion:   "8.10.0.9",
		BuildDate:        "2024-01-10",
		SerialPrefix:     "CK00",
		SysObjectID:      ".1.3.6.1.4.1.14823.1.1.32",
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "vlan 1", Description: "Controller-Mgmt", AdminUp: true, OperUp: true},
			{Index: 2, Name: "gigabitethernet 0/0/0", Description: "Campus-Core", AdminUp: true, OperUp: true},
			{Index: 3, Name: "vlan 100", Description: "Corp-WLAN", IPAddress: "10.95.100.1", PrefixLen: 24, AdminUp: true, OperUp: true},
		},
	},
	"iap-515": {
		Name:             "iap-515",
		ProductFamily:    FamilyArubaOS,
		Model:            "AP-515",
		ShortModel:       "515",
		PartNumber:       "Q9H63A",
		DefaultVersion:   "8.10.0.9",
		BuildDate:        "2024-01-10",
		SerialPrefix:     "CNK9",
		SysObjectID:      ".1.3.6.1.4.1.14823.1.2.111",
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "br0", Description: "AP-Mgmt-Bridge", AdminUp: true, OperUp: true},
			{Index: 2, Name: "eth0", Description: "PoE-Uplink", AdminUp: true, OperUp: true},
		},
	},

	// -------------------------------------------------------------------------
	// Aruba ClearPass Policy Manager (CPPM)
	// -------------------------------------------------------------------------
	"cppm-c2000": {
		Name:             "cppm-c2000",
		ProductFamily:    FamilyArubaCPPM,
		Model:            "ClearPass C2000",
		ShortModel:       "C2000",
		PartNumber:       "JZ509A",
		DefaultVersion:   "6.11.6.256414",
		BuildDate:        "2024-03-04",
		SerialPrefix:     "CN39",
		SysObjectID:      ".1.3.6.1.4.1.14823.1.6.1",
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt", Description: "Management-Port", AdminUp: true, OperUp: true},
			{Index: 2, Name: "data", Description: "RADIUS-TACACS-Data", IPAddress: "10.96.0.10", PrefixLen: 24, AdminUp: true, OperUp: true},
		},
	},
}

// ProfileNames returns all built-in HPE Aruba profile keys sorted alphabetically.
func ProfileNames() []string {
	names := make([]string, 0, len(builtinProfiles))
	for k := range builtinProfiles {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// LookupProfile resolves a built-in Aruba profile by key or common alias.
func LookupProfile(name string) (DeviceProfile, bool) {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" {
		return DeviceProfile{}, false
	}
	if p, ok := builtinProfiles[key]; ok {
		return p, true
	}
	switch key {
	case "6300m", "cx6300", "aruba-cx":
		return builtinProfiles["cx-6300m"], true
	case "8360", "cx8360":
		return builtinProfiles["cx-8360"], true
	case "2930f", "aos-s", "procurve":
		return builtinProfiles["aos-s-2930f"], true
	case "5406r":
		return builtinProfiles["aos-s-5406r"], true
	case "7210", "aruba7210", "controller":
		return builtinProfiles["mc-7210"], true
	case "ap515", "ap-515", "iap":
		return builtinProfiles["iap-515"], true
	case "cppm", "clearpass", "c2000":
		return builtinProfiles["cppm-c2000"], true
	}
	return DeviceProfile{}, false
}

// InferProfile selects the best built-in Aruba profile from profile/family/model hints.
func InferProfile(profile, family, model string) DeviceProfile {
	if p, ok := LookupProfile(profile); ok {
		return p
	}
	m := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.Contains(m, "clearpass") || strings.Contains(m, "cppm") || strings.Contains(m, "c2000"):
		return builtinProfiles["cppm-c2000"]
	case strings.Contains(m, "8360"):
		return builtinProfiles["cx-8360"]
	case strings.Contains(m, "6300"):
		return builtinProfiles["cx-6300m"]
	case strings.Contains(m, "5406"):
		return builtinProfiles["aos-s-5406r"]
	case strings.Contains(m, "2930"):
		return builtinProfiles["aos-s-2930f"]
	case strings.Contains(m, "515"):
		return builtinProfiles["iap-515"]
	case strings.Contains(m, "7210"):
		return builtinProfiles["mc-7210"]
	}
	switch NormalizeFamily(family) {
	case FamilyArubaSwitch:
		return builtinProfiles["aos-s-2930f"]
	case FamilyArubaOS:
		return builtinProfiles["mc-7210"]
	case FamilyArubaCPPM:
		return builtinProfiles["cppm-c2000"]
	default:
		return builtinProfiles["cx-6300m"]
	}
}

// NormalizeFamily canonicalizes HPE Aruba product family names.
func NormalizeFamily(f string) string {
	switch strings.ToLower(strings.TrimSpace(f)) {
	case "aruba_cx", "arubaos-cx", "aos-cx", "cx":
		return FamilyArubaCX
	case "aruba_switch", "aruba_s", "arubaos-switch", "aos-s", "procurve":
		return FamilyArubaSwitch
	case "aruba_os", "arubaos", "wireless", "controller", "iap":
		return FamilyArubaOS
	case "aruba_cppm", "cppm", "clearpass":
		return FamilyArubaCPPM
	default:
		return ""
	}
}

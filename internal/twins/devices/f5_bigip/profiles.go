package f5_bigip

import (
	"sort"
	"strings"
)

// Product family constants for F5 TMOS appliances.
const (
	ProductBIGIP = "BIG-IP"
	ProductBIGIQ = "BIG-IQ"
)

// DefaultProfileName is the default F5 appliance profile when none is specified.
const DefaultProfileName = "bigip-ve"

// DeviceProfile describes a built-in F5 BIG-IP or BIG-IQ appliance model.
type DeviceProfile struct {
	Name              string
	Product           string // BIG-IP | BIG-IQ
	Platform          string // Hardware platform ID (e.g., Z100, C119, S100)
	MarketingName     string // e.g., BIG-IP Virtual Edition, BIG-IP i5800
	DefaultVersion    string
	DefaultBuild      string
	DefaultEdition    string
	DefaultHotfix     string
	SerialPrefix      string
	SysObjectID       string // F5-BIGIP-SYSTEM-MIB sysDeviceModelOIDs (.1.3.6.1.4.1.3375.2.1.3.4.*)
	SSHServerVersion  string
	DefaultModules    map[string]string
	DefaultInterfaces []Interface
}

var builtinProfiles = map[string]DeviceProfile{
	"bigip-ve": {
		Name:             "bigip-ve",
		Product:          ProductBIGIP,
		Platform:         "Z100",
		MarketingName:    "BIG-IP Virtual Edition",
		DefaultVersion:   "17.1.1.3",
		DefaultBuild:     "0.0.5",
		DefaultEdition:   "Point Release 3",
		SerialPrefix:     "f5-ve",
		SysObjectID:      ".1.3.6.1.4.1.3375.2.1.3.4.43",
		SSHServerVersion: "SSH-2.0-OpenSSH_7.4",
		DefaultModules: map[string]string{
			"ltm": "nominal",
			"asm": "nominal",
			"apm": "nominal",
		},
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt", AdminUp: true, Description: "Out-of-band management"},
			{Index: 2, Name: "1.1", IPAddress: "unassigned", AdminUp: true, Description: "External VLAN"},
			{Index: 3, Name: "1.2", IPAddress: "unassigned", AdminUp: true, Description: "Internal VLAN"},
			{Index: 4, Name: "1.3", IPAddress: "unassigned", AdminUp: false, Description: "HA Sync"},
		},
	},
	"bigip-i2800": {
		Name:             "bigip-i2800",
		Product:          ProductBIGIP,
		Platform:         "C117",
		MarketingName:    "BIG-IP i2800",
		DefaultVersion:   "16.1.4.2",
		DefaultBuild:     "0.0.4",
		DefaultEdition:   "Point Release 2",
		SerialPrefix:     "f5-i2",
		SysObjectID:      ".1.3.6.1.4.1.3375.2.1.3.4.104",
		SSHServerVersion: "SSH-2.0-OpenSSH_7.4",
		DefaultModules: map[string]string{
			"ltm": "nominal",
		},
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt", AdminUp: true, Description: "Out-of-band management"},
			{Index: 2, Name: "1.1", IPAddress: "unassigned", AdminUp: true, Description: "External 10G"},
			{Index: 3, Name: "1.2", IPAddress: "unassigned", AdminUp: true, Description: "Internal 10G"},
		},
	},
	"bigip-i4800": {
		Name:             "bigip-i4800",
		Product:          ProductBIGIP,
		Platform:         "C115",
		MarketingName:    "BIG-IP i4800",
		DefaultVersion:   "16.1.4.2",
		DefaultBuild:     "0.0.4",
		DefaultEdition:   "Point Release 2",
		SerialPrefix:     "f5-i4",
		SysObjectID:      ".1.3.6.1.4.1.3375.2.1.3.4.106",
		SSHServerVersion: "SSH-2.0-OpenSSH_7.4",
		DefaultModules: map[string]string{
			"ltm": "nominal",
			"afm": "nominal",
		},
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt", AdminUp: true, Description: "Out-of-band management"},
			{Index: 2, Name: "1.1", IPAddress: "unassigned", AdminUp: true, Description: "External 10G"},
			{Index: 3, Name: "1.2", IPAddress: "unassigned", AdminUp: true, Description: "Internal 10G"},
		},
	},
	"bigip-i5800": {
		Name:             "bigip-i5800",
		Product:          ProductBIGIP,
		Platform:         "C119",
		MarketingName:    "BIG-IP i5800",
		DefaultVersion:   "17.1.1.3",
		DefaultBuild:     "0.0.5",
		DefaultEdition:   "Point Release 3",
		SerialPrefix:     "f5-i5",
		SysObjectID:      ".1.3.6.1.4.1.3375.2.1.3.4.109",
		SSHServerVersion: "SSH-2.0-OpenSSH_7.4",
		DefaultModules: map[string]string{
			"ltm": "nominal",
			"asm": "nominal",
			"apm": "nominal",
			"avr": "nominal",
		},
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt", AdminUp: true, Description: "Out-of-band management"},
			{Index: 2, Name: "1.1", IPAddress: "unassigned", AdminUp: true, Description: "External SFP+"},
			{Index: 3, Name: "1.2", IPAddress: "unassigned", AdminUp: true, Description: "Internal SFP+"},
			{Index: 4, Name: "2.1", IPAddress: "unassigned", AdminUp: true, Description: "HA Failover"},
		},
	},
	"bigip-i7800": {
		Name:             "bigip-i7800",
		Product:          ProductBIGIP,
		Platform:         "C120",
		MarketingName:    "BIG-IP i7800",
		DefaultVersion:   "17.1.1.3",
		DefaultBuild:     "0.0.5",
		DefaultEdition:   "Point Release 3",
		SerialPrefix:     "f5-i7",
		SysObjectID:      ".1.3.6.1.4.1.3375.2.1.3.4.111",
		SSHServerVersion: "SSH-2.0-OpenSSH_7.4",
		DefaultModules: map[string]string{
			"ltm": "nominal",
			"asm": "nominal",
			"gtm": "nominal",
		},
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt", AdminUp: true, Description: "Out-of-band management"},
			{Index: 2, Name: "1.1", IPAddress: "unassigned", AdminUp: true, Description: "External 25G"},
			{Index: 3, Name: "1.2", IPAddress: "unassigned", AdminUp: true, Description: "Internal 25G"},
		},
	},
	"bigip-i10800": {
		Name:             "bigip-i10800",
		Product:          ProductBIGIP,
		Platform:         "C121",
		MarketingName:    "BIG-IP i10800",
		DefaultVersion:   "17.1.1.3",
		DefaultBuild:     "0.0.5",
		DefaultEdition:   "Point Release 3",
		SerialPrefix:     "f5-i10",
		SysObjectID:      ".1.3.6.1.4.1.3375.2.1.3.4.113",
		SSHServerVersion: "SSH-2.0-OpenSSH_7.4",
		DefaultModules: map[string]string{
			"ltm": "nominal",
			"asm": "nominal",
			"afm": "nominal",
			"gtm": "nominal",
		},
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt", AdminUp: true, Description: "Out-of-band management"},
			{Index: 2, Name: "1.1", IPAddress: "unassigned", AdminUp: true, Description: "External 40G"},
			{Index: 3, Name: "1.2", IPAddress: "unassigned", AdminUp: true, Description: "Internal 40G"},
		},
	},
	"bigip-r5900": {
		Name:             "bigip-r5900",
		Product:          ProductBIGIP,
		Platform:         "C130",
		MarketingName:    "BIG-IP r5900",
		DefaultVersion:   "17.1.2",
		DefaultBuild:     "0.0.8",
		DefaultEdition:   "Final",
		SerialPrefix:     "f5-r5",
		SysObjectID:      ".1.3.6.1.4.1.3375.2.1.3.4.109",
		SSHServerVersion: "SSH-2.0-OpenSSH_7.4",
		DefaultModules: map[string]string{
			"ltm": "nominal",
			"asm": "nominal",
			"afm": "nominal",
		},
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt", AdminUp: true, Description: "Out-of-band management"},
			{Index: 2, Name: "1.1", IPAddress: "unassigned", AdminUp: true, Description: "External 25G"},
			{Index: 3, Name: "1.2", IPAddress: "unassigned", AdminUp: true, Description: "Internal 25G"},
		},
	},
	"bigip-r10900": {
		Name:             "bigip-r10900",
		Product:          ProductBIGIP,
		Platform:         "C131",
		MarketingName:    "BIG-IP r10900",
		DefaultVersion:   "17.1.2",
		DefaultBuild:     "0.0.8",
		DefaultEdition:   "Final",
		SerialPrefix:     "f5-r10",
		SysObjectID:      ".1.3.6.1.4.1.3375.2.1.3.4.113",
		SSHServerVersion: "SSH-2.0-OpenSSH_7.4",
		DefaultModules: map[string]string{
			"ltm": "nominal",
			"asm": "nominal",
			"apm": "nominal",
			"gtm": "nominal",
		},
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt", AdminUp: true, Description: "Out-of-band management"},
			{Index: 2, Name: "1.1", IPAddress: "unassigned", AdminUp: true, Description: "External 100G"},
			{Index: 3, Name: "1.2", IPAddress: "unassigned", AdminUp: true, Description: "Internal 100G"},
		},
	},
	"bigip-viprion-c2400": {
		Name:             "bigip-viprion-c2400",
		Product:          ProductBIGIP,
		Platform:         "S100",
		MarketingName:    "VIPRION C2400",
		DefaultVersion:   "15.1.10.4",
		DefaultBuild:     "0.0.7",
		DefaultEdition:   "Point Release 4",
		SerialPrefix:     "f5-vp",
		SysObjectID:      ".1.3.6.1.4.1.3375.2.1.3.4.42",
		SSHServerVersion: "SSH-2.0-OpenSSH_7.4",
		DefaultModules: map[string]string{
			"ltm": "nominal",
			"asm": "nominal",
			"gtm": "nominal",
		},
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt", AdminUp: true, Description: "Chassis management"},
			{Index: 2, Name: "1/1.1", IPAddress: "unassigned", AdminUp: true, Description: "Blade 1 External"},
			{Index: 3, Name: "1/1.2", IPAddress: "unassigned", AdminUp: true, Description: "Blade 1 Internal"},
		},
	},
	"bigiq-ve": {
		Name:             "bigiq-ve",
		Product:          ProductBIGIQ,
		Platform:         "Z100",
		MarketingName:    "BIG-IQ Centralized Management",
		DefaultVersion:   "8.3.0",
		DefaultBuild:     "0.0.15",
		DefaultEdition:   "Final",
		SerialPrefix:     "f5-iq",
		SysObjectID:      ".1.3.6.1.4.1.3375.2.1.3.4.43",
		SSHServerVersion: "SSH-2.0-OpenSSH_7.4",
		DefaultModules: map[string]string{
			"cm": "nominal",
		},
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt", AdminUp: true, Description: "BIG-IQ Management"},
			{Index: 2, Name: "1.1", IPAddress: "unassigned", AdminUp: true, Description: "Discovery / Sync"},
		},
	},
}

// ProfileNames returns all built-in F5 appliance profile keys sorted alphabetically.
func ProfileNames() []string {
	out := make([]string, 0, len(builtinProfiles))
	for k := range builtinProfiles {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// LookupProfile resolves a built-in F5 profile by exact or normalized name.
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
	for _, p := range builtinProfiles {
		if strings.EqualFold(p.MarketingName, name) || strings.EqualFold(p.Platform, name) {
			return p, true
		}
	}
	return DeviceProfile{}, false
}

// InferProfile selects the best built-in F5 profile from optional profile, product, and model strings.
func InferProfile(profileName, product, model string) DeviceProfile {
	if p, ok := LookupProfile(profileName); ok {
		return p
	}
	if p, ok := LookupProfile(model); ok {
		return p
	}
	low := strings.ToLower(strings.TrimSpace(profileName + " " + product + " " + model))
	switch {
	case strings.Contains(low, "big-iq") || strings.Contains(low, "bigiq"):
		return builtinProfiles["bigiq-ve"]
	case strings.Contains(low, "viprion") || strings.Contains(low, "c2400"):
		return builtinProfiles["bigip-viprion-c2400"]
	case strings.Contains(low, "r10900"):
		return builtinProfiles["bigip-r10900"]
	case strings.Contains(low, "r5900"):
		return builtinProfiles["bigip-r5900"]
	case strings.Contains(low, "i10800"):
		return builtinProfiles["bigip-i10800"]
	case strings.Contains(low, "i7800"):
		return builtinProfiles["bigip-i7800"]
	case strings.Contains(low, "i5800"):
		return builtinProfiles["bigip-i5800"]
	case strings.Contains(low, "i4800") || strings.Contains(low, "i4600"):
		return builtinProfiles["bigip-i4800"]
	case strings.Contains(low, "i2800") || strings.Contains(low, "i2600"):
		return builtinProfiles["bigip-i2800"]
	default:
		return builtinProfiles[DefaultProfileName]
	}
}

package paloalto

import (
	"sort"
	"strconv"
	"strings"
)

// DeviceProfile captures coherent hardware/virtual appliance defaults for a Palo Alto
// Networks PAN-OS platform (PA-Series hardware, VM-Series, Panorama, M-Series, WildFire).
// Every field aligns with official PAN-OS CLI/XML outputs and PAN-PRODUCTS-MIB / PAN-COMMON-MIB.
type DeviceProfile struct {
	ID              string
	Model           string // e.g., "PA-3420", "PA-VM", "VM-300", "Panorama", "M-500"
	Family          string // e.g., "3400", "vm", "m", "wf"
	DefaultVersion  string // e.g., "11.1.2-h3"
	SystemMode      string // "" on standard firewalls; "panorama" on Panorama / M-Series
	CloudMode       string // "non-cloud" or "cloud"
	OperationalMode string // "normal"
	MultiVsys       string // "off" or "on"
	SNMPSysDescr    string // Matches real PAN-OS sysDescr and Nessus os_fingerprint_snmp.nasl
	SNMPSysObjectID string // Official PAN-PRODUCTS-MIB OID (.1.3.6.1.4.1.25461.2.3.*)
	IsPanorama      bool
	DefaultPorts    int // Number of default data-plane ethernet1/x interfaces (0 on Panorama)
}

var builtinProfiles = map[string]DeviceProfile{
	// PA-Series Hardware Firewalls
	"pa-220": {
		ID:              "pa-220",
		Model:           "PA-220",
		Family:          "200",
		DefaultVersion:  "10.2.9-h1",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "off",
		SNMPSysDescr:    "Palo Alto Networks PA-200 series firewall",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.38",
		DefaultPorts:    2,
	},
	"pa-440": {
		ID:              "pa-440",
		Model:           "PA-440",
		Family:          "400",
		DefaultVersion:  "11.1.2-h3",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "off",
		SNMPSysDescr:    "Palo Alto Networks PA-400 series firewall",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.54",
		DefaultPorts:    2,
	},
	"pa-820": {
		ID:              "pa-820",
		Model:           "PA-820",
		Family:          "800",
		DefaultVersion:  "10.2.9-h1",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "off",
		SNMPSysDescr:    "Palo Alto Networks PA-800 series firewall",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.36",
		DefaultPorts:    2,
	},
	"pa-3220": {
		ID:              "pa-3220",
		Model:           "PA-3220",
		Family:          "3200",
		DefaultVersion:  "10.2.9-h1",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "on",
		SNMPSysDescr:    "Palo Alto Networks PA-3200 series firewall",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.43",
		DefaultPorts:    2,
	},
	"pa-3420": {
		ID:              "pa-3420",
		Model:           "PA-3420",
		Family:          "3400",
		DefaultVersion:  "11.1.2-h3",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "on",
		SNMPSysDescr:    "Palo Alto Networks PA-3400 series firewall",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.62",
		DefaultPorts:    2,
	},
	"pa-5220": {
		ID:              "pa-5220",
		Model:           "PA-5220",
		Family:          "5200",
		DefaultVersion:  "11.1.2-h3",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "on",
		SNMPSysDescr:    "Palo Alto Networks PA-5200 series firewall",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.24",
		DefaultPorts:    2,
	},
	"pa-5450": {
		ID:              "pa-5450",
		Model:           "PA-5450",
		Family:          "5400",
		DefaultVersion:  "11.1.2-h3",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "on",
		SNMPSysDescr:    "Palo Alto Networks PA-5400 series firewall",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.57",
		DefaultPorts:    2,
	},
	"pa-7050": {
		ID:              "pa-7050",
		Model:           "PA-7050",
		Family:          "7000",
		DefaultVersion:  "10.2.9-h1",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "on",
		SNMPSysDescr:    "Palo Alto Networks PA-7000 series firewall",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.31",
		DefaultPorts:    2,
	},

	// VM-Series Virtual Firewalls
	"pa-vm": {
		ID:              "pa-vm",
		Model:           "PA-VM",
		Family:          "vm",
		DefaultVersion:  "11.1.2-h3",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "off",
		SNMPSysDescr:    "Palo Alto Networks PA-VM series firewall",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.29",
		DefaultPorts:    2,
	},
	"vm-50": {
		ID:              "vm-50",
		Model:           "VM-50",
		Family:          "vm",
		DefaultVersion:  "10.2.9-h1",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "off",
		SNMPSysDescr:    "Palo Alto Networks VM-50 series firewall",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.29",
		DefaultPorts:    2,
	},
	"vm-100": {
		ID:              "vm-100",
		Model:           "VM-100",
		Family:          "vm",
		DefaultVersion:  "10.2.9-h1",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "off",
		SNMPSysDescr:    "Palo Alto Networks VM-100 series firewall",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.29",
		DefaultPorts:    2,
	},
	"vm-200": {
		ID:              "vm-200",
		Model:           "VM-200",
		Family:          "vm",
		DefaultVersion:  "10.2.9-h1",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "off",
		SNMPSysDescr:    "Palo Alto Networks VM-200 series firewall",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.29",
		DefaultPorts:    2,
	},
	"vm-300": {
		ID:              "vm-300",
		Model:           "VM-300",
		Family:          "vm",
		DefaultVersion:  "11.1.2-h3",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "off",
		SNMPSysDescr:    "Palo Alto Networks VM-300 series firewall",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.29",
		DefaultPorts:    2,
	},
	"vm-500": {
		ID:              "vm-500",
		Model:           "VM-500",
		Family:          "vm",
		DefaultVersion:  "11.1.2-h3",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "off",
		SNMPSysDescr:    "Palo Alto Networks VM-500 series firewall",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.29",
		DefaultPorts:    2,
	},
	"vm-700": {
		ID:              "vm-700",
		Model:           "VM-700",
		Family:          "vm",
		DefaultVersion:  "11.1.2-h3",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "off",
		SNMPSysDescr:    "Palo Alto Networks VM-700 series firewall",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.29",
		DefaultPorts:    2,
	},
	"vm-1000-hv": {
		ID:              "vm-1000-hv",
		Model:           "VM-1000-HV",
		Family:          "vm",
		DefaultVersion:  "10.2.9-h1",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "off",
		SNMPSysDescr:    "Palo Alto Networks VM-1000-HV series firewall",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.29",
		DefaultPorts:    2,
	},

	// Panorama Virtual Appliance & M-Series Hardware Appliances
	"panorama": {
		ID:              "panorama",
		Model:           "Panorama",
		Family:          "m",
		DefaultVersion:  "11.1.2-h3",
		SystemMode:      "panorama",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "off",
		SNMPSysDescr:    "Palo Alto Networks Panorama",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.7",
		IsPanorama:      true,
		DefaultPorts:    0,
	},
	"m-200": {
		ID:              "m-200",
		Model:           "M-200",
		Family:          "m",
		DefaultVersion:  "10.2.9-h1",
		SystemMode:      "panorama",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "off",
		SNMPSysDescr:    "Palo Alto Networks Panorama M-200",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.40",
		IsPanorama:      true,
		DefaultPorts:    0,
	},
	"m-500": {
		ID:              "m-500",
		Model:           "M-500",
		Family:          "m",
		DefaultVersion:  "10.2.9-h1",
		SystemMode:      "panorama",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "off",
		SNMPSysDescr:    "Palo Alto Networks Panorama M-500",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.35",
		IsPanorama:      true,
		DefaultPorts:    0,
	},
	"m-600": {
		ID:              "m-600",
		Model:           "M-600",
		Family:          "m",
		DefaultVersion:  "11.1.2-h3",
		SystemMode:      "panorama",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "off",
		SNMPSysDescr:    "Palo Alto Networks Panorama M-600",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.39",
		IsPanorama:      true,
		DefaultPorts:    0,
	},
	"m-700": {
		ID:              "m-700",
		Model:           "M-700",
		Family:          "m",
		DefaultVersion:  "11.1.2-h3",
		SystemMode:      "panorama",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "off",
		SNMPSysDescr:    "Palo Alto Networks Panorama M-700",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.59",
		IsPanorama:      true,
		DefaultPorts:    0,
	},

	// WildFire Appliance
	"wf-500": {
		ID:              "wf-500",
		Model:           "WF-500",
		Family:          "wf",
		DefaultVersion:  "11.1.2-h3",
		CloudMode:       "non-cloud",
		OperationalMode: "normal",
		MultiVsys:       "off",
		SNMPSysDescr:    "Palo Alto Networks WF-500 series firewall",
		SNMPSysObjectID: ".1.3.6.1.4.1.25461.2.3.33",
		DefaultPorts:    0,
	},
}

// BuiltinDeviceProfile returns a built-in Palo Alto device profile by identifier
// (case-insensitive, tolerating underscores and aliases like "vm-series" or "panorama-vm").
func BuiltinDeviceProfile(name string) (DeviceProfile, bool) {
	key := normalizeProfileKey(name)
	if p, ok := builtinProfiles[key]; ok {
		return p, true
	}
	return DeviceProfile{}, false
}

// ListBuiltinProfiles returns all canonical built-in Palo Alto profile names sorted alphabetically.
func ListBuiltinProfiles() []string {
	names := make([]string, 0, len(builtinProfiles))
	for k := range builtinProfiles {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// ResolveProfile selects the best matching DeviceProfile given an optional profile name
// and optional model string. If neither matches a built-in profile, a coherent profile is
// synthesized from modelOverride (or defaults to pa-3420).
func ResolveProfile(profileName, modelOverride string) DeviceProfile {
	if strings.TrimSpace(profileName) != "" {
		if p, ok := BuiltinDeviceProfile(profileName); ok {
			return p
		}
	}
	if strings.TrimSpace(modelOverride) != "" {
		if p, ok := BuiltinDeviceProfile(modelOverride); ok {
			return p
		}
		return synthesizeProfileFromModel(modelOverride)
	}
	return builtinProfiles["pa-3420"]
}

func normalizeProfileKey(name string) string {
	key := strings.ToLower(strings.TrimSpace(name))
	key = strings.ReplaceAll(key, "_", "-")
	switch key {
	case "vm-series", "vmseries", "pavm":
		return "pa-vm"
	case "panorama-vm", "panorama-virtual":
		return "panorama"
	default:
		return key
	}
}

func synthesizeProfileFromModel(model string) DeviceProfile {
	m := strings.TrimSpace(model)
	upper := strings.ToUpper(m)
	p := builtinProfiles["pa-3420"]
	p.ID = strings.ToLower(m)
	p.Model = m

	switch {
	case strings.Contains(upper, "PANORAMA"):
		p.Family = "m"
		p.SystemMode = "panorama"
		p.MultiVsys = "off"
		p.IsPanorama = true
		p.DefaultPorts = 0
		p.SNMPSysDescr = "Palo Alto Networks Panorama"
		p.SNMPSysObjectID = ".1.3.6.1.4.1.25461.2.3.7"
	case strings.HasPrefix(upper, "M-"):
		p.Family = "m"
		p.SystemMode = "panorama"
		p.MultiVsys = "off"
		p.IsPanorama = true
		p.DefaultPorts = 0
		p.SNMPSysDescr = "Palo Alto Networks Panorama " + m
		p.SNMPSysObjectID = ".1.3.6.1.4.1.25461.2.3.7"
	case strings.HasPrefix(upper, "VM-") || upper == "PA-VM":
		p.Family = "vm"
		p.SystemMode = ""
		p.MultiVsys = "off"
		p.SNMPSysDescr = "Palo Alto Networks " + m + " series firewall"
		p.SNMPSysObjectID = ".1.3.6.1.4.1.25461.2.3.29"
	case strings.HasPrefix(upper, "WF-"):
		p.Family = "wf"
		p.SystemMode = ""
		p.MultiVsys = "off"
		p.DefaultPorts = 0
		p.SNMPSysDescr = "Palo Alto Networks " + m + " series firewall"
		p.SNMPSysObjectID = ".1.3.6.1.4.1.25461.2.3.33"
	default:
		series := inferPASeries(upper)
		p.Family = strings.TrimPrefix(series, "PA-")
		p.SystemMode = ""
		p.SNMPSysDescr = "Palo Alto Networks " + series + " series firewall"
		p.SNMPSysObjectID = ".1.3.6.1.4.1.25461.2.3.62"
	}
	return p
}

func inferPASeries(upperModel string) string {
	if !strings.HasPrefix(upperModel, "PA-") {
		return upperModel
	}
	numStr := strings.TrimPrefix(upperModel, "PA-")
	// Strip non-digit suffixes (e.g. "220R" -> "220").
	digits := ""
	for _, r := range numStr {
		if r >= '0' && r <= '9' {
			digits += string(r)
		} else {
			break
		}
	}
	n, err := strconv.Atoi(digits)
	if err != nil || n < 100 {
		return upperModel
	}
	switch {
	case n >= 7000:
		return "PA-7000"
	case n >= 1000:
		return "PA-" + strconv.Itoa((n/100)*100)
	default:
		return "PA-" + strconv.Itoa((n/100)*100)
	}
}

// panosMajorVersion extracts the leading major version integer from a PAN-OS version string
// such as "11.1.2-h3" -> 11 or "6.1.19" -> 6. Returns 0 if unparseable.
func panosMajorVersion(ver string) int {
	ver = strings.TrimSpace(ver)
	if ver == "" {
		return 0
	}
	dot := strings.IndexByte(ver, '.')
	head := ver
	if dot >= 0 {
		head = ver[:dot]
	}
	n, err := strconv.Atoi(head)
	if err != nil {
		return 0
	}
	return n
}

func defaultSSHServerVersion(panosVer string) string {
	major := panosMajorVersion(panosVer)
	switch {
	case major >= 10:
		// PAN-OS 10.x and 11.x ship OpenSSH 8.0p1 with vendor-backported security patches.
		return "SSH-2.0-OpenSSH_8.0"
	case major > 0 && major <= 9:
		return "SSH-2.0-OpenSSH_7.4"
	default:
		return "SSH-2.0-OpenSSH_8.0"
	}
}

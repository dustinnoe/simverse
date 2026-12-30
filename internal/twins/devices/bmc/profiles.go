package bmc

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// Profile defines vendor-specific hardware, Redfish resource paths, default credentials,
// IPMI enterprise identifiers, SSH CLI presentation, and SNMP OIDs for a BMC platform.
type Profile struct {
	ID              string
	Manufacturer    string
	Model           string
	SKU             string
	BMCName         string
	FirmwareVersion string
	BiosVersion     string
	SystemID        string
	ChassisID       string
	ManagerID       string
	DefaultUser     string
	DefaultPassword string
	EnterpriseID    uint32 // IANA Private Enterprise Number (used in IPMI OEM ID & SNMP)
	SNMPSysObjectID string
	SNMPSysDescr    string
	SSHVersion      string
	SSHPrompt       string
	SSHBanner       string
	TLSOrg          string
	ProcessorModel  string
	ProcessorCount  int
	CoreCount       int
	MemoryGiB       int
	NICFirmware     string
	RAIDFirmware    string
}

var builtinProfiles = map[string]Profile{
	"dell_idrac9": {
		ID:              "dell_idrac9",
		Manufacturer:    "Dell Inc.",
		Model:           "PowerEdge R760",
		SKU:             "SKU=NotProvided;ModelName=PowerEdge R760",
		BMCName:         "iDRAC9",
		FirmwareVersion: "7.10.50.00",
		BiosVersion:     "2.2.5",
		SystemID:        "System.Embedded.1",
		ChassisID:       "System.Embedded.1",
		ManagerID:       "iDRAC.Embedded.1",
		DefaultUser:     "root",
		DefaultPassword: "calvin",
		EnterpriseID:    674,
		SNMPSysObjectID: ".1.3.6.1.4.1.674.10892.5",
		SNMPSysDescr:    "Dell Inc. Integrated Dell Remote Access Controller 9 (iDRAC9) 7.10.50.00",
		SSHVersion:      "SSH-2.0-OpenSSH_8.9",
		SSHPrompt:       "racadm>>",
		SSHBanner:       "Dell Inc. iDRAC9 RACADM CLI",
		TLSOrg:          "Dell Inc.",
		ProcessorModel:  "Intel(R) Xeon(R) Gold 6430",
		ProcessorCount:  2,
		CoreCount:       64,
		MemoryGiB:       256,
		NICFirmware:     "22.71.11.13",
		RAIDFirmware:    "52.26.0-5179",
	},
	"hpe_ilo6": {
		ID:              "hpe_ilo6",
		Manufacturer:    "HPE",
		Model:           "ProLiant DL380 Gen11",
		SKU:             "P52534-B21",
		BMCName:         "iLO 6",
		FirmwareVersion: "1.58",
		BiosVersion:     "U54 v2.14 (06/18/2025)",
		SystemID:        "1",
		ChassisID:       "1",
		ManagerID:       "1",
		DefaultUser:     "Administrator",
		DefaultPassword: "simverse",
		EnterpriseID:    232,
		SNMPSysObjectID: ".1.3.6.1.4.1.232.9.4.11",
		SNMPSysDescr:    "HPE Integrated Lights-Out 6 (iLO 6) 1.58 - ProLiant DL380 Gen11",
		SSHVersion:      "SSH-2.0-mpSSH_0.2.1",
		SSHPrompt:       "</>hpiLO-> ",
		SSHBanner:       "User: logged-in to iLO 6 (HPE ProLiant DL380 Gen11)",
		TLSOrg:          "Hewlett Packard Enterprise",
		ProcessorModel:  "Intel(R) Xeon(R) Gold 6426Y",
		ProcessorCount:  2,
		CoreCount:       32,
		MemoryGiB:       256,
		NICFirmware:     "22.61.10.20",
		RAIDFirmware:    "4.11.180.0",
	},
	"supermicro_bmc": {
		ID:              "supermicro_bmc",
		Manufacturer:    "Supermicro",
		Model:           "SYS-221H-TNR",
		SKU:             "SYS-221H-TNR",
		BMCName:         "AST2600 BMC",
		FirmwareVersion: "01.02.18",
		BiosVersion:     "2.1a",
		SystemID:        "1",
		ChassisID:       "1",
		ManagerID:       "1",
		DefaultUser:     "ADMIN",
		DefaultPassword: "ADMIN",
		EnterpriseID:    10876,
		SNMPSysObjectID: ".1.3.6.1.4.1.10876.101.1",
		SNMPSysDescr:    "Supermicro AST2600 BMC 01.02.18 - SYS-221H-TNR",
		SSHVersion:      "SSH-2.0-dropbear_2022.83",
		SSHPrompt:       "-> ",
		SSHBanner:       "Supermicro SMASH CLP (AST2600 BMC)",
		TLSOrg:          "Super Micro Computer, Inc.",
		ProcessorModel:  "Intel(R) Xeon(R) Silver 4416+",
		ProcessorCount:  2,
		CoreCount:       40,
		MemoryGiB:       128,
		NICFirmware:     "1.3202.0",
		RAIDFirmware:    "24.00.00.00",
	},
	"lenovo_xcc": {
		ID:              "lenovo_xcc",
		Manufacturer:    "Lenovo",
		Model:           "ThinkSystem SR650 V3",
		SKU:             "7D76CTO1WW",
		BMCName:         "XClarity Controller",
		FirmwareVersion: "3.20",
		BiosVersion:     "ESE126F-2.30",
		SystemID:        "1",
		ChassisID:       "1",
		ManagerID:       "1",
		DefaultUser:     "USERID",
		DefaultPassword: "simverse",
		EnterpriseID:    19046,
		SNMPSysObjectID: ".1.3.6.1.4.1.19046.11.1",
		SNMPSysDescr:    "Lenovo XClarity Controller (XCC) 3.20 - ThinkSystem SR650 V3",
		SSHVersion:      "SSH-2.0-OpenSSH_8.4",
		SSHPrompt:       "system> ",
		SSHBanner:       "Lenovo XClarity Controller CLI",
		TLSOrg:          "Lenovo",
		ProcessorModel:  "Intel(R) Xeon(R) Gold 6438Y+",
		ProcessorCount:  2,
		CoreCount:       64,
		MemoryGiB:       256,
		NICFirmware:     "4.40",
		RAIDFirmware:    "52.27.0-5295",
	},
}

var profileAliases = map[string]string{
	"dell":           "dell_idrac9",
	"idrac":          "dell_idrac9",
	"idrac9":         "dell_idrac9",
	"dell-idrac9":    "dell_idrac9",
	"r760":           "dell_idrac9",
	"hpe":            "hpe_ilo6",
	"hp":             "hpe_ilo6",
	"ilo":            "hpe_ilo6",
	"ilo6":           "hpe_ilo6",
	"hpe-ilo6":       "hpe_ilo6",
	"dl380":          "hpe_ilo6",
	"supermicro":     "supermicro_bmc",
	"supermicro-bmc": "supermicro_bmc",
	"ast2600":        "supermicro_bmc",
	"lenovo":         "lenovo_xcc",
	"xcc":            "lenovo_xcc",
	"xclarity":       "lenovo_xcc",
	"lenovo-xcc":     "lenovo_xcc",
	"sr650":          "lenovo_xcc",
}

// ResolveProfile returns the built-in BMC Profile for the given profile ID or alias.
// Unknown or empty values default to "dell_idrac9".
func ResolveProfile(name string) Profile {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" {
		return builtinProfiles["dell_idrac9"]
	}
	if p, ok := builtinProfiles[key]; ok {
		return p
	}
	if mapped, ok := profileAliases[key]; ok {
		return builtinProfiles[mapped]
	}
	return builtinProfiles["dell_idrac9"]
}

func deterministicSerial(id, profileID string) string {
	sum := sha256.Sum256([]byte("simverse:bmc:serial:" + id + ":" + profileID))
	raw := strings.ToUpper(hex.EncodeToString(sum[:]))
	switch profileID {
	case "dell_idrac9":
		// 7-char Dell Service Tag style
		return raw[:7]
	case "hpe_ilo6":
		return "MXQ" + raw[:7]
	case "supermicro_bmc":
		return "S" + raw[:11]
	case "lenovo_xcc":
		return "J1" + raw[:6]
	default:
		return "SV" + raw[:8]
	}
}

func deterministicUUID(id, profileID string) string {
	sum := sha256.Sum256([]byte("simverse:bmc:uuid:" + id + ":" + profileID))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func deterministicMAC(id string) string {
	sum := sha256.Sum256([]byte("simverse:bmc:mac:" + id))
	// Locally administered unicast MAC
	b0 := (sum[0] & 0xfe) | 0x02
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b0, sum[1], sum[2], sum[3], sum[4], sum[5])
}

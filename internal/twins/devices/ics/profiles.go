package ics

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
)

// Profile defines vendor-authentic metadata, protocol listeners, and identity fields
// for an OT/ICS PLC or SCADA HMI platform.
type Profile struct {
	ID              string
	Aliases         []string
	VendorName      string
	VendorURL       string
	Model           string
	OrderNumber     string
	ProductCode     string
	Firmware        string
	MajorRev        uint8
	MinorRev        uint8
	SerialPrefix    string
	SysObjectID     string
	SysDescr        string
	DefaultPlantID  string
	DefaultLocation string
	// Default protocol enablement for this profile.
	EnableModbus     bool
	EnableS7comm     bool
	EnableOPCUA      bool
	EnableEtherNetIP bool
	EnableHTTP       bool
	EnableHTTPS      bool
	EnableSNMP       bool
	// EtherNet/IP CIP Identity fields (primarily Rockwell ControlLogix).
	ENIPVendorID    uint16
	ENIPDeviceType  uint16
	ENIPProductCode uint16
	ENIPProductName string
	// Interface names for MIB-II ifTable.
	InterfaceNames []string
}

const (
	ProfileSiemensS71500      = "siemens_s7_1500"
	ProfileRockwellControlLog = "rockwell_controllogix"
	ProfileSchneiderModicon   = "schneider_modicon"
	ProfileSCADAHMI           = "scada_hmi"
)

var builtinProfiles = []Profile{
	{
		ID:               ProfileSiemensS71500,
		Aliases:          []string{"siemens", "s7_1500", "s7-1500", "siemens-s7-1500", "s71500", "simatic"},
		VendorName:       "Siemens AG",
		VendorURL:        "https://www.siemens.com/s7-1500",
		Model:            "SIMATIC S7-1516-3 PN/DP",
		OrderNumber:      "6ES7 516-3AN02-0AB0",
		ProductCode:      "CPU 1516-3 PN/DP",
		Firmware:         "V3.0.3",
		MajorRev:         3,
		MinorRev:         0,
		SerialPrefix:     "S C-K7U",
		SysObjectID:      ".1.3.6.1.4.1.4329.6.3.2.1.1.2",
		SysDescr:         "Siemens, SIMATIC S7-1500, CPU 1516-3 PN/DP, 6ES7 516-3AN02-0AB0, HW: 3, FW: V3.0.3",
		DefaultPlantID:   "Simverse-OT-Line1",
		DefaultLocation:  "Plant Floor - PLC Cabinet A1",
		EnableModbus:     true,
		EnableS7comm:     true,
		EnableOPCUA:      true,
		EnableEtherNetIP: false,
		EnableHTTP:       true,
		EnableHTTPS:      true,
		EnableSNMP:       true,
		ENIPVendorID:     1251, // Siemens
		ENIPDeviceType:   0x000E,
		ENIPProductCode:  1516,
		ENIPProductName:  "SIMATIC S7-1516-3 PN/DP",
		InterfaceNames:   []string{"X1 P1 (PROFINET)", "X1 P2 (PROFINET)", "X2 P1 (Plant LAN)"},
	},
	{
		ID:               ProfileRockwellControlLog,
		Aliases:          []string{"rockwell", "controllogix", "allen_bradley", "allen-bradley", "rockwell-controllogix", "1756-l83e"},
		VendorName:       "Rockwell Automation/Allen-Bradley",
		VendorURL:        "https://www.rockwellautomation.com",
		Model:            "ControlLogix 5580",
		OrderNumber:      "1756-L83E/B",
		ProductCode:      "1756-L83E",
		Firmware:         "35.011",
		MajorRev:         35,
		MinorRev:         11,
		SerialPrefix:     "AB5580",
		SysObjectID:      ".1.3.6.1.4.1.95.1.1756.83",
		SysDescr:         "Rockwell Automation/Allen-Bradley 1756-L83E/B ControlLogix 5580, Rev 35.011",
		DefaultPlantID:   "Simverse-OT-Line2",
		DefaultLocation:  "Plant Floor - ControlLogix Rack 2",
		EnableModbus:     true,
		EnableS7comm:     false,
		EnableOPCUA:      true,
		EnableEtherNetIP: true,
		EnableHTTP:       true,
		EnableHTTPS:      true,
		EnableSNMP:       true,
		ENIPVendorID:     1,      // Rockwell Automation / Allen-Bradley
		ENIPDeviceType:   0x000E, // Programmable Logic Controller
		ENIPProductCode:  166,    // 1756-L83E
		ENIPProductName:  "1756-L83E/B",
		InterfaceNames:   []string{"Ethernet Port 1 (ENet/IP)", "Backplane 1756"},
	},
	{
		ID:               ProfileSchneiderModicon,
		Aliases:          []string{"schneider", "modicon", "m580", "schneider-modicon", "bme_p58"},
		VendorName:       "Schneider Electric",
		VendorURL:        "https://www.se.com",
		Model:            "Modicon M580 ePAC",
		OrderNumber:      "BME P58 4040",
		ProductCode:      "BMEP584040",
		Firmware:         "V4.10",
		MajorRev:         4,
		MinorRev:         10,
		SerialPrefix:     "SE580",
		SysObjectID:      ".1.3.6.1.4.1.3833.1.7.255.1",
		SysDescr:         "Schneider Electric Modicon M580 BME P58 4040 ePAC, FW V4.10",
		DefaultPlantID:   "Simverse-OT-Water01",
		DefaultLocation:  "Pump Station - Modicon Panel 3",
		EnableModbus:     true,
		EnableS7comm:     false,
		EnableOPCUA:      false,
		EnableEtherNetIP: false,
		EnableHTTP:       true,
		EnableHTTPS:      true,
		EnableSNMP:       true,
		ENIPVendorID:     243, // Schneider Electric
		ENIPDeviceType:   0x000E,
		ENIPProductCode:  5840,
		ENIPProductName:  "BME P58 4040",
		InterfaceNames:   []string{"ETH 1 (Service)", "ETH 2 (DIO Ring)", "ETH 3 (DIO Ring)"},
	},
	{
		ID:               ProfileSCADAHMI,
		Aliases:          []string{"scada", "hmi", "historian", "scada-hmi", "hmi_station"},
		VendorName:       "Simverse Industrial Systems",
		VendorURL:        "https://simverse.local/scada",
		Model:            "SCADA HMI / Historian Station",
		OrderNumber:      "SV-HMI-500",
		ProductCode:      "SCADA-HMI-500",
		Firmware:         "8.1.36",
		MajorRev:         8,
		MinorRev:         1,
		SerialPrefix:     "HMI500",
		SysObjectID:      ".1.3.6.1.4.1.8072.3.2.10",
		SysDescr:         "Simverse SCADA HMI & Process Historian Station SV-HMI-500 v8.1.36",
		DefaultPlantID:   "Simverse-SCADA-HQ",
		DefaultLocation:  "Control Room - Operator Console 1",
		EnableModbus:     true,
		EnableS7comm:     false,
		EnableOPCUA:      true,
		EnableEtherNetIP: false,
		EnableHTTP:       true,
		EnableHTTPS:      true,
		EnableSNMP:       true,
		ENIPVendorID:     1,
		ENIPDeviceType:   0x0018, // Human Machine Interface
		ENIPProductCode:  500,
		ENIPProductName:  "SCADA-HMI-500",
		InterfaceNames:   []string{"eth0 (OT Process Network)", "eth1 (Historian Uplink)"},
	},
}

// ResolveProfile looks up a built-in ICS profile by ID, alias, or model hint.
// Defaults to siemens_s7_1500 when unrecognized or empty.
func ResolveProfile(profile, model string) Profile {
	norm := normalizeProfileKey(profile)
	if norm != "" {
		for _, p := range builtinProfiles {
			if normalizeProfileKey(p.ID) == norm {
				return p
			}
			for _, a := range p.Aliases {
				if normalizeProfileKey(a) == norm {
					return p
				}
			}
		}
	}
	lowModel := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.Contains(lowModel, "controllogix") || strings.Contains(lowModel, "rockwell") || strings.Contains(lowModel, "1756"):
		return builtinProfiles[1]
	case strings.Contains(lowModel, "modicon") || strings.Contains(lowModel, "schneider") || strings.Contains(lowModel, "m580"):
		return builtinProfiles[2]
	case strings.Contains(lowModel, "hmi") || strings.Contains(lowModel, "scada") || strings.Contains(lowModel, "historian"):
		return builtinProfiles[3]
	default:
		return builtinProfiles[0]
	}
}

func normalizeProfileKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "-", "_")
	s = strings.ReplaceAll(s, " ", "_")
	return s
}

func deterministicSerial(id, prefix string) string {
	sum := sha256.Sum256([]byte("simverse:ics:serial:" + id + ":" + prefix))
	num := binary.BigEndian.Uint32(sum[:4])
	return fmt.Sprintf("%s%08d", prefix, num%100000000)
}

func deterministicSerialUint32(id string) uint32 {
	sum := sha256.Sum256([]byte("simverse:ics:serial32:" + id))
	return binary.BigEndian.Uint32(sum[:4])
}

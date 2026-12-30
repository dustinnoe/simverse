package facility

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"strings"
)

// Profile IDs supported by the facility device twin.
const (
	ProfileAPCUPS      = "apc_ups"
	ProfileEatonUPS    = "eaton_ups"
	ProfileRaritanPDU  = "raritan_pdu"
	ProfileAsteriskPBX = "asterisk_pbx"
	ProfileCiscoCUCM   = "cisco_cucm"
	ProfilePolyPhone   = "poly_phone"
)

// DeviceCategory classifies a profile into data-center power or VoIP/UC.
const (
	CategoryPower = "power"
	CategoryVoIP  = "voip"
)

// DeviceProfile defines immutable platform defaults for a facility device profile.
type DeviceProfile struct {
	ID              string
	Category        string // "power" | "voip"
	Kind            string // "ups" | "pdu" | "pbx" | "phone"
	Manufacturer    string
	Model           string
	Firmware        string
	AgentVersion    string
	SerialPrefix    string
	SysDescr        string
	SysObjectID     string
	SSHServerBanner string
	HTTPServerHdr   string
	SIPServer       string
	TLSCertOrg      string
	TLSCertOU       string
	DefaultSSH      bool
	DefaultHTTP     bool
	DefaultHTTPS    bool
	DefaultSNMP     bool
	DefaultSIPUDP   bool
	DefaultSIPTCP   bool
	DefaultPrompt   string
}

var builtinProfiles = map[string]DeviceProfile{
	ProfileAPCUPS: {
		ID:              ProfileAPCUPS,
		Category:        CategoryPower,
		Kind:            "ups",
		Manufacturer:    "American Power Conversion",
		Model:           "Smart-UPS SRT 5000RMXLT",
		Firmware:        "UPS 06.8 (ID1015)",
		AgentVersion:    "NMC3 v2.5.1.1",
		SerialPrefix:    "AS",
		SysDescr:        "APC Web/SNMP Management Card (MB:v4.1.0 PF:v2.5.1.1 PN:apc_hw21_aos_2.5.1.1.bin AF1:v2.5.1.1 AN1:apc_hw21_sumx_2.5.1.1.bin MN:AP9641 HR:05) Smart-UPS SRT 5000RMXLT",
		SysObjectID:     ".1.3.6.1.4.1.318.1.3.27",
		SSHServerBanner: "SSH-2.0-APC_NMC3_2.5.1",
		HTTPServerHdr:   "APC-NMC3/2.5.1.1",
		TLSCertOrg:      "Schneider Electric",
		TLSCertOU:       "APC Network Management Card",
		DefaultSSH:      true,
		DefaultHTTP:     true,
		DefaultHTTPS:    true,
		DefaultSNMP:     true,
		DefaultSIPUDP:   false,
		DefaultSIPTCP:   false,
		DefaultPrompt:   "apc> ",
	},
	ProfileEatonUPS: {
		ID:              ProfileEatonUPS,
		Category:        CategoryPower,
		Kind:            "ups",
		Manufacturer:    "Eaton",
		Model:           "Eaton 9PX 6000i RT3U",
		Firmware:        "02.18.0044",
		AgentVersion:    "Network-M2 v3.1.4",
		SerialPrefix:    "ET",
		SysDescr:        "Eaton 9PX 6000i RT3U UPS (Network-M2 v3.1.4)",
		SysObjectID:     ".1.3.6.1.4.1.534.1",
		SSHServerBanner: "SSH-2.0-OpenSSH_8.9",
		HTTPServerHdr:   "Eaton-Network-M2/3.1.4",
		TLSCertOrg:      "Eaton Corporation",
		TLSCertOU:       "Power Quality",
		DefaultSSH:      true,
		DefaultHTTP:     true,
		DefaultHTTPS:    true,
		DefaultSNMP:     true,
		DefaultSIPUDP:   false,
		DefaultSIPTCP:   false,
		DefaultPrompt:   "eaton> ",
	},
	ProfileRaritanPDU: {
		ID:              ProfileRaritanPDU,
		Category:        CategoryPower,
		Kind:            "pdu",
		Manufacturer:    "Raritan",
		Model:           "PX3-5493V",
		Firmware:        "Xerus 4.1.10",
		AgentVersion:    "4.1.10.5-50231",
		SerialPrefix:    "PX3",
		SysDescr:        "Raritan PX3-5493V Intelligent Rack PDU (Xerus 4.1.10)",
		SysObjectID:     ".1.3.6.1.4.1.13742.6",
		SSHServerBanner: "SSH-2.0-OpenSSH_8.8",
		HTTPServerHdr:   "Raritan-Xerus/4.1.10",
		TLSCertOrg:      "Raritan Inc.",
		TLSCertOU:       "Intelligent PDU",
		DefaultSSH:      true,
		DefaultHTTP:     true,
		DefaultHTTPS:    true,
		DefaultSNMP:     true,
		DefaultSIPUDP:   false,
		DefaultSIPTCP:   false,
		DefaultPrompt:   "raritan> ",
	},
	ProfileAsteriskPBX: {
		ID:              ProfileAsteriskPBX,
		Category:        CategoryVoIP,
		Kind:            "pbx",
		Manufacturer:    "Sangoma / Asterisk",
		Model:           "Asterisk 20 / FreePBX 17",
		Firmware:        "Asterisk 20.9.1",
		AgentVersion:    "FreePBX 17.0.19",
		SerialPrefix:    "AST",
		SysDescr:        "Asterisk 20.9.1 on Linux x86_64 (FreePBX 17.0.19)",
		SysObjectID:     ".1.3.6.1.4.1.22736.1",
		SSHServerBanner: "SSH-2.0-OpenSSH_9.2p1 Debian-2",
		HTTPServerHdr:   "Apache/2.4.59 (FreePBX)",
		SIPServer:       "FPBX-17.0.19(20.9.1)",
		TLSCertOrg:      "Sangoma Technologies",
		TLSCertOU:       "FreePBX",
		DefaultSSH:      true,
		DefaultHTTP:     true,
		DefaultHTTPS:    true,
		DefaultSNMP:     true,
		DefaultSIPUDP:   true,
		DefaultSIPTCP:   true,
		DefaultPrompt:   "*CLI> ",
	},
	ProfileCiscoCUCM: {
		ID:              ProfileCiscoCUCM,
		Category:        CategoryVoIP,
		Kind:            "pbx",
		Manufacturer:    "Cisco Systems, Inc.",
		Model:           "Cisco Unified Communications Manager 14.0",
		Firmware:        "14.0.1.13900-155",
		AgentVersion:    "CUCM 14.0",
		SerialPrefix:    "CUCM",
		SysDescr:        "Cisco Unified Communications Manager 14.0.1.13900-155 (Cisco-CUCM14.0)",
		SysObjectID:     ".1.3.6.1.4.1.9.1.1348",
		SSHServerBanner: "SSH-2.0-OpenSSH_8.7",
		HTTPServerHdr:   "Cisco-CUCM/14.0",
		SIPServer:       "Cisco-CUCM14.0",
		TLSCertOrg:      "Cisco Systems, Inc.",
		TLSCertOU:       "Unified Communications",
		DefaultSSH:      true,
		DefaultHTTP:     true,
		DefaultHTTPS:    true,
		DefaultSNMP:     true,
		DefaultSIPUDP:   true,
		DefaultSIPTCP:   true,
		DefaultPrompt:   "admin:",
	},
	ProfilePolyPhone: {
		ID:              ProfilePolyPhone,
		Category:        CategoryVoIP,
		Kind:            "phone",
		Manufacturer:    "Poly",
		Model:           "Polycom VVX 450",
		Firmware:        "UC 6.4.6.2564",
		AgentVersion:    "VVX_450/6.4.6",
		SerialPrefix:    "POLY",
		SysDescr:        "Polycom VVX 450 Business IP Phone (UC Software 6.4.6.2564)",
		SysObjectID:     ".1.3.6.1.4.1.13885.9.1.450",
		SSHServerBanner: "SSH-2.0-Poly_VVX450",
		HTTPServerHdr:   "Polycom-VVX450/6.4.6",
		SIPServer:       "PolycomVVX-VVX_450-UA/6.4.6.2564",
		TLSCertOrg:      "Polycom Inc.",
		TLSCertOU:       "VVX Business IP Phones",
		DefaultSSH:      false,
		DefaultHTTP:     true,
		DefaultHTTPS:    true,
		DefaultSNMP:     true,
		DefaultSIPUDP:   true,
		DefaultSIPTCP:   false,
		DefaultPrompt:   "poly> ",
	},
}

var profileAliases = map[string]string{
	"apc":          ProfileAPCUPS,
	"apc_ups":      ProfileAPCUPS,
	"smart_ups":    ProfileAPCUPS,
	"ups":          ProfileAPCUPS,
	"eaton":        ProfileEatonUPS,
	"eaton_ups":    ProfileEatonUPS,
	"eaton_9px":    ProfileEatonUPS,
	"raritan":      ProfileRaritanPDU,
	"raritan_pdu":  ProfileRaritanPDU,
	"px3":          ProfileRaritanPDU,
	"pdu":          ProfileRaritanPDU,
	"asterisk":     ProfileAsteriskPBX,
	"asterisk_pbx": ProfileAsteriskPBX,
	"freepbx":      ProfileAsteriskPBX,
	"pbx":          ProfileAsteriskPBX,
	"cisco_cucm":   ProfileCiscoCUCM,
	"cucm":         ProfileCiscoCUCM,
	"callmanager":  ProfileCiscoCUCM,
	"poly":         ProfilePolyPhone,
	"poly_phone":   ProfilePolyPhone,
	"polycom":      ProfilePolyPhone,
	"vvx450":       ProfilePolyPhone,
	"vvx_450":      ProfilePolyPhone,
}

// ResolveProfile maps a profile name or alias to a canonical DeviceProfile,
// defaulting to apc_ups when empty or unrecognized.
func ResolveProfile(name string) DeviceProfile {
	norm := strings.ToLower(strings.TrimSpace(name))
	norm = strings.ReplaceAll(norm, "-", "_")
	norm = strings.ReplaceAll(norm, " ", "_")
	if canonical, ok := profileAliases[norm]; ok {
		return builtinProfiles[canonical]
	}
	if p, ok := builtinProfiles[norm]; ok {
		return p
	}
	return builtinProfiles[ProfileAPCUPS]
}

// PowerState captures live UPS/PDU electrical and battery metrics.
type PowerState struct {
	BatteryStatus       int     `json:"battery_status"`         // 2=normal, 3=low, 4=depleted
	BatteryCapacity     int     `json:"battery_capacity"`       // 0..100 %
	BatteryRunTimeMins  int     `json:"battery_runtime_mins"`   // estimated minutes remaining
	BatteryVoltageDC    int     `json:"battery_voltage_dc"`     // tenths of VDC (e.g. 1920 = 192.0V)
	BatteryTempC        int     `json:"battery_temp_c"`         // Celsius
	SecondsOnBattery    int     `json:"seconds_on_battery"`     // 0 when on line power
	InputLineVoltage    int     `json:"input_line_voltage"`     // RMS Volts
	InputFrequencyHz    int     `json:"input_frequency_hz"`     // Hz (e.g. 60)
	OutputVoltage       int     `json:"output_voltage"`         // RMS Volts
	OutputFrequencyHz   int     `json:"output_frequency_hz"`    // Hz (e.g. 60)
	OutputLoadPct       int     `json:"output_load_pct"`        // 0..100 %
	OutputStatus        int     `json:"output_status"`          // APC: 2=onLine, 3=onBattery, 7=off, 9=onBypass
	OutputStatusText    string  `json:"output_status_text"`     // "OnLine", "OnBattery", "Bypass", "Off"
	RatedVA             int     `json:"rated_va"`               // e.g. 5000
	RatedWatts          int     `json:"rated_watts"`            // e.g. 4500
	TotalWatts          float64 `json:"total_watts"`            // Sum of active outlet watts
	TotalAmps           float64 `json:"total_amps"`             // Sum of active outlet amps
	AlarmsPresent       int     `json:"alarms_present"`         // Active alarm count
	OutletLoadManagedBy bool    `json:"outlet_load_managed_by"` // Recompute watts/amps/load from outlets
}

// Outlet models an individually switchable UPS outlet group or Smart PDU receptacle.
type Outlet struct {
	ID           int     `json:"id"`
	Name         string  `json:"name"`
	State        string  `json:"state"` // "on" | "off"
	NominalWatts float64 `json:"nominal_watts"`
	NominalAmps  float64 `json:"nominal_amps"`
	Watts        float64 `json:"watts"`
	Amps         float64 `json:"amps"`
	Volts        float64 `json:"volts"`
	RebootCount  int     `json:"reboot_count,omitempty"`
	LastChanged  string  `json:"last_changed,omitempty"`
}

// SIPExtension represents a configured or dynamically registered VoIP endpoint/extension.
type SIPExtension struct {
	Extension    string `json:"extension"`
	DisplayName  string `json:"display_name,omitempty"`
	Status       string `json:"status"` // "registered" | "unregistered"
	Registered   bool   `json:"registered"`
	Contact      string `json:"contact,omitempty"`
	UserAgent    string `json:"user_agent,omitempty"`
	RemoteAddr   string `json:"remote_addr,omitempty"`
	Expires      int    `json:"expires,omitempty"`
	RegisteredAt string `json:"registered_at,omitempty"`
}

// SIPCall tracks a SIP dialog created via INVITE and terminated via BYE/CANCEL.
type SIPCall struct {
	CallID     string `json:"call_id"`
	Caller     string `json:"caller"`
	Callee     string `json:"callee"`
	State      string `json:"state"` // "active" | "established" | "terminated" | "cancelled"
	Transport  string `json:"transport,omitempty"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	StartedAt  string `json:"started_at"`
	EndedAt    string `json:"ended_at,omitempty"`
}

// ServicesConfig overrides which protocol listeners are active.
type ServicesConfig struct {
	SSH    *bool `json:"ssh,omitempty"`
	HTTP   *bool `json:"http,omitempty"`
	HTTPS  *bool `json:"https,omitempty"`
	SNMP   *bool `json:"snmp,omitempty"`
	SIPUDP *bool `json:"sip_udp,omitempty"`
	SIPTCP *bool `json:"sip_tcp,omitempty"`
}

// SNMPConfig holds SNMP community and MIB-II identity overrides.
type SNMPConfig struct {
	Community   string `json:"community"`
	SysDescr    string `json:"sys_descr"`
	SysObjectID string `json:"sys_object_id"`
	SysLocation string `json:"sys_location"`
	SysContact  string `json:"sys_contact"`
}

// SSHConfig holds SSH daemon fingerprint overrides.
type SSHConfig struct {
	ServerVersion string `json:"server_version,omitempty"`
}

// TLSConfig controls optional self-signed appliance certificate serving.
type TLSConfig struct {
	ApplianceCert bool `json:"appliance_cert,omitempty"`
}

// DeviceState is the persisted state document stored under (device:<id>, "state", "current").
type DeviceState struct {
	Profile          string         `json:"profile"`
	Category         string         `json:"category"`
	Kind             string         `json:"kind"`
	Hostname         string         `json:"hostname"`
	Manufacturer     string         `json:"manufacturer"`
	Model            string         `json:"model"`
	Firmware         string         `json:"firmware"`
	AgentVersion     string         `json:"agent_version"`
	Serial           string         `json:"serial"`
	Username         string         `json:"username"`
	Password         string         `json:"password"`
	HTTPAuthRequired bool           `json:"http_auth_required,omitempty"`
	SIPServer        string         `json:"sip_server,omitempty"`
	Power            PowerState     `json:"power"`
	Outlets          []Outlet       `json:"outlets,omitempty"`
	Extensions       []SIPExtension `json:"extensions,omitempty"`
	Calls            []SIPCall      `json:"calls,omitempty"`
	Services         ServicesConfig `json:"services"`
	SNMP             SNMPConfig     `json:"snmp"`
	SSH              SSHConfig      `json:"ssh"`
	TLS              TLSConfig      `json:"tls"`
}

func (st DeviceState) effectiveProfile() DeviceProfile {
	return ResolveProfile(st.Profile)
}

func (st DeviceState) serviceEnabled(proto string) bool {
	p := st.effectiveProfile()
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "ssh":
		if st.Services.SSH != nil {
			return *st.Services.SSH
		}
		return p.DefaultSSH
	case "http":
		if st.Services.HTTP != nil {
			return *st.Services.HTTP
		}
		return p.DefaultHTTP
	case "https":
		if st.Services.HTTPS != nil {
			return *st.Services.HTTPS
		}
		return p.DefaultHTTPS
	case "snmp":
		if st.Services.SNMP != nil {
			return *st.Services.SNMP
		}
		return p.DefaultSNMP
	case "sip_udp":
		if st.Services.SIPUDP != nil {
			return *st.Services.SIPUDP
		}
		return p.DefaultSIPUDP
	case "sip_tcp":
		if st.Services.SIPTCP != nil {
			return *st.Services.SIPTCP
		}
		return p.DefaultSIPTCP
	default:
		return false
	}
}

func (st *DeviceState) recalculatePower() {
	if st.Category != CategoryPower {
		return
	}
	if len(st.Outlets) == 0 {
		return
	}
	volts := float64(st.Power.OutputVoltage)
	if volts <= 0 {
		volts = float64(st.Power.InputLineVoltage)
	}
	if volts <= 0 {
		volts = 208
	}
	var totalWatts, totalAmps float64
	for i := range st.Outlets {
		o := &st.Outlets[i]
		if o.Volts <= 0 {
			o.Volts = volts
		}
		if o.NominalWatts > 0 && o.NominalAmps <= 0 {
			o.NominalAmps = round2(o.NominalWatts / o.Volts)
		} else if o.NominalAmps > 0 && o.NominalWatts <= 0 {
			o.NominalWatts = round2(o.NominalAmps * o.Volts)
		}
		if strings.EqualFold(o.State, "on") {
			o.State = "on"
			o.Watts = round2(o.NominalWatts)
			o.Amps = round2(o.NominalAmps)
			totalWatts += o.Watts
			totalAmps += o.Amps
		} else {
			o.State = "off"
			o.Watts = 0
			o.Amps = 0
		}
	}
	st.Power.TotalWatts = round2(totalWatts)
	st.Power.TotalAmps = round2(totalAmps)
	if st.Power.OutletLoadManagedBy && st.Power.RatedWatts > 0 {
		pct := int(math.Round((totalWatts / float64(st.Power.RatedWatts)) * 100.0))
		if pct < 0 {
			pct = 0
		}
		if pct > 100 {
			pct = 100
		}
		st.Power.OutputLoadPct = pct
	}
}

func (st DeviceState) registeredExtensionCount() int {
	n := 0
	for _, ext := range st.Extensions {
		if ext.Registered || strings.EqualFold(ext.Status, "registered") {
			n++
		}
	}
	return n
}

func (st DeviceState) activeCallCount() int {
	n := 0
	for _, c := range st.Calls {
		if strings.EqualFold(c.State, "active") || strings.EqualFold(c.State, "established") {
			n++
		}
	}
	return n
}

func defaultPowerForProfile(p DeviceProfile) (PowerState, []Outlet) {
	switch p.ID {
	case ProfileEatonUPS:
		ps := PowerState{
			BatteryStatus:       2,
			BatteryCapacity:     98,
			BatteryRunTimeMins:  35,
			BatteryVoltageDC:    1920,
			BatteryTempC:        26,
			SecondsOnBattery:    0,
			InputLineVoltage:    230,
			InputFrequencyHz:    50,
			OutputVoltage:       230,
			OutputFrequencyHz:   50,
			OutputLoadPct:       41,
			OutputStatus:        2,
			OutputStatusText:    "OnLine",
			RatedVA:             6000,
			RatedWatts:          5400,
			OutletLoadManagedBy: true,
		}
		outlets := []Outlet{
			{ID: 1, Name: "Load Segment 1 - Hypervisors", State: "on", NominalWatts: 920, NominalAmps: 4.0, Volts: 230},
			{ID: 2, Name: "Load Segment 2 - SAN Storage", State: "on", NominalWatts: 690, NominalAmps: 3.0, Volts: 230},
			{ID: 3, Name: "Load Segment 3 - Core Switching", State: "on", NominalWatts: 345, NominalAmps: 1.5, Volts: 230},
			{ID: 4, Name: "Load Segment 4 - Management", State: "on", NominalWatts: 230, NominalAmps: 1.0, Volts: 230},
		}
		return ps, outlets

	case ProfileRaritanPDU:
		ps := PowerState{
			BatteryStatus:       2,
			BatteryCapacity:     100,
			BatteryRunTimeMins:  0,
			BatteryVoltageDC:    0,
			BatteryTempC:        24,
			SecondsOnBattery:    0,
			InputLineVoltage:    208,
			InputFrequencyHz:    60,
			OutputVoltage:       208,
			OutputFrequencyHz:   60,
			OutputLoadPct:       45,
			OutputStatus:        2,
			OutputStatusText:    "OnLine",
			RatedVA:             7400,
			RatedWatts:          7400,
			OutletLoadManagedBy: true,
		}
		outlets := []Outlet{
			{ID: 1, Name: "Rack01-Server01-PSU-A", State: "on", NominalWatts: 624, NominalAmps: 3.0, Volts: 208},
			{ID: 2, Name: "Rack01-Server02-PSU-A", State: "on", NominalWatts: 520, NominalAmps: 2.5, Volts: 208},
			{ID: 3, Name: "Rack01-Server03-PSU-A", State: "on", NominalWatts: 499.2, NominalAmps: 2.4, Volts: 208},
			{ID: 4, Name: "Rack01-Storage01-PSU-A", State: "on", NominalWatts: 728, NominalAmps: 3.5, Volts: 208},
			{ID: 5, Name: "Rack01-ToR-Switch01", State: "on", NominalWatts: 249.6, NominalAmps: 1.2, Volts: 208},
			{ID: 6, Name: "Rack01-Firewall01", State: "on", NominalWatts: 187.2, NominalAmps: 0.9, Volts: 208},
			{ID: 7, Name: "Rack01-KVM-Console", State: "on", NominalWatts: 62.4, NominalAmps: 0.3, Volts: 208},
			{ID: 8, Name: "Rack01-Spare-Outlet", State: "off", NominalWatts: 416, NominalAmps: 2.0, Volts: 208},
		}
		return ps, outlets

	default: // apc_ups
		ps := PowerState{
			BatteryStatus:       2,
			BatteryCapacity:     100,
			BatteryRunTimeMins:  42,
			BatteryVoltageDC:    1920,
			BatteryTempC:        27,
			SecondsOnBattery:    0,
			InputLineVoltage:    208,
			InputFrequencyHz:    60,
			OutputVoltage:       208,
			OutputFrequencyHz:   60,
			OutputLoadPct:       38,
			OutputStatus:        2,
			OutputStatusText:    "OnLine",
			RatedVA:             5000,
			RatedWatts:          4500,
			OutletLoadManagedBy: true,
		}
		outlets := []Outlet{
			{ID: 1, Name: "Outlet Group 1 - Core Compute", State: "on", NominalWatts: 832, NominalAmps: 4.0, Volts: 208},
			{ID: 2, Name: "Outlet Group 2 - Storage Array", State: "on", NominalWatts: 520, NominalAmps: 2.5, Volts: 208},
			{ID: 3, Name: "Outlet Group 3 - Network Fabric", State: "on", NominalWatts: 249.6, NominalAmps: 1.2, Volts: 208},
			{ID: 4, Name: "Outlet Group 4 - Out-of-Band Mgmt", State: "on", NominalWatts: 104, NominalAmps: 0.5, Volts: 208},
		}
		return ps, outlets
	}
}

func defaultExtensionsForProfile(p DeviceProfile, ipStr string) []SIPExtension {
	switch p.ID {
	case ProfileAsteriskPBX:
		return []SIPExtension{
			{
				Extension:   "1001",
				DisplayName: "Reception Desk",
				Status:      "registered",
				Registered:  true,
				Contact:     fmt.Sprintf("sip:1001@%s:5060", ipStr),
				UserAgent:   "PolycomVVX-VVX_450-UA/6.4.6.2564",
				Expires:     3600,
			},
			{
				Extension:   "1002",
				DisplayName: "NOC On-Call",
				Status:      "registered",
				Registered:  true,
				Contact:     fmt.Sprintf("sip:1002@%s:5060", ipStr),
				UserAgent:   "Yealink SIP-T54W 96.86.0.100",
				Expires:     3600,
			},
			{
				Extension:   "1003",
				DisplayName: "SecOps Hotline",
				Status:      "unregistered",
				Registered:  false,
			},
		}
	case ProfileCiscoCUCM:
		return []SIPExtension{
			{
				Extension:   "2001",
				DisplayName: "Executive Desk",
				Status:      "registered",
				Registered:  true,
				Contact:     fmt.Sprintf("sip:2001@%s:5060", ipStr),
				UserAgent:   "Cisco-CP8851/14.1.1",
				Expires:     3600,
			},
			{
				Extension:   "2002",
				DisplayName: "IT Service Desk",
				Status:      "registered",
				Registered:  true,
				Contact:     fmt.Sprintf("sip:2002@%s:5060", ipStr),
				UserAgent:   "Cisco-CP8845/14.1.1",
				Expires:     3600,
			},
			{
				Extension:   "2003",
				DisplayName: "Conference Room A",
				Status:      "unregistered",
				Registered:  false,
			},
		}
	case ProfilePolyPhone:
		return []SIPExtension{
			{
				Extension:   "3001",
				DisplayName: "Line 1 - VVX 450",
				Status:      "registered",
				Registered:  true,
				Contact:     fmt.Sprintf("sip:3001@%s:5060", ipStr),
				UserAgent:   "PolycomVVX-VVX_450-UA/6.4.6.2564",
				Expires:     3600,
			},
		}
	default:
		return nil
	}
}

func deterministicSerial(id, prefix string) string {
	h := sha256.Sum256([]byte("simverse:facility:" + id + ":" + prefix))
	return prefix + strings.ToUpper(hex.EncodeToString(h[:5]))
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func boolPtr(v bool) *bool {
	return &v
}

func normalizeOutputStatusText(code int, current string) string {
	if strings.TrimSpace(current) != "" {
		return current
	}
	switch code {
	case 2:
		return "OnLine"
	case 3:
		return "OnBattery"
	case 4:
		return "OnSmartBoost"
	case 7:
		return "Off"
	case 9:
		return "Bypass"
	default:
		return "Unknown"
	}
}

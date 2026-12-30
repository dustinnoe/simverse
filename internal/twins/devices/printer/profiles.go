package printer

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

// Profile describes the static hardware and protocol identity of a network printer or MFP.
type Profile struct {
	ID              string
	Manufacturer    string
	Model           string
	Firmware        string
	SysObjectID     string
	SysDescrFormat  string
	PJLModel        string
	DefaultDisplay  string
	ColorSupported  bool
	PagesPerMinute  int
	MemoryBytes     int
	ServerHeader    string
	SerialPrefix    string
	BasePageCount   int
	OUI             [3]byte
	DefaultSupplies []Supply
}

// Supply models a single consumable entry exposed in Printer-MIB prtMarkerSuppliesTable and EWS.
type Supply struct {
	Index       int    `json:"index"`
	Color       string `json:"color"`
	Description string `json:"description"`
	Level       int    `json:"level"`
	MaxCapacity int    `json:"max_capacity"`
}

// PaperTray models an input media tray exposed in Printer-MIB prtInputTable and EWS.
type PaperTray struct {
	Index       int    `json:"index"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MediaSize   string `json:"media_size"`
	Level       int    `json:"level"`
	MaxCapacity int    `json:"max_capacity"`
}

// PrintJob represents a persisted print job submitted via JetDirect, IPP, or EWS.
type PrintJob struct {
	ID          int       `json:"id"`
	Name        string    `json:"name"`
	User        string    `json:"user"`
	Protocol    string    `json:"protocol"` // "jetdirect" | "ipp" | "ews"
	Format      string    `json:"format"`
	State       string    `json:"state"` // "pending" | "pending-held" | "processing" | "canceled" | "completed"
	Pages       int       `json:"pages"`
	Copies      int       `json:"copies"`
	Bytes       int       `json:"bytes"`
	Preview     string    `json:"preview,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	CompletedAt time.Time `json:"completed_at,omitempty"`
}

// IPPStateEnum returns the RFC 8011 job-state integer enum value for the job.
func (j PrintJob) IPPStateEnum() int32 {
	switch strings.ToLower(j.State) {
	case "pending":
		return 3
	case "pending-held":
		return 4
	case "processing":
		return 5
	case "processing-stopped":
		return 6
	case "canceled":
		return 7
	case "aborted":
		return 8
	case "completed":
		return 9
	default:
		return 9
	}
}

// IPPStateReason returns the RFC 8011 job-state-reasons keyword for the job.
func (j PrintJob) IPPStateReason() string {
	switch strings.ToLower(j.State) {
	case "pending":
		return "job-queued"
	case "pending-held":
		return "job-hold-until-specified"
	case "processing":
		return "job-printing"
	case "processing-stopped":
		return "printer-stopped"
	case "canceled":
		return "job-canceled-by-user"
	case "aborted":
		return "aborted-by-system"
	case "completed":
		return "job-completed-successfully"
	default:
		return "none"
	}
}

// IsTerminal reports whether the job is in a completed, canceled, or aborted state.
func (j PrintJob) IsTerminal() bool {
	switch strings.ToLower(j.State) {
	case "completed", "canceled", "aborted":
		return true
	default:
		return false
	}
}

// SNMPConfig controls SNMPv1/v2c identity and community configuration.
type SNMPConfig struct {
	Enabled     *bool  `json:"enabled,omitempty"`
	Community   string `json:"community,omitempty"`
	SysDescr    string `json:"sys_descr,omitempty"`
	SysObjectID string `json:"sys_object_id,omitempty"`
	SysLocation string `json:"sys_location,omitempty"`
	SysContact  string `json:"sys_contact,omitempty"`
}

// ServicesConfig toggles individual network listeners exposed by the printer twin.
type ServicesConfig struct {
	JetDirect *bool `json:"jetdirect,omitempty"`
	IPP       *bool `json:"ipp,omitempty"`
	HTTP      *bool `json:"http,omitempty"`
	HTTPS     *bool `json:"https,omitempty"`
	SNMP      *bool `json:"snmp,omitempty"`
}

// DeviceState is the full mutable, SQLite-persisted state of a printer device twin.
type DeviceState struct {
	Profile          string         `json:"profile"`
	Manufacturer     string         `json:"manufacturer"`
	Model            string         `json:"model"`
	Firmware         string         `json:"firmware"`
	Hostname         string         `json:"hostname"`
	Serial           string         `json:"serial"`
	MACAddress       string         `json:"mac_address"`
	DisplayMessage   string         `json:"display_message"`
	Online           bool           `json:"online"`
	PageCount        int            `json:"page_count"`
	SessionPageCount int            `json:"session_page_count"`
	NextJobID        int            `json:"next_job_id"`
	Supplies         []Supply       `json:"supplies"`
	Trays            []PaperTray    `json:"trays"`
	Jobs             []PrintJob     `json:"jobs"`
	SNMP             SNMPConfig     `json:"snmp"`
	Services         ServicesConfig `json:"services"`
}

func (s DeviceState) effectiveProfile() Profile {
	return ResolveProfile(s.Profile, s.Model)
}

func (s DeviceState) effectiveCommunity() string {
	if strings.TrimSpace(s.SNMP.Community) != "" {
		return s.SNMP.Community
	}
	return "public"
}

func (s DeviceState) effectiveSysDescr() string {
	if strings.TrimSpace(s.SNMP.SysDescr) != "" {
		return s.SNMP.SysDescr
	}
	p := s.effectiveProfile()
	return fmt.Sprintf(p.SysDescrFormat, s.Serial, s.Model, s.Firmware)
}

func (s DeviceState) effectiveSysObjectID() string {
	oid := strings.TrimSpace(s.SNMP.SysObjectID)
	if oid == "" {
		oid = s.effectiveProfile().SysObjectID
	}
	if !strings.HasPrefix(oid, ".") {
		oid = "." + oid
	}
	return oid
}

func (s DeviceState) serviceEnabled(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "jetdirect":
		return s.Services.JetDirect == nil || *s.Services.JetDirect
	case "ipp":
		return s.Services.IPP == nil || *s.Services.IPP
	case "http":
		return s.Services.HTTP == nil || *s.Services.HTTP
	case "https":
		return s.Services.HTTPS == nil || *s.Services.HTTPS
	case "snmp":
		if s.SNMP.Enabled != nil {
			return *s.SNMP.Enabled
		}
		return s.Services.SNMP == nil || *s.Services.SNMP
	default:
		return false
	}
}

func (s DeviceState) lowToner() bool {
	for _, sup := range s.Supplies {
		if sup.MaxCapacity > 0 && (sup.Level*100)/sup.MaxCapacity <= 15 {
			return true
		}
	}
	return false
}

func (s DeviceState) emptyToner() bool {
	for _, sup := range s.Supplies {
		if sup.Level <= 0 {
			return true
		}
	}
	return false
}

func (s DeviceState) activeJobCount() int {
	n := 0
	for _, j := range s.Jobs {
		if !j.IsTerminal() {
			n++
		}
	}
	return n
}

var builtInProfiles = map[string]Profile{
	"hp_laserjet": {
		ID:             "hp_laserjet",
		Manufacturer:   "HP",
		Model:          "HP LaserJet Enterprise M609dn",
		Firmware:       "2411097_060461",
		SysObjectID:    ".1.3.6.1.4.1.11.2.3.9.1",
		SysDescrFormat: "HP ETHERNET MULTI-ENVIRONMENT,SN:%s,FN:%s,SV:%s",
		PJLModel:       "HP LaserJet Enterprise M609dn",
		DefaultDisplay: "Ready",
		ColorSupported: false,
		PagesPerMinute: 75,
		MemoryBytes:    536870912, // 512 MB
		ServerHeader:   "HP-ChaiSOE/1.0",
		SerialPrefix:   "CNBCH",
		BasePageCount:  14280,
		OUI:            [3]byte{0x3c, 0x52, 0x82},
		DefaultSupplies: []Supply{
			{Index: 1, Color: "black", Description: "Black Toner Cartridge HP 37A", Level: 82, MaxCapacity: 100},
			{Index: 2, Color: "cyan", Description: "Cyan Toner Cartridge", Level: 90, MaxCapacity: 100},
			{Index: 3, Color: "magenta", Description: "Magenta Toner Cartridge", Level: 88, MaxCapacity: 100},
			{Index: 4, Color: "yellow", Description: "Yellow Toner Cartridge", Level: 91, MaxCapacity: 100},
		},
	},
	"canon_imagerunner": {
		ID:             "canon_imagerunner",
		Manufacturer:   "Canon",
		Model:          "Canon imageRUNNER ADVANCE DX C5860i",
		Firmware:       "05.08",
		SysObjectID:    ".1.3.6.1.4.1.1602.4.11",
		SysDescrFormat: "Canon iR-ADV C5860i /P,SN:%s,Model:%s,FW:%s",
		PJLModel:       "Canon imageRUNNER ADVANCE DX C5860i",
		DefaultDisplay: "Ready to print.",
		ColorSupported: true,
		PagesPerMinute: 60,
		MemoryBytes:    5368709120, // 5 GB
		ServerHeader:   "Canon HTTP Server/2.0",
		SerialPrefix:   "QML",
		BasePageCount:  28410,
		OUI:            [3]byte{0x00, 0x1e, 0x8f},
		DefaultSupplies: []Supply{
			{Index: 1, Color: "black", Description: "Black Toner GPR-61", Level: 76, MaxCapacity: 100},
			{Index: 2, Color: "cyan", Description: "Cyan Toner GPR-61", Level: 68, MaxCapacity: 100},
			{Index: 3, Color: "magenta", Description: "Magenta Toner GPR-61", Level: 72, MaxCapacity: 100},
			{Index: 4, Color: "yellow", Description: "Yellow Toner GPR-61", Level: 84, MaxCapacity: 100},
		},
	},
	"ricoh_im": {
		ID:             "ricoh_im",
		Manufacturer:   "Ricoh",
		Model:          "Ricoh IM C4500 MFP",
		Firmware:       "2.07",
		SysObjectID:    ".1.3.6.1.4.1.367.1.1",
		SysDescrFormat: "RICOH IM C4500,SN:%s,Model:%s,FW:%s",
		PJLModel:       "RICOH IM C4500",
		DefaultDisplay: "Ready",
		ColorSupported: true,
		PagesPerMinute: 45,
		MemoryBytes:    4294967296, // 4 GB
		ServerHeader:   "Web-Server/3.0",
		SerialPrefix:   "3120R",
		BasePageCount:  19650,
		OUI:            [3]byte{0x00, 0x26, 0x73},
		DefaultSupplies: []Supply{
			{Index: 1, Color: "black", Description: "Black Toner IM C4500", Level: 79, MaxCapacity: 100},
			{Index: 2, Color: "cyan", Description: "Cyan Toner IM C4500", Level: 74, MaxCapacity: 100},
			{Index: 3, Color: "magenta", Description: "Magenta Toner IM C4500", Level: 81, MaxCapacity: 100},
			{Index: 4, Color: "yellow", Description: "Yellow Toner IM C4500", Level: 65, MaxCapacity: 100},
		},
	},
	"xerox_altalink": {
		ID:             "xerox_altalink",
		Manufacturer:   "Xerox",
		Model:          "Xerox AltaLink C8155 MFP",
		Firmware:       "114.009.020.05900",
		SysObjectID:    ".1.3.6.1.4.1.253.8.62.1.3.2.1",
		SysDescrFormat: "Xerox AltaLink C8155 Multifunction Printer;SN:%s;Model:%s;SS:%s",
		PJLModel:       "Xerox AltaLink C8155",
		DefaultDisplay: "Ready to Print",
		ColorSupported: true,
		PagesPerMinute: 55,
		MemoryBytes:    8589934592, // 8 GB
		ServerHeader:   "Xerox Embedded Web Server",
		SerialPrefix:   "XRX",
		BasePageCount:  33120,
		OUI:            [3]byte{0x00, 0x00, 0xaa},
		DefaultSupplies: []Supply{
			{Index: 1, Color: "black", Description: "Black Toner 006R01746", Level: 85, MaxCapacity: 100},
			{Index: 2, Color: "cyan", Description: "Cyan Toner 006R01747", Level: 62, MaxCapacity: 100},
			{Index: 3, Color: "magenta", Description: "Magenta Toner 006R01748", Level: 77, MaxCapacity: 100},
			{Index: 4, Color: "yellow", Description: "Yellow Toner 006R01749", Level: 80, MaxCapacity: 100},
		},
	},
}

// ResolveProfile maps a profile name or model hint to a built-in printer Profile,
// defaulting to hp_laserjet.
func ResolveProfile(profileName, modelHint string) Profile {
	norm := normalizeProfileKey(profileName)
	if p, ok := lookupProfileKey(norm); ok {
		return p
	}
	if modelHint != "" {
		low := strings.ToLower(modelHint)
		switch {
		case strings.Contains(low, "canon") || strings.Contains(low, "imagerunner") || strings.Contains(low, "c5860"):
			return builtInProfiles["canon_imagerunner"]
		case strings.Contains(low, "ricoh") || strings.Contains(low, "c4500"):
			return builtInProfiles["ricoh_im"]
		case strings.Contains(low, "xerox") || strings.Contains(low, "altalink") || strings.Contains(low, "c8155"):
			return builtInProfiles["xerox_altalink"]
		case strings.Contains(low, "hp") || strings.Contains(low, "laserjet") || strings.Contains(low, "m609"):
			return builtInProfiles["hp_laserjet"]
		}
	}
	return builtInProfiles["hp_laserjet"]
}

func normalizeProfileKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "-", "_")
	s = strings.ReplaceAll(s, " ", "_")
	return s
}

func lookupProfileKey(key string) (Profile, bool) {
	if key == "" {
		return Profile{}, false
	}
	if p, ok := builtInProfiles[key]; ok {
		return p, true
	}
	switch key {
	case "hp", "laserjet", "m609dn", "hp_laserjet_m609dn":
		return builtInProfiles["hp_laserjet"], true
	case "canon", "imagerunner", "c5860i", "canon_c5860i":
		return builtInProfiles["canon_imagerunner"], true
	case "ricoh", "imc4500", "c4500", "ricoh_imc4500":
		return builtInProfiles["ricoh_im"], true
	case "xerox", "altalink", "c8155", "xerox_c8155":
		return builtInProfiles["xerox_altalink"], true
	default:
		return Profile{}, false
	}
}

func defaultTrays() []PaperTray {
	return []PaperTray{
		{Index: 1, Name: "Tray 1", Description: "Multipurpose Tray (Letter)", MediaSize: "Letter", Level: 85, MaxCapacity: 100},
		{Index: 2, Name: "Tray 2", Description: "Main Cassette (Letter Plain)", MediaSize: "Letter", Level: 440, MaxCapacity: 550},
		{Index: 3, Name: "Tray 3", Description: "High-Capacity Cassette (A4 Plain)", MediaSize: "A4", Level: 510, MaxCapacity: 550},
	}
}

func cloneSupplies(in []Supply) []Supply {
	out := make([]Supply, len(in))
	copy(out, in)
	return out
}

func deterministicSerial(id, prefix string) string {
	sum := sha256.Sum256([]byte("simverse-printer-serial:" + id + ":" + prefix))
	num := binary.BigEndian.Uint32(sum[:4]) % 1000000
	return fmt.Sprintf("%s%06d", prefix, num)
}

func deterministicMAC(id string, oui [3]byte) string {
	sum := sha256.Sum256([]byte("simverse-printer-mac:" + id))
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
		oui[0], oui[1], oui[2], sum[0], sum[1], sum[2])
}

func parseMACBytes(mac string) []byte {
	parts := strings.Split(mac, ":")
	if len(parts) != 6 {
		return []byte{0x3c, 0x52, 0x82, 0x00, 0x00, 0x01}
	}
	out := make([]byte, 6)
	for i, p := range parts {
		var b byte
		_, _ = fmt.Sscanf(p, "%02x", &b)
		out[i] = b
	}
	return out
}

func boolPtr(v bool) *bool { return &v }

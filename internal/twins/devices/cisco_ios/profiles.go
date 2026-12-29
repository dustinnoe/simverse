package cisco_ios

import (
	"sort"
	"strings"
)

// Cisco OS family constants matching Tenable Nessus detection & ssh_get_info2 handlers.
const (
	OSFamilyIOS     = "ios"
	OSFamilyIOSXE   = "ios_xe"
	OSFamilyNXOS    = "nxos"
	OSFamilyASA     = "asa"
	OSFamilyIOSXR   = "ios_xr"
	OSFamilyFTD     = "ftd"
	OSFamilyViptela = "viptela"
	OSFamilyISE     = "ise"
	OSFamilyAsyncOS = "asyncos"
	OSFamilyWLC     = "wlc"
)

// DefaultProfileName preserves backward compatibility with existing sw01 scenarios and tests.
const DefaultProfileName = "ws-c3850-24p"

// DeviceProfile describes a built-in Cisco hardware or virtual appliance identity.
type DeviceProfile struct {
	Name              string
	OSFamily          string
	Model             string
	ChassisDescr      string
	PlatformFamily    string
	AsyncOSProduct    string // For AsyncOS: ESA, WSA, or SMA product name
	ViptelaType       string // For Viptela: vedge, vmanage, or vsmart
	DefaultVersion    string
	DefaultBuild      string
	DefaultImage      string
	CPU               string
	SerialPrefix      string
	SysObjectID       string
	SysServices       int
	SSHServerVersion  string
	SSHUserAuthBanner string // Optional SSH_MSG_USERAUTH_BANNER template (%s = version when present)
	DefaultPatches    []string
	DefaultInterfaces []Interface
}

var builtinProfiles = map[string]DeviceProfile{
	// -------------------------------------------------------------------------
	// Classic Cisco IOS (SSH-2.0-Cisco-1.25 -> cisco_ios_version.nasl #47864)
	// -------------------------------------------------------------------------
	"ws-c3850-24p": {
		Name:             "ws-c3850-24p",
		OSFamily:         OSFamilyIOS,
		Model:            "WS-C3850-24P",
		ChassisDescr:     "Cisco Catalyst 3850 24 Port PoE Switch",
		PlatformFamily:   "Catalyst L3 Switch",
		DefaultVersion:   "15.2(7)E8",
		DefaultImage:     "CAT3K_CAA-UNIVERSALK9-M",
		CPU:              "MIPS",
		SerialPrefix:     "FCW",
		SysObjectID:      ".1.3.6.1.4.1.9.1.1745",
		SysServices:      78,
		SSHServerVersion: "SSH-2.0-Cisco-1.25",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "GigabitEthernet1/0/1", AdminUp: true, Description: "Uplink-Core"},
			{Index: 2, Name: "GigabitEthernet1/0/2", IPAddress: "unassigned", AdminUp: true, Description: "Workstation-VLAN10"},
			{Index: 3, Name: "GigabitEthernet1/0/3", IPAddress: "unassigned", AdminUp: false, Description: "Spare-Port"},
		},
	},
	"ws-c2960x-48fpd-l": {
		Name:             "ws-c2960x-48fpd-l",
		OSFamily:         OSFamilyIOS,
		Model:            "WS-C2960X-48FPD-L",
		ChassisDescr:     "Cisco Catalyst 2960-X 48 GigE PoE 740W, 2 x 10G SFP+ LAN Base",
		PlatformFamily:   "Catalyst L2/L3 Switch",
		DefaultVersion:   "15.2(7)E9",
		DefaultImage:     "C2960X-UNIVERSALK9-M",
		CPU:              "PowerPC",
		SerialPrefix:     "FCW",
		SysObjectID:      ".1.3.6.1.4.1.9.1.1690",
		SysServices:      78,
		SSHServerVersion: "SSH-2.0-Cisco-1.25",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "Vlan1", AdminUp: true, Description: "Management-SVI"},
			{Index: 2, Name: "GigabitEthernet1/0/1", IPAddress: "unassigned", AdminUp: true, Description: "Access-Port-1"},
			{Index: 3, Name: "TenGigabitEthernet1/0/1", IPAddress: "unassigned", AdminUp: true, Description: "Uplink-Distribution"},
		},
	},
	"c2921": {
		Name:             "c2921",
		OSFamily:         OSFamilyIOS,
		Model:            "CISCO2921/K9",
		ChassisDescr:     "Cisco 2921 Integrated Services Router",
		PlatformFamily:   "C2900",
		DefaultVersion:   "15.7(3)M8",
		DefaultImage:     "C2900-UNIVERSALK9-M",
		CPU:              "revision 1.0",
		SerialPrefix:     "FGL",
		SysObjectID:      ".1.3.6.1.4.1.9.1.1046",
		SysServices:      78,
		SSHServerVersion: "SSH-2.0-Cisco-1.25",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "GigabitEthernet0/0", AdminUp: true, Description: "WAN-Uplink"},
			{Index: 2, Name: "GigabitEthernet0/1", IPAddress: "unassigned", AdminUp: true, Description: "LAN-Gateway"},
			{Index: 3, Name: "GigabitEthernet0/2", IPAddress: "unassigned", AdminUp: false, Description: "Unused"},
		},
	},

	// -------------------------------------------------------------------------
	// Cisco IOS XE (SSH-2.0-Cisco-1.25 -> cisco_ios_xe_version.nasl #67217)
	// -------------------------------------------------------------------------
	"c9300-24p": {
		Name:             "c9300-24p",
		OSFamily:         OSFamilyIOSXE,
		Model:            "C9300-24P",
		ChassisDescr:     "Cisco Catalyst 9300 24-Port PoE+ Switch",
		PlatformFamily:   "Catalyst L3 Switch",
		DefaultVersion:   "17.9.4a",
		DefaultImage:     "CAT9K_IOSXE",
		CPU:              "X86",
		SerialPrefix:     "FCW",
		SysObjectID:      ".1.3.6.1.4.1.9.1.2494",
		SysServices:      78,
		SSHServerVersion: "SSH-2.0-Cisco-1.25",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "GigabitEthernet0/0", AdminUp: true, Description: "Mgmt-vrf"},
			{Index: 2, Name: "GigabitEthernet1/0/1", IPAddress: "unassigned", AdminUp: true, Description: "Access-VLAN10"},
			{Index: 3, Name: "TenGigabitEthernet1/1/1", IPAddress: "unassigned", AdminUp: true, Description: "Core-Uplink"},
		},
	},
	"isr4331": {
		Name:             "isr4331",
		OSFamily:         OSFamilyIOSXE,
		Model:            "ISR4331/K9",
		ChassisDescr:     "Cisco ISR 4331 Integrated Services Router",
		PlatformFamily:   "ISR",
		DefaultVersion:   "17.6.5",
		DefaultImage:     "X86_64_LINUX_IOSD-UNIVERSALK9-M",
		CPU:              "1RU",
		SerialPrefix:     "FLM",
		SysObjectID:      ".1.3.6.1.4.1.9.1.2068",
		SysServices:      78,
		SSHServerVersion: "SSH-2.0-Cisco-1.25",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "GigabitEthernet0/0/0", AdminUp: true, Description: "WAN-Primary"},
			{Index: 2, Name: "GigabitEthernet0/0/1", IPAddress: "unassigned", AdminUp: true, Description: "LAN-Inside"},
			{Index: 3, Name: "GigabitEthernet0", IPAddress: "unassigned", AdminUp: false, Description: "Management"},
		},
	},
	"csr1000v": {
		Name:             "csr1000v",
		OSFamily:         OSFamilyIOSXE,
		Model:            "CSR1000V",
		ChassisDescr:     "Cisco Cloud Services Router 1000V",
		PlatformFamily:   "Virtual XE",
		DefaultVersion:   "17.3.6",
		DefaultImage:     "X86_64_LINUX_IOSD-UNIVERSALK9-M",
		CPU:              "VXE",
		SerialPrefix:     "9VM",
		SysObjectID:      ".1.3.6.1.4.1.9.1.1537",
		SysServices:      78,
		SSHServerVersion: "SSH-2.0-Cisco-1.25",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "GigabitEthernet1", AdminUp: true, Description: "Cloud-Mgmt"},
			{Index: 2, Name: "GigabitEthernet2", IPAddress: "unassigned", AdminUp: true, Description: "Transit-Inside"},
		},
	},
	"c8300-1n1s-4t2x": {
		Name:             "c8300-1n1s-4t2x",
		OSFamily:         OSFamilyIOSXE,
		Model:            "C8300-1N1S-4T2X",
		ChassisDescr:     "Cisco Catalyst 8300 Edge Platform",
		PlatformFamily:   "Catalyst 8300",
		DefaultVersion:   "17.12.2",
		DefaultImage:     "X86_64_LINUX_IOSD-UNIVERSALK9-M",
		CPU:              "1RU",
		SerialPrefix:     "FDO",
		SysObjectID:      ".1.3.6.1.4.1.9.1.2870",
		SysServices:      78,
		SSHServerVersion: "SSH-2.0-Cisco-1.25",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "GigabitEthernet0/0/0", AdminUp: true, Description: "WAN-Edge"},
			{Index: 2, Name: "TenGigabitEthernet0/0/4", IPAddress: "unassigned", AdminUp: true, Description: "LAN-Core"},
		},
	},

	// -------------------------------------------------------------------------
	// Cisco NX-OS (OpenSSH + Nexus userauth banner -> cisco_nxos_version.nasl #66696)
	// -------------------------------------------------------------------------
	"n9k-c93180yc-fx": {
		Name:              "n9k-c93180yc-fx",
		OSFamily:          OSFamilyNXOS,
		Model:             "N9K-C93180YC-FX",
		ChassisDescr:      "Nexus9000 C93180YC-FX Chassis",
		PlatformFamily:    "Nexus9000",
		DefaultVersion:    "10.3(4a)",
		DefaultImage:      "bootflash:///nxos64-cs.10.3.4a.M.bin",
		CPU:               "Intel(R) Xeon(R) CPU D-1528 @ 1.90GHz",
		SerialPrefix:      "FDO",
		SysObjectID:       ".1.3.6.1.4.1.9.12.3.1.3.1812",
		SysServices:       78,
		SSHServerVersion:  "SSH-2.0-OpenSSH_7.4",
		SSHUserAuthBanner: "User Access Verification\nCisco Nexus 9000 Switch\n",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt0", AdminUp: true, Description: "OOB-Management"},
			{Index: 2, Name: "Ethernet1/1", IPAddress: "unassigned", AdminUp: true, Description: "Spine-Uplink-1"},
			{Index: 3, Name: "Ethernet1/2", IPAddress: "unassigned", AdminUp: true, Description: "Server-Leaf-Port"},
		},
	},
	"n7k-c7010": {
		Name:              "n7k-c7010",
		OSFamily:          OSFamilyNXOS,
		Model:             "N7K-C7010",
		ChassisDescr:      "Nexus7000 C7010 (10 Slot) Chassis",
		PlatformFamily:    "Nexus7000",
		DefaultVersion:    "8.4(8)",
		DefaultImage:      "bootflash:///n7000-s2-dk9.8.4.8.bin",
		CPU:               "Intel(R) Xeon(R) CPU E5-2428L",
		SerialPrefix:      "JAF",
		SysObjectID:       ".1.3.6.1.4.1.9.12.3.1.3.612",
		SysServices:       78,
		SSHServerVersion:  "SSH-2.0-OpenSSH_7.4",
		SSHUserAuthBanner: "User Access Verification\nCisco Nexus 7000 Switch\n",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "mgmt0", AdminUp: true, Description: "Supervisor-Mgmt"},
			{Index: 2, Name: "Ethernet1/1", IPAddress: "unassigned", AdminUp: true, Description: "Core-Fabric-1"},
			{Index: 3, Name: "Ethernet1/2", IPAddress: "unassigned", AdminUp: false, Description: "Spare-10G"},
		},
	},

	// -------------------------------------------------------------------------
	// Cisco ASA (SSH-2.0-Cisco-1.25 + SSL VPN WebUI -> cisco_asa_detect.nasl #182519)
	// -------------------------------------------------------------------------
	"asa5525": {
		Name:             "asa5525",
		OSFamily:         OSFamilyASA,
		Model:            "ASA5525",
		ChassisDescr:     "ASA 5525-X with SW, 8 GE Data, 1 GE Mgmt",
		PlatformFamily:   "ASA5525",
		DefaultVersion:   "9.18(4)22",
		DefaultImage:     "asa9-18-4-22-lfbff-k8.SPA",
		CPU:              "Intel Xeon 2400 MHz",
		SerialPrefix:     "FCH",
		SysObjectID:      ".1.3.6.1.4.1.9.1.1408",
		SysServices:      72,
		SSHServerVersion: "SSH-2.0-Cisco-1.25",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "Management0/0", AdminUp: true, Description: "Management"},
			{Index: 2, Name: "GigabitEthernet0/0", IPAddress: "unassigned", AdminUp: true, Description: "outside"},
			{Index: 3, Name: "GigabitEthernet0/1", IPAddress: "unassigned", AdminUp: true, Description: "inside"},
		},
	},
	"asav": {
		Name:             "asav",
		OSFamily:         OSFamilyASA,
		Model:            "ASAv",
		ChassisDescr:     "Adaptive Security Appliance Virtual",
		PlatformFamily:   "ASAv",
		DefaultVersion:   "9.20(2)10",
		DefaultImage:     "asav9-20-2-10.qcow2",
		CPU:              "Virtual CPU 2400 MHz",
		SerialPrefix:     "9AV",
		SysObjectID:      ".1.3.6.1.4.1.9.1.1902",
		SysServices:      72,
		SSHServerVersion: "SSH-2.0-Cisco-1.25",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "Management0/0", AdminUp: true, Description: "Management"},
			{Index: 2, Name: "GigabitEthernet0/0", IPAddress: "unassigned", AdminUp: true, Description: "outside"},
			{Index: 3, Name: "GigabitEthernet0/1", IPAddress: "unassigned", AdminUp: true, Description: "inside"},
		},
	},

	// -------------------------------------------------------------------------
	// Cisco IOS XR (SSH-2.0-Cisco-2.0 -> cisco_ios_xr_version.nasl #71430)
	// -------------------------------------------------------------------------
	"asr9006": {
		Name:             "asr9006",
		OSFamily:         OSFamilyIOSXR,
		Model:            "ASR-9006",
		ChassisDescr:     "ASR-9006 4 Line Card Slot Chassis with V2 AC PEM",
		PlatformFamily:   "ASR9K Series",
		DefaultVersion:   "7.9.2",
		DefaultImage:     "asr9k-os-mbi-7.9.2",
		CPU:              "Intel 686 F6M14S4",
		SerialPrefix:     "FOX",
		SysObjectID:      ".1.3.6.1.4.1.9.1.1018",
		SysServices:      78,
		SSHServerVersion: "SSH-2.0-Cisco-2.0",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "MgmtEth0/RP0/CPU0/0", AdminUp: true, Description: "OOB-Mgmt"},
			{Index: 2, Name: "GigabitEthernet0/0/0/0", IPAddress: "unassigned", AdminUp: true, Description: "PE-Core-1"},
			{Index: 3, Name: "TenGigE0/0/0/1", IPAddress: "unassigned", AdminUp: true, Description: "Transit-ISP"},
		},
	},
	"ncs5501": {
		Name:             "ncs5501",
		OSFamily:         OSFamilyIOSXR,
		Model:            "NCS-5501",
		ChassisDescr:     "Cisco NCS 5501 Fixed 1RU Chassis",
		PlatformFamily:   "NCS-5500",
		DefaultVersion:   "7.10.2",
		DefaultImage:     "ncs5500-mini-x-7.10.2",
		CPU:              "Intel Xeon",
		SerialPrefix:     "FOC",
		SysObjectID:      ".1.3.6.1.4.1.9.1.2279",
		SysServices:      78,
		SSHServerVersion: "SSH-2.0-Cisco-2.0",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "MgmtEth0/RP0/CPU0/0", AdminUp: true, Description: "OOB-Mgmt"},
			{Index: 2, Name: "TenGigE0/0/0/0", IPAddress: "unassigned", AdminUp: true, Description: "Backbone-1"},
		},
	},

	// -------------------------------------------------------------------------
	// Cisco Firepower Threat Defense (FTD -> cisco_enumerate_firepower.nasl #128052)
	// -------------------------------------------------------------------------
	"fpr2130": {
		Name:             "fpr2130",
		OSFamily:         OSFamilyFTD,
		Model:            "Cisco Firepower 2130 Threat Defense",
		ChassisDescr:     "Cisco Firepower 2130 Security Appliance",
		PlatformFamily:   "Firepower 2100",
		DefaultVersion:   "7.4.1",
		DefaultBuild:     "172",
		DefaultImage:     "Cisco_FTD_SSP_FP2K_Upgrade-7.4.1-172.sh.REL.tar",
		CPU:              "Intel(R) Xeon(R) CPU D-1548",
		SerialPrefix:     "JMX",
		SysObjectID:      ".1.3.6.1.4.1.9.1.2406",
		SysServices:      72,
		SSHServerVersion: "SSH-2.0-OpenSSH_8.4",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "Management0", AdminUp: true, Description: "FTD-Management"},
			{Index: 2, Name: "Ethernet1/1", IPAddress: "unassigned", AdminUp: true, Description: "outside"},
			{Index: 3, Name: "Ethernet1/2", IPAddress: "unassigned", AdminUp: true, Description: "inside"},
		},
	},
	"ftdv": {
		Name:             "ftdv",
		OSFamily:         OSFamilyFTD,
		Model:            "Cisco Firepower Threat Defense for VMware",
		ChassisDescr:     "Cisco Secure Firewall Threat Defense Virtual",
		PlatformFamily:   "FTDv",
		DefaultVersion:   "7.2.5",
		DefaultBuild:     "208",
		DefaultImage:     "Cisco_FTD_Upgrade-7.2.5-208.sh.REL.tar",
		CPU:              "Virtual x86_64",
		SerialPrefix:     "9FT",
		SysObjectID:      ".1.3.6.1.4.1.9.1.2406",
		SysServices:      72,
		SSHServerVersion: "SSH-2.0-OpenSSH_8.4",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "Management0", AdminUp: true, Description: "FTDv-Management"},
			{Index: 2, Name: "GigabitEthernet0/0", IPAddress: "unassigned", AdminUp: true, Description: "outside"},
		},
	},

	// -------------------------------------------------------------------------
	// Cisco SD-WAN / Viptela (userauth banner "viptela" -> cisco_vedge_detect.nasl #141084)
	// -------------------------------------------------------------------------
	"vedge-2000": {
		Name:              "vedge-2000",
		OSFamily:          OSFamilyViptela,
		Model:             "vedge-2000",
		ChassisDescr:      "Cisco vEdge 2000 SD-WAN Router",
		PlatformFamily:    "vedge",
		ViptelaType:       "vedge",
		DefaultVersion:    "20.9.4",
		DefaultBuild:      "511",
		CPU:               "MIPS64",
		SerialPrefix:      "11K",
		SysObjectID:       ".1.3.6.1.4.1.41916.3.2",
		SysServices:       78,
		SSHServerVersion:  "SSH-2.0-OpenSSH_8.4",
		SSHUserAuthBanner: "viptela %s\n",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "eth0", AdminUp: true, Description: "VPN-512-Mgmt"},
			{Index: 2, Name: "ge0/0", IPAddress: "unassigned", AdminUp: true, Description: "VPN-0-WAN"},
		},
	},
	"vmanage": {
		Name:              "vmanage",
		OSFamily:          OSFamilyViptela,
		Model:             "vmanage",
		ChassisDescr:      "Cisco SD-WAN vManage Controller",
		PlatformFamily:    "vmanage",
		ViptelaType:       "vmanage",
		DefaultVersion:    "20.12.2",
		DefaultBuild:      "412",
		CPU:               "x86_64",
		SerialPrefix:      "VMN",
		SysObjectID:       ".1.3.6.1.4.1.41916.3.2",
		SysServices:       72,
		SSHServerVersion:  "SSH-2.0-OpenSSH_8.4",
		SSHUserAuthBanner: "viptela %s\n",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "eth0", AdminUp: true, Description: "VPN-512-Mgmt"},
			{Index: 2, Name: "eth1", IPAddress: "unassigned", AdminUp: true, Description: "VPN-0-Control"},
		},
	},

	// -------------------------------------------------------------------------
	// Cisco Identity Services Engine (ADE-OS + WebUI -> cisco_ise_detect.nasl #97471)
	// -------------------------------------------------------------------------
	"ise-3655": {
		Name:             "ise-3655",
		OSFamily:         OSFamilyISE,
		Model:            "SNS-3655-K9",
		ChassisDescr:     "Cisco Secure Network Server 3655 (ISE)",
		PlatformFamily:   "ISE",
		DefaultVersion:   "3.2.0.542",
		DefaultBuild:     "3.2.0.214",
		CPU:              "x86_64",
		SerialPrefix:     "FCH",
		SysObjectID:      ".1.3.6.1.4.1.9.1.1753",
		SysServices:      72,
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultPatches:   []string{"4"},
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "GigabitEthernet 0", AdminUp: true, Description: "ISE-Admin-Node"},
		},
	},

	// -------------------------------------------------------------------------
	// Cisco AsyncOS (ESA / WSA / SMA -> cisco_{esa,wsa,sma}_version.nasl)
	// -------------------------------------------------------------------------
	"esa-c390v": {
		Name:             "esa-c390v",
		OSFamily:         OSFamilyAsyncOS,
		Model:            "C390V",
		ChassisDescr:     "Cisco Email Security Virtual Appliance",
		PlatformFamily:   "AsyncOS",
		AsyncOSProduct:   "Cisco Email Security Virtual Appliance",
		DefaultVersion:   "15.0.0-104",
		CPU:              "x86_64",
		SerialPrefix:     "421",
		SysObjectID:      ".1.3.6.1.4.1.15497.1.1.1",
		SysServices:      72,
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "Management", AdminUp: true, Description: "ESA-Management"},
			{Index: 2, Name: "Data1", IPAddress: "unassigned", AdminUp: true, Description: "SMTP-Relay"},
		},
	},
	"wsa-s390v": {
		Name:             "wsa-s390v",
		OSFamily:         OSFamilyAsyncOS,
		Model:            "S390V",
		ChassisDescr:     "Cisco Web Security Virtual Appliance",
		PlatformFamily:   "AsyncOS",
		AsyncOSProduct:   "Cisco Web Security Virtual Appliance",
		DefaultVersion:   "15.0.1-035",
		CPU:              "x86_64",
		SerialPrefix:     "422",
		SysObjectID:      ".1.3.6.1.4.1.15497.1.1.1",
		SysServices:      72,
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "Management", AdminUp: true, Description: "WSA-Management"},
			{Index: 2, Name: "P1", IPAddress: "unassigned", AdminUp: true, Description: "Proxy-Data"},
		},
	},
	"sma-m390v": {
		Name:             "sma-m390v",
		OSFamily:         OSFamilyAsyncOS,
		Model:            "M390V",
		ChassisDescr:     "Cisco Content Security Virtual Management Appliance",
		PlatformFamily:   "AsyncOS",
		AsyncOSProduct:   "Cisco Content Security Virtual Management Appliance",
		DefaultVersion:   "15.0.0-211",
		CPU:              "x86_64",
		SerialPrefix:     "423",
		SysObjectID:      ".1.3.6.1.4.1.15497.1.1.1",
		SysServices:      72,
		SSHServerVersion: "SSH-2.0-OpenSSH_8.0",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "Management", AdminUp: true, Description: "SMA-Management"},
		},
	},

	// -------------------------------------------------------------------------
	// Cisco Wireless LAN Controller (AireOS -> cisco_wlc_version.nasl #70122)
	// -------------------------------------------------------------------------
	"air-ct5520": {
		Name:             "air-ct5520",
		OSFamily:         OSFamilyWLC,
		Model:            "AIR-CT5520-K9",
		ChassisDescr:     "Cisco 5520 Wireless LAN Controller",
		PlatformFamily:   "Cisco Wireless Controller",
		DefaultVersion:   "8.10.190.0",
		DefaultBuild:     "8.10.190.0",
		CPU:              "Intel(R) Xeon(R)",
		SerialPrefix:     "FCH",
		SysObjectID:      ".1.3.6.1.4.1.9.1.2170",
		SysServices:      72,
		SSHServerVersion: "SSH-2.0-CISCO_WLC",
		DefaultInterfaces: []Interface{
			{Index: 1, Name: "management", AdminUp: true, Description: "WLC-Management"},
			{Index: 2, Name: "service-port", IPAddress: "unassigned", AdminUp: true, Description: "OOB-Service"},
		},
	},
}

// ProfileNames returns all built-in Cisco profile keys sorted alphabetically.
func ProfileNames() []string {
	out := make([]string, 0, len(builtinProfiles))
	for k := range builtinProfiles {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// LookupProfile resolves a profile by exact or normalized name (case-insensitive, '_' -> '-').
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
	// Match by Model name as well (e.g., "C9300-24P", "ASA5525", "N9K-C93180YC-FX").
	for _, p := range builtinProfiles {
		if strings.EqualFold(p.Model, name) {
			return p, true
		}
	}
	return DeviceProfile{}, false
}

// NormalizeOSFamily maps user-facing OS family aliases to a canonical OSFamily constant.
func NormalizeOSFamily(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "-", "_")
	switch s {
	case "ios", "cisco_ios":
		return OSFamilyIOS
	case "ios_xe", "iosxe", "cisco_ios_xe":
		return OSFamilyIOSXE
	case "nxos", "nx_os", "cisco_nxos", "nexus":
		return OSFamilyNXOS
	case "asa", "cisco_asa":
		return OSFamilyASA
	case "ios_xr", "iosxr", "cisco_ios_xr":
		return OSFamilyIOSXR
	case "ftd", "firepower", "cisco_ftd", "cisco_firepower":
		return OSFamilyFTD
	case "viptela", "sdwan", "sd_wan", "vedge", "vmanage":
		return OSFamilyViptela
	case "ise", "adeos", "ade_os", "cisco_ise":
		return OSFamilyISE
	case "asyncos", "esa", "wsa", "sma", "ironport":
		return OSFamilyAsyncOS
	case "wlc", "aireos", "cisco_wlc":
		return OSFamilyWLC
	default:
		return ""
	}
}

// DefaultProfileForFamily returns the canonical default DeviceProfile for an OS family.
func DefaultProfileForFamily(family string) DeviceProfile {
	switch NormalizeOSFamily(family) {
	case OSFamilyIOSXE:
		return builtinProfiles["c9300-24p"]
	case OSFamilyNXOS:
		return builtinProfiles["n9k-c93180yc-fx"]
	case OSFamilyASA:
		return builtinProfiles["asa5525"]
	case OSFamilyIOSXR:
		return builtinProfiles["asr9006"]
	case OSFamilyFTD:
		return builtinProfiles["fpr2130"]
	case OSFamilyViptela:
		return builtinProfiles["vedge-2000"]
	case OSFamilyISE:
		return builtinProfiles["ise-3655"]
	case OSFamilyAsyncOS:
		return builtinProfiles["esa-c390v"]
	case OSFamilyWLC:
		return builtinProfiles["air-ct5520"]
	default:
		return builtinProfiles[DefaultProfileName]
	}
}

// InferProfile selects the best built-in DeviceProfile from optional profile, os_family, and model fields.
func InferProfile(profileName, osFamily, model string) DeviceProfile {
	if p, ok := LookupProfile(profileName); ok {
		return p
	}
	if p, ok := LookupProfile(model); ok {
		return p
	}
	if fam := NormalizeOSFamily(osFamily); fam != "" {
		// Allow asyncos sub-product selection via model or profileName (wsa/sma).
		if fam == OSFamilyAsyncOS {
			low := strings.ToLower(profileName + " " + model)
			if strings.Contains(low, "wsa") || strings.Contains(low, "s390") || strings.Contains(low, "web") {
				return builtinProfiles["wsa-s390v"]
			}
			if strings.Contains(low, "sma") || strings.Contains(low, "m390") || strings.Contains(low, "management") {
				return builtinProfiles["sma-m390v"]
			}
		}
		return DefaultProfileForFamily(fam)
	}
	low := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.Contains(low, "c9300") || strings.Contains(low, "c9200") || strings.Contains(low, "c9500") ||
		strings.Contains(low, "isr4") || strings.Contains(low, "csr1000") || strings.Contains(low, "c8300") || strings.Contains(low, "c8200"):
		if strings.Contains(low, "isr4") {
			return builtinProfiles["isr4331"]
		}
		if strings.Contains(low, "csr1000") {
			return builtinProfiles["csr1000v"]
		}
		if strings.Contains(low, "c8300") || strings.Contains(low, "c8200") {
			return builtinProfiles["c8300-1n1s-4t2x"]
		}
		return builtinProfiles["c9300-24p"]
	case strings.Contains(low, "n9k") || strings.Contains(low, "nexus 9") || strings.Contains(low, "nexus9") ||
		strings.Contains(low, "n7k") || strings.Contains(low, "nexus 7") || strings.Contains(low, "nexus7") || strings.Contains(low, "nexus"):
		if strings.Contains(low, "n7k") || strings.Contains(low, "7000") || strings.Contains(low, "7010") {
			return builtinProfiles["n7k-c7010"]
		}
		return builtinProfiles["n9k-c93180yc-fx"]
	case strings.Contains(low, "asav"):
		return builtinProfiles["asav"]
	case strings.Contains(low, "asa"):
		return builtinProfiles["asa5525"]
	case strings.Contains(low, "ncs"):
		return builtinProfiles["ncs5501"]
	case strings.Contains(low, "asr-9") || strings.Contains(low, "asr9"):
		return builtinProfiles["asr9006"]
	case strings.Contains(low, "ftdv"):
		return builtinProfiles["ftdv"]
	case strings.Contains(low, "fpr") || strings.Contains(low, "firepower") || strings.Contains(low, "ftd"):
		return builtinProfiles["fpr2130"]
	case strings.Contains(low, "vmanage"):
		return builtinProfiles["vmanage"]
	case strings.Contains(low, "vedge") || strings.Contains(low, "vsmart") || strings.Contains(low, "viptela"):
		return builtinProfiles["vedge-2000"]
	case strings.Contains(low, "sns-") || strings.Contains(low, "ise"):
		return builtinProfiles["ise-3655"]
	case strings.Contains(low, "s390") || strings.Contains(low, "wsa"):
		return builtinProfiles["wsa-s390v"]
	case strings.Contains(low, "m390") || strings.Contains(low, "sma"):
		return builtinProfiles["sma-m390v"]
	case strings.Contains(low, "c390") || strings.Contains(low, "esa"):
		return builtinProfiles["esa-c390v"]
	case strings.Contains(low, "air-ct") || strings.Contains(low, "wlc"):
		return builtinProfiles["air-ct5520"]
	case strings.Contains(low, "2960"):
		return builtinProfiles["ws-c2960x-48fpd-l"]
	case strings.Contains(low, "2921") || strings.Contains(low, "2911") || strings.Contains(low, "1941"):
		return builtinProfiles["c2921"]
	default:
		return builtinProfiles[DefaultProfileName]
	}
}

package windows

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// CurrentSchemaVersion is the active Windows twin scenario configuration schema version.
const CurrentSchemaVersion = "v1"

// ValidateSchemaVersion ensures a scenario config declares a supported schema version.
// An empty version defaults to CurrentSchemaVersion for backward compatibility.
func ValidateSchemaVersion(v string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(v))
	if norm == "" || norm == "1" || norm == "v1" {
		return CurrentSchemaVersion, nil
	}
	return "", fmt.Errorf("unsupported windows twin schema_version %q (supported: %q)", v, CurrentSchemaVersion)
}

// HardwareProfile models SMBIOS/DMI, BIOS, CPU, memory, and virtualization characteristics
// exposed consistently across WMI (Win32_BIOS, Win32_ComputerSystem, Win32_ComputerSystemProduct,
// Win32_BaseBoard, Win32_SystemEnclosure, Win32_Processor, Win32_PhysicalMemory),
// Registry (HARDWARE\DESCRIPTION\System, SecureBoot\State), and systeminfo.
type HardwareProfile struct {
	Preset         string `json:"preset,omitempty" yaml:"preset,omitempty"` // bare_metal | vmware | qemu | aws_ec2 | azure | hyperv
	CPUs           int    `json:"cpus,omitempty" yaml:"cpus,omitempty"`     // logical processors
	Cores          int    `json:"cores,omitempty" yaml:"cores,omitempty"`
	Sockets        int    `json:"sockets,omitempty" yaml:"sockets,omitempty"`
	CPUModel       string `json:"cpu_model,omitempty" yaml:"cpu_model,omitempty"`
	MemoryMB       uint64 `json:"memory_mb,omitempty" yaml:"memory_mb,omitempty"`
	Manufacturer   string `json:"manufacturer,omitempty" yaml:"manufacturer,omitempty"`
	Model          string `json:"model,omitempty" yaml:"model,omitempty"`
	SerialNumber   string `json:"serial_number,omitempty" yaml:"serial_number,omitempty"`
	UUID           string `json:"uuid,omitempty" yaml:"uuid,omitempty"`
	BIOSVendor     string `json:"bios_vendor,omitempty" yaml:"bios_vendor,omitempty"`
	BIOSVersion    string `json:"bios_version,omitempty" yaml:"bios_version,omitempty"`
	BIOSDate       string `json:"bios_date,omitempty" yaml:"bios_date,omitempty"` // MM/DD/YYYY (also formatted to WMI CIM datetime)
	BoardVendor    string `json:"board_vendor,omitempty" yaml:"board_vendor,omitempty"`
	BoardProduct   string `json:"board_product,omitempty" yaml:"board_product,omitempty"`
	ChassisCode    uint16 `json:"chassis_code,omitempty" yaml:"chassis_code,omitempty"` // 3=Desktop, 1=Other, 23=Rack Mount Chassis
	AssetTag       string `json:"asset_tag,omitempty" yaml:"asset_tag,omitempty"`
	Virtualized    *bool  `json:"virtualized,omitempty" yaml:"virtualized,omitempty"`
	UEFI           *bool  `json:"uefi,omitempty" yaml:"uefi,omitempty"`
	SecureBoot     *bool  `json:"secure_boot,omitempty" yaml:"secure_boot,omitempty"`
}

// ClockConfig controls timezone, uptime, and optional clock offset/fixed timestamp.
type ClockConfig struct {
	Timezone   string `json:"timezone,omitempty" yaml:"timezone,omitempty"`       // e.g. "UTC", "America/Chicago"
	Uptime     string `json:"uptime,omitempty" yaml:"uptime,omitempty"`           // e.g. "14d6h" or "3h30m"
	FixedTime  string `json:"fixed_time,omitempty" yaml:"fixed_time,omitempty"`   // RFC3339 fixed clock timestamp
	TimeOffset string `json:"time_offset,omitempty" yaml:"time_offset,omitempty"` // Duration offset e.g. "-2h"
}

// NetworkInterface models a Windows network adapter exposed across WMI
// (Win32_NetworkAdapterConfiguration, Win32_NetworkAdapter), Registry
// (Control\Class\{4d36e972-...}, Tcpip\Parameters\Interfaces), and ipconfig.
type NetworkInterface struct {
	Name          string   `json:"name,omitempty" yaml:"name,omitempty"`                     // e.g. "Ethernet0"
	Description   string   `json:"description,omitempty" yaml:"description,omitempty"`       // e.g. "Intel(R) PRO/1000 MT Network Connection"
	DriverVersion string   `json:"driver_version,omitempty" yaml:"driver_version,omitempty"` // e.g. "12.19.1.37"
	Manufacturer  string   `json:"manufacturer,omitempty" yaml:"manufacturer,omitempty"`     // e.g. "Intel Corporation"
	GUID          string   `json:"guid,omitempty" yaml:"guid,omitempty"`                     // e.g. "{A1B2C3D4-...}"
	Addresses     []string `json:"addresses,omitempty" yaml:"addresses,omitempty"`           // CIDR notation IPv4/IPv6
	MAC           string   `json:"mac,omitempty" yaml:"mac,omitempty"`
	MTU           uint32   `json:"mtu,omitempty" yaml:"mtu,omitempty"`
	Physical      *bool    `json:"physical,omitempty" yaml:"physical,omitempty"`
	Enabled       *bool    `json:"enabled,omitempty" yaml:"enabled,omitempty"`
}

// DNSConfig controls Windows DNS resolver settings in Registry (Tcpip\Parameters) and ipconfig.
type DNSConfig struct {
	Nameservers []string `json:"nameservers,omitempty" yaml:"nameservers,omitempty"`
	Search      []string `json:"search,omitempty" yaml:"search,omitempty"`
}

// NetworkConfig models Windows NICs and DNS settings.
type NetworkConfig struct {
	Interfaces []NetworkInterface `json:"interfaces,omitempty" yaml:"interfaces,omitempty"`
	DNS        DNSConfig          `json:"dns,omitempty" yaml:"dns,omitempty"`
}

// VolumeConfig models a logical drive exposed by Win32_LogicalDisk and HKLM\SYSTEM\MountedDevices.
type VolumeConfig struct {
	DriveLetter string `json:"drive_letter" yaml:"drive_letter"`             // e.g. "C:" or "D:"
	Label       string `json:"label,omitempty" yaml:"label,omitempty"`       // e.g. "OS", "Data"
	FileSystem  string `json:"filesystem,omitempty" yaml:"filesystem,omitempty"` // e.g. "NTFS"
	SizeGB      uint64 `json:"size_gb,omitempty" yaml:"size_gb,omitempty"`
	FreeGB      uint64 `json:"free_gb,omitempty" yaml:"free_gb,omitempty"`
	DriveType   uint32 `json:"drive_type,omitempty" yaml:"drive_type,omitempty"` // 3=Local Fixed Disk
}

// StorageConfig models Windows storage volumes.
type StorageConfig struct {
	Volumes []VolumeConfig `json:"volumes,omitempty" yaml:"volumes,omitempty"`
}

// DefenderConfig models Microsoft Defender antivirus state in Registry, WMI, and Get-MpComputerStatus.
type DefenderConfig struct {
	Enabled             *bool  `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	RealTimeProtection  *bool  `json:"realtime_protection,omitempty" yaml:"realtime_protection,omitempty"`
	ProductName         string `json:"product_name,omitempty" yaml:"product_name,omitempty"`
	AVSignatureVersion  string `json:"av_signature_version,omitempty" yaml:"av_signature_version,omitempty"`
	EngineVersion       string `json:"engine_version,omitempty" yaml:"engine_version,omitempty"`
	ProductVersion      string `json:"product_version,omitempty" yaml:"product_version,omitempty"`
	LastUpdated         string `json:"last_updated,omitempty" yaml:"last_updated,omitempty"` // RFC3339
}

// FirewallConfig models Windows / third-party firewall state in WMI SecurityCenter.
type FirewallConfig struct {
	Enabled     *bool  `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	ProductName string `json:"product_name,omitempty" yaml:"product_name,omitempty"`
}

// StartupItem models an entry under HKLM\SOFTWARE[\Wow6432Node]\Microsoft\Windows\CurrentVersion\Run.
type StartupItem struct {
	Name    string `json:"name" yaml:"name"`
	Command string `json:"command" yaml:"command"`
	Wow64   bool   `json:"wow64,omitempty" yaml:"wow64,omitempty"`
}

// PortEntry models an extra listening socket reported by netstat -ano (e.g. wmi_netstat.nasl).
type PortEntry struct {
	Proto string `json:"proto,omitempty" yaml:"proto,omitempty"` // TCP | UDP
	Addr  string `json:"addr,omitempty" yaml:"addr,omitempty"`   // 0.0.0.0 | 127.0.0.1 | host IP
	Port  uint16 `json:"port" yaml:"port"`
	PID   uint32 `json:"pid,omitempty" yaml:"pid,omitempty"`
}

// SecurityConfig models Windows security posture settings checked by Nessus plugins.
type SecurityConfig struct {
	UAC                 *bool          `json:"uac,omitempty" yaml:"uac,omitempty"`
	LMCompatibility     *uint32        `json:"lm_compatibility,omitempty" yaml:"lm_compatibility,omitempty"` // 0-5
	RebootRequired      bool           `json:"reboot_required,omitempty" yaml:"reboot_required,omitempty"`
	PendingFileRenames  []string       `json:"pending_file_renames,omitempty" yaml:"pending_file_renames,omitempty"`
	DotNetVersion       string         `json:"dotnet_version,omitempty" yaml:"dotnet_version,omitempty"` // e.g. "4.8.04084"
	DotNetRelease       uint32         `json:"dotnet_release,omitempty" yaml:"dotnet_release,omitempty"` // e.g. 528040
	Defender            DefenderConfig `json:"defender,omitempty" yaml:"defender,omitempty"`
	Firewall            FirewallConfig `json:"firewall,omitempty" yaml:"firewall,omitempty"`
	StartupItems        []StartupItem  `json:"startup_items,omitempty" yaml:"startup_items,omitempty"`
}

func boolPtr(v bool) *bool { return &v }

// BuiltinHardwareProfile returns a coherent SMBIOS/BIOS/virtualization hardware preset
// ("bare_metal", "vmware", "qemu", "aws_ec2", "azure", "hyperv").
func BuiltinHardwareProfile(name, seedKey string) HardwareProfile {
	sum := sha256.Sum256([]byte("simverse-windows-dmi:" + seedKey))
	uuid := strings.ToUpper(fmt.Sprintf("%08x-%04x-4%03x-%04x-%012x",
		sum[0:4],
		sum[4:6],
		uint16(sum[6]&0x0f)<<8|uint16(sum[7]),
		(uint16(sum[8]&0x3f)|0x80)<<8|uint16(sum[9]),
		sum[10:16],
	))
	serial := fmt.Sprintf("SV%02X%02X%02X%02X", sum[16], sum[17], sum[18], sum[19])

	switch strings.ToLower(strings.TrimSpace(name)) {
	case "vmware", "esxi", "vsphere":
		return HardwareProfile{
			Preset:       "vmware",
			CPUs:         4,
			Cores:        4,
			Sockets:      1,
			CPUModel:     "Intel(R) Xeon(R) Gold 6248 CPU @ 2.50GHz",
			MemoryMB:     16384,
			Manufacturer: "VMware, Inc.",
			Model:        "VMware Virtual Platform",
			SerialNumber: "VMware-" + serial,
			UUID:         uuid,
			BIOSVendor:   "Phoenix Technologies LTD",
			BIOSVersion:  "6.00",
			BIOSDate:     "11/12/2020",
			BoardVendor:  "Intel Corporation",
			BoardProduct: "440BX Desktop Reference Platform",
			ChassisCode:  1, // Other
			AssetTag:     "No Asset Tag",
			Virtualized:  boolPtr(true),
			UEFI:         boolPtr(true),
			SecureBoot:   boolPtr(true),
		}
	case "qemu", "kvm", "libvirt":
		return HardwareProfile{
			Preset:       "qemu",
			CPUs:         4,
			Cores:        4,
			Sockets:      1,
			CPUModel:     "QEMU Virtual CPU version 2.5+",
			MemoryMB:     8192,
			Manufacturer: "QEMU",
			Model:        "Standard PC (Q35 + ICH9, 2009)",
			SerialNumber: "QEMU-" + serial,
			UUID:         uuid,
			BIOSVendor:   "EFI Development Kit II / OVMF",
			BIOSVersion:  "edk2-20240214",
			BIOSDate:     "02/14/2024",
			BoardVendor:  "QEMU",
			BoardProduct: "Standard PC (Q35 + ICH9, 2009)",
			ChassisCode:  1,
			AssetTag:     "Not Specified",
			Virtualized:  boolPtr(true),
			UEFI:         boolPtr(true),
			SecureBoot:   boolPtr(false),
		}
	case "aws_ec2", "ec2", "aws":
		ec2UUID := "EC2" + uuid[3:]
		return HardwareProfile{
			Preset:       "aws_ec2",
			CPUs:         4,
			Cores:        2,
			Sockets:      1,
			CPUModel:     "Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz",
			MemoryMB:     16384,
			Manufacturer: "Amazon EC2",
			Model:        "t3.xlarge",
			SerialNumber: "ec2-" + strings.ToLower(serial),
			UUID:         ec2UUID,
			BIOSVendor:   "Amazon EC2",
			BIOSVersion:  "1.0",
			BIOSDate:     "10/16/2017",
			BoardVendor:  "Amazon EC2",
			BoardProduct: "t3.xlarge",
			ChassisCode:  1,
			AssetTag:     "i-0" + strings.ToLower(fmt.Sprintf("%016x", sum[0:8])),
			Virtualized:  boolPtr(true),
			UEFI:         boolPtr(true),
			SecureBoot:   boolPtr(false),
		}
	case "azure", "hyperv", "hyper-v":
		return HardwareProfile{
			Preset:       "azure",
			CPUs:         4,
			Cores:        4,
			Sockets:      1,
			CPUModel:     "Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz",
			MemoryMB:     16384,
			Manufacturer: "Microsoft Corporation",
			Model:        "Virtual Machine",
			SerialNumber: serial,
			UUID:         uuid,
			BIOSVendor:   "Microsoft Corporation",
			BIOSVersion:  "Hyper-V UEFI Release v4.1",
			BIOSDate:     "04/06/2022",
			BoardVendor:  "Microsoft Corporation",
			BoardProduct: "Virtual Machine",
			ChassisCode:  3, // Desktop
			AssetTag:     "7783-7084-3265-9085-8269-3286-77",
			Virtualized:  boolPtr(true),
			UEFI:         boolPtr(true),
			SecureBoot:   boolPtr(true),
		}
	default: // bare_metal
		return HardwareProfile{
			Preset:       "bare_metal",
			CPUs:         4,
			Cores:        4,
			Sockets:      1,
			CPUModel:     "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz",
			MemoryMB:     16384,
			Manufacturer: "Dell Inc.",
			Model:        "OptiPlex 7090",
			SerialNumber: serial,
			UUID:         uuid,
			BIOSVendor:   "Dell Inc.",
			BIOSVersion:  "1.22.0",
			BIOSDate:     "03/15/2024",
			BoardVendor:  "Dell Inc.",
			BoardProduct: "0P65M1",
			ChassisCode:  3, // Desktop
			AssetTag:     "ASSET-" + serial,
			Virtualized:  boolPtr(false),
			UEFI:         boolPtr(true),
			SecureBoot:   boolPtr(true),
		}
	}
}

func deterministicWinMAC(seedKey string) string {
	sum := sha256.Sum256([]byte("simverse-windows-mac:" + seedKey))
	return fmt.Sprintf("00:50:56:%02X:%02X:%02X", sum[0], sum[1], sum[2])
}

func deterministicWinGUID(seedKey string) string {
	sum := sha256.Sum256([]byte("simverse-windows-guid:" + seedKey))
	return strings.ToUpper(fmt.Sprintf("{%08x-%04x-4%03x-%04x-%012x}",
		sum[0:4],
		sum[4:6],
		uint16(sum[6]&0x0f)<<8|uint16(sum[7]),
		(uint16(sum[8]&0x3f)|0x80)<<8|uint16(sum[9]),
		sum[10:16],
	))
}

func deterministicMachineSID(seedKey string) string {
	sum := sha256.Sum256([]byte("simverse-windows-sid:" + seedKey))
	a := uint32(sum[0])<<24 | uint32(sum[1])<<16 | uint32(sum[2])<<8 | uint32(sum[3])
	b := uint32(sum[4])<<24 | uint32(sum[5])<<16 | uint32(sum[6])<<8 | uint32(sum[7])
	c := uint32(sum[8])<<24 | uint32(sum[9])<<16 | uint32(sum[10])<<8 | uint32(sum[11])
	if a < 1000000000 {
		a += 1000000000
	}
	if b < 1000000000 {
		b += 1000000000
	}
	if c < 100000000 {
		c += 100000000
	}
	return fmt.Sprintf("S-1-5-21-%d-%d-%d", a, b, c)
}

// parseFlexibleDuration parses Go durations plus day suffixes such as "14d6h" or "3d".
func parseFlexibleDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	neg := false
	if strings.HasPrefix(s, "-") {
		neg = true
		s = s[1:]
	} else if strings.HasPrefix(s, "+") {
		s = s[1:]
	}
	var total time.Duration
	if idx := strings.IndexByte(s, 'd'); idx > 0 {
		days, err := strconv.Atoi(s[:idx])
		if err != nil {
			return 0, fmt.Errorf("invalid days in duration %q: %w", s, err)
		}
		total += time.Duration(days) * 24 * time.Hour
		s = s[idx+1:]
	}
	if s != "" {
		d, err := time.ParseDuration(s)
		if err != nil {
			return 0, err
		}
		total += d
	}
	if neg {
		total = -total
	}
	return total, nil
}

// biosDateToWMI converts "MM/DD/YYYY" to WMI CIM_DATETIME "YYYYMMDD000000.000000+000".
func biosDateToWMI(mmddyyyy string) string {
	s := strings.TrimSpace(mmddyyyy)
	if len(s) >= 21 && strings.Contains(s, ".") {
		return s
	}
	if t, err := time.Parse("01/02/2006", s); err == nil {
		return t.UTC().Format("20060102") + "000000.000000+000"
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.UTC().Format("20060102") + "000000.000000+000"
	}
	return "20240315000000.000000+000"
}

// parseWinCIDR parses "10.10.0.10/16" or "10.10.0.10" into (ip, subnetMaskOrPrefix, isV6, ok).
func parseWinCIDR(raw string) (ip string, mask string, isV6 bool, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", false, false
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		addr := p.Addr()
		if addr.Is6() {
			return addr.String(), strconv.Itoa(p.Bits()), true, true
		}
		bits := p.Bits()
		var m uint32
		if bits > 0 {
			m = ^uint32(0) << (32 - bits)
		}
		maskStr := fmt.Sprintf("%d.%d.%d.%d", byte(m>>24), byte(m>>16), byte(m>>8), byte(m))
		return addr.String(), maskStr, false, true
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		if addr.Is6() {
			return addr.String(), "64", true, true
		}
		return addr.String(), "255.255.0.0", false, true
	}
	return "", "", false, false
}

// parseInstallDateToFiletime converts "MM/DD/YYYY" or "YYYY-MM-DD" to Windows FILETIME (high, low).
func parseInstallDateToFiletime(dateStr string) (high uint32, low uint32) {
	t := time.Date(2024, 1, 15, 12, 0, 0, 0, time.UTC)
	s := strings.TrimSpace(dateStr)
	for _, layout := range []string{"01/02/2006", "1/2/2006", "2006-01-02", "2006/01/02", time.RFC3339} {
		if parsed, err := time.Parse(layout, s); err == nil {
			t = parsed.UTC()
			break
		}
	}
	ft := uint64(t.Unix()+11644473600) * 10000000
	return uint32(ft >> 32), uint32(ft & 0xFFFFFFFF)
}

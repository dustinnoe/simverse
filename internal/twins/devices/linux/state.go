package linux

import (
	"fmt"
	"net/netip"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
)

// OSProfile captures Linux distribution and kernel metadata exposed via
// /etc/os-release, /etc/lsb-release, /etc/debian_version, /etc/redhat-release,
// uname, SSH banners, and package manager defaults.
type OSProfile struct {
	ID            string `json:"id" yaml:"id"`
	PrettyName    string `json:"pretty_name" yaml:"pretty_name"`
	Name          string `json:"name" yaml:"name"`
	VersionID     string `json:"version_id" yaml:"version_id"`
	Version       string `json:"version" yaml:"version"`
	VersionCode   string `json:"version_codename,omitempty" yaml:"version_codename,omitempty"`
	IDLike        string `json:"id_like,omitempty" yaml:"id_like,omitempty"`
	DebianVersion string `json:"debian_version,omitempty" yaml:"debian_version,omitempty"`
	RedHatRelease string `json:"redhat_release,omitempty" yaml:"redhat_release,omitempty"`
	KernelRelease string `json:"kernel_release" yaml:"kernel_release"`
	KernelVersion string `json:"kernel_version" yaml:"kernel_version"`
	Arch          string `json:"arch" yaml:"arch"`
	PkgManager    string `json:"pkg_manager" yaml:"pkg_manager"` // dpkg | rpm
	SSHBanner     string `json:"ssh_banner" yaml:"ssh_banner"`
}

// HardwareProfile models SMBIOS/DMI, firmware, and CPU/memory characteristics exposed via
// /proc/cpuinfo, /proc/meminfo, /sys/devices/virtual/dmi/id/*, /sys/firmware/efi, and dmidecode.
type HardwareProfile struct {
	Preset         string `json:"preset,omitempty" yaml:"preset,omitempty"`
	CPUs           int    `json:"cpus,omitempty" yaml:"cpus,omitempty"`
	CPUModel       string `json:"cpu_model,omitempty" yaml:"cpu_model,omitempty"`
	MemoryKB       int    `json:"memory_kb,omitempty" yaml:"memory_kb,omitempty"`
	SwapKB         int    `json:"swap_kb,omitempty" yaml:"swap_kb,omitempty"`
	SysVendor      string `json:"sys_vendor,omitempty" yaml:"sys_vendor,omitempty"`
	ProductName    string `json:"product_name,omitempty" yaml:"product_name,omitempty"`
	ProductVersion string `json:"product_version,omitempty" yaml:"product_version,omitempty"`
	ProductSerial  string `json:"product_serial,omitempty" yaml:"product_serial,omitempty"`
	ProductUUID    string `json:"product_uuid,omitempty" yaml:"product_uuid,omitempty"`
	BIOSVendor     string `json:"bios_vendor,omitempty" yaml:"bios_vendor,omitempty"`
	BIOSVersion    string `json:"bios_version,omitempty" yaml:"bios_version,omitempty"`
	BIOSDate       string `json:"bios_date,omitempty" yaml:"bios_date,omitempty"`
	BoardVendor    string `json:"board_vendor,omitempty" yaml:"board_vendor,omitempty"`
	BoardName      string `json:"board_name,omitempty" yaml:"board_name,omitempty"`
	ChassisType    string `json:"chassis_type,omitempty" yaml:"chassis_type,omitempty"`
	ChassisCode    string `json:"chassis_code,omitempty" yaml:"chassis_code,omitempty"`
	AssetTag       string `json:"asset_tag,omitempty" yaml:"asset_tag,omitempty"`
	Virtualized    *bool  `json:"virtualized,omitempty" yaml:"virtualized,omitempty"`
	HypervisorUUID string `json:"hypervisor_uuid,omitempty" yaml:"hypervisor_uuid,omitempty"`
	UEFI           *bool  `json:"uefi,omitempty" yaml:"uefi,omitempty"`
	SecureBoot     *bool  `json:"secure_boot,omitempty" yaml:"secure_boot,omitempty"`
}

// ClockConfig controls timezone, NTP status, uptime, and optional clock offset/fixed timestamp.
type ClockConfig struct {
	Timezone   string `json:"timezone,omitempty" yaml:"timezone,omitempty"`       // IANA timezone e.g. "America/Chicago"
	TimeOffset string `json:"time_offset,omitempty" yaml:"time_offset,omitempty"` // Duration offset e.g. "-2h"
	FixedTime  string `json:"fixed_time,omitempty" yaml:"fixed_time,omitempty"`   // RFC3339 fixed clock timestamp
	NTPSynced  *bool  `json:"ntp_synced,omitempty" yaml:"ntp_synced,omitempty"`
	NTPService string `json:"ntp_service,omitempty" yaml:"ntp_service,omitempty"` // active | inactive
	Uptime     string `json:"uptime,omitempty" yaml:"uptime,omitempty"`           // e.g. "14d6h" or "3h30m"
}

// NetworkInterface models a single Linux network interface (physical, virtual, VLAN, bond, etc.).
type NetworkInterface struct {
	Name      string   `json:"name" yaml:"name"`
	Addresses []string `json:"addresses,omitempty" yaml:"addresses,omitempty"` // CIDR notation: IPv4 and/or IPv6
	MAC       string   `json:"mac,omitempty" yaml:"mac,omitempty"`
	MTU       int      `json:"mtu,omitempty" yaml:"mtu,omitempty"`
	State     string   `json:"state,omitempty" yaml:"state,omitempty"` // UP | DOWN
}

// NetworkRoute models an IPv4 or IPv6 routing table entry.
type NetworkRoute struct {
	Destination string `json:"destination" yaml:"destination"` // "default" or CIDR
	Gateway     string `json:"gateway,omitempty" yaml:"gateway,omitempty"`
	Dev         string `json:"dev" yaml:"dev"`
	Src         string `json:"src,omitempty" yaml:"src,omitempty"`
	Metric      int    `json:"metric,omitempty" yaml:"metric,omitempty"`
}

// DNSConfig controls /etc/resolv.conf synthesis.
type DNSConfig struct {
	Nameservers []string `json:"nameservers,omitempty" yaml:"nameservers,omitempty"`
	Search      []string `json:"search,omitempty" yaml:"search,omitempty"`
	Options     []string `json:"options,omitempty" yaml:"options,omitempty"`
}

// NetworkConfig models multi-NIC interfaces, routing tables, and DNS resolver settings.
type NetworkConfig struct {
	Interfaces []NetworkInterface `json:"interfaces,omitempty" yaml:"interfaces,omitempty"`
	Routes     []NetworkRoute     `json:"routes,omitempty" yaml:"routes,omitempty"`
	DNS        DNSConfig          `json:"dns,omitempty" yaml:"dns,omitempty"`
}

// PartitionConfig models a partition inside a block device for lsblk.
type PartitionConfig struct {
	Name       string `json:"name" yaml:"name"`
	Size       string `json:"size" yaml:"size"`
	Mountpoint string `json:"mountpoint,omitempty" yaml:"mountpoint,omitempty"`
}

// DiskConfig models a block device shown by lsblk.
type DiskConfig struct {
	Name       string            `json:"name" yaml:"name"`
	Size       string            `json:"size" yaml:"size"`
	Type       string            `json:"type,omitempty" yaml:"type,omitempty"`
	Partitions []PartitionConfig `json:"partitions,omitempty" yaml:"partitions,omitempty"`
}

// MountConfig models a mounted filesystem exposed by /proc/mounts, mount, df, and find -fstype.
type MountConfig struct {
	Device     string `json:"device" yaml:"device"`
	Mountpoint string `json:"mountpoint" yaml:"mountpoint"`
	FSType     string `json:"fstype" yaml:"fstype"`
	Options    string `json:"options,omitempty" yaml:"options,omitempty"`
	SizeKB     int64  `json:"size_kb,omitempty" yaml:"size_kb,omitempty"`
	UsedPct    int    `json:"used_pct,omitempty" yaml:"used_pct,omitempty"`
}

// StorageConfig models disks and mounted filesystems.
type StorageConfig struct {
	Disks  []DiskConfig  `json:"disks,omitempty" yaml:"disks,omitempty"`
	Mounts []MountConfig `json:"mounts,omitempty" yaml:"mounts,omitempty"`
}

// SecurityConfig models kernel parameters, SSHD directives, password aging defaults,
// SELinux posture, loaded kernel modules, and pending reboot packages.
type SecurityConfig struct {
	SSHD               map[string]string `json:"sshd,omitempty" yaml:"sshd,omitempty"`
	Sysctl             map[string]string `json:"sysctl,omitempty" yaml:"sysctl,omitempty"`
	LoginDefs          map[string]string `json:"login_defs,omitempty" yaml:"login_defs,omitempty"`
	SELinux            string            `json:"selinux,omitempty" yaml:"selinux,omitempty"` // disabled | permissive | enforcing
	KernelModules      []string          `json:"kernel_modules,omitempty" yaml:"kernel_modules,omitempty"`
	RebootRequiredPkgs []string          `json:"reboot_required_pkgs,omitempty" yaml:"reboot_required_pkgs,omitempty"`
}

// GroupEntry models an explicit local Linux group in /etc/group.
type GroupEntry struct {
	Name    string   `json:"name" yaml:"name"`
	GID     int      `json:"gid" yaml:"gid"`
	Members []string `json:"members,omitempty" yaml:"members,omitempty"`
}

// BuiltinOSProfile returns a realistic Linux OS profile by identifier.
func BuiltinOSProfile(name string) OSProfile {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "ubuntu_22_04", "ubuntu2204", "ubuntu-22.04":
		return OSProfile{
			ID:            "ubuntu",
			PrettyName:    "Ubuntu 22.04.5 LTS",
			Name:          "Ubuntu",
			VersionID:     "22.04",
			Version:       "22.04.5 LTS (Jammy Jellyfish)",
			VersionCode:   "jammy",
			IDLike:        "debian",
			DebianVersion: "bookworm/sid",
			KernelRelease: "5.15.0-125-generic",
			KernelVersion: "#135-Ubuntu SMP PREEMPT_DYNAMIC Fri Oct 11 13:52:00 UTC 2024",
			Arch:          "x86_64",
			PkgManager:    "dpkg",
			SSHBanner:     "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
		}
	case "debian_12", "debian12", "debian-12", "bookworm":
		return OSProfile{
			ID:            "debian",
			PrettyName:    "Debian GNU/Linux 12 (bookworm)",
			Name:          "Debian GNU/Linux",
			VersionID:     "12",
			Version:       "12 (bookworm)",
			VersionCode:   "bookworm",
			DebianVersion: "12.8",
			KernelRelease: "6.1.0-27-amd64",
			KernelVersion: "#1 SMP PREEMPT_DYNAMIC Debian 6.1.115-1 (2024-11-01)",
			Arch:          "x86_64",
			PkgManager:    "dpkg",
			SSHBanner:     "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3",
		}
	case "rhel_9", "rhel9", "rhel-9", "rocky_9", "rocky9":
		return OSProfile{
			ID:            "rhel",
			PrettyName:    "Red Hat Enterprise Linux 9.4 (Plow)",
			Name:          "Red Hat Enterprise Linux",
			VersionID:     "9.4",
			Version:       "9.4 (Plow)",
			IDLike:        "fedora",
			RedHatRelease: "Red Hat Enterprise Linux release 9.4 (Plow)",
			KernelRelease: "5.14.0-427.42.1.el9_4.x86_64",
			KernelVersion: "#1 SMP PREEMPT_DYNAMIC Thu Oct 17 09:21:14 EDT 2024",
			Arch:          "x86_64",
			PkgManager:    "rpm",
			SSHBanner:     "SSH-2.0-OpenSSH_8.7",
		}
	default: // ubuntu_24_04
		return OSProfile{
			ID:            "ubuntu",
			PrettyName:    "Ubuntu 24.04.1 LTS",
			Name:          "Ubuntu",
			VersionID:     "24.04",
			Version:       "24.04.1 LTS (Noble Numbat)",
			VersionCode:   "noble",
			IDLike:        "debian",
			DebianVersion: "trixie/sid",
			KernelRelease: "6.8.0-49-generic",
			KernelVersion: "#49-Ubuntu SMP PREEMPT_DYNAMIC Mon Nov 4 02:06:24 UTC 2024",
			Arch:          "x86_64",
			PkgManager:    "dpkg",
			SSHBanner:     "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
		}
	}
}

// UserAccount models a local Linux account for SSH auth and /etc/passwd synthesis.
type UserAccount struct {
	Username       string   `json:"username" yaml:"username"`
	Password       string   `json:"password" yaml:"password"`
	UID            int      `json:"uid" yaml:"uid"`
	GID            int      `json:"gid" yaml:"gid"`
	Home           string   `json:"home,omitempty" yaml:"home,omitempty"`
	Shell          string   `json:"shell,omitempty" yaml:"shell,omitempty"`
	Groups         []string `json:"groups,omitempty" yaml:"groups,omitempty"`
	AuthorizedKeys []string `json:"authorized_keys,omitempty" yaml:"authorized_keys,omitempty"`
	Locked         bool     `json:"locked,omitempty" yaml:"locked,omitempty"`
}

// ServiceEntry models a systemd unit managed via systemctl.
type ServiceEntry struct {
	Name        string `json:"name" yaml:"name"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
	Active      string `json:"active" yaml:"active"`   // active | inactive | failed
	Enabled     string `json:"enabled" yaml:"enabled"` // enabled | disabled
	PID         int    `json:"pid,omitempty" yaml:"pid,omitempty"`
}

// PackageEntry models an installed dpkg or rpm package.
type PackageEntry struct {
	Name          string            `json:"name" yaml:"name"`
	Version       string            `json:"version" yaml:"version"`
	Arch          string            `json:"arch,omitempty" yaml:"arch,omitempty"`
	Description   string            `json:"description,omitempty" yaml:"description,omitempty"`
	SourcePackage string            `json:"source_package,omitempty" yaml:"source_package,omitempty"`
	Files         []string          `json:"files,omitempty" yaml:"files,omitempty"`
	CLIResponses  map[string]string `json:"cli_responses,omitempty" yaml:"cli_responses,omitempty"`
}

// ProcessEntry models a running Linux process shown by ps.
type ProcessEntry struct {
	PID     int    `json:"pid" yaml:"pid"`
	PPID    int    `json:"ppid,omitempty" yaml:"ppid,omitempty"`
	User    string `json:"user" yaml:"user"`
	Command string `json:"command" yaml:"command"`
	Exe     string `json:"exe,omitempty" yaml:"exe,omitempty"`
}

// PortEntry models a listening socket displayed by ss / netstat.
type PortEntry struct {
	Proto   string `json:"proto" yaml:"proto"` // tcp | udp
	Addr    string `json:"addr" yaml:"addr"`   // 0.0.0.0 | 127.0.0.1
	Port    int    `json:"port" yaml:"port"`
	Process string `json:"process,omitempty" yaml:"process,omitempty"`
	PID     int    `json:"pid,omitempty" yaml:"pid,omitempty"`
}

// FileEntry seeds a virtual file (with optional permissions, ownership, or symlink target) from scenarios.
type FileEntry struct {
	Path          string `json:"path" yaml:"path"`
	Content       string `json:"content,omitempty" yaml:"content,omitempty"`
	ContentBase64 string `json:"content_base64,omitempty" yaml:"content_base64,omitempty"`
	Mode          string `json:"mode,omitempty" yaml:"mode,omitempty"` // octal e.g. "0600" or "4755"
	Owner         string `json:"owner,omitempty" yaml:"owner,omitempty"`
	Group         string `json:"group,omitempty" yaml:"group,omitempty"`
	Symlink       string `json:"symlink,omitempty" yaml:"symlink,omitempty"`
}

// FileMetadata stores persisted ownership, permissions, and symlink info for a virtual file.
type FileMetadata struct {
	Mode    uint32 `json:"mode,omitempty"`
	Owner   string `json:"owner,omitempty"`
	Group   string `json:"group,omitempty"`
	Symlink string `json:"symlink,omitempty"`
}

// DeviceState holds persistent state for a Linux server/workstation twin.
type DeviceState struct {
	SchemaVersion  string                  `json:"schema_version,omitempty"`
	Hostname       string                  `json:"hostname"`
	FQDN           string                  `json:"fqdn"`
	IP             string                  `json:"ip"`
	Timezone       string                  `json:"timezone,omitempty"` // legacy alias for Clock.Timezone
	OS             OSProfile               `json:"os"`
	Hardware       HardwareProfile         `json:"hardware,omitempty"`
	Clock          ClockConfig             `json:"clock,omitempty"`
	Network        NetworkConfig           `json:"network,omitempty"`
	Storage        StorageConfig           `json:"storage,omitempty"`
	Security       SecurityConfig          `json:"security,omitempty"`
	SSHEnabled     bool                    `json:"ssh_enabled"`
	SSHBanner      string                  `json:"ssh_banner"`
	AllowPasswords bool                    `json:"allow_passwords"`
	Users          []UserAccount           `json:"users"`
	Groups         []GroupEntry            `json:"groups,omitempty"`
	Services       []ServiceEntry          `json:"services"`
	Packages       []PackageEntry          `json:"packages"`
	Processes      []ProcessEntry          `json:"processes"`
	StoppedProcs   []ProcessEntry          `json:"stopped_procs,omitempty"`
	ListeningPorts []PortEntry             `json:"listening_ports"`
	StoppedPorts   []PortEntry             `json:"stopped_ports,omitempty"`
	Files          map[string]string       `json:"files"`
	FileMeta       map[string]FileMetadata `json:"file_meta,omitempty"`
	AuthLog        []string                `json:"auth_log"`
	Env            map[string]string       `json:"env,omitempty"`
}

// NormalizePath cleans a POSIX path against an optional current working directory.
func NormalizePath(cwd, target string) string {
	t := strings.TrimSpace(target)
	if t == "" {
		if cwd == "" {
			return "/"
		}
		return path.Clean(cwd)
	}
	if strings.HasPrefix(t, "/") {
		return path.Clean(t)
	}
	if cwd == "" {
		cwd = "/"
	}
	return path.Clean(path.Join(cwd, t))
}

func (s *DeviceState) effectiveHardware() HardwareProfile {
	def := BuiltinHardwareProfile(s.Hardware.Preset, s.FQDN+"|"+s.IP)
	hw := s.Hardware
	if hw.Preset == "" {
		hw.Preset = def.Preset
	}
	if hw.CPUs <= 0 {
		hw.CPUs = def.CPUs
	}
	if hw.CPUModel == "" {
		hw.CPUModel = def.CPUModel
	}
	if hw.MemoryKB <= 0 {
		hw.MemoryKB = def.MemoryKB
	}
	if hw.SwapKB == 0 && s.Hardware.Preset == "" && s.Hardware.MemoryKB == 0 {
		hw.SwapKB = def.SwapKB
	}
	if hw.SysVendor == "" {
		hw.SysVendor = def.SysVendor
	}
	if hw.ProductName == "" {
		hw.ProductName = def.ProductName
	}
	if hw.ProductVersion == "" {
		hw.ProductVersion = def.ProductVersion
	}
	if hw.ProductSerial == "" {
		hw.ProductSerial = def.ProductSerial
	}
	if hw.ProductUUID == "" {
		hw.ProductUUID = def.ProductUUID
	}
	if hw.BIOSVendor == "" {
		hw.BIOSVendor = def.BIOSVendor
	}
	if hw.BIOSVersion == "" {
		hw.BIOSVersion = def.BIOSVersion
	}
	if hw.BIOSDate == "" {
		hw.BIOSDate = def.BIOSDate
	}
	if hw.BoardVendor == "" {
		hw.BoardVendor = def.BoardVendor
	}
	if hw.BoardName == "" {
		hw.BoardName = def.BoardName
	}
	if hw.ChassisType == "" {
		hw.ChassisType = def.ChassisType
	}
	if hw.ChassisCode == "" {
		hw.ChassisCode = def.ChassisCode
	}
	if hw.AssetTag == "" {
		hw.AssetTag = def.AssetTag
	}
	if hw.Virtualized == nil {
		hw.Virtualized = def.Virtualized
	}
	if hw.HypervisorUUID == "" {
		hw.HypervisorUUID = def.HypervisorUUID
	}
	if hw.UEFI == nil {
		hw.UEFI = def.UEFI
	}
	if hw.SecureBoot == nil {
		hw.SecureBoot = def.SecureBoot
	}
	return hw
}

func (s *DeviceState) effectiveTimezone() string {
	if tz := strings.TrimSpace(s.Clock.Timezone); tz != "" {
		return tz
	}
	if tz := strings.TrimSpace(s.Timezone); tz != "" {
		return tz
	}
	return "Etc/UTC"
}

func (s *DeviceState) effectiveLocation() *time.Location {
	tz := s.effectiveTimezone()
	if loc, err := time.LoadLocation(tz); err == nil {
		return loc
	}
	return time.UTC
}

func (s *DeviceState) currentTime() time.Time {
	now := time.Now().UTC()
	if strings.TrimSpace(s.Clock.FixedTime) != "" {
		if parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(s.Clock.FixedTime)); err == nil {
			now = parsed.UTC()
		}
	}
	if strings.TrimSpace(s.Clock.TimeOffset) != "" {
		if d, err := parseFlexibleDuration(s.Clock.TimeOffset); err == nil {
			now = now.Add(d)
		}
	}
	return now.In(s.effectiveLocation())
}

func (s *DeviceState) effectiveUptime(startedAt time.Time) time.Duration {
	if strings.TrimSpace(s.Clock.Uptime) != "" {
		if d, err := parseFlexibleDuration(s.Clock.Uptime); err == nil && d > 0 {
			return d + time.Since(startedAt)
		}
	}
	return time.Since(startedAt)
}

func (s *DeviceState) effectiveInterfaces() []NetworkInterface {
	if len(s.Network.Interfaces) == 0 {
		return []NetworkInterface{
			{
				Name:      "eth0",
				Addresses: []string{s.IP + "/16"},
				MAC:       deterministicMAC(s.FQDN + "|" + s.IP + "|eth0"),
				MTU:       1500,
				State:     "UP",
			},
		}
	}
	out := make([]NetworkInterface, 0, len(s.Network.Interfaces))
	for i, nic := range s.Network.Interfaces {
		if nic.Name == "" {
			nic.Name = fmt.Sprintf("eth%d", i)
		}
		if len(nic.Addresses) == 0 && i == 0 && s.IP != "" {
			nic.Addresses = []string{s.IP + "/16"}
		}
		if nic.MAC == "" {
			nic.MAC = deterministicMAC(s.FQDN + "|" + s.IP + "|" + nic.Name)
		}
		if nic.MTU <= 0 {
			nic.MTU = 1500
		}
		if nic.State == "" {
			nic.State = "UP"
		} else {
			nic.State = strings.ToUpper(nic.State)
		}
		out = append(out, nic)
	}
	return out
}

func (s *DeviceState) effectiveRoutes() []NetworkRoute {
	nics := s.effectiveInterfaces()
	if len(s.Network.Routes) > 0 {
		return s.Network.Routes
	}
	var routes []NetworkRoute
	addedDefault := false
	for _, nic := range nics {
		if nic.State != "UP" {
			continue
		}
		for _, rawAddr := range nic.Addresses {
			ip, _, _, _, netCIDR, gw, ok := ipv4PrefixDetails(rawAddr)
			if !ok {
				continue
			}
			if !addedDefault {
				routes = append(routes, NetworkRoute{
					Destination: "default",
					Gateway:     gw,
					Dev:         nic.Name,
				})
				addedDefault = true
			}
			routes = append(routes, NetworkRoute{
				Destination: netCIDR,
				Dev:         nic.Name,
				Src:         ip,
			})
		}
	}
	return routes
}

func (s *DeviceState) allNonLoopbackIPs() []string {
	var ips []string
	seen := make(map[string]bool)
	for _, nic := range s.effectiveInterfaces() {
		if nic.Name == "lo" {
			continue
		}
		for _, raw := range nic.Addresses {
			addrStr := raw
			if p, err := netip.ParsePrefix(raw); err == nil {
				addrStr = p.Addr().String()
			}
			if addrStr != "" && !seen[addrStr] {
				seen[addrStr] = true
				ips = append(ips, addrStr)
			}
		}
	}
	if len(ips) == 0 && s.IP != "" {
		ips = append(ips, s.IP)
	}
	return ips
}

func (s *DeviceState) effectiveDNS() DNSConfig {
	dns := s.Network.DNS
	if len(dns.Nameservers) == 0 {
		dns.Nameservers = []string{"127.0.0.53"}
	}
	if len(dns.Options) == 0 {
		dns.Options = []string{"edns0", "trust-ad"}
	}
	if len(dns.Search) == 0 {
		if idx := strings.IndexByte(s.FQDN, '.'); idx >= 0 && idx+1 < len(s.FQDN) {
			dns.Search = []string{s.FQDN[idx+1:]}
		} else {
			dns.Search = []string{"."}
		}
	}
	return dns
}

func (s *DeviceState) effectiveDisks() []DiskConfig {
	if len(s.Storage.Disks) > 0 {
		return s.Storage.Disks
	}
	return []DiskConfig{
		{
			Name: "sda",
			Size: "40G",
			Type: "disk",
			Partitions: []PartitionConfig{
				{Name: "sda1", Size: "1M"},
				{Name: "sda2", Size: "40G", Mountpoint: "/"},
			},
		},
	}
}

func (s *DeviceState) effectiveMounts() []MountConfig {
	if len(s.Storage.Mounts) > 0 {
		return s.Storage.Mounts
	}
	return []MountConfig{
		{Device: "sysfs", Mountpoint: "/sys", FSType: "sysfs", Options: "rw,nosuid,nodev,noexec,relatime"},
		{Device: "proc", Mountpoint: "/proc", FSType: "proc", Options: "rw,nosuid,nodev,noexec,relatime"},
		{Device: "udev", Mountpoint: "/dev", FSType: "devtmpfs", Options: "rw,nosuid,relatime,mode=755"},
		{Device: "devpts", Mountpoint: "/dev/pts", FSType: "devpts", Options: "rw,nosuid,noexec,relatime,gid=5,mode=620"},
		{Device: "tmpfs", Mountpoint: "/run", FSType: "tmpfs", Options: "rw,nosuid,nodev,noexec,relatime,mode=755"},
		{Device: "/dev/sda2", Mountpoint: "/", FSType: "ext4", Options: "rw,relatime", SizeKB: 41152812, UsedPct: 22},
		{Device: "tmpfs", Mountpoint: "/dev/shm", FSType: "tmpfs", Options: "rw,nosuid,nodev", SizeKB: 2012160, UsedPct: 0},
	}
}

func (s *DeviceState) fsTypeForPath(norm string) string {
	bestLen := -1
	bestFS := "ext4"
	for _, m := range s.effectiveMounts() {
		mp := NormalizePath("/", m.Mountpoint)
		if mp == "/" {
			if bestLen < 1 {
				bestLen = 1
				bestFS = m.FSType
			}
			continue
		}
		if norm == mp || strings.HasPrefix(norm, mp+"/") {
			if len(mp) > bestLen {
				bestLen = len(mp)
				bestFS = m.FSType
			}
		}
	}
	return bestFS
}

func (s *DeviceState) effectiveSysctl() map[string]string {
	vals := map[string]string{
		"kernel.hostname":                    s.Hostname,
		"kernel.osrelease":                   s.OS.KernelRelease,
		"kernel.ostype":                      "Linux",
		"kernel.randomize_va_space":          "2",
		"net.ipv4.ip_forward":                "0",
		"net.ipv4.conf.all.accept_redirects": "0",
		"net.ipv4.conf.all.send_redirects":   "0",
		"net.ipv4.tcp_syncookies":            "1",
		"net.ipv6.conf.all.accept_redirects": "0",
		"fs.protected_hardlinks":             "1",
		"fs.protected_symlinks":              "1",
	}
	for k, v := range s.Security.Sysctl {
		vals[k] = v
	}
	return vals
}

func (s *DeviceState) effectiveSSHDDirectives() map[string]string {
	passAuth := "yes"
	if !s.AllowPasswords {
		passAuth = "no"
	}
	directives := map[string]string{
		"port":                         "22",
		"addressfamily":                "any",
		"listenaddress":                "0.0.0.0:22",
		"permitrootlogin":              "yes",
		"passwordauthentication":       passAuth,
		"pubkeyauthentication":         "yes",
		"permitemptypasswords":         "no",
		"kbdinteractiveauthentication": "no",
		"x11forwarding":                "no",
		"maxauthtries":                 "6",
		"usepam":                       "yes",
		"subsystem":                    "sftp /usr/lib/openssh/sftp-server",
	}
	if raw, ok := s.Files["/etc/ssh/sshd_config"]; ok {
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				directives[strings.ToLower(fields[0])] = strings.Join(fields[1:], " ")
			}
		}
	}
	for k, v := range s.Security.SSHD {
		directives[strings.ToLower(strings.TrimSpace(k))] = v
	}
	return directives
}

func (s *DeviceState) effectiveLoginDefs() map[string]string {
	defs := map[string]string{
		"MAIL_DIR":         "/var/mail",
		"FAILLOG_ENAB":     "YES",
		"LOG_UNKFAIL_ENAB": "NO",
		"LOG_OK_LOGINS":    "NO",
		"SYSLOG_SU_ENAB":   "YES",
		"SYSLOG_SG_ENAB":   "YES",
		"PASS_MAX_DAYS":    "99999",
		"PASS_MIN_DAYS":    "0",
		"PASS_WARN_AGE":    "7",
		"UID_MIN":          "1000",
		"UID_MAX":          "60000",
		"GID_MIN":          "1000",
		"GID_MAX":          "60000",
		"UMASK":            "022",
		"USERGROUPS_ENAB":  "yes",
		"ENCRYPT_METHOD":   "YESCRYPT",
	}
	for k, v := range s.Security.LoginDefs {
		defs[strings.ToUpper(strings.TrimSpace(k))] = v
	}
	return defs
}

func (s *DeviceState) effectiveSELinux() string {
	if v := strings.ToLower(strings.TrimSpace(s.Security.SELinux)); v != "" {
		return v
	}
	if s.OS.PkgManager == "rpm" {
		return "enforcing"
	}
	return "disabled"
}

func (s *DeviceState) effectiveKernelModules() []string {
	if len(s.Security.KernelModules) > 0 {
		return s.Security.KernelModules
	}
	return []string{"ext4", "mbcache", "jbd2"}
}

func (s *DeviceState) findUser(username string) (*UserAccount, int) {
	for i := range s.Users {
		if s.Users[i].Username == username {
			return &s.Users[i], i
		}
	}
	return nil, -1
}

func (s *DeviceState) isPrivileged(username string) bool {
	if username == "root" {
		return true
	}
	u, _ := s.findUser(username)
	if u == nil {
		return false
	}
	if u.UID == 0 {
		return true
	}
	for _, g := range u.Groups {
		if g == "sudo" || g == "wheel" || g == "root" {
			return true
		}
	}
	return false
}

func (s *DeviceState) findService(name string) (*ServiceEntry, int) {
	norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".service")
	for i := range s.Services {
		svcNorm := strings.TrimSuffix(strings.ToLower(s.Services[i].Name), ".service")
		if svcNorm == norm {
			return &s.Services[i], i
		}
		if (norm == "ssh" && svcNorm == "sshd") || (norm == "sshd" && svcNorm == "ssh") {
			return &s.Services[i], i
		}
	}
	return nil, -1
}

func (s *DeviceState) appendAuthLog(line string) {
	s.AuthLog = append(s.AuthLog, line)
	if len(s.AuthLog) > 200 {
		s.AuthLog = s.AuthLog[len(s.AuthLog)-200:]
	}
}

func (s *DeviceState) groupIDs() map[string]int {
	gids := map[string]int{
		"root":   0,
		"wheel":  10,
		"sudo":   27,
		"shadow": 42,
	}
	for _, g := range s.Groups {
		if g.Name != "" {
			gids[g.Name] = g.GID
		}
	}
	for _, u := range s.Users {
		if _, ok := gids[u.Username]; !ok {
			gids[u.Username] = u.GID
		}
	}
	members := make(map[string]bool)
	for _, u := range s.Users {
		for _, g := range u.Groups {
			members[g] = true
		}
	}
	names := make([]string, 0, len(members))
	for g := range members {
		names = append(names, g)
	}
	sort.Strings(names)
	nextGID := 100
	for _, g := range names {
		if _, ok := gids[g]; !ok {
			gids[g] = nextGID
			nextGID++
		}
	}
	return gids
}

func (s *DeviceState) synthesizeOSRelease() string {
	var b strings.Builder
	fmt.Fprintf(&b, "PRETTY_NAME=%q\n", s.OS.PrettyName)
	fmt.Fprintf(&b, "NAME=%q\n", s.OS.Name)
	fmt.Fprintf(&b, "VERSION_ID=%q\n", s.OS.VersionID)
	fmt.Fprintf(&b, "VERSION=%q\n", s.OS.Version)
	if s.OS.VersionCode != "" {
		fmt.Fprintf(&b, "VERSION_CODENAME=%s\n", s.OS.VersionCode)
	}
	fmt.Fprintf(&b, "ID=%s\n", s.OS.ID)
	if s.OS.IDLike != "" {
		fmt.Fprintf(&b, "ID_LIKE=%s\n", s.OS.IDLike)
	}
	if s.OS.ID == "ubuntu" && s.OS.VersionCode != "" {
		fmt.Fprintf(&b, "UBUNTU_CODENAME=%s\n", s.OS.VersionCode)
		b.WriteString("HOME_URL=\"https://www.ubuntu.com/\"\n")
	}
	return b.String()
}

func (s *DeviceState) synthesizeLSBRelease() (string, bool) {
	if s.OS.ID != "ubuntu" && s.OS.ID != "debian" {
		return "", false
	}
	distID := "Ubuntu"
	if s.OS.ID == "debian" {
		distID = "Debian"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "DISTRIB_ID=%s\n", distID)
	fmt.Fprintf(&b, "DISTRIB_RELEASE=%s\n", s.OS.VersionID)
	if s.OS.VersionCode != "" {
		fmt.Fprintf(&b, "DISTRIB_CODENAME=%s\n", s.OS.VersionCode)
	}
	fmt.Fprintf(&b, "DISTRIB_DESCRIPTION=%q\n", s.OS.PrettyName)
	return b.String(), true
}

func (s *DeviceState) synthesizeDebianVersion() (string, bool) {
	if s.OS.PkgManager != "dpkg" {
		return "", false
	}
	v := s.OS.DebianVersion
	if v == "" {
		switch s.OS.VersionCode {
		case "noble":
			v = "trixie/sid"
		case "jammy":
			v = "bookworm/sid"
		case "bookworm":
			v = "12.8"
		default:
			v = "trixie/sid"
		}
	}
	return v + "\n", true
}

func (s *DeviceState) synthesizeRedHatRelease() (string, bool) {
	if s.OS.PkgManager != "rpm" {
		return "", false
	}
	v := s.OS.RedHatRelease
	if v == "" {
		v = fmt.Sprintf("%s release %s", s.OS.Name, s.OS.Version)
	}
	return v + "\n", true
}

func (s *DeviceState) synthesizePasswd() string {
	var b strings.Builder
	for _, u := range s.Users {
		home := u.Home
		if home == "" {
			if u.Username == "root" {
				home = "/root"
			} else {
				home = "/home/" + u.Username
			}
		}
		shell := u.Shell
		if shell == "" {
			shell = "/bin/bash"
		}
		fmt.Fprintf(&b, "%s:x:%d:%d:%s:%s:%s\n", u.Username, u.UID, u.GID, u.Username, home, shell)
	}
	return b.String()
}

func (s *DeviceState) synthesizeShadow() string {
	defs := s.effectiveLoginDefs()
	minDays := defs["PASS_MIN_DAYS"]
	maxDays := defs["PASS_MAX_DAYS"]
	warnAge := defs["PASS_WARN_AGE"]
	var b strings.Builder
	for _, u := range s.Users {
		hash := "$6$simverse$locked"
		if u.Locked {
			hash = "!" + hash
		} else if u.Password == "" {
			hash = "*"
		}
		fmt.Fprintf(&b, "%s:%s:19950:%s:%s:%s:::\n", u.Username, hash, minDays, maxDays, warnAge)
	}
	return b.String()
}

func (s *DeviceState) synthesizeGroup() string {
	gids := s.groupIDs()
	members := make(map[string][]string)
	seenMember := make(map[string]map[string]bool)
	addMember := func(group, user string) {
		if seenMember[group] == nil {
			seenMember[group] = make(map[string]bool)
		}
		if !seenMember[group][user] {
			seenMember[group][user] = true
			members[group] = append(members[group], user)
		}
	}
	for _, g := range s.Groups {
		if g.Name == "" {
			continue
		}
		if _, ok := members[g.Name]; !ok {
			members[g.Name] = nil
		}
		for _, m := range g.Members {
			addMember(g.Name, m)
		}
	}
	for _, u := range s.Users {
		for _, g := range u.Groups {
			addMember(g, u.Username)
		}
	}
	names := make([]string, 0, len(members))
	for g := range members {
		names = append(names, g)
	}
	sort.Strings(names)

	var b strings.Builder
	for _, g := range names {
		fmt.Fprintf(&b, "%s:x:%d:%s\n", g, gids[g], strings.Join(members[g], ","))
	}
	return b.String()
}

func (s *DeviceState) synthesizeLoginDefs() string {
	defs := s.effectiveLoginDefs()
	keys := make([]string, 0, len(defs))
	for k := range defs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s\t%s\n", k, defs[k])
	}
	return b.String()
}

func (s *DeviceState) synthesizeResolvConf() string {
	dns := s.effectiveDNS()
	var b strings.Builder
	for _, ns := range dns.Nameservers {
		fmt.Fprintf(&b, "nameserver %s\n", ns)
	}
	if len(dns.Options) > 0 {
		fmt.Fprintf(&b, "options %s\n", strings.Join(dns.Options, " "))
	}
	if len(dns.Search) > 0 {
		fmt.Fprintf(&b, "search %s\n", strings.Join(dns.Search, " "))
	}
	return b.String()
}

func (s *DeviceState) synthesizeProcMounts() string {
	var b strings.Builder
	for _, m := range s.effectiveMounts() {
		opts := m.Options
		if opts == "" {
			opts = "rw,relatime"
		}
		fmt.Fprintf(&b, "%s %s %s %s 0 0\n", m.Device, m.Mountpoint, m.FSType, opts)
	}
	return b.String()
}

func (s *DeviceState) synthesizeCPUInfo() string {
	hw := s.effectiveHardware()
	flags := "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx lm constant_tsc rep_good nopl cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand"
	if hw.Virtualized != nil && *hw.Virtualized {
		flags += " hypervisor"
	}
	var b strings.Builder
	for i := 0; i < hw.CPUs; i++ {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "processor\t: %d\n", i)
		b.WriteString("vendor_id\t: GenuineIntel\n")
		b.WriteString("cpu family\t: 6\n")
		b.WriteString("model\t\t: 85\n")
		fmt.Fprintf(&b, "model name\t: %s\n", hw.CPUModel)
		b.WriteString("stepping\t: 7\n")
		b.WriteString("cpu MHz\t\t: 2500.000\n")
		b.WriteString("cache size\t: 28160 KB\n")
		fmt.Fprintf(&b, "physical id\t: 0\n")
		fmt.Fprintf(&b, "siblings\t: %d\n", hw.CPUs)
		fmt.Fprintf(&b, "core id\t\t: %d\n", i)
		fmt.Fprintf(&b, "cpu cores\t: %d\n", hw.CPUs)
		b.WriteString("fpu\t\t: yes\n")
		b.WriteString("fpu_exception\t: yes\n")
		b.WriteString("cpuid level\t: 22\n")
		b.WriteString("wp\t\t: yes\n")
		fmt.Fprintf(&b, "flags\t\t: %s\n", flags)
		b.WriteString("bogomips\t: 5000.00\n")
		b.WriteString("address sizes\t: 46 bits physical, 48 bits virtual\n")
	}
	return b.String()
}

func (s *DeviceState) synthesizeMemInfo() string {
	hw := s.effectiveHardware()
	total := hw.MemoryKB
	free := total * 55 / 100
	avail := total * 75 / 100
	buffers := total * 5 / 100
	cached := total * 15 / 100
	return fmt.Sprintf(
		"MemTotal:       %8d kB\n"+
			"MemFree:        %8d kB\n"+
			"MemAvailable:   %8d kB\n"+
			"Buffers:        %8d kB\n"+
			"Cached:         %8d kB\n"+
			"SwapTotal:      %8d kB\n"+
			"SwapFree:       %8d kB\n",
		total, free, avail, buffers, cached, hw.SwapKB, hw.SwapKB,
	)
}

func (s *DeviceState) synthesizeDpkgStatus() string {
	var b strings.Builder
	for i, p := range s.Packages {
		if i > 0 {
			b.WriteByte('\n')
		}
		arch := p.Arch
		if arch == "" {
			arch = "amd64"
		}
		desc := p.Description
		if desc == "" {
			desc = p.Name + " package"
		}
		fmt.Fprintf(&b, "Package: %s\nStatus: install ok installed\nPriority: optional\nSection: admin\nArchitecture: %s\nVersion: %s\nDescription: %s\n",
			p.Name, arch, p.Version, desc)
	}
	return b.String()
}

func (s *DeviceState) synthesizeHosts() string {
	var b strings.Builder
	b.WriteString("127.0.0.1\tlocalhost\n")
	b.WriteString("::1\t\tlocalhost ip6-localhost ip6-loopback\n")
	ips := s.allNonLoopbackIPs()
	if len(ips) > 0 {
		fmt.Fprintf(&b, "%s\t%s %s\n", ips[0], s.FQDN, s.Hostname)
	}
	return b.String()
}

func (s *DeviceState) synthesizeSSHDConfig() string {
	dirs := s.effectiveSSHDDirectives()
	keys := make([]string, 0, len(dirs))
	for k := range dirs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s %s\n", k, dirs[k])
	}
	return b.String()
}

func (s *DeviceState) rootMountDevice() string {
	for _, m := range s.effectiveMounts() {
		if NormalizePath("/", m.Mountpoint) == "/" {
			return m.Device
		}
	}
	return "/dev/sda2"
}

func (s *DeviceState) posixTZString() string {
	now := s.currentTime()
	zone, offsetSec := now.Zone()
	if offsetSec == 0 {
		return zone + "0"
	}
	// POSIX TZ uses inverted sign (e.g., UTC-6 -> CST6).
	hours := -offsetSec / 3600
	return fmt.Sprintf("%s%d", zone, hours)
}

func (s *DeviceState) packageBinaryContent(norm string) (string, bool) {
	for _, p := range s.Packages {
		files := p.Files
		if len(files) == 0 {
			files = defaultPackageFiles(p.Name)
		}
		for _, f := range files {
			if NormalizePath("/", f) == norm {
				if strings.HasPrefix(norm, "/etc/") {
					continue
				}
				return defaultPackageBinaryStub(p), true
			}
		}
	}
	return "", false
}

// fileMetaFor returns effective permissions, ownership, and optional symlink for a path.
func (s *DeviceState) fileMetaFor(norm string, isDir bool) FileMetadata {
	if s.FileMeta != nil {
		if m, ok := s.FileMeta[norm]; ok {
			if m.Mode == 0 {
				m.Mode = fileModeFor(norm, isDir)
			}
			if m.Owner == "" {
				m.Owner = "root"
			}
			if m.Group == "" {
				m.Group = "root"
			}
			return m
		}
	}
	// Check user authorized_keys ownership/permissions.
	for _, u := range s.Users {
		if len(u.AuthorizedKeys) == 0 {
			continue
		}
		home := u.Home
		if home == "" {
			if u.Username == "root" {
				home = "/root"
			} else {
				home = "/home/" + u.Username
			}
		}
		sshDir := NormalizePath("/", path.Join(home, ".ssh"))
		authFile := NormalizePath("/", path.Join(sshDir, "authorized_keys"))
		grp := u.Username
		if len(u.Groups) > 0 {
			grp = u.Groups[0]
		}
		if norm == sshDir {
			return FileMetadata{Mode: 0700, Owner: u.Username, Group: grp}
		}
		if norm == authFile {
			return FileMetadata{Mode: 0600, Owner: u.Username, Group: grp}
		}
	}
	if norm == "/etc/shadow" {
		return FileMetadata{Mode: 0640, Owner: "root", Group: "shadow"}
	}
	return FileMetadata{
		Mode:  fileModeFor(norm, isDir),
		Owner: "root",
		Group: "root",
	}
}

// readFile returns a virtual file's content, checking explicit state files first
// and falling back to dynamically synthesized standard Linux system files.
func (s *DeviceState) readFile(p string) (string, bool) {
	norm := NormalizePath("/", p)
	if norm == "/dev/null" {
		return "", true
	}
	if s.Files != nil {
		if v, ok := s.Files[norm]; ok {
			return v, true
		}
	}
	hw := s.effectiveHardware()
	switch norm {
	case "/etc/os-release", "/usr/lib/os-release":
		return s.synthesizeOSRelease(), true
	case "/etc/lsb-release":
		return s.synthesizeLSBRelease()
	case "/etc/debian_version":
		return s.synthesizeDebianVersion()
	case "/etc/redhat-release", "/etc/system-release":
		return s.synthesizeRedHatRelease()
	case "/etc/issue":
		return fmt.Sprintf("%s \\n \\l\n\n", s.OS.PrettyName), true
	case "/etc/issue.net":
		return s.OS.PrettyName + "\n", true
	case "/etc/hostname":
		return s.Hostname + "\n", true
	case "/etc/hosts":
		return s.synthesizeHosts(), true
	case "/etc/timezone":
		return s.effectiveTimezone() + "\n", true
	case "/etc/localtime":
		return s.posixTZString() + "\n", true
	case "/etc/passwd":
		return s.synthesizePasswd(), true
	case "/etc/group":
		return s.synthesizeGroup(), true
	case "/etc/shadow":
		return s.synthesizeShadow(), true
	case "/etc/shells":
		return "/bin/sh\n/usr/bin/sh\n/bin/bash\n/usr/bin/bash\n/usr/bin/dash\n", true
	case "/etc/nsswitch.conf":
		return "passwd:         files systemd\ngroup:          files systemd\nshadow:         files systemd\nhosts:          files dns\n", true
	case "/etc/login.defs":
		return s.synthesizeLoginDefs(), true
	case "/etc/resolv.conf":
		return s.synthesizeResolvConf(), true
	case "/etc/ssh/sshd_config":
		return s.synthesizeSSHDConfig(), true
	case "/etc/selinux/config":
		return fmt.Sprintf("SELINUX=%s\nSELINUXTYPE=targeted\n", s.effectiveSELinux()), true
	case "/proc/mounts":
		return s.synthesizeProcMounts(), true
	case "/proc/version":
		return fmt.Sprintf("Linux version %s (gcc) %s\n", s.OS.KernelRelease, s.OS.KernelVersion), true
	case "/proc/cpuinfo":
		return s.synthesizeCPUInfo(), true
	case "/proc/meminfo":
		return s.synthesizeMemInfo(), true
	case "/proc/loadavg":
		return "0.08 0.05 0.01 1/112 1024\n", true
	case "/proc/cmdline":
		return fmt.Sprintf("BOOT_IMAGE=/boot/vmlinuz-%s root=%s ro quiet\n", s.OS.KernelRelease, s.rootMountDevice()), true
	case "/sys/devices/virtual/dmi/id/sys_vendor":
		return hw.SysVendor + "\n", true
	case "/sys/devices/virtual/dmi/id/product_name":
		return hw.ProductName + "\n", true
	case "/sys/devices/virtual/dmi/id/product_version":
		return hw.ProductVersion + "\n", true
	case "/sys/devices/virtual/dmi/id/product_serial":
		return hw.ProductSerial + "\n", true
	case "/sys/devices/virtual/dmi/id/product_uuid":
		return hw.ProductUUID + "\n", true
	case "/sys/devices/virtual/dmi/id/bios_vendor":
		return hw.BIOSVendor + "\n", true
	case "/sys/devices/virtual/dmi/id/bios_version":
		return hw.BIOSVersion + "\n", true
	case "/sys/devices/virtual/dmi/id/bios_date":
		return hw.BIOSDate + "\n", true
	case "/sys/devices/virtual/dmi/id/board_vendor":
		return hw.BoardVendor + "\n", true
	case "/sys/devices/virtual/dmi/id/board_name":
		return hw.BoardName + "\n", true
	case "/sys/devices/virtual/dmi/id/chassis_type":
		return hw.ChassisCode + "\n", true
	case "/sys/devices/virtual/dmi/id/chassis_asset_tag":
		return hw.AssetTag + "\n", true
	case "/sys/devices/virtual/dmi/id/uevent":
		return fmt.Sprintf("MODALIAS=dmi:bvn%s:bvr%s:bd%s:svn%s:pn%s:pvr%s:rvn%s:rn%s:ct%s:\n",
			hw.BIOSVendor, hw.BIOSVersion, hw.BIOSDate, hw.SysVendor, hw.ProductName, hw.ProductVersion, hw.BoardVendor, hw.BoardName, hw.ChassisCode), true
	case "/sys/hypervisor/uuid":
		if hw.HypervisorUUID != "" {
			return hw.HypervisorUUID + "\n", true
		}
		return "", false
	case "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c":
		if hw.UEFI != nil && *hw.UEFI {
			sb := byte(0)
			if hw.SecureBoot != nil && *hw.SecureBoot {
				sb = 1
			}
			return string([]byte{0x06, 0x00, 0x00, 0x00, sb}), true
		}
		return "", false
	case "/run/reboot-required", "/var/run/reboot-required":
		if len(s.Security.RebootRequiredPkgs) > 0 {
			return "*** System restart required ***\n", true
		}
		return "", false
	case "/run/reboot-required.pkgs", "/var/run/reboot-required.pkgs":
		if len(s.Security.RebootRequiredPkgs) > 0 {
			return strings.Join(s.Security.RebootRequiredPkgs, "\n") + "\n", true
		}
		return "", false
	case "/var/lib/dpkg/status":
		if s.OS.PkgManager == "dpkg" {
			return s.synthesizeDpkgStatus(), true
		}
		return "", false
	case "/var/log/auth.log", "/var/log/secure":
		if len(s.AuthLog) == 0 {
			return "", true
		}
		return strings.Join(s.AuthLog, "\n") + "\n", true
	}

	// Synthesize /proc/sys/<path> directly from effectiveSysctl().
	if strings.HasPrefix(norm, "/proc/sys/") {
		key := strings.ReplaceAll(strings.TrimPrefix(norm, "/proc/sys/"), "/", ".")
		if val, ok := s.effectiveSysctl()[key]; ok {
			return val + "\n", true
		}
	}

	// Synthesize /proc/<pid>/{cmdline,comm,exe,status} for live processes.
	if strings.HasPrefix(norm, "/proc/") {
		if content, ok := s.readProcPIDFile(norm); ok {
			return content, true
		}
	}

	// Synthesize <home>/.ssh/authorized_keys for users with configured public keys.
	for _, u := range s.Users {
		if len(u.AuthorizedKeys) == 0 {
			continue
		}
		home := u.Home
		if home == "" {
			if u.Username == "root" {
				home = "/root"
			} else {
				home = "/home/" + u.Username
			}
		}
		if norm == NormalizePath("/", path.Join(home, ".ssh", "authorized_keys")) {
			return strings.Join(u.AuthorizedKeys, "\n") + "\n", true
		}
	}

	// Synthesize virtual binary stubs for installed packages (e.g., /usr/sbin/nginx).
	if stub, ok := s.packageBinaryContent(norm); ok {
		return stub, true
	}

	return "", false
}

func (s *DeviceState) findProcessByPID(pid int) *ProcessEntry {
	for i := range s.Processes {
		if s.Processes[i].PID == pid {
			return &s.Processes[i]
		}
	}
	return nil
}

func processExePath(proc *ProcessEntry) string {
	if proc.Exe != "" {
		return proc.Exe
	}
	fields := strings.Fields(proc.Command)
	for _, f := range fields {
		clean := strings.TrimSuffix(f, ":")
		if strings.HasPrefix(clean, "/") {
			return clean
		}
	}
	if len(fields) > 0 {
		name := strings.TrimSuffix(fields[0], ":")
		switch name {
		case "sshd":
			return "/usr/sbin/sshd"
		case "nginx":
			return "/usr/sbin/nginx"
		case "cron":
			return "/usr/sbin/cron"
		default:
			return "/usr/bin/" + name
		}
	}
	return "/usr/bin/unknown"
}

func (s *DeviceState) readProcPIDFile(norm string) (string, bool) {
	rest := strings.TrimPrefix(norm, "/proc/")
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) != 2 {
		return "", false
	}
	pid, err := strconv.Atoi(parts[0])
	if err != nil {
		return "", false
	}
	proc := s.findProcessByPID(pid)
	if proc == nil {
		return "", false
	}
	ppid := proc.PPID
	if ppid == 0 && proc.PID != 1 {
		ppid = 1
	}
	switch parts[1] {
	case "cmdline":
		fields := strings.Fields(proc.Command)
		if len(fields) == 0 {
			return "", true
		}
		return strings.Join(fields, "\x00") + "\x00", true
	case "comm":
		return path.Base(processExePath(proc)) + "\n", true
	case "exe":
		return "", true
	case "status":
		return fmt.Sprintf("Name:\t%s\nState:\tS (sleeping)\nPid:\t%d\nPPid:\t%d\n", path.Base(processExePath(proc)), proc.PID, ppid), true
	}
	return "", false
}

// readSymlink resolves virtual symlinks such as /proc/<pid>/exe, /etc/localtime, and seeded symlinks.
func (s *DeviceState) readSymlink(p string) (string, bool) {
	norm := NormalizePath("/", p)
	if s.FileMeta != nil {
		if m, ok := s.FileMeta[norm]; ok && m.Symlink != "" {
			return m.Symlink, true
		}
	}
	if norm == "/etc/localtime" {
		return "/usr/share/zoneinfo/" + s.effectiveTimezone(), true
	}
	if strings.HasPrefix(norm, "/proc/") && strings.HasSuffix(norm, "/exe") {
		pidStr := strings.TrimSuffix(strings.TrimPrefix(norm, "/proc/"), "/exe")
		if pid, err := strconv.Atoi(pidStr); err == nil {
			if proc := s.findProcessByPID(pid); proc != nil {
				return processExePath(proc), true
			}
		}
	}
	return "", false
}

// isDir reports whether p corresponds to an existing virtual directory.
func (s *DeviceState) isDir(p string) bool {
	norm := NormalizePath("/", p)
	standardDirs := map[string]bool{
		"/":                           true,
		"/bin":                        true,
		"/dev":                        true,
		"/etc":                        true,
		"/etc/init.d":                 true,
		"/etc/selinux":                true,
		"/etc/ssh":                    true,
		"/home":                       true,
		"/proc":                       true,
		"/proc/sys":                   true,
		"/proc/sys/fs":                true,
		"/proc/sys/kernel":            true,
		"/proc/sys/net":               true,
		"/proc/sys/net/ipv4":          true,
		"/proc/sys/net/ipv4/conf":     true,
		"/proc/sys/net/ipv4/conf/all": true,
		"/proc/sys/net/ipv6":          true,
		"/proc/sys/net/ipv6/conf":     true,
		"/proc/sys/net/ipv6/conf/all": true,
		"/root":                       true,
		"/run":                        true,
		"/sbin":                       true,
		"/sys":                        true,
		"/sys/devices":                true,
		"/sys/devices/virtual":        true,
		"/sys/devices/virtual/dmi":    true,
		"/sys/devices/virtual/dmi/id": true,
		"/tmp":                        true,
		"/usr":                        true,
		"/usr/bin":                    true,
		"/usr/lib":                    true,
		"/usr/local":                  true,
		"/usr/local/bin":              true,
		"/usr/local/sbin":             true,
		"/usr/sbin":                   true,
		"/var":                        true,
		"/var/lib":                    true,
		"/var/log":                    true,
	}
	if s.OS.PkgManager == "dpkg" {
		standardDirs["/var/lib/dpkg"] = true
	}
	hw := s.effectiveHardware()
	if hw.UEFI != nil && *hw.UEFI {
		standardDirs["/sys/firmware"] = true
		standardDirs["/sys/firmware/efi"] = true
		standardDirs["/sys/firmware/efi/efivars"] = true
	}
	for _, m := range s.effectiveMounts() {
		standardDirs[NormalizePath("/", m.Mountpoint)] = true
	}
	if standardDirs[norm] {
		return true
	}
	for _, u := range s.Users {
		home := u.Home
		if home == "" {
			if u.Username == "root" {
				home = "/root"
			} else {
				home = "/home/" + u.Username
			}
		}
		if NormalizePath("/", home) == norm {
			return true
		}
		if len(u.AuthorizedKeys) > 0 && NormalizePath("/", path.Join(home, ".ssh")) == norm {
			return true
		}
	}
	if strings.HasPrefix(norm, "/proc/") {
		pidStr := strings.TrimPrefix(norm, "/proc/")
		if !strings.Contains(pidStr, "/") {
			if pid, err := strconv.Atoi(pidStr); err == nil && s.findProcessByPID(pid) != nil {
				return true
			}
		}
	}
	prefix := norm
	if prefix != "/" {
		prefix += "/"
	}
	for fp := range s.allFiles() {
		if strings.HasPrefix(fp, prefix) {
			return true
		}
	}
	return false
}

// allFiles returns a merged map of explicit and core synthesized file paths for directory listings.
func (s *DeviceState) allFiles() map[string]string {
	out := map[string]string{
		"/etc/os-release": s.synthesizeOSRelease(),
		"/etc/issue":      fmt.Sprintf("%s \\n \\l\n\n", s.OS.PrettyName),
		"/etc/issue.net":  s.OS.PrettyName + "\n",
		"/etc/hostname":   s.Hostname + "\n",
		"/etc/hosts":      s.synthesizeHosts(),
		"/etc/timezone":   s.effectiveTimezone() + "\n",
		"/etc/passwd":     s.synthesizePasswd(),
		"/etc/group":      s.synthesizeGroup(),
		"/etc/shells":     "/bin/sh\n/usr/bin/sh\n/bin/bash\n/usr/bin/bash\n/usr/bin/dash\n",
		"/etc/login.defs": s.synthesizeLoginDefs(),
		"/etc/resolv.conf": s.synthesizeResolvConf(),
		"/proc/version":   fmt.Sprintf("Linux version %s (gcc) %s\n", s.OS.KernelRelease, s.OS.KernelVersion),
		"/proc/cpuinfo":   s.synthesizeCPUInfo(),
		"/proc/meminfo":   s.synthesizeMemInfo(),
		"/proc/loadavg":   "0.08 0.05 0.01 1/112 1024\n",
		"/proc/mounts":    s.synthesizeProcMounts(),
		"/proc/cmdline":   fmt.Sprintf("BOOT_IMAGE=/boot/vmlinuz-%s root=%s ro quiet\n", s.OS.KernelRelease, s.rootMountDevice()),
		"/var/log/auth.log": func() string {
			if len(s.AuthLog) == 0 {
				return ""
			}
			return strings.Join(s.AuthLog, "\n") + "\n"
		}(),
	}
	if v, ok := s.synthesizeLSBRelease(); ok {
		out["/etc/lsb-release"] = v
	}
	if v, ok := s.synthesizeDebianVersion(); ok {
		out["/etc/debian_version"] = v
	}
	if v, ok := s.synthesizeRedHatRelease(); ok {
		out["/etc/redhat-release"] = v
		out["/etc/system-release"] = v
	}
	if hw := s.effectiveHardware(); hw.UEFI != nil && *hw.UEFI {
		sb := byte(0)
		if hw.SecureBoot != nil && *hw.SecureBoot {
			sb = 1
		}
		out["/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"] = string([]byte{0x06, 0x00, 0x00, 0x00, sb})
	}
	for _, u := range s.Users {
		if len(u.AuthorizedKeys) == 0 {
			continue
		}
		home := u.Home
		if home == "" {
			if u.Username == "root" {
				home = "/root"
			} else {
				home = "/home/" + u.Username
			}
		}
		out[NormalizePath("/", path.Join(home, ".ssh", "authorized_keys"))] = strings.Join(u.AuthorizedKeys, "\n") + "\n"
	}
	for k, v := range s.Files {
		out[NormalizePath("/", k)] = v
	}
	for k, meta := range s.FileMeta {
		if meta.Symlink != "" {
			norm := NormalizePath("/", k)
			if _, exists := out[norm]; !exists {
				out[norm] = ""
			}
		}
	}
	return out
}

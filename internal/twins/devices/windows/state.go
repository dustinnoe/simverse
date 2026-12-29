package windows

import (
	"fmt"
	"strings"
	"time"
)

// OSProfile captures core Windows version metadata used consistently across
// NTLMSSP TargetInfo, Registry (CurrentVersion), PE file stubs, WMI, and systeminfo.
type OSProfile struct {
	ID               string `json:"id"`
	ProductName      string `json:"product_name"`
	EditionID        string `json:"edition_id"`
	InstallationType string `json:"installation_type,omitempty"` // Client | Server | Server Core
	DisplayVersion   string `json:"display_version"`
	MajorVersion     uint8  `json:"major_version"`
	MinorVersion     uint8  `json:"minor_version"`
	BuildNumber      uint16 `json:"build_number"`
	UBR              uint32 `json:"ubr"`
	Architecture     string `json:"architecture"` // x64 | x86
	CSDVersion       string `json:"csd_version,omitempty"`
	ProductType      string `json:"product_type"` // WinNT | ServerNT | LanmanNT
	BuildLabEx       string `json:"build_lab_ex,omitempty"`
}

// SSHConfig controls whether OpenSSH for Windows is installed and actively listening on :22.
type SSHConfig struct {
	Installed      bool   `json:"installed" yaml:"installed"`
	Running        bool   `json:"running" yaml:"running"`
	StartupType    string `json:"startup_type,omitempty" yaml:"startup_type,omitempty"` // automatic | manual | disabled
	Banner         string `json:"banner,omitempty" yaml:"banner,omitempty"`             // e.g. SSH-2.0-OpenSSH_for_Windows_8.1
	DefaultShell   string `json:"default_shell,omitempty" yaml:"default_shell,omitempty"` // cmd | powershell
	AllowPasswords bool   `json:"allow_passwords" yaml:"allow_passwords"`
}

// SMBConfig configures SMB2/3 server posture, shares, and Windows security semantics.
type SMBConfig struct {
	Enabled             bool          `json:"enabled" yaml:"enabled"`
	SigningRequired     bool          `json:"signing_required" yaml:"signing_required"`
	SMBv1Enabled        bool          `json:"smbv1_enabled" yaml:"smbv1_enabled"`
	AllowNullSession    bool          `json:"allow_null_session" yaml:"allow_null_session"`
	AutoShareWks        bool          `json:"auto_share_wks" yaml:"auto_share_wks"` // Controls C$ and ADMIN$
	UACRemoteFilter     bool          `json:"uac_remote_filter" yaml:"uac_remote_filter"` // When true, non-RID-500 local admins get Access Denied on admin shares/pipes
	Shares              []ShareConfig `json:"shares,omitempty" yaml:"shares,omitempty"`
}

// WinRMConfig controls WinRM HTTP (:5985) and HTTPS (:5986) listeners.
type WinRMConfig struct {
	Enabled      bool `json:"enabled" yaml:"enabled"`
	EnableHTTP   bool `json:"enable_http" yaml:"enable_http"`
	EnableHTTPS  bool `json:"enable_https" yaml:"enable_https"`
	AllowBasic   bool `json:"allow_basic" yaml:"allow_basic"`
}

// WMIConfig controls WMI over DCOM (:135 Endpoint Mapper + :49152 WMI object server).
type WMIConfig struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
}

// ShareConfig describes an additional SMB disk share.
type ShareConfig struct {
	Name       string `json:"name" yaml:"name"`
	Path       string `json:"path" yaml:"path"`
	Comment    string `json:"comment,omitempty" yaml:"comment,omitempty"`
	ReadOnly   bool   `json:"read_only,omitempty" yaml:"read_only,omitempty"`
	AllowGuest bool   `json:"allow_guest,omitempty" yaml:"allow_guest,omitempty"`
}

// UserAccount models a local Windows user account.
type UserAccount struct {
	Username       string   `json:"username" yaml:"username"`
	Password       string   `json:"password" yaml:"password"`
	FullName       string   `json:"full_name,omitempty" yaml:"full_name,omitempty"`
	Comment        string   `json:"comment,omitempty" yaml:"comment,omitempty"`
	RID            uint32   `json:"rid,omitempty" yaml:"rid,omitempty"`
	Enabled        bool     `json:"enabled" yaml:"enabled"`
	Groups         []string `json:"groups,omitempty" yaml:"groups,omitempty"`
	AuthorizedKeys []string `json:"authorized_keys,omitempty" yaml:"authorized_keys,omitempty"`
}

// ServiceEntry models a Windows service managed by the Service Control Manager (SCM).
type ServiceEntry struct {
	Name        string `json:"name" yaml:"name"`
	DisplayName string `json:"display_name" yaml:"display_name"`
	ImagePath   string `json:"image_path" yaml:"image_path"`
	StartType   string `json:"start_type" yaml:"start_type"` // automatic | manual | disabled
	State       string `json:"state" yaml:"state"`           // running | stopped
	Account     string `json:"account,omitempty" yaml:"account,omitempty"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
	PID         uint32 `json:"pid,omitempty" yaml:"pid,omitempty"`
}

// HotfixEntry models an installed Windows Update / QFE hotfix.
type HotfixEntry struct {
	KB          string `json:"kb" yaml:"kb"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
	InstalledBy string `json:"installed_by,omitempty" yaml:"installed_by,omitempty"`
	InstalledOn string `json:"installed_on,omitempty" yaml:"installed_on,omitempty"`
}

// SoftwareEntry models installed software that synthesizes Registry Uninstall keys
// and optional PE binary, JAR/ZIP filesystem artifacts, and CLI version responses.
type SoftwareEntry struct {
	Name              string            `json:"name" yaml:"name"`
	Version           string            `json:"version" yaml:"version"`
	Publisher         string            `json:"publisher,omitempty" yaml:"publisher,omitempty"`
	InstallDir        string            `json:"install_dir,omitempty" yaml:"install_dir,omitempty"`
	Arch              string            `json:"arch,omitempty" yaml:"arch,omitempty"`         // x64 (default) | x86 (WOW6432Node + PE32)
	PerUser           string            `json:"per_user,omitempty" yaml:"per_user,omitempty"` // optional username -> HKU\<SID>\...\Uninstall
	PEBinary          string            `json:"pe_binary,omitempty" yaml:"pe_binary,omitempty"`
	FileVersion       string            `json:"file_version,omitempty" yaml:"file_version,omitempty"`
	Authenticode      *AuthenticodeInfo `json:"authenticode,omitempty" yaml:"authenticode,omitempty"`
	JARPath           string            `json:"jar_path,omitempty" yaml:"jar_path,omitempty"`
	MavenGroupID      string            `json:"maven_group_id,omitempty" yaml:"maven_group_id,omitempty"`
	MavenArtifactID   string            `json:"maven_artifact_id,omitempty" yaml:"maven_artifact_id,omitempty"`
	IncludeJndiLookup bool              `json:"include_jndi_lookup,omitempty" yaml:"include_jndi_lookup,omitempty"`
	CLIResponses      map[string]string `json:"cli_responses,omitempty" yaml:"cli_responses,omitempty"` // arg match (or "*") -> stdout
}

// AppxPackageEntry models a Windows Store / UWP AppX package returned by Get-AppxPackage.
type AppxPackageEntry struct {
	Name            string `json:"name" yaml:"name"`
	Version         string `json:"version" yaml:"version"`
	InstallLocation string `json:"install_location,omitempty" yaml:"install_location,omitempty"`
	Architecture    string `json:"architecture,omitempty" yaml:"architecture,omitempty"`
	Publisher       string `json:"publisher,omitempty" yaml:"publisher,omitempty"`
}

// ScheduledTaskEntry models a Windows Task Scheduler task exposed via Get-ScheduledTask and C:\Windows\System32\Tasks\.
type ScheduledTaskEntry struct {
	TaskName string `json:"task_name" yaml:"task_name"`
	TaskPath string `json:"task_path,omitempty" yaml:"task_path,omitempty"`
	State    string `json:"state,omitempty" yaml:"state,omitempty"` // Ready | Running | Disabled
	Author   string `json:"author,omitempty" yaml:"author,omitempty"`
	RunAs    string `json:"run_as,omitempty" yaml:"run_as,omitempty"`
	Execute  string `json:"execute,omitempty" yaml:"execute,omitempty"`
	Args     string `json:"args,omitempty" yaml:"args,omitempty"`
}

// ProcessEntry models a running Windows process visible in tasklist / Get-Process.
type ProcessEntry struct {
	PID     uint32 `json:"pid" yaml:"pid"`
	Name    string `json:"name" yaml:"name"`
	Session string `json:"session,omitempty" yaml:"session,omitempty"`
	MemKB   uint64 `json:"mem_kb,omitempty" yaml:"mem_kb,omitempty"`
	User    string `json:"user,omitempty" yaml:"user,omitempty"`
	Service string `json:"service,omitempty" yaml:"service,omitempty"`
}

// EventLogEntry records simulated Windows Event Log entries (Security / System).
type EventLogEntry struct {
	RecordID  uint64 `json:"record_id"`
	Channel   string `json:"channel"` // Security | System
	EventID   uint32 `json:"event_id"`
	Provider  string `json:"provider"`
	Message   string `json:"message"`
	Timestamp string `json:"timestamp"`
}

// PasswordPolicy models local Windows password / lockout policy reported via SAMR & `net accounts`.
type PasswordPolicy struct {
	MinLength                 uint16 `json:"min_length" yaml:"min_length"`
	MaxAgeDays                uint16 `json:"max_age_days" yaml:"max_age_days"`
	MinAgeDays                uint16 `json:"min_age_days" yaml:"min_age_days"`
	LockoutThreshold          uint16 `json:"lockout_threshold" yaml:"lockout_threshold"`
	LockoutDurationMinutes    uint16 `json:"lockout_duration_minutes,omitempty" yaml:"lockout_duration_minutes,omitempty"`
	LockoutObservationMinutes uint16 `json:"lockout_observation_minutes,omitempty" yaml:"lockout_observation_minutes,omitempty"`
	HistoryLength             uint16 `json:"history_length" yaml:"history_length"`
	ComplexityRequired        bool   `json:"complexity_required" yaml:"complexity_required"`
}

// FileSeed describes a file to seed into the Windows VFS from a scenario YAML.
type FileSeed struct {
	Path          string            `json:"path" yaml:"path"`
	Content       string            `json:"content,omitempty" yaml:"content,omitempty"`
	ContentBase64 string            `json:"content_base64,omitempty" yaml:"content_base64,omitempty"`
	Hidden        bool              `json:"hidden,omitempty" yaml:"hidden,omitempty"`
	System        bool              `json:"system,omitempty" yaml:"system,omitempty"`
	ReadOnly      bool              `json:"read_only,omitempty" yaml:"read_only,omitempty"`
	PE            *PEVersionInfo    `json:"pe,omitempty" yaml:"pe,omitempty"`
	JAR           *JARArtifact      `json:"jar,omitempty" yaml:"jar,omitempty"`
	Archive       *ArchiveArtifact  `json:"archive,omitempty" yaml:"archive,omitempty"`
	Authenticode  *AuthenticodeInfo `json:"authenticode,omitempty" yaml:"authenticode,omitempty"`
}

// RegistrySeed describes a custom registry value to seed from a scenario YAML.
type RegistrySeed struct {
	Key   string `json:"key" yaml:"key"` // e.g. HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
	Name  string `json:"name" yaml:"name"`
	Type  string `json:"type" yaml:"type"` // REG_SZ | REG_EXPAND_SZ | REG_DWORD | REG_QWORD | REG_MULTI_SZ | REG_BINARY
	Value any    `json:"value" yaml:"value"`
}

// VFSNode represents a single file or directory in the persisted virtual filesystem.
type VFSNode struct {
	Path         string            `json:"path"`
	IsDir        bool              `json:"is_dir"`
	Data         []byte            `json:"data,omitempty"`
	PE           *PEVersionInfo    `json:"pe,omitempty"`
	JAR          *JARArtifact      `json:"jar,omitempty"`
	Archive      *ArchiveArtifact  `json:"archive,omitempty"`
	Authenticode *AuthenticodeInfo `json:"authenticode,omitempty"`
	Hidden       bool              `json:"hidden,omitempty"`
	System       bool              `json:"system,omitempty"`
	ReadOnly     bool              `json:"read_only,omitempty"`
	CreatedTime  time.Time         `json:"created_time"`
	ModTime      time.Time         `json:"mod_time"`
}

// RegValue represents a persisted typed Windows Registry value.
type RegValue struct {
	Name  string `json:"name"`
	Type  uint32 `json:"type"`
	Value any    `json:"value"`
}

// WindowsState holds the entire persistent, snapshot-compatible state of a simulated Windows host.
type WindowsState struct {
	SchemaVersion     string                         `json:"schema_version,omitempty"`
	IP                string                         `json:"ip,omitempty"`
	ComputerName      string                         `json:"computer_name"`
	Domain            string                         `json:"domain"`
	Workgroup         string                         `json:"workgroup"`
	DNSDomain         string                         `json:"dns_domain"`
	MachineSID        string                         `json:"machine_sid"`
	RegisteredOwner   string                         `json:"registered_owner"`
	OS                OSProfile                      `json:"os"`
	Hardware          HardwareProfile                `json:"hardware,omitempty"`
	Clock             ClockConfig                    `json:"clock,omitempty"`
	Network           NetworkConfig                  `json:"network,omitempty"`
	Storage           StorageConfig                  `json:"storage,omitempty"`
	Security          SecurityConfig                 `json:"security,omitempty"`
	SSH               SSHConfig                      `json:"ssh"`
	SMB               SMBConfig                      `json:"smb"`
	WinRM             WinRMConfig                    `json:"winrm"`
	WMI               WMIConfig                      `json:"wmi"`
	PasswordPolicy    PasswordPolicy                 `json:"password_policy"`
	Users             []UserAccount                  `json:"users"`
	Services          []ServiceEntry                 `json:"services"`
	Hotfixes          []HotfixEntry                  `json:"hotfixes"`
	Software          []SoftwareEntry                `json:"software"`
	AppxPackages      []AppxPackageEntry             `json:"appx_packages,omitempty"`
	ScheduledTasks    []ScheduledTaskEntry           `json:"scheduled_tasks,omitempty"`
	ListeningPorts    []PortEntry                    `json:"listening_ports,omitempty"`
	EnvVars           map[string]string              `json:"env_vars,omitempty"`
	CLIResponses      map[string]string              `json:"cli_responses,omitempty"`
	Processes         []ProcessEntry                 `json:"processes"`
	FS                map[string]*VFSNode            `json:"fs"`                 // lowercase normalized Windows path -> node
	RegistryOverrides map[string]map[string]RegValue `json:"registry_overrides"` // uppercase hive\path -> valueName -> RegValue
	EventLogs         []EventLogEntry                `json:"event_logs"`
	NextEventID       uint64                         `json:"next_event_id"`
	BootTime          time.Time                      `json:"boot_time"`
}

// BuiltinOSProfile returns a realistic OS profile by preset name.
func BuiltinOSProfile(name string) OSProfile {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "windows_11_24h2", "win11_24h2":
		return OSProfile{
			ID:               "windows_11_24h2",
			ProductName:      "Windows 11 Pro",
			EditionID:        "Professional",
			InstallationType: "Client",
			DisplayVersion:   "24H2",
			MajorVersion:     10,
			MinorVersion:     0,
			BuildNumber:      26100,
			UBR:              2033,
			Architecture:     "x64",
			ProductType:      "WinNT",
			BuildLabEx:       "26100.1.amd64fre.ge_release.240331-1435",
		}
	case "windows_11_23h2", "win11_23h2", "win11":
		return OSProfile{
			ID:               "windows_11_23h2",
			ProductName:      "Windows 11 Pro",
			EditionID:        "Professional",
			InstallationType: "Client",
			DisplayVersion:   "23H2",
			MajorVersion:     10,
			MinorVersion:     0,
			BuildNumber:      22631,
			UBR:              3296,
			Architecture:     "x64",
			ProductType:      "WinNT",
			BuildLabEx:       "22621.1.amd64fre.ni_release.220506-1250",
		}
	case "windows_server_2019", "server_2019", "win2019":
		return OSProfile{
			ID:               "windows_server_2019",
			ProductName:      "Windows Server 2019 Standard",
			EditionID:        "ServerStandard",
			InstallationType: "Server",
			DisplayVersion:   "1809",
			MajorVersion:     10,
			MinorVersion:     0,
			BuildNumber:      17763,
			UBR:              5458,
			Architecture:     "x64",
			ProductType:      "ServerNT",
			BuildLabEx:       "17763.1.amd64fre.rs5_release.180914-1434",
		}
	case "windows_server_2022", "server_2022", "win2022":
		return OSProfile{
			ID:               "windows_server_2022",
			ProductName:      "Windows Server 2022 Standard",
			EditionID:        "ServerStandard",
			InstallationType: "Server",
			DisplayVersion:   "21H2",
			MajorVersion:     10,
			MinorVersion:     0,
			BuildNumber:      20348,
			UBR:              2227,
			Architecture:     "x64",
			ProductType:      "ServerNT",
			BuildLabEx:       "20348.1.amd64fre.fe_release.210507-1500",
		}
	case "windows_server_2025", "server_2025", "win2025":
		return OSProfile{
			ID:               "windows_server_2025",
			ProductName:      "Windows Server 2025 Standard",
			EditionID:        "ServerStandard",
			InstallationType: "Server",
			DisplayVersion:   "24H2",
			MajorVersion:     10,
			MinorVersion:     0,
			BuildNumber:      26100,
			UBR:              2314,
			Architecture:     "x64",
			ProductType:      "ServerNT",
			BuildLabEx:       "26100.1.amd64fre.ge_release.240331-1435",
		}
	default:
		return OSProfile{
			ID:               "windows_10_22h2",
			ProductName:      "Windows 10 Pro",
			EditionID:        "Professional",
			InstallationType: "Client",
			DisplayVersion:   "22H2",
			MajorVersion:     10,
			MinorVersion:     0,
			BuildNumber:      19045,
			UBR:              3636,
			Architecture:     "x64",
			ProductType:      "WinNT",
			BuildLabEx:       "19041.1.amd64fre.vb_release.191206-1406",
		}
	}
}

func (s *WindowsState) effectiveHardware() HardwareProfile {
	seedKey := s.ComputerName + "|" + s.DNSDomain + "|" + s.IP
	def := BuiltinHardwareProfile(s.Hardware.Preset, seedKey)
	hw := s.Hardware
	if hw.Preset == "" {
		hw.Preset = def.Preset
	}
	if hw.CPUs <= 0 {
		hw.CPUs = def.CPUs
	}
	if hw.Cores <= 0 {
		hw.Cores = hw.CPUs
	}
	if hw.Sockets <= 0 {
		hw.Sockets = def.Sockets
	}
	if hw.CPUModel == "" {
		hw.CPUModel = def.CPUModel
	}
	if hw.MemoryMB == 0 {
		hw.MemoryMB = def.MemoryMB
	}
	if hw.Manufacturer == "" {
		hw.Manufacturer = def.Manufacturer
	}
	if hw.Model == "" {
		hw.Model = def.Model
	}
	if hw.SerialNumber == "" {
		hw.SerialNumber = def.SerialNumber
	}
	if hw.UUID == "" {
		hw.UUID = def.UUID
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
	if hw.BoardProduct == "" {
		hw.BoardProduct = def.BoardProduct
	}
	if hw.ChassisCode == 0 {
		hw.ChassisCode = def.ChassisCode
	}
	if hw.AssetTag == "" {
		hw.AssetTag = def.AssetTag
	}
	if hw.Virtualized == nil {
		hw.Virtualized = def.Virtualized
	}
	if hw.UEFI == nil {
		hw.UEFI = def.UEFI
	}
	if hw.SecureBoot == nil {
		hw.SecureBoot = def.SecureBoot
	}
	return hw
}

func (s *WindowsState) effectiveSecureBoot() bool {
	hw := s.effectiveHardware()
	return hw.SecureBoot != nil && *hw.SecureBoot
}

func (s *WindowsState) effectiveInterfaces(fallbackIP string) []NetworkInterface {
	ip := s.IP
	if ip == "" {
		ip = fallbackIP
	}
	if len(s.Network.Interfaces) == 0 {
		addrs := []string{}
		if ip != "" {
			addrs = append(addrs, ip+"/16")
		}
		return []NetworkInterface{
			{
				Name:          "Ethernet0",
				Description:   "Intel(R) PRO/1000 MT Network Connection",
				DriverVersion: "12.19.1.37",
				Manufacturer:  "Intel Corporation",
				GUID:          deterministicWinGUID(s.ComputerName + "|" + ip + "|Ethernet0"),
				Addresses:     addrs,
				MAC:           deterministicWinMAC(s.ComputerName + "|" + ip + "|Ethernet0"),
				MTU:           1500,
				Physical:      boolPtr(true),
				Enabled:       boolPtr(true),
			},
		}
	}
	out := make([]NetworkInterface, 0, len(s.Network.Interfaces))
	for i, nic := range s.Network.Interfaces {
		if nic.Name == "" {
			nic.Name = fmt.Sprintf("Ethernet%d", i)
		}
		if nic.Description == "" {
			nic.Description = "Intel(R) PRO/1000 MT Network Connection"
		}
		if nic.DriverVersion == "" {
			nic.DriverVersion = "12.19.1.37"
		}
		if nic.Manufacturer == "" {
			nic.Manufacturer = "Intel Corporation"
		}
		if nic.GUID == "" {
			nic.GUID = deterministicWinGUID(s.ComputerName + "|" + ip + "|" + nic.Name)
		}
		if len(nic.Addresses) == 0 && i == 0 && ip != "" {
			nic.Addresses = []string{ip + "/16"}
		}
		if nic.MAC == "" {
			nic.MAC = deterministicWinMAC(s.ComputerName + "|" + ip + "|" + nic.Name)
		}
		if nic.MTU == 0 {
			nic.MTU = 1500
		}
		if nic.Physical == nil {
			nic.Physical = boolPtr(true)
		}
		if nic.Enabled == nil {
			nic.Enabled = boolPtr(true)
		}
		out = append(out, nic)
	}
	return out
}

func (s *WindowsState) effectiveDNS() DNSConfig {
	dns := s.Network.DNS
	if len(dns.Nameservers) == 0 {
		dns.Nameservers = []string{"10.10.0.1"}
	}
	if len(dns.Search) == 0 && s.DNSDomain != "" {
		dns.Search = []string{s.DNSDomain}
	}
	return dns
}

func (s *WindowsState) effectiveVolumes() []VolumeConfig {
	if len(s.Storage.Volumes) == 0 {
		return []VolumeConfig{
			{
				DriveLetter: "C:",
				Label:       "OS",
				FileSystem:  "NTFS",
				SizeGB:      120,
				FreeGB:      64,
				DriveType:   3,
			},
		}
	}
	out := make([]VolumeConfig, 0, len(s.Storage.Volumes))
	for _, v := range s.Storage.Volumes {
		dl := strings.ToUpper(strings.TrimSpace(v.DriveLetter))
		if dl == "" {
			continue
		}
		if len(dl) == 1 {
			dl += ":"
		}
		v.DriveLetter = dl
		if v.FileSystem == "" {
			v.FileSystem = "NTFS"
		}
		if v.SizeGB == 0 {
			v.SizeGB = 120
		}
		if v.FreeGB == 0 || v.FreeGB > v.SizeGB {
			v.FreeGB = v.SizeGB / 2
		}
		if v.DriveType == 0 {
			v.DriveType = 3
		}
		out = append(out, v)
	}
	return out
}

func (s *WindowsState) effectiveBootTime() time.Time {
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
	if strings.TrimSpace(s.Clock.Uptime) != "" {
		if d, err := parseFlexibleDuration(s.Clock.Uptime); err == nil && d > 0 {
			return now.Add(-d)
		}
	}
	if !s.BootTime.IsZero() {
		return s.BootTime.UTC()
	}
	return now.Add(-2 * time.Hour)
}

func (s *WindowsState) effectiveDefender() DefenderConfig {
	d := s.Security.Defender
	if d.Enabled == nil {
		d.Enabled = boolPtr(s.ServiceRunning("WinDefend"))
	}
	if d.RealTimeProtection == nil {
		d.RealTimeProtection = boolPtr(*d.Enabled)
	}
	if d.ProductName == "" {
		d.ProductName = "Windows Defender"
	}
	if d.AVSignatureVersion == "" {
		d.AVSignatureVersion = "1.403.1120.0"
	}
	if d.EngineVersion == "" {
		d.EngineVersion = "1.1.23110.2"
	}
	if d.ProductVersion == "" {
		d.ProductVersion = "4.18.23110.3"
	}
	if d.LastUpdated == "" {
		d.LastUpdated = "2024-01-15T12:00:00Z"
	}
	return d
}

func (s *WindowsState) effectiveFirewall() FirewallConfig {
	fw := s.Security.Firewall
	if fw.Enabled == nil {
		fw.Enabled = boolPtr(true)
	}
	if fw.ProductName == "" {
		fw.ProductName = "Windows Firewall"
	}
	return fw
}

// FullVersionString returns e.g. "10.0.19045.3636".
func (p OSProfile) FullVersionString() string {
	return fmt.Sprintf("%d.%d.%d.%d", p.MajorVersion, p.MinorVersion, p.BuildNumber, p.UBR)
}

// FindUser performs case-insensitive lookup of a local user account.
func (s *WindowsState) FindUser(username string) (*UserAccount, bool) {
	u := strings.TrimSpace(username)
	if idx := strings.LastIndex(u, `\`); idx >= 0 {
		u = u[idx+1:]
	}
	if idx := strings.Index(u, "@"); idx >= 0 {
		u = u[:idx]
	}
	for i := range s.Users {
		if strings.EqualFold(s.Users[i].Username, u) {
			return &s.Users[i], true
		}
	}
	return nil, false
}

// IsAdmin reports whether username belongs to the local Administrators group.
func (s *WindowsState) IsAdmin(username string) bool {
	u, ok := s.FindUser(username)
	if !ok || !u.Enabled {
		return false
	}
	if u.RID == 500 || strings.EqualFold(u.Username, "Administrator") {
		return true
	}
	for _, g := range u.Groups {
		if strings.EqualFold(g, "Administrators") {
			return true
		}
	}
	return false
}

// CanAccessAdminRemote checks if username has elevated remote administrative token
// (accounting for UAC LocalAccountTokenFilterPolicy when configured).
func (s *WindowsState) CanAccessAdminRemote(username string) bool {
	u, ok := s.FindUser(username)
	if !ok || !u.Enabled {
		return false
	}
	if !s.IsAdmin(u.Username) {
		return false
	}
	// Built-in Administrator (RID 500) is exempt from UAC remote token filtering.
	if s.SMB.UACRemoteFilter && u.RID != 500 && !strings.EqualFold(u.Username, "Administrator") {
		return false
	}
	return true
}

// FindService performs case-insensitive lookup of a Windows service.
func (s *WindowsState) FindService(name string) (*ServiceEntry, bool) {
	for i := range s.Services {
		if strings.EqualFold(s.Services[i].Name, name) {
			return &s.Services[i], true
		}
	}
	return nil, false
}

// ServiceRunning reports whether a named Windows service is currently running.
func (s *WindowsState) ServiceRunning(name string) bool {
	svc, ok := s.FindService(name)
	return ok && strings.EqualFold(svc.State, "running")
}

// AppendEvent appends a simulated Windows Event Log record (capped at 500 recent events).
func (s *WindowsState) AppendEvent(channel string, eventID uint32, provider, message string) {
	s.NextEventID++
	s.EventLogs = append(s.EventLogs, EventLogEntry{
		RecordID:  s.NextEventID,
		Channel:   channel,
		EventID:   eventID,
		Provider:  provider,
		Message:   message,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
	if len(s.EventLogs) > 500 {
		s.EventLogs = s.EventLogs[len(s.EventLogs)-500:]
	}
}

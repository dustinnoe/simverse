package macos

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"path"
	"sort"
	"strings"
)

// OSProfile captures macOS release, Darwin kernel, and Apple hardware metadata.
type OSProfile struct {
	Name            string `json:"name"`
	ProductName     string `json:"product_name"`
	ProductVersion  string `json:"product_version"`
	BuildVersion    string `json:"build_version"`
	ModelName       string `json:"model_name"`
	ModelIdentifier string `json:"model_identifier"`
	Chip            string `json:"chip"`
	CPUCores        int    `json:"cpu_cores"`
	PerfCores       int    `json:"perf_cores,omitempty"`
	EffCores        int    `json:"eff_cores,omitempty"`
	ProcessorSpeed  string `json:"processor_speed,omitempty"`
	Memory          string `json:"memory"`
	MemoryKB        int    `json:"memory_kb"`
	Arch            string `json:"arch"`
	DarwinRelease   string `json:"darwin_release"`
	DarwinVersion   string `json:"darwin_version"`
	BootROMVersion  string `json:"boot_rom_version"`
	SSHBanner       string `json:"ssh_banner"`
}

// UserAccount represents a macOS local Open Directory user account.
type UserAccount struct {
	Username       string   `json:"username"`
	Password       string   `json:"password,omitempty"`
	RealName       string   `json:"real_name,omitempty"`
	UID            int      `json:"uid"`
	GID            int      `json:"gid"`
	Home           string   `json:"home"`
	Shell          string   `json:"shell"`
	Groups         []string `json:"groups,omitempty"`
	AuthorizedKeys []string `json:"authorized_keys,omitempty"`
	Locked         bool     `json:"locked,omitempty"`
	Admin          bool     `json:"admin,omitempty"`
}

// HomebrewPackage represents an installed Homebrew formula or cask.
type HomebrewPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Cask    bool   `json:"cask,omitempty"`
}

// Application represents an installed macOS .app bundle in /Applications.
type Application struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	BundleID     string `json:"bundle_id,omitempty"`
	Location     string `json:"location,omitempty"`
	ObtainedFrom string `json:"obtained_from,omitempty"`
	SignedBy     string `json:"signed_by,omitempty"`
	Arch         string `json:"arch,omitempty"`
}

// LaunchDaemon represents a launchd daemon or agent job.
type LaunchDaemon struct {
	Label    string `json:"label"`
	PID      int    `json:"pid"`
	Status   int    `json:"status"`
	Running  bool   `json:"running"`
	Program  string `json:"program,omitempty"`
	Path     string `json:"path,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
}

// MDMConfig represents macOS Device Enrollment Program (DEP) and MDM state.
type MDMConfig struct {
	Enrolled     bool   `json:"enrolled"`
	DEPEnrolled  bool   `json:"dep_enrolled"`
	UserApproved bool   `json:"user_approved"`
	Organization string `json:"organization,omitempty"`
	ServerURL    string `json:"server_url,omitempty"`
}

// FileEntry is the declarative seed format for virtual files.
type FileEntry struct {
	Path          string `json:"path"`
	Content       string `json:"content,omitempty"`
	ContentBase64 string `json:"content_base64,omitempty"`
	Mode          string `json:"mode,omitempty"`
	Owner         string `json:"owner,omitempty"`
	Group         string `json:"group,omitempty"`
}

// FileMetadata stores permissions and ownership for a virtual file.
type FileMetadata struct {
	Mode  uint32 `json:"mode,omitempty"`
	Owner string `json:"owner,omitempty"`
	Group string `json:"group,omitempty"`
}

// SNMPConfig configures optional net-snmp agent behavior.
type SNMPConfig struct {
	Enabled     *bool  `json:"enabled,omitempty"`
	Community   string `json:"community,omitempty"`
	SysContact  string `json:"sys_contact,omitempty"`
	SysLocation string `json:"sys_location,omitempty"`
}

// DeviceState holds the full persisted runtime state of a macOS endpoint twin.
type DeviceState struct {
	Profile       string `json:"profile"`
	Hostname      string `json:"hostname"`
	FQDN          string `json:"fqdn"`
	ComputerName  string `json:"computer_name"`
	LocalHostName string `json:"local_host_name"`
	IP            string `json:"ip"`
	MACAddress    string `json:"mac_address"`
	SerialNumber  string `json:"serial_number"`
	HardwareUUID  string `json:"hardware_uuid"`

	OS OSProfile `json:"os"`

	SSHEnabled     bool   `json:"ssh_enabled"`
	SSHBanner      string `json:"ssh_banner"`
	AllowPasswords bool   `json:"allow_passwords"`

	VNCEnabled   bool   `json:"vnc_enabled"`
	VNCPassword  string `json:"vnc_password"`
	VNCAllowNone bool   `json:"vnc_allow_none"`

	SNMPEnabled     bool   `json:"snmp_enabled"`
	SNMPCommunity   string `json:"snmp_community"`
	SNMPSysContact  string `json:"snmp_sys_contact"`
	SNMPSysLocation string `json:"snmp_sys_location"`

	FileVaultEnabled    bool `json:"filevault_enabled"`
	SIPEnabled          bool `json:"sip_enabled"`
	GatekeeperEnabled   bool `json:"gatekeeper_enabled"`
	FirewallEnabled     bool `json:"firewall_enabled"`
	FirewallStealthMode bool `json:"firewall_stealth_mode"`

	MDM MDMConfig `json:"mdm"`

	Users         []UserAccount             `json:"users"`
	Packages      []HomebrewPackage         `json:"packages"`
	PkgutilPkgs   []string                  `json:"pkgutil_pkgs"`
	Applications  []Application             `json:"applications"`
	LaunchDaemons []LaunchDaemon            `json:"launch_daemons"`
	Defaults      map[string]map[string]any `json:"defaults"`
	Files         map[string]string         `json:"files"`
	FileMeta      map[string]FileMetadata   `json:"file_meta"`
	Env           map[string]string         `json:"env"`
	NextPID       int                       `json:"next_pid"`
}

// BuiltinOSProfile resolves a named macOS profile (defaulting to macos_sequoia).
func BuiltinOSProfile(name string) OSProfile {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "macos_sonoma", "sonoma", "macos_14", "14":
		return OSProfile{
			Name:            "macos_sonoma",
			ProductName:     "macOS",
			ProductVersion:  "14.7.2",
			BuildVersion:    "23H311",
			ModelName:       "MacBook Pro",
			ModelIdentifier: "Mac14,9",
			Chip:            "Apple M2 Pro",
			CPUCores:        12,
			PerfCores:       8,
			EffCores:        4,
			Memory:          "16 GB",
			MemoryKB:        16 * 1024 * 1024,
			Arch:            "arm64",
			DarwinRelease:   "23.6.0",
			DarwinVersion:   "Darwin Kernel Version 23.6.0: Thu Dec 19 20:44:10 PST 2024; root:xnu-10063.141.1.702.7~1/RELEASE_ARM64_T6020",
			BootROMVersion:  "10151.140.19",
			SSHBanner:       "SSH-2.0-OpenSSH_9.8",
		}
	case "macos_ventura", "ventura", "macos_13", "13":
		return OSProfile{
			Name:            "macos_ventura",
			ProductName:     "macOS",
			ProductVersion:  "13.7.2",
			BuildVersion:    "22H313",
			ModelName:       "Mac Studio",
			ModelIdentifier: "Mac13,1",
			Chip:            "Apple M1 Max",
			CPUCores:        10,
			PerfCores:       8,
			EffCores:        2,
			Memory:          "32 GB",
			MemoryKB:        32 * 1024 * 1024,
			Arch:            "arm64",
			DarwinRelease:   "22.6.0",
			DarwinVersion:   "Darwin Kernel Version 22.6.0: Thu Dec  5 23:47:17 PST 2024; root:xnu-8796.141.3.709.7~1/RELEASE_ARM64_T6000",
			BootROMVersion:  "8422.141.2",
			SSHBanner:       "SSH-2.0-OpenSSH_9.8",
		}
	case "macos_intel", "intel", "x86_64", "macbookpro16,1":
		return OSProfile{
			Name:            "macos_intel",
			ProductName:     "macOS",
			ProductVersion:  "14.7.2",
			BuildVersion:    "23H311",
			ModelName:       "MacBook Pro",
			ModelIdentifier: "MacBookPro16,1",
			Chip:            "8-Core Intel Core i9",
			CPUCores:        8,
			ProcessorSpeed:  "2.3 GHz",
			Memory:          "16 GB",
			MemoryKB:        16 * 1024 * 1024,
			Arch:            "x86_64",
			DarwinRelease:   "23.6.0",
			DarwinVersion:   "Darwin Kernel Version 23.6.0: Thu Dec 19 20:44:10 PST 2024; root:xnu-10063.141.1.702.7~1/RELEASE_X86_64",
			BootROMVersion:  "2069.0.0.0.0 (iBridge: 21.16.6074.0.0,0)",
			SSHBanner:       "SSH-2.0-OpenSSH_9.8",
		}
	default:
		return OSProfile{
			Name:            "macos_sequoia",
			ProductName:     "macOS",
			ProductVersion:  "15.2",
			BuildVersion:    "24C101",
			ModelName:       "MacBook Pro",
			ModelIdentifier: "Mac15,6",
			Chip:            "Apple M3 Pro",
			CPUCores:        12,
			PerfCores:       6,
			EffCores:        6,
			Memory:          "18 GB",
			MemoryKB:        18 * 1024 * 1024,
			Arch:            "arm64",
			DarwinRelease:   "24.2.0",
			DarwinVersion:   "Darwin Kernel Version 24.2.0: Fri Dec  6 19:01:59 PST 2024; root:xnu-11215.61.5~2/RELEASE_ARM64_T6030",
			BootROMVersion:  "11881.61.3",
			SSHBanner:       "SSH-2.0-OpenSSH_9.8",
		}
	}
}

func defaultHomebrewPackages() []HomebrewPackage {
	return []HomebrewPackage{
		{Name: "ca-certificates", Version: "2024-11-26"},
		{Name: "git", Version: "2.47.1"},
		{Name: "jq", Version: "1.7.1"},
		{Name: "openssl@3", Version: "3.4.0"},
		{Name: "python@3.12", Version: "3.12.8"},
		{Name: "wget", Version: "1.25.0"},
	}
}

func defaultApplications(arch string) []Application {
	kind := "Universal"
	if arch == "x86_64" {
		kind = "Intel"
	}
	return []Application{
		{
			Name:         "Safari",
			Version:      "18.2",
			BundleID:     "com.apple.Safari",
			Location:     "/Applications/Safari.app",
			ObtainedFrom: "Apple",
			SignedBy:     "Software Signing, Apple Code Signing Certification Authority, Apple Root CA",
			Arch:         kind,
		},
		{
			Name:         "System Settings",
			Version:      "15.0",
			BundleID:     "com.apple.systempreferences",
			Location:     "/System/Applications/System Settings.app",
			ObtainedFrom: "Apple",
			SignedBy:     "Software Signing, Apple Code Signing Certification Authority, Apple Root CA",
			Arch:         kind,
		},
		{
			Name:         "Terminal",
			Version:      "2.14",
			BundleID:     "com.apple.Terminal",
			Location:     "/System/Applications/Utilities/Terminal.app",
			ObtainedFrom: "Apple",
			SignedBy:     "Software Signing, Apple Code Signing Certification Authority, Apple Root CA",
			Arch:         kind,
		},
		{
			Name:         "Visual Studio Code",
			Version:      "1.96.2",
			BundleID:     "com.microsoft.VSCode",
			Location:     "/Applications/Visual Studio Code.app",
			ObtainedFrom: "Identified Developer",
			SignedBy:     "Developer ID Application: Microsoft Corporation (UBF8T346G9)",
			Arch:         kind,
		},
	}
}

func defaultPkgutilPackages() []string {
	return []string{
		"com.apple.pkg.CLTools_Executables",
		"com.apple.pkg.CLTools_SDK_macOS15",
		"com.apple.pkg.CoreTypes",
		"com.apple.pkg.MRTConfigData_10_15.16U4241",
		"com.apple.pkg.XProtectPayloads_10_15.16U4241",
		"com.apple.pkg.XProtectPlistConfigData_10_15.16U4241",
	}
}

func defaultLaunchDaemons(sshEnabled, vncEnabled, firewallEnabled, snmpEnabled bool) []LaunchDaemon {
	daemons := []LaunchDaemon{
		{
			Label:   "com.apple.syslogd",
			PID:     124,
			Status:  0,
			Running: true,
			Program: "/usr/sbin/syslogd",
			Path:    "/System/Library/LaunchDaemons/com.apple.syslogd.plist",
		},
		{
			Label:   "com.apple.WindowServer",
			PID:     172,
			Status:  0,
			Running: true,
			Program: "/System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer",
			Path:    "/System/Library/LaunchDaemons/com.apple.WindowServer.plist",
		},
		{
			Label:   "com.apple.mDNSResponder",
			PID:     198,
			Status:  0,
			Running: true,
			Program: "/usr/sbin/mDNSResponder",
			Path:    "/System/Library/LaunchDaemons/com.apple.mDNSResponder.plist",
		},
		{
			Label:   "com.apple.alf",
			PID:     256,
			Status:  0,
			Running: firewallEnabled,
			Program: "/usr/libexec/ApplicationFirewall/socketfilterfw",
			Path:    "/System/Library/LaunchDaemons/com.apple.alf.agent.plist",
		},
		{
			Label:   "com.apple.mdmclient.daemon",
			PID:     310,
			Status:  0,
			Running: true,
			Program: "/usr/libexec/mdmclient",
			Path:    "/System/Library/LaunchDaemons/com.apple.mdmclient.daemon.plist",
		},
		{
			Label:   "com.openssh.sshd",
			PID:     412,
			Status:  0,
			Running: sshEnabled,
			Program: "/usr/sbin/sshd",
			Path:    "/System/Library/LaunchDaemons/ssh.plist",
		},
		{
			Label:   "com.apple.screensharing",
			PID:     438,
			Status:  0,
			Running: vncEnabled,
			Program: "/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd",
			Path:    "/System/Library/LaunchDaemons/com.apple.screensharing.plist",
		},
		{
			Label:   "org.net-snmp.snmpd",
			PID:     512,
			Status:  0,
			Running: snmpEnabled,
			Program: "/usr/sbin/snmpd",
			Path:    "/System/Library/LaunchDaemons/org.net-snmp.snmpd.plist",
		},
	}
	for i := range daemons {
		if !daemons[i].Running {
			daemons[i].PID = 0
		}
	}
	return daemons
}

func defaultDefaultsDomains(firewallEnabled, stealthMode bool) map[string]map[string]any {
	fwState := 0
	if firewallEnabled {
		fwState = 1
	}
	stealth := 0
	if stealthMode {
		stealth = 1
	}
	return map[string]map[string]any{
		"com.apple.alf": {
			"globalstate":    fwState,
			"stealthenabled": stealth,
			"loggingenabled": 1,
		},
		"com.apple.loginwindow": {
			"GuestEnabled":         false,
			"SHOWFULLNAME":         true,
			"DisableConsoleAccess": true,
		},
		"com.apple.screensaver": {
			"askForPassword":      1,
			"askForPasswordDelay": 0,
			"idleTime":            600,
		},
		"com.apple.SoftwareUpdate": {
			"AutomaticCheckEnabled":             true,
			"AutomaticDownload":                 true,
			"AutomaticallyInstallMacOSUpdates":  true,
			"CriticalUpdateInstall":             true,
		},
		"NSGlobalDomain": {
			"AppleShowAllExtensions": true,
			"AppleInterfaceStyle":    "Dark",
		},
	}
}

func deterministicAppleSerial(seed string) string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789"
	sum := sha256.Sum256([]byte("macos-serial|" + seed))
	var b strings.Builder
	b.Grow(10)
	for i := 0; i < 10; i++ {
		b.WriteByte(alphabet[int(sum[i])%len(alphabet)])
	}
	return b.String()
}

func deterministicUUID(seed string) string {
	sum := sha256.Sum256([]byte("macos-uuid|" + seed))
	sum[6] = (sum[6] & 0x0f) | 0x40
	sum[8] = (sum[8] & 0x3f) | 0x80
	h := strings.ToUpper(hex.EncodeToString(sum[:16]))
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

func deterministicMAC(seed string) string {
	sum := sha256.Sum256([]byte("macos-mac|" + seed))
	// Apple-like locally administered unicast MAC (a4:83:e7 prefix or deterministic locally administered)
	return fmt.Sprintf("a4:83:e7:%02x:%02x:%02x", sum[0], sum[1], sum[2])
}

func deterministicLinkLocal(mac string) string {
	sum := sha256.Sum256([]byte("macos-ll|" + mac))
	a := binary.BigEndian.Uint16(sum[0:2])
	b := binary.BigEndian.Uint16(sum[2:4])
	c := binary.BigEndian.Uint16(sum[4:6])
	d := binary.BigEndian.Uint16(sum[6:8])
	return fmt.Sprintf("fe80::%x:%x:%x:%x", a, b, c, d)
}

func (st *DeviceState) findUser(username string) (*UserAccount, int) {
	for i := range st.Users {
		if st.Users[i].Username == username {
			return &st.Users[i], i
		}
	}
	return nil, -1
}

func (st *DeviceState) findDaemon(label string) (*LaunchDaemon, int) {
	for i := range st.LaunchDaemons {
		if st.LaunchDaemons[i].Label == label {
			return &st.LaunchDaemons[i], i
		}
	}
	return nil, -1
}

func (st *DeviceState) effectiveProfile() OSProfile {
	if st.OS.ProductVersion != "" && st.OS.BuildVersion != "" && st.OS.DarwinRelease != "" {
		return st.OS
	}
	return BuiltinOSProfile(st.Profile)
}

func (st *DeviceState) sysDescr() string {
	p := st.effectiveProfile()
	host := st.FQDN
	if host == "" {
		host = st.Hostname
	}
	return fmt.Sprintf("Darwin %s %s %s %s", host, p.DarwinRelease, p.DarwinVersion, p.Arch)
}

// NormalizePath cleans a POSIX path relative to cwd.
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
	return path.Clean(cwd + "/" + t)
}

func (st *DeviceState) systemVersionPlist() string {
	p := st.effectiveProfile()
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>BuildID</key>
	<string>%s</string>
	<key>ProductBuildVersion</key>
	<string>%s</string>
	<key>ProductCopyright</key>
	<string>1983-2025 Apple Inc.</string>
	<key>ProductName</key>
	<string>%s</string>
	<key>ProductUserVisibleVersion</key>
	<string>%s</string>
	<key>ProductVersion</key>
	<string>%s</string>
</dict>
</plist>
`, st.HardwareUUID, p.BuildVersion, p.ProductName, p.ProductVersion, p.ProductVersion)
}

func daemonPlistXML(d LaunchDaemon) string {
	prog := d.Program
	if prog == "" {
		prog = "/usr/libexec/" + d.Label
	}
	runAtLoad := "<true/>"
	if d.Disabled {
		runAtLoad = "<false/>"
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>Program</key>
	<string>%s</string>
	<key>RunAtLoad</key>
	%s
</dict>
</plist>
`, d.Label, prog, runAtLoad)
}

func (st *DeviceState) synthesizedFiles() map[string]string {
	out := make(map[string]string, len(st.Files)+16)
	out["/System/Library/CoreServices/SystemVersion.plist"] = st.systemVersionPlist()
	out["/etc/hosts"] = fmt.Sprintf("##\n# Host Database\n##\n127.0.0.1\tlocalhost\n255.255.255.255\tbroadcasthost\n::1             localhost\n%s\t%s %s\n", st.IP, st.FQDN, st.Hostname)
	out["/etc/resolv.conf"] = "nameserver 127.0.0.53\n"
	pwAuth := "yes"
	if !st.AllowPasswords {
		pwAuth = "no"
	}
	out["/etc/ssh/sshd_config"] = fmt.Sprintf("# macOS OpenSSH configuration\nPort 22\nPasswordAuthentication %s\nPubkeyAuthentication yes\nPermitRootLogin yes\nUsePAM yes\n", pwAuth)

	for _, u := range st.Users {
		if len(u.AuthorizedKeys) > 0 && u.Home != "" {
			out[path.Clean(u.Home+"/.ssh/authorized_keys")] = strings.Join(u.AuthorizedKeys, "\n") + "\n"
		}
	}
	for _, d := range st.LaunchDaemons {
		p := d.Path
		if p == "" {
			p = "/Library/LaunchDaemons/" + d.Label + ".plist"
		}
		out[p] = daemonPlistXML(d)
	}
	for k, v := range st.Files {
		out[NormalizePath("/", k)] = v
	}
	return out
}

func (st *DeviceState) sortedAppNames() []string {
	seen := make(map[string]bool, len(st.Applications))
	var names []string
	for _, app := range st.Applications {
		name := strings.TrimSpace(app.Name)
		if name == "" {
			continue
		}
		if !strings.HasSuffix(name, ".app") {
			name += ".app"
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func cloneState(st DeviceState) DeviceState {
	cp := st
	cp.Users = append([]UserAccount(nil), st.Users...)
	for i := range cp.Users {
		cp.Users[i].Groups = append([]string(nil), st.Users[i].Groups...)
		cp.Users[i].AuthorizedKeys = append([]string(nil), st.Users[i].AuthorizedKeys...)
	}
	cp.Packages = append([]HomebrewPackage(nil), st.Packages...)
	cp.PkgutilPkgs = append([]string(nil), st.PkgutilPkgs...)
	cp.Applications = append([]Application(nil), st.Applications...)
	cp.LaunchDaemons = append([]LaunchDaemon(nil), st.LaunchDaemons...)
	if st.Defaults != nil {
		cp.Defaults = make(map[string]map[string]any, len(st.Defaults))
		for dom, kv := range st.Defaults {
			m := make(map[string]any, len(kv))
			for k, v := range kv {
				m[k] = v
			}
			cp.Defaults[dom] = m
		}
	}
	if st.Files != nil {
		cp.Files = make(map[string]string, len(st.Files))
		for k, v := range st.Files {
			cp.Files[k] = v
		}
	}
	if st.FileMeta != nil {
		cp.FileMeta = make(map[string]FileMetadata, len(st.FileMeta))
		for k, v := range st.FileMeta {
			cp.FileMeta[k] = v
		}
	}
	if st.Env != nil {
		cp.Env = make(map[string]string, len(st.Env))
		for k, v := range st.Env {
			cp.Env[k] = v
		}
	}
	return cp
}

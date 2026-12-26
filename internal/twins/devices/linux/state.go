package linux

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

// OSProfile captures Linux distribution and kernel metadata exposed via
// /etc/os-release, uname, SSH banners, and package manager defaults.
type OSProfile struct {
	ID            string `json:"id" yaml:"id"`
	PrettyName    string `json:"pretty_name" yaml:"pretty_name"`
	Name          string `json:"name" yaml:"name"`
	VersionID     string `json:"version_id" yaml:"version_id"`
	Version       string `json:"version" yaml:"version"`
	VersionCode   string `json:"version_codename,omitempty" yaml:"version_codename,omitempty"`
	IDLike        string `json:"id_like,omitempty" yaml:"id_like,omitempty"`
	KernelRelease string `json:"kernel_release" yaml:"kernel_release"`
	KernelVersion string `json:"kernel_version" yaml:"kernel_version"`
	Arch          string `json:"arch" yaml:"arch"`
	PkgManager    string `json:"pkg_manager" yaml:"pkg_manager"` // dpkg | rpm
	SSHBanner     string `json:"ssh_banner" yaml:"ssh_banner"`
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
	Name        string `json:"name" yaml:"name"`
	Version     string `json:"version" yaml:"version"`
	Arch        string `json:"arch,omitempty" yaml:"arch,omitempty"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
}

// ProcessEntry models a running Linux process shown by ps.
type ProcessEntry struct {
	PID     int    `json:"pid" yaml:"pid"`
	User    string `json:"user" yaml:"user"`
	Command string `json:"command" yaml:"command"`
}

// PortEntry models a listening socket displayed by ss / netstat.
type PortEntry struct {
	Proto   string `json:"proto" yaml:"proto"` // tcp | udp
	Addr    string `json:"addr" yaml:"addr"`   // 0.0.0.0 | 127.0.0.1
	Port    int    `json:"port" yaml:"port"`
	Process string `json:"process,omitempty" yaml:"process,omitempty"`
	PID     int    `json:"pid,omitempty" yaml:"pid,omitempty"`
}

// FileEntry seeds a virtual file from YAML/JSON scenarios.
type FileEntry struct {
	Path    string `json:"path" yaml:"path"`
	Content string `json:"content" yaml:"content"`
}

// DeviceState holds persistent state for a Linux server/workstation twin.
type DeviceState struct {
	Hostname       string            `json:"hostname"`
	FQDN           string            `json:"fqdn"`
	IP             string            `json:"ip"`
	OS             OSProfile         `json:"os"`
	SSHEnabled     bool              `json:"ssh_enabled"`
	SSHBanner      string            `json:"ssh_banner"`
	AllowPasswords bool              `json:"allow_passwords"`
	Users          []UserAccount     `json:"users"`
	Services       []ServiceEntry    `json:"services"`
	Packages       []PackageEntry    `json:"packages"`
	Processes      []ProcessEntry    `json:"processes"`
	ListeningPorts []PortEntry       `json:"listening_ports"`
	Files          map[string]string `json:"files"`
	AuthLog        []string          `json:"auth_log"`
	Env            map[string]string `json:"env,omitempty"`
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
		// Match ssh <-> sshd transparently.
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
	return b.String()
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

func (s *DeviceState) synthesizeGroup() string {
	members := make(map[string][]string)
	for _, u := range s.Users {
		for _, g := range u.Groups {
			members[g] = append(members[g], u.Username)
		}
	}
	names := make([]string, 0, len(members))
	for g := range members {
		names = append(names, g)
	}
	sort.Strings(names)

	var b strings.Builder
	gid := 100
	for _, g := range names {
		id := gid
		gid++
		switch g {
		case "root":
			id = 0
		case "wheel":
			id = 10
		case "sudo":
			id = 27
		}
		fmt.Fprintf(&b, "%s:x:%d:%s\n", g, id, strings.Join(members[g], ","))
	}
	return b.String()
}

// readFile returns a virtual file's content, checking explicit state files first
// and falling back to dynamically synthesized standard Linux system files.
func (s *DeviceState) readFile(p string) (string, bool) {
	norm := NormalizePath("/", p)
	if s.Files != nil {
		if v, ok := s.Files[norm]; ok {
			return v, true
		}
	}
	switch norm {
	case "/etc/os-release", "/usr/lib/os-release":
		return s.synthesizeOSRelease(), true
	case "/etc/hostname":
		return s.Hostname + "\n", true
	case "/etc/hosts":
		return fmt.Sprintf("127.0.0.1\tlocalhost\n%s\t%s %s\n", s.IP, s.FQDN, s.Hostname), true
	case "/etc/passwd":
		return s.synthesizePasswd(), true
	case "/etc/group":
		return s.synthesizeGroup(), true
	case "/proc/version":
		return fmt.Sprintf("Linux version %s (gcc) %s\n", s.OS.KernelRelease, s.OS.KernelVersion), true
	case "/var/log/auth.log", "/var/log/secure":
		if len(s.AuthLog) == 0 {
			return "", true
		}
		return strings.Join(s.AuthLog, "\n") + "\n", true
	}
	return "", false
}

// allFiles returns a merged map of all explicit and synthesized file paths.
func (s *DeviceState) allFiles() map[string]string {
	out := map[string]string{
		"/etc/os-release": s.synthesizeOSRelease(),
		"/etc/hostname":   s.Hostname + "\n",
		"/etc/hosts":      fmt.Sprintf("127.0.0.1\tlocalhost\n%s\t%s %s\n", s.IP, s.FQDN, s.Hostname),
		"/etc/passwd":     s.synthesizePasswd(),
		"/etc/group":      s.synthesizeGroup(),
		"/proc/version":   fmt.Sprintf("Linux version %s (gcc) %s\n", s.OS.KernelRelease, s.OS.KernelVersion),
		"/var/log/auth.log": func() string {
			if len(s.AuthLog) == 0 {
				return ""
			}
			return strings.Join(s.AuthLog, "\n") + "\n"
		}(),
	}
	for k, v := range s.Files {
		out[NormalizePath("/", k)] = v
	}
	return out
}

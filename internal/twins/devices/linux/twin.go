package linux

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/sshserver"
	"github.com/dustinnoe/simverse/internal/store"
	"golang.org/x/crypto/ssh"
)

// Twin implements a lightweight stateful Linux host DeviceTwin over SSH (:22).
// State is stored in the unified Simverse store so snapshots, rollbacks, and resets
// capture user lockouts, service toggles, process kills, and filesystem edits atomically.
type Twin struct {
	id          string
	ip          netip.Addr
	hostname    string
	store       *store.Store
	repo        *store.RecordRepository
	startedAt   time.Time
	hostSigners []ssh.Signer

	mu              sync.Mutex
	onServiceChange func()
}

// New creates a new Linux server twin with an Ubuntu 24.04 LTS baseline.
func New(id string, ip netip.Addr, hostname string, st *store.Store) *Twin {
	var signers []ssh.Signer
	if _, priv, err := ed25519.GenerateKey(rand.Reader); err == nil {
		if s, err := ssh.NewSignerFromKey(priv); err == nil {
			signers = append(signers, s)
		}
	}
	if priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err == nil {
		if s, err := ssh.NewSignerFromKey(priv); err == nil {
			signers = append(signers, s)
		}
	}
	if priv, err := rsa.GenerateKey(rand.Reader, 2048); err == nil {
		if s, err := ssh.NewSignerFromKey(priv); err == nil {
			signers = append(signers, s)
		}
	}

	t := &Twin{
		id:          id,
		ip:          ip,
		hostname:    hostname,
		store:       st,
		repo:        st.NewRepository("device:" + id),
		startedAt:   time.Now().UTC(),
		hostSigners: signers,
	}
	_ = t.ensureBaseline(context.Background())
	return t
}

func (t *Twin) ID() string       { return t.id }
func (t *Twin) Vendor() string   { return "linux" }
func (t *Twin) IP() netip.Addr   { return t.ip }
func (t *Twin) Hostname() string { return t.hostname }

// SetServiceChangeHook registers a callback invoked when sshd is started or stopped.
func (t *Twin) SetServiceChangeHook(fn func()) {
	t.mu.Lock()
	t.onServiceChange = fn
	t.mu.Unlock()
}

func (t *Twin) notifyServiceChange() {
	t.mu.Lock()
	fn := t.onServiceChange
	t.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// ServiceEnabled reports which protocol listeners are active for this Linux twin.
func (t *Twin) ServiceEnabled(proto string) bool {
	if proto != "ssh" {
		return false
	}
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()
	return st.SSHEnabled
}

// HandleSNMP is unused on the lightweight Linux twin.
func (t *Twin) HandleSNMP(ctx context.Context, pdu []byte) ([]byte, error) {
	return nil, nil
}

// HandleHTTP is unused on the lightweight Linux twin.
func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	http.NotFound(w, r)
}

func defaultPackagesForProfile(profile OSProfile) []PackageEntry {
	if profile.PkgManager == "rpm" {
		return []PackageEntry{
			{Name: "bash", Version: "5.1.8-9.el9", Arch: "x86_64", Description: "The GNU Bourne Again shell"},
			{Name: "coreutils", Version: "8.32-35.el9", Arch: "x86_64", Description: "A set of basic GNU tools commonly used in shell scripts"},
			{Name: "glibc", Version: "2.34-100.el9_4.3", Arch: "x86_64", Description: "The GNU libc libraries"},
			{Name: "kernel", Version: strings.TrimSuffix(profile.KernelRelease, ".x86_64"), Arch: "x86_64", Description: "The Linux kernel"},
			{Name: "openssh-server", Version: "8.7p1-38.el9", Arch: "x86_64", Description: "An open source SSH server daemon"},
			{Name: "openssh-clients", Version: "8.7p1-38.el9", Arch: "x86_64", Description: "An open source SSH client applications"},
			{Name: "openssl", Version: "3.0.7-27.el9", Arch: "x86_64", Description: "Utilities from the general purpose cryptography library"},
			{Name: "curl", Version: "7.76.1-29.el9_4", Arch: "x86_64", Description: "A utility for getting files from remote servers"},
			{Name: "sudo", Version: "1.9.5p2-10.el9", Arch: "x86_64", Description: "Allows restricted root access for specified users"},
			{Name: "systemd", Version: "252-32.el9_4", Arch: "x86_64", Description: "System and Service Manager"},
		}
	}
	if profile.ID == "debian" {
		return []PackageEntry{
			{Name: "bash", Version: "5.2.15-2+b7", Arch: "amd64", Description: "GNU Bourne Again SHell"},
			{Name: "coreutils", Version: "9.1-1", Arch: "amd64", Description: "GNU core utilities"},
			{Name: "libc6", Version: "2.36-9+deb12u9", Arch: "amd64", Description: "GNU C Library: Shared libraries"},
			{Name: "linux-image-" + profile.KernelRelease, Version: "6.1.115-1", Arch: "amd64", Description: "Linux 6.1 for 64-bit PCs"},
			{Name: "openssh-server", Version: "1:9.2p1-2+deb12u3", Arch: "amd64", Description: "secure shell (SSH) server"},
			{Name: "openssh-client", Version: "1:9.2p1-2+deb12u3", Arch: "amd64", Description: "secure shell (SSH) client"},
			{Name: "openssl", Version: "3.0.15-1~deb12u1", Arch: "amd64", Description: "Secure Sockets Layer toolkit"},
			{Name: "curl", Version: "7.88.1-10+deb12u8", Arch: "amd64", Description: "command line tool for transferring data"},
			{Name: "sudo", Version: "1.9.13p3-1+deb12u1", Arch: "amd64", Description: "Provide limited super user privileges"},
			{Name: "systemd", Version: "252.31-1~deb12u1", Arch: "amd64", Description: "system and service manager"},
		}
	}
	if profile.VersionID == "22.04" {
		return []PackageEntry{
			{Name: "bash", Version: "5.1-6ubuntu1.1", Arch: "amd64", Description: "GNU Bourne Again SHell"},
			{Name: "coreutils", Version: "8.32-4.1ubuntu1.2", Arch: "amd64", Description: "GNU core utilities"},
			{Name: "libc6", Version: "2.35-0ubuntu3.8", Arch: "amd64", Description: "GNU C Library: Shared libraries"},
			{Name: "linux-image-" + profile.KernelRelease, Version: "5.15.0-125.135", Arch: "amd64", Description: "Signed kernel image generic"},
			{Name: "openssh-server", Version: "1:8.9p1-3ubuntu0.10", Arch: "amd64", Description: "secure shell (SSH) server"},
			{Name: "openssh-client", Version: "1:8.9p1-3ubuntu0.10", Arch: "amd64", Description: "secure shell (SSH) client"},
			{Name: "openssl", Version: "3.0.2-0ubuntu1.18", Arch: "amd64", Description: "Secure Sockets Layer toolkit"},
			{Name: "curl", Version: "7.81.0-1ubuntu1.18", Arch: "amd64", Description: "command line tool for transferring data"},
			{Name: "sudo", Version: "1.9.9-1ubuntu2.4", Arch: "amd64", Description: "Provide limited super user privileges"},
			{Name: "systemd", Version: "249.11-0ubuntu3.12", Arch: "amd64", Description: "system and service manager"},
		}
	}
	return []PackageEntry{
		{Name: "bash", Version: "5.2.21-2ubuntu4", Arch: "amd64", Description: "GNU Bourne Again SHell"},
		{Name: "coreutils", Version: "9.4-3ubuntu6", Arch: "amd64", Description: "GNU core utilities"},
		{Name: "libc6", Version: "2.39-0ubuntu8.3", Arch: "amd64", Description: "GNU C Library: Shared libraries"},
		{Name: "linux-image-" + profile.KernelRelease, Version: "6.8.0-49.49", Arch: "amd64", Description: "Signed kernel image generic"},
		{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.5", Arch: "amd64", Description: "secure shell (SSH) server"},
		{Name: "openssh-client", Version: "1:9.6p1-3ubuntu13.5", Arch: "amd64", Description: "secure shell (SSH) client"},
		{Name: "openssl", Version: "3.0.13-0ubuntu3.4", Arch: "amd64", Description: "Secure Sockets Layer toolkit"},
		{Name: "curl", Version: "8.5.0-2ubuntu10.5", Arch: "amd64", Description: "command line tool for transferring data"},
		{Name: "sudo", Version: "1.9.15p5-3ubuntu5", Arch: "amd64", Description: "Provide limited super user privileges"},
		{Name: "systemd", Version: "255.4-1ubuntu8.4", Arch: "amd64", Description: "system and service manager"},
	}
}

func (t *Twin) baselineState() DeviceState {
	shortHost := strings.SplitN(t.hostname, ".", 2)[0]
	if shortHost == "" {
		shortHost = t.id
	}
	profile := BuiltinOSProfile("ubuntu_24_04")
	return DeviceState{
		SchemaVersion:  CurrentSchemaVersion,
		Hostname:       shortHost,
		FQDN:           t.hostname,
		IP:             t.ip.String(),
		Timezone:       "Etc/UTC",
		OS:             profile,
		Hardware:       BuiltinHardwareProfile("bare_metal", t.hostname+"|"+t.ip.String()),
		Clock:          ClockConfig{Timezone: "Etc/UTC"},
		SSHEnabled:     true,
		SSHBanner:      profile.SSHBanner,
		AllowPasswords: true,
		Users: []UserAccount{
			{
				Username: "root",
				Password: "simverse",
				UID:      0,
				GID:      0,
				Home:     "/root",
				Shell:    "/bin/bash",
				Groups:   []string{"root"},
			},
			{
				Username: "ubuntu",
				Password: "simverse",
				UID:      1000,
				GID:      1000,
				Home:     "/home/ubuntu",
				Shell:    "/bin/bash",
				Groups:   []string{"ubuntu", "sudo"},
			},
		},
		Services: []ServiceEntry{
			{Name: "ssh", Description: "OpenBSD Secure Shell server", Active: "active", Enabled: "enabled", PID: 812},
			{Name: "systemd-journald", Description: "Journal Service", Active: "active", Enabled: "enabled", PID: 318},
			{Name: "cron", Description: "Regular background program processing daemon", Active: "active", Enabled: "enabled", PID: 744},
		},
		Packages: defaultPackagesForProfile(profile),
		Processes: []ProcessEntry{
			{PID: 1, PPID: 0, User: "root", Command: "/sbin/init"},
			{PID: 318, PPID: 1, User: "root", Command: "/lib/systemd/systemd-journald"},
			{PID: 744, PPID: 1, User: "root", Command: "/usr/sbin/cron -f"},
			{PID: 812, PPID: 1, User: "root", Command: "sshd: /usr/sbin/sshd -D [listener]", Exe: "/usr/sbin/sshd"},
		},
		ListeningPorts: []PortEntry{
			{Proto: "tcp", Addr: "0.0.0.0", Port: 22, Process: "sshd", PID: 812},
		},
		Files:    map[string]string{},
		FileMeta: map[string]FileMetadata{},
		AuthLog: []string{
			fmt.Sprintf("%s %s sshd[812]: Server listening on 0.0.0.0 port 22.", time.Now().UTC().Format("Jan 02 15:04:05"), shortHost),
		},
		Env: map[string]string{
			"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"LANG": "C.UTF-8",
		},
	}
}

func (t *Twin) ensureBaseline(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	var st DeviceState
	if err := t.repo.Get(ctx, "state", "current", &st); errors.Is(err, store.ErrNotFound) {
		return t.repo.Put(ctx, "state", "current", t.baselineState())
	}
	return nil
}

func (t *Twin) loadStateLocked(ctx context.Context) DeviceState {
	var st DeviceState
	if err := t.repo.Get(ctx, "state", "current", &st); err != nil {
		st = t.baselineState()
		_ = t.repo.Put(ctx, "state", "current", st)
	}
	if st.Files == nil {
		st.Files = make(map[string]string)
	}
	if st.FileMeta == nil {
		st.FileMeta = make(map[string]FileMetadata)
	}
	if st.Env == nil {
		st.Env = make(map[string]string)
	}
	return st
}

func (t *Twin) saveStateLocked(ctx context.Context, st DeviceState) error {
	return t.repo.Put(ctx, "state", "current", st)
}

// Reset restores the Linux twin to its baseline state.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	if err := t.repo.ClearTwin(ctx); err != nil {
		t.mu.Unlock()
		return err
	}
	err := t.repo.Put(ctx, "state", "current", t.baselineState())
	t.mu.Unlock()
	t.notifyServiceChange()
	return err
}

// Seed applies declarative versioned scenario configuration to the Linux twin.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()

	raw, err := json.Marshal(data)
	if err != nil {
		t.mu.Unlock()
		return err
	}

	var seed struct {
		SchemaVersion   string            `json:"schema_version"`
		OSProfile       string            `json:"os_profile"`
		OS              *OSProfile        `json:"os"`
		Hostname        string            `json:"hostname"`
		Timezone        string            `json:"timezone"`
		KernelRelease   string            `json:"kernel_release"`
		HardwareProfile string            `json:"hardware_profile"`
		Hardware        *HardwareProfile  `json:"hardware"`
		Clock           *ClockConfig      `json:"clock"`
		Network         *NetworkConfig    `json:"network"`
		Storage         *StorageConfig    `json:"storage"`
		Security        *SecurityConfig   `json:"security"`
		SSHEnabled      *bool             `json:"ssh_enabled"`
		SSHBanner       string            `json:"ssh_banner"`
		AllowPasswords  *bool             `json:"allow_passwords"`
		Users           []UserAccount     `json:"users"`
		Groups          []GroupEntry      `json:"groups"`
		Services        []ServiceEntry    `json:"services"`
		PackagesMode    string            `json:"packages_mode"` // merge (default) | replace
		Packages        []PackageEntry    `json:"packages"`
		RemovePackages  []string          `json:"remove_packages"`
		Processes       []ProcessEntry    `json:"processes"`
		ListeningPorts  []PortEntry       `json:"listening_ports"`
		Files           []FileEntry       `json:"files"`
		Env             map[string]string `json:"env"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		t.mu.Unlock()
		return fmt.Errorf("decode linux seed: %w", err)
	}

	schemaVer, err := ValidateSchemaVersion(seed.SchemaVersion)
	if err != nil {
		t.mu.Unlock()
		return err
	}

	st := t.baselineState()
	st.SchemaVersion = schemaVer

	if seed.OSProfile != "" {
		st.OS = BuiltinOSProfile(seed.OSProfile)
		st.SSHBanner = st.OS.SSHBanner
		if st.OS.PkgManager == "rpm" {
			for i := range st.Services {
				if st.Services[i].Name == "ssh" {
					st.Services[i].Name = "sshd"
				}
			}
		}
	}
	if seed.OS != nil {
		if seed.OS.ID != "" {
			st.OS.ID = seed.OS.ID
		}
		if seed.OS.PrettyName != "" {
			st.OS.PrettyName = seed.OS.PrettyName
		}
		if seed.OS.Name != "" {
			st.OS.Name = seed.OS.Name
		}
		if seed.OS.VersionID != "" {
			st.OS.VersionID = seed.OS.VersionID
		}
		if seed.OS.Version != "" {
			st.OS.Version = seed.OS.Version
		}
		if seed.OS.VersionCode != "" {
			st.OS.VersionCode = seed.OS.VersionCode
		}
		if seed.OS.IDLike != "" {
			st.OS.IDLike = seed.OS.IDLike
		}
		if seed.OS.DebianVersion != "" {
			st.OS.DebianVersion = seed.OS.DebianVersion
		}
		if seed.OS.RedHatRelease != "" {
			st.OS.RedHatRelease = seed.OS.RedHatRelease
		}
		if seed.OS.KernelRelease != "" {
			st.OS.KernelRelease = seed.OS.KernelRelease
		}
		if seed.OS.KernelVersion != "" {
			st.OS.KernelVersion = seed.OS.KernelVersion
		}
		if seed.OS.Arch != "" {
			st.OS.Arch = seed.OS.Arch
		}
		if seed.OS.PkgManager != "" {
			st.OS.PkgManager = seed.OS.PkgManager
		}
		if seed.OS.SSHBanner != "" {
			st.OS.SSHBanner = seed.OS.SSHBanner
			st.SSHBanner = seed.OS.SSHBanner
		}
	}
	if seed.KernelRelease != "" {
		st.OS.KernelRelease = seed.KernelRelease
	}
	// Rebuild default packages after all OS/kernel overrides are applied.
	st.Packages = defaultPackagesForProfile(st.OS)

	if seed.Hostname != "" {
		st.Hostname = seed.Hostname
	}
	if seed.Timezone != "" {
		st.Timezone = seed.Timezone
		st.Clock.Timezone = seed.Timezone
	}
	if seed.Clock != nil {
		if seed.Clock.Timezone != "" {
			st.Clock.Timezone = seed.Clock.Timezone
			st.Timezone = seed.Clock.Timezone
		}
		if seed.Clock.TimeOffset != "" {
			st.Clock.TimeOffset = seed.Clock.TimeOffset
		}
		if seed.Clock.FixedTime != "" {
			st.Clock.FixedTime = seed.Clock.FixedTime
		}
		if seed.Clock.NTPSynced != nil {
			st.Clock.NTPSynced = seed.Clock.NTPSynced
		}
		if seed.Clock.NTPService != "" {
			st.Clock.NTPService = seed.Clock.NTPService
		}
		if seed.Clock.Uptime != "" {
			st.Clock.Uptime = seed.Clock.Uptime
		}
	}

	hwPreset := seed.HardwareProfile
	if hwPreset == "" && seed.Hardware != nil && seed.Hardware.Preset != "" {
		hwPreset = seed.Hardware.Preset
	}
	if hwPreset != "" {
		st.Hardware = BuiltinHardwareProfile(hwPreset, st.FQDN+"|"+st.IP)
	}
	if seed.Hardware != nil {
		hw := st.effectiveHardware()
		if seed.Hardware.CPUs > 0 {
			hw.CPUs = seed.Hardware.CPUs
		}
		if seed.Hardware.CPUModel != "" {
			hw.CPUModel = seed.Hardware.CPUModel
		}
		if seed.Hardware.MemoryKB > 0 {
			hw.MemoryKB = seed.Hardware.MemoryKB
		}
		if seed.Hardware.SwapKB > 0 {
			hw.SwapKB = seed.Hardware.SwapKB
		}
		if seed.Hardware.SysVendor != "" {
			hw.SysVendor = seed.Hardware.SysVendor
		}
		if seed.Hardware.ProductName != "" {
			hw.ProductName = seed.Hardware.ProductName
		}
		if seed.Hardware.ProductVersion != "" {
			hw.ProductVersion = seed.Hardware.ProductVersion
		}
		if seed.Hardware.ProductSerial != "" {
			hw.ProductSerial = seed.Hardware.ProductSerial
		}
		if seed.Hardware.ProductUUID != "" {
			hw.ProductUUID = seed.Hardware.ProductUUID
		}
		if seed.Hardware.BIOSVendor != "" {
			hw.BIOSVendor = seed.Hardware.BIOSVendor
		}
		if seed.Hardware.BIOSVersion != "" {
			hw.BIOSVersion = seed.Hardware.BIOSVersion
		}
		if seed.Hardware.BIOSDate != "" {
			hw.BIOSDate = seed.Hardware.BIOSDate
		}
		if seed.Hardware.BoardVendor != "" {
			hw.BoardVendor = seed.Hardware.BoardVendor
		}
		if seed.Hardware.BoardName != "" {
			hw.BoardName = seed.Hardware.BoardName
		}
		if seed.Hardware.ChassisType != "" {
			hw.ChassisType = seed.Hardware.ChassisType
		}
		if seed.Hardware.ChassisCode != "" {
			hw.ChassisCode = seed.Hardware.ChassisCode
		}
		if seed.Hardware.AssetTag != "" {
			hw.AssetTag = seed.Hardware.AssetTag
		}
		if seed.Hardware.Virtualized != nil {
			hw.Virtualized = seed.Hardware.Virtualized
		}
		if seed.Hardware.HypervisorUUID != "" {
			hw.HypervisorUUID = seed.Hardware.HypervisorUUID
		}
		if seed.Hardware.UEFI != nil {
			hw.UEFI = seed.Hardware.UEFI
		}
		if seed.Hardware.SecureBoot != nil {
			hw.SecureBoot = seed.Hardware.SecureBoot
		}
		st.Hardware = hw
	}
	if seed.Network != nil {
		st.Network = *seed.Network
	}
	if seed.Storage != nil {
		st.Storage = *seed.Storage
	}
	if seed.Security != nil {
		st.Security = *seed.Security
	}
	if seed.SSHEnabled != nil {
		st.SSHEnabled = *seed.SSHEnabled
	}
	if seed.SSHBanner != "" {
		st.SSHBanner = seed.SSHBanner
	}
	if seed.AllowPasswords != nil {
		st.AllowPasswords = *seed.AllowPasswords
	}
	if len(seed.Groups) > 0 {
		st.Groups = seed.Groups
	}
	if len(seed.Users) > 0 {
		nextUID := 1000
		users := make([]UserAccount, 0, len(seed.Users))
		for _, u := range seed.Users {
			if u.Username == "" {
				continue
			}
			if u.UID == 0 && u.Username != "root" {
				u.UID = nextUID
				nextUID++
			}
			if u.GID == 0 && u.Username != "root" {
				u.GID = u.UID
			}
			if u.Home == "" {
				if u.Username == "root" {
					u.Home = "/root"
				} else {
					u.Home = "/home/" + u.Username
				}
			}
			if u.Shell == "" {
				u.Shell = "/bin/bash"
			}
			users = append(users, u)
		}
		st.Users = users
	}
	if len(seed.Services) > 0 {
		for _, svc := range seed.Services {
			if svc.Active == "" {
				svc.Active = "active"
			}
			if svc.Enabled == "" {
				svc.Enabled = "enabled"
			}
			if existing, idx := st.findService(svc.Name); existing != nil {
				st.Services[idx] = svc
			} else {
				st.Services = append(st.Services, svc)
			}
		}
	}
	if strings.EqualFold(strings.TrimSpace(seed.PackagesMode), "replace") {
		st.Packages = nil
	}
	if len(seed.Packages) > 0 {
		for _, pkg := range seed.Packages {
			if pkg.Arch == "" {
				if st.OS.PkgManager == "rpm" {
					pkg.Arch = "x86_64"
				} else {
					pkg.Arch = "amd64"
				}
			}
			replaced := false
			for i := range st.Packages {
				if st.Packages[i].Name == pkg.Name {
					st.Packages[i] = pkg
					replaced = true
					break
				}
			}
			if !replaced {
				st.Packages = append(st.Packages, pkg)
			}
		}
	}
	if len(seed.RemovePackages) > 0 {
		rmSet := make(map[string]bool, len(seed.RemovePackages))
		for _, name := range seed.RemovePackages {
			rmSet[name] = true
		}
		kept := make([]PackageEntry, 0, len(st.Packages))
		for _, p := range st.Packages {
			if !rmSet[p.Name] {
				kept = append(kept, p)
			}
		}
		st.Packages = kept
	}
	if len(seed.Processes) > 0 {
		st.Processes = append(st.Processes, seed.Processes...)
	}
	if len(seed.ListeningPorts) > 0 {
		st.ListeningPorts = append(st.ListeningPorts, seed.ListeningPorts...)
	}
	for _, f := range seed.Files {
		if strings.TrimSpace(f.Path) == "" {
			continue
		}
		norm := NormalizePath("/", f.Path)
		content := f.Content
		if f.ContentBase64 != "" {
			if decoded, decErr := base64.StdEncoding.DecodeString(f.ContentBase64); decErr == nil {
				content = string(decoded)
			}
		}
		if f.Symlink == "" {
			st.Files[norm] = content
		}
		var meta FileMetadata
		hasMeta := false
		if f.Mode != "" {
			if parsed, parseErr := strconv.ParseUint(strings.TrimPrefix(f.Mode, "0o"), 8, 32); parseErr == nil {
				meta.Mode = uint32(parsed)
				hasMeta = true
			}
		}
		if f.Owner != "" {
			meta.Owner = f.Owner
			hasMeta = true
		}
		if f.Group != "" {
			meta.Group = f.Group
			hasMeta = true
		}
		if f.Symlink != "" {
			meta.Symlink = f.Symlink
			hasMeta = true
		}
		if hasMeta {
			st.FileMeta[norm] = meta
		}
	}
	for k, v := range seed.Env {
		st.Env[k] = v
	}

	// Keep ssh service state in sync with SSHEnabled.
	if svc, _ := st.findService("ssh"); svc != nil {
		if st.SSHEnabled {
			svc.Active = "active"
		} else {
			svc.Active = "inactive"
		}
	}

	err = t.saveStateLocked(ctx, st)
	t.mu.Unlock()
	if err == nil {
		t.notifyServiceChange()
	}
	return err
}

// HandleSSH serves OpenSSH password and public-key sessions backed by the twin's live state.
func (t *Twin) HandleSSH(ctx context.Context, conn net.Conn) error {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	if !st.SSHEnabled {
		return conn.Close()
	}

	banner := st.SSHBanner
	if banner == "" {
		banner = "SSH-2.0-OpenSSH_9.6p1"
	}
	if !strings.HasPrefix(banner, "SSH-2.0-") {
		banner = "SSH-2.0-" + banner
	}

	opts := sshserver.ServerOptions{
		ServerVersion: banner,
		HostSigners:   t.hostSigners,
		RawExec:       true,
		LineEnding:    "\n",
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			t.mu.Lock()
			cur := t.loadStateLocked(ctx)
			t.mu.Unlock()
			if !cur.AllowPasswords {
				return nil, fmt.Errorf("password authentication disabled")
			}
			u, _ := cur.findUser(c.User())
			if u == nil || u.Locked || u.Password != string(pass) {
				return nil, fmt.Errorf("permission denied")
			}
			return &ssh.Permissions{Extensions: map[string]string{"user": u.Username}}, nil
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			t.mu.Lock()
			cur := t.loadStateLocked(ctx)
			t.mu.Unlock()
			u, _ := cur.findUser(c.User())
			if u == nil || u.Locked {
				return nil, fmt.Errorf("permission denied")
			}
			want := key.Marshal()
			for _, rawKey := range u.AuthorizedKeys {
				pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(rawKey))
				if err == nil && bytes.Equal(pub.Marshal(), want) {
					return &ssh.Permissions{Extensions: map[string]string{"user": u.Username}}, nil
				}
			}
			return nil, fmt.Errorf("public key rejected")
		},
		OnAuthSuccess: func(user, method, remoteAddr string) {
			t.mu.Lock()
			cur := t.loadStateLocked(ctx)
			cur.appendAuthLog(fmt.Sprintf("%s %s sshd[812]: Accepted %s for %s from %s",
				time.Now().UTC().Format("Jan 02 15:04:05"), cur.Hostname, method, user, remoteAddr))
			_ = t.saveStateLocked(ctx, cur)
			t.mu.Unlock()
			t.recordAudit(ctx, "SSH_AUTH", "/ssh/auth", remoteAddr, 200, fmt.Sprintf("user=%s method=%s", user, method))
		},
		OnAuthFailure: func(user, method, remoteAddr string) {
			t.mu.Lock()
			cur := t.loadStateLocked(ctx)
			cur.appendAuthLog(fmt.Sprintf("%s %s sshd[812]: Failed %s for %s from %s",
				time.Now().UTC().Format("Jan 02 15:04:05"), cur.Hostname, method, user, remoteAddr))
			_ = t.saveStateLocked(ctx, cur)
			t.mu.Unlock()
			t.recordAudit(ctx, "SSH_AUTH_FAIL", "/ssh/auth", remoteAddr, 401, fmt.Sprintf("user=%s method=%s", user, method))
		},
	}

	return sshserver.ServeConnWithOptions(ctx, conn, opts, func(perms *ssh.Permissions, user string) sshserver.SessionHandler {
		u := user
		if perms != nil && perms.Extensions["user"] != "" {
			u = perms.Extensions["user"]
		}
		if u == "" {
			u = "ubuntu"
		}
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		t.mu.Unlock()

		cwd := "/home/" + u
		shell := "/bin/bash"
		if acct, _ := cur.findUser(u); acct != nil {
			if acct.Home != "" {
				cwd = acct.Home
			}
			if acct.Shell != "" {
				shell = acct.Shell
			}
		} else if u == "root" {
			cwd = "/root"
		}

		env := make(map[string]string, len(cur.Env)+8)
		for k, v := range cur.Env {
			env[k] = v
		}
		env["USER"] = u
		env["LOGNAME"] = u
		env["HOME"] = cwd
		env["PWD"] = cwd
		env["HOSTNAME"] = cur.Hostname
		env["SHELL"] = shell
		if env["PATH"] == "" {
			env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
		}
		if env["TERM"] == "" {
			env["TERM"] = "xterm-256color"
		}

		var remoteAddr string
		if addr := conn.RemoteAddr(); addr != nil {
			remoteAddr = addr.String()
		}
		return &linuxSession{
			twin:       t,
			user:       u,
			cwd:        cwd,
			home:       cwd,
			shell:      shell,
			env:        env,
			funcs:      make(map[string]string),
			remoteAddr: remoteAddr,
		}
	})
}

func (t *Twin) recordAudit(ctx context.Context, method, path, sourceIP string, status int, summary string) {
	if t.store == nil {
		return
	}
	_ = t.store.RecordAudit(ctx, store.AuditEntry{
		Twin:        t.id,
		Protocol:    "ssh",
		Method:      method,
		Host:        t.hostname,
		Path:        path,
		RemoteAddr:  sourceIP,
		StatusCode:  status,
		RequestBody: summary,
	})
}

type linuxSession struct {
	twin       *Twin
	user       string
	cwd        string
	home       string
	shell      string
	env        map[string]string
	funcs      map[string]string
	lastCode   uint32
	lastBgPID  string
	remoteAddr string
}

func (s *linuxSession) cloneSubshell() *linuxSession {
	envCopy := make(map[string]string, len(s.env))
	for k, v := range s.env {
		envCopy[k] = v
	}
	fnCopy := make(map[string]string, len(s.funcs))
	for k, v := range s.funcs {
		fnCopy[k] = v
	}
	return &linuxSession{
		twin:       s.twin,
		user:       s.user,
		cwd:        s.cwd,
		home:       s.home,
		shell:      s.shell,
		env:        envCopy,
		funcs:      fnCopy,
		lastCode:   s.lastCode,
		lastBgPID:  s.lastBgPID,
		remoteAddr: s.remoteAddr,
	}
}

func (s *linuxSession) lookupEnv(key string, overlay map[string]string) string {
	switch key {
	case "?":
		return strconv.FormatUint(uint64(s.lastCode), 10)
	case "$":
		return "1024"
	case "!":
		return s.lastBgPID
	case "PWD":
		return s.cwd
	}
	if overlay != nil {
		if v, ok := overlay[key]; ok {
			return v
		}
	}
	if s.env != nil {
		if v, ok := s.env[key]; ok {
			return v
		}
	}
	return ""
}

func (s *linuxSession) Banner() string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(context.Background())
	s.twin.mu.Unlock()
	return fmt.Sprintf("Welcome to %s (GNU/Linux %s %s)", st.OS.PrettyName, st.OS.KernelRelease, st.OS.Arch)
}

func (s *linuxSession) Prompt() string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(context.Background())
	s.twin.mu.Unlock()

	sig := "$"
	if s.user == "root" {
		sig = "#"
	}
	dir := s.cwd
	if s.home != "" && strings.HasPrefix(dir, s.home) {
		dir = "~" + strings.TrimPrefix(dir, s.home)
	}
	if ps1 := s.env["PS1"]; ps1 != "" {
		r := strings.NewReplacer(
			`\u`, s.user,
			`\h`, st.Hostname,
			`\H`, st.FQDN,
			`\w`, dir,
			`\W`, path.Base(dir),
			`\$`, sig,
		)
		return r.Replace(ps1)
	}
	return fmt.Sprintf("%s@%s:%s%s ", s.user, st.Hostname, dir, sig)
}

func (s *linuxSession) Exec(ctx context.Context, line string) (string, bool) {
	stdout, stderr, _, exit := s.ExecDetailed(ctx, line)
	if stderr != "" {
		if stdout != "" && !strings.HasSuffix(stdout, "\n") {
			return stdout + "\n" + stderr, exit
		}
		return stdout + stderr, exit
	}
	return stdout, exit
}

func (s *linuxSession) ExecDetailed(ctx context.Context, line string) (string, string, uint32, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", "", 0, false
	}

	s.twin.recordAudit(ctx, "SSH_EXEC", "/ssh/exec", s.remoteAddr, 200, fmt.Sprintf("user=%s cmd=%s", s.user, trimmed))
	return s.execScript(ctx, trimmed, false)
}

func (s *linuxSession) execScript(ctx context.Context, script string, inheritedRoot bool) (string, string, uint32, bool) {
	var outBuf, errBuf strings.Builder
	var lastCode uint32

	for _, stmt := range splitStatements(script) {
		if fnName, fnBody, ok := parseFuncDef(stmt.text); ok {
			if s.funcs == nil {
				s.funcs = make(map[string]string)
			}
			s.funcs[fnName] = fnBody
			lastCode = 0
			s.lastCode = 0
			continue
		}

		items := parseAndOrList(stmt.text)
		for idx, item := range items {
			if idx > 0 {
				if item.op == "&&" && lastCode != 0 {
					continue
				}
				if item.op == "||" && lastCode == 0 {
					continue
				}
			}
			stdout, stderr, code, exit := s.execPipeline(ctx, item.pipe, inheritedRoot)
			if item.negate {
				if code == 0 {
					code = 1
				} else {
					code = 0
				}
			}
			if stdout != "" {
				outBuf.WriteString(stdout)
			}
			if stderr != "" {
				errBuf.WriteString(stderr)
			}
			lastCode = code
			s.lastCode = code
			if exit {
				return outBuf.String(), errBuf.String(), lastCode, true
			}
		}
		if stmt.background {
			s.lastBgPID = "99999"
			lastCode = 0
			s.lastCode = 0
		}
	}
	return outBuf.String(), errBuf.String(), lastCode, false
}

func (s *linuxSession) execPipeline(ctx context.Context, stages []string, inheritedRoot bool) (string, string, uint32, bool) {
	if len(stages) == 0 {
		return "", "", 0, false
	}

	var curStdin string
	var errBuf strings.Builder
	var lastCode uint32
	var exitSession bool

	for _, rawStage := range stages {
		rawStage = strings.TrimSpace(rawStage)
		if rawStage == "" {
			continue
		}
		stdout, stderr, code, exit := s.execStage(ctx, rawStage, curStdin, inheritedRoot)
		if stderr != "" {
			errBuf.WriteString(stderr)
		}
		curStdin = stdout
		lastCode = code
		if exit {
			exitSession = true
			break
		}
	}

	return curStdin, errBuf.String(), lastCode, exitSession
}

func (s *linuxSession) execStage(ctx context.Context, raw string, stdin string, inheritedRoot bool) (string, string, uint32, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", 0, false
	}

	// Arithmetic command: (( expr ))
	if strings.HasPrefix(raw, "((") && strings.HasSuffix(raw, "))") {
		expr := raw[2 : len(raw)-2]
		if evalArithmetic(expr, s.env) {
			return "", "", 0, false
		}
		return "", "", 1, false
	}

	// Subshell: ( script )
	if strings.HasPrefix(raw, "(") && strings.HasSuffix(raw, ")") && isOuterBalanced(raw) {
		sub := s.cloneSubshell()
		out, errOut, code, _ := sub.execScript(ctx, raw[1:len(raw)-1], inheritedRoot)
		return out, errOut, code, false
	}

	// Brace group: { script; }
	if strings.HasPrefix(raw, "{") && strings.HasSuffix(raw, "}") {
		return s.execScript(ctx, raw[1:len(raw)-1], inheritedRoot)
	}

	// Conditional: if <cond>; then <body> [elif <cond>; then <body>]* [else <body>] fi
	if matchKeywordAt(raw, 0, "if") && strings.HasSuffix(raw, "fi") {
		return s.execIf(ctx, raw, inheritedRoot)
	}

	// Loop: while <cond>; do <body> done
	if matchKeywordAt(raw, 0, "while") && strings.HasSuffix(raw, "done") {
		return s.execWhile(ctx, raw, stdin, inheritedRoot)
	}

	// Loop: for <var> in <items...>; do <body> done
	if matchKeywordAt(raw, 0, "for") && strings.HasSuffix(raw, "done") {
		return s.execFor(ctx, raw, inheritedRoot)
	}

	return s.execSimpleCommand(ctx, raw, stdin, inheritedRoot)
}

func (s *linuxSession) execIf(ctx context.Context, raw string, inheritedRoot bool) (string, string, uint32, bool) {
	inner := strings.TrimSpace(raw[2 : len(raw)-2]) // strip leading "if" and trailing "fi"
	thenIdx := findTopLevelKeyword(inner, "then", 0)
	if thenIdx < 0 {
		return "", "", 2, false
	}
	cond := strings.TrimRight(strings.TrimSpace(inner[:thenIdx]), ";")
	rest := strings.TrimSpace(inner[thenIdx+4:])

	elseIdx := findTopLevelKeyword(rest, "else", 0)
	elifIdx := findTopLevelKeyword(rest, "elif", 0)

	var thenBody, elseBody string
	var isElif bool
	switch {
	case elifIdx >= 0 && (elseIdx < 0 || elifIdx < elseIdx):
		thenBody = strings.TrimSpace(rest[:elifIdx])
		elseBody = "if " + strings.TrimSpace(rest[elifIdx+4:]) + " fi"
		isElif = true
	case elseIdx >= 0:
		thenBody = strings.TrimSpace(rest[:elseIdx])
		elseBody = strings.TrimSpace(rest[elseIdx+4:])
	default:
		thenBody = rest
	}

	var outBuf, errBuf strings.Builder
	cOut, cErr, cCode, cExit := s.execScript(ctx, cond, inheritedRoot)
	outBuf.WriteString(cOut)
	errBuf.WriteString(cErr)
	if cExit {
		return outBuf.String(), errBuf.String(), cCode, true
	}
	if cCode == 0 {
		bOut, bErr, bCode, bExit := s.execScript(ctx, thenBody, inheritedRoot)
		outBuf.WriteString(bOut)
		errBuf.WriteString(bErr)
		return outBuf.String(), errBuf.String(), bCode, bExit
	}
	if elseBody != "" {
		if isElif {
			bOut, bErr, bCode, bExit := s.execIf(ctx, elseBody, inheritedRoot)
			outBuf.WriteString(bOut)
			errBuf.WriteString(bErr)
			return outBuf.String(), errBuf.String(), bCode, bExit
		}
		bOut, bErr, bCode, bExit := s.execScript(ctx, elseBody, inheritedRoot)
		outBuf.WriteString(bOut)
		errBuf.WriteString(bErr)
		return outBuf.String(), errBuf.String(), bCode, bExit
	}
	return outBuf.String(), errBuf.String(), 0, false
}

func (s *linuxSession) execWhile(ctx context.Context, raw string, stdin string, inheritedRoot bool) (string, string, uint32, bool) {
	inner := strings.TrimSpace(raw[5 : len(raw)-4]) // strip "while" and "done"
	doIdx := findTopLevelKeyword(inner, "do", 0)
	if doIdx < 0 {
		return "", "", 2, false
	}
	cond := strings.TrimRight(strings.TrimSpace(inner[:doIdx]), ";")
	body := strings.TrimSpace(inner[doIdx+2:])

	var outBuf, errBuf strings.Builder
	var lastCode uint32

	// Handle `while read [-r] var` iterating over stdin lines.
	condFields := strings.Fields(cond)
	if len(condFields) >= 2 && condFields[0] == "read" {
		varName := condFields[len(condFields)-1]
		if stdin == "" {
			return "", "", 0, false
		}
		for _, line := range strings.Split(strings.TrimSuffix(stdin, "\n"), "\n") {
			s.env[varName] = line
			bOut, bErr, bCode, bExit := s.execScript(ctx, body, inheritedRoot)
			outBuf.WriteString(bOut)
			errBuf.WriteString(bErr)
			lastCode = bCode
			if bExit {
				return outBuf.String(), errBuf.String(), lastCode, true
			}
		}
		return outBuf.String(), errBuf.String(), lastCode, false
	}

	const maxIter = 500
	for iter := 0; iter < maxIter; iter++ {
		cOut, cErr, cCode, cExit := s.execScript(ctx, cond, inheritedRoot)
		outBuf.WriteString(cOut)
		errBuf.WriteString(cErr)
		if cExit {
			return outBuf.String(), errBuf.String(), cCode, true
		}
		if cCode != 0 {
			break
		}
		bOut, bErr, bCode, bExit := s.execScript(ctx, body, inheritedRoot)
		outBuf.WriteString(bOut)
		errBuf.WriteString(bErr)
		lastCode = bCode
		if bExit {
			return outBuf.String(), errBuf.String(), lastCode, true
		}
	}
	return outBuf.String(), errBuf.String(), lastCode, false
}

func (s *linuxSession) execFor(ctx context.Context, raw string, inheritedRoot bool) (string, string, uint32, bool) {
	inner := strings.TrimSpace(raw[3 : len(raw)-4]) // strip "for" and "done"
	doIdx := findTopLevelKeyword(inner, "do", 0)
	if doIdx < 0 {
		return "", "", 2, false
	}
	header := strings.TrimRight(strings.TrimSpace(inner[:doIdx]), ";")
	body := strings.TrimSpace(inner[doIdx+2:])

	inIdx := findTopLevelKeyword(header, "in", 0)
	if inIdx < 0 {
		return "", "", 0, false
	}
	varName := strings.TrimSpace(header[:inIdx])
	itemsRaw := strings.TrimSpace(header[inIdx+2:])
	sc := parseSimpleCommand("echo "+itemsRaw, func(k string) string {
		return s.lookupEnv(k, nil)
	}, s.home)
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	items := expandGlobs(&st, s.cwd, sc.args[1:])

	var outBuf, errBuf strings.Builder
	var lastCode uint32
	for _, it := range items {
		s.env[varName] = it
		bOut, bErr, bCode, bExit := s.execScript(ctx, body, inheritedRoot)
		outBuf.WriteString(bOut)
		errBuf.WriteString(bErr)
		lastCode = bCode
		if bExit {
			return outBuf.String(), errBuf.String(), lastCode, true
		}
	}
	return outBuf.String(), errBuf.String(), lastCode, false
}

func (s *linuxSession) execSimpleCommand(ctx context.Context, raw string, stdin string, inheritedRoot bool) (string, string, uint32, bool) {
	sc := parseSimpleCommand(raw, func(k string) string {
		return s.lookupEnv(k, nil)
	}, s.home)

	// Pure variable assignment (e.g. PS1="prompt >" or LANG=C).
	if len(sc.args) == 0 {
		for k, v := range sc.env {
			s.env[k] = v
		}
		return "", "", 0, false
	}

	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	// Process input redirections (<file).
	for _, r := range sc.redirs {
		if r.fd == 0 && r.target != "" {
			content, ok := st.readFile(NormalizePath(s.cwd, r.target))
			if !ok {
				return "", fmt.Sprintf("bash: %s: No such file or directory\n", r.target), 1, false
			}
			stdin = content
		}
	}

	expandedArgs := expandGlobs(&st, s.cwd, sc.args)
	stdout, stderr, code, exit := s.execCommandArgs(ctx, &st, expandedArgs, sc.env, stdin, inheritedRoot)

	// Resolve file descriptor targets in left-to-right POSIX order so both
	// `>/dev/null 2>&1` and `2>&1 >/dev/null` behave accurately.
	type fdDest struct {
		kind   string // "stdout", "stderr", "file"
		target string
		append bool
	}
	fd1 := fdDest{kind: "stdout"}
	fd2 := fdDest{kind: "stderr"}
	for _, r := range sc.redirs {
		switch r.fd {
		case 1:
			if r.dupFD == 2 {
				fd1 = fd2
			} else if r.target != "" {
				fd1 = fdDest{kind: "file", target: r.target, append: r.append}
			}
		case 2:
			if r.dupFD == 1 {
				fd2 = fd1
			} else if r.target != "" {
				fd2 = fdDest{kind: "file", target: r.target, append: r.append}
			}
		case -1:
			if r.target != "" {
				d := fdDest{kind: "file", target: r.target, append: r.append}
				fd1 = d
				fd2 = d
			}
		}
	}

	writeFile := func(target, content string, appendMode bool) {
		norm := NormalizePath(s.cwd, target)
		if norm == "/dev/null" {
			return
		}
		s.twin.mu.Lock()
		cur := s.twin.loadStateLocked(ctx)
		if appendMode {
			prev, _ := cur.readFile(norm)
			cur.Files[norm] = prev + content
		} else {
			cur.Files[norm] = content
		}
		_ = s.twin.saveStateLocked(ctx, cur)
		s.twin.mu.Unlock()
	}

	var finalOut, finalErr strings.Builder
	if fd1.kind == "file" && fd2.kind == "file" && NormalizePath(s.cwd, fd1.target) == NormalizePath(s.cwd, fd2.target) {
		writeFile(fd1.target, stdout+stderr, fd1.append || fd2.append)
	} else {
		switch fd1.kind {
		case "stdout":
			finalOut.WriteString(stdout)
		case "stderr":
			finalErr.WriteString(stdout)
		case "file":
			writeFile(fd1.target, stdout, fd1.append)
		}
		switch fd2.kind {
		case "stdout":
			finalOut.WriteString(stderr)
		case "stderr":
			finalErr.WriteString(stderr)
		case "file":
			writeFile(fd2.target, stderr, fd2.append)
		}
	}

	return finalOut.String(), finalErr.String(), code, exit
}

func ensureNL(s string) string {
	if s == "" || strings.HasSuffix(s, "\n") {
		return s
	}
	return s + "\n"
}

func (s *linuxSession) execCommandArgs(ctx context.Context, st *DeviceState, args []string, cmdEnv map[string]string, stdin string, inheritedRoot bool) (string, string, uint32, bool) {
	if len(args) == 0 {
		return "", "", 0, false
	}

	asRoot := inheritedRoot || s.user == "root"

	rawBin := args[0]
	if s.funcs != nil {
		if fnBody, ok := s.funcs[rawBin]; ok {
			sub := s.cloneSubshell()
			for idx, a := range args[1:] {
				sub.env[strconv.Itoa(idx+1)] = a
			}
			out, errOut, code, _ := sub.execScript(ctx, fnBody, asRoot)
			return out, errOut, code, false
		}
	}
	bin, explicitMissing := resolveBinName(st, rawBin)
	if explicitMissing {
		return "", fmt.Sprintf("bash: %s: No such file or directory\n", rawBin), 127, false
	}
	rest := args[1:]

	if bin == "sudo" {
		if !st.isPrivileged(s.user) {
			return "", fmt.Sprintf("%s is not in the sudoers file.  This incident will be reported.\n", s.user), 1, false
		}
		asRoot = true
		listPerms := false
		validateOnly := false
		i := 0
		for i < len(rest) {
			a := rest[i]
			if a == "--" {
				i++
				break
			}
			if !strings.HasPrefix(a, "-") {
				break
			}
			switch a {
			case "-u", "-g", "-p", "-C", "-h", "-T", "-r", "-t":
				i += 2
				continue
			case "-l", "--list":
				listPerms = true
				i++
				continue
			case "-v", "--validate":
				validateOnly = true
				i++
				continue
			default:
				i++
				continue
			}
		}
		if listPerms {
			return fmt.Sprintf("User %s may run the following commands on %s:\n    (ALL : ALL) NOPASSWD: ALL\n", s.user, st.Hostname), "", 0, false
		}
		if validateOnly {
			return "", "", 0, false
		}
		if i >= len(rest) {
			return "", "usage: sudo [-h | -K | -k | -V] [-nS] [-u user] [command [arg ...]]\n", 1, false
		}
		// Unwrap any inline VAR=val passed after sudo (e.g. sudo LC_ALL=C cmd).
		for i < len(rest) {
			if eq := strings.IndexByte(rest[i], '='); eq > 0 && isValidShellIdent(rest[i][:eq]) {
				if cmdEnv == nil {
					cmdEnv = make(map[string]string)
				}
				cmdEnv[rest[i][:eq]] = rest[i][eq+1:]
				i++
				continue
			}
			break
		}
		if i >= len(rest) {
			return "", "", 0, false
		}
		return s.execCommandArgs(ctx, st, rest[i:], cmdEnv, stdin, asRoot)
	}

	switch bin {
	case "exit":
		code := s.lastCode
		if len(rest) > 0 {
			if v, err := strconv.ParseUint(rest[0], 10, 32); err == nil {
				code = uint32(v)
			}
		}
		return "", "", code, true

	case "logout":
		return "logout\n", "", 0, true

	case "sleep":
		return "", "", 0, false

	case "true", ":":
		return "", "", 0, false

	case "false":
		return "", "", 1, false

	case "export":
		if len(rest) == 0 || (len(rest) == 1 && rest[0] == "-p") {
			keys := make([]string, 0, len(s.env))
			for k := range s.env {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var b strings.Builder
			for _, k := range keys {
				fmt.Fprintf(&b, "declare -x %s=%q\n", k, s.env[k])
			}
			return b.String(), "", 0, false
		}
		for _, a := range rest {
			if a == "-p" || a == "-n" || a == "-f" {
				continue
			}
			if eq := strings.IndexByte(a, '='); eq > 0 {
				s.env[a[:eq]] = a[eq+1:]
			} else if _, ok := s.env[a]; !ok {
				s.env[a] = ""
			}
		}
		return "", "", 0, false

	case "unset":
		for _, a := range rest {
			if strings.HasPrefix(a, "-") {
				continue
			}
			delete(s.env, a)
		}
		return "", "", 0, false

	case "bash", "sh", "dash":
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			if a == "--version" {
				return "GNU bash, version 5.2.21(1)-release (x86_64-pc-linux-gnu)\nCopyright (C) 2022 Free Software Foundation, Inc.\n", "", 0, false
			}
			if a == "-c" && i+1 < len(rest) {
				return s.execScript(ctx, rest[i+1], asRoot)
			}
			if strings.HasPrefix(a, "-") && strings.Contains(a, "c") && i+1 < len(rest) {
				return s.execScript(ctx, rest[i+1], asRoot)
			}
		}
		if stdin != "" {
			return s.execScript(ctx, stdin, asRoot)
		}
		return "", "", 0, false

	case "command":
		if len(rest) >= 2 && (rest[0] == "-v" || rest[0] == "-V") {
			return execWhich(st, rest[1:], rest[0] == "-V")
		}
		if len(rest) > 0 {
			return s.execCommandArgs(ctx, st, rest, cmdEnv, stdin, asRoot)
		}
		return "", "", 0, false

	case "which":
		return execWhich(st, rest, false)

	case "type":
		return execWhich(st, rest, true)

	case "whoami":
		if asRoot {
			return "root\n", "", 0, false
		}
		return s.user + "\n", "", 0, false

	case "id":
		return execID(st, s.user, asRoot, rest)

	case "hostname":
		if len(rest) > 0 {
			switch rest[0] {
			case "-f", "--fqdn", "--long":
				return st.FQDN + "\n", "", 0, false
			case "-A", "--all-fqdns":
				return st.FQDN + " \n", "", 0, false
			case "-s", "--short":
				return st.Hostname + "\n", "", 0, false
			case "-d", "--domain":
				if idx := strings.IndexByte(st.FQDN, '.'); idx >= 0 {
					return st.FQDN[idx+1:] + "\n", "", 0, false
				}
				return "\n", "", 0, false
			case "-I", "--all-ip-addresses", "-i", "--ip-address":
				return strings.Join(st.allNonLoopbackIPs(), " ") + "\n", "", 0, false
			}
		}
		return st.Hostname + "\n", "", 0, false

	case "uname":
		return execUname(st, rest)

	case "uptime":
		now := st.currentTime()
		up := st.effectiveUptime(s.twin.startedAt).Round(time.Second)
		bootTime := now.Add(-up)
		if len(rest) > 0 && rest[0] == "-p" {
			return fmt.Sprintf("up %s\n", up), "", 0, false
		}
		if len(rest) > 0 && rest[0] == "-s" {
			return bootTime.Format("2006-01-02 15:04:05") + "\n", "", 0, false
		}
		return fmt.Sprintf(" %s up %s,  1 user,  load average: 0.08, 0.05, 0.01\n", now.Format("15:04:05"), up), "", 0, false

	case "last":
		now := st.currentTime()
		up := st.effectiveUptime(s.twin.startedAt).Round(time.Second)
		bootTime := now.Add(-up)
		return fmt.Sprintf("reboot   system boot  %-20s %s   still running\n\nwtmp begins %s\n",
			st.OS.KernelRelease, bootTime.Format("Mon Jan 02 15:04"), bootTime.Format("Mon Jan 02 15:04:05 2006")), "", 0, false

	case "date":
		now := st.currentTime()
		for _, a := range rest {
			if a == "-u" || a == "--utc" || a == "--universal" {
				now = now.UTC()
			}
		}
		for _, a := range rest {
			if strings.HasPrefix(a, "+") {
				return formatPOSIXDate(now, a[1:]) + "\n", "", 0, false
			}
			if a == "-R" || a == "--rfc-email" || a == "--rfc-2822" {
				return now.Format(time.RFC1123Z) + "\n", "", 0, false
			}
			if a == "-I" || strings.HasPrefix(a, "--iso-8601") {
				return now.Format("2006-01-02") + "\n", "", 0, false
			}
		}
		return now.Format(time.UnixDate) + "\n", "", 0, false

	case "timedatectl":
		localNow := st.currentTime()
		utcNow := localNow.UTC()
		tz := st.effectiveTimezone()
		zoneName, _ := localNow.Zone()
		zoneOffset := localNow.Format("-0700")
		ntpSynced := "yes"
		if st.Clock.NTPSynced != nil && !*st.Clock.NTPSynced {
			ntpSynced = "no"
		}
		ntpService := "active"
		if strings.TrimSpace(st.Clock.NTPService) != "" {
			ntpService = strings.TrimSpace(st.Clock.NTPService)
		}
		return fmt.Sprintf(
			"               Local time: %s %s\n"+
				"           Universal time: %s UTC\n"+
				"                 RTC time: %s\n"+
				"                Time zone: %s (%s, %s)\n"+
				"System clock synchronized: %s\n"+
				"              NTP service: %s\n"+
				"          RTC in local TZ: no\n",
			localNow.Format("Mon 2006-01-02 15:04:05"), zoneName,
			utcNow.Format("Mon 2006-01-02 15:04:05"),
			utcNow.Format("Mon 2006-01-02 15:04:05"),
			tz, zoneName, zoneOffset,
			ntpSynced, ntpService,
		), "", 0, false

	case "lsb_release":
		if st.OS.PkgManager == "rpm" {
			return "", "bash: lsb_release: command not found\n", 127, false
		}
		return execLSBRelease(st, rest)

	case "pwd":
		return s.cwd + "\n", "", 0, false

	case "cd":
		target := ""
		if len(rest) == 0 || rest[0] == "~" {
			target = s.home
		} else {
			target = NormalizePath(s.cwd, rest[0])
		}
		s.cwd = target
		s.env["PWD"] = target
		return "", "", 0, false

	case "echo":
		noNewline := false
		interpretEsc := false
		i := 0
		for i < len(rest) {
			a := rest[i]
			if len(a) > 1 && a[0] == '-' && strings.Trim(a[1:], "neE") == "" {
				if strings.Contains(a, "n") {
					noNewline = true
				}
				if strings.Contains(a, "e") {
					interpretEsc = true
				}
				if strings.Contains(a, "E") {
					interpretEsc = false
				}
				i++
				continue
			}
			break
		}
		text := strings.Join(rest[i:], " ")
		if interpretEsc {
			text = unescapeEcho(text)
		}
		if noNewline {
			return text, "", 0, false
		}
		return text + "\n", "", 0, false

	case "printf":
		out, errOut, code := execPrintf(rest)
		return out, errOut, code, false

	case "test", "[":
		return "", "", execTest(st, s.cwd, rest), false

	case "env", "printenv":
		ignoreEnv := false
		extraEnv := make(map[string]string)
		i := 0
		if bin == "env" {
			for i < len(rest) {
				a := rest[i]
				if a == "-i" || a == "-" || a == "--ignore-environment" {
					ignoreEnv = true
					i++
					continue
				}
				if a == "-u" && i+1 < len(rest) {
					i += 2
					continue
				}
				if eq := strings.IndexByte(a, '='); eq > 0 && isValidShellIdent(a[:eq]) {
					extraEnv[a[:eq]] = a[eq+1:]
					i++
					continue
				}
				break
			}
			if i < len(rest) {
				sub := s.cloneSubshell()
				if ignoreEnv {
					sub.env = make(map[string]string)
				}
				for k, v := range extraEnv {
					sub.env[k] = v
				}
				return sub.execCommandArgs(ctx, st, rest[i:], extraEnv, stdin, asRoot)
			}
		}
		merged := make(map[string]string, len(s.env)+len(cmdEnv)+len(extraEnv))
		if !ignoreEnv {
			for k, v := range s.env {
				merged[k] = v
			}
		}
		for k, v := range cmdEnv {
			merged[k] = v
		}
		for k, v := range extraEnv {
			merged[k] = v
		}
		if bin == "printenv" && len(rest) > 0 {
			var b strings.Builder
			var code uint32
			for _, k := range rest {
				if v, ok := merged[k]; ok {
					b.WriteString(v + "\n")
				} else {
					code = 1
				}
			}
			return b.String(), "", code, false
		}
		keys := make([]string, 0, len(merged))
		for k := range merged {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var lines []string
		for _, k := range keys {
			lines = append(lines, k+"="+merged[k])
		}
		return strings.Join(lines, "\n") + "\n", "", 0, false

	case "cat":
		var files []string
		for _, p := range rest {
			if p == "--version" {
				return "cat (GNU coreutils) 9.4\n", "", 0, false
			}
			if p == "-" {
				files = append(files, p)
				continue
			}
			if strings.HasPrefix(p, "-") {
				continue
			}
			files = append(files, p)
		}
		if len(files) == 0 {
			return stdin, "", 0, false
		}
		var out, errOut strings.Builder
		var code uint32
		for _, p := range files {
			if p == "-" {
				out.WriteString(stdin)
				continue
			}
			norm := NormalizePath(s.cwd, p)
			if norm == "/proc/uptime" {
				secs := st.effectiveUptime(s.twin.startedAt).Seconds()
				fmt.Fprintf(&out, "%.2f %.2f\n", secs, secs*1.8)
				continue
			}
			if norm == "/etc/shadow" && !asRoot {
				fmt.Fprintf(&errOut, "cat: %s: Permission denied\n", p)
				code = 1
				continue
			}
			content, ok := st.readFile(norm)
			if !ok {
				fmt.Fprintf(&errOut, "cat: %s: No such file or directory\n", p)
				code = 1
				continue
			}
			out.WriteString(content)
		}
		return out.String(), errOut.String(), code, false

	case "head", "tail":
		n := 10
		fromStart := false
		var files []string
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			if a == "-n" && i+1 < len(rest) {
				spec := rest[i+1]
				if strings.HasPrefix(spec, "+") {
					fromStart = true
					spec = spec[1:]
				}
				if v, err := strconv.Atoi(spec); err == nil && v >= 0 {
					n = v
				}
				i++
				continue
			}
			if strings.HasPrefix(a, "-n") && len(a) > 2 {
				spec := a[2:]
				if strings.HasPrefix(spec, "+") {
					fromStart = true
					spec = spec[1:]
				}
				if v, err := strconv.Atoi(spec); err == nil && v >= 0 {
					n = v
				}
				continue
			}
			if strings.HasPrefix(a, "-") && len(a) > 1 {
				if v, err := strconv.Atoi(a[1:]); err == nil && v >= 0 {
					n = v
				}
				continue
			}
			files = append(files, a)
		}
		var content string
		if len(files) == 0 {
			content = stdin
		} else {
			var b strings.Builder
			for _, f := range files {
				c, ok := st.readFile(NormalizePath(s.cwd, f))
				if !ok {
					return "", fmt.Sprintf("%s: cannot open '%s' for reading: No such file or directory\n", bin, f), 1, false
				}
				b.WriteString(c)
			}
			content = b.String()
		}
		if content == "" {
			return "", "", 0, false
		}
		if bin == "tail" && fromStart {
			lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
			if n <= 1 {
				return ensureNL(strings.Join(lines, "\n")), "", 0, false
			}
			if n > len(lines) {
				return "", "", 0, false
			}
			return ensureNL(strings.Join(lines[n-1:], "\n")), "", 0, false
		}
		return ensureNL(sliceLines(content, n, bin == "tail")), "", 0, false

	case "grep", "egrep", "fgrep":
		out, errOut, code := execGrep(st, s.cwd, bin, rest, stdin)
		return out, errOut, code, false

	case "awk":
		out, errOut, code := execAwk(st, s.cwd, rest, stdin)
		return out, errOut, code, false

	case "sed":
		out, errOut, code := execSed(st, s.cwd, rest, stdin)
		return out, errOut, code, false

	case "cut":
		out, errOut, code := execCut(st, s.cwd, rest, stdin)
		return out, errOut, code, false

	case "tr":
		out, errOut, code := execTr(rest, stdin)
		return out, errOut, code, false

	case "sort":
		out, errOut, code := execSort(st, s.cwd, rest, stdin)
		return out, errOut, code, false

	case "uniq":
		out, errOut, code := execUniq(rest, stdin)
		return out, errOut, code, false

	case "wc":
		out, errOut, code := execWC(st, s.cwd, rest, stdin)
		return out, errOut, code, false

	case "basename":
		if len(rest) == 0 {
			return "", "basename: missing operand\n", 1, false
		}
		res := path.Base(rest[0])
		if len(rest) >= 2 {
			res = strings.TrimSuffix(res, rest[1])
		}
		return res + "\n", "", 0, false

	case "dirname":
		if len(rest) == 0 {
			return "", "dirname: missing operand\n", 1, false
		}
		return path.Dir(rest[0]) + "\n", "", 0, false

	case "readlink":
		canonicalExisting := false
		canonical := false
		target := ""
		for _, a := range rest {
			if strings.HasPrefix(a, "-") {
				if strings.Contains(a, "e") || a == "--canonicalize-existing" {
					canonicalExisting = true
				}
				if strings.Contains(a, "f") || a == "--canonicalize" {
					canonical = true
				}
				continue
			}
			target = a
			break
		}
		if target == "" {
			return "", "readlink: missing operand\n", 1, false
		}
		norm := NormalizePath(s.cwd, target)
		if linkTarget, ok := st.readSymlink(norm); ok {
			return linkTarget + "\n", "", 0, false
		}
		if !canonical && !canonicalExisting {
			return "", "", 1, false
		}
		exists := st.isDir(norm)
		if !exists {
			if _, ok := st.readFile(norm); ok {
				exists = true
			}
		}
		if !exists && strings.Contains(norm, "/") {
			if _, missing := resolveBinName(st, norm); !missing {
				exists = true
			}
		}
		if canonicalExisting && !exists {
			return "", "", 1, false
		}
		if canonical && !exists && !st.isDir(path.Dir(norm)) {
			return "", "", 1, false
		}
		return norm + "\n", "", 0, false

	case "file":
		return execFile(st, s.cwd, rest)

	case "mount":
		content, _ := st.readFile("/proc/mounts")
		var b strings.Builder
		for _, line := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
			f := strings.Fields(line)
			if len(f) >= 4 {
				fmt.Fprintf(&b, "%s on %s type %s (%s)\n", f[0], f[1], f[2], f[3])
			}
		}
		return b.String(), "", 0, false

	case "lsblk":
		var b strings.Builder
		b.WriteString("NAME   MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS\n")
		for idx, d := range st.effectiveDisks() {
			dt := d.Type
			if dt == "" {
				dt = "disk"
			}
			fmt.Fprintf(&b, "%-6s %3d:%-3d  0 %5s  0 %-4s \n", d.Name, 8, idx*16, d.Size, dt)
			for pIdx, part := range d.Partitions {
				branch := "├─"
				if pIdx == len(d.Partitions)-1 {
					branch = "└─"
				}
				fmt.Fprintf(&b, "%s%-4s %3d:%-3d  0 %5s  0 part %s\n", branch, part.Name, 8, idx*16+pIdx+1, part.Size, part.Mountpoint)
			}
		}
		return b.String(), "", 0, false

	case "lsmod":
		var b strings.Builder
		b.WriteString("Module                  Size  Used by\n")
		for _, mod := range st.effectiveKernelModules() {
			fmt.Fprintf(&b, "%-22s %6d  1\n", mod, 65536)
		}
		return b.String(), "", 0, false

	case "getenforce":
		mode := st.effectiveSELinux()
		if len(mode) > 0 {
			mode = strings.ToUpper(mode[:1]) + mode[1:]
		}
		return mode + "\n", "", 0, false

	case "sestatus":
		mode := st.effectiveSELinux()
		if mode == "disabled" {
			return "SELinux status:                 disabled\n", "", 0, false
		}
		return fmt.Sprintf(
			"SELinux status:                 enabled\n"+
				"SELinuxfs mount:                /sys/fs/selinux\n"+
				"Loaded policy name:             targeted\n"+
				"Current mode:                   %s\n"+
				"Mode from config file:          %s\n",
			mode, mode,
		), "", 0, false

	case "stat":
		return execStat(st, s.cwd, rest)

	case "find":
		return execFind(st, s.cwd, rest)

	case "od", "hexdump":
		return execHexDump(st, s.cwd, bin, rest, stdin)

	case "ls":
		longFmt := false
		dirOnly := false
		var targets []string
		for _, a := range rest {
			if strings.HasPrefix(a, "-") {
				if strings.Contains(a, "l") {
					longFmt = true
				}
				if strings.Contains(a, "d") {
					dirOnly = true
				}
				continue
			}
			targets = append(targets, a)
		}
		if len(targets) == 0 {
			targets = []string{s.cwd}
		}
		var out, errOut strings.Builder
		var code uint32
		for _, tArg := range targets {
			norm := NormalizePath(s.cwd, tArg)
			if dirOnly {
				if linkTarget, ok := st.readSymlink(norm); ok {
					if longFmt {
						meta := st.fileMetaFor(norm, false)
						fmt.Fprintf(&out, "lrwxrwxrwx 1 %-4s %-4s %8d Jan 01 00:00 %s -> %s\n", meta.Owner, meta.Group, len(linkTarget), tArg, linkTarget)
					} else {
						out.WriteString(tArg + "\n")
					}
					continue
				}
				if st.isDir(norm) {
					if longFmt {
						meta := st.fileMetaFor(norm, true)
						fmt.Fprintf(&out, "%s 2 %-4s %-4s     4096 Jan 01 00:00 %s\n", formatModeString(meta.Mode, true, false), meta.Owner, meta.Group, tArg)
					} else {
						out.WriteString(tArg + "\n")
					}
					continue
				}
				if content, ok := st.readFile(norm); ok {
					if longFmt {
						meta := st.fileMetaFor(norm, false)
						fmt.Fprintf(&out, "%s 1 %-4s %-4s %8d Jan 01 00:00 %s\n", formatModeString(meta.Mode, false, false), meta.Owner, meta.Group, len(content), tArg)
					} else {
						out.WriteString(tArg + "\n")
					}
					continue
				}
				fmt.Fprintf(&errOut, "ls: cannot access '%s': No such file or directory\n", tArg)
				code = 2
				continue
			}
			if linkTarget, ok := st.readSymlink(norm); ok {
				if longFmt {
					meta := st.fileMetaFor(norm, false)
					fmt.Fprintf(&out, "lrwxrwxrwx 1 %-4s %-4s %8d Jan 01 00:00 %s -> %s\n", meta.Owner, meta.Group, len(linkTarget), tArg, linkTarget)
				} else {
					out.WriteString(tArg + "\n")
				}
				continue
			}
			if content, ok := st.readFile(norm); ok {
				if longFmt {
					meta := st.fileMetaFor(norm, false)
					fmt.Fprintf(&out, "%s 1 %-4s %-4s %8d Jan 01 00:00 %s\n", formatModeString(meta.Mode, false, false), meta.Owner, meta.Group, len(content), tArg)
				} else {
					out.WriteString(tArg + "\n")
				}
				continue
			}
			if !st.isDir(norm) {
				fmt.Fprintf(&errOut, "ls: cannot access '%s': No such file or directory\n", tArg)
				code = 2
				continue
			}
			listed := listDir(st, norm, longFmt)
			if listed != "" {
				out.WriteString(listed + "\n")
			}
		}
		return out.String(), errOut.String(), code, false

	case "touch":
		if len(rest) == 0 {
			return "", "touch: missing file operand\n", 1, false
		}
		s.twin.mu.Lock()
		cur := s.twin.loadStateLocked(ctx)
		for _, a := range rest {
			if strings.HasPrefix(a, "-") {
				continue
			}
			p := NormalizePath(s.cwd, a)
			if _, ok := cur.Files[p]; !ok {
				cur.Files[p] = ""
			}
		}
		_ = s.twin.saveStateLocked(ctx, cur)
		s.twin.mu.Unlock()
		return "", "", 0, false

	case "rm":
		var targets []string
		for _, a := range rest {
			if !strings.HasPrefix(a, "-") {
				targets = append(targets, a)
			}
		}
		if len(targets) == 0 {
			return "", "rm: missing operand\n", 1, false
		}
		s.twin.mu.Lock()
		cur := s.twin.loadStateLocked(ctx)
		for _, t := range targets {
			delete(cur.Files, NormalizePath(s.cwd, t))
		}
		_ = s.twin.saveStateLocked(ctx, cur)
		s.twin.mu.Unlock()
		return "", "", 0, false

	case "mkdir", "chmod", "chown":
		return "", "", 0, false

	case "dpkg", "dpkg-query":
		if st.OS.PkgManager == "rpm" {
			return "", fmt.Sprintf("bash: %s: command not found\n", bin), 127, false
		}
		out, errOut, code := execDpkg(st, bin, rest)
		return out, errOut, code, false

	case "rpm":
		if st.OS.PkgManager == "dpkg" {
			return "", "bash: rpm: command not found\n", 127, false
		}
		return formatRPM(st, rest)

	case "apt", "apt-cache":
		if st.OS.PkgManager == "rpm" {
			return "", fmt.Sprintf("bash: %s: command not found\n", bin), 127, false
		}
		if len(rest) > 0 && rest[0] == "list" {
			lines := []string{"Listing..."}
			for _, p := range st.Packages {
				lines = append(lines, fmt.Sprintf("%s/now %s %s [installed,local]", p.Name, p.Version, p.Arch))
			}
			return strings.Join(lines, "\n") + "\n", "", 0, false
		}
		if bin == "apt-cache" && len(rest) >= 2 && rest[0] == "policy" {
			for _, p := range st.Packages {
				if p.Name == rest[1] {
					return fmt.Sprintf("%s:\n  Installed: %s\n  Candidate: %s\n", p.Name, p.Version, p.Version), "", 0, false
				}
			}
			return fmt.Sprintf("%s:\n  Installed: (none)\n  Candidate: (none)\n", rest[1]), "", 0, false
		}
		return "Reading package lists... Done\n", "", 0, false

	case "systemctl":
		return s.execSystemctl(ctx, rest, asRoot)

	case "ps":
		return execPS(st, rest), "", 0, false

	case "kill":
		checkOnly := false
		pidStr := ""
		for _, a := range rest {
			if a == "-0" || a == "-s" {
				if a == "-0" {
					checkOnly = true
				}
				continue
			}
			if !strings.HasPrefix(a, "-") {
				pidStr = a
			}
		}
		pid, err := strconv.Atoi(pidStr)
		if err != nil {
			return "", "kill: usage: kill [-9] pid\n", 1, false
		}
		s.twin.mu.Lock()
		cur := s.twin.loadStateLocked(ctx)
		found := false
		kept := make([]ProcessEntry, 0, len(cur.Processes))
		for _, p := range cur.Processes {
			if p.PID == pid {
				found = true
				if !checkOnly {
					continue
				}
			}
			kept = append(kept, p)
		}
		if !found {
			s.twin.mu.Unlock()
			return "", fmt.Sprintf("kill: (%d) - No such process\n", pid), 1, false
		}
		if !checkOnly {
			cur.Processes = kept
			// Remove any listening ports owned by the killed PID and mark linked services inactive.
			keptPorts := make([]PortEntry, 0, len(cur.ListeningPorts))
			for _, lp := range cur.ListeningPorts {
				if lp.PID == pid {
					cur.StoppedPorts = append(cur.StoppedPorts, lp)
					continue
				}
				keptPorts = append(keptPorts, lp)
			}
			cur.ListeningPorts = keptPorts
			for i := range cur.Services {
				if cur.Services[i].PID == pid {
					cur.Services[i].Active = "inactive"
				}
			}
			_ = s.twin.saveStateLocked(ctx, cur)
		}
		s.twin.mu.Unlock()
		return "", "", 0, false

	case "ip":
		return execIP(st, rest), "", 0, false

	case "ifconfig":
		return execIfconfig(st, rest), "", 0, false

	case "ss":
		return formatSS(st, rest), "", 0, false

	case "netstat":
		return formatNetstat(st, rest), "", 0, false

	case "dmidecode":
		if !asRoot {
			return "", "/sys/firmware/dmi/tables/smbios_entry_point: Permission denied\n", 1, false
		}
		out, errOut, code := formatDMIDecode(st, rest)
		return out, errOut, code, false

	case "sshd":
		return execSSHD(st, rest)

	case "getent":
		return execGetent(st, rest)

	case "free":
		hw := st.effectiveHardware()
		total := hw.MemoryKB
		used := total * 25 / 100
		free := total * 55 / 100
		buff := total * 20 / 100
		avail := total * 75 / 100
		div := 1
		for _, a := range rest {
			if a == "-m" {
				div = 1024
			}
		}
		return fmt.Sprintf(
			"               total        used        free      shared  buff/cache   available\n"+
				"Mem:     %11d %11d %11d %11d %11d %11d\n"+
				"Swap:    %11d %11d %11d\n",
			total/div, used/div, free/div, 0, buff/div, avail/div,
			hw.SwapKB/div, 0, hw.SwapKB/div,
		), "", 0, false

	case "df":
		return execDF(st, rest), "", 0, false

	case "sysctl":
		return execSysctl(st, rest)

	case "usermod", "passwd":
		return s.execUserLock(ctx, bin, rest, asRoot)

	case "help":
		return "Supported commands: whoami, id, hostname, uname, uptime, last, date, timedatectl, lsb_release, pwd, cd, ls, cat, head, tail, grep, awk, sed, cut, tr, sort, uniq, wc, stat, file, readlink, find, echo, printf, test, touch, rm, env, printenv, export, unset, bash, sh, which, dpkg, dpkg-query, rpm, apt, systemctl, ps, kill, ip, ifconfig, ss, netstat, dmidecode, sshd, getent, free, df, mount, lsblk, lsmod, sysctl, getenforce, sestatus, usermod, passwd, sudo, exit\n", "", 0, false

	default:
		// Check if an installed package provides this binary and CLI response.
		for _, p := range st.Packages {
			files := p.Files
			if len(files) == 0 {
				files = defaultPackageFiles(p.Name)
			}
			provides := p.Name == bin
			for _, f := range files {
				if path.Base(f) == bin {
					provides = true
					break
				}
			}
			if provides {
				if out, errOut, ok := defaultPackageCLIResponse(p, rest); ok {
					return out, errOut, 0, false
				}
			}
		}
		return "", fmt.Sprintf("bash: %s: command not found\n", bin), 127, false
	}
}

func execWhich(st *DeviceState, args []string, verbose bool) (string, string, uint32, bool) {
	var out strings.Builder
	var code uint32
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		switch a {
		case "cd", "export", "unset", "exit", "logout", "echo", "printf", "test", "[", "true", "false", ":", "command", "type":
			if verbose {
				fmt.Fprintf(&out, "%s is a shell builtin\n", a)
			} else if p, ok := canonicalCommandPath(st, a); ok {
				out.WriteString(p + "\n")
			} else {
				out.WriteString(a + "\n")
			}
			continue
		}
		if p, ok := canonicalCommandPath(st, a); ok {
			if verbose {
				fmt.Fprintf(&out, "%s is %s\n", a, p)
			} else {
				out.WriteString(p + "\n")
			}
		} else {
			code = 1
		}
	}
	return out.String(), "", code, false
}

func execID(st *DeviceState, currentUser string, asRoot bool, rest []string) (string, string, uint32, bool) {
	flagU, flagG, flagBigG, flagN := false, false, false, false
	targetUser := currentUser
	if asRoot {
		targetUser = "root"
	}
	for _, a := range rest {
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			for _, ch := range a[1:] {
				switch ch {
				case 'u':
					flagU = true
				case 'g':
					flagG = true
				case 'G':
					flagBigG = true
				case 'n':
					flagN = true
				}
			}
			continue
		}
		targetUser = a
	}

	u, _ := st.findUser(targetUser)
	if u == nil {
		return "", fmt.Sprintf("id: '%s': no such user\n", targetUser), 1, false
	}
	groups := u.Groups
	if len(groups) == 0 {
		groups = []string{u.Username}
	}
	gids := st.groupIDs()

	if flagU {
		if flagN {
			return u.Username + "\n", "", 0, false
		}
		return strconv.Itoa(u.UID) + "\n", "", 0, false
	}
	if flagG {
		if flagN {
			return groups[0] + "\n", "", 0, false
		}
		return strconv.Itoa(u.GID) + "\n", "", 0, false
	}
	if flagBigG {
		if flagN {
			return strings.Join(groups, " ") + "\n", "", 0, false
		}
		ids := make([]string, 0, len(groups))
		for _, g := range groups {
			ids = append(ids, strconv.Itoa(gids[g]))
		}
		return strings.Join(ids, " ") + "\n", "", 0, false
	}

	groupParts := make([]string, 0, len(groups))
	for _, g := range groups {
		groupParts = append(groupParts, fmt.Sprintf("%d(%s)", gids[g], g))
	}
	return fmt.Sprintf("uid=%d(%s) gid=%d(%s) groups=%s\n", u.UID, u.Username, u.GID, groups[0], strings.Join(groupParts, ",")), "", 0, false
}

func execUname(st *DeviceState, rest []string) (string, string, uint32, bool) {
	if len(rest) == 0 {
		return "Linux\n", "", 0, false
	}
	var showS, showN, showR, showV, showM, showP, showI, showO bool
	for _, a := range rest {
		switch a {
		case "--all":
			showS, showN, showR, showV, showM, showO = true, true, true, true, true, true
		case "--kernel-name":
			showS = true
		case "--nodename":
			showN = true
		case "--kernel-release":
			showR = true
		case "--kernel-version":
			showV = true
		case "--machine":
			showM = true
		case "--processor":
			showP = true
		case "--hardware-platform":
			showI = true
		case "--operating-system":
			showO = true
		default:
			if strings.HasPrefix(a, "-") {
				for _, ch := range a[1:] {
					switch ch {
					case 'a':
						showS, showN, showR, showV, showM, showO = true, true, true, true, true, true
					case 's':
						showS = true
					case 'n':
						showN = true
					case 'r':
						showR = true
					case 'v':
						showV = true
					case 'm':
						showM = true
					case 'p':
						showP = true
					case 'i':
						showI = true
					case 'o':
						showO = true
					}
				}
			}
		}
	}
	var parts []string
	if showS {
		parts = append(parts, "Linux")
	}
	if showN {
		parts = append(parts, st.Hostname)
	}
	if showR {
		parts = append(parts, st.OS.KernelRelease)
	}
	if showV {
		parts = append(parts, st.OS.KernelVersion)
	}
	if showM {
		parts = append(parts, st.OS.Arch)
	}
	if showP {
		parts = append(parts, st.OS.Arch)
	}
	if showI {
		parts = append(parts, st.OS.Arch)
	}
	if showO {
		parts = append(parts, "GNU/Linux")
	}
	if len(parts) == 0 {
		return "Linux\n", "", 0, false
	}
	return strings.Join(parts, " ") + "\n", "", 0, false
}

func execLSBRelease(st *DeviceState, rest []string) (string, string, uint32, bool) {
	distID := "Ubuntu"
	if st.OS.ID == "debian" {
		distID = "Debian"
	}
	short := false
	showI, showD, showR, showC := false, false, false, false
	for _, a := range rest {
		if strings.HasPrefix(a, "-") {
			if strings.Contains(a, "s") {
				short = true
			}
			if strings.Contains(a, "a") {
				showI, showD, showR, showC = true, true, true, true
			}
			if strings.Contains(a, "i") {
				showI = true
			}
			if strings.Contains(a, "d") {
				showD = true
			}
			if strings.Contains(a, "r") {
				showR = true
			}
			if strings.Contains(a, "c") {
				showC = true
			}
		}
	}
	if !showI && !showD && !showR && !showC {
		showI, showD, showR, showC = true, true, true, true
	}
	var lines []string
	add := func(label, val string) {
		if short {
			lines = append(lines, val)
		} else {
			lines = append(lines, fmt.Sprintf("%s:\t%s", label, val))
		}
	}
	if showI {
		add("Distributor ID", distID)
	}
	if showD {
		add("Description", st.OS.PrettyName)
	}
	if showR {
		add("Release", st.OS.VersionID)
	}
	if showC {
		add("Codename", st.OS.VersionCode)
	}
	return strings.Join(lines, "\n") + "\n", "", 0, false
}

func formatModeString(mode uint32, isDir, isLink bool) string {
	b := [10]byte{'-', '-', '-', '-', '-', '-', '-', '-', '-', '-'}
	if isLink {
		b[0] = 'l'
	} else if isDir {
		b[0] = 'd'
	}
	if mode&0400 != 0 {
		b[1] = 'r'
	}
	if mode&0200 != 0 {
		b[2] = 'w'
	}
	if mode&0100 != 0 {
		b[3] = 'x'
	}
	if mode&04000 != 0 {
		if b[3] == 'x' {
			b[3] = 's'
		} else {
			b[3] = 'S'
		}
	}
	if mode&0040 != 0 {
		b[4] = 'r'
	}
	if mode&0020 != 0 {
		b[5] = 'w'
	}
	if mode&0010 != 0 {
		b[6] = 'x'
	}
	if mode&02000 != 0 {
		if b[6] == 'x' {
			b[6] = 's'
		} else {
			b[6] = 'S'
		}
	}
	if mode&0004 != 0 {
		b[7] = 'r'
	}
	if mode&0002 != 0 {
		b[8] = 'w'
	}
	if mode&0001 != 0 {
		b[9] = 'x'
	}
	if mode&01000 != 0 {
		if b[9] == 'x' {
			b[9] = 't'
		} else {
			b[9] = 'T'
		}
	}
	return string(b[:])
}

func execStat(st *DeviceState, cwd string, rest []string) (string, string, uint32, bool) {
	fmtStr := ""
	var files []string
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if (a == "-c" || a == "--format") && i+1 < len(rest) {
			fmtStr = rest[i+1]
			i++
			continue
		}
		if strings.HasPrefix(a, "--format=") {
			fmtStr = strings.TrimPrefix(a, "--format=")
			continue
		}
		if strings.HasPrefix(a, "-c") && len(a) > 2 {
			fmtStr = a[2:]
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		files = append(files, a)
	}
	if len(files) == 0 {
		return "", "stat: missing operand\n", 1, false
	}
	gids := st.groupIDs()
	var out strings.Builder
	for _, f := range files {
		norm := NormalizePath(cwd, f)
		_, isLink := st.readSymlink(norm)
		isDir := st.isDir(norm)
		content, isFile := st.readFile(norm)
		if !isDir && !isFile && !isLink {
			return "", fmt.Sprintf("stat: cannot statx '%s': No such file or directory\n", f), 1, false
		}
		meta := st.fileMetaFor(norm, isDir)
		octal := fmt.Sprintf("%o", meta.Mode)
		human := formatModeString(meta.Mode, isDir, isLink)
		size := len(content)
		if isDir {
			size = 4096
		}
		uid := 0
		if u, _ := st.findUser(meta.Owner); u != nil {
			uid = u.UID
		}
		gid := gids[meta.Group]
		if fmtStr != "" {
			r := strings.NewReplacer(
				"%a", octal,
				"%A", human,
				"%U", meta.Owner,
				"%G", meta.Group,
				"%u", strconv.Itoa(uid),
				"%g", strconv.Itoa(gid),
				"%s", strconv.Itoa(size),
				"%n", f,
				"%N", "'"+f+"'",
			)
			out.WriteString(r.Replace(fmtStr) + "\n")
			continue
		}
		fmt.Fprintf(&out, "  File: %s\n  Size: %d\nAccess: (0%s/%s)  Uid: (%5d/%8s)   Gid: (%5d/%8s)\n",
			f, size, octal, human, uid, meta.Owner, gid, meta.Group)
	}
	return out.String(), "", 0, false
}

func execFile(st *DeviceState, cwd string, rest []string) (string, string, uint32, bool) {
	var files []string
	for _, a := range rest {
		if !strings.HasPrefix(a, "-") {
			files = append(files, a)
		}
	}
	if len(files) == 0 {
		return "", "Usage: file [OPTION...] [FILE...]\n", 1, false
	}
	var out strings.Builder
	var code uint32
	for _, f := range files {
		norm := NormalizePath(cwd, f)
		if linkTarget, ok := st.readSymlink(norm); ok {
			fmt.Fprintf(&out, "%s: symbolic link to %s\n", f, linkTarget)
			continue
		}
		if st.isDir(norm) {
			fmt.Fprintf(&out, "%s: directory\n", f)
			continue
		}
		if strings.Contains(norm, "/") {
			if _, missing := resolveBinName(st, norm); !missing {
				fmt.Fprintf(&out, "%s: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked\n", f)
				continue
			}
		}
		content, ok := st.readFile(norm)
		if !ok {
			fmt.Fprintf(&out, "%s: cannot open `%s' (No such file or directory)\n", f, f)
			code = 1
			continue
		}
		if strings.HasPrefix(content, "#!") {
			fmt.Fprintf(&out, "%s: Bourne-Again shell script, ASCII text executable\n", f)
		} else if len(content) == 0 {
			fmt.Fprintf(&out, "%s: empty\n", f)
		} else {
			fmt.Fprintf(&out, "%s: ASCII text\n", f)
		}
	}
	return out.String(), "", code, false
}

func execHexDump(st *DeviceState, cwd, bin string, rest []string, stdin string) (string, string, uint32, bool) {
	var files []string
	skipNext := false
	for _, a := range rest {
		if skipNext {
			skipNext = false
			continue
		}
		if a == "-t" || a == "-A" || a == "-e" || a == "-ve" {
			skipNext = true
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		files = append(files, a)
	}
	var data []byte
	if len(files) == 0 {
		data = []byte(stdin)
	} else {
		for _, f := range files {
			c, ok := st.readFile(NormalizePath(cwd, f))
			if !ok {
				return "", fmt.Sprintf("%s: %s: No such file or directory\n", bin, f), 1, false
			}
			data = append(data, []byte(c)...)
		}
	}
	var b strings.Builder
	for i, byt := range data {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%02x", byt)
	}
	if b.Len() > 0 {
		b.WriteByte('\n')
	}
	return b.String(), "", 0, false
}

func execPS(st *DeviceState, rest []string) string {
	fullEF := false
	customCols := ""
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if a == "-ef" || a == "-eF" || a == "-f" || a == "-aef" || a == "-fe" {
			fullEF = true
		} else if (a == "-o" || a == "-eo" || a == "o") && i+1 < len(rest) {
			customCols = rest[i+1]
			i++
		} else if strings.HasPrefix(a, "-o") && len(a) > 2 {
			customCols = a[2:]
		} else if strings.HasPrefix(a, "-eo") && len(a) > 3 {
			customCols = a[3:]
		}
	}
	if customCols != "" {
		cols := strings.Split(customCols, ",")
		var lines []string
		for _, p := range st.Processes {
			vals := make([]string, 0, len(cols))
			for _, col := range cols {
				c := strings.ToLower(strings.TrimSpace(strings.SplitN(col, "=", 2)[0]))
				switch c {
				case "pid":
					vals = append(vals, strconv.Itoa(p.PID))
				case "ppid":
					ppid := p.PPID
					if ppid == 0 && p.PID != 1 {
						ppid = 1
					}
					vals = append(vals, strconv.Itoa(ppid))
				case "user", "euser", "ruser":
					vals = append(vals, p.User)
				case "comm":
					fields := strings.Fields(p.Command)
					if len(fields) > 0 {
						vals = append(vals, path.Base(strings.TrimSuffix(fields[0], ":")))
					} else {
						vals = append(vals, "")
					}
				case "args", "cmd", "command":
					vals = append(vals, p.Command)
				default:
					vals = append(vals, "-")
				}
			}
			lines = append(lines, strings.Join(vals, " "))
		}
		return strings.Join(lines, "\n") + "\n"
	}
	if fullEF {
		lines := []string{"UID          PID    PPID  C STIME TTY          TIME CMD"}
		for _, p := range st.Processes {
			ppid := p.PPID
			if ppid == 0 && p.PID != 1 {
				ppid = 1
			}
			lines = append(lines, fmt.Sprintf("%-10s %5d %7d  0 00:00 ?        00:00:00 %s", p.User, p.PID, ppid, p.Command))
		}
		return strings.Join(lines, "\n") + "\n"
	}
	lines := []string{"USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND"}
	for _, p := range st.Processes {
		lines = append(lines, fmt.Sprintf("%-8s %5d  0.0  0.1  14280  3200 ?        Ss   00:00   0:00 %s", p.User, p.PID, p.Command))
	}
	return strings.Join(lines, "\n") + "\n"
}

func execIP(st *DeviceState, rest []string) string {
	oneLine := false
	ipv6Only := false
	ipv4Only := false
	sub := "addr"
	for _, a := range rest {
		if a == "-V" || a == "-Version" {
			return "ip utility, iproute2-6.1.0\n"
		}
		if a == "-o" || a == "-oneline" {
			oneLine = true
			continue
		}
		if a == "-6" {
			ipv6Only = true
			continue
		}
		if a == "-4" {
			ipv4Only = true
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		sub = a
		break
	}

	if strings.HasPrefix(sub, "r") {
		var b strings.Builder
		for _, r := range st.effectiveRoutes() {
			isV6 := strings.Contains(r.Destination, ":") || strings.Contains(r.Gateway, ":") || strings.Contains(r.Src, ":")
			if ipv6Only && !isV6 {
				continue
			}
			if ipv4Only && isV6 {
				continue
			}
			if !ipv6Only && isV6 {
				continue
			}
			if r.Destination == "default" {
				if r.Gateway != "" {
					fmt.Fprintf(&b, "default via %s dev %s", r.Gateway, r.Dev)
				} else {
					fmt.Fprintf(&b, "default dev %s", r.Dev)
				}
			} else if r.Gateway != "" {
				fmt.Fprintf(&b, "%s via %s dev %s", r.Destination, r.Gateway, r.Dev)
			} else {
				fmt.Fprintf(&b, "%s dev %s proto kernel scope link", r.Destination, r.Dev)
				if r.Src != "" {
					fmt.Fprintf(&b, " src %s", r.Src)
				}
			}
			if r.Metric > 0 {
				fmt.Fprintf(&b, " metric %d", r.Metric)
			}
			b.WriteByte('\n')
		}
		return b.String()
	}

	nics := st.effectiveInterfaces()
	if strings.HasPrefix(sub, "l") {
		var b strings.Builder
		b.WriteString("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN mode DEFAULT\n")
		b.WriteString("    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n")
		for idx, nic := range nics {
			flags := "BROADCAST,MULTICAST,UP,LOWER_UP"
			if nic.State != "UP" {
				flags = "BROADCAST,MULTICAST"
			}
			fmt.Fprintf(&b, "%d: %s: <%s> mtu %d state %s mode DEFAULT\n", idx+2, nic.Name, flags, nic.MTU, nic.State)
			fmt.Fprintf(&b, "    link/ether %s brd ff:ff:ff:ff:ff:ff\n", nic.MAC)
		}
		return b.String()
	}

	if oneLine {
		var b strings.Builder
		if !ipv6Only {
			b.WriteString("1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n")
		}
		if !ipv4Only {
			b.WriteString("1: lo    inet6 ::1/128 scope host\\       valid_lft forever preferred_lft forever\n")
		}
		for idx, nic := range nics {
			for _, raw := range nic.Addresses {
				if ip, bits, _, bcast, _, _, ok := ipv4PrefixDetails(raw); ok {
					if ipv6Only {
						continue
					}
					fmt.Fprintf(&b, "%d: %s    inet %s/%d brd %s scope global %s\\       valid_lft forever preferred_lft forever\n",
						idx+2, nic.Name, ip, bits, bcast, nic.Name)
				} else if strings.Contains(raw, ":") && !ipv4Only {
					fmt.Fprintf(&b, "%d: %s    inet6 %s scope global\\       valid_lft forever preferred_lft forever\n",
						idx+2, nic.Name, raw)
				}
			}
		}
		return b.String()
	}

	var b strings.Builder
	b.WriteString("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n")
	b.WriteString("    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n")
	if !ipv6Only {
		b.WriteString("    inet 127.0.0.1/8 scope host lo\n")
	}
	if !ipv4Only {
		b.WriteString("    inet6 ::1/128 scope host\n")
	}
	for idx, nic := range nics {
		flags := "BROADCAST,MULTICAST,UP,LOWER_UP"
		if nic.State != "UP" {
			flags = "BROADCAST,MULTICAST"
		}
		fmt.Fprintf(&b, "%d: %s: <%s> mtu %d state %s\n", idx+2, nic.Name, flags, nic.MTU, nic.State)
		fmt.Fprintf(&b, "    link/ether %s brd ff:ff:ff:ff:ff:ff\n", nic.MAC)
		for _, raw := range nic.Addresses {
			if ip, bits, _, bcast, _, _, ok := ipv4PrefixDetails(raw); ok {
				if ipv6Only {
					continue
				}
				fmt.Fprintf(&b, "    inet %s/%d brd %s scope global %s\n", ip, bits, bcast, nic.Name)
			} else if strings.Contains(raw, ":") && !ipv4Only {
				scope := "global"
				if strings.HasPrefix(strings.ToLower(raw), "fe80:") {
					scope = "link"
				}
				fmt.Fprintf(&b, "    inet6 %s scope %s\n", raw, scope)
			}
		}
	}
	return b.String()
}

func execIfconfig(st *DeviceState, rest []string) string {
	var b strings.Builder
	for _, nic := range st.effectiveInterfaces() {
		flags := "4163<UP,BROADCAST,RUNNING,MULTICAST>"
		if nic.State != "UP" {
			flags = "4098<BROADCAST,MULTICAST>"
		}
		fmt.Fprintf(&b, "%s: flags=%s  mtu %d\n", nic.Name, flags, nic.MTU)
		for _, raw := range nic.Addresses {
			if ip, _, mask, bcast, _, _, ok := ipv4PrefixDetails(raw); ok {
				fmt.Fprintf(&b, "        inet %s  netmask %s  broadcast %s\n", ip, mask, bcast)
			} else if strings.Contains(raw, ":") {
				addr := raw
				prefix := "64"
				if parts := strings.SplitN(raw, "/", 2); len(parts) == 2 {
					addr, prefix = parts[0], parts[1]
				}
				fmt.Fprintf(&b, "        inet6 %s  prefixlen %s  scopeid 0x0<global>\n", addr, prefix)
			}
		}
		fmt.Fprintf(&b, "        ether %s  txqueuelen 1000  (Ethernet)\n\n", nic.MAC)
	}
	b.WriteString("lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n")
	b.WriteString("        inet 127.0.0.1  netmask 255.0.0.0\n")
	b.WriteString("        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n")
	b.WriteString("        loop  txqueuelen 1000  (Local Loopback)\n")
	return b.String()
}

func execDF(st *DeviceState, rest []string) string {
	showType := false
	for _, a := range rest {
		if strings.HasPrefix(a, "-") && strings.Contains(a, "T") {
			showType = true
		}
	}
	var b strings.Builder
	if showType {
		b.WriteString("Filesystem     Type     1K-blocks    Used Available Use% Mounted on\n")
	} else {
		b.WriteString("Filesystem     1K-blocks    Used Available Use% Mounted on\n")
	}
	for _, m := range st.effectiveMounts() {
		if m.SizeKB <= 0 {
			continue
		}
		used := m.SizeKB * int64(m.UsedPct) / 100
		avail := m.SizeKB - used
		if showType {
			fmt.Fprintf(&b, "%-14s %-8s %9d %7d %9d %3d%% %s\n", m.Device, m.FSType, m.SizeKB, used, avail, m.UsedPct, m.Mountpoint)
		} else {
			fmt.Fprintf(&b, "%-14s %9d %7d %9d %3d%% %s\n", m.Device, m.SizeKB, used, avail, m.UsedPct, m.Mountpoint)
		}
	}
	return b.String()
}

func execSSHD(st *DeviceState, rest []string) (string, string, uint32, bool) {
	for _, a := range rest {
		if a == "-V" {
			return "", strings.TrimPrefix(st.SSHBanner, "SSH-2.0-") + "\n", 0, false
		}
		if a == "-T" {
			directives := st.effectiveSSHDDirectives()
			keys := make([]string, 0, len(directives))
			for k := range directives {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var b strings.Builder
			for _, k := range keys {
				fmt.Fprintf(&b, "%s %s\n", k, directives[k])
			}
			return b.String(), "", 0, false
		}
	}
	return "", "sshd: no hostkeys available -- exiting.\n", 1, false
}

func execGetent(st *DeviceState, rest []string) (string, string, uint32, bool) {
	if len(rest) == 0 {
		return "", "usage: getent database [key ...]\n", 1, false
	}
	db := rest[0]
	var file string
	switch db {
	case "passwd":
		file = "/etc/passwd"
	case "group":
		file = "/etc/group"
	case "hosts":
		file = "/etc/hosts"
	default:
		return "", fmt.Sprintf("Unknown database: %s\n", db), 1, false
	}
	content, _ := st.readFile(file)
	if len(rest) == 1 {
		return content, "", 0, false
	}
	want := rest[1]
	for _, line := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
		if db == "hosts" {
			if strings.Contains(line, want) {
				return line + "\n", "", 0, false
			}
		} else if strings.HasPrefix(line, want+":") {
			return line + "\n", "", 0, false
		}
	}
	return "", "", 2, false
}

func execSysctl(st *DeviceState, rest []string) (string, string, uint32, bool) {
	vals := st.effectiveSysctl()
	valOnly := false
	showAll := false
	var keys []string
	for _, a := range rest {
		if a == "-n" {
			valOnly = true
		} else if a == "-a" {
			showAll = true
		} else if !strings.HasPrefix(a, "-") {
			keys = append(keys, a)
		}
	}
	if showAll || len(keys) == 0 {
		allKeys := make([]string, 0, len(vals))
		for k := range vals {
			allKeys = append(allKeys, k)
		}
		sort.Strings(allKeys)
		var b strings.Builder
		for _, k := range allKeys {
			fmt.Fprintf(&b, "%s = %s\n", k, vals[k])
		}
		return b.String(), "", 0, false
	}
	var out, errOut strings.Builder
	var code uint32
	for _, k := range keys {
		if v, ok := vals[k]; ok {
			if valOnly {
				out.WriteString(v + "\n")
			} else {
				fmt.Fprintf(&out, "%s = %s\n", k, v)
			}
		} else {
			fmt.Fprintf(&errOut, "sysctl: cannot stat /proc/sys/%s: No such file or directory\n", strings.ReplaceAll(k, ".", "/"))
			code = 255
		}
	}
	return out.String(), errOut.String(), code, false
}

func (s *linuxSession) execSystemctl(ctx context.Context, rest []string, asRoot bool) (string, string, uint32, bool) {
	if len(rest) == 0 {
		return "", "usage: systemctl [status|is-active|is-enabled|start|stop|restart|enable|disable|list-units] [unit]\n", 1, false
	}
	// Skip leading flags like --no-pager, --plain, --type=service
	args := make([]string, 0, len(rest))
	for _, a := range rest {
		if strings.HasPrefix(a, "-") {
			continue
		}
		args = append(args, a)
	}
	if len(args) == 0 {
		args = []string{"list-units"}
	}
	action := strings.ToLower(args[0])

	s.twin.mu.Lock()
	cur := s.twin.loadStateLocked(ctx)

	if action == "list-units" || action == "list-unit-files" {
		s.twin.mu.Unlock()
		lines := []string{"UNIT                     LOAD   ACTIVE   SUB     DESCRIPTION"}
		for _, svc := range cur.Services {
			sub := "running"
			if svc.Active != "active" {
				sub = "dead"
			}
			lines = append(lines, fmt.Sprintf("%-24s loaded %-8s %-7s %s", svc.Name+".service", svc.Active, sub, svc.Description))
		}
		return strings.Join(lines, "\n") + "\n", "", 0, false
	}

	if len(args) < 2 {
		s.twin.mu.Unlock()
		return "", fmt.Sprintf("systemctl %s: unit name required\n", action), 1, false
	}
	unit := args[1]
	svc, idx := cur.findService(unit)
	if svc == nil {
		s.twin.mu.Unlock()
		return "", fmt.Sprintf("Unit %s.service could not be found.\n", strings.TrimSuffix(unit, ".service")), 4, false
	}

	switch action {
	case "status":
		s.twin.mu.Unlock()
		code := uint32(0)
		if svc.Active != "active" {
			code = 3
		}
		return fmt.Sprintf("● %s.service - %s\n     Loaded: loaded (/lib/systemd/system/%s.service; %s)\n     Active: %s\n   Main PID: %d\n",
			svc.Name, svc.Description, svc.Name, svc.Enabled, svc.Active, svc.PID), "", code, false

	case "is-active":
		s.twin.mu.Unlock()
		code := uint32(0)
		if svc.Active != "active" {
			code = 3
		}
		return svc.Active + "\n", "", code, false

	case "is-enabled":
		s.twin.mu.Unlock()
		code := uint32(0)
		if svc.Enabled != "enabled" {
			code = 1
		}
		return svc.Enabled + "\n", "", code, false

	case "start", "stop", "restart", "enable", "disable":
		if !asRoot {
			s.twin.mu.Unlock()
			return "", "Interactive authentication required (use sudo).\n", 1, false
		}
		isSSH := svc.Name == "ssh" || svc.Name == "sshd"
		sshChanged := false
		svcPID := cur.Services[idx].PID
		switch action {
		case "start", "restart":
			cur.Services[idx].Active = "active"
			if isSSH && !cur.SSHEnabled {
				cur.SSHEnabled = true
				sshChanged = true
			}
			if svcPID > 0 {
				// Restore any previously stopped process/ports for this service PID.
				var remProcs []ProcessEntry
				for _, sp := range cur.StoppedProcs {
					if sp.PID == svcPID {
						if cur.findProcessByPID(svcPID) == nil {
							cur.Processes = append(cur.Processes, sp)
						}
					} else {
						remProcs = append(remProcs, sp)
					}
				}
				cur.StoppedProcs = remProcs
				var remPorts []PortEntry
				for _, lp := range cur.StoppedPorts {
					if lp.PID == svcPID {
						cur.ListeningPorts = append(cur.ListeningPorts, lp)
					} else {
						remPorts = append(remPorts, lp)
					}
				}
				cur.StoppedPorts = remPorts
			}
		case "stop":
			cur.Services[idx].Active = "inactive"
			if isSSH && cur.SSHEnabled {
				cur.SSHEnabled = false
				sshChanged = true
			}
			if svcPID > 0 {
				var keptProcs []ProcessEntry
				for _, p := range cur.Processes {
					if p.PID == svcPID {
						cur.StoppedProcs = append(cur.StoppedProcs, p)
						continue
					}
					keptProcs = append(keptProcs, p)
				}
				cur.Processes = keptProcs
				var keptPorts []PortEntry
				for _, lp := range cur.ListeningPorts {
					if lp.PID == svcPID {
						cur.StoppedPorts = append(cur.StoppedPorts, lp)
						continue
					}
					keptPorts = append(keptPorts, lp)
				}
				cur.ListeningPorts = keptPorts
			}
		case "enable":
			cur.Services[idx].Enabled = "enabled"
		case "disable":
			cur.Services[idx].Enabled = "disabled"
		}
		_ = s.twin.saveStateLocked(ctx, cur)
		s.twin.mu.Unlock()
		if sshChanged {
			s.twin.notifyServiceChange()
		}
		return "", "", 0, false

	default:
		s.twin.mu.Unlock()
		return "", fmt.Sprintf("Unknown command verb %s.\n", action), 1, false
	}
}

func (s *linuxSession) execUserLock(ctx context.Context, bin string, rest []string, asRoot bool) (string, string, uint32, bool) {
	if !asRoot {
		return "", bin + ": Permission denied.\n", 1, false
	}
	lock := false
	unlock := false
	target := ""
	for _, a := range rest {
		switch a {
		case "-L", "-l", "--lock":
			lock = true
		case "-U", "-u", "--unlock":
			unlock = true
		default:
			if !strings.HasPrefix(a, "-") {
				target = a
			}
		}
	}
	if target == "" || (!lock && !unlock) {
		return "", fmt.Sprintf("usage: %s -L|-U <username>\n", bin), 2, false
	}
	s.twin.mu.Lock()
	cur := s.twin.loadStateLocked(ctx)
	u, idx := cur.findUser(target)
	if u == nil {
		s.twin.mu.Unlock()
		return "", fmt.Sprintf("%s: user '%s' does not exist\n", bin, target), 6, false
	}
	cur.Users[idx].Locked = lock
	_ = s.twin.saveStateLocked(ctx, cur)
	s.twin.mu.Unlock()
	if lock {
		return fmt.Sprintf("Account %s locked.\n", target), "", 0, false
	}
	return fmt.Sprintf("Account %s unlocked.\n", target), "", 0, false
}

func expandDpkgFormat(tmpl string, p PackageEntry) string {
	arch := p.Arch
	if arch == "" {
		arch = "amd64"
	}
	srcPkg := p.SourcePackage
	if srcPkg == "" {
		srcPkg = p.Name
	}
	fields := map[string]string{
		"package":          p.Name,
		"binary:package":   p.Name,
		"source":           srcPkg,
		"source:package":   srcPkg,
		"source:version":   p.Version,
		"version":          p.Version,
		"architecture":     arch,
		"status":           "install ok installed",
		"db:status-abbrev": "ii ",
		"db:status-status": "installed",
		"description":      p.Description,
		"binary:summary":   p.Description,
	}

	var b strings.Builder
	for i := 0; i < len(tmpl); i++ {
		if tmpl[i] == '$' && i+1 < len(tmpl) && tmpl[i+1] == '{' {
			end := strings.IndexByte(tmpl[i+2:], '}')
			if end >= 0 {
				rawKey := tmpl[i+2 : i+2+end]
				// Strip optional width formatting like ${Package;20}.
				if semi := strings.IndexByte(rawKey, ';'); semi >= 0 {
					rawKey = rawKey[:semi]
				}
				if val, ok := fields[strings.ToLower(rawKey)]; ok {
					b.WriteString(val)
				}
				i += 2 + end
				continue
			}
		}
		b.WriteByte(tmpl[i])
	}
	return b.String()
}

func execDpkg(st *DeviceState, bin string, args []string) (string, string, uint32) {
	showMode := false
	statusMode := false
	listFilesMode := false
	searchMode := false
	showFormat := ""
	var pkgFilters []string

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--print-architecture":
			arch := "amd64"
			if st.OS.Arch == "aarch64" || st.OS.Arch == "arm64" {
				arch = "arm64"
			}
			return arch + "\n", "", 0
		case a == "-W" || a == "--show":
			showMode = true
		case a == "-s" || a == "--status":
			statusMode = true
		case a == "-L" || a == "--listfiles":
			listFilesMode = true
		case a == "-S" || a == "--search":
			searchMode = true
		case a == "-f" && i+1 < len(args):
			showFormat = args[i+1]
			showMode = true
			i++
		case strings.HasPrefix(a, "-f") && len(a) > 2:
			showFormat = a[2:]
			showMode = true
		case strings.HasPrefix(a, "--showformat="):
			showFormat = strings.TrimPrefix(a, "--showformat=")
			showMode = true
		case a == "--showformat" && i+1 < len(args):
			showFormat = args[i+1]
			showMode = true
			i++
		case strings.HasPrefix(a, "-"):
			continue
		default:
			pkgFilters = append(pkgFilters, a)
		}
	}

	matchPkg := func(name string) bool {
		if len(pkgFilters) == 0 {
			return true
		}
		for _, f := range pkgFilters {
			if f == name {
				return true
			}
			if ok, _ := path.Match(f, name); ok {
				return true
			}
		}
		return false
	}

	pkgFilesFor := func(p PackageEntry) []string {
		if len(p.Files) > 0 {
			return p.Files
		}
		return defaultPackageFiles(p.Name)
	}

	if listFilesMode {
		if len(pkgFilters) == 0 {
			return "", "dpkg-query: --listfiles needs at least one package name argument\n", 2
		}
		var out, errOut strings.Builder
		var code uint32
		for _, want := range pkgFilters {
			var foundPkg *PackageEntry
			for i := range st.Packages {
				if st.Packages[i].Name == want {
					foundPkg = &st.Packages[i]
					break
				}
			}
			if foundPkg == nil {
				fmt.Fprintf(&errOut, "dpkg-query: package '%s' is not installed\n", want)
				code = 1
				continue
			}
			files := pkgFilesFor(*foundPkg)
			if len(files) > 0 {
				for _, f := range files {
					out.WriteString(f + "\n")
				}
			} else {
				fmt.Fprintf(&out, "/usr/share/doc/%s\n", want)
			}
		}
		return out.String(), errOut.String(), code
	}

	if searchMode {
		if len(pkgFilters) == 0 {
			return "", "dpkg-query: --search needs at least one file name pattern argument\n", 2
		}
		var out, errOut strings.Builder
		var code uint32
		for _, pattern := range pkgFilters {
			matched := false
			for _, p := range st.Packages {
				for _, f := range pkgFilesFor(p) {
					if f == pattern || strings.Contains(f, pattern) {
						fmt.Fprintf(&out, "%s: %s\n", p.Name, f)
						matched = true
					}
				}
			}
			if !matched {
				fmt.Fprintf(&errOut, "dpkg-query: no path found matching pattern %s\n", pattern)
				code = 1
			}
		}
		return out.String(), errOut.String(), code
	}

	if statusMode {
		var b strings.Builder
		found := false
		for _, p := range st.Packages {
			if !matchPkg(p.Name) {
				continue
			}
			if found {
				b.WriteByte('\n')
			}
			found = true
			arch := p.Arch
			if arch == "" {
				arch = "amd64"
			}
			fmt.Fprintf(&b, "Package: %s\nStatus: install ok installed\nArchitecture: %s\nVersion: %s\nDescription: %s\n",
				p.Name, arch, p.Version, p.Description)
		}
		if !found && len(pkgFilters) > 0 {
			return "", fmt.Sprintf("%s: package '%s' is not installed and no information is available\n", bin, pkgFilters[0]), 1
		}
		return b.String(), "", 0
	}

	if showMode {
		if showFormat == "" {
			showFormat = "${Package}\t${Version}\n"
		}
		tmpl := unescapeEcho(showFormat)
		var b strings.Builder
		found := false
		for _, p := range st.Packages {
			if !matchPkg(p.Name) {
				continue
			}
			found = true
			b.WriteString(expandDpkgFormat(tmpl, p))
		}
		if !found && len(pkgFilters) > 0 {
			return "", fmt.Sprintf("dpkg-query: no packages found matching %s\n", pkgFilters[0]), 1
		}
		return b.String(), "", 0
	}

	var b strings.Builder
	b.WriteString("Desired=Unknown/Install/Remove/Purge/Hold\n")
	b.WriteString("| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n")
	b.WriteString("||/ Name                           Version                        Architecture Description\n")
	b.WriteString("+++-==============================-==============================-============-=================================\n")
	found := false
	for _, p := range st.Packages {
		if !matchPkg(p.Name) {
			continue
		}
		found = true
		arch := p.Arch
		if arch == "" {
			arch = "amd64"
		}
		fmt.Fprintf(&b, "ii  %-30s %-30s %-12s %s\n", p.Name, p.Version, arch, p.Description)
	}
	if !found && len(pkgFilters) > 0 {
		return "", fmt.Sprintf("dpkg-query: no packages found matching %s\n", pkgFilters[0]), 1
	}
	return b.String(), "", 0
}

func splitRPMVersionRelease(ver string) (string, string) {
	if idx := strings.LastIndexByte(ver, '-'); idx > 0 {
		return ver[:idx], ver[idx+1:]
	}
	return ver, "1"
}

func formatRPM(st *DeviceState, args []string) (string, string, uint32, bool) {
	queryAll := false
	queryInfo := false
	queryFiles := false
	queryFileOwner := false
	qf := ""
	var pkgTargets []string

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-qa" || a == "-aq":
			queryAll = true
		case a == "-qi" || a == "-iq":
			queryInfo = true
		case a == "-ql" || a == "-lq":
			queryFiles = true
		case a == "-qf" || a == "-fq":
			queryFileOwner = true
		case (a == "--qf" || a == "--queryformat") && i+1 < len(args):
			qf = args[i+1]
			i++
		case strings.HasPrefix(a, "--qf="):
			qf = strings.TrimPrefix(a, "--qf=")
		case strings.HasPrefix(a, "--queryformat="):
			qf = strings.TrimPrefix(a, "--queryformat=")
		case strings.HasPrefix(a, "-"):
			if strings.Contains(a, "a") {
				queryAll = true
			}
			if strings.Contains(a, "i") {
				queryInfo = true
			}
			if strings.Contains(a, "l") {
				queryFiles = true
			}
			if strings.Contains(a, "f") {
				queryFileOwner = true
			}
		default:
			pkgTargets = append(pkgTargets, a)
		}
	}

	if queryFileOwner {
		var out, errOut strings.Builder
		var code uint32
		for _, target := range pkgTargets {
			norm := NormalizePath("/", target)
			matched := false
			for _, p := range st.Packages {
				files := p.Files
				if len(files) == 0 {
					files = defaultPackageFiles(p.Name)
				}
				for _, f := range files {
					if NormalizePath("/", f) == norm {
						arch := p.Arch
						if arch == "" {
							arch = "x86_64"
						}
						fmt.Fprintf(&out, "%s-%s.%s\n", p.Name, p.Version, arch)
						matched = true
					}
				}
			}
			if !matched {
				fmt.Fprintf(&errOut, "file %s is not owned by any package\n", target)
				code = 1
			}
		}
		return out.String(), errOut.String(), code, false
	}

	var selected []PackageEntry
	if queryAll || len(pkgTargets) == 0 {
		selected = st.Packages
	} else {
		for _, want := range pkgTargets {
			matched := false
			for _, p := range st.Packages {
				if p.Name == want {
					selected = append(selected, p)
					matched = true
					break
				}
			}
			if !matched {
				return "", fmt.Sprintf("package %s is not installed\n", want), 1, false
			}
		}
	}

	if queryFiles {
		var b strings.Builder
		for _, p := range selected {
			files := p.Files
			if len(files) == 0 {
				files = defaultPackageFiles(p.Name)
			}
			for _, f := range files {
				b.WriteString(f + "\n")
			}
		}
		return b.String(), "", 0, false
	}

	if qf != "" {
		tmpl := unescapeEcho(qf)
		var b strings.Builder
		for _, p := range selected {
			ver, rel := splitRPMVersionRelease(p.Version)
			arch := p.Arch
			if arch == "" {
				arch = "x86_64"
			}
			srcRPM := p.SourcePackage
			if srcRPM == "" {
				srcRPM = fmt.Sprintf("%s-%s.src.rpm", p.Name, p.Version)
			}
			r := strings.NewReplacer(
				"%{NAME}", p.Name,
				"%{VERSION}", ver,
				"%{RELEASE}", rel,
				"%{EPOCH}", "(none)",
				"%{ARCH}", arch,
				"%{EVR}", p.Version,
				"%{NVRA}", fmt.Sprintf("%s-%s.%s", p.Name, p.Version, arch),
				"%{SOURCERPM}", srcRPM,
				"%{VENDOR}", "Red Hat, Inc.",
				"%{SUMMARY}", p.Description,
			)
			b.WriteString(r.Replace(tmpl))
		}
		return b.String(), "", 0, false
	}

	if queryInfo {
		var b strings.Builder
		for _, p := range selected {
			ver, rel := splitRPMVersionRelease(p.Version)
			arch := p.Arch
			if arch == "" {
				arch = "x86_64"
			}
			fmt.Fprintf(&b, "Name        : %s\nVersion     : %s\nRelease     : %s\nArchitecture: %s\nSummary     : %s\n",
				p.Name, ver, rel, arch, p.Description)
		}
		return b.String(), "", 0, false
	}

	lines := make([]string, 0, len(selected))
	for _, p := range selected {
		arch := p.Arch
		if arch == "" {
			arch = "x86_64"
		}
		lines = append(lines, fmt.Sprintf("%s-%s.%s", p.Name, p.Version, arch))
	}
	return strings.Join(lines, "\n") + "\n", "", 0, false
}

func listDir(st *DeviceState, dir string, longFmt bool) string {
	dir = NormalizePath("/", dir)
	files := st.allFiles()
	entries := make(map[string]int) // name -> size (-1 for directory)

	prefix := dir
	if prefix != "/" {
		prefix += "/"
	}
	for fp, content := range files {
		if fp == dir {
			entries[path.Base(fp)] = len(content)
			continue
		}
		if !strings.HasPrefix(fp, prefix) {
			continue
		}
		rel := strings.TrimPrefix(fp, prefix)
		if idx := strings.IndexByte(rel, '/'); idx >= 0 {
			entries[rel[:idx]] = -1
		} else {
			entries[rel] = len(content)
		}
	}

	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	if !longFmt {
		return strings.Join(names, "  ")
	}
	lines := make([]string, 0, len(names))
	for _, name := range names {
		full := NormalizePath(dir, name)
		isDir := entries[name] < 0
		if linkTarget, ok := st.readSymlink(full); ok {
			meta := st.fileMetaFor(full, false)
			lines = append(lines, fmt.Sprintf("lrwxrwxrwx 1 %-4s %-4s %8d Jan 01 00:00 %s -> %s", meta.Owner, meta.Group, len(linkTarget), name, linkTarget))
			continue
		}
		meta := st.fileMetaFor(full, isDir)
		if isDir {
			lines = append(lines, fmt.Sprintf("%s 2 %-4s %-4s     4096 Jan 01 00:00 %s", formatModeString(meta.Mode, true, false), meta.Owner, meta.Group, name))
		} else {
			lines = append(lines, fmt.Sprintf("%s 1 %-4s %-4s %8d Jan 01 00:00 %s", formatModeString(meta.Mode, false, false), meta.Owner, meta.Group, entries[name], name))
		}
	}
	return strings.Join(lines, "\n")
}

func sliceLines(content string, n int, fromTail bool) string {
	lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	if len(lines) <= n {
		return strings.Join(lines, "\n")
	}
	if fromTail {
		return strings.Join(lines[len(lines)-n:], "\n")
	}
	return strings.Join(lines[:n], "\n")
}

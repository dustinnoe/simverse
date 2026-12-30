package macos

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/snmpserver"
	"github.com/dustinnoe/simverse/internal/sshserver"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/gosnmp/gosnmp"
	"golang.org/x/crypto/ssh"
)

// Compile-time interface assertions.
var (
	_ core.DeviceTwin            = (*Twin)(nil)
	_ core.PortPolicyTwin        = (*Twin)(nil)
	_ core.CustomPortsTwin       = (*Twin)(nil)
	_ core.CustomTCPTwin         = (*Twin)(nil)
	_ core.TelemetryAware        = (*Twin)(nil)
	_ core.ServiceChangeNotifier = (*Twin)(nil)
)

// Twin emulates a stateful macOS endpoint (Sequoia, Sonoma, Ventura, or Intel Mac)
// exposing OpenSSH (:22/tcp), Apple Remote Desktop / VNC (:5900/tcp), and optional SNMP (:161/udp).
type Twin struct {
	id          string
	ip          netip.Addr
	hostname    string
	store       *store.Store
	repo        *store.RecordRepository
	startedAt   time.Time
	hostSigners []ssh.Signer

	mu              sync.Mutex
	memState        *DeviceState // Fallback when st == nil.
	telemetry       *core.TelemetryBus
	onServiceChange func()
}

// New creates a macOS endpoint DeviceTwin backed by st (or in-memory state when st is nil).
func New(id string, ip netip.Addr, hostname string, st *store.Store) *Twin {
	if hostname == "" {
		hostname = id + ".net.simverse"
	}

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

	var repo *store.RecordRepository
	if st != nil {
		repo = st.NewRepository("device:" + id)
	}

	t := &Twin{
		id:          id,
		ip:          ip,
		hostname:    hostname,
		store:       st,
		repo:        repo,
		startedAt:   time.Now().UTC(),
		hostSigners: signers,
	}
	_ = t.ensureBaseline(context.Background())
	return t
}

func (t *Twin) ID() string       { return t.id }
func (t *Twin) Vendor() string   { return "macos" }
func (t *Twin) IP() netip.Addr   { return t.ip }
func (t *Twin) Hostname() string { return t.hostname }

// SetTelemetryBus attaches the shared TelemetryBus for publishing auth and audit events.
func (t *Twin) SetTelemetryBus(bus *core.TelemetryBus) {
	t.mu.Lock()
	t.telemetry = bus
	t.mu.Unlock()
}

// SetServiceChangeHook registers a callback invoked when SSH, VNC, or SNMP listeners change.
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

func (t *Twin) emitTelemetry(category, severity, protocol, message string, fields map[string]any) {
	t.mu.Lock()
	bus := t.telemetry
	t.mu.Unlock()
	if bus == nil {
		return
	}
	bus.Publish(core.TelemetryEvent{
		Source:   t.id,
		Category: category,
		Severity: severity,
		Protocol: protocol,
		Message:  message,
		Fields:   fields,
	})
}

// ServiceEnabled implements core.PortPolicyTwin.
func (t *Twin) ServiceEnabled(proto string) bool {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()

	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "ssh":
		return st.SSHEnabled
	case "snmp":
		return st.SNMPEnabled
	default:
		return false
	}
}

// CustomPorts implements core.CustomPortsTwin for Apple Remote Desktop / VNC (:5900/tcp).
func (t *Twin) CustomPorts() []core.CustomPort {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()

	if !st.VNCEnabled {
		return nil
	}
	return []core.CustomPort{
		{Name: "vnc", Network: "tcp", Port: 5900},
	}
}

// HandleHTTP is unused on macOS endpoint twins.
func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	http.NotFound(w, r)
}

func (t *Twin) baselineStateForProfile(profileName string) DeviceState {
	prof := BuiltinOSProfile(profileName)
	shortHost := strings.SplitN(t.hostname, ".", 2)[0]
	if shortHost == "" {
		shortHost = t.id
	}
	seedKey := t.id + "|" + t.hostname + "|" + t.ip.String()

	return DeviceState{
		Profile:         prof.Name,
		Hostname:        shortHost,
		FQDN:            t.hostname,
		ComputerName:    shortHost,
		LocalHostName:   shortHost,
		IP:              t.ip.String(),
		MACAddress:      deterministicMAC(seedKey),
		SerialNumber:    deterministicAppleSerial(seedKey),
		HardwareUUID:    deterministicUUID(seedKey),
		OS:              prof,
		SSHEnabled:      true,
		SSHBanner:       prof.SSHBanner,
		AllowPasswords:  true,
		VNCEnabled:      true,
		VNCPassword:     "simverse",
		VNCAllowNone:    false,
		SNMPEnabled:     false,
		SNMPCommunity:   "public",
		SNMPSysContact:  "admin@" + t.hostname,
		SNMPSysLocation: "Corporate Office",
		FileVaultEnabled:    true,
		SIPEnabled:          true,
		GatekeeperEnabled:   true,
		FirewallEnabled:     true,
		FirewallStealthMode: false,
		MDM: MDMConfig{
			Enrolled:     false,
			DEPEnrolled:  false,
			UserApproved: false,
		},
		Users: []UserAccount{
			{
				Username: "root",
				Password: "simverse",
				RealName: "System Administrator",
				UID:      0,
				GID:      0,
				Home:     "/var/root",
				Shell:    "/bin/sh",
				Groups:   []string{"wheel", "daemon", "kmem", "sys", "tty", "operator", "procview", "procmod", "everyone", "staff", "admin"},
				Admin:    true,
			},
			{
				Username: "admin",
				Password: "simverse",
				RealName: "Admin User",
				UID:      501,
				GID:      20,
				Home:     "/Users/admin",
				Shell:    "/bin/zsh",
				Groups:   []string{"staff", "everyone", "localaccounts", "admin", "_appserverusr", "_appserveradm", "_lpadmin", "com.apple.sharepoint.group.1", "_developer"},
				Admin:    true,
			},
		},
		Packages:      defaultHomebrewPackages(),
		PkgutilPkgs:   defaultPkgutilPackages(),
		Applications:  defaultApplications(prof.Arch),
		LaunchDaemons: defaultLaunchDaemons(true, true, true, false),
		Defaults:      defaultDefaultsDomains(true, false),
		Files:         map[string]string{},
		FileMeta:      map[string]FileMetadata{},
		Env: map[string]string{
			"PATH": "/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
			"LANG": "en_US.UTF-8",
		},
		NextPID: 600,
	}
}

func (t *Twin) baselineState() DeviceState {
	return t.baselineStateForProfile("macos_sequoia")
}

func (t *Twin) ensureBaseline(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.repo == nil {
		if t.memState == nil {
			base := t.baselineState()
			t.memState = &base
		}
		return nil
	}
	var st DeviceState
	if err := t.repo.Get(ctx, "state", "current", &st); errors.Is(err, store.ErrNotFound) {
		return t.repo.Put(ctx, "state", "current", t.baselineState())
	}
	return nil
}

func (t *Twin) loadStateLocked(ctx context.Context) DeviceState {
	if t.repo == nil {
		if t.memState == nil {
			base := t.baselineState()
			t.memState = &base
		}
		return cloneState(*t.memState)
	}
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
	if st.Defaults == nil {
		st.Defaults = make(map[string]map[string]any)
	}
	if st.Env == nil {
		st.Env = make(map[string]string)
	}
	if st.NextPID < 600 {
		st.NextPID = 600
	}
	return st
}

func (t *Twin) saveStateLocked(ctx context.Context, st DeviceState) error {
	if t.repo == nil {
		cp := cloneState(st)
		t.memState = &cp
		return nil
	}
	return t.repo.Put(ctx, "state", "current", st)
}

// Reset restores the macOS twin to its default baseline state.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	var err error
	if t.repo != nil {
		if err = t.repo.ClearTwin(ctx); err != nil {
			t.mu.Unlock()
			return err
		}
		err = t.repo.Put(ctx, "state", "current", t.baselineState())
	} else {
		base := t.baselineState()
		t.memState = &base
	}
	t.mu.Unlock()
	t.notifyServiceChange()
	return err
}

// Seed applies declarative scenario configuration to the macOS twin.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	var seed struct {
		OSProfile           string                    `json:"os_profile"`
		Profile             string                    `json:"profile"`
		Hostname            string                    `json:"hostname"`
		ComputerName        string                    `json:"computer_name"`
		LocalHostName       string                    `json:"local_host_name"`
		SerialNumber        string                    `json:"serial_number"`
		HardwareUUID        string                    `json:"hardware_uuid"`
		SSHEnabled          *bool                     `json:"ssh_enabled"`
		SSHBanner           string                    `json:"ssh_banner"`
		AllowPasswords      *bool                     `json:"allow_passwords"`
		VNCEnabled          *bool                     `json:"vnc_enabled"`
		VNCPassword         string                    `json:"vnc_password"`
		VNCAllowNone        *bool                     `json:"vnc_allow_none"`
		SNMPEnabled         *bool                     `json:"snmp_enabled"`
		SNMPCommunity       string                    `json:"snmp_community"`
		SNMPSysContact      string                    `json:"snmp_sys_contact"`
		SNMPSysLocation     string                    `json:"snmp_sys_location"`
		SNMP                *SNMPConfig               `json:"snmp"`
		FileVaultEnabled    *bool                     `json:"filevault_enabled"`
		SIPEnabled          *bool                     `json:"sip_enabled"`
		GatekeeperEnabled   *bool                     `json:"gatekeeper_enabled"`
		FirewallEnabled     *bool                     `json:"firewall_enabled"`
		FirewallStealthMode *bool                     `json:"firewall_stealth_mode"`
		MDM                 *MDMConfig                `json:"mdm"`
		Users               []UserAccount             `json:"users"`
		Packages            []HomebrewPackage         `json:"packages"`
		PkgutilPkgs         []string                  `json:"pkgutil_pkgs"`
		Applications        []Application             `json:"applications"`
		LaunchDaemons       []LaunchDaemon            `json:"launch_daemons"`
		Defaults            map[string]map[string]any `json:"defaults"`
		Files               []FileEntry               `json:"files"`
		Env                 map[string]string         `json:"env"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode macos seed: %w", err)
	}

	profileName := seed.OSProfile
	if profileName == "" {
		profileName = seed.Profile
	}
	st := t.baselineStateForProfile(profileName)

	if seed.Hostname != "" {
		st.Hostname = strings.TrimSpace(seed.Hostname)
		if seed.ComputerName == "" {
			st.ComputerName = st.Hostname
		}
		if seed.LocalHostName == "" {
			st.LocalHostName = st.Hostname
		}
	}
	if seed.ComputerName != "" {
		st.ComputerName = strings.TrimSpace(seed.ComputerName)
	}
	if seed.LocalHostName != "" {
		st.LocalHostName = strings.TrimSuffix(strings.TrimSpace(seed.LocalHostName), ".local")
	}
	if seed.SerialNumber != "" {
		st.SerialNumber = strings.TrimSpace(seed.SerialNumber)
	}
	if seed.HardwareUUID != "" {
		st.HardwareUUID = strings.TrimSpace(seed.HardwareUUID)
	}
	if seed.SSHEnabled != nil {
		st.SSHEnabled = *seed.SSHEnabled
	}
	if seed.SSHBanner != "" {
		st.SSHBanner = strings.TrimSpace(seed.SSHBanner)
	}
	if seed.AllowPasswords != nil {
		st.AllowPasswords = *seed.AllowPasswords
	}
	if seed.VNCEnabled != nil {
		st.VNCEnabled = *seed.VNCEnabled
	}
	if seed.VNCPassword != "" {
		st.VNCPassword = seed.VNCPassword
	}
	if seed.VNCAllowNone != nil {
		st.VNCAllowNone = *seed.VNCAllowNone
	}
	if seed.SNMPEnabled != nil {
		st.SNMPEnabled = *seed.SNMPEnabled
	}
	if seed.SNMPCommunity != "" {
		st.SNMPCommunity = seed.SNMPCommunity
	}
	if seed.SNMPSysContact != "" {
		st.SNMPSysContact = seed.SNMPSysContact
	}
	if seed.SNMPSysLocation != "" {
		st.SNMPSysLocation = seed.SNMPSysLocation
	}
	if seed.SNMP != nil {
		if seed.SNMP.Enabled != nil {
			st.SNMPEnabled = *seed.SNMP.Enabled
		}
		if seed.SNMP.Community != "" {
			st.SNMPCommunity = seed.SNMP.Community
		}
		if seed.SNMP.SysContact != "" {
			st.SNMPSysContact = seed.SNMP.SysContact
		}
		if seed.SNMP.SysLocation != "" {
			st.SNMPSysLocation = seed.SNMP.SysLocation
		}
	}
	if seed.FileVaultEnabled != nil {
		st.FileVaultEnabled = *seed.FileVaultEnabled
	}
	if seed.SIPEnabled != nil {
		st.SIPEnabled = *seed.SIPEnabled
	}
	if seed.GatekeeperEnabled != nil {
		st.GatekeeperEnabled = *seed.GatekeeperEnabled
	}
	if seed.FirewallEnabled != nil {
		st.FirewallEnabled = *seed.FirewallEnabled
	}
	if seed.FirewallStealthMode != nil {
		st.FirewallStealthMode = *seed.FirewallStealthMode
	}
	if seed.MDM != nil {
		st.MDM = *seed.MDM
	}

	// Keep firewall defaults aligned with seeded security flags.
	if st.Defaults["com.apple.alf"] == nil {
		st.Defaults["com.apple.alf"] = make(map[string]any)
	}
	if st.FirewallEnabled {
		st.Defaults["com.apple.alf"]["globalstate"] = 1
	} else {
		st.Defaults["com.apple.alf"]["globalstate"] = 0
	}
	if st.FirewallStealthMode {
		st.Defaults["com.apple.alf"]["stealthenabled"] = 1
	} else {
		st.Defaults["com.apple.alf"]["stealthenabled"] = 0
	}

	if len(seed.Users) > 0 {
		nextUID := 501
		users := make([]UserAccount, 0, len(seed.Users))
		for _, u := range seed.Users {
			if strings.TrimSpace(u.Username) == "" {
				continue
			}
			if u.UID == 0 && u.Username != "root" {
				u.UID = nextUID
				nextUID++
			}
			if u.GID == 0 && u.Username != "root" {
				u.GID = 20 // staff
			}
			if u.Home == "" {
				if u.Username == "root" {
					u.Home = "/var/root"
				} else {
					u.Home = "/Users/" + u.Username
				}
			}
			if u.Shell == "" {
				if u.Username == "root" {
					u.Shell = "/bin/sh"
				} else {
					u.Shell = "/bin/zsh"
				}
			}
			if u.RealName == "" {
				u.RealName = u.Username
			}
			if len(u.Groups) == 0 {
				if u.Username == "root" {
					u.Groups = []string{"wheel", "staff", "admin"}
				} else if u.Admin {
					u.Groups = []string{"staff", "admin", "everyone", "localaccounts"}
				} else {
					u.Groups = []string{"staff", "everyone", "localaccounts"}
				}
			}
			users = append(users, u)
		}
		st.Users = users
	}

	if len(seed.Packages) > 0 {
		for _, pkg := range seed.Packages {
			if strings.TrimSpace(pkg.Name) == "" {
				continue
			}
			if pkg.Version == "" {
				pkg.Version = "1.0.0"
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

	if len(seed.PkgutilPkgs) > 0 {
		seen := make(map[string]bool, len(st.PkgutilPkgs))
		for _, p := range st.PkgutilPkgs {
			seen[p] = true
		}
		for _, p := range seed.PkgutilPkgs {
			p = strings.TrimSpace(p)
			if p != "" && !seen[p] {
				seen[p] = true
				st.PkgutilPkgs = append(st.PkgutilPkgs, p)
			}
		}
	}

	if len(seed.Applications) > 0 {
		for _, app := range seed.Applications {
			if strings.TrimSpace(app.Name) == "" {
				continue
			}
			if app.Version == "" {
				app.Version = "1.0"
			}
			if app.Location == "" {
				name := app.Name
				if !strings.HasSuffix(name, ".app") {
					name += ".app"
				}
				app.Location = "/Applications/" + name
			}
			if app.ObtainedFrom == "" {
				app.ObtainedFrom = "Identified Developer"
			}
			if app.Arch == "" {
				if st.OS.Arch == "x86_64" {
					app.Arch = "Intel"
				} else {
					app.Arch = "Universal"
				}
			}
			replaced := false
			for i := range st.Applications {
				if strings.EqualFold(st.Applications[i].Name, app.Name) {
					st.Applications[i] = app
					replaced = true
					break
				}
			}
			if !replaced {
				st.Applications = append(st.Applications, app)
			}
		}
	}

	// Sync baseline launch daemons with service flags before applying overrides.
	st.LaunchDaemons = defaultLaunchDaemons(st.SSHEnabled, st.VNCEnabled, st.FirewallEnabled, st.SNMPEnabled)
	if len(seed.LaunchDaemons) > 0 {
		for _, d := range seed.LaunchDaemons {
			if strings.TrimSpace(d.Label) == "" {
				continue
			}
			if d.Path == "" {
				d.Path = "/Library/LaunchDaemons/" + d.Label + ".plist"
			}
			if d.Running && d.PID == 0 {
				d.PID = st.NextPID
				st.NextPID++
			}
			if !d.Running {
				d.PID = 0
			}
			if existing, idx := st.findDaemon(d.Label); existing != nil {
				st.LaunchDaemons[idx] = d
			} else {
				st.LaunchDaemons = append(st.LaunchDaemons, d)
			}
		}
	}

	for dom, kv := range seed.Defaults {
		if st.Defaults[dom] == nil {
			st.Defaults[dom] = make(map[string]any, len(kv))
		}
		for k, v := range kv {
			st.Defaults[dom][k] = v
		}
	}

	for _, f := range seed.Files {
		if strings.TrimSpace(f.Path) == "" {
			continue
		}
		norm := NormalizePath("/", f.Path)
		content := f.Content
		if f.ContentBase64 != "" {
			if dec, decErr := base64.StdEncoding.DecodeString(f.ContentBase64); decErr == nil {
				content = string(dec)
			}
		}
		st.Files[norm] = content
		var meta FileMetadata
		hasMeta := false
		if f.Mode != "" {
			if parsed, pErr := strconv.ParseUint(strings.TrimPrefix(f.Mode, "0o"), 8, 32); pErr == nil {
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
		if hasMeta {
			st.FileMeta[norm] = meta
		}
	}

	for k, v := range seed.Env {
		st.Env[k] = v
	}

	t.mu.Lock()
	err = t.saveStateLocked(ctx, st)
	t.mu.Unlock()
	if err == nil {
		t.notifyServiceChange()
	}
	return err
}

// -----------------------------------------------------------------------------
// OpenSSH (:22/tcp)
// -----------------------------------------------------------------------------

// HandleSSH serves OpenSSH password and public-key sessions backed by the macOS zsh interpreter.
func (t *Twin) HandleSSH(ctx context.Context, conn net.Conn) error {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	if !st.SSHEnabled {
		return conn.Close()
	}

	banner := st.SSHBanner
	if banner == "" {
		banner = "SSH-2.0-OpenSSH_9.8"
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
			t.emitTelemetry("auth", "info", "ssh", fmt.Sprintf("Accepted %s for %s from %s", method, user, remoteAddr), map[string]any{
				"user":        user,
				"method":      method,
				"remote_addr": remoteAddr,
			})
		},
		OnAuthFailure: func(user, method, remoteAddr string) {
			t.emitTelemetry("auth", "warn", "ssh", fmt.Sprintf("Failed %s for %s from %s", method, user, remoteAddr), map[string]any{
				"user":        user,
				"method":      method,
				"remote_addr": remoteAddr,
			})
		},
	}

	return sshserver.ServeConnWithOptions(ctx, conn, opts, func(perms *ssh.Permissions, user string) sshserver.SessionHandler {
		u := user
		if perms != nil && perms.Extensions["user"] != "" {
			u = perms.Extensions["user"]
		}
		if u == "" {
			u = "admin"
		}
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		t.mu.Unlock()

		home := "/Users/" + u
		shell := "/bin/zsh"
		if acct, _ := cur.findUser(u); acct != nil {
			if acct.Home != "" {
				home = acct.Home
			}
			if acct.Shell != "" {
				shell = acct.Shell
			}
		} else if u == "root" {
			home = "/var/root"
			shell = "/bin/sh"
		}

		env := make(map[string]string, len(cur.Env)+8)
		for k, v := range cur.Env {
			env[k] = v
		}
		env["USER"] = u
		env["LOGNAME"] = u
		env["HOME"] = home
		env["PWD"] = home
		env["SHELL"] = shell
		env["TERM"] = "xterm-256color"
		if env["PATH"] == "" {
			env["PATH"] = "/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
		}

		return &macosSession{
			twin:  t,
			user:  u,
			home:  home,
			cwd:   home,
			shell: shell,
			env:   env,
		}
	})
}

// -----------------------------------------------------------------------------
// Optional SNMPv1/v2c (:161/udp, disabled by default)
// -----------------------------------------------------------------------------

// HandleSNMP serves MIB-II and HOST-RESOURCES-MIB responses when snmp_enabled is true.
func (t *Twin) HandleSNMP(ctx context.Context, pdu []byte) ([]byte, error) {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	if !st.SNMPEnabled {
		return nil, nil
	}
	community := st.SNMPCommunity
	if community == "" {
		community = "public"
	}
	return snmpserver.ServePDU(pdu, community, t.buildMIB(st))
}

func (t *Twin) buildMIB(st DeviceState) map[string]gosnmp.SnmpPDU {
	uptimeTicks := uint32(time.Since(t.startedAt).Milliseconds() / 10)
	p := st.effectiveProfile()
	runningProcs := 1 // launchd
	for _, d := range st.LaunchDaemons {
		if d.Running {
			runningProcs++
		}
	}
	memKB := p.MemoryKB
	if memKB <= 0 {
		memKB = 16 * 1024 * 1024
	}
	sysName := st.FQDN
	if sysName == "" {
		sysName = st.Hostname
	}

	return map[string]gosnmp.SnmpPDU{
		// MIB-II System Group (Darwin net-snmp OID .1.3.6.1.4.1.8072.3.2.16)
		"1.3.6.1.2.1.1.1.0": {Type: gosnmp.OctetString, Value: st.sysDescr()},
		"1.3.6.1.2.1.1.2.0": {Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.8072.3.2.16"},
		"1.3.6.1.2.1.1.3.0": {Type: gosnmp.TimeTicks, Value: uptimeTicks},
		"1.3.6.1.2.1.1.4.0": {Type: gosnmp.OctetString, Value: st.SNMPSysContact},
		"1.3.6.1.2.1.1.5.0": {Type: gosnmp.OctetString, Value: sysName},
		"1.3.6.1.2.1.1.6.0": {Type: gosnmp.OctetString, Value: st.SNMPSysLocation},
		"1.3.6.1.2.1.1.7.0": {Type: gosnmp.Integer, Value: 72},

		// MIB-II Interfaces Group
		"1.3.6.1.2.1.2.1.0":      {Type: gosnmp.Integer, Value: 2},
		"1.3.6.1.2.1.2.2.1.1.1":  {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.2.1":  {Type: gosnmp.OctetString, Value: "lo0"},
		"1.3.6.1.2.1.2.2.1.7.1":  {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.8.1":  {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.1.2":  {Type: gosnmp.Integer, Value: 2},
		"1.3.6.1.2.1.2.2.1.2.2":  {Type: gosnmp.OctetString, Value: "en0"},
		"1.3.6.1.2.1.2.2.1.7.2":  {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.8.2":  {Type: gosnmp.Integer, Value: 1},

		// HOST-RESOURCES-MIB
		"1.3.6.1.2.1.25.1.1.0": {Type: gosnmp.TimeTicks, Value: uptimeTicks},
		"1.3.6.1.2.1.25.1.6.0": {Type: gosnmp.Integer, Value: runningProcs},
		"1.3.6.1.2.1.25.2.2.0": {Type: gosnmp.Integer, Value: memKB},
	}
}

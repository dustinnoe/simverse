package linux

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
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
	id         string
	ip         netip.Addr
	hostname   string
	store      *store.Store
	repo       *store.RecordRepository
	startedAt  time.Time
	hostSigner ssh.Signer

	mu              sync.Mutex
	onServiceChange func()
}

// New creates a new Linux server twin with an Ubuntu 24.04 LTS baseline.
func New(id string, ip netip.Addr, hostname string, st *store.Store) *Twin {
	var signer ssh.Signer
	if _, priv, err := ed25519.GenerateKey(rand.Reader); err == nil {
		signer, _ = ssh.NewSignerFromKey(priv)
	}
	t := &Twin{
		id:         id,
		ip:         ip,
		hostname:   hostname,
		store:      st,
		repo:       st.NewRepository("device:" + id),
		startedAt:  time.Now().UTC(),
		hostSigner: signer,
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

func (t *Twin) baselineState() DeviceState {
	shortHost := strings.SplitN(t.hostname, ".", 2)[0]
	if shortHost == "" {
		shortHost = t.id
	}
	profile := BuiltinOSProfile("ubuntu_24_04")
	return DeviceState{
		Hostname:       shortHost,
		FQDN:           t.hostname,
		IP:             t.ip.String(),
		OS:             profile,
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
		Packages: []PackageEntry{
			{Name: "openssh-server", Version: "1:9.6p1-3ubuntu13.5", Arch: "amd64", Description: "secure shell (SSH) server"},
			{Name: "openssl", Version: "3.0.13-0ubuntu3.4", Arch: "amd64", Description: "Secure Sockets Layer toolkit"},
			{Name: "curl", Version: "8.5.0-2ubuntu10.5", Arch: "amd64", Description: "command line tool for transferring data"},
			{Name: "sudo", Version: "1.9.15p5-3ubuntu5", Arch: "amd64", Description: "Provide limited super user privileges"},
		},
		Processes: []ProcessEntry{
			{PID: 1, User: "root", Command: "/sbin/init"},
			{PID: 318, User: "root", Command: "/lib/systemd/systemd-journald"},
			{PID: 744, User: "root", Command: "/usr/sbin/cron -f"},
			{PID: 812, User: "root", Command: "sshd: /usr/sbin/sshd -D [listener]"},
		},
		ListeningPorts: []PortEntry{
			{Proto: "tcp", Addr: "0.0.0.0", Port: 22, Process: "sshd", PID: 812},
		},
		Files: map[string]string{
			"/etc/ssh/sshd_config": "Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\n",
		},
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

// Seed applies declarative scenario configuration to the Linux twin.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()

	raw, err := json.Marshal(data)
	if err != nil {
		t.mu.Unlock()
		return err
	}

	var seed struct {
		OSProfile      string            `json:"os_profile"`
		Hostname       string            `json:"hostname"`
		KernelRelease  string            `json:"kernel_release"`
		SSHEnabled     *bool             `json:"ssh_enabled"`
		SSHBanner      string            `json:"ssh_banner"`
		AllowPasswords *bool             `json:"allow_passwords"`
		Users          []UserAccount     `json:"users"`
		Services       []ServiceEntry    `json:"services"`
		Packages       []PackageEntry    `json:"packages"`
		Processes      []ProcessEntry    `json:"processes"`
		ListeningPorts []PortEntry       `json:"listening_ports"`
		Files          []FileEntry       `json:"files"`
		Env            map[string]string `json:"env"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		t.mu.Unlock()
		return fmt.Errorf("decode linux seed: %w", err)
	}

	st := t.baselineState()
	if seed.OSProfile != "" {
		st.OS = BuiltinOSProfile(seed.OSProfile)
		st.SSHBanner = st.OS.SSHBanner
		if st.OS.PkgManager == "rpm" {
			st.Packages = []PackageEntry{
				{Name: "openssh-server", Version: "8.7p1-38.el9", Arch: "x86_64", Description: "An open source SSH server daemon"},
				{Name: "openssl", Version: "3.0.7-27.el9", Arch: "x86_64", Description: "Utilities from the general purpose cryptography library"},
				{Name: "curl", Version: "7.76.1-29.el9_4", Arch: "x86_64", Description: "A utility for getting files from remote servers"},
				{Name: "sudo", Version: "1.9.5p2-10.el9", Arch: "x86_64", Description: "Allows restricted root access for specified users"},
			}
			for i := range st.Services {
				if st.Services[i].Name == "ssh" {
					st.Services[i].Name = "sshd"
				}
			}
		}
	}
	if seed.Hostname != "" {
		st.Hostname = seed.Hostname
	}
	if seed.KernelRelease != "" {
		st.OS.KernelRelease = seed.KernelRelease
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
		st.Files[NormalizePath("/", f.Path)] = f.Content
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
		HostSigner:    t.hostSigner,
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
		if acct, _ := cur.findUser(u); acct != nil && acct.Home != "" {
			cwd = acct.Home
		} else if u == "root" {
			cwd = "/root"
		}
		var remoteAddr string
		if addr := conn.RemoteAddr(); addr != nil {
			remoteAddr = addr.String()
		}
		return &linuxSession{
			twin:       t,
			user:       u,
			cwd:        cwd,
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
	remoteAddr string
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
	if acct, _ := st.findUser(s.user); acct != nil && acct.Home != "" && strings.HasPrefix(dir, acct.Home) {
		dir = "~" + strings.TrimPrefix(dir, acct.Home)
	}
	return fmt.Sprintf("%s@%s:%s%s ", s.user, st.Hostname, dir, sig)
}

func (s *linuxSession) Exec(ctx context.Context, line string) (string, bool) {
	stdout, stderr, _, exit := s.ExecDetailed(ctx, line)
	if stderr != "" {
		if stdout != "" {
			return stdout + "\n" + stderr, exit
		}
		return stderr, exit
	}
	return stdout, exit
}

func (s *linuxSession) ExecDetailed(ctx context.Context, line string) (string, string, uint32, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", "", 0, false
	}

	s.twin.recordAudit(ctx, "SSH_EXEC", "/ssh/exec", s.remoteAddr, 200, fmt.Sprintf("user=%s cmd=%s", s.user, trimmed))

	// Support sequential chaining with ';' and conditional chaining with '&&'.
	var outBuf, errBuf strings.Builder
	var lastCode uint32
	for _, semiPart := range splitTopLevel(trimmed, ';') {
		for _, andPart := range splitTopLevel(semiPart, '&') {
			cmd := strings.TrimSpace(andPart)
			if cmd == "" {
				continue
			}
			stdout, stderr, code, exit := s.execPipeline(ctx, cmd)
			if stdout != "" {
				if outBuf.Len() > 0 && !strings.HasSuffix(outBuf.String(), "\n") {
					outBuf.WriteByte('\n')
				}
				outBuf.WriteString(stdout)
			}
			if stderr != "" {
				if errBuf.Len() > 0 && !strings.HasSuffix(errBuf.String(), "\n") {
					errBuf.WriteByte('\n')
				}
				errBuf.WriteString(stderr)
			}
			lastCode = code
			if exit {
				return outBuf.String(), errBuf.String(), lastCode, true
			}
			if code != 0 {
				break
			}
		}
	}
	return outBuf.String(), errBuf.String(), lastCode, false
}

func (s *linuxSession) execPipeline(ctx context.Context, cmd string) (string, string, uint32, bool) {
	// Handle output redirection ('>>' or '>') at the end of a command.
	redirectPath := ""
	redirectAppend := false
	if idx := findRedirection(cmd); idx >= 0 {
		op := cmd[idx:]
		if strings.HasPrefix(op, ">>") {
			redirectAppend = true
			redirectPath = strings.TrimSpace(op[2:])
		} else {
			redirectPath = strings.TrimSpace(op[1:])
		}
		cmd = strings.TrimSpace(cmd[:idx])
	}

	stages := splitTopLevel(cmd, '|')
	stdout, stderr, code, exit := s.execSingle(ctx, strings.TrimSpace(stages[0]))
	if exit || code != 0 {
		return stdout, stderr, code, exit
	}
	for _, stage := range stages[1:] {
		stdout, stderr, code = applyPipeFilter(stdout, strings.TrimSpace(stage))
		if code != 0 {
			return stdout, stderr, code, false
		}
	}

	if redirectPath != "" {
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		target := NormalizePath(s.cwd, strings.Trim(redirectPath, `"'`))
		content := stdout
		if content != "" && !strings.HasSuffix(content, "\n") {
			content += "\n"
		}
		if redirectAppend {
			prev, _ := st.readFile(target)
			st.Files[target] = prev + content
		} else {
			st.Files[target] = content
		}
		_ = s.twin.saveStateLocked(ctx, st)
		s.twin.mu.Unlock()
		return "", stderr, 0, false
	}

	return stdout, stderr, code, false
}

func (s *linuxSession) execSingle(ctx context.Context, cmd string) (string, string, uint32, bool) {
	args := tokenizeShell(cmd)
	if len(args) == 0 {
		return "", "", 0, false
	}

	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	asRoot := s.user == "root"
	if args[0] == "sudo" {
		if !st.isPrivileged(s.user) {
			return "", fmt.Sprintf("%s is not in the sudoers file.", s.user), 1, false
		}
		asRoot = true
		args = args[1:]
		for len(args) > 0 && strings.HasPrefix(args[0], "-") {
			args = args[1:]
		}
		if len(args) == 0 {
			return "", "usage: sudo command", 1, false
		}
	}

	bin := args[0]
	rest := args[1:]

	switch bin {
	case "exit", "logout":
		return "logout", "", 0, true

	case "whoami":
		if asRoot {
			return "root", "", 0, false
		}
		return s.user, "", 0, false

	case "id":
		targetUser := s.user
		if asRoot && len(rest) == 0 {
			targetUser = "root"
		} else if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
			targetUser = rest[0]
		}
		u, _ := st.findUser(targetUser)
		if u == nil {
			return "", fmt.Sprintf("id: '%s': no such user", targetUser), 1, false
		}
		groups := u.Groups
		if len(groups) == 0 {
			groups = []string{u.Username}
		}
		return fmt.Sprintf("uid=%d(%s) gid=%d(%s) groups=%s", u.UID, u.Username, u.GID, groups[0], strings.Join(groups, ",")), "", 0, false

	case "hostname":
		if len(rest) > 0 {
			switch rest[0] {
			case "-f", "--fqdn":
				return st.FQDN, "", 0, false
			case "-I", "--all-ip-addresses":
				return st.IP, "", 0, false
			}
		}
		return st.Hostname, "", 0, false

	case "uname":
		flag := "-s"
		if len(rest) > 0 {
			flag = rest[0]
		}
		switch flag {
		case "-a":
			return fmt.Sprintf("Linux %s %s %s %s GNU/Linux", st.Hostname, st.OS.KernelRelease, st.OS.KernelVersion, st.OS.Arch), "", 0, false
		case "-r":
			return st.OS.KernelRelease, "", 0, false
		case "-n":
			return st.Hostname, "", 0, false
		case "-m":
			return st.OS.Arch, "", 0, false
		default:
			return "Linux", "", 0, false
		}

	case "uptime":
		up := time.Since(s.twin.startedAt).Round(time.Second)
		return fmt.Sprintf(" %s up %s,  1 user,  load average: 0.08, 0.05, 0.01", time.Now().UTC().Format("15:04:05"), up), "", 0, false

	case "date":
		return time.Now().UTC().Format(time.UnixDate), "", 0, false

	case "pwd":
		return s.cwd, "", 0, false

	case "cd":
		target := ""
		if len(rest) == 0 || rest[0] == "~" {
			if acct, _ := st.findUser(s.user); acct != nil && acct.Home != "" {
				target = acct.Home
			} else {
				target = "/"
			}
		} else {
			target = NormalizePath(s.cwd, rest[0])
		}
		s.cwd = target
		return "", "", 0, false

	case "echo":
		return strings.Join(rest, " "), "", 0, false

	case "env":
		lines := []string{
			"USER=" + s.user,
			"HOME=" + s.cwd,
			"HOSTNAME=" + st.Hostname,
			"SHELL=/bin/bash",
		}
		keys := make([]string, 0, len(st.Env))
		for k := range st.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			lines = append(lines, k+"="+st.Env[k])
		}
		return strings.Join(lines, "\n"), "", 0, false

	case "cat":
		if len(rest) == 0 {
			return "", "cat: missing file operand", 1, false
		}
		var out strings.Builder
		for _, p := range rest {
			if strings.HasPrefix(p, "-") {
				continue
			}
			content, ok := st.readFile(NormalizePath(s.cwd, p))
			if !ok {
				return "", fmt.Sprintf("cat: %s: No such file or directory", p), 1, false
			}
			out.WriteString(content)
		}
		return strings.TrimRight(out.String(), "\n"), "", 0, false

	case "head", "tail":
		n := 10
		fileArg := ""
		for i := 0; i < len(rest); i++ {
			if rest[i] == "-n" && i+1 < len(rest) {
				if v, err := strconv.Atoi(rest[i+1]); err == nil && v > 0 {
					n = v
				}
				i++
				continue
			}
			if strings.HasPrefix(rest[i], "-") {
				if v, err := strconv.Atoi(strings.TrimPrefix(rest[i], "-")); err == nil && v > 0 {
					n = v
				}
				continue
			}
			fileArg = rest[i]
		}
		if fileArg == "" {
			return "", bin + ": missing file operand", 1, false
		}
		content, ok := st.readFile(NormalizePath(s.cwd, fileArg))
		if !ok {
			return "", fmt.Sprintf("%s: cannot open '%s' for reading: No such file or directory", bin, fileArg), 1, false
		}
		return sliceLines(content, n, bin == "tail"), "", 0, false

	case "grep":
		ignoreCase := false
		var pos []string
		for _, a := range rest {
			if strings.HasPrefix(a, "-") {
				if strings.Contains(a, "i") {
					ignoreCase = true
				}
				continue
			}
			pos = append(pos, a)
		}
		if len(pos) < 2 {
			return "", "usage: grep [-i] pattern file", 2, false
		}
		content, ok := st.readFile(NormalizePath(s.cwd, pos[1]))
		if !ok {
			return "", fmt.Sprintf("grep: %s: No such file or directory", pos[1]), 2, false
		}
		matches := grepText(content, pos[0], ignoreCase)
		if matches == "" {
			return "", "", 1, false
		}
		return matches, "", 0, false

	case "ls":
		longFmt := false
		dirArg := s.cwd
		for _, a := range rest {
			if strings.HasPrefix(a, "-") {
				if strings.Contains(a, "l") {
					longFmt = true
				}
				continue
			}
			dirArg = NormalizePath(s.cwd, a)
		}
		return listDir(&st, dirArg, longFmt), "", 0, false

	case "touch":
		if len(rest) == 0 {
			return "", "touch: missing file operand", 1, false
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
			return "", "rm: missing operand", 1, false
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
		return formatDpkg(&st, rest), "", 0, false

	case "rpm":
		return formatRPM(&st, rest)

	case "apt":
		if len(rest) > 0 && rest[0] == "list" {
			lines := []string{"Listing..."}
			for _, p := range st.Packages {
				lines = append(lines, fmt.Sprintf("%s/now %s %s [installed,local]", p.Name, p.Version, p.Arch))
			}
			return strings.Join(lines, "\n"), "", 0, false
		}
		return "Reading package lists... Done", "", 0, false

	case "systemctl":
		return s.execSystemctl(ctx, rest, asRoot)

	case "ps":
		lines := []string{"USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND"}
		for _, p := range st.Processes {
			lines = append(lines, fmt.Sprintf("%-8s %5d  0.0  0.1  14280  3200 ?        Ss   00:00   0:00 %s", p.User, p.PID, p.Command))
		}
		return strings.Join(lines, "\n"), "", 0, false

	case "kill":
		pidStr := ""
		for _, a := range rest {
			if !strings.HasPrefix(a, "-") {
				pidStr = a
			}
		}
		pid, err := strconv.Atoi(pidStr)
		if err != nil {
			return "", "kill: usage: kill [-9] pid", 1, false
		}
		s.twin.mu.Lock()
		cur := s.twin.loadStateLocked(ctx)
		found := false
		kept := make([]ProcessEntry, 0, len(cur.Processes))
		for _, p := range cur.Processes {
			if p.PID == pid {
				found = true
				continue
			}
			kept = append(kept, p)
		}
		if !found {
			s.twin.mu.Unlock()
			return "", fmt.Sprintf("kill: (%d) - No such process", pid), 1, false
		}
		cur.Processes = kept
		_ = s.twin.saveStateLocked(ctx, cur)
		s.twin.mu.Unlock()
		return "", "", 0, false

	case "ip":
		if len(rest) > 0 && strings.HasPrefix(rest[0], "r") {
			return fmt.Sprintf("default via 10.10.0.1 dev eth0\n10.10.0.0/16 dev eth0 proto kernel scope link src %s", st.IP), "", 0, false
		}
		return fmt.Sprintf("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n    inet %s/16 scope global eth0", st.IP), "", 0, false

	case "ss", "netstat":
		lines := []string{"Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process"}
		for _, lp := range st.ListeningPorts {
			proc := ""
			if lp.Process != "" {
				proc = fmt.Sprintf(`users:((%q,pid=%d,fd=3))`, lp.Process, lp.PID)
			}
			lines = append(lines, fmt.Sprintf("%-5s LISTEN 0      128    %s:%-5d 0.0.0.0:*        %s", lp.Proto, lp.Addr, lp.Port, proc))
		}
		return strings.Join(lines, "\n"), "", 0, false

	case "usermod", "passwd":
		return s.execUserLock(ctx, bin, rest, asRoot)

	case "help":
		return "Supported commands: whoami, id, hostname, uname, uptime, date, pwd, cd, ls, cat, head, tail, grep, echo, touch, rm, env, dpkg, rpm, apt, systemctl, ps, kill, ip, ss, netstat, usermod, passwd, sudo, exit", "", 0, false

	default:
		return "", fmt.Sprintf("bash: %s: command not found", bin), 127, false
	}
}

func (s *linuxSession) execSystemctl(ctx context.Context, rest []string, asRoot bool) (string, string, uint32, bool) {
	if len(rest) == 0 {
		return "", "usage: systemctl [status|is-active|start|stop|restart|enable|disable|list-units] [unit]", 1, false
	}
	action := strings.ToLower(rest[0])

	s.twin.mu.Lock()
	cur := s.twin.loadStateLocked(ctx)

	if action == "list-units" {
		s.twin.mu.Unlock()
		lines := []string{"UNIT                     LOAD   ACTIVE   SUB     DESCRIPTION"}
		for _, svc := range cur.Services {
			sub := "running"
			if svc.Active != "active" {
				sub = "dead"
			}
			lines = append(lines, fmt.Sprintf("%-24s loaded %-8s %-7s %s", svc.Name+".service", svc.Active, sub, svc.Description))
		}
		return strings.Join(lines, "\n"), "", 0, false
	}

	if len(rest) < 2 {
		s.twin.mu.Unlock()
		return "", fmt.Sprintf("systemctl %s: unit name required", action), 1, false
	}
	unit := rest[1]
	svc, idx := cur.findService(unit)
	if svc == nil {
		s.twin.mu.Unlock()
		return "", fmt.Sprintf("Unit %s.service could not be found.", strings.TrimSuffix(unit, ".service")), 4, false
	}

	switch action {
	case "status":
		s.twin.mu.Unlock()
		code := uint32(0)
		if svc.Active != "active" {
			code = 3
		}
		return fmt.Sprintf("● %s.service - %s\n     Loaded: loaded (/lib/systemd/system/%s.service; %s)\n     Active: %s\n   Main PID: %d",
			svc.Name, svc.Description, svc.Name, svc.Enabled, svc.Active, svc.PID), "", code, false

	case "is-active":
		s.twin.mu.Unlock()
		code := uint32(0)
		if svc.Active != "active" {
			code = 3
		}
		return svc.Active, "", code, false

	case "start", "stop", "restart", "enable", "disable":
		if !asRoot {
			s.twin.mu.Unlock()
			return "", "Interactive authentication required (use sudo).", 1, false
		}
		isSSH := svc.Name == "ssh" || svc.Name == "sshd"
		sshChanged := false
		switch action {
		case "start", "restart":
			cur.Services[idx].Active = "active"
			if isSSH && !cur.SSHEnabled {
				cur.SSHEnabled = true
				sshChanged = true
			}
		case "stop":
			cur.Services[idx].Active = "inactive"
			if isSSH && cur.SSHEnabled {
				cur.SSHEnabled = false
				sshChanged = true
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
		return "", fmt.Sprintf("Unknown command verb %s.", action), 1, false
	}
}

func (s *linuxSession) execUserLock(ctx context.Context, bin string, rest []string, asRoot bool) (string, string, uint32, bool) {
	if !asRoot {
		return "", bin + ": Permission denied.", 1, false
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
		return "", fmt.Sprintf("usage: %s -L|-U <username>", bin), 2, false
	}
	s.twin.mu.Lock()
	cur := s.twin.loadStateLocked(ctx)
	u, idx := cur.findUser(target)
	if u == nil {
		s.twin.mu.Unlock()
		return "", fmt.Sprintf("%s: user '%s' does not exist", bin, target), 6, false
	}
	cur.Users[idx].Locked = lock
	_ = s.twin.saveStateLocked(ctx, cur)
	s.twin.mu.Unlock()
	if lock {
		return fmt.Sprintf("Account %s locked.", target), "", 0, false
	}
	return fmt.Sprintf("Account %s unlocked.", target), "", 0, false
}

func formatDpkg(st *DeviceState, args []string) string {
	var b strings.Builder
	b.WriteString("Desired=Unknown/Install/Remove/Purge/Hold\n")
	b.WriteString("| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n")
	b.WriteString("||/ Name                 Version                    Architecture Description\n")
	b.WriteString("+++-====================-==========================-============-=================================\n")
	for _, p := range st.Packages {
		fmt.Fprintf(&b, "ii  %-20s %-26s %-12s %s\n", p.Name, p.Version, p.Arch, p.Description)
	}
	return strings.TrimRight(b.String(), "\n")
}

func formatRPM(st *DeviceState, args []string) (string, string, uint32, bool) {
	if len(args) >= 2 && args[0] == "-q" {
		want := args[1]
		for _, p := range st.Packages {
			if p.Name == want {
				return fmt.Sprintf("%s-%s.%s", p.Name, p.Version, p.Arch), "", 0, false
			}
		}
		return "", fmt.Sprintf("package %s is not installed", want), 1, false
	}
	lines := make([]string, 0, len(st.Packages))
	for _, p := range st.Packages {
		lines = append(lines, fmt.Sprintf("%s-%s.%s", p.Name, p.Version, p.Arch))
	}
	return strings.Join(lines, "\n"), "", 0, false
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
		if entries[name] < 0 {
			lines = append(lines, fmt.Sprintf("drwxr-xr-x 2 root root     4096 Jan 01 00:00 %s", name))
		} else {
			lines = append(lines, fmt.Sprintf("-rw-r--r-- 1 root root %8d Jan 01 00:00 %s", entries[name], name))
		}
	}
	return strings.Join(lines, "\n")
}

func applyPipeFilter(input, stage string) (string, string, uint32) {
	args := tokenizeShell(stage)
	if len(args) == 0 {
		return input, "", 0
	}
	switch args[0] {
	case "grep":
		ignoreCase := false
		pattern := ""
		for _, a := range args[1:] {
			if strings.HasPrefix(a, "-") {
				if strings.Contains(a, "i") {
					ignoreCase = true
				}
				continue
			}
			pattern = a
		}
		out := grepText(input, pattern, ignoreCase)
		if out == "" {
			return "", "", 1
		}
		return out, "", 0
	case "head", "tail":
		n := 10
		for i := 1; i < len(args); i++ {
			if args[i] == "-n" && i+1 < len(args) {
				if v, err := strconv.Atoi(args[i+1]); err == nil && v > 0 {
					n = v
				}
				i++
			} else if strings.HasPrefix(args[i], "-") {
				if v, err := strconv.Atoi(strings.TrimPrefix(args[i], "-")); err == nil && v > 0 {
					n = v
				}
			}
		}
		return sliceLines(input, n, args[0] == "tail"), "", 0
	case "wc":
		if strings.TrimSpace(input) == "" {
			return "0", "", 0
		}
		return strconv.Itoa(len(strings.Split(strings.TrimRight(input, "\n"), "\n"))), "", 0
	default:
		return input, "", 0
	}
}

func grepText(content, pattern string, ignoreCase bool) string {
	if ignoreCase {
		pattern = strings.ToLower(pattern)
	}
	var out []string
	for _, line := range strings.Split(strings.TrimRight(content, "\n"), "\n") {
		cmp := line
		if ignoreCase {
			cmp = strings.ToLower(line)
		}
		if strings.Contains(cmp, pattern) {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

func sliceLines(content string, n int, fromTail bool) string {
	lines := strings.Split(strings.TrimRight(content, "\n"), "\n")
	if len(lines) <= n {
		return strings.Join(lines, "\n")
	}
	if fromTail {
		return strings.Join(lines[len(lines)-n:], "\n")
	}
	return strings.Join(lines[:n], "\n")
}

func splitTopLevel(s string, sep byte) []string {
	var parts []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			cur.WriteByte(c)
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			cur.WriteByte(c)
			continue
		}
		if sep == '&' && c == '&' && i+1 < len(s) && s[i+1] == '&' {
			parts = append(parts, cur.String())
			cur.Reset()
			i++
			continue
		}
		if sep != '&' && c == sep {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	parts = append(parts, cur.String())
	return parts
}

func findRedirection(s string) int {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '>' {
			return i
		}
	}
	return -1
}

func tokenizeShell(s string) []string {
	var args []string
	var cur strings.Builder
	var quote byte
	inTok := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			inTok = true
			continue
		}
		if c == ' ' || c == '\t' {
			if inTok {
				args = append(args, cur.String())
				cur.Reset()
				inTok = false
			}
			continue
		}
		cur.WriteByte(c)
		inTok = true
	}
	if inTok {
		args = append(args, cur.String())
	}
	return args
}

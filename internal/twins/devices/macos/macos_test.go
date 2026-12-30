package macos_test

import (
	"bytes"
	"context"
	"crypto/des"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/sshserver"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/devices/macos"
	"github.com/gosnmp/gosnmp"
	"golang.org/x/crypto/ssh"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://"+filepath.Join(t.TempDir(), "macos.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func sshExec(t *testing.T, dev *macos.Twin, user string, auth ssh.AuthMethod, cmd string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{auth},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}
	client, err := sshserver.DialPipe(ctx, dev.HandleSSH, cfg)
	if err != nil {
		t.Fatalf("ssh dial as %s: %v", user, err)
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("new ssh session: %v", err)
	}
	defer sess.Close()

	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	err = sess.Run(cmd)
	code := 0
	if err != nil {
		var exitErr *ssh.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitStatus()
		} else {
			t.Fatalf("ssh run %q: %v", cmd, err)
		}
	}
	return stdout.String(), stderr.String(), code
}

func testVNCDES(challenge []byte, password string) []byte {
	var key [8]byte
	copy(key[:], []byte(password))
	for i := range key {
		var r byte
		b := key[i]
		for j := 0; j < 8; j++ {
			r = (r << 1) | (b & 1)
			b >>= 1
		}
		key[i] = r
	}
	blk, err := des.NewCipher(key[:])
	if err != nil {
		panic(err)
	}
	out := make([]byte, 16)
	blk.Encrypt(out[0:8], challenge[0:8])
	blk.Encrypt(out[8:16], challenge[8:16])
	return out
}

func TestMacOS_ProfilesAndIdentity(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	ip := netip.MustParseAddr("10.10.0.50")
	dev := macos.New("mac01", ip, "mac01.corp.simverse", st)

	if dev.ID() != "mac01" || dev.Vendor() != "macos" || dev.IP() != ip || dev.Hostname() != "mac01.corp.simverse" {
		t.Fatalf("unexpected identity: id=%s vendor=%s ip=%s host=%s", dev.ID(), dev.Vendor(), dev.IP(), dev.Hostname())
	}

	// Default ports: SSH enabled, VNC custom port enabled, SNMP disabled, HTTPS disabled.
	if !dev.ServiceEnabled("ssh") {
		t.Fatalf("expected ssh enabled by default")
	}
	if dev.ServiceEnabled("snmp") {
		t.Fatalf("expected snmp disabled by default")
	}
	if dev.ServiceEnabled("https") {
		t.Fatalf("expected https disabled by default")
	}
	cports := dev.CustomPorts()
	if len(cports) != 1 || cports[0].Port != 5900 || cports[0].Network != "tcp" || cports[0].Name != "vnc" {
		t.Fatalf("unexpected default custom ports: %+v", cports)
	}

	// Unused HTTP handler returns 404.
	rr := httptest.NewRecorder()
	dev.HandleHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 from HandleHTTP, got %d", rr.Code)
	}

	cases := []struct {
		key        string
		profile    string
		wantVer    string
		wantBuild  string
		wantModel  string
		wantArch   string
		wantDarwin string
		wantChip   string
	}{
		{"os_profile", "macos_sequoia", "15.2", "24C101", "Mac15,6", "arm64", "24.2.0", "Apple M3 Pro"},
		{"profile", "macos_sonoma", "14.7.2", "23H311", "Mac14,9", "arm64", "23.6.0", "Apple M2 Pro"},
		{"os_profile", "macos_ventura", "13.7.2", "22H313", "Mac13,1", "arm64", "22.6.0", "Apple M1 Max"},
		{"profile", "macos_intel", "14.7.2", "23H311", "MacBookPro16,1", "x86_64", "23.6.0", "Intel Core i9"},
	}

	for _, tc := range cases {
		t.Run(tc.profile, func(t *testing.T) {
			if err := dev.Seed(ctx, map[string]any{tc.key: tc.profile}); err != nil {
				t.Fatalf("seed %s: %v", tc.profile, err)
			}
			out, _, code := sshExec(t, dev, "admin", ssh.Password("simverse"),
				"sw_vers -productName && sw_vers -productVersion && sw_vers -buildVersion && uname -s && uname -r && uname -m")
			if code != 0 {
				t.Fatalf("unexpected exit code %d: %s", code, out)
			}
			lines := strings.Split(strings.TrimSpace(out), "\n")
			if len(lines) != 6 {
				t.Fatalf("expected 6 lines, got %d: %q", len(lines), out)
			}
			if lines[0] != "macOS" || lines[1] != tc.wantVer || lines[2] != tc.wantBuild ||
				lines[3] != "Darwin" || lines[4] != tc.wantDarwin || lines[5] != tc.wantArch {
				t.Fatalf("profile %s mismatch: got %v", tc.profile, lines)
			}

			hwOut, _, code := sshExec(t, dev, "admin", ssh.Password("simverse"), "system_profiler SPHardwareDataType SPSoftwareDataType")
			if code != 0 {
				t.Fatalf("system_profiler failed: code=%d", code)
			}
			for _, sub := range []string{tc.wantModel, tc.wantChip, tc.wantVer, tc.wantBuild, "Darwin " + tc.wantDarwin} {
				if !strings.Contains(hwOut, sub) {
					t.Fatalf("profile %s system_profiler missing %q:\n%s", tc.profile, sub, hwOut)
				}
			}

			// Verify JSON output format as well.
			jsonOut, _, code := sshExec(t, dev, "admin", ssh.Password("simverse"), "system_profiler -json SPHardwareDataType")
			if code != 0 {
				t.Fatalf("system_profiler -json failed: %d", code)
			}
			var parsed map[string]any
			if err := json.Unmarshal([]byte(jsonOut), &parsed); err != nil {
				t.Fatalf("invalid system_profiler json: %v\n%s", err, jsonOut)
			}
			if _, ok := parsed["SPHardwareDataType"]; !ok {
				t.Fatalf("missing SPHardwareDataType in json output")
			}
		})
	}
}

func TestMacOS_SSHAuthBannerAndPubKey(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	bus := core.NewTelemetryBus(200)
	dev := macos.New("mac-auth", netip.MustParseAddr("10.10.0.51"), "mac-auth.corp.simverse", st)
	dev.SetTelemetryBus(bus)

	// Verify SSH-2.0-OpenSSH_9.8 server version banner directly on the wire.
	cConn, sConn := net.Pipe()
	errCh := make(chan error, 1)
	go func() {
		errCh <- dev.HandleSSH(ctx, sConn)
	}()
	_ = cConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, err := cConn.Read(buf)
	_ = cConn.Close()
	if err != nil {
		t.Fatalf("read ssh banner: %v", err)
	}
	banner := strings.TrimSpace(string(buf[:n]))
	if banner != "SSH-2.0-OpenSSH_9.8" {
		t.Fatalf("expected SSH-2.0-OpenSSH_9.8, got %q", banner)
	}

	// Generate Ed25519 key pair for public key auth.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh public key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("ssh signer: %v", err)
	}
	authKeyLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	if err := dev.Seed(ctx, map[string]any{
		"users": []map[string]any{
			{
				"username":        "alice",
				"password":        "AlicePass!",
				"real_name":       "Alice Engineer",
				"admin":           true,
				"authorized_keys": []string{authKeyLine},
			},
			{
				"username": "root",
				"password": "RootPass!",
			},
		},
	}); err != nil {
		t.Fatalf("seed users: %v", err)
	}

	// Public key auth succeeds.
	out, _, code := sshExec(t, dev, "alice", ssh.PublicKeys(signer), "whoami && id -u")
	if code != 0 || strings.TrimSpace(out) != "alice\n501" {
		t.Fatalf("unexpected pubkey exec result (code=%d): %q", code, out)
	}

	// Root password auth succeeds.
	out, _, code = sshExec(t, dev, "root", ssh.Password("RootPass!"), "whoami")
	if code != 0 || strings.TrimSpace(out) != "root" {
		t.Fatalf("unexpected root exec result (code=%d): %q", code, out)
	}

	// Wrong password fails and emits warn auth telemetry.
	failCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, err = sshserver.DialPipe(failCtx, dev.HandleSSH, &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.Password("wrong-pass")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         2 * time.Second,
	})
	if err == nil {
		t.Fatalf("expected invalid password to fail")
	}

	authEvents := bus.Query(core.TelemetryFilter{Source: "mac-auth", Category: "auth", Limit: 50})
	foundSuccess, foundFail := false, false
	for _, ev := range authEvents {
		if ev.Protocol == "ssh" && ev.Severity == "info" {
			foundSuccess = true
		}
		if ev.Protocol == "ssh" && ev.Severity == "warn" {
			foundFail = true
		}
	}
	if !foundSuccess || !foundFail {
		t.Fatalf("expected both ssh auth success and failure telemetry, got %+v", authEvents)
	}
}

func TestMacOS_ShellCommandsAndMutations(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	bus := core.NewTelemetryBus(200)
	dev := macos.New("mac02", netip.MustParseAddr("10.10.0.52"), "mac02.eng.simverse", st)
	dev.SetTelemetryBus(bus)

	serviceChanges := 0
	dev.SetServiceChangeHook(func() { serviceChanges++ })

	if err := dev.Seed(ctx, map[string]any{
		"os_profile":        "macos_sequoia",
		"computer_name":     "Eng-MBP-02",
		"local_host_name":   "Eng-MBP-02",
		"filevault_enabled": true,
		"sip_enabled":       true,
		"gatekeeper_enabled": false,
		"firewall_enabled":  true,
		"mdm": map[string]any{
			"enrolled":      true,
			"dep_enrolled":  true,
			"user_approved": true,
			"organization":  "Acme Security",
			"server_url":    "https://mdm.acme.simverse/mdm",
		},
		"packages": []map[string]any{
			{"name": "ripgrep", "version": "14.1.1"},
		},
		"applications": []map[string]any{
			{"name": "Slack", "version": "4.41.97", "bundle_id": "com.tinyspeck.slackmacgap"},
		},
		"launch_daemons": []map[string]any{
			{"label": "com.acme.agent", "running": true, "pid": 777, "program": "/usr/local/bin/acme-agent"},
		},
		"files": []map[string]any{
			{
				"path":    "/Library/Preferences/com.acme.agent.plist",
				"content": "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict>\n\t<key>Server</key>\n\t<string>https://edr.acme.simverse</string>\n\t<key>Enabled</key>\n\t<true/>\n</dict>\n</plist>\n",
			},
		},
	}); err != nil {
		t.Fatalf("seed mac02: %v", err)
	}

	run := func(cmd string) string {
		t.Helper()
		out, stderr, code := sshExec(t, dev, "admin", ssh.Password("simverse"), cmd)
		if code != 0 {
			t.Fatalf("cmd %q failed (code=%d): stdout=%q stderr=%q", cmd, code, out, stderr)
		}
		return strings.TrimSpace(out)
	}

	// Identity, uname, hostname, scutil, ifconfig
	if got := run("hostname"); got != "mac02.eng.simverse" {
		t.Fatalf("hostname=%q", got)
	}
	if got := run("scutil --get ComputerName; scutil --get LocalHostName; scutil --get HostName"); !strings.Contains(got, "Eng-MBP-02") || !strings.Contains(got, "mac02.eng.simverse") {
		t.Fatalf("scutil=%q", got)
	}
	if got := run("uname -a"); !strings.Contains(got, "Darwin") || !strings.Contains(got, "24.2.0") || !strings.Contains(got, "arm64") {
		t.Fatalf("uname -a=%q", got)
	}
	if got := run("id"); !strings.Contains(got, "uid=501(admin)") || !strings.Contains(got, "gid=20(staff)") {
		t.Fatalf("id=%q", got)
	}
	if got := run("ifconfig en0"); !strings.Contains(got, "inet 10.10.0.52") || !strings.Contains(got, "status: active") {
		t.Fatalf("ifconfig=%q", got)
	}

	// Security posture commands
	if got := run("csrutil status"); got != "System Integrity Protection status: enabled." {
		t.Fatalf("csrutil=%q", got)
	}
	if got := run("fdesetup status"); got != "FileVault is On." {
		t.Fatalf("fdesetup=%q", got)
	}
	if got := run("spctl --status"); got != "assessments disabled" {
		t.Fatalf("spctl=%q", got)
	}
	if got := run("/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate"); got != "Firewall is enabled. (State = 1)" {
		t.Fatalf("socketfilterfw=%q", got)
	}

	// Directory Services (dscl) & MDM profiles
	if got := run("dscl . -list /Users"); !strings.Contains(got, "admin") || !strings.Contains(got, "root") {
		t.Fatalf("dscl list=%q", got)
	}
	if got := run("dscl . -read /Users/admin"); !strings.Contains(got, "NFSHomeDirectory: /Users/admin") || !strings.Contains(got, "UserShell: /bin/zsh") {
		t.Fatalf("dscl read=%q", got)
	}
	if got := run("profiles status -type enrollment"); !strings.Contains(got, "Enrolled via DEP: Yes") || !strings.Contains(got, "MDM enrollment: Yes (User Approved)") {
		t.Fatalf("profiles=%q", got)
	}

	// Homebrew, pkgutil, Applications, system_profiler SPApplicationsDataType
	if got := run("brew list | grep ripgrep"); got != "ripgrep" {
		t.Fatalf("brew list pipe=%q", got)
	}
	if got := run("brew list --versions | grep ripgrep"); got != "ripgrep 14.1.1" {
		t.Fatalf("brew list --versions=%q", got)
	}
	if got := run("pkgutil --pkgs | grep CLTools"); !strings.Contains(got, "com.apple.pkg.CLTools") {
		t.Fatalf("pkgutil=%q", got)
	}
	if got := run("ls /Applications"); !strings.Contains(got, "Safari.app") || !strings.Contains(got, "Slack.app") {
		t.Fatalf("ls /Applications=%q", got)
	}
	if got := run("system_profiler SPApplicationsDataType"); !strings.Contains(got, "Slack:") || !strings.Contains(got, "4.41.97") {
		t.Fatalf("SPApplicationsDataType=%q", got)
	}

	// defaults read & write
	if got := run("defaults read com.apple.alf globalstate"); got != "1" {
		t.Fatalf("defaults read=%q", got)
	}
	run("defaults write com.acme.agent PollInterval -int 30")
	if got := run("defaults read com.acme.agent PollInterval"); got != "30" {
		t.Fatalf("defaults read after write=%q", got)
	}

	// cat & plutil (-lint, -p, -convert json, -extract)
	if got := run("cat /Library/Preferences/com.acme.agent.plist"); !strings.Contains(got, "https://edr.acme.simverse") {
		t.Fatalf("cat plist=%q", got)
	}
	if got := run("plutil -lint /Library/Preferences/com.acme.agent.plist"); !strings.Contains(got, ": OK") {
		t.Fatalf("plutil -lint=%q", got)
	}
	if got := run("plutil -p /Library/Preferences/com.acme.agent.plist"); !strings.Contains(got, `"Server" => "https://edr.acme.simverse"`) {
		t.Fatalf("plutil -p=%q", got)
	}
	if got := run("plutil -convert json -o - /System/Library/CoreServices/SystemVersion.plist"); !strings.Contains(got, `"ProductBuildVersion": "24C101"`) {
		t.Fatalf("plutil -convert json=%q", got)
	}
	if got := run("plutil -extract Server raw -o - /Library/Preferences/com.acme.agent.plist"); got != "https://edr.acme.simverse" {
		t.Fatalf("plutil -extract=%q", got)
	}

	// launchctl list / stop / start + ps aux + service hook + telemetry
	if got := run("launchctl list | grep com.acme.agent"); !strings.Contains(got, "777\t0\tcom.acme.agent") {
		t.Fatalf("launchctl list=%q", got)
	}
	if got := run("ps aux | grep acme-agent"); !strings.Contains(got, "/usr/local/bin/acme-agent") {
		t.Fatalf("ps aux=%q", got)
	}

	run("sudo launchctl stop com.acme.agent")
	if got := run("launchctl list | grep com.acme.agent"); !strings.Contains(got, "-\t0\tcom.acme.agent") {
		t.Fatalf("expected stopped daemon with '-', got %q", got)
	}
	if _, _, code := sshExec(t, dev, "admin", ssh.Password("simverse"), "ps aux | grep acme-agent"); code == 0 {
		t.Fatalf("expected stopped daemon to disappear from ps aux")
	}

	run("sudo launchctl start com.acme.agent")
	if got := run("ps aux | grep acme-agent"); !strings.Contains(got, "/usr/local/bin/acme-agent") {
		t.Fatalf("expected restarted daemon in ps aux, got %q", got)
	}

	// Stopping com.apple.screensharing toggles VNC CustomPorts dynamically.
	prevChanges := serviceChanges
	run("sudo launchctl stop com.apple.screensharing")
	if len(dev.CustomPorts()) != 0 {
		t.Fatalf("expected VNC port removed when screensharing stopped")
	}
	if serviceChanges <= prevChanges {
		t.Fatalf("expected service change hook notification on screensharing stop")
	}
	run("sudo launchctl start com.apple.screensharing")
	if len(dev.CustomPorts()) != 1 {
		t.Fatalf("expected VNC port restored when screensharing started")
	}

	// Firewall mutation via socketfilterfw
	run("sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate off")
	if got := run("/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate"); got != "Firewall is disabled. (State = 0)" {
		t.Fatalf("expected firewall disabled, got %q", got)
	}

	// Verify telemetry emitted for launchctl, defaults, and firewall mutations.
	events := bus.Query(core.TelemetryFilter{Source: "mac02", Limit: 100})
	hasLaunchctl, hasDefaults, hasFirewall := false, false, false
	for _, ev := range events {
		if strings.Contains(ev.Message, "launchctl stop com.acme.agent") {
			hasLaunchctl = true
		}
		if strings.Contains(ev.Message, "defaults write com.acme.agent PollInterval") {
			hasDefaults = true
		}
		if ev.Category == "security" && strings.Contains(ev.Message, "Application Firewall") {
			hasFirewall = true
		}
	}
	if !hasLaunchctl || !hasDefaults || !hasFirewall {
		t.Fatalf("missing expected mutation telemetry: launchctl=%v defaults=%v firewall=%v", hasLaunchctl, hasDefaults, hasFirewall)
	}
}

func TestMacOS_InteractivePTYSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	st := openTestStore(t)
	dev := macos.New("mac-pty", netip.MustParseAddr("10.10.0.53"), "mac-pty.corp.simverse", st)

	client, err := sshserver.DialPipe(ctx, dev.HandleSSH, &ssh.ClientConfig{
		User:            "admin",
		Auth:            []ssh.AuthMethod{ssh.Password("simverse")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh dial: %v", err)
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer sess.Close()

	if err := sess.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("request pty: %v", err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	var out bytes.Buffer
	sess.Stdout = &out

	if err := sess.Shell(); err != nil {
		t.Fatalf("start shell: %v", err)
	}

	_, _ = io.WriteString(stdin, "sw_vers -productVersion\r")
	_, _ = io.WriteString(stdin, "exit\r")
	if err := sess.Wait(); err != nil {
		t.Fatalf("wait shell: %v", err)
	}

	transcript := out.String()
	if !strings.Contains(transcript, "admin@mac-pty ~ % ") {
		t.Fatalf("expected macOS zsh prompt in PTY transcript:\n%s", transcript)
	}
	if !strings.Contains(transcript, "15.2") {
		t.Fatalf("expected sw_vers output in PTY transcript:\n%s", transcript)
	}
}

func TestMacOS_VNCProtocolHandshakeAndAuth(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	bus := core.NewTelemetryBus(100)
	dev := macos.New("mac-vnc", netip.MustParseAddr("10.10.0.54"), "mac-vnc.corp.simverse", st)
	dev.SetTelemetryBus(bus)

	if err := dev.Seed(ctx, map[string]any{
		"computer_name": "Studio-Mac",
		"vnc_enabled":   true,
		"vnc_password":  "Secret12",
	}); err != nil {
		t.Fatalf("seed vnc: %v", err)
	}

	// 1. Valid VNC Auth (type 2) -> ServerInit with desktop name "Studio-Mac".
	t.Run("valid_vnc_auth", func(t *testing.T) {
		cConn, sConn := net.Pipe()
		defer cConn.Close()
		done := make(chan error, 1)
		go func() {
			done <- dev.HandleCustomTCP(ctx, 5900, sConn)
		}()

		ver := make([]byte, 12)
		if _, err := io.ReadFull(cConn, ver); err != nil {
			t.Fatalf("read rfb banner: %v", err)
		}
		if string(ver) != "RFB 003.889\n" {
			t.Fatalf("expected RFB 003.889\\n, got %q", string(ver))
		}
		if _, err := io.WriteString(cConn, "RFB 003.889\n"); err != nil {
			t.Fatalf("write client version: %v", err)
		}

		var countBuf [1]byte
		if _, err := io.ReadFull(cConn, countBuf[:]); err != nil {
			t.Fatalf("read sec count: %v", err)
		}
		secTypes := make([]byte, countBuf[0])
		if _, err := io.ReadFull(cConn, secTypes); err != nil {
			t.Fatalf("read sec types: %v", err)
		}
		if !bytes.Contains(secTypes, []byte{30}) || !bytes.Contains(secTypes, []byte{2}) {
			t.Fatalf("expected Apple DH (30) and VNC Auth (2), got %v", secTypes)
		}

		// Choose VNC Auth (2).
		if _, err := cConn.Write([]byte{2}); err != nil {
			t.Fatalf("choose vnc auth: %v", err)
		}
		challenge := make([]byte, 16)
		if _, err := io.ReadFull(cConn, challenge); err != nil {
			t.Fatalf("read challenge: %v", err)
		}
		if _, err := cConn.Write(testVNCDES(challenge, "Secret12")); err != nil {
			t.Fatalf("write des response: %v", err)
		}

		var result [4]byte
		if _, err := io.ReadFull(cConn, result[:]); err != nil {
			t.Fatalf("read security result: %v", err)
		}
		if binary.BigEndian.Uint32(result[:]) != 0 {
			t.Fatalf("expected SecurityResult OK (0), got %d", binary.BigEndian.Uint32(result[:]))
		}

		// ClientInit (shared=1) -> ServerInit
		if _, err := cConn.Write([]byte{1}); err != nil {
			t.Fatalf("write client init: %v", err)
		}
		hdr := make([]byte, 24)
		if _, err := io.ReadFull(cConn, hdr); err != nil {
			t.Fatalf("read server init header: %v", err)
		}
		width := binary.BigEndian.Uint16(hdr[0:2])
		height := binary.BigEndian.Uint16(hdr[2:4])
		nameLen := binary.BigEndian.Uint32(hdr[20:24])
		nameBuf := make([]byte, nameLen)
		if _, err := io.ReadFull(cConn, nameBuf); err != nil {
			t.Fatalf("read desktop name: %v", err)
		}
		if width != 1920 || height != 1080 || string(nameBuf) != "Studio-Mac" {
			t.Fatalf("unexpected ServerInit: %dx%d name=%q", width, height, string(nameBuf))
		}
		<-done
	})

	// 2. Invalid VNC Auth password -> SecurityResult 1 + reason + warn telemetry.
	t.Run("invalid_vnc_auth", func(t *testing.T) {
		cConn, sConn := net.Pipe()
		defer cConn.Close()
		done := make(chan error, 1)
		go func() {
			done <- dev.HandleCustomTCP(ctx, 5900, sConn)
		}()

		ver := make([]byte, 12)
		_, _ = io.ReadFull(cConn, ver)
		_, _ = io.WriteString(cConn, "RFB 003.008\n")
		var countBuf [1]byte
		_, _ = io.ReadFull(cConn, countBuf[:])
		secTypes := make([]byte, countBuf[0])
		_, _ = io.ReadFull(cConn, secTypes)
		_, _ = cConn.Write([]byte{2})
		challenge := make([]byte, 16)
		_, _ = io.ReadFull(cConn, challenge)
		_, _ = cConn.Write(testVNCDES(challenge, "WrongPwd"))

		var hdr [8]byte
		if _, err := io.ReadFull(cConn, hdr[:]); err != nil {
			t.Fatalf("read fail result: %v", err)
		}
		if binary.BigEndian.Uint32(hdr[0:4]) != 1 {
			t.Fatalf("expected failure code 1, got %d", binary.BigEndian.Uint32(hdr[0:4]))
		}
		reasonLen := binary.BigEndian.Uint32(hdr[4:8])
		reason := make([]byte, reasonLen)
		_, _ = io.ReadFull(cConn, reason)
		if !strings.Contains(string(reason), "Authentication failed") {
			t.Fatalf("unexpected failure reason: %q", string(reason))
		}
		<-done
	})

	// 3. Apple DH (type 30) key exchange frame.
	t.Run("apple_dh_type_30", func(t *testing.T) {
		cConn, sConn := net.Pipe()
		done := make(chan error, 1)
		go func() {
			done <- dev.HandleCustomTCP(ctx, 5900, sConn)
		}()

		ver := make([]byte, 12)
		_, _ = io.ReadFull(cConn, ver)
		_, _ = io.WriteString(cConn, "RFB 003.889\n")
		var countBuf [1]byte
		_, _ = io.ReadFull(cConn, countBuf[:])
		secTypes := make([]byte, countBuf[0])
		_, _ = io.ReadFull(cConn, secTypes)
		_, _ = cConn.Write([]byte{30})

		dhHdr := make([]byte, 4)
		if _, err := io.ReadFull(cConn, dhHdr); err != nil {
			t.Fatalf("read apple dh header: %v", err)
		}
		gen := binary.BigEndian.Uint16(dhHdr[0:2])
		keyLen := binary.BigEndian.Uint16(dhHdr[2:4])
		if gen != 2 || keyLen != 128 {
			t.Fatalf("unexpected Apple DH params: gen=%d keyLen=%d", gen, keyLen)
		}
		dhBody := make([]byte, int(keyLen)*2)
		if _, err := io.ReadFull(cConn, dhBody); err != nil {
			t.Fatalf("read apple dh body: %v", err)
		}
		_ = cConn.Close()
		<-done
	})

	// Verify VNC telemetry events recorded.
	vncEvents := bus.Query(core.TelemetryFilter{Source: "mac-vnc", Category: "auth", Limit: 50})
	vncOK, vncFail := false, false
	for _, ev := range vncEvents {
		if ev.Protocol == "vnc" && ev.Severity == "info" {
			vncOK = true
		}
		if ev.Protocol == "vnc" && ev.Severity == "warn" {
			vncFail = true
		}
	}
	if !vncOK || !vncFail {
		t.Fatalf("expected VNC auth info and warn telemetry, got %+v", vncEvents)
	}

	// 4. Disabling VNC removes custom port.
	if err := dev.Seed(ctx, map[string]any{"vnc_enabled": false}); err != nil {
		t.Fatalf("disable vnc: %v", err)
	}
	if len(dev.CustomPorts()) != 0 {
		t.Fatalf("expected no custom ports when vnc_enabled=false")
	}
}

func TestMacOS_OptionalSNMP(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	dev := macos.New("mac-snmp", netip.MustParseAddr("10.10.0.55"), "mac-snmp.corp.simverse", st)

	// Helper to marshal an SNMPv2c GetRequest or GetNextRequest PDU.
	makePDU := func(community string, pduType gosnmp.PDUType, oid string) []byte {
		t.Helper()
		pkt := &gosnmp.SnmpPacket{
			Version:   gosnmp.Version2c,
			Community: community,
			PDUType:   pduType,
			RequestID: 42,
			Variables: []gosnmp.SnmpPDU{{Name: oid, Type: gosnmp.Null}},
		}
		raw, err := pkt.MarshalMsg()
		if err != nil {
			t.Fatalf("marshal snmp request: %v", err)
		}
		return raw
	}

	// Disabled by default: returns nil, nil.
	if dev.ServiceEnabled("snmp") {
		t.Fatalf("expected snmp disabled by default")
	}
	resp, err := dev.HandleSNMP(ctx, makePDU("public", gosnmp.GetRequest, ".1.3.6.1.2.1.1.1.0"))
	if err != nil || resp != nil {
		t.Fatalf("expected nil response when SNMP disabled, got resp=%v err=%v", resp, err)
	}

	// Enable SNMP via Seed.
	if err := dev.Seed(ctx, map[string]any{
		"os_profile":        "macos_sonoma",
		"snmp_enabled":      true,
		"snmp_community":    "mac-ro",
		"snmp_sys_location": "Lab Rack 2",
	}); err != nil {
		t.Fatalf("seed snmp: %v", err)
	}
	if !dev.ServiceEnabled("snmp") {
		t.Fatalf("expected snmp enabled after seed")
	}

	// Wrong community silently dropped.
	resp, err = dev.HandleSNMP(ctx, makePDU("wrong", gosnmp.GetRequest, ".1.3.6.1.2.1.1.1.0"))
	if err != nil || resp != nil {
		t.Fatalf("expected silent drop on wrong community, got resp=%v err=%v", resp, err)
	}

	// Valid GetRequest for sysDescr.
	resp, err = dev.HandleSNMP(ctx, makePDU("mac-ro", gosnmp.GetRequest, ".1.3.6.1.2.1.1.1.0"))
	if err != nil || len(resp) == 0 {
		t.Fatalf("snmp get sysDescr failed: resp=%v err=%v", resp, err)
	}
	decoder := &gosnmp.GoSNMP{Version: gosnmp.Version2c}
	pkt, err := decoder.SnmpDecodePacket(resp)
	if err != nil {
		t.Fatalf("decode snmp response: %v", err)
	}
	if len(pkt.Variables) != 1 {
		t.Fatalf("expected 1 variable, got %d", len(pkt.Variables))
	}
	sysDescr := string(pkt.Variables[0].Value.([]byte))
	if !strings.Contains(sysDescr, "Darwin") || !strings.Contains(sysDescr, "23.6.0") || !strings.Contains(sysDescr, "arm64") {
		t.Fatalf("unexpected Darwin sysDescr: %q", sysDescr)
	}

	// Valid GetNextRequest walking sysObjectID (.1.3.6.1.2.1.1.2.0).
	resp, err = dev.HandleSNMP(ctx, makePDU("mac-ro", gosnmp.GetNextRequest, ".1.3.6.1.2.1.1.1.0"))
	if err != nil || len(resp) == 0 {
		t.Fatalf("snmp getnext failed: err=%v", err)
	}
	pkt, err = decoder.SnmpDecodePacket(resp)
	if err != nil {
		t.Fatalf("decode getnext response: %v", err)
	}
	if pkt.Variables[0].Name != ".1.3.6.1.2.1.1.2.0" {
		t.Fatalf("expected .1.3.6.1.2.1.1.2.0, got %s", pkt.Variables[0].Name)
	}
	if oidVal, ok := pkt.Variables[0].Value.(string); !ok || oidVal != ".1.3.6.1.4.1.8072.3.2.16" {
		t.Fatalf("expected Darwin net-snmp OID .1.3.6.1.4.1.8072.3.2.16, got %#v", pkt.Variables[0].Value)
	}
}

func TestMacOS_PersistenceSnapshotAndReset(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	ip := netip.MustParseAddr("10.10.0.56")

	dev1 := macos.New("mac-persist", ip, "mac-persist.corp.simverse", st)
	if err := dev1.Seed(ctx, map[string]any{
		"os_profile":        "macos_ventura",
		"filevault_enabled": false,
		"snmp_enabled":      true,
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// Snapshot seeded state.
	if _, err := st.SaveSnapshot(ctx, "baseline"); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}

	// Mutate via SSH.
	_, _, code := sshExec(t, dev1, "admin", ssh.Password("simverse"), "defaults write com.test.app Flag -bool true && scutil --set ComputerName MutatedMac")
	if code != 0 {
		t.Fatalf("mutation failed: code=%d", code)
	}

	// Construct a new Twin backed by the same store and confirm persisted state loads.
	dev2 := macos.New("mac-persist", ip, "mac-persist.corp.simverse", st)
	out, _, code := sshExec(t, dev2, "admin", ssh.Password("simverse"), "sw_vers -productVersion && scutil --get ComputerName && defaults read com.test.app Flag && fdesetup status")
	if code != 0 {
		t.Fatalf("read from reloaded twin failed: code=%d out=%q", code, out)
	}
	if !strings.Contains(out, "13.7.2") || !strings.Contains(out, "MutatedMac") || !strings.Contains(out, "FileVault is Off.") {
		t.Fatalf("persisted state did not survive reload:\n%s", out)
	}

	// Rollback snapshot and verify mutation reverted while Seed state stays intact.
	if _, err := st.RestoreSnapshot(ctx, "baseline"); err != nil {
		t.Fatalf("restore snapshot: %v", err)
	}
	out, _, code = sshExec(t, dev2, "admin", ssh.Password("simverse"), "sw_vers -productVersion && scutil --get ComputerName")
	if code != 0 || !strings.Contains(out, "13.7.2") || strings.Contains(out, "MutatedMac") {
		t.Fatalf("rollback failed:\n%s", out)
	}

	// Reset restores macos_sequoia default baseline and disables SNMP.
	if err := dev2.Reset(ctx); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if dev2.ServiceEnabled("snmp") {
		t.Fatalf("expected snmp disabled after Reset")
	}
	out, _, code = sshExec(t, dev2, "admin", ssh.Password("simverse"), "sw_vers -productVersion && fdesetup status")
	if code != 0 || !strings.Contains(out, "15.2") || !strings.Contains(out, "FileVault is On.") {
		t.Fatalf("reset did not restore baseline:\n%s", out)
	}

	// Verify nil-store in-memory fallback works without panicking.
	memDev := macos.New("mac-mem", netip.MustParseAddr("10.10.0.57"), "mac-mem.corp.simverse", nil)
	if err := memDev.Seed(ctx, map[string]any{"os_profile": "macos_intel"}); err != nil {
		t.Fatalf("nil-store seed: %v", err)
	}
	out, _, code = sshExec(t, memDev, "admin", ssh.Password("simverse"), "uname -m")
	if code != 0 || strings.TrimSpace(out) != "x86_64" {
		t.Fatalf("nil-store exec failed: code=%d out=%q", code, out)
	}
	if err := memDev.Reset(ctx); err != nil {
		t.Fatalf("nil-store reset: %v", err)
	}
	out, _, code = sshExec(t, memDev, "admin", ssh.Password("simverse"), "uname -m")
	if code != 0 || strings.TrimSpace(out) != "arm64" {
		t.Fatalf("nil-store reset failed: code=%d out=%q", code, out)
	}
}

func TestMacOS_PlutilInvalidAndSSHDaemonToggle(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	dev := macos.New("mac-edge", netip.MustParseAddr("10.10.0.58"), "mac-edge.corp.simverse", st)

	if err := dev.Seed(ctx, map[string]any{
		"files": []map[string]any{
			{"path": "/tmp/bad.plist", "content": "<not-valid-plist"},
		},
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	_, stderr, code := sshExec(t, dev, "admin", ssh.Password("simverse"), "plutil -lint /tmp/bad.plist")
	if code == 0 || stderr == "" {
		t.Fatalf("expected plutil -lint failure on malformed plist, got code=%d stderr=%q", code, stderr)
	}

	// Stopping com.openssh.sshd flips ServiceEnabled("ssh") to false.
	_, _, code = sshExec(t, dev, "admin", ssh.Password("simverse"), "sudo launchctl stop com.openssh.sshd")
	if code != 0 {
		t.Fatalf("launchctl stop sshd failed: code=%d", code)
	}
	if dev.ServiceEnabled("ssh") {
		t.Fatalf("expected ssh disabled after stopping com.openssh.sshd")
	}
}

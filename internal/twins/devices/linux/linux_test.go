package linux_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/scenarios"
	"github.com/dustinnoe/simverse/internal/sshserver"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/devices/linux"
	"golang.org/x/crypto/ssh"
)

func sshExec(t *testing.T, dev core.DeviceTwin, user string, auth ssh.AuthMethod, cmd string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{auth},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}
	client, err := sshserver.DialPipe(ctx, dev.HandleSSH, cfg)
	if err != nil {
		t.Fatalf("ssh dial %s as %s: %v", dev.ID(), user, err)
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("ssh session: %v", err)
	}
	defer sess.Close()

	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	err = sess.Run(cmd)
	code := 0
	if err != nil {
		var exitErr *ssh.ExitError
		if ok := errorAsExit(err, &exitErr); ok {
			code = exitErr.ExitStatus()
		} else {
			t.Fatalf("ssh run %q failed: %v", cmd, err)
		}
	}
	return stdout.String(), stderr.String(), code
}

func errorAsExit(err error, target **ssh.ExitError) bool {
	if e, ok := err.(*ssh.ExitError); ok {
		*target = e
		return true
	}
	return false
}

func TestLinuxScenario_UbuntuAndRHEL_StatefulSSHAndRollback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "linux.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	reg := core.NewRegistry("simverse")
	faults := core.NewFaultEngine()
	loader := scenarios.NewLoader(reg, st, faults)

	scenarioPath := filepath.Join("..", "..", "..", "..", "examples", "scenarios", "linux-servers.yaml")
	rawScenario, err := os.ReadFile(scenarioPath)
	if err != nil {
		t.Fatalf("read linux-servers.yaml: %v", err)
	}
	if _, err := loader.SeedBytes(ctx, rawScenario); err != nil {
		t.Fatalf("seed linux-servers.yaml: %v", err)
	}

	_, devs := reg.Summaries()
	for _, d := range devs {
		if d.ID == "web01" {
			if d.Vendor != "linux" {
				t.Fatalf("expected web01 vendor=linux, got %q", d.Vendor)
			}
			if d.ActivePorts["ssh"] != 22 || d.ActivePorts["snmp"] != 0 || d.ActivePorts["https"] != 0 {
				t.Fatalf("expected web01 active ports to be ssh-only, got %v", d.ActivePorts)
			}
		}
	}
	webSSH, ok := reg.LookupDeviceByID("web01")
	if !ok {
		t.Fatalf("missing web01 device")
	}
	dbSSH, ok := reg.LookupDeviceByID("db01")
	if !ok {
		t.Fatalf("missing db01 device")
	}

	// Snapshot baseline state before mutations.
	if _, err := st.SaveSnapshot(ctx, "baseline"); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}

	// 1. Ubuntu 24.04 inspection (web01)
	out, _, code := sshExec(t, webSSH, "ops", ssh.Password("OpsPassword123!"), "cat /etc/os-release && uname -r")
	if code != 0 || !strings.Contains(out, "Ubuntu 24.04.1 LTS") || !strings.Contains(out, "6.8.0-49-generic") {
		t.Fatalf("unexpected web01 os-release/uname (code=%d):\n%s", code, out)
	}

	out, _, code = sshExec(t, webSSH, "ops", ssh.Password("OpsPassword123!"), "dpkg -l | grep nginx")
	if code != 0 || !strings.Contains(out, "1.24.0-2ubuntu7.1") {
		t.Fatalf("unexpected dpkg grep output (code=%d):\n%s", code, out)
	}

	out, _, code = sshExec(t, webSSH, "ops", ssh.Password("OpsPassword123!"), "ss -tulpn && cat /opt/webapp/config.env")
	if code != 0 || !strings.Contains(out, ":443") || !strings.Contains(out, "DB_HOST=db01.prod.simverse") {
		t.Fatalf("unexpected ss/config output (code=%d):\n%s", code, out)
	}

	// 2. RHEL 9 inspection (db01)
	out, _, code = sshExec(t, dbSSH, "dba", ssh.Password("DbaPassword123!"), "cat /etc/os-release && rpm -q postgresql-server")
	if code != 0 || !strings.Contains(out, "Red Hat Enterprise Linux 9.4") || !strings.Contains(out, "postgresql-server-15.8-1.el9_4") {
		t.Fatalf("unexpected db01 rhel output (code=%d):\n%s", code, out)
	}

	// 3. Non-sudo user cannot run sudo systemctl stop
	_, stderr, code := sshExec(t, webSSH, "deploy", ssh.Password("DeployPassword123!"), "sudo systemctl stop nginx")
	if code == 0 || !strings.Contains(stderr, "not in the sudoers file") {
		t.Fatalf("expected sudo rejection for deploy, got code=%d stderr=%q", code, stderr)
	}

	// 4. Stateful IR mutations: stop nginx, kill worker PID 2450, write file, lock deploy user
	_, _, code = sshExec(t, webSSH, "ops", ssh.Password("OpsPassword123!"),
		"sudo systemctl stop nginx && sudo kill 2450 && echo contained > /tmp/ir.txt && sudo usermod -L deploy")
	if code != 0 {
		t.Fatalf("expected IR containment chain to exit 0, got %d", code)
	}

	out, _, code = sshExec(t, webSSH, "ops", ssh.Password("OpsPassword123!"), "systemctl is-active nginx")
	if code != 3 || strings.TrimSpace(out) != "inactive" {
		t.Fatalf("expected nginx inactive (code 3), got code=%d out=%q", code, out)
	}

	out, _, _ = sshExec(t, webSSH, "ops", ssh.Password("OpsPassword123!"), "ps aux")
	if strings.Contains(out, "worker.py") {
		t.Fatalf("expected PID 2450 worker.py to be removed after kill, got:\n%s", out)
	}

	out, _, code = sshExec(t, webSSH, "ops", ssh.Password("OpsPassword123!"), "cat /tmp/ir.txt")
	if code != 0 || strings.TrimSpace(out) != "contained" {
		t.Fatalf("expected /tmp/ir.txt='contained', got code=%d out=%q", code, out)
	}

	// Verify locked user 'deploy' is now rejected on SSH login
	if c, err := sshserver.DialPipe(ctx, webSSH.HandleSSH, &ssh.ClientConfig{
		User:            "deploy",
		Auth:            []ssh.AuthMethod{ssh.Password("DeployPassword123!")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         2 * time.Second,
	}); err == nil {
		_ = c.Close()
		t.Fatalf("expected locked user deploy to fail SSH authentication")
	}

	// 5. Rollback snapshot restores nginx=active and unlocks deploy
	if _, err := st.RestoreSnapshot(ctx, "baseline"); err != nil {
		t.Fatalf("restore snapshot: %v", err)
	}
	out, _, code = sshExec(t, webSSH, "deploy", ssh.Password("DeployPassword123!"), "systemctl is-active nginx")
	if code != 0 || strings.TrimSpace(out) != "active" {
		t.Fatalf("expected nginx active and deploy unlocked after rollback, got code=%d out=%q", code, out)
	}

	// Verify audit entries were recorded for web01
	audits, err := st.ListAudit(ctx, store.AuditFilter{Twin: "web01", Limit: 20})
	if err != nil || len(audits) == 0 {
		t.Fatalf("expected audit records for web01, got len=%d err=%v", len(audits), err)
	}
}

func TestLinuxPublicKeyAuth(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "linux-pk.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	pubRaw, privRaw, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	clientSigner, err := ssh.NewSignerFromKey(privRaw)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pubRaw)
	if err != nil {
		t.Fatalf("new pubkey: %v", err)
	}

	twin := linux.New("app01", netip.MustParseAddr("10.10.0.30"), "app01.prod.simverse", st)
	if err := twin.Seed(ctx, map[string]any{
		"os_profile":      "debian_12",
		"allow_passwords": false,
		"users": []map[string]any{
			{
				"username":        "svc",
				"authorized_keys": []string{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))},
				"groups":          []string{"svc"},
			},
		},
	}); err != nil {
		t.Fatalf("seed app01: %v", err)
	}

	out, _, code := sshExec(t, twin, "svc", ssh.PublicKeys(clientSigner), "whoami && cat /etc/os-release")
	if code != 0 || !strings.Contains(out, "svc") || !strings.Contains(out, "Debian GNU/Linux 12") {
		t.Fatalf("unexpected publickey SSH output (code=%d):\n%s", code, out)
	}
}

func TestLinuxShell_POSIXSemanticsDistroFilesAndUtilities(t *testing.T) {
	addr := startLinuxSSH(t)

	// 1. OS / distro metadata, uname -v, timezone, and hardware/DMI files.
	out, stderr, code := sshExec(t, addr, "root", ssh.Password("simverse"),
		"uname -v && cat /etc/lsb-release && cat /etc/debian_version && lsb_release -ds")
	if code != 0 || stderr != "" ||
		!strings.Contains(out, "#49-Ubuntu SMP") ||
		!strings.Contains(out, "DISTRIB_ID=Ubuntu") ||
		!strings.Contains(out, "DISTRIB_RELEASE=24.04") ||
		!strings.Contains(out, "trixie/sid") ||
		!strings.Contains(out, "Ubuntu 24.04.1 LTS") {
		t.Fatalf("unexpected distro/kernel output (code=%d stderr=%q):\n%s", code, stderr, out)
	}

	// 2. Inline env prefix, mid-command stderr redirection, absolute binary paths, and logical OR/AND chains.
	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"),
		`LC_ALL=C 2>/dev/null cat /sys/devices/virtual/dmi/id/sys_vendor && LC_ALL=C /usr/sbin/dmidecode -s system-product-name`)
	if code != 0 || stderr != "" || !strings.Contains(out, "Dell Inc.") || !strings.Contains(out, "PowerEdge R650") {
		t.Fatalf("unexpected inline env / DMI output (code=%d stderr=%q):\n%s", code, stderr, out)
	}

	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"),
		`LC_ALL=C 2>/dev/null od -An -t x1 /sys/firmware/efi/efivars/SecureBoot-* || LC_ALL=C 2>/dev/null hexdump -ve '10/1 "%02x " "\n" ' /sys/firmware/efi/efivars/SecureBoot-* || LC_ALL=C [ ! -d /sys/firmware/efi ] && echo "06 00 00 00 00"`)
	if code != 0 || stderr != "" || strings.TrimSpace(out) != "06 00 00 00 00" {
		t.Fatalf("unexpected OR/AND fallback output (code=%d stderr=%q): %q", code, stderr, out)
	}

	// Verify >/dev/null 2>&1 discards both stdout and stderr.
	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"),
		`cat /nonexistent/file >/dev/null 2>&1`)
	if code == 0 || out != "" || stderr != "" {
		t.Fatalf("expected >/dev/null 2>&1 to discard stderr, got code=%d out=%q stderr=%q", code, out, stderr)
	}

	// 3. Variable expansion, awk pipe, date strftime, timedatectl, printf, and bash -c.
	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"),
		`echo $SHELL | awk -F'/' '{print $NF}' && date +"%Z %z" && timedatectl | grep "Time zone:"`)
	if code != 0 || stderr != "" ||
		!strings.Contains(out, "bash\n") ||
		!strings.Contains(out, "UTC +0000") ||
		!strings.Contains(out, "Time zone: Etc/UTC") {
		t.Fatalf("unexpected shell/time output (code=%d stderr=%q):\n%s", code, stderr, out)
	}

	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"),
		`LANG=C; printf "start_%s:" "A1"; bash -c 'cat /etc/hostname'; printf "end_%s" "Z9"`)
	if code != 0 || stderr != "" || !strings.Contains(out, "start_A1:web01\nend_Z9") {
		t.Fatalf("unexpected printf / bash -c output (code=%d stderr=%q): %q", code, stderr, out)
	}

	// 4. Separate netstat vs ss output formats + LC_ALL=C prefix.
	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"), `LC_ALL=C netstat -anp`)
	if code != 0 || stderr != "" ||
		!strings.Contains(out, "Active Internet connections") ||
		!strings.Contains(out, "0.0.0.0:22") ||
		!strings.Contains(out, "LISTEN") ||
		!strings.Contains(out, "812/sshd") {
		t.Fatalf("unexpected netstat -anp output (code=%d stderr=%q):\n%s", code, stderr, out)
	}

	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"), `LC_ALL=C ss -anp`)
	if code != 0 || stderr != "" ||
		!strings.Contains(out, "Netid State") ||
		!strings.Contains(out, `users:(("sshd",pid=812,fd=3))`) {
		t.Fatalf("unexpected ss -anp output (code=%d stderr=%q):\n%s", code, stderr, out)
	}

	// 5. dpkg-query custom format string, /proc/cpuinfo, sshd -T, and sudo flag parsing.
	out, stderr, code = sshExec(t, addr, "ubuntu", ssh.Password("simverse"),
		`dpkg-query -W -f='${Status}\t${Package}\t${Version}\n' openssh-server && LC_ALL=C cat /proc/cpuinfo | grep -c "^processor" && sudo -u root -p '' sh -c 'id -u && head -n 1 /etc/shadow'`)
	if code != 0 || stderr != "" ||
		!strings.Contains(out, "install ok installed\topenssh-server\t1:9.6p1-3ubuntu13.5") ||
		!strings.Contains(out, "\n2\n") ||
		!strings.Contains(out, "\n0\n") ||
		!strings.Contains(out, "root:$6$") {
		t.Fatalf("unexpected dpkg-query / cpuinfo / sudo output (code=%d stderr=%q):\n%s", code, stderr, out)
	}

	// Non-root cannot read /etc/shadow directly.
	_, stderr, code = sshExec(t, addr, "ubuntu", ssh.Password("simverse"), `cat /etc/shadow`)
	if code == 0 || !strings.Contains(stderr, "Permission denied") {
		t.Fatalf("expected non-root /etc/shadow read to fail with Permission denied, got code=%d stderr=%q", code, stderr)
	}

	// 6. Dynamic PS1 prompt change inside interactive shell session.
	ptyOut := runLinuxPTY(t, addr, "root", "simverse", "PS1=\"custom_prompt >\"; export PS1; echo\rhostname\rexit\r")
	if !strings.Contains(ptyOut, "custom_prompt >") || !strings.Contains(ptyOut, "web01") {
		t.Fatalf("expected updated PS1 prompt in interactive shell, got:\n%q", ptyOut)
	}
}

func TestLinuxRPM_QueryFormatAndRedHatRelease(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "rhel.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	twin := linux.New("db01", netip.MustParseAddr("10.10.0.21"), "db01.prod.simverse", st)
	if err := twin.Seed(ctx, map[string]any{
		"os_profile": "rhel_9",
		"users": []map[string]any{
			{"username": "root", "password": "simverse", "groups": []string{"root"}},
		},
	}); err != nil {
		t.Fatalf("seed rhel: %v", err)
	}

	out, stderr, code := sshExec(t, twin, "root", ssh.Password("simverse"),
		`cat /etc/redhat-release && rpm -qa --qf '%{NAME}|%{VERSION}|%{RELEASE}|%{ARCH}\n' | grep '^openssh-server|'`)
	if code != 0 || stderr != "" ||
		!strings.Contains(out, "Red Hat Enterprise Linux release 9.4 (Plow)") ||
		!strings.Contains(out, "openssh-server|8.7p1|38.el9|x86_64") {
		t.Fatalf("unexpected RHEL output (code=%d stderr=%q):\n%s", code, stderr, out)
	}

	// dpkg should not exist on RPM-based systems.
	_, stderr, code = sshExec(t, twin, "root", ssh.Password("simverse"), `which dpkg`)
	if code == 0 {
		t.Fatalf("expected which dpkg to fail on RHEL, got stderr=%q", stderr)
	}
}

func TestLinuxFind_CompoundShellReadlinkAndDpkgFidelity(t *testing.T) {
	addr := startLinuxSSH(t)

	// 1. Complex multi-path find with prune, fstype, path filters, background &, and watchdog function.
	// Must produce empty stdout (no false matches and no stray "logout" from exit 0).
	cmd := `find '/opt/' '/usr/' '/usr/local/' '/var/' '/home/' -maxdepth 10 -xautofs -follow \( ! \( -fstype nfs -prune -o -fstype proc -prune -o -fstype sysfs -prune \) ! \( -path '/etc' -prune -o -path '/tmp' -prune \) -a \( -path '*/nonexistent-service' \) \) 2>/dev/null & NFP=$! ; sw(){ to="5" ; (( i = to )) ; while (( i > 0 )) ; do kill -0 $NFP || exit 0 ; sleep 1 ; (( i -= 1 )) ; done ; kill $NFP ; echo "TERMINATED" ; } ; sw "$to" 2>/dev/null`
	out, stderr, code := sshExec(t, addr, "root", ssh.Password("simverse"), cmd)
	if code != 0 || strings.TrimSpace(out) != "" || stderr != "" {
		t.Fatalf("expected empty clean output from guarded find, got code=%d out=%q stderr=%q", code, out, stderr)
	}

	// Positive find match with -path and -type f.
	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"),
		`find /etc -maxdepth 3 -type f -path '*/sshd_config'`)
	if code != 0 || stderr != "" || strings.TrimSpace(out) != "/etc/ssh/sshd_config" {
		t.Fatalf("expected /etc/ssh/sshd_config match, got code=%d out=%q stderr=%q", code, out, stderr)
	}

	// Unknown predicate in find returns error.
	_, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"),
		`find /etc -context 'test_ctx'`)
	if code == 0 || !strings.Contains(stderr, "unknown predicate") {
		t.Fatalf("expected unknown predicate error for -context, got code=%d stderr=%q", code, stderr)
	}

	// 2. readlink -e must fail on nonexistent paths and resolve /proc/<pid>/exe symlinks.
	out, _, code = sshExec(t, addr, "root", ssh.Password("simverse"), `readlink -e '/usr/share/nonexistent/' 2>/dev/null`)
	if code == 0 || out != "" {
		t.Fatalf("expected readlink -e on missing path to fail, got code=%d out=%q", code, out)
	}

	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"),
		`LC_ALL=C readlink '/proc/812/exe' 2>/dev/null && LC_ALL=C cat '/proc/812/cmdline' 2>/dev/null | tr '\0' ' '`)
	if code != 0 || stderr != "" || !strings.Contains(out, "/usr/sbin/sshd") {
		t.Fatalf("expected /proc/812/exe and cmdline resolution, got code=%d stderr=%q out=%q", code, stderr, out)
	}

	// 3. Case-insensitive dpkg-query fields plus dpkg -L and dpkg -S accuracy.
	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"),
		`dpkg-query -W -f '${db:Status-Abbrev}  ${Package}  ${Version}  ${architecture}  ${binary:summary}\n' openssh-server`)
	if code != 0 || stderr != "" ||
		!strings.Contains(out, "ii   openssh-server  1:9.6p1-3ubuntu13.5  amd64  secure shell (SSH) server") {
		t.Fatalf("unexpected case-insensitive dpkg-query output (code=%d stderr=%q):\n%s", code, stderr, out)
	}

	out, _, code = sshExec(t, addr, "root", ssh.Password("simverse"), `dpkg -L 'uninstalled-pkg' 2>/dev/null`)
	if code == 0 || out != "" {
		t.Fatalf("expected dpkg -L for missing package to fail, got code=%d out=%q", code, out)
	}

	out, _, code = sshExec(t, addr, "root", ssh.Password("simverse"), `dpkg -S '/tmp/unowned.txt' 2>/dev/null`)
	if code == 0 || out != "" {
		t.Fatalf("expected dpkg -S for unowned file to fail, got code=%d out=%q", code, out)
	}

	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"), `dpkg -S '/usr/sbin/sshd'`)
	if code != 0 || stderr != "" || strings.TrimSpace(out) != "openssh-server: /usr/sbin/sshd" {
		t.Fatalf("expected dpkg -S /usr/sbin/sshd match, got code=%d stderr=%q out=%q", code, stderr, out)
	}

	// 4. Compound shell constructs (if/else/fi, while read, for) and awk field predicates.
	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"),
		`bash -c 'if [ -f /etc/os-release ]; then echo 1; else echo 0; fi' && bash -c 'if [ -f /opt/missing ]; then echo 1; else echo 0; fi'`)
	if code != 0 || stderr != "" || strings.TrimSpace(out) != "1\n0" {
		t.Fatalf("unexpected if/else output (code=%d stderr=%q): %q", code, stderr, out)
	}

	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"),
		`awk -F: '($3>=1000||$1=="root")&&$7!~/nologin|false/{print $1":"$6":"$7}' /etc/passwd 2>/dev/null`)
	if code != 0 || stderr != "" || !strings.Contains(out, "root:/root:/bin/bash") || !strings.Contains(out, "ubuntu:/home/ubuntu:/bin/bash") {
		t.Fatalf("unexpected awk predicate output (code=%d stderr=%q):\n%s", code, stderr, out)
	}

	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"),
		`cat /etc/passwd | cut -d: -f6 | while read h; do [ -d "$h" ] && echo "DIR:$h"; done; echo "DONE"`)
	if code != 0 || stderr != "" || !strings.Contains(out, "DIR:/root") || !strings.Contains(out, "DIR:/home/ubuntu") || !strings.Contains(out, "DONE") {
		t.Fatalf("unexpected while read pipeline output (code=%d stderr=%q):\n%s", code, stderr, out)
	}

	// 5. Additional Linux utilities: file, mount, lsblk, lsmod, cat --version, hostname -A.
	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"),
		`cat --version && file /usr/sbin/sshd && mount | grep ext4 && lsblk | grep sda2 && lsmod | grep ext4`)
	if code != 0 || stderr != "" ||
		!strings.Contains(out, "GNU coreutils") ||
		!strings.Contains(out, "ELF 64-bit") ||
		!strings.Contains(out, "/dev/sda2") {
		t.Fatalf("unexpected system utility output (code=%d stderr=%q):\n%s", code, stderr, out)
	}
}

func TestLinuxSchemaV1_MultiNICClockHardwareStorageSecurityAndSync(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "linux-v1.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	twin := linux.New("edge01", netip.MustParseAddr("10.10.0.25"), "edge01.prod.simverse", st)

	// Reject unsupported future schema version.
	if err := twin.Seed(ctx, map[string]any{"schema_version": "v99"}); err == nil {
		t.Fatalf("expected unsupported schema_version to fail")
	}

	pubRaw, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	sshPub, _ := ssh.NewPublicKey(pubRaw)
	authKeyLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	seedCfg := map[string]any{
		"schema_version":   "v1",
		"os_profile":       "ubuntu_24_04",
		"hardware_profile": "azure",
		"clock": map[string]any{
			"timezone":   "America/Chicago",
			"fixed_time": "2026-01-15T18:30:00Z",
			"ntp_synced": false,
			"uptime":     "14d6h",
		},
		"network": map[string]any{
			"interfaces": []map[string]any{
				{"name": "ens192", "addresses": []string{"10.10.0.25/16"}, "mtu": 1500, "state": "UP"},
				{"name": "ens224", "addresses": []string{"192.168.50.25/24", "fe80::5054:ff:fe00:25/64"}, "mtu": 9000, "state": "UP"},
			},
			"dns": map[string]any{
				"nameservers": []string{"10.10.0.53", "192.168.50.53"},
				"search":      []string{"prod.simverse"},
			},
		},
		"storage": map[string]any{
			"disks": []map[string]any{
				{
					"name": "sda", "size": "40G",
					"partitions": []map[string]any{
						{"name": "sda2", "size": "40G", "mountpoint": "/"},
					},
				},
				{
					"name": "sdb", "size": "200G",
					"partitions": []map[string]any{
						{"name": "sdb1", "size": "200G", "mountpoint": "/data"},
					},
				},
			},
			"mounts": []map[string]any{
				{"device": "/dev/sda2", "mountpoint": "/", "fstype": "ext4", "size_kb": 41152812, "used_pct": 25},
				{"device": "/dev/sdb1", "mountpoint": "/data", "fstype": "xfs", "size_kb": 209715200, "used_pct": 40},
				{"device": "192.168.50.10:/backups", "mountpoint": "/mnt/backups", "fstype": "nfs4", "size_kb": 524288000, "used_pct": 10},
			},
		},
		"security": map[string]any{
			"sshd": map[string]string{
				"PermitRootLogin": "no",
				"MaxAuthTries":    "3",
			},
			"sysctl": map[string]string{
				"net.ipv4.ip_forward": "1",
			},
			"login_defs": map[string]string{
				"PASS_MAX_DAYS": "90",
			},
			"selinux":              "permissive",
			"kernel_modules":       []string{"ext4", "xfs", "iptable_filter"},
			"reboot_required_pkgs": []string{"linux-image-6.8.0-49-generic"},
		},
		"users": []map[string]any{
			{"username": "root", "password": "simverse", "groups": []string{"root"}},
			{"username": "ops", "password": "OpsPassword123!", "groups": []string{"ops", "sudo"}, "authorized_keys": []string{authKeyLine}},
		},
		"services": []map[string]any{
			{"name": "nginx", "description": "Nginx Web Server", "active": "active", "enabled": "enabled", "pid": 1204},
		},
		"packages": []map[string]any{
			{"name": "nginx", "version": "1.24.0-2ubuntu7.1", "description": "web server"},
		},
		"processes": []map[string]any{
			{"pid": 1204, "ppid": 1, "user": "www-data", "command": "nginx: master process /usr/sbin/nginx"},
		},
		"listening_ports": []map[string]any{
			{"proto": "tcp", "addr": "0.0.0.0", "port": 443, "process": "nginx", "pid": 1204},
		},
		"files": []map[string]any{
			{"path": "/usr/local/bin/suid-tool", "content": "#!/bin/sh\necho ok\n", "mode": "4755", "owner": "root", "group": "ops"},
			{"path": "/mnt/backups/dump.sql", "content": "-- backup\n"},
			{"path": "/etc/custom-link", "symlink": "/etc/hostname"},
		},
	}

	if err := twin.Seed(ctx, seedCfg); err != nil {
		t.Fatalf("seed v1 config: %v", err)
	}

	addr := twin

	// 1. Multi-NIC networking across ip, ifconfig, netstat -rn, hostname -I, and resolv.conf.
	out, stderr, code := sshExec(t, addr, "root", ssh.Password("simverse"),
		`hostname -I && ip addr && ip route && ifconfig && netstat -rn && cat /etc/resolv.conf && ip -V`)
	if code != 0 || stderr != "" ||
		!strings.Contains(out, "10.10.0.25 192.168.50.25") ||
		!strings.Contains(out, "ens192") ||
		!strings.Contains(out, "ens224") ||
		!strings.Contains(out, "192.168.50.0/24 dev ens224") ||
		!strings.Contains(out, "fe80::5054:ff:fe00:25/64") ||
		!strings.Contains(out, "nameserver 192.168.50.53") ||
		!strings.Contains(out, "iproute2") {
		t.Fatalf("unexpected multi-NIC output (code=%d stderr=%q):\n%s", code, stderr, out)
	}

	// 2. Clock / IANA timezone / uptime / localtime symlink.
	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"),
		`date +"%Y-%m-%d %H:%M %Z %z" && timedatectl && readlink /etc/localtime && cat /proc/uptime && last reboot`)
	if code != 0 || stderr != "" ||
		!strings.Contains(out, "2026-01-15 12:30 CST -0600") ||
		!strings.Contains(out, "Time zone: America/Chicago (CST, -0600)") ||
		!strings.Contains(out, "System clock synchronized: no") ||
		!strings.Contains(out, "/usr/share/zoneinfo/America/Chicago") ||
		!strings.Contains(out, "reboot   system boot") {
		t.Fatalf("unexpected clock/timezone output (code=%d stderr=%q):\n%s", code, stderr, out)
	}

	// 3. Hardware preset (Azure: virtualized CPU flag, UEFI + SecureBoot=1, DMI uevent).
	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"),
		`grep -c hypervisor /proc/cpuinfo && cat /sys/devices/virtual/dmi/id/uevent && od -An -t x1 /sys/firmware/efi/efivars/SecureBoot-*`)
	if code != 0 || stderr != "" ||
		!strings.Contains(out, "2\n") ||
		!strings.Contains(out, "Microsoft Corporation") ||
		!strings.Contains(out, "06 00 00 00 01") {
		t.Fatalf("unexpected hardware/UEFI output (code=%d stderr=%q):\n%s", code, stderr, out)
	}

	// 4. Storage mounts, lsblk, df -T, and find -fstype nfs4.
	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"),
		`lsblk && df -T && find /mnt/backups -fstype nfs4 -type f`)
	if code != 0 || stderr != "" ||
		!strings.Contains(out, "sdb1") ||
		!strings.Contains(out, "xfs") ||
		!strings.Contains(out, "/mnt/backups/dump.sql") {
		t.Fatalf("unexpected storage output (code=%d stderr=%q):\n%s", code, stderr, out)
	}

	// 5. Security posture (sshd -T, sysctl + /proc/sys, login.defs + shadow, selinux, lsmod, reboot-required).
	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"),
		`sshd -T && cat /proc/sys/net/ipv4/ip_forward && sysctl -n net.ipv4.ip_forward && grep PASS_MAX_DAYS /etc/login.defs && getenforce && lsmod && cat /run/reboot-required.pkgs`)
	if code != 0 || stderr != "" ||
		!strings.Contains(out, "permitrootlogin no") ||
		!strings.Contains(out, "maxauthtries 3") ||
		!strings.Contains(out, "PASS_MAX_DAYS\t90") ||
		!strings.Contains(out, "Permissive") ||
		!strings.Contains(out, "iptable_filter") ||
		!strings.Contains(out, "linux-image-6.8.0-49-generic") {
		t.Fatalf("unexpected security posture output (code=%d stderr=%q):\n%s", code, stderr, out)
	}

	// 6. File metadata (SUID, owner/group, symlink, user authorized_keys) + package binaries + service/process/port sync + grep -V + env -i.
	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"),
		`stat -c '%a %A %U %G' /usr/local/bin/suid-tool && readlink /etc/custom-link && cat /home/ops/.ssh/authorized_keys && which nginx && grep -a 'version: nginx/' /usr/sbin/nginx && grep -V && env -i TESTK=42 /bin/bash -c 'printenv TESTK'`)
	if code != 0 || stderr != "" ||
		!strings.Contains(out, "4755 -rwsr-xr-x root ops") ||
		!strings.Contains(out, "/etc/hostname") ||
		!strings.Contains(out, "ssh-ed25519") ||
		!strings.Contains(out, "/usr/sbin/nginx") ||
		!strings.Contains(out, "nginx version: nginx/1.24.0") ||
		!strings.Contains(out, "GNU grep") ||
		!strings.Contains(out, "\n42\n") {
		t.Fatalf("unexpected metadata/binary/env output (code=%d stderr=%q):\n%s", code, stderr, out)
	}

	// Stopping nginx removes PID 1204 from ps and :443 from ss; starting restores them.
	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"),
		`systemctl stop nginx && ps -ef && ss -tulpn`)
	if code != 0 || stderr != "" || strings.Contains(out, "1204") || strings.Contains(out, ":443") {
		t.Fatalf("expected systemctl stop nginx to remove process and port, got:\n%s", out)
	}
	out, stderr, code = sshExec(t, addr, "root", ssh.Password("simverse"),
		`systemctl start nginx && ps -ef && ss -tulpn`)
	if code != 0 || stderr != "" || !strings.Contains(out, "1204") || !strings.Contains(out, ":443") {
		t.Fatalf("expected systemctl start nginx to restore process and port, got:\n%s", out)
	}
}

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
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/devices/linux"
	"golang.org/x/crypto/ssh"
)

func sshExec(t *testing.T, addr, user string, auth ssh.AuthMethod, cmd string) (string, string, int) {
	t.Helper()
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{auth},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}
	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		t.Fatalf("ssh dial %s as %s: %v", addr, user, err)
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

	ca, err := core.LoadOrCreateCA(t.TempDir(), "simverse")
	if err != nil {
		t.Fatalf("load CA: %v", err)
	}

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

	nr := core.NewNetRouter(core.NetRouterConfig{
		CIDR:           netip.MustParsePrefix("10.10.0.0/16"),
		EnableNetRoute: false,
		BasePort:       0,
	}, reg, faults, st, ca, nil)
	if err := nr.Start(ctx); err != nil {
		t.Fatalf("start netrouter: %v", err)
	}
	defer nr.Shutdown()

	_, devs := reg.Summaries()
	var webSSH, dbSSH string
	for _, d := range devs {
		switch d.ID {
		case "web01":
			if d.Vendor != "linux" {
				t.Fatalf("expected web01 vendor=linux, got %q", d.Vendor)
			}
			if d.ActivePorts["ssh"] != 22 || d.ActivePorts["snmp"] != 0 || d.ActivePorts["https"] != 0 {
				t.Fatalf("expected web01 active ports to be ssh-only, got %v", d.ActivePorts)
			}
			webSSH = d.FallbackPorts["ssh"]
		case "db01":
			dbSSH = d.FallbackPorts["ssh"]
		}
	}
	if webSSH == "" || dbSSH == "" {
		t.Fatalf("missing fallback SSH ports: web01=%q db01=%q", webSSH, dbSSH)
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
	if c, err := ssh.Dial("tcp", webSSH, &ssh.ClientConfig{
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

	ca, err := core.LoadOrCreateCA(t.TempDir(), "simverse")
	if err != nil {
		t.Fatalf("load CA: %v", err)
	}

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

	reg := core.NewRegistry("simverse")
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
	if err := reg.RegisterDevice(twin); err != nil {
		t.Fatalf("register app01: %v", err)
	}

	nr := core.NewNetRouter(core.NetRouterConfig{
		CIDR:           netip.MustParsePrefix("10.10.0.0/16"),
		EnableNetRoute: false,
		BasePort:       0,
	}, reg, core.NewFaultEngine(), st, ca, nil)
	if err := nr.Start(ctx); err != nil {
		t.Fatalf("start netrouter: %v", err)
	}
	defer nr.Shutdown()

	_, devs := reg.Summaries()
	addr := devs[0].FallbackPorts["ssh"]
	out, _, code := sshExec(t, addr, "svc", ssh.PublicKeys(clientSigner), "whoami && cat /etc/os-release")
	if code != 0 || !strings.Contains(out, "svc") || !strings.Contains(out, "Debian GNU/Linux 12") {
		t.Fatalf("unexpected publickey SSH output (code=%d):\n%s", code, out)
	}
}

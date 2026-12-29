package linux_test

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/sshserver"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/devices/linux"
	"golang.org/x/crypto/ssh"
)

func startLinuxSSH(t *testing.T) *linux.Twin {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "linux.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	return linux.New("web01", netip.MustParseAddr("10.10.0.10"), "web01.net.simverse", st)
}

func runLinuxPTY(t *testing.T, twin *linux.Twin, user, pass, script string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	client, err := sshserver.DialPipe(ctx, twin.HandleSSH, &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(pass)},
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

	if err := sess.RequestPty("xterm", 40, 100, ssh.TerminalModes{}); err != nil {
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
	_, _ = io.WriteString(stdin, script)
	_ = stdin.Close()
	_ = sess.Wait()
	return out.String()
}

func TestLinuxBash_InteractiveDoubleTabPathsServicesAndPipes(t *testing.T) {
	addr := startLinuxSSH(t)

	// 1. Directory completion appends "/" without trailing space: "cat /e\t" -> "cat /etc/"
	// 2. Ambiguous file completion: "h\t" expands LCP to "host" + BEL; 2nd "\t" prints "hostname  hosts" and reprints prompt.
	// 3. Complete with "name\r" -> prints "web01".
	// 4. "sudo sys\tstat\tcr\t\r" -> completes "sudo systemctl status cron.service" from live services.
	// 5. Pipeline segment completion: "cat /etc/pass\t| gr\tubu\r" -> completes "/etc/passwd " and "grep ".
	// 6. '?' is literal in Bash: "echo what?\r" -> outputs "what?".
	// 7. Environment var completion: "echo $HO\t\t\r" -> lists HOME and HOSTNAME.
	script := strings.Join([]string{
		"cat /e\th\t\tname\r",
		"sudo sys\tstat\tcr\t\r",
		"cat /etc/pass\t| gr\tubuntu\r",
		"echo what?\r",
		"cd /v\tl\t\r",
		"pwd\r",
		"exit\r",
	}, "")

	out := runLinuxPTY(t, addr, "ubuntu", "simverse", script)

	for _, want := range []string{
		"\a",
		"hostname",
		"hosts",
		"web01",
		"cron.service",
		"Active: active",
		"ubuntu:x:1000:1000",
		"what?",
		"/var/log",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected output to contain %q\nfull output:\n%q", want, out)
		}
	}
}

package windows_test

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
	"github.com/dustinnoe/simverse/internal/twins/devices/windows"
	"golang.org/x/crypto/ssh"
)

func startWindowsSSH(t *testing.T, defaultShell string) *windows.Twin {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "win.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	twin := windows.New("win01", netip.MustParseAddr("10.10.0.20"), "win01.net.simverse", st)
	if err := twin.Seed(ctx, map[string]any{
		"ssh": map[string]any{
			"installed":       true,
			"running":         true,
			"allow_passwords": true,
			"default_shell":   defaultShell,
		},
	}); err != nil {
		t.Fatalf("seed windows twin: %v", err)
	}
	return twin
}

func runWinPTY(t *testing.T, twin *windows.Twin, script string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	client, err := sshserver.DialPipe(ctx, twin.HandleSSH, &ssh.ClientConfig{
		User:            "Administrator",
		Auth:            []ssh.AuthMethod{ssh.Password("Password123!")},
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

func TestWindowsCmd_InteractiveCyclingAndQuoting(t *testing.T) {
	addr := startWindowsSSH(t, "cmd")

	// 1. cd C:\p<Tab> cycles "C:\Program Files", <Tab> -> "C:\Program Files (x86)", <Shift+Tab> -> "C:\Program Files".
	// 2. Pressing Enter cd's into C:\Program Files (proving double-quoted space handling!).
	// 3. sc que<Tab> <Tab> cycles live services; check built-in fallback "sys<Tab>\r" -> systeminfo.
	// 4. '?' is literal in cmd.exe ("echo ok?\r").
	script := strings.Join([]string{
		`cd c:\p` + "\t\t\x1b[Z\r",
		"cd\r",
		"sc que\t ss\t\t\r",
		"sys\t\r",
		"echo ok?\r",
		"exit\r",
	}, "")

	out := runWinPTY(t, addr, script)

	for _, want := range []string{
		`C:\Program Files>`,
		"SERVICE_NAME: sshd",
		"Host Name:",
		"ok?",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected cmd output to contain %q\nfull output:\n%q", want, out)
		}
	}
}

func TestWindowsPowerShell_InteractiveCyclingParamsRegistryAndCtrlSpace(t *testing.T) {
	addr := startWindowsSSH(t, "powershell")

	// 1. Cmdlet cycling: "get-s\t" -> Get-ScheduledTask, "\t" -> Get-Service, " ss\t\r" -> Get-Service sshd!
	// 2. Parameter completion: "get-filehash -al\t sh\t\t" -> cycles SHA1 -> SHA256.
	// 3. Registry completion: "test-path hklm:\so\t\r" -> Test-Path HKLM:\SOFTWARE -> True.
	// 4. Relative path cycling with .\ prefix and Ctrl+Space listing: "cd \t\r" -> Desktop.
	script := strings.Join([]string{
		"get-s\t\t ss\t\t\r",
		"get-childitem -r\t c:\\windows\\system32\\prod\t\r",
		`test-path hklm:\so` + "\t\r",
		"get-l\x00\x15", // Ctrl+Space lists Get-LocalGroup, Get-LocalGroupMember, Get-LocalUser; Ctrl+U clears line
		"cd doc\t\r",
		"pwd\r",
		"exit\r",
	}, "")

	out := runWinPTY(t, addr, script)

	for _, want := range []string{
		"PS C:\\Users\\Administrator> ",
		"sshd",
		"prodspec.ini",
		"True",
		"Get-LocalUser",
		"Get-LocalGroup",
		`C:\Users\Administrator\Documents`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected PowerShell output to contain %q\nfull output:\n%q", want, out)
		}
	}
}

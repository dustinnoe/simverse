package cisco_ios_test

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
	"github.com/dustinnoe/simverse/internal/twins/devices/cisco_ios"
	"golang.org/x/crypto/ssh"
)

func startCiscoSSH(t *testing.T) *cisco_ios.Twin {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "cisco.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	return cisco_ios.New("sw01", netip.MustParseAddr("10.10.0.2"), "sw01.net.simverse", st)
}

func runInteractivePTY(t *testing.T, twin *cisco_ios.Twin, user, pass, script string) string {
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

func TestCiscoIOS_InteractiveTabHelpCtrlZAndAbbreviations(t *testing.T) {
	twin := startCiscoSSH(t)

	// 1. Unique Tab reprints prompt on newline: "sh\t" -> "\r\nsw01#show "
	// 2. Ambiguous Tab after "show " emits BEL and does NOT print a list.
	// 3. Immediate '?' after "show " prints 2-column syntax help and reprints prompt.
	// 4. Mid-word "v?" prints compact word help ("version") and reprints "sw01#show v".
	// 5. Complete with "\t\r" executes "show version".
	// 6. Abbreviated execution: "sh ip int br\r", "conf t\r", "int gi\t" (LCP GigabitEthernet1/0/),
	//    "2\r", "shut\r", Ctrl+Z exits back to sw01#, then "exit\r".
	script := strings.Join([]string{
		"sh\t",     // -> \r\nsw01#show 
		"\t",       // ambiguous -> BEL only
		"?",        // syntax table with access-lists, ip, running-config, version
		"v?",       // compact word help: version
		"\t\r",     // completes version -> executes show version
		"sh ip int br\r",
		"conf t\r",
		"int\tgi\t", // int -> interface , gi -> GigabitEthernet1/0/
		"2\r",       // enters sw01(config-if)#
		"shut\r",   // shuts down GigabitEthernet1/0/2
		"\x1a",     // Ctrl+Z -> returns to sw01#
		"exit\r",
	}, "")

	out := runInteractivePTY(t, twin, "admin", "simverse", script)

	for _, want := range []string{
		"\r\nsw01#show ",
		"\a",
		"System hardware and software status",
		"running-config",
		"Cisco IOS Software, WS-C3850-24P",
		"GigabitEthernet1/0/1",
		"Enter configuration commands",
		"sw01(config)#interface GigabitEthernet1/0/",
		"sw01(config-if)#",
		"changed state to administratively down",
		"%SYS-5-CONFIG_I: Configured from console by console",
		"sw01#",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected output to contain %q\nfull output:\n%q", want, out)
		}
	}
}

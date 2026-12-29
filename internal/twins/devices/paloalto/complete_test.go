package paloalto_test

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
	"github.com/dustinnoe/simverse/internal/twins/devices/paloalto"
	"golang.org/x/crypto/ssh"
)

func startPaloAltoSSH(t *testing.T) *paloalto.Twin {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "pa.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	return paloalto.New("fw01", netip.MustParseAddr("10.10.0.1"), "fw01.net.simverse", st)
}

func runPANPTY(t *testing.T, twin *paloalto.Twin, script string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	client, err := sshserver.DialPipe(ctx, twin.HandleSSH, &ssh.ClientConfig{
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

func TestPaloAlto_InteractiveTabSpaceAndHelp(t *testing.T) {
	addr := startPaloAltoSSH(t)

	// 1. Space auto-completes unambiguous static keyword "sh " -> "show " inline.
	// 2. First Tab after "show " immediately lists "running" and "system" with descriptions and reprints prompt.
	// 3. "sys " expands to "system " via Space, "i\t" completes "info " inline, Enter executes.
	// 4. "conf\t\r" enters config mode ("admin@fw01# ").
	// 5. "set r\ts\tr\t" completes "set rulebase security rules ".
	// 6. Custom rule name "block-c2 " is NOT rewritten by Space!
	// 7. "?" lists remaining clauses (from, to, source, ...) + "<Enter>  Finish input".
	// 8. "fr tr\tsou c\tact de\t\r" builds & stages rule using Space + Tab + address object completion.
	// 9. "com\t\r" commits; "del\tr\ts\tr\tblock\t\r" completes live candidate rule name.
	script := strings.Join([]string{
		"sh ",                     // Space expands -> "show "
		"\t",                      // 1st Tab immediately lists running & system
		"sys ",                    // Space expands -> "system "
		"i\t\r",                   // completes "info " inline and runs show system info
		"conf\t\r",                // configure
		"set r\ts\tr\t",           // set rulebase security rules
		"block-c2 ",               // custom name preserved on Space
		"?",                       // lists clauses + <Enter> Finish input
		"fr ",                     // Space expands -> "from "
		"tr\t",                    // trust
		"sou ",                    // Space expands -> "source "
		"c\t",                     // corp-net (live AddressObject)
		"act ",                    // Space expands -> "action "
		"de\t\r",                  // deny -> stages rule block-c2
		"com\t\r",                 // commit
		"del\tr\ts\tr\tblock\t\r", // delete rulebase security rules block-c2
		"exit\r",
		"exit\r",
	}, "")

	out := runPANPTY(t, addr, script)

	for _, want := range []string{
		"Show active running configuration",
		"Show system state",
		"model: PA-3420",
		"Entering configuration mode",
		"admin@fw01# ",
		"<Enter>  Finish input",
		`Rule "block-c2" updated in candidate configuration`,
		"Configuration committed successfully (job 1)",
		`Rule "block-c2" deleted from candidate configuration`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected output to contain %q\nfull output:\n%q", want, out)
		}
	}
}

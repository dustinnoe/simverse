package aruba

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/sshserver"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/gosnmp/gosnmp"
	"golang.org/x/crypto/ssh"
)

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://"+filepath.Join(t.TempDir(), "aruba.db"))
	if err != nil {
		t.Fatalf("open sqlite store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func newSeededTwin(t *testing.T, id, ip, host string, cfg map[string]any) *Twin {
	t.Helper()
	tw := New(id, netip.MustParseAddr(ip), host, newTestStore(t))
	if err := tw.Seed(context.Background(), cfg); err != nil {
		t.Fatalf("seed %s: %v", id, err)
	}
	return tw
}

func dialTwinSSH(t *testing.T, tw *Twin, user, pass string) *ssh.Client {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	client, err := sshserver.DialPipe(ctx, tw.HandleSSH, &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(pass)},
		HostKeyCallback: func(_ string, _ net.Addr, _ ssh.PublicKey) error { return nil },
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh dial: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func runSSHExec(t *testing.T, tw *Twin, user, pass, cmd string) (string, string, error) {
	t.Helper()
	client := dialTwinSSH(t, tw, user, pass)
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer sess.Close()
	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	err = sess.Run(cmd)
	return stdout.String(), stderr.String(), err
}

func runSSHPTY(t *testing.T, tw *Twin, user, pass, input string) string {
	t.Helper()
	client := dialTwinSSH(t, tw, user, pass)
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer sess.Close()
	if err := sess.RequestPty("xterm", 24, 120, ssh.TerminalModes{}); err != nil {
		t.Fatalf("request pty: %v", err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	var out bytes.Buffer
	sess.Stdout = &out
	if err := sess.Shell(); err != nil {
		t.Fatalf("shell: %v", err)
	}
	_, _ = io.WriteString(stdin, input)
	_ = stdin.Close()
	_ = sess.Wait()
	return out.String()
}

func snmpGet(t *testing.T, tw *Twin, community, oid string) gosnmp.SnmpPDU {
	t.Helper()
	reqBytes, err := (&gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: community,
		PDUType:   gosnmp.GetRequest,
		RequestID: 1,
		Variables: []gosnmp.SnmpPDU{{Name: oid, Type: gosnmp.Null}},
	}).MarshalMsg()
	if err != nil {
		t.Fatalf("marshal snmp: %v", err)
	}
	respBytes, err := tw.HandleSNMP(context.Background(), reqBytes)
	if err != nil || len(respBytes) == 0 {
		t.Fatalf("HandleSNMP failed: err=%v len=%d", err, len(respBytes))
	}
	pkt, err := (&gosnmp.GoSNMP{Version: gosnmp.Version2c}).SnmpDecodePacket(respBytes)
	if err != nil || len(pkt.Variables) != 1 {
		t.Fatalf("decode snmp: err=%v vars=%d", err, len(pkt.Variables))
	}
	return pkt.Variables[0]
}

func pduString(pdu gosnmp.SnmpPDU) string {
	switch v := pdu.Value.(type) {
	case []byte:
		return string(v)
	case string:
		return v
	default:
		return ""
	}
}

func TestArubaProfiles_AllFourFamilies(t *testing.T) {
	cases := []struct {
		profile string
		cmd     string
		wantSub string
		wantOID string
	}{
		{"cx-6300m", "show system", "AOS-CX Version      : FL.10.13.1010", ".1.3.6.1.4.1.47196.4.1.1.1.12"},
		{"cx-8360", "show system", "AOS-CX Version      : LL.10.12.1000", ".1.3.6.1.4.1.47196.4.1.1.1.20"},
		{"aos-s-2930f", "show system", "Software revision  : WC.16.11.0014 ", ".1.3.6.1.4.1.11.2.3.7.11.181"},
		{"aos-s-5406r", "show system", "Software revision  : KB.16.11.0014 ", ".1.3.6.1.4.1.11.2.3.7.11.160"},
		{"mc-7210", "show version", "ArubaOS (MODEL: Aruba7210), Version 8.10.0.9", ".1.3.6.1.4.1.14823.1.1.32"},
		{"iap-515", "show version", "ArubaOS (MODEL: 515), Version 8.10.0.9", ".1.3.6.1.4.1.14823.1.2.111"},
		{"cppm-c2000", "show version", "Policy Manager software version : 6.11.6.256414", ".1.3.6.1.4.1.14823.1.6.1"},
	}

	for _, tc := range cases {
		t.Run(tc.profile, func(t *testing.T) {
			tw := newSeededTwin(t, "aruba-"+tc.profile, "10.10.1.26", "aruba-"+tc.profile+".net.simverse", map[string]any{
				"profile": tc.profile,
			})

			out, _, err := runSSHExec(t, tw, "admin", "simverse", tc.cmd)
			if err != nil {
				t.Fatalf("%s failed: %v", tc.cmd, err)
			}
			if !strings.Contains(out, tc.wantSub) {
				t.Errorf("%s missing %q:\n%s", tc.cmd, tc.wantSub, out)
			}
			if oidVal := pduString(snmpGet(t, tw, "public", ".1.3.6.1.2.1.1.2.0")); oidVal != tc.wantOID {
				t.Errorf("sysObjectID = %q, want %q", oidVal, tc.wantOID)
			}
		})
	}
}

func TestArubaSSH_PressAnyKeyAndCPPMUpdates(t *testing.T) {
	sw := newSeededTwin(t, "aoss-key", "10.10.1.29", "aoss-key.net.simverse", map[string]any{
		"profile": "aos-s-5406r",
		"ssh":     map[string]any{"press_any_key": true},
	})
	ptyOut := runSSHPTY(t, sw, "admin", "simverse", " show aruba-central\rexit\r")
	if !strings.Contains(ptyOut, "Press any key to continue") || !strings.Contains(ptyOut, "Aruba Central Status") {
		t.Fatalf("press-any-key flow failed:\n%s", ptyOut)
	}

	cppm := newSeededTwin(t, "cppm-01", "10.10.1.32", "cppm-01.net.simverse", map[string]any{
		"profile": "cppm-c2000",
		"tls":     map[string]any{"appliance_cert": true},
	})
	cppmOut := runSSHPTY(t, cppm, "admin", "simverse", "system update -l\rexit\r")
	if !strings.Contains(cppmOut, "Policy Manager CLI v6.11.6") || !strings.Contains(cppmOut, "Hewlett Packard Enterprise") || !strings.Contains(cppmOut, "Cumulative Patch") {
		t.Fatalf("CPPM PTY flow unexpected:\n%s", cppmOut)
	}

	// CPPM HTTP redirect & static 404
	rec := httptest.NewRecorder()
	cppm.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "https://10.10.1.32/", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/tips/tipsLogin.action" {
		t.Fatalf("CPPM GET / = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	rec = httptest.NewRecorder()
	cppm.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "https://10.10.1.32/missing-probe-99", nil))
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "missing-probe-99") {
		t.Fatalf("404 failed: %d %q", rec.Code, rec.Body.String())
	}

	cert, err := cppm.DeviceTLSConfig(nil).GetCertificate(&tls.ClientHelloInfo{ServerName: "cppm-01.net.simverse"})
	if err != nil || cert == nil {
		t.Fatalf("TLS cert failed: %v", err)
	}
}

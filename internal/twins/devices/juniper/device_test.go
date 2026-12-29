package juniper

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
	st, err := store.Open(context.Background(), "sqlite://"+filepath.Join(t.TempDir(), "juniper.db"))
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

func runSSHPTY(t *testing.T, tw *Twin, user, pass, input string) (string, string) {
	t.Helper()
	client := dialTwinSSH(t, tw, user, pass)
	banner := string(client.ServerVersion())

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
	return out.String(), banner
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

func TestJuniperProfiles_SSHAndSNMP(t *testing.T) {
	cases := []struct {
		profile   string
		wantModel string
		wantFRU   string
		wantOID   string
	}{
		{"srx300", "srx300", "SRX300", ".1.3.6.1.4.1.2636.1.1.1.2.114"},
		{"srx1500", "srx1500", "SRX1500", ".1.3.6.1.4.1.2636.1.1.1.2.112"},
		{"vsrx3", "vsrx3", "VSRX3", ".1.3.6.1.4.1.2636.1.1.1.2.129"},
		{"mx204", "mx204", "MX204", ".1.3.6.1.4.1.2636.1.1.1.2.138"},
		{"mx480", "mx480", "MX480", ".1.3.6.1.4.1.2636.1.1.1.2.25"},
		{"ex4300", "ex4300-48p", "EX4300-48P", ".1.3.6.1.4.1.2636.1.1.1.2.63"},
		{"qfx5120", "qfx5120-48y-8c", "QFX5120-48Y-8C", ".1.3.6.1.4.1.2636.1.1.1.4.82.22"},
	}

	for _, tc := range cases {
		t.Run(tc.profile, func(t *testing.T) {
			tw := newSeededTwin(t, "jnp-"+tc.profile, "10.10.1.10", "jnp-"+tc.profile+".net.simverse", map[string]any{
				"profile": tc.profile,
			})

			out, _, err := runSSHExec(t, tw, "admin", "simverse", "show version detail | no-more")
			if err != nil {
				t.Fatalf("show version detail failed: %v", err)
			}
			if !strings.Contains(out, "Model: "+tc.wantModel) || !strings.Contains(out, "KERNEL ") {
				t.Errorf("unexpected show version output:\n%s", out)
			}

			hw, _, err := runSSHExec(t, tw, "admin", "simverse", "show chassis hardware extensive | no-more")
			if err != nil || !strings.Contains(hw, "FRU Model Number: "+tc.wantFRU) {
				t.Errorf("unexpected hardware output (err=%v):\n%s", err, hw)
			}

			if oidVal := pduString(snmpGet(t, tw, "public", ".1.3.6.1.2.1.1.2.0")); oidVal != tc.wantOID {
				t.Errorf("sysObjectID = %q, want %q", oidVal, tc.wantOID)
			}
			if boxVal := pduString(snmpGet(t, tw, "public", ".1.3.6.1.4.1.2636.3.1.2.0")); !strings.Contains(boxVal, "Juniper "+tc.wantFRU) {
				t.Errorf("jnxBoxDescr = %q, want Juniper %s", boxVal, tc.wantFRU)
			}
		})
	}
}

func TestJuniperSSH_CLIModePipesAndCommit(t *testing.T) {
	tw := newSeededTwin(t, "srx-01", "10.10.1.10", "srx-01.net.simverse", map[string]any{
		"profile": "srx300",
	})

	out, _, _ := runSSHExec(t, tw, "admin", "simverse", "uname -a")
	if !strings.Contains(out, "unknown command.") {
		t.Fatalf("expected Junos unknown command error, got %q", out)
	}

	script := "configure\rset system host-name srx-edge-01\rcommit and-quit\rshow configuration | display set | match host-name\rexit\r"
	ptyOut, banner := runSSHPTY(t, tw, "admin", "simverse", script)
	if banner != "SSH-2.0-OpenSSH_8.0" {
		t.Errorf("expected SSH-2.0-OpenSSH_8.0, got %q", banner)
	}
	if !strings.Contains(ptyOut, "--- JUNOS 22.4R3-S2.11") || !strings.Contains(ptyOut, "commit complete") || !strings.Contains(ptyOut, "set system host-name srx-edge-01") {
		t.Fatalf("unexpected PTY output:\n%s", ptyOut)
	}
}

func TestJuniperHTTP_JWeb404AndTLS(t *testing.T) {
	tw := newSeededTwin(t, "srx-web", "10.10.1.10", "srx-web.net.simverse", map[string]any{
		"profile": "srx1500",
		"tls":     map[string]any{"appliance_cert": true},
	})

	rec := httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "https://10.10.1.10/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Juniper Web Device Manager - SRX1500") {
		t.Fatalf("GET / unexpected: %d %q", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "https://10.10.1.10/nonexistent-probe-xyz", nil))
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "nonexistent-probe-xyz") {
		t.Fatalf("404 check failed: %d %q", rec.Code, rec.Body.String())
	}

	tlsCfg := tw.DeviceTLSConfig(nil)
	cert, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "srx-web.net.simverse"})
	if err != nil || cert == nil {
		t.Fatalf("GetCertificate failed: %v", err)
	}
}

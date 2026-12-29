package fortinet_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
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
	"github.com/dustinnoe/simverse/internal/twins/devices/fortinet"
	"github.com/gosnmp/gosnmp"
	"golang.org/x/crypto/ssh"
)

func newSeededTwin(t *testing.T, id, ip, hostname string, seed map[string]any) *fortinet.Twin {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), id+".db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	tw := fortinet.New(id, netip.MustParseAddr(ip), hostname, st)
	if len(seed) > 0 {
		if err := tw.Seed(ctx, seed); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}
	return tw
}

func dialTwinSSH(t *testing.T, tw *fortinet.Twin, user, pass string) *ssh.Client {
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

func runSSHExec(t *testing.T, tw *fortinet.Twin, user, pass, cmd string) (stdout, stderr string, err error) {
	t.Helper()
	client := dialTwinSSH(t, tw, user, pass)
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer sess.Close()
	var outBuf, errBuf bytes.Buffer
	sess.Stdout = &outBuf
	sess.Stderr = &errBuf
	err = sess.Run(cmd)
	return outBuf.String(), errBuf.String(), err
}

func runSSHPTY(t *testing.T, tw *fortinet.Twin, user, pass, script string) (string, string) {
	t.Helper()
	client := dialTwinSSH(t, tw, user, pass)
	banner := string(client.ServerVersion())

	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer sess.Close()
	if err := sess.RequestPty("vt100", 40, 120, ssh.TerminalModes{}); err != nil {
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
	_, _ = io.WriteString(stdin, script)
	_ = stdin.Close()
	_ = sess.Wait()
	return out.String(), banner
}

func snmpGet(t *testing.T, tw *fortinet.Twin, community string, oid string) gosnmp.SnmpPDU {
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

func TestFortinetProfiles_AllFamilies(t *testing.T) {
	names := fortinet.ProfileNames()
	if len(names) < 12 {
		t.Fatalf("expected at least 12 built-in Fortinet profiles, got %d (%v)", len(names), names)
	}

	cases := []struct {
		profile   string
		wantModel string
		wantOID   string
		wantSub   string
	}{
		{"fg-60f", "FortiGate-60F", ".1.3.6.1.4.1.12356.101.1.608", "Version: FortiGate-60F v7.4.3,build2573"},
		{"fg-100f", "FortiGate-100F", ".1.3.6.1.4.1.12356.101.1.1006", "Version: FortiGate-100F v7.4.4,build2662"},
		{"fg-vm64", "FortiGate-VM64", ".1.3.6.1.4.1.12356.101.1.10004", "Version: FortiGate-VM64 v7.4.3,build2573"},
		{"fmg-vm64", "FortiManager-VM64", ".1.3.6.1.4.1.12356.103.1.10001", "Platform Full Name              : FortiManager-VM64"},
		{"faz-vm64", "FortiAnalyzer-VM64", ".1.3.6.1.4.1.12356.104.1.10001", "Platform Full Name              : FortiAnalyzer-VM64"},
		{"fwb-vm64", "FortiWeb-VM", ".1.3.6.1.4.1.12356.107.1.10001", "International Version: FortiWeb-VM v7.4.2,build0575"},
		{"fsw-1048e", "FortiSwitch-1048E", ".1.3.6.1.4.1.12356.106.1.10481", "Version: FortiSwitch-1048E v7.4.2,build0827"},
	}

	for _, tc := range cases {
		t.Run(tc.profile, func(t *testing.T) {
			tw := newSeededTwin(t, "ft-"+tc.profile, "10.10.1.50", "ft-"+tc.profile+".net.simverse", map[string]any{
				"profile": tc.profile,
			})

			out, errOut, err := runSSHExec(t, tw, "admin", "simverse", "get system status")
			if err != nil || errOut != "" || !strings.Contains(out, tc.wantSub) {
				t.Fatalf("get system status failed: err=%v stderr=%q stdout=%q", err, errOut, out)
			}

			if got := pduString(snmpGet(t, tw, "public", ".1.3.6.1.2.1.1.2.0")); got != tc.wantOID {
				t.Errorf("sysObjectID = %q, want %q", got, tc.wantOID)
			}
			if got := pduString(snmpGet(t, tw, "public", ".1.3.6.1.2.1.1.1.0")); !strings.Contains(got, tc.wantModel) {
				t.Errorf("sysDescr = %q, want model %q", got, tc.wantModel)
			}
			if got := pduString(snmpGet(t, tw, "public", ".1.3.6.1.4.1.12356.100.1.1.1.0")); got == "" {
				t.Errorf("fnSysSerial should not be empty")
			}
		})
	}
}

func TestFortinetSSH_PipeGrepConfigMutationsAndExecErrors(t *testing.T) {
	tw := newSeededTwin(t, "fg-01", "10.10.1.51", "fg-01.net.simverse", map[string]any{
		"profile": "fg-100f",
		"version": "7.4.4",
	})

	// 1. Unknown CLI commands return authentic FortiOS CLI error output.
	out, _, _ := runSSHExec(t, tw, "admin", "simverse", "uname -a")
	if !strings.Contains(out, "Command fail. Return code -61") {
		t.Fatalf("expected FortiOS CLI error for uname -a, got out=%q", out)
	}

	// 1b. Post-login disclaimer accepts single key 'a' without Enter.
	discTwin := newSeededTwin(t, "fg-disc", "10.10.1.53", "fg-disc.net.simverse", map[string]any{
		"profile": "fg-200f",
		"ssh":     map[string]any{"login_disclaimer": "Authorized admins only."},
	})
	discOut, _ := runSSHPTY(t, discTwin, "admin", "simverse", "aget system status\rexit\r")
	if !strings.Contains(discOut, "(Press 'a' to accept):") || !strings.Contains(discOut, "Version: FortiGate-200F") {
		t.Fatalf("single-key disclaimer acceptance failed:\n%s", discOut)
	}

	// 2. Pipe filter `show system interface | grep ""` returns interface config cleanly.
	out, errOut, err := runSSHExec(t, tw, "admin", "simverse", `show system interface | grep ""`)
	if err != nil || errOut != "" || !strings.Contains(out, `edit "mgmt"`) || !strings.Contains(out, "set ip 10.10.1.51") {
		t.Fatalf("show system interface | grep failed: err=%v stderr=%q stdout=%q", err, errOut, out)
	}

	// 3. Stateful config edit over PTY persists firewall policy and hostname changes.
	script := strings.Join([]string{
		"config system global\r",
		"set hostname fg-prod-edge\r",
		"end\r",
		"config firewall policy\r",
		"edit 10\r",
		"set name Block-C2\r",
		"set action deny\r",
		"next\r",
		"end\r",
		"show firewall policy\r",
		"exit\r",
	}, "")
	ptyOut, banner := runSSHPTY(t, tw, "admin", "simverse", script)
	if banner != "SSH-2.0-SSH" {
		t.Errorf("expected SSH-2.0-SSH banner, got %q", banner)
	}
	if !strings.Contains(ptyOut, `set name "Block-C2"`) || !strings.Contains(ptyOut, "fg-prod-edge #") {
		t.Fatalf("expected persisted hostname and policy in PTY output:\n%s", ptyOut)
	}

	// 4. Interactive Tab completion and '?' help.
	compOut, _ := runSSHPTY(t, tw, "admin", "simverse", "get sys\tstat\t\rshow ?\rexit\r")
	if !strings.Contains(compOut, "Version: FortiGate-100F") || !strings.Contains(compOut, "full-configuration") {
		t.Fatalf("expected Tab completion and ? help output:\n%s", compOut)
	}
}

func TestFortinetHTTP_WebUIREST404AndTLS(t *testing.T) {
	tw := newSeededTwin(t, "fg-web", "10.10.1.52", "fg-web.net.simverse", map[string]any{
		"profile": "fg-200f",
		"version": "7.2.7",
		"build":   "1577",
		"tls":     map[string]any{"appliance_cert": true},
	})

	// GET / -> 302 /login
	rec := httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "https://10.10.1.52/", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatalf("GET / = %d loc=%q, want 302 /login", rec.Code, rec.Header().Get("Location"))
	}

	// GET /login -> 200 with Fortinet grid icon marker on FortiGate only
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "https://10.10.1.52/login", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `<f-icon class="ftnt-fortinet-grid`) {
		t.Fatalf("GET /login unexpected: status=%d body=%q", rec.Code, rec.Body.String())
	}

	// Non-FortiGate appliances (e.g., FortiManager) should not emit FortiGate's WebUI grid marker.
	fmg := newSeededTwin(t, "fmg-web", "10.10.1.54", "fmg-web.net.simverse", map[string]any{"profile": "fmg-vm64"})
	rec = httptest.NewRecorder()
	fmg.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "https://10.10.1.54/login", nil))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `ftnt-fortinet-grid`) || !strings.Contains(rec.Body.String(), "FortiManager-VM64") {
		t.Fatalf("FortiManager GET /login unexpected: status=%d body=%q", rec.Code, rec.Body.String())
	}

	// GET /robots.txt -> FortiOS 7.x JSON 404 metadata
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "https://10.10.1.52/robots.txt", nil))
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("GET /robots.txt = %d ct=%q, want 404 JSON", rec.Code, rec.Header().Get("Content-Type"))
	}
	var robots map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &robots); err != nil {
		t.Fatalf("decode robots.txt JSON: %v", err)
	}
	if robots["version"] != "v7.2.7" {
		t.Errorf("robots.txt version = %v, want v7.2.7", robots["version"])
	}

	// GET /remote/login -> SSL VPN portal
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "https://10.10.1.52/remote/login", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "SSL VPN Portal") {
		t.Fatalf("GET /remote/login unexpected: status=%d", rec.Code)
	}

	// GET /api/v2/monitor/system/status (unauth -> 401, Bearer -> 200)
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "https://10.10.1.52/api/v2/monitor/system/status", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated REST status = %d, want 401", rec.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "https://10.10.1.52/api/v2/monitor/system/status", nil)
	req.Header.Set("Authorization", "Bearer simverse-forti-api-token")
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "FortiGate-200F") {
		t.Fatalf("authenticated REST status = %d body=%q", rec.Code, rec.Body.String())
	}

	// Unknown path -> static 404 HTML with zero URL reflection
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "https://10.10.1.52/%3Cscript%3Ealert(1)%3C/script%3E", nil))
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "<script>") {
		t.Fatalf("unknown path = %d body=%q, want clean 404 without reflection", rec.Code, rec.Body.String())
	}

	// Appliance TLS cert -> O=Fortinet, OU=FortiGate
	tlsCfg := tw.DeviceTLSConfig(nil)
	cert, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "fg-web.net.simverse"})
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if len(leaf.Subject.Organization) != 1 || leaf.Subject.Organization[0] != "Fortinet" ||
		len(leaf.Subject.OrganizationalUnit) != 1 || leaf.Subject.OrganizationalUnit[0] != "FortiGate" {
		t.Fatalf("unexpected Fortinet cert subject: %v", leaf.Subject)
	}
}

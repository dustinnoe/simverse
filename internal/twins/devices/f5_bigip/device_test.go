package f5_bigip_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/sshserver"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/devices/f5_bigip"
	"github.com/gosnmp/gosnmp"
	"golang.org/x/crypto/ssh"
)

func newSeededTwin(t *testing.T, id, ip, host string, cfg map[string]any) *f5_bigip.Twin {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), id+".db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	twin := f5_bigip.New(id, netip.MustParseAddr(ip), host, st)
	if cfg != nil {
		if err := twin.Seed(ctx, cfg); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}
	return twin
}

func dialTwinSSH(t *testing.T, twin *f5_bigip.Twin, user, pass string) *ssh.Client {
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
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func runShellCommands(t *testing.T, twin *f5_bigip.Twin, user, pass string, commands []string, usePTY bool) (string, string) {
	t.Helper()
	client := dialTwinSSH(t, twin, user, pass)

	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer sess.Close()

	if usePTY {
		if err := sess.RequestPty("xterm", 40, 100, ssh.TerminalModes{}); err != nil {
			t.Fatalf("request pty: %v", err)
		}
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
	for _, cmd := range commands {
		_, _ = io.WriteString(stdin, cmd)
	}
	_ = stdin.Close()
	_ = sess.Wait()
	return string(client.ServerVersion()), out.String()
}

func snmpGet(t *testing.T, twin *f5_bigip.Twin, community, oid string) gosnmp.SnmpPDU {
	t.Helper()
	req := &gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: community,
		PDUType:   gosnmp.GetRequest,
		RequestID: 100,
		Variables: []gosnmp.SnmpPDU{{Name: oid, Type: gosnmp.Null}},
	}
	raw, err := req.MarshalMsg()
	if err != nil {
		t.Fatalf("marshal snmp req: %v", err)
	}
	respRaw, err := twin.HandleSNMP(context.Background(), raw)
	if err != nil {
		t.Fatalf("HandleSNMP: %v", err)
	}
	decoder := &gosnmp.GoSNMP{Version: gosnmp.Version2c, Community: community}
	pkt, err := decoder.SnmpDecodePacket(respRaw)
	if err != nil {
		t.Fatalf("decode snmp resp: %v", err)
	}
	return pkt.Variables[0]
}

func pduString(p gosnmp.SnmpPDU) string {
	switch v := p.Value.(type) {
	case string:
		return v
	case []byte:
		return string(v)
	default:
		return ""
	}
}

func TestF5Profiles_CatalogAndInference(t *testing.T) {
	names := f5_bigip.ProfileNames()
	if len(names) < 10 {
		t.Fatalf("expected at least 10 built-in F5 profiles, got %d: %v", len(names), names)
	}
	cases := []struct {
		profile, product, model string
		wantProfile             string
		wantProduct             string
	}{
		{"", "", "", "bigip-ve", f5_bigip.ProductBIGIP},
		{"bigip-i5800", "", "", "bigip-i5800", f5_bigip.ProductBIGIP},
		{"", "", "BIG-IP i7800", "bigip-i7800", f5_bigip.ProductBIGIP},
		{"", "", "VIPRION C2400", "bigip-viprion-c2400", f5_bigip.ProductBIGIP},
		{"", "BIG-IQ", "", "bigiq-ve", f5_bigip.ProductBIGIQ},
	}
	for _, tc := range cases {
		got := f5_bigip.InferProfile(tc.profile, tc.product, tc.model)
		if got.Name != tc.wantProfile || got.Product != tc.wantProduct {
			t.Errorf("InferProfile(%q,%q,%q) = (%q,%q), want (%q,%q)",
				tc.profile, tc.product, tc.model, got.Name, got.Product, tc.wantProfile, tc.wantProduct)
		}
	}
}

func TestF5SSH_TMSHAndBashModes(t *testing.T) {
	// 1. Default TMSH mode (BIG-IP i5800)
	twin := newSeededTwin(t, "lb01", "10.10.0.30", "lb01.net.simverse", map[string]any{
		"profile": "bigip-i5800",
		"version": "17.1.1.3",
		"hotfix":  "HF1",
	})
	serverVer, out := runShellCommands(t, twin, "admin", "simverse", []string{
		"show sys version\n",
		"list /sys provision\n",
		"show sys hardware\n",
		"modify ltm virtual vs-web-https disabled\n",
		"show ltm virtual\n",
		"bash -c \"rpm -qa\"\n",
		"bash\n",
		"cat /VERSION\n",
		"exit\n",
		"quit\n",
	}, false)

	if !strings.Contains(serverVer, "OpenSSH") {
		t.Errorf("unexpected server version: %q", serverVer)
	}
	for _, want := range []string{
		"admin@(lb01)(cfg-sync Standalone)(Active)(/Common)(tmos)# ",
		"Sys::Version",
		"Product     BIG-IP",
		"Version     17.1.1.3",
		"Hotfix List",
		"sys provision ltm {",
		"level nominal",
		"BIG-IP i5800",
		"State            : disabled",
		"bigip-tmos-17.1.1.3",
		"Product: BIG-IP",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected TMSH output to contain %q\nfull output:\n%s", want, out)
		}
	}

	// 2. Interactive Tab completion & '?' help
	_, ptyOut := runShellCommands(t, twin, "admin", "simverse", []string{
		"sh\t", "sys\t", "ver\t\r", "show ?\x03", "quit\r",
	}, true)
	for _, want := range []string{"show sys version", "Product     BIG-IP", "Local Traffic Manager statistics"} {
		if !strings.Contains(ptyOut, want) {
			t.Errorf("expected PTY output to contain %q\noutput:\n%q", want, ptyOut)
		}
	}

	// 3. Advanced Shell (bash) default mode
	bashTwin := newSeededTwin(t, "lb-bash", "10.10.0.31", "lb-bash.net.simverse", map[string]any{
		"profile": "bigip-ve",
		"ssh":     map[string]any{"default_shell": "bash"},
	})
	_, bashOut := runShellCommands(t, bashTwin, "admin", "simverse", []string{
		"cat /VERSION\n",
		"tmsh list /sys provision\n",
		"rpm -qa\n",
		"exit\n",
	}, false)
	for _, want := range []string{
		"[admin@lb-bash:Active:Standalone] ~ # ",
		"Product: BIG-IP",
		"Version: 17.1.1.3",
		"sys provision ltm {",
		"bigip-tmos-17.1.1.3",
	} {
		if !strings.Contains(bashOut, want) {
			t.Errorf("expected bash output to contain %q\noutput:\n%s", want, bashOut)
		}
	}
}

func TestF5HTTP_TMUIAndIConREST(t *testing.T) {
	twin := newSeededTwin(t, "lb02", "10.10.0.32", "lb02.net.simverse", map[string]any{
		"profile": "bigip-ve",
		"version": "17.1.1.3",
	})

	// 1. TMUI root redirect -> /tmui/login.jsp
	rec := httptest.NewRecorder()
	twin.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "https://10.10.0.32/", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/tmui/login.jsp" {
		t.Fatalf("root redirect = (%d, %q), want (302, /tmui/login.jsp)", rec.Code, rec.Header().Get("Location"))
	}

	// 2. TMUI login page
	rec = httptest.NewRecorder()
	twin.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "https://10.10.0.32/tmui/login.jsp", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<title>BIG-IP") || !strings.Contains(rec.Body.String(), "tmui/tmui/login/welcome.jsp") {
		t.Fatalf("unexpected /tmui/login.jsp response (%d): %s", rec.Code, rec.Body.String())
	}

	// 3. TMUI device general properties page
	rec = httptest.NewRecorder()
	twin.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "https://10.10.0.32/tmui/Control/jspmap/tmui/system/device/properties_general.jsp", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `title="BIG-IP 17.1.1.3 Build 0.0.5"`) {
		t.Fatalf("unexpected properties_general.jsp response (%d): %s", rec.Code, rec.Body.String())
	}

	// 4. iControl REST unauthenticated -> 401
	rec = httptest.NewRecorder()
	twin.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "https://10.10.0.32/mgmt/tm/sys/version", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth REST status = %d, want 401", rec.Code)
	}

	// 5. iControl REST token login -> X-F5-Auth-Token
	loginBody := bytes.NewBufferString(`{"username":"admin","password":"simverse","loginProviderName":"tmos"}`)
	rec = httptest.NewRecorder()
	twin.HandleHTTP(rec, httptest.NewRequest(http.MethodPost, "https://10.10.0.32/mgmt/shared/authn/login", loginBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("REST login status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var loginResp struct {
		Token struct {
			Token string `json:"token"`
		} `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &loginResp); err != nil || loginResp.Token.Token == "" {
		t.Fatalf("failed to decode auth token: %v body=%s", err, rec.Body.String())
	}

	// 6. GET /mgmt/tm/sys/version with X-F5-Auth-Token
	req := httptest.NewRequest(http.MethodGet, "https://10.10.0.32/mgmt/tm/sys/version", nil)
	req.Header.Set("X-F5-Auth-Token", loginResp.Token.Token)
	rec = httptest.NewRecorder()
	twin.HandleHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"17.1.1.3"`) || !strings.Contains(rec.Body.String(), `"BIG-IP"`) {
		t.Fatalf("unexpected /mgmt/tm/sys/version response (%d): %s", rec.Code, rec.Body.String())
	}

	// 7. Create & patch virtual server via Basic Auth
	createBody := bytes.NewBufferString(`{"name":"vs-api","destination":"/Common/10.10.100.20:8443","pool":"/Common/web-app-pool"}`)
	req = httptest.NewRequest(http.MethodPost, "https://10.10.0.32/mgmt/tm/ltm/virtual", createBody)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("admin:simverse")))
	rec = httptest.NewRecorder()
	twin.HandleHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"vs-api"`) {
		t.Fatalf("create virtual failed (%d): %s", rec.Code, rec.Body.String())
	}

	patchBody := bytes.NewBufferString(`{"disabled":true}`)
	req = httptest.NewRequest(http.MethodPatch, "https://10.10.0.32/mgmt/tm/ltm/virtual/~Common~vs-api", patchBody)
	req.Header.Set("X-F5-Auth-Token", loginResp.Token.Token)
	rec = httptest.NewRecorder()
	twin.HandleHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"disabled":true`) {
		t.Fatalf("patch virtual failed (%d): %s", rec.Code, rec.Body.String())
	}
}

func TestF5SNMP_EnterpriseMIBAndPortPolicyAndTLS(t *testing.T) {
	twin := newSeededTwin(t, "lb03", "10.10.0.33", "lb03.net.simverse", map[string]any{
		"profile": "bigip-i7800",
		"services": map[string]any{
			"http":  false,
			"https": true,
			"ssh":   true,
			"snmp":  true,
		},
		"tls": map[string]any{
			"appliance_cert": true,
		},
	})

	if twin.ServiceEnabled("http") {
		t.Fatalf("expected http disabled")
	}
	if !twin.ServiceEnabled("https") || !twin.ServiceEnabled("ssh") || !twin.ServiceEnabled("snmp") {
		t.Fatalf("expected https, ssh, snmp enabled")
	}

	// Verify MIB-II & F5-BIGIP-SYSTEM-MIB OIDs
	checks := map[string]string{
		".1.3.6.1.2.1.1.2.0":              ".1.3.6.1.4.1.3375.2.1.3.4.111",
		".1.3.6.1.4.1.3375.2.1.3.5.1.0":   "C120",
		".1.3.6.1.4.1.3375.2.1.3.5.2.0":   "BIG-IP i7800",
		".1.3.6.1.4.1.3375.2.1.4.1.0":     "BIG-IP",
		".1.3.6.1.4.1.3375.2.1.4.2.0":     "17.1.1.3",
		".1.3.6.1.4.1.3375.2.1.4.3.0":     "0.0.5",
		".1.3.6.1.4.1.3375.2.1.4.4.0":     "Point Release 3",
	}
	for oid, want := range checks {
		got := pduString(snmpGet(t, twin, "public", oid))
		if got != want {
			t.Errorf("SNMP GET %s = %q, want %q", oid, got, want)
		}
	}
	serial := pduString(snmpGet(t, twin, "public", ".1.3.6.1.4.1.3375.2.1.3.3.3.0"))
	if !strings.HasPrefix(serial, "f5-i7") {
		t.Errorf("unexpected chassis serial: %q", serial)
	}

	// Verify self-signed appliance TLS certificate
	tlsCfg := twin.DeviceTLSConfig(nil)
	cert, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "lb03.net.simverse"})
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if len(parsed.Subject.Organization) == 0 || parsed.Subject.Organization[0] != "F5 Networks, Inc." {
		t.Errorf("unexpected TLS org: %v", parsed.Subject.Organization)
	}
}

func runExecDetailed(t *testing.T, twin *f5_bigip.Twin, user, pass, cmd string) (stdout, stderr string, exitErr error) {
	t.Helper()
	client := dialTwinSSH(t, twin, user, pass)

	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer sess.Close()

	var outBuf, errBuf bytes.Buffer
	sess.Stdout = &outBuf
	sess.Stderr = &errBuf
	exitErr = sess.Run(cmd)
	return outBuf.String(), errBuf.String(), exitErr
}

func TestF5SSH_ExecProtocolFidelityTMSHAndBash(t *testing.T) {
	// 1. TMSH account must reject Linux commands on stderr with non-zero exit and empty stdout.
	tmshTwin := newSeededTwin(t, "lb-tmsh-exec", "10.10.1.42", "lb-tmsh-exec.net.simverse", map[string]any{
		"profile": "bigip-r5900",
	})

	out, errOut, err := runExecDetailed(t, tmshTwin, "admin", "simverse", "uname -a")
	if err == nil {
		t.Fatalf("expected non-zero exit for uname -a on TMSH account, got nil (stdout=%q stderr=%q)", out, errOut)
	}
	if strings.TrimSpace(out) != "" {
		t.Errorf("expected empty stdout for invalid TMSH exec command, got %q", out)
	}
	if !strings.Contains(errOut, "Syntax Error") {
		t.Errorf("expected Syntax Error on stderr, got %q", errOut)
	}

	findProbe := `timeout -s9 240s find '/home' '/root' -maxdepth 5 -path '*/.local/zed.app/libexec/zed-editor' 2>/dev/null; RET=$?`
	out, errOut, err = runExecDetailed(t, tmshTwin, "admin", "simverse", findProbe)
	if err == nil {
		t.Fatalf("expected non-zero exit for bash find probe on TMSH account")
	}
	if strings.TrimSpace(out) != "" {
		t.Errorf("expected empty stdout on TMSH for invalid find probe, got %q", out)
	}

	// Valid TMSH exec command still succeeds cleanly on stdout with exit 0.
	out, errOut, err = runExecDetailed(t, tmshTwin, "admin", "simverse", "show sys version")
	if err != nil || !strings.Contains(out, "Product     BIG-IP") || errOut != "" {
		t.Errorf("TMSH show sys version failed: err=%v stdout=%q stderr=%q", err, out, errOut)
	}

	// 2. Advanced Shell (bash) handles POSIX uname flags, redirections, find, and exit codes properly.
	bashTwin := newSeededTwin(t, "lb-bash-exec", "10.10.1.41", "lb-bash-exec.net.simverse", map[string]any{
		"profile": "bigip-i5800",
		"ssh":     map[string]any{"default_shell": "bash"},
	})

	out, errOut, err = runExecDetailed(t, bashTwin, "admin", "simverse", "uname -r")
	if err != nil || strings.TrimSpace(out) != "3.10.0-862.14.4.el7.ve.x86_64" || errOut != "" {
		t.Errorf("uname -r = (%q, %q, %v), want kernel release only", out, errOut, err)
	}

	out, errOut, err = runExecDetailed(t, bashTwin, "admin", "simverse", findProbe)
	if err != nil {
		t.Errorf("expected exit 0 for bash find probe, got %v (stdout=%q stderr=%q)", err, out, errOut)
	}
	if strings.TrimSpace(out) != "" || strings.TrimSpace(errOut) != "" {
		t.Errorf("expected empty stdout/stderr for bash find probe with no matches, got stdout=%q stderr=%q", out, errOut)
	}

	out, errOut, err = runExecDetailed(t, bashTwin, "admin", "simverse", "nonexistent_cmd")
	if err == nil || strings.TrimSpace(out) != "" || !strings.Contains(errOut, "command not found") {
		t.Errorf("expected exit 127 + stderr command not found, got err=%v stdout=%q stderr=%q", err, out, errOut)
	}

	// GNU file(1) reports missing files on stdout with standard "cannot open ... (No such file or directory)".
	out, errOut, err = runExecDetailed(t, bashTwin, "admin", "simverse", "file '/usr/bin/sqlite3'")
	if err != nil || !strings.Contains(out, "cannot open") || !strings.Contains(out, "No such file or directory") || errOut != "" {
		t.Errorf("file /usr/bin/sqlite3 = (%q, %q, %v), want missing-file stdout", out, errOut, err)
	}

	// Default POSIX env vars expand properly; unset vars expand to empty string (not literal "$TZ").
	out, errOut, err = runExecDetailed(t, bashTwin, "admin", "simverse", `echo "$PATH"`)
	if err != nil || !strings.Contains(out, "/usr/bin") || strings.Contains(out, "$PATH") || errOut != "" {
		t.Errorf(`echo "$PATH" = (%q, %q, %v), want expanded PATH`, out, errOut, err)
	}

	out, errOut, err = runExecDetailed(t, bashTwin, "admin", "simverse", `echo $TZ`)
	if err != nil || strings.TrimSpace(out) != "" || strings.Contains(out, "$TZ") || errOut != "" {
		t.Errorf(`echo $TZ = (%q, %q, %v), want empty stdout for unset var`, out, errOut, err)
	}

	// Pipelines and single-quoted awk expressions preserve $NF while expanding $SHELL.
	out, errOut, err = runExecDetailed(t, bashTwin, "admin", "simverse", `echo $SHELL | awk -F'/' '{print $NF}'`)
	if err != nil || strings.TrimSpace(out) != "bash" || errOut != "" {
		t.Errorf("SHELL awk pipeline = (%q, %q, %v), want 'bash'", out, errOut, err)
	}

	// Unknown HTTP paths must return 404 Not Found (not a 200 OK fallback).
	rec := httptest.NewRecorder()
	bashTwin.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "https://10.10.1.41/nonexistent-path-check", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("unknown HTTP path status = %d, want 404", rec.Code)
	}
}

package paloalto_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/sshserver"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/devices/paloalto"
	"github.com/gosnmp/gosnmp"
	"golang.org/x/crypto/ssh"
)

func newTestTwin(t *testing.T, id, ip, hostname string, seed map[string]any) *paloalto.Twin {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), id+".db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	tw := paloalto.New(id, netip.MustParseAddr(ip), hostname, st)
	if len(seed) > 0 {
		if err := tw.Seed(ctx, seed); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}
	return tw
}

func runSSHPTY(t *testing.T, tw *paloalto.Twin, user, pass, script string) (string, string) {
	t.Helper()
	out, banner, _ := runSSHPTYWithChallenges(t, tw, user, pass, script)
	return out, banner
}

func runSSHPTYWithChallenges(t *testing.T, tw *paloalto.Twin, user, pass, script string) (string, string, []string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	var promptsSeen []string
	client, err := sshserver.DialPipe(ctx, tw.HandleSSH, &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{
			ssh.Password(pass),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i, q := range questions {
					promptsSeen = append(promptsSeen, q)
					if strings.Contains(q, "Do you accept and acknowledge") {
						answers[i] = "yes"
					} else {
						answers[i] = pass
					}
				}
				return answers, nil
			}),
		},
		HostKeyCallback: func(_ string, _ net.Addr, _ ssh.PublicKey) error {
			return nil
		},
		Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh dial: %v", err)
	}
	defer client.Close()
	serverBanner := string(client.ServerVersion())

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
	return out.String(), serverBanner, promptsSeen
}

func snmpGet(t *testing.T, tw *paloalto.Twin, community string, oids ...string) *gosnmp.SnmpPacket {
	t.Helper()
	vars := make([]gosnmp.SnmpPDU, len(oids))
	for i, oid := range oids {
		vars[i] = gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Null}
	}
	reqBytes, err := (&gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: community,
		PDUType:   gosnmp.GetRequest,
		RequestID: 100,
		Variables: vars,
	}).MarshalMsg()
	if err != nil {
		t.Fatalf("marshal snmp req: %v", err)
	}
	respBytes, err := tw.HandleSNMP(context.Background(), reqBytes)
	if err != nil {
		t.Fatalf("HandleSNMP: %v", err)
	}
	if len(respBytes) == 0 {
		t.Fatalf("expected non-empty SNMP response")
	}
	helper := &gosnmp.GoSNMP{Version: gosnmp.Version2c}
	pkt, err := helper.SnmpDecodePacket(respBytes)
	if err != nil {
		t.Fatalf("decode snmp resp: %v", err)
	}
	return pkt
}

// TestNessus_WebUIDetectAndModelExtraction verifies plugin 71495 (palo_alto_webui_detect.nasl),
// http_version.nasl (www/panweb), and os_fingerprint_http.nasl.
func TestNessus_WebUIDetectAndModelExtraction(t *testing.T) {
	modelRe := regexp.MustCompile(`"cfg\.platform\.model":"(.*?)"`)

	// 1. Modern PAN-OS 11.1.2-h3: no Server: PanWeb header, title.js redirects to logout.php,
	//    "/" redirects to /php/login.php with backward-compat marker, change_password.php exposes model.
	modern := newTestTwin(t, "fw-mod", "10.10.0.1", "fw-mod.net.simverse", map[string]any{
		"profile": "pa-3420",
		"version": "11.1.2-h3",
	})

	rec := httptest.NewRecorder()
	modern.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/php/login.php" {
		t.Fatalf("GET / expected 302 -> /php/login.php, got %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	if srv := rec.Header().Get("Server"); srv != "" {
		t.Fatalf("PAN-OS 11.x should not send Server: PanWeb by default, got %q", srv)
	}

	rec = httptest.NewRecorder()
	modern.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/PAN_help/en/wwhelp/wwhimpl/common/private/title.js", nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/php/logout.php" {
		t.Fatalf("PAN-OS 11.x title.js expected 302 -> /php/logout.php, got %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	rec = httptest.NewRecorder()
	modern.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/php/login.php", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "__LOGIN_PAGE_FOR_PANORAMA_BACKWARD_COMPATIBILITY__") {
		t.Fatalf("GET /php/login.php missing Nessus 71495 marker: status=%d body=%q", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	modern.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/unauth/php/change_password.php", nil))
	m := modelRe.FindStringSubmatch(rec.Body.String())
	if len(m) != 2 || m[1] != "PA-3420" {
		t.Fatalf("change_password.php model extraction failed: match=%v body=%q", m, rec.Body.String())
	}

	// 2. Legacy PAN-OS 6.1.19: sends Server: PanWeb Server/ - and exposes <title>PAN_help</title>.
	legacy := newTestTwin(t, "fw-old", "10.10.0.2", "fw-old.net.simverse", map[string]any{
		"profile": "pa-820",
		"version": "6.1.19",
	})
	rec = httptest.NewRecorder()
	legacy.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/PAN_help/en/wwhelp/wwhimpl/common/private/title.js", nil))
	if rec.Header().Get("Server") != "PanWeb Server/ -" {
		t.Fatalf("legacy PAN-OS expected Server: PanWeb Server/ -, got %q", rec.Header().Get("Server"))
	}
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<title>PAN_help</title>") {
		t.Fatalf("legacy title.js missing <title>PAN_help</title>: status=%d body=%q", rec.Code, rec.Body.String())
	}
}

// TestNessus_WebUIDefaultCreds verifies plugin 71496 (palo_alto_webui_default_creds.nasl).
func TestNessus_WebUIDefaultCreds(t *testing.T) {
	postLogin := func(tw *paloalto.Twin, user, pass string) string {
		form := url.Values{
			"prot":   {"https:"},
			"user":   {user},
			"passwd": {pass},
			"ok":     {"Login"},
		}
		req := httptest.NewRequest(http.MethodPost, "/php/login.php", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		tw.HandleHTTP(rec, req)
		return rec.Body.String()
	}

	const warning = "Your device is still configured with the default admin account credentials."

	hardened := newTestTwin(t, "fw-hard", "10.10.0.3", "fw-hard.net.simverse", nil)
	if body := postLogin(hardened, "admin", "admin"); strings.Contains(body, warning) {
		t.Fatalf("hardened twin should not report default creds warning: %q", body)
	}

	vuln := newTestTwin(t, "fw-def", "10.10.0.4", "fw-def.net.simverse", map[string]any{
		"username": "admin",
		"password": "admin",
	})
	if body := postLogin(vuln, "admin", "admin"); !strings.Contains(body, warning) {
		t.Fatalf("default-cred twin missing Nessus 71496 warning: %q", body)
	}
}

// TestNessus_XMLAPIVersionDetection verifies plugin 72816 (palo_alto_version.nasl) HTTP path:
// /esp/restapi.esp -> /api/ fallback on PAN-OS 9+, keygen, and <show><system><info></info></system></show>.
func TestNessus_XMLAPIVersionDetection(t *testing.T) {
	type sysResp struct {
		Status string `xml:"status,attr"`
		System struct {
			Hostname   string `xml:"hostname"`
			Model      string `xml:"model"`
			Family     string `xml:"family"`
			SWVersion  string `xml:"sw-version"`
			Serial     string `xml:"serial"`
			Uptime     string `xml:"uptime"`
			SystemMode string `xml:"system-mode"`
		} `xml:"result>system"`
	}

	// Modern Panorama 10.2.3: /esp/restapi.esp returns 404, /api/ succeeds.
	pano := newTestTwin(t, "pano01", "10.10.0.5", "pano01.net.simverse", map[string]any{
		"profile": "panorama",
		"version": "10.2.3",
		"uptime":  "34 days, 19:14:32",
	})

	rec := httptest.NewRecorder()
	pano.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/esp/restapi.esp?type=keygen&user=admin&password=simverse", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("PAN-OS 10.x /esp/restapi.esp expected 404 to trigger /api/ fallback, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	pano.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/?type=keygen&user=admin&password=simverse", nil))
	keyRe := regexp.MustCompile(`<key>(.*)</key>`)
	km := keyRe.FindStringSubmatch(rec.Body.String())
	if len(km) != 2 || km[1] == "" {
		t.Fatalf("keygen failed: %q", rec.Body.String())
	}

	sysURL := "/api/?type=op&cmd=" + url.QueryEscape("<show><system><info></info></system></show>") + "&key=" + url.QueryEscape(km[1])
	rec = httptest.NewRecorder()
	pano.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, sysURL, nil))
	var parsed sysResp
	if err := xml.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal XML system info: %v\nbody=%s", err, rec.Body.String())
	}
	if parsed.System.Model != "Panorama" || parsed.System.SWVersion != "10.2.3" ||
		parsed.System.SystemMode != "panorama" || parsed.System.Uptime != "34 days, 19:14:32" || parsed.System.Serial == "" {
		t.Fatalf("unexpected Panorama XML system info: %+v", parsed.System)
	}

	// Legacy PAN-OS 8.1.3: /esp/restapi.esp succeeds directly.
	oldFW := newTestTwin(t, "fw81", "10.10.0.6", "fw81.net.simverse", map[string]any{
		"profile": "pa-820",
		"version": "8.1.3",
	})
	rec = httptest.NewRecorder()
	oldFW.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/esp/restapi.esp?type=keygen&user=admin&password=simverse", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<key>") {
		t.Fatalf("PAN-OS 8.1 /esp/restapi.esp keygen failed: status=%d body=%q", rec.Code, rec.Body.String())
	}
}

// TestNessus_SSHGetInfo2AndIPEnum verifies ssh_get_info2.inc, ssh_get_info2_panos.static,
// palo_alto_version.nasl (SSH path), and palo_alto_host_ip_enum.inc.
func TestNessus_SSHGetInfo2AndIPEnum(t *testing.T) {
	tw := newTestTwin(t, "fw-ssh", "10.10.0.7", "fw-ssh.net.simverse", map[string]any{
		"profile": "pa-3420",
		"version": "11.1.2-h2",
		"uptime":  "32 days, 0:18:47",
		"ssh": map[string]any{
			"login_disclaimer": "Authorized personnel only.",
		},
	})
	script := strings.Join([]string{
		"show system info\r",
		"show interface all\r",
		"show interface management\r",
		"show system info | match sw-version\r",
		"exit\r",
	}, "")
	out, banner, promptsSeen := runSSHPTYWithChallenges(t, tw, "admin", "simverse", script)

	if strings.Contains(banner, "SSH-2.0-Go") || !strings.HasPrefix(banner, "SSH-2.0-OpenSSH_") {
		t.Fatalf("expected realistic OpenSSH ServerVersion, got %q", banner)
	}
	sawDisclaimer := false
	for _, p := range promptsSeen {
		if p == "Do you accept and acknowledge the statement above ? (yes/no) : " {
			sawDisclaimer = true
		}
	}
	if !sawDisclaimer {
		t.Fatalf("missing PAN-OS RFC 4256 keyboard-interactive disclaimer prompt, saw prompts: %v", promptsSeen)
	}

	// Exact regexes from ssh_get_info2.inc, ssh_get_info2_panos.static, palo_alto_host_ip_enum.inc.
	panosModelRe := regexp.MustCompile(`model: ((PA|pa|VM|vm|M|m)-|Panorama)`)
	panosVerRe := regexp.MustCompile(`(?i)sw-version: ([0-9.]+(?:-[Hh][0-9]+)?)`)
	hostnameRe := regexp.MustCompile(`hostname: (.*)\r\n`)
	ifaceIPRe := regexp.MustCompile(`^(\D+\d+\/\d+)\s.+\s(\d+\.\d+\.\d+\.\d+)\/(\d+)(\s+)?$`)
	mgmtIPRe := regexp.MustCompile(`Ip address: ([\d.]+)`)

	if !panosModelRe.MatchString(out) {
		t.Fatalf("output did not match ssh_get_info2 panos_check model regex:\n%s", out)
	}
	if m := panosVerRe.FindStringSubmatch(out); len(m) != 2 || m[1] != "11.1.2-h2" {
		t.Fatalf("sw-version regex mismatch: %v", m)
	}
	if m := hostnameRe.FindStringSubmatch(out); len(m) != 2 || strings.TrimSpace(m[1]) != "fw-ssh" {
		t.Fatalf("hostname CRLF regex mismatch: %v", m)
	}
	if !strings.Contains(out, "uptime: 32 days, 0:18:47") {
		t.Fatalf("missing uptime in show system info:\n%s", out)
	}
	// Match palo_alto_host_ip_enum.inc line-by-line IPv4 extraction.
	foundIfaces := make(map[string]string)
	for _, rawLine := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		if m := ifaceIPRe.FindStringSubmatch(rawLine); len(m) >= 4 {
			foundIfaces[m[1]] = m[2] + "/" + m[3]
		}
	}
	if foundIfaces["ethernet1/1"] != "10.10.1.7/24" || foundIfaces["ethernet1/2"] != "198.51.100.7/24" {
		t.Fatalf("show interface all did not match palo_alto_host_ip_enum line regex: got=%v\nout=\n%s", foundIfaces, out)
	}
	if m := mgmtIPRe.FindStringSubmatch(out); len(m) != 2 || m[1] != "10.10.0.7" {
		t.Fatalf("show interface management did not match Ip address regex: match=%v", m)
	}
}

// TestNessus_VPNEnabledDetect verifies plugin 142491 (palo_alto_vpn_enabled_detect.nasl),
// palo_alto_cmd.inc, and palo_alto_parse.inc.
func TestNessus_VPNEnabledDetect(t *testing.T) {
	tw := newTestTwin(t, "fw-vpn", "10.10.0.8", "fw-vpn.net.simverse", map[string]any{
		"profile": "pa-3420",
		"vpn": map[string]any{
			"ipsec_tunnels": []map[string]any{
				{
					"name":             "Tunnel1",
					"ike_gateway":      "Tunnel1-Gateway",
					"tunnel_interface": "tunnel.1",
					"local_subnet":     "10.10.0.0/16",
					"remote_subnet":    "172.16.0.0/16",
				},
			},
			"ike_gateways": []map[string]any{
				{
					"name":      "Tunnel1-Gateway",
					"peer_ip":   "203.0.113.50",
					"interface": "ethernet1/2",
				},
			},
			"globalprotect_gateways": []map[string]any{
				{
					"name":               "GlobalProtectGW",
					"tunnel_mode":        true,
					"ip_pool":            "10.200.0.10-10.200.0.100",
					"split_tunnel_route": "10.10.0.0/16",
				},
			},
		},
	})
	script := strings.Join([]string{
		"set cli pager off\r",
		"set cli config-output-format set\r",
		"configure\r",
		"show network tunnel\r",
		"show network ike gateway\r",
		"show global-protect global-protect-gateway\r",
		"exit\r",
		"exit\r",
	}, "")
	out, _ := runSSHPTY(t, tw, "admin", "simverse", script)
	clean := strings.ReplaceAll(out, "\r", "")

	// Exact regexes from palo_alto_parse.inc.
	tunRe := regexp.MustCompile(`set network tunnel ipsec (.*?) auto-key ike-gateway`)
	gwRe := regexp.MustCompile(`set network tunnel ipsec Tunnel1 auto-key ike-gateway (.*?)\s*\n`)
	peerRe := regexp.MustCompile(`set network ike gateway Tunnel1-Gateway peer-address ip (.*?)\s*\n`)
	gpRe := regexp.MustCompile(`set global-protect global-protect-gateway (.*?) (remote-user|tunnel-mode|roles|client-auth)`)

	if m := tunRe.FindStringSubmatch(clean); len(m) != 2 || m[1] != "Tunnel1" {
		t.Fatalf("ipsec_tunnel_names regex failed: %v\nout:\n%s", m, clean)
	}
	if m := gwRe.FindStringSubmatch(clean); len(m) != 2 || m[1] != "Tunnel1-Gateway" {
		t.Fatalf("ipsec_tunnel_gateway_name regex failed: %v", m)
	}
	if m := peerRe.FindStringSubmatch(clean); len(m) != 2 || m[1] != "203.0.113.50" {
		t.Fatalf("gateway_peer_address regex failed: %v", m)
	}
	if m := gpRe.FindStringSubmatch(clean); len(m) < 2 || m[1] != "GlobalProtectGW" {
		t.Fatalf("global_protect_gateway_names regex failed: %v", m)
	}
}

// TestNessus_SNMPAndProfiles verifies os_fingerprint_snmp.nasl, PAN-PRODUCTS-MIB sysObjectID,
// PAN-COMMON-MIB panSys OIDs, and Panorama / PA-7000 / VM-Series CVE gates across profiles.
func TestNessus_SNMPAndProfiles(t *testing.T) {
	fwSysDescrRe := regexp.MustCompile(`^Palo Alto Networks ([^ ]+) series firewall`)
	pa7000Re := regexp.MustCompile(`PA-7[0-9][0-9][0-9]($|[^0-9])`)

	cases := []struct {
		profile       string
		version       string
		wantModel     string
		wantOID       string
		isPanorama    bool
		expectPA7000  bool
	}{
		{"pa-220", "10.2.9-h1", "PA-220", ".1.3.6.1.4.1.25461.2.3.38", false, false},
		{"pa-440", "11.1.2-h3", "PA-440", ".1.3.6.1.4.1.25461.2.3.54", false, false},
		{"pa-820", "9.0.5", "PA-820", ".1.3.6.1.4.1.25461.2.3.36", false, false},
		{"pa-3420", "11.1.2-h3", "PA-3420", ".1.3.6.1.4.1.25461.2.3.62", false, false},
		{"pa-7050", "9.0.6", "PA-7050", ".1.3.6.1.4.1.25461.2.3.31", false, true},
		{"pa-vm", "11.1.2-h3", "PA-VM", ".1.3.6.1.4.1.25461.2.3.29", false, false},
		{"vm-300", "9.0.0.xfr", "VM-300", ".1.3.6.1.4.1.25461.2.3.29", false, false},
		{"panorama", "10.2.3", "Panorama", ".1.3.6.1.4.1.25461.2.3.7", true, false},
		{"m-500", "10.1.8", "M-500", ".1.3.6.1.4.1.25461.2.3.35", true, false},
		{"m-700", "11.1.2-h3", "M-700", ".1.3.6.1.4.1.25461.2.3.59", true, false},
	}

	for _, tc := range cases {
		t.Run(tc.profile, func(t *testing.T) {
			tw := newTestTwin(t, "dev-"+tc.profile, "10.10.0.20", "dev-"+tc.profile+".net.simverse", map[string]any{
				"profile": tc.profile,
				"version": tc.version,
			})
			pkt := snmpGet(t, tw, "public",
				".1.3.6.1.2.1.1.1.0",             // sysDescr
				".1.3.6.1.2.1.1.2.0",             // sysObjectID
				".1.3.6.1.4.1.25461.2.1.2.1.1.0", // panSysSwVersion
				".1.3.6.1.4.1.25461.2.1.2.1.2.0", // panSysHwVersion
				".1.3.6.1.4.1.25461.2.1.2.1.3.0", // panSysSerialNumber
			)
			sysDescr := string(pkt.Variables[0].Value.([]byte))
			sysObjID := pkt.Variables[1].Value.(string)
			swVer := string(pkt.Variables[2].Value.([]byte))
			hwVer := string(pkt.Variables[3].Value.([]byte))
			serial := string(pkt.Variables[4].Value.([]byte))

			if tc.isPanorama {
				if !strings.Contains(sysDescr, "Palo Alto Networks Panorama") {
					t.Errorf("Panorama sysDescr %q does not match os_fingerprint_snmp.nasl", sysDescr)
				}
			} else {
				if !fwSysDescrRe.MatchString(sysDescr) {
					t.Errorf("Firewall sysDescr %q does not match os_fingerprint_snmp.nasl regex", sysDescr)
				}
			}
			if sysObjID != tc.wantOID {
				t.Errorf("sysObjectID = %q, want %q", sysObjID, tc.wantOID)
			}
			if swVer != tc.version {
				t.Errorf("panSysSwVersion = %q, want %q", swVer, tc.version)
			}
			if hwVer != tc.wantModel {
				t.Errorf("panSysHwVersion = %q, want %q", hwVer, tc.wantModel)
			}
			if serial == "" {
				t.Errorf("panSysSerialNumber should not be empty")
			}
			if tc.expectPA7000 && !pa7000Re.MatchString(hwVer) {
				t.Errorf("PA-7000 model %q did not match PAN-SA-2020-1992 regex", hwVer)
			}
		})
	}

	// Verify model-only seed (without explicit profile) auto-infers Panorama metadata.
	inferred := newTestTwin(t, "pano-auto", "10.10.0.25", "pano-auto.net.simverse", map[string]any{
		"model":   "Panorama",
		"version": "10.1.11",
	})
	pkt := snmpGet(t, inferred, "public", ".1.3.6.1.2.1.1.1.0", ".1.3.6.1.2.1.1.2.0")
	if got := string(pkt.Variables[0].Value.([]byte)); !strings.Contains(got, "Palo Alto Networks Panorama") {
		t.Fatalf("model-only Panorama seed failed to infer sysDescr: %q", got)
	}
	if got := pkt.Variables[1].Value.(string); got != ".1.3.6.1.4.1.25461.2.3.7" {
		t.Fatalf("model-only Panorama seed failed to infer sysObjectID: %q", got)
	}
}

// TestNessus_TLSApplianceCertAndPortPolicy verifies os_fingerprint_sslcert.nasl
// (O="Palo Alto Networks", OU="Support") and dynamic PortPolicyTwin toggles.
func TestNessus_TLSApplianceCertAndPortPolicy(t *testing.T) {
	ca, err := core.LoadOrCreateCA(t.TempDir(), "simverse")
	if err != nil {
		t.Fatalf("load CA: %v", err)
	}

	tw := newTestTwin(t, "fw-tls", "10.10.0.30", "fw-tls.net.simverse", nil)

	// Default uses Simverse CA certificate.
	tlsCfg := core.DeviceTLSConfig(tw, ca)
	cert, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "fw-tls.net.simverse"})
	if err != nil {
		t.Fatalf("GetCertificate default: %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse default leaf: %v", err)
	}
	if len(leaf.Subject.Organization) == 0 || leaf.Subject.Organization[0] != "Simverse Twin" {
		t.Fatalf("expected Simverse CA leaf cert by default, got subject=%v", leaf.Subject)
	}

	// Enable appliance_cert + toggle SNMP off via Seed, verify hook fired.
	hookCalled := false
	tw.SetServiceChangeHook(func() { hookCalled = true })
	if err := tw.Seed(context.Background(), map[string]any{
		"profile": "pa-3420",
		"tls":     map[string]any{"appliance_cert": true},
		"services": map[string]any{
			"snmp": false,
		},
	}); err != nil {
		t.Fatalf("seed appliance_cert: %v", err)
	}
	if !hookCalled {
		t.Fatalf("expected service change hook to fire on Seed")
	}
	if tw.ServiceEnabled("snmp") {
		t.Fatalf("expected SNMP to be disabled after services.snmp=false")
	}
	if !tw.ServiceEnabled("https") || !tw.ServiceEnabled("ssh") {
		t.Fatalf("expected HTTPS and SSH to remain enabled")
	}

	// Same tlsCfg dynamically serves Palo Alto self-signed appliance cert matching os_fingerprint_sslcert.nasl.
	cert, err = tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "fw-tls.net.simverse"})
	if err != nil {
		t.Fatalf("GetCertificate appliance: %v", err)
	}
	leaf, err = x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse appliance leaf: %v", err)
	}
	if len(leaf.Issuer.Organization) != 1 || leaf.Issuer.Organization[0] != "Palo Alto Networks" ||
		len(leaf.Issuer.OrganizationalUnit) != 1 || leaf.Issuer.OrganizationalUnit[0] != "Support" ||
		len(leaf.Subject.Organization) != 1 || leaf.Subject.Organization[0] != "Palo Alto Networks" ||
		len(leaf.Subject.OrganizationalUnit) != 1 || leaf.Subject.OrganizationalUnit[0] != "Support" {
		t.Fatalf("appliance cert does not match os_fingerprint_sslcert.nasl: issuer=%v subject=%v", leaf.Issuer, leaf.Subject)
	}
}

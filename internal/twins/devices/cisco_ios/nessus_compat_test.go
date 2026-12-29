package cisco_ios_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/sshserver"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/devices/cisco_ios"
	"github.com/gosnmp/gosnmp"
	"golang.org/x/crypto/ssh"
)

func newSeededTwin(t *testing.T, id, ip, host string, cfg map[string]any) *cisco_ios.Twin {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), id+".db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	twin := cisco_ios.New(id, netip.MustParseAddr(ip), host, st)
	if cfg != nil {
		if err := twin.Seed(ctx, cfg); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}
	return twin
}

type sshProbeResult struct {
	serverVersion  string
	userAuthBanner string
	shellOutput    string
}

func probeSSH(t *testing.T, twin *cisco_ios.Twin, user, pass string, commands []string, useNoneAuth bool) sshProbeResult {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var userAuthBanner string
	auth := []ssh.AuthMethod{ssh.Password(pass)}
	if useNoneAuth {
		auth = nil
	}
	client, err := sshserver.DialPipe(ctx, twin.HandleSSH, &ssh.ClientConfig{
		User:            user,
		Auth:            auth,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		BannerCallback: func(msg string) error {
			userAuthBanner += msg
			return nil
		},
		Timeout: 3 * time.Second,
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
		_, _ = io.WriteString(stdin, cmd+"\n")
	}
	_ = stdin.Close()
	_ = sess.Wait()

	return sshProbeResult{
		serverVersion:  string(client.ServerVersion()),
		userAuthBanner: userAuthBanner,
		shellOutput:    out.String(),
	}
}

func snmpGet(t *testing.T, twin *cisco_ios.Twin, community string, oid string) gosnmp.SnmpPDU {
	t.Helper()
	req := &gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: community,
		PDUType:   gosnmp.GetRequest,
		RequestID: 42,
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
	if len(pkt.Variables) != 1 {
		t.Fatalf("expected 1 varbind, got %d", len(pkt.Variables))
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

func TestCiscoProfiles_CatalogAndInference(t *testing.T) {
	names := cisco_ios.ProfileNames()
	if len(names) < 20 {
		t.Fatalf("expected at least 20 built-in Cisco profiles, got %d: %v", len(names), names)
	}
	cases := []struct {
		profile, family, model string
		wantFamily             string
	}{
		{"", "", "", cisco_ios.OSFamilyIOS},
		{"c9300-24p", "", "", cisco_ios.OSFamilyIOSXE},
		{"", "", "ISR4331/K9", cisco_ios.OSFamilyIOSXE},
		{"n9k-c93180yc-fx", "", "", cisco_ios.OSFamilyNXOS},
		{"", "asa", "", cisco_ios.OSFamilyASA},
		{"", "", "ASR-9006", cisco_ios.OSFamilyIOSXR},
		{"fpr2130", "", "", cisco_ios.OSFamilyFTD},
		{"vedge-2000", "", "", cisco_ios.OSFamilyViptela},
		{"ise-3655", "", "", cisco_ios.OSFamilyISE},
		{"wsa-s390v", "", "", cisco_ios.OSFamilyAsyncOS},
		{"air-ct5520", "", "", cisco_ios.OSFamilyWLC},
	}
	for _, tc := range cases {
		got := cisco_ios.InferProfile(tc.profile, tc.family, tc.model)
		if got.OSFamily != tc.wantFamily {
			t.Errorf("InferProfile(%q,%q,%q) family = %q, want %q", tc.profile, tc.family, tc.model, got.OSFamily, tc.wantFamily)
		}
	}
}

func TestCiscoFamilies_NessusSSHDetectionRegexes(t *testing.T) {
	tests := []struct {
		name              string
		profile           string
		version           string
		commands          []string
		useNoneAuth       bool
		wantServerVerSub  string
		wantUserBannerSub string
		wantRegexes       []string
		forbidRegexes     []string
	}{
		{
			name:             "Classic IOS (WS-C3850-24P)",
			profile:          "ws-c3850-24p",
			commands:         []string{"terminal length 0", "show version", "show running-config", "show privilege", "exit"},
			wantServerVerSub: "-Cisco-1.25",
			wantRegexes: []string{
				`Cisco IOS Software, WS-C3850-24P Software \(CAT3K_CAA-UNIVERSALK9-M\), Version 15\.2\(7\)E8`,
				`cisco WS-C3850-24P \(MIPS\) processor`,
				`Current privilege level is 15`,
				`ip address 10\.10\.0\.20`,
			},
			forbidRegexes: []string{`IOS[ -]X[ER] Software`},
		},
		{
			name:             "IOS XE (C9300-24P)",
			profile:          "c9300-24p",
			commands:         []string{"terminal length 0", "show version", "show inventory", "show software authenticity running", "show running-config", "exit"},
			wantServerVerSub: "-Cisco-1.25",
			wantRegexes: []string{
				`Cisco IOS XE Software, Version 17\.9\.4a`,
				`Cisco IOS Software \[Cupertino\].*, Version 17\.9\.4a`,
				`cisco C9300-24P \(X86\) processor`,
				`Router operating mode: Autonomous`,
				`PACKAGE cat9k_iosxe`,
			},
		},
		{
			name:              "NX-OS (N9K-C93180YC-FX)",
			profile:           "n9k-c93180yc-fx",
			commands:          []string{"terminal length 0", "show ver", "show inventory", "show interface", "show install active", "exit"},
			wantServerVerSub:  "OpenSSH",
			wantUserBannerSub: "Nexus 9000 Switch",
			wantRegexes: []string{
				`Cisco Nexus Operating System \(NX-OS\) Software`,
				`NXOS:\s+version\s+10\.3\(4a\)`,
				`cisco Nexus9000 C93180YC-FX Chassis`,
				`(?s)NAME: "Chassis".*SN: FDO`,
				`address is 0050\.`,
			},
			forbidRegexes: []string{`-Cisco-`},
		},
		{
			name:             "ASA (ASA5525)",
			profile:          "asa5525",
			commands:         []string{"terminal pager 0", "show version", "show inventory", "show curpriv", "show running-config", "exit"},
			wantServerVerSub: "-Cisco-1.25",
			wantRegexes: []string{
				`Adaptive Security Appliance Software Version 9\.18\(4\)22 `,
				`Hardware:\s*ASA 5525,`,
				`Name: "Chassis", DESCR: "ASA 5525-X`,
				`System image file is "disk0:/asa9-18-4-22-lfbff-k8\.SPA"`,
				`Current privilege level : 15`,
			},
		},
		{
			name:             "IOS XR (ASR-9006)",
			profile:          "asr9006",
			commands:         []string{"terminal length 0", "show version | utility head -n 20", "show version brief", "show inventory", "show platform", "show install active", "exit"},
			wantServerVerSub: "-Cisco-2.0",
			wantRegexes: []string{
				`Cisco IOS XR Software, Version 7\.9\.2`,
				`cisco ASR-9006 \([^)]+\) processor`,
				`NAME: "Rack 0"`,
				`0/RP0/CPU0\s+ASR-9006-RP-SE`,
			},
		},
		{
			name:             "Firepower FTD (FPR-2130)",
			profile:          "fpr2130",
			commands:         []string{"show version", "expert", "uname -a", "exit", "exit"},
			wantServerVerSub: "OpenSSH",
			wantRegexes: []string{
				`Cisco Fire Linux OS`,
				`Model\s*:\s*Cisco Firepower 2130 Threat Defense \(77\) Version 7\.4\.1 \(Build 172\)`,
				`UUID\s*:`,
				`VDB version\s*:`,
			},
		},
		{
			name:              "Viptela SD-WAN (vEdge-2000)",
			profile:           "vedge-2000",
			commands:          []string{"paginate false;show system status", "exit"},
			wantServerVerSub:  "OpenSSH",
			wantUserBannerSub: "viptela 20.9.4",
			wantRegexes: []string{
				`Welcome to Viptela CLI`,
				`Viptela \(tm\) vedge Operating System Software`,
				`Version: 20\.9\.4`,
				`Build: 511`,
				`Model name:\s+vedge-2000`,
			},
		},
		{
			name:             "Cisco ISE (SNS-3655)",
			profile:          "ise-3655",
			commands:         []string{"show version", "exit"},
			wantServerVerSub: "OpenSSH",
			wantRegexes: []string{
				`(?s)Cisco Identity Services Engine\r?\n-+\r?\nVersion\s*:\s*3\.2\.0\.542`,
				`(?s)Cisco Identity Services Engine Patch\r?\n-+\r?\nVersion\s*:\s*4`,
			},
		},
		{
			name:             "AsyncOS ESA (C390V)",
			profile:          "esa-c390v",
			commands:         []string{"version", "exit"},
			wantServerVerSub: "OpenSSH",
			wantRegexes: []string{
				`AsyncOS`,
				`Product: Cisco Email Security Virtual Appliance`,
				`Model: C390V`,
				`Version: 15\.0\.0-104`,
			},
		},
		{
			name:             "AsyncOS WSA (S390V)",
			profile:          "wsa-s390v",
			commands:         []string{"version", "exit"},
			wantServerVerSub: "OpenSSH",
			wantRegexes: []string{
				`Product: Cisco Web Security Virtual Appliance`,
				`Model: S390V`,
				`Version: 15\.0\.1-035`,
			},
		},
		{
			name:             "AsyncOS SMA (M390V)",
			profile:          "sma-m390v",
			commands:         []string{"version", "exit"},
			wantServerVerSub: "OpenSSH",
			wantRegexes: []string{
				`Product: Cisco Content Security Virtual Management Appliance`,
				`Model: M390V`,
				`Version: 15\.0\.0-211`,
			},
		},
		{
			name:             "Cisco WLC (AIR-CT5520)",
			profile:          "air-ct5520",
			commands:         []string{"show run-config", "config paging disable", "show sysinfo", "show inventory", "logout"},
			useNoneAuth:      true,
			wantServerVerSub: "-CISCO_WLC",
			wantRegexes: []string{
				`\(Cisco Controller\) >`,
				`Product Name\.+ Cisco Controller`,
				`Product Version\.+ 8\.10\.190\.0`,
				`Machine Model\.+ AIR-CT5520-K9`,
				`PID: AIR-CT5520-K9,`,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := map[string]any{"profile": tc.profile}
			if tc.version != "" {
				cfg["version"] = tc.version
			}
			twin := newSeededTwin(t, "dev-"+tc.profile, "10.10.0.20", tc.profile+".net.simverse", cfg)
			res := probeSSH(t, twin, "admin", "simverse", tc.commands, tc.useNoneAuth)

			if !strings.Contains(res.serverVersion, tc.wantServerVerSub) {
				t.Errorf("serverVersion = %q, want substring %q", res.serverVersion, tc.wantServerVerSub)
			}
			if tc.wantUserBannerSub != "" && !strings.Contains(res.userAuthBanner, tc.wantUserBannerSub) {
				t.Errorf("userAuthBanner = %q, want substring %q", res.userAuthBanner, tc.wantUserBannerSub)
			}
			for _, pat := range tc.wantRegexes {
				re := regexp.MustCompile(pat)
				if !re.MatchString(res.shellOutput) {
					t.Errorf("shell output did not match %q\noutput:\n%s", pat, res.shellOutput)
				}
			}
			for _, pat := range tc.forbidRegexes {
				re := regexp.MustCompile(pat)
				if re.MatchString(res.shellOutput) || re.MatchString(res.serverVersion) {
					t.Errorf("forbidden regex %q matched serverVersion=%q or output", pat, res.serverVersion)
				}
			}
		})
	}
}

func TestCiscoSNMP_MIBAndWLCEntityMIB(t *testing.T) {
	cases := []struct {
		profile         string
		wantSysDescrPat string
		wantSysObjID    string
		wantEntityVer   string
		wantEntityModel string
	}{
		{"ws-c3850-24p", `^Cisco IOS Software, WS-C3850-24P`, ".1.3.6.1.4.1.9.1.1745", "15.2(7)E8", "WS-C3850-24P"},
		{"c9300-24p", `Cisco IOS-XE Software, Version 17\.9\.4a`, ".1.3.6.1.4.1.9.1.2494", "17.9.4a", "C9300-24P"},
		{"n9k-c93180yc-fx", `Cisco NX-OS\(tm\).*Version 10\.3\(4a\)`, ".1.3.6.1.4.1.9.12.3.1.3.1812", "10.3(4a)", "N9K-C93180YC-FX"},
		{"asa5525", `^Cisco Adaptive Security Appliance Version 9\.18\(4\)22$`, ".1.3.6.1.4.1.9.1.1408", "9.18(4)22", "ASA5525"},
		{"asr9006", `Cisco IOS XR Software.*Version 7\.9\.2`, ".1.3.6.1.4.1.9.1.1018", "7.9.2", "ASR-9006"},
		{"ise-3655", `^Cisco Identity Services Engine 3\.2\.0\.542$`, ".1.3.6.1.4.1.9.1.1753", "3.2.0.542", "SNS-3655-K9"},
		{"air-ct5520", `^Cisco Controller$`, ".1.3.6.1.4.1.9.1.2170", "8.10.190.0", "AIR-CT5520-K9"},
	}

	for _, tc := range cases {
		t.Run(tc.profile, func(t *testing.T) {
			twin := newSeededTwin(t, "snmp-"+tc.profile, "10.10.0.30", tc.profile+".net.simverse", map[string]any{"profile": tc.profile})
			sysDescr := pduString(snmpGet(t, twin, "public", ".1.3.6.1.2.1.1.1.0"))
			if !regexp.MustCompile(tc.wantSysDescrPat).MatchString(sysDescr) {
				t.Errorf("sysDescr = %q, want match %q", sysDescr, tc.wantSysDescrPat)
			}
			sysObjID := pduString(snmpGet(t, twin, "public", ".1.3.6.1.2.1.1.2.0"))
			if sysObjID != tc.wantSysObjID {
				t.Errorf("sysObjectID = %q, want %q", sysObjID, tc.wantSysObjID)
			}
			sysServices := snmpGet(t, twin, "public", ".1.3.6.1.2.1.1.7.0")
			if sysServices.Type != gosnmp.Integer {
				t.Errorf("sysServices type = %v, want Integer", sysServices.Type)
			}
			entVer := pduString(snmpGet(t, twin, "public", ".1.3.6.1.2.1.47.1.1.1.1.10.1"))
			if entVer != tc.wantEntityVer {
				t.Errorf("entPhysicalSoftwareRev = %q, want %q", entVer, tc.wantEntityVer)
			}
			entModel := pduString(snmpGet(t, twin, "public", ".1.3.6.1.2.1.47.1.1.1.1.13.1"))
			if entModel != tc.wantEntityModel {
				t.Errorf("entPhysicalModelName = %q, want %q", entModel, tc.wantEntityModel)
			}
		})
	}
}

func TestCiscoWebUI_ASASSLVPNAndISE(t *testing.T) {
	// ASA SSL VPN login page (cisco_asa_ssl_vpn_detect.nasl)
	asa := newSeededTwin(t, "asa01", "10.10.0.22", "asa01.net.simverse", map[string]any{"profile": "asa5525"})
	req := httptest.NewRequest(http.MethodGet, "https://10.10.0.22/+CSCOE+/logon.html", nil)
	rec := httptest.NewRecorder()
	asa.HandleHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ASA logon status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `action="/+webvpn+/index.html"`) || !strings.Contains(body, `document.cookie="webvpnlogin=`) {
		t.Errorf("ASA logon page missing Nessus markers:\n%s", body)
	}

	// ISE WebUI login page & MnT Version API (cisco_ise_webui_detect.nasl)
	ise := newSeededTwin(t, "ise01", "10.10.0.26", "ise01.net.simverse", map[string]any{"profile": "ise-3655"})
	req = httptest.NewRequest(http.MethodGet, "https://10.10.0.26/admin/login.jsp", nil)
	rec = httptest.NewRecorder()
	ise.HandleHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ISE login status = %d, want 200", rec.Code)
	}
	body = rec.Body.String()
	for _, marker := range []string{"Identity Services Engine", "loginButtonLabel=", "passwordLabel=", "userNameLabel=", "ciscoLogoImageAlt="} {
		if !strings.Contains(body, marker) {
			t.Errorf("ISE login page missing marker %q", marker)
		}
	}

	// Unauthenticated /ise/mnt/api/Version -> 401
	req = httptest.NewRequest(http.MethodGet, "https://10.10.0.26/ise/mnt/api/Version", nil)
	rec = httptest.NewRecorder()
	ise.HandleHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("ISE unauth MnT API status = %d, want 401", rec.Code)
	}

	// Authenticated /ise/mnt/api/Version -> 200 XML
	req = httptest.NewRequest(http.MethodGet, "https://10.10.0.26/ise/mnt/api/Version", nil)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("admin:simverse")))
	rec = httptest.NewRecorder()
	ise.HandleHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ISE auth MnT API status = %d, want 200", rec.Code)
	}
	if !strings.HasPrefix(rec.Body.String(), "<?xml") || !strings.Contains(rec.Body.String(), "<version>3.2.0.542</version>") {
		t.Errorf("unexpected ISE MnT API XML: %s", rec.Body.String())
	}
}

func TestCiscoPortPolicyAndApplianceTLSCert(t *testing.T) {
	twin := newSeededTwin(t, "nx01", "10.10.0.21", "nx01.net.simverse", map[string]any{
		"profile": "n9k-c93180yc-fx",
		"services": map[string]any{
			"http":  false,
			"https": true,
			"ssh":   true,
			"snmp":  false,
		},
		"tls": map[string]any{
			"appliance_cert": true,
		},
	})
	if twin.ServiceEnabled("http") || twin.ServiceEnabled("snmp") {
		t.Fatalf("expected http and snmp disabled")
	}
	if !twin.ServiceEnabled("https") || !twin.ServiceEnabled("ssh") {
		t.Fatalf("expected https and ssh enabled")
	}

	tlsCfg := twin.DeviceTLSConfig(nil)
	cert, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "nx01.net.simverse"})
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if parsed.Subject.CommonName != "nxos" || len(parsed.Subject.Organization) == 0 || parsed.Subject.Organization[0] != "Cisco Systems Inc." || len(parsed.Subject.OrganizationalUnit) == 0 || parsed.Subject.OrganizationalUnit[0] != "nsstg" {
		t.Errorf("unexpected NX-OS cert subject: CN=%q O=%v OU=%v", parsed.Subject.CommonName, parsed.Subject.Organization, parsed.Subject.OrganizationalUnit)
	}
}

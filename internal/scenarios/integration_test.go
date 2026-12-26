package scenarios_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/scenarios"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/devices/cisco_ios"
	"github.com/dustinnoe/simverse/internal/twins/devices/paloalto"
	"github.com/dustinnoe/simverse/internal/twins/saas/github"
	"github.com/dustinnoe/simverse/internal/twins/saas/jira"
	"github.com/dustinnoe/simverse/internal/twins/saas/slack"
	"github.com/gosnmp/gosnmp"
	"golang.org/x/crypto/ssh"
)

func TestFullEndToEndIncidentResponseScenario(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "e2e.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	ca, err := core.LoadOrCreateCA(t.TempDir(), "simverse")
	if err != nil {
		t.Fatalf("load CA: %v", err)
	}

	reg := core.NewRegistry("simverse")
	faults := core.NewFaultEngine()

	_ = reg.RegisterSaaS(github.New("simverse", st))
	_ = reg.RegisterSaaS(jira.New("simverse", st))
	_ = reg.RegisterSaaS(slack.New("simverse", st))

	fw := paloalto.New("fw01", netip.MustParseAddr("10.10.0.1"), "fw01.net.simverse", st)
	sw := cisco_ios.New("sw01", netip.MustParseAddr("10.10.0.2"), "sw01.net.simverse", st)
	_ = reg.RegisterDevice(fw)
	_ = reg.RegisterDevice(sw)

	loader := scenarios.NewLoader(reg, st, faults)
	admin := core.NewAdminHandler(reg, st, faults, ca, loader, nil)
	router := core.NewRouter(reg, faults, st, admin, nil)

	httpSrv := httptest.NewServer(router)
	defer httpSrv.Close()

	// Seed examples/scenarios/incident-response.yaml through POST /_admin/seed
	scenarioPath := filepath.Join("..", "..", "examples", "scenarios", "incident-response.yaml")
	rawScenario, err := os.ReadFile(scenarioPath)
	if err != nil {
		t.Fatalf("read incident-response.yaml: %v", err)
	}
	resp := doHostReq(t, httpSrv.URL, "admin.simverse", http.MethodPost, "/_admin/seed", rawScenario)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("seed failed: status=%d body=%s", resp.StatusCode, readBody(t, resp))
	}

	// Save snapshot before containment mutations
	snapResp := doHostReq(t, httpSrv.URL, "admin.simverse", http.MethodPost, "/_admin/snapshot", []byte(`{"name":"pre-containment"}`))
	if snapResp.StatusCode != http.StatusOK {
		t.Fatalf("snapshot failed: %d", snapResp.StatusCode)
	}

	// 1. GitHub: register webhook, create issue, revoke leaked PAT
	var webhookHits atomic.Int32
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	whBody := fmt.Sprintf(`{"url":%q,"events":["issues"]}`, whSrv.URL)
	if r := doHostReq(t, httpSrv.URL, "github.simverse", http.MethodPost, "/repos/acme/payments-api/hooks", []byte(whBody)); r.StatusCode != http.StatusCreated {
		t.Fatalf("create webhook failed: %d", r.StatusCode)
	}
	if r := doHostReq(t, httpSrv.URL, "github.simverse", http.MethodPost, "/repos/acme/payments-api/issues", []byte(`{"title":"Automated containment started"}`)); r.StatusCode != http.StatusCreated {
		t.Fatalf("create github issue failed: %d", r.StatusCode)
	}
	if r := doHostReq(t, httpSrv.URL, "github.simverse", http.MethodPost, "/applications/tokens/revoke", []byte(`{"id":"tok-leaked-42"}`)); r.StatusCode != http.StatusOK {
		t.Fatalf("revoke github token failed: %d %s", r.StatusCode, readBody(t, r))
	}
	// Verify token shows revoked=true
	tokResp := doHostReq(t, httpSrv.URL, "github.simverse", http.MethodGet, "/user/tokens/tok-leaked-42", nil)
	var tok struct {
		Revoked bool `json:"revoked"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tok)
	tokResp.Body.Close()
	if !tok.Revoked {
		t.Fatalf("expected tok-leaked-42 to be revoked")
	}
	// Wait briefly for async webhook delivery
	deadline := time.Now().Add(2 * time.Second)
	for webhookHits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if webhookHits.Load() == 0 {
		t.Fatalf("expected GitHub webhook to fire on issue creation")
	}

	// 2. Jira: transition SEC-404 -> Done and verify via JQL search
	if r := doHostReq(t, httpSrv.URL, "jira.simverse", http.MethodPost, "/rest/api/3/issue/SEC-404/transitions", []byte(`{"transition":{"name":"Done"}}`)); r.StatusCode != http.StatusNoContent {
		t.Fatalf("jira transition failed: %d", r.StatusCode)
	}
	jql := url.QueryEscape(`project = SEC AND status = "Done" AND priority = Critical`)
	searchResp := doHostReq(t, httpSrv.URL, "jira.simverse", http.MethodGet, "/rest/api/3/search?jql="+jql, nil)
	var searchOut struct {
		Total int `json:"total"`
	}
	_ = json.NewDecoder(searchResp.Body).Decode(&searchOut)
	searchResp.Body.Close()
	if searchOut.Total != 1 {
		t.Fatalf("expected 1 JQL match for Done Critical SEC issue, got %d", searchOut.Total)
	}

	// 3. Slack: post containment message to #secops & revoke compromised user session
	postResp := doHostReq(t, httpSrv.URL, "slack.simverse", http.MethodPost, "/api/chat.postMessage", []byte(`{"channel":"secops","text":"Contained leaked PAT and blocked 198.51.100.44"}`))
	var postOut struct {
		OK bool `json:"ok"`
	}
	_ = json.NewDecoder(postResp.Body).Decode(&postOut)
	postResp.Body.Close()
	if !postOut.OK {
		t.Fatalf("slack chat.postMessage failed")
	}
	if r := doHostReq(t, httpSrv.URL, "slack.simverse", http.MethodPost, "/api/admin.users.revoke", []byte(`{"user_id":"U00000099"}`)); r.StatusCode != http.StatusOK {
		t.Fatalf("slack user revoke failed: %d", r.StatusCode)
	}

	// 4. Palo Alto Firewall: push deny rule via XML API + commit, then verify via real SSH client!
	nr := core.NewNetRouter(core.NetRouterConfig{
		CIDR:           netip.MustParsePrefix("10.10.0.0/16"),
		EnableNetRoute: false,
		BasePort:       0, // auto-assign free ports
	}, reg, faults, st, ca, nil)
	if err := nr.Start(ctx); err != nil {
		t.Fatalf("start netrouter: %v", err)
	}
	defer nr.Shutdown()

	element := `<entry name="block-c2-198"><from><member>trust</member></from><to><member>untrust</member></to><source><member>any</member></source><destination><member>198.51.100.44</member></destination><action>deny</action></entry>`
	setURL := "/api/?type=config&action=set&key=SIMVERSE_PANOS_API_KEY&element=" + url.QueryEscape(element)
	if r := doHostReq(t, httpSrv.URL, "fw01.net.simverse", http.MethodPost, setURL, nil); r.StatusCode != http.StatusOK {
		t.Fatalf("paloalto XML config set failed: %d %s", r.StatusCode, readBody(t, r))
	}
	commitURL := "/api/?type=commit&key=SIMVERSE_PANOS_API_KEY"
	if r := doHostReq(t, httpSrv.URL, "fw01.net.simverse", http.MethodPost, commitURL, nil); r.StatusCode != http.StatusOK {
		t.Fatalf("paloalto XML commit failed: %d", r.StatusCode)
	}

	// Retrieve fallback SSH & SNMP ports from /_admin/twins
	twinsResp := doHostReq(t, httpSrv.URL, "admin.simverse", http.MethodGet, "/_admin/twins", nil)
	var twinsOut struct {
		Devices []core.DeviceSummary `json:"devices"`
	}
	_ = json.NewDecoder(twinsResp.Body).Decode(&twinsOut)
	twinsResp.Body.Close()

	var fwSSH, swSSH, swSNMP string
	for _, d := range twinsOut.Devices {
		if d.ID == "fw01" {
			fwSSH = d.FallbackPorts["ssh"]
		}
		if d.ID == "sw01" {
			swSSH = d.FallbackPorts["ssh"]
			swSNMP = d.FallbackPorts["snmp"]
		}
	}
	if fwSSH == "" || swSSH == "" || swSNMP == "" {
		t.Fatalf("missing fallback device ports: fwSSH=%q swSSH=%q swSNMP=%q", fwSSH, swSSH, swSNMP)
	}

	// Real SSH exec against Palo Alto verifies XML-committed rule!
	sshOut := runSSHExec(t, fwSSH, "admin", "simverse", "show running security-policy")
	if !strings.Contains(sshOut, `"block-c2-198"`) || !strings.Contains(sshOut, "198.51.100.44") {
		t.Fatalf("expected block-c2-198 in Palo Alto SSH output, got:\n%s", sshOut)
	}

	// 5. Cisco IOS: shut down Gi1/0/2 via SSH, verify live change via real gosnmp client!
	_ = runSSHExec(t, swSSH, "admin", "simverse", "configure terminal; interface GigabitEthernet1/0/2; shutdown; end")

	snmpHost, snmpPortStr, _ := net.SplitHostPort(swSNMP)
	var snmpPort uint16
	_, _ = fmt.Sscanf(snmpPortStr, "%d", &snmpPort)
	g := &gosnmp.GoSNMP{
		Target:    snmpHost,
		Port:      snmpPort,
		Community: "public",
		Version:   gosnmp.Version2c,
		Timeout:   2 * time.Second,
		Retries:   1,
	}
	if err := g.Connect(); err != nil {
		t.Fatalf("snmp connect: %v", err)
	}
	defer g.Conn.Close()
	snmpRes, err := g.Get([]string{".1.3.6.1.2.1.1.5.0", ".1.3.6.1.2.1.2.2.1.7.2"})
	if err != nil {
		t.Fatalf("snmp get: %v", err)
	}
	if len(snmpRes.Variables) != 2 {
		t.Fatalf("expected 2 SNMP variables, got %d", len(snmpRes.Variables))
	}
	if got := gosnmp.ToBigInt(snmpRes.Variables[1].Value).Int64(); got != 2 {
		t.Fatalf("expected Gi1/0/2 ifAdminStatus=2 (down) after SSH shutdown, got %d", got)
	}

	// 6. Verify /_admin/audit recorded traffic across twins
	auditResp := doHostReq(t, httpSrv.URL, "admin.simverse", http.MethodGet, "/_admin/audit?limit=50", nil)
	var auditOut struct {
		Count int `json:"count"`
	}
	_ = json.NewDecoder(auditResp.Body).Decode(&auditOut)
	auditResp.Body.Close()
	if auditOut.Count < 8 {
		t.Fatalf("expected at least 8 audit entries across twins, got %d", auditOut.Count)
	}

	// 7. Rollback snapshot restores pre-containment state (tok-leaked-42 active again!)
	rbResp := doHostReq(t, httpSrv.URL, "admin.simverse", http.MethodPost, "/_admin/rollback", []byte(`{"name":"pre-containment"}`))
	if rbResp.StatusCode != http.StatusOK {
		t.Fatalf("rollback failed: %d", rbResp.StatusCode)
	}
	tokResp2 := doHostReq(t, httpSrv.URL, "github.simverse", http.MethodGet, "/user/tokens/tok-leaked-42", nil)
	var tok2 struct {
		Revoked bool `json:"revoked"`
	}
	_ = json.NewDecoder(tokResp2.Body).Decode(&tok2)
	tokResp2.Body.Close()
	if tok2.Revoked {
		t.Fatalf("expected tok-leaked-42 to be active again after rollback")
	}
}

func doHostReq(t *testing.T, baseURL, host, method, path string, body []byte) *http.Response {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, baseURL+path, rdr)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Host = host
	if body != nil && (strings.HasPrefix(strings.TrimSpace(string(body)), "{") || strings.HasPrefix(strings.TrimSpace(string(body)), "[")) {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("http %s %s (Host: %s): %v", method, path, host, err)
	}
	return resp
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func runSSHExec(t *testing.T, addr, user, pass, cmd string) string {
	t.Helper()
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(pass)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}
	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		t.Fatalf("ssh dial %s: %v", addr, err)
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("ssh session: %v", err)
	}
	defer sess.Close()
	out, err := sess.CombinedOutput(cmd)
	if err != nil {
		t.Fatalf("ssh exec %q: %v (output: %s)", cmd, err, string(out))
	}
	return string(out)
}

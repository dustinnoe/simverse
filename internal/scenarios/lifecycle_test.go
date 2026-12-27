package scenarios_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/scenarios"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/devices/paloalto"
	"github.com/dustinnoe/simverse/internal/twins/saas/github"
	"github.com/dustinnoe/simverse/internal/twins/saas/slack"
	"github.com/miekg/dns"
)

func TestDynamicLoadUnloadAPI_FullPristineCleanup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "lifecycle.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	ca, err := core.LoadOrCreateCA(t.TempDir(), "simverse")
	if err != nil {
		t.Fatalf("load CA: %v", err)
	}

	cidr := netip.MustParsePrefix("10.10.0.0/16")
	reg := core.NewRegistry("simverse")
	faults := core.NewFaultEngine()

	_ = reg.RegisterSaaS(github.New("simverse", st))
	_ = reg.RegisterSaaS(slack.New("simverse", st))
	_ = reg.RegisterDevice(paloalto.New("fw01", netip.MustParseAddr("10.10.0.1"), "fw01.net.simverse", st))

	nr := core.NewNetRouter(core.NetRouterConfig{
		CIDR:           cidr,
		EnableNetRoute: false,
	}, reg, faults, st, ca, nil)
	if err := nr.Start(ctx); err != nil {
		t.Fatalf("start netrouter: %v", err)
	}
	defer nr.Shutdown()

	wgSrv, err := core.NewWireGuardServer(core.WGConfig{
		Enabled:            true,
		ListenPort:         0,
		AllowEphemeralPort: true,
		DeviceCIDR:         cidr,
		DataDir:            t.TempDir(),
	}, reg, nr, ca, nil)
	if err != nil {
		t.Fatalf("new wg: %v", err)
	}
	if err := wgSrv.Start(ctx); err != nil {
		t.Fatalf("start wg: %v", err)
	}
	defer wgSrv.Shutdown()

	dnsSrv, err := core.NewDNSServer("127.0.0.1:0", "simverse", "127.0.0.1", "", reg, nil)
	if err != nil {
		t.Fatalf("new dns: %v", err)
	}
	if err := dnsSrv.Start(); err != nil {
		t.Fatalf("start dns: %v", err)
	}
	defer dnsSrv.Shutdown(context.Background())

	loader := scenarios.NewLoader(reg, st, faults)
	loader.SetCA(ca)
	loader.SetDeviceCIDR(cidr)
	loader.SetReservedIPs(wgSrv.ReservedIPs()...)

	admin := core.NewAdminHandler(reg, st, faults, ca, loader, wgSrv)
	router := core.NewRouter(reg, faults, st, admin, nil)
	httpSrv := httptest.NewServer(router)
	defer httpSrv.Close()

	dnsClient := &dns.Client{Net: "udp"}
	queryDNS := func(qname string) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion(qname, dns.TypeA)
		r, _, err := dnsClient.Exchange(m, dnsSrv.Addr())
		if err != nil {
			t.Fatalf("dns query %s: %v", qname, err)
		}
		return r
	}

	// 1. Reject reserved WireGuard IP & out-of-CIDR IP.
	if r := doHostReq(t, httpSrv.URL, "admin.simverse", http.MethodPost, "/_admin/twins/devices", []byte(`{
		"id": "badwg", "vendor": "linux", "ip": "10.10.254.1"
	}`)); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for reserved WG IP, got %d %s", r.StatusCode, readBody(t, r))
	}
	if r := doHostReq(t, httpSrv.URL, "admin.simverse", http.MethodPost, "/_admin/twins/devices", []byte(`{
		"id": "badcidr", "vendor": "linux", "ip": "192.168.1.5"
	}`)); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for out-of-CIDR IP, got %d %s", r.StatusCode, readBody(t, r))
	}

	// 2. Dynamically load a Linux twin (web99) via POST /_admin/twins/devices.
	loadResp := doHostReq(t, httpSrv.URL, "admin.simverse", http.MethodPost, "/_admin/twins/devices", []byte(`{
		"id": "web99",
		"vendor": "linux",
		"ip": "10.10.0.99",
		"hostname": "web99.net.simverse"
	}`))
	if loadResp.StatusCode != http.StatusCreated {
		t.Fatalf("load web99 failed: status=%d body=%s", loadResp.StatusCode, readBody(t, loadResp))
	}
	var loadOut struct {
		Status string             `json:"status"`
		Device core.DeviceSummary `json:"device"`
	}
	_ = json.NewDecoder(loadResp.Body).Decode(&loadOut)
	loadResp.Body.Close()

	webSSH := loadOut.Device.FallbackPorts["ssh"]
	if webSSH == "" {
		t.Fatalf("expected fallback SSH port for dynamically loaded linux twin, got %+v", loadOut.Device)
	}
	if !wgSrv.Net().HasAddr(netip.MustParseAddr("10.10.0.99")) {
		t.Fatalf("expected 10.10.0.99 bound on WireGuard gVisor netstack")
	}

	// Duplicate POST without ?replace=true must return 409 Conflict.
	if r := doHostReq(t, httpSrv.URL, "admin.simverse", http.MethodPost, "/_admin/twins/devices", []byte(`{
		"id": "web99", "vendor": "linux", "ip": "10.10.0.99"
	}`)); r.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate device id, got %d", r.StatusCode)
	}

	// Verify DNS resolves web99.net.simverse -> 10.10.0.99.
	if r := queryDNS("web99.net.simverse."); len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "10.10.0.99" {
		t.Fatalf("expected DNS 10.10.0.99 for web99, got %+v", r)
	}

	// Mutate web99 state over SSH, add a fault rule, and populate CA cache for its IP & hostname.
	_ = runSSHExec(t, webSSH, "root", "simverse", "echo secret > /tmp/ephemeral.txt")
	if out := runSSHExec(t, webSSH, "root", "simverse", "cat /tmp/ephemeral.txt"); !strings.Contains(out, "secret") {
		t.Fatalf("expected mutated file in web99, got %q", out)
	}
	if r := doHostReq(t, httpSrv.URL, "admin.simverse", http.MethodPost, "/_admin/faults", []byte(`{"twin":"web99","latency_ms":5}`)); r.StatusCode != http.StatusOK {
		t.Fatalf("add fault for web99 failed: %d", r.StatusCode)
	}
	_, _ = ca.CertForHost("10.10.0.99")
	_, _ = ca.CertForHost("web99.net.simverse")
	if !ca.CacheHas("10.10.0.99") || !ca.CacheHas("web99.net.simverse") {
		t.Fatalf("expected CA cert cache populated for web99")
	}

	// 3. Unload web99 via DELETE /_admin/twins/devices/web99.
	delResp := doHostReq(t, httpSrv.URL, "admin.simverse", http.MethodDelete, "/_admin/twins/devices/web99", nil)
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("delete web99 failed: status=%d body=%s", delResp.StatusCode, readBody(t, delResp))
	}
	var delOut struct {
		Status string                  `json:"status"`
		Device core.UnloadDeviceResult `json:"device"`
	}
	_ = json.NewDecoder(delResp.Body).Decode(&delOut)
	delResp.Body.Close()

	if !delOut.Device.StatePurged || delOut.Device.FaultsRemoved != 1 || delOut.Device.AuditPurged {
		t.Fatalf("unexpected unload summary: %+v", delOut.Device)
	}

	// Verify pristine cleanup across EVERY subsystem:
	// (a) GET /_admin/twins/devices/web99 -> 404
	if r := doHostReq(t, httpSrv.URL, "admin.simverse", http.MethodGet, "/_admin/twins/devices/web99", nil); r.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unloaded web99, got %d", r.StatusCode)
	}
	// (b) DNS -> NXDOMAIN
	if r := queryDNS("web99.net.simverse."); r.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN for unloaded web99, got rcode=%d answers=%+v", r.Rcode, r.Answer)
	}
	// (c) HTTP Router -> 404
	if r := doHostReq(t, httpSrv.URL, "web99.net.simverse", http.MethodGet, "/", nil); r.StatusCode != http.StatusNotFound {
		t.Fatalf("expected HTTP 404 for unloaded web99, got %d", r.StatusCode)
	}
	// (d) WireGuard NIC 1 -> IP removed
	if wgSrv.Net().HasAddr(netip.MustParseAddr("10.10.0.99")) {
		t.Fatalf("expected 10.10.0.99 removed from WireGuard gVisor netstack")
	}
	// (e) Fallback SSH port -> closed
	if c, err := net.DialTimeout("tcp", webSSH, 300*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatalf("expected fallback SSH port %s to be closed after unload", webSSH)
	}
	// (f) Fault rules -> cleaned up
	if len(faults.List()) != 0 {
		t.Fatalf("expected fault rules for web99 to be removed, got %+v", faults.List())
	}
	// (g) CA cert cache -> evicted
	if ca.CacheHas("10.10.0.99") || ca.CacheHas("web99.net.simverse") {
		t.Fatalf("expected CA cert cache entries for web99 to be evicted")
	}
	// (h) Audit logs kept by default
	entries, _ := st.ListAudit(ctx, store.AuditFilter{Twin: "web99"})
	if len(entries) == 0 {
		t.Fatalf("expected web99 audit logs to be retained when purge_audit is false")
	}

	// 4. Re-load web99 on the same ID & IP -> must start completely pristine (no /tmp/ephemeral.txt!).
	reloadResp := doHostReq(t, httpSrv.URL, "admin.simverse", http.MethodPost, "/_admin/twins/devices", []byte(`{
		"id": "web99",
		"vendor": "linux",
		"ip": "10.10.0.99"
	}`))
	if reloadResp.StatusCode != http.StatusCreated {
		t.Fatalf("reload web99 failed: %d %s", reloadResp.StatusCode, readBody(t, reloadResp))
	}
	var reloadOut struct {
		Device core.DeviceSummary `json:"device"`
	}
	_ = json.NewDecoder(reloadResp.Body).Decode(&reloadOut)
	reloadResp.Body.Close()

	out := runSSHExec(t, reloadOut.Device.FallbackPorts["ssh"], "root", "simverse", "ls /tmp")
	if strings.Contains(out, "ephemeral.txt") {
		t.Fatalf("expected reloaded web99 to have pristine state (no stale /tmp/ephemeral.txt), got:\n%s", out)
	}

	// 5. Unload with ?purge_audit=true removes audit entries too.
	delPurge := doHostReq(t, httpSrv.URL, "admin.simverse", http.MethodDelete, "/_admin/twins/devices/web99?purge_audit=true", nil)
	if delPurge.StatusCode != http.StatusOK {
		t.Fatalf("delete web99 with purge_audit failed: %d", delPurge.StatusCode)
	}
	delPurge.Body.Close()
	entriesAfter, _ := st.ListAudit(ctx, store.AuditFilter{Twin: "web99"})
	if len(entriesAfter) != 0 {
		t.Fatalf("expected web99 audit logs purged, got %d", len(entriesAfter))
	}

	// 6. Scenario seed with prune_devices: true unloads unlisted devices cleanly.
	seedYAML := `
name: minimal-windows-only
prune_devices: true
devices:
  - id: ws50
    vendor: windows
    ip: 10.10.0.50
    hostname: ws50.net.simverse
`
	seedResp := doHostReq(t, httpSrv.URL, "admin.simverse", http.MethodPost, "/_admin/seed", []byte(seedYAML))
	if seedResp.StatusCode != http.StatusOK {
		t.Fatalf("seed with prune_devices failed: %d %s", seedResp.StatusCode, readBody(t, seedResp))
	}
	seedResp.Body.Close()

	if _, ok := reg.LookupDeviceByID("fw01"); ok {
		t.Fatalf("expected fw01 to be pruned by prune_devices: true")
	}
	if wgSrv.Net().HasAddr(netip.MustParseAddr("10.10.0.1")) {
		t.Fatalf("expected pruned fw01 IP 10.10.0.1 to be removed from WireGuard netstack")
	}
	if !wgSrv.Net().HasAddr(netip.MustParseAddr("10.10.0.50")) {
		t.Fatalf("expected ws50 IP 10.10.0.50 to be bound on WireGuard netstack")
	}

	// 7. Dynamic SaaS twin unload & reload (slack).
	delSaaS := doHostReq(t, httpSrv.URL, "admin.simverse", http.MethodDelete, "/_admin/twins/saas/slack", nil)
	if delSaaS.StatusCode != http.StatusOK {
		t.Fatalf("unload slack failed: %d %s", delSaaS.StatusCode, readBody(t, delSaaS))
	}
	delSaaS.Body.Close()

	if r := queryDNS("slack.simverse."); r.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN for unloaded slack.simverse, got rcode=%d", r.Rcode)
	}
	if r := doHostReq(t, httpSrv.URL, "slack.simverse", http.MethodGet, "/api/auth.test", nil); r.StatusCode != http.StatusNotFound {
		t.Fatalf("expected HTTP 404 for unloaded slack.simverse, got %d", r.StatusCode)
	}

	loadSaaS := doHostReq(t, httpSrv.URL, "admin.simverse", http.MethodPost, "/_admin/twins/saas", []byte(`{"name":"slack"}`))
	if loadSaaS.StatusCode != http.StatusCreated {
		t.Fatalf("reload slack failed: %d %s", loadSaaS.StatusCode, readBody(t, loadSaaS))
	}
	loadSaaS.Body.Close()
	if r := queryDNS("slack.simverse."); len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "127.0.0.1" {
		t.Fatalf("expected reloaded slack.simverse to resolve to 127.0.0.1, got %+v", r)
	}
}

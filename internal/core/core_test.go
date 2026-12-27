package core

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/miekg/dns"
)

type stubDevice struct {
	id   string
	ip   netip.Addr
	host string
}

func (s *stubDevice) ID() string                                          { return s.id }
func (s *stubDevice) Vendor() string                                      { return "stub" }
func (s *stubDevice) IP() netip.Addr                                      { return s.ip }
func (s *stubDevice) Hostname() string                                    { return s.host }
func (s *stubDevice) HandleSSH(context.Context, net.Conn) error           { return nil }
func (s *stubDevice) HandleSNMP(context.Context, []byte) ([]byte, error)  { return nil, nil }
func (s *stubDevice) HandleHTTP(w http.ResponseWriter, r *http.Request)   { w.WriteHeader(200) }
func (s *stubDevice) Seed(context.Context, map[string]any) error          { return nil }
func (s *stubDevice) Reset(context.Context) error                         { return nil }

func TestDynamicCAAndTLSHandshake(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrCreateCA(dir, "simverse")
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}

	// Reload from disk and verify identical PEM
	ca2, err := LoadOrCreateCA(dir, "simverse")
	if err != nil {
		t.Fatalf("reload CA: %v", err)
	}
	if string(ca.RootCertPEM()) != string(ca2.RootCertPEM()) {
		t.Fatalf("reloaded CA PEM did not match persisted CA")
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok:" + r.Host))
	}))
	srv.TLS = ca.TLSConfig()
	srv.StartTLS()
	defer srv.Close()

	// Verify dynamic leaf cert minted for github.simverse verifies cleanly against Root CA
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    ca.RootCertPool(),
				ServerName: "github.simverse",
			},
		},
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	req.Host = "github.simverse"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("TLS handshake with dynamic cert failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}

type stubSaaS struct {
	name  string
	hosts []string
}

func (s *stubSaaS) Name() string                         { return s.name }
func (s *stubSaaS) Hostnames() []string                  { return s.hosts }
func (s *stubSaaS) Handler() http.Handler                { return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }) }
func (s *stubSaaS) Seed(context.Context, map[string]any) error { return nil }
func (s *stubSaaS) Reset(context.Context) error          { return nil }

func TestEmbeddedSplitDNS(t *testing.T) {
	reg := NewRegistry("simverse")
	if err := reg.RegisterSaaS(&stubSaaS{
		name:  "github",
		hosts: []string{"github.simverse", "api.github.simverse"},
	}); err != nil {
		t.Fatalf("register stub saas: %v", err)
	}
	if err := reg.RegisterDevice(&stubDevice{
		id:   "fw01",
		ip:   netip.MustParseAddr("10.10.0.1"),
		host: "fw01.net.simverse",
	}); err != nil {
		t.Fatalf("register stub device: %v", err)
	}

	dnsSrv, err := NewDNSServer("127.0.0.1:0", "simverse", "127.0.0.1", "", reg, nil)
	if err != nil {
		t.Fatalf("new dns server: %v", err)
	}
	if err := dnsSrv.Start(); err != nil {
		t.Fatalf("start dns server: %v", err)
	}
	defer dnsSrv.Shutdown(context.Background())

	c := &dns.Client{Net: "udp"}

	// 1. Registered SaaS twin & admin host resolve to ingress IP
	for _, host := range []string{"github.simverse.", "admin.simverse."} {
		m := new(dns.Msg)
		m.SetQuestion(host, dns.TypeA)
		r, _, err := c.Exchange(m, dnsSrv.Addr())
		if err != nil {
			t.Fatalf("dns exchange %s: %v", host, err)
		}
		if len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "127.0.0.1" {
			t.Fatalf("unexpected %s answer: %+v", host, r.Answer)
		}
	}

	// 2. Registered device resolves to its dedicated virtual IP
	m2 := new(dns.Msg)
	m2.SetQuestion("fw01.net.simverse.", dns.TypeA)
	r2, _, err := c.Exchange(m2, dnsSrv.Addr())
	if err != nil {
		t.Fatalf("dns exchange fw01.net.simverse: %v", err)
	}
	if len(r2.Answer) != 1 || r2.Answer[0].(*dns.A).A.String() != "10.10.0.1" {
		t.Fatalf("unexpected fw01 answer: %+v", r2.Answer)
	}

	// 3. Unregistered hostname under .simverse returns NXDOMAIN (never falls back to 127.0.0.1)
	mGhost := new(dns.Msg)
	mGhost.SetQuestion("ghost.net.simverse.", dns.TypeA)
	rGhost, _, err := c.Exchange(mGhost, dnsSrv.Addr())
	if err != nil {
		t.Fatalf("dns exchange ghost.net.simverse: %v", err)
	}
	if rGhost.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN for unregistered ghost.net.simverse, got rcode %d answer=%+v", rGhost.Rcode, rGhost.Answer)
	}

	// 4. Unloading fw01 immediately causes fw01.net.simverse to return NXDOMAIN
	if _, ok := reg.UnregisterDevice("fw01"); !ok {
		t.Fatalf("expected UnregisterDevice(fw01) to succeed")
	}
	rAfter, _, err := c.Exchange(m2, dnsSrv.Addr())
	if err != nil {
		t.Fatalf("dns exchange fw01 after unload: %v", err)
	}
	if rAfter.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN for unloaded fw01.net.simverse, got rcode %d answer=%+v", rAfter.Rcode, rAfter.Answer)
	}

	// 5. Unrelated domain returns NXDOMAIN when no upstream is set
	m3 := new(dns.Msg)
	m3.SetQuestion("example.com.", dns.TypeA)
	r3, _, err := c.Exchange(m3, dnsSrv.Addr())
	if err != nil {
		t.Fatalf("dns exchange example.com: %v", err)
	}
	if r3.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN for example.com, got rcode %d", r3.Rcode)
	}
}

func TestFaultEngineAndWireGuardConfig(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite://:memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	reg := NewRegistry("simverse")
	faults := NewFaultEngine()
	if err := faults.Set(FaultRule{Twin: "jira", HTTPStatus: 429, LatencyMs: 5}); err != nil {
		t.Fatalf("set fault: %v", err)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/rest/api/3/search", nil)
	handled, desc := faults.ApplyHTTP(ctx, "jira", rr, req)
	if !handled || rr.Code != 429 || !strings.Contains(desc, "http_status=429") {
		t.Fatalf("expected 429 fault, got handled=%v code=%d desc=%q", handled, rr.Code, desc)
	}

	// Verify WireGuard client profile generation & key persistence
	wgDir := t.TempDir()
	wgSrv, err := NewWireGuardServer(WGConfig{
		Enabled:    true,
		ListenPort: 51820,
		Endpoint:   "127.0.0.1:51820",
		DeviceCIDR: netip.MustParsePrefix("10.10.0.0/16"),
		DataDir:    wgDir,
	}, reg, nil, nil, nil)
	if err != nil {
		t.Fatalf("new wg server: %v", err)
	}
	conf := wgSrv.ClientConfig()
	for _, want := range []string{"[Interface]", "PrivateKey =", "Address = 10.10.254.2/32", "[Peer]", "AllowedIPs = 10.10.0.0/16", "Endpoint = 127.0.0.1:51820"} {
		if !strings.Contains(conf, want) {
			t.Fatalf("wg client config missing %q:\n%s", want, conf)
		}
	}
}

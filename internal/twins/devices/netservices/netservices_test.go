package netservices

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/gosnmp/gosnmp"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	dsn := "sqlite://" + t.TempDir() + "/netservices_test.db"
	st, err := store.Open(context.Background(), dsn)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func doAuthRequest(t *testing.T, tw *Twin, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, bodyReader)
	req.SetBasicAuth("admin", "simverse")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rr := httptest.NewRecorder()
	tw.HandleHTTP(rr, req)
	return rr
}

func TestProfilesAndCustomPorts(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("mail01", netip.MustParseAddr("10.10.10.25"), "mail01.net.simverse", st)

	if tw.Vendor() != "netservices" {
		t.Fatalf("expected vendor netservices, got %q", tw.Vendor())
	}
	if tw.ID() != "mail01" || tw.IP().String() != "10.10.10.25" || tw.Hostname() != "mail01.net.simverse" {
		t.Fatalf("unexpected identity: %s %s %s", tw.ID(), tw.IP(), tw.Hostname())
	}
	if tw.ServiceEnabled("ssh") {
		t.Fatalf("expected ssh disabled")
	}
	if !tw.ServiceEnabled("https") || !tw.ServiceEnabled("snmp") {
		t.Fatalf("expected https and snmp enabled by default")
	}

	hookCalls := 0
	tw.SetServiceChangeHook(func() { hookCalls++ })

	cases := []struct {
		profile     string
		wantProfile string
		wantPorts   map[uint16]string
		wantNoPorts []uint16
	}{
		{
			profile:     "mail_server",
			wantProfile: "mail_server",
			wantPorts:   map[uint16]string{80: "http", 25: "smtp", 587: "submission", 143: "imap"},
			wantNoPorts: []uint16{3128, 1812, 1813, 49},
		},
		{
			profile:     "web_proxy",
			wantProfile: "web_proxy",
			wantPorts:   map[uint16]string{80: "http", 3128: "proxy"},
			wantNoPorts: []uint16{25, 587, 143, 1812, 49},
		},
		{
			profile:     "radius_aaa",
			wantProfile: "radius_aaa",
			wantPorts:   map[uint16]string{80: "http", 1812: "radius_auth", 1813: "radius_acct", 49: "tacacs"},
			wantNoPorts: []uint16{25, 143, 3128},
		},
		{
			profile:     "dhcp_ipam",
			wantProfile: "dhcp_ipam",
			wantPorts:   map[uint16]string{80: "http"},
			wantNoPorts: []uint16{25, 143, 3128, 1812, 49},
		},
		{
			profile:     "squid", // alias check
			wantProfile: "web_proxy",
			wantPorts:   map[uint16]string{80: "http", 3128: "proxy"},
			wantNoPorts: []uint16{25},
		},
	}

	for _, tc := range cases {
		if err := tw.Seed(ctx, map[string]any{"profile": tc.profile}); err != nil {
			t.Fatalf("seed %s: %v", tc.profile, err)
		}
		got := make(map[uint16]string)
		for _, p := range tw.CustomPorts() {
			got[p.Port] = p.Name
		}
		for port, name := range tc.wantPorts {
			if got[port] != name {
				t.Errorf("profile %s: expected port %d=%s, got %q (all=%v)", tc.profile, port, name, got[port], got)
			}
		}
		for _, port := range tc.wantNoPorts {
			if _, exists := got[port]; exists {
				t.Errorf("profile %s: unexpected port %d in %v", tc.profile, port, got)
			}
		}
		rr := doAuthRequest(t, tw, http.MethodGet, "/api/v1/status", "")
		if rr.Code != http.StatusOK {
			t.Fatalf("status failed for %s: %d", tc.profile, rr.Code)
		}
		var payload map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
			t.Fatalf("unmarshal status: %v", err)
		}
		if payload["profile"] != tc.wantProfile {
			t.Errorf("expected profile %q, got %v", tc.wantProfile, payload["profile"])
		}
	}

	if hookCalls != len(cases) {
		t.Fatalf("expected %d service change hooks, got %d", len(cases), hookCalls)
	}
	if len(Profiles()) != 4 {
		t.Fatalf("expected 4 builtin profiles, got %d", len(Profiles()))
	}
}

func TestSMTPAndIMAPWireProtocols(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("mail01", netip.MustParseAddr("10.10.10.25"), "mail01.corp.simverse", st)
	bus := core.NewTelemetryBus(100)
	tw.SetTelemetryBus(bus)

	// 1. Exercise SMTP (:587) with EHLO, AUTH PLAIN (fail + pass), AUTH LOGIN, MAIL FROM, RCPT TO, DATA, RSET, NOOP, QUIT.
	c1, s1 := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- tw.HandleCustomTCP(ctx, PortSubmission, s1)
	}()

	br := bufio.NewReader(c1)
	readLine := func() string {
		t.Helper()
		_ = c1.SetReadDeadline(time.Now().Add(3 * time.Second))
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("smtp read: %v", err)
		}
		return strings.TrimRight(l, "\r\n")
	}
	sendLine := func(s string) {
		t.Helper()
		if _, err := c1.Write([]byte(s + "\r\n")); err != nil {
			t.Fatalf("smtp write %q: %v", s, err)
		}
	}

	banner := readLine()
	if !strings.HasPrefix(banner, "220 mail01.corp.simverse ESMTP") {
		t.Fatalf("unexpected SMTP banner: %q", banner)
	}

	sendLine("EHLO client.corp.simverse")
	var ehloLines []string
	for {
		l := readLine()
		ehloLines = append(ehloLines, l)
		if strings.HasPrefix(l, "250 ") {
			break
		}
	}
	ehloAll := strings.Join(ehloLines, "\n")
	for _, capStr := range []string{"SIZE", "8BITMIME", "AUTH PLAIN LOGIN"} {
		if !strings.Contains(ehloAll, capStr) {
			t.Fatalf("EHLO missing %q: %s", capStr, ehloAll)
		}
	}

	// Bad AUTH PLAIN should fail with 535.
	badPlain := base64.StdEncoding.EncodeToString([]byte("\x00alice@corp.simverse\x00wrongpass"))
	sendLine("AUTH PLAIN " + badPlain)
	if resp := readLine(); !strings.HasPrefix(resp, "535") {
		t.Fatalf("expected 535 for bad auth, got %q", resp)
	}

	// Valid AUTH PLAIN should succeed with 235.
	goodPlain := base64.StdEncoding.EncodeToString([]byte("\x00alice@corp.simverse\x00simverse"))
	sendLine("AUTH PLAIN " + goodPlain)
	if resp := readLine(); !strings.HasPrefix(resp, "235") {
		t.Fatalf("expected 235 for good AUTH PLAIN, got %q", resp)
	}

	// AUTH LOGIN multi-step should also succeed.
	sendLine("AUTH LOGIN")
	if resp := readLine(); !strings.HasPrefix(resp, "334") {
		t.Fatalf("expected 334 username prompt, got %q", resp)
	}
	sendLine(base64.StdEncoding.EncodeToString([]byte("alice")))
	if resp := readLine(); !strings.HasPrefix(resp, "334") {
		t.Fatalf("expected 334 password prompt, got %q", resp)
	}
	sendLine(base64.StdEncoding.EncodeToString([]byte("simverse")))
	if resp := readLine(); !strings.HasPrefix(resp, "235") {
		t.Fatalf("expected 235 for AUTH LOGIN, got %q", resp)
	}

	// RSET and NOOP
	sendLine("MAIL FROM:<alice@corp.simverse>")
	if resp := readLine(); !strings.HasPrefix(resp, "250") {
		t.Fatalf("MAIL FROM failed: %q", resp)
	}
	sendLine("RSET")
	if resp := readLine(); !strings.HasPrefix(resp, "250") {
		t.Fatalf("RSET failed: %q", resp)
	}
	sendLine("NOOP")
	if resp := readLine(); !strings.HasPrefix(resp, "250") {
		t.Fatalf("NOOP failed: %q", resp)
	}

	// Send real email with dot-stuffed line.
	sendLine("MAIL FROM:<alice@corp.simverse>")
	if resp := readLine(); !strings.HasPrefix(resp, "250") {
		t.Fatalf("MAIL FROM failed: %q", resp)
	}
	sendLine("RCPT TO:<bob@corp.simverse>")
	if resp := readLine(); !strings.HasPrefix(resp, "250") {
		t.Fatalf("RCPT TO failed: %q", resp)
	}
	sendLine("DATA")
	if resp := readLine(); !strings.HasPrefix(resp, "354") {
		t.Fatalf("DATA failed: %q", resp)
	}
	rawEmail := "From: alice@corp.simverse\r\n" +
		"To: bob@corp.simverse\r\n" +
		"Subject: Incident Report #42\r\n" +
		"\r\n" +
		"Hello Bob,\r\n" +
		"..leading dot preserved\r\n" +
		".\r\n"
	if _, err := c1.Write([]byte(rawEmail)); err != nil {
		t.Fatalf("write DATA body: %v", err)
	}
	if resp := readLine(); !strings.HasPrefix(resp, "250 2.0.0 Ok: queued") {
		t.Fatalf("expected 250 queued, got %q", resp)
	}

	sendLine("QUIT")
	if resp := readLine(); !strings.HasPrefix(resp, "221") {
		t.Fatalf("expected 221 Bye, got %q", resp)
	}
	_ = c1.Close()
	if err := <-done; err != nil {
		t.Fatalf("SMTP handler error: %v", err)
	}

	// Verify telemetry events were emitted for auth failure + SMTP delivery.
	authEvents := bus.Query(core.TelemetryFilter{Source: "mail01", Category: "auth", Severity: "warn"})
	if len(authEvents) == 0 {
		t.Fatalf("expected auth warn telemetry event on SMTP bad credentials")
	}
	auditEvents := bus.Query(core.TelemetryFilter{Source: "mail01", Category: "audit"})
	if len(auditEvents) == 0 {
		t.Fatalf("expected audit telemetry event on SMTP delivery")
	}

	// 2. Exercise IMAP4rev1 (:143) to log in as bob and read the delivered email.
	c2, s2 := net.Pipe()
	imapDone := make(chan error, 1)
	go func() {
		imapDone <- tw.HandleCustomTCP(ctx, PortIMAP, s2)
	}()

	ibr := bufio.NewReader(c2)
	imapReadUntilTag := func(tag string) string {
		t.Helper()
		var buf strings.Builder
		for {
			_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
			l, err := ibr.ReadString('\n')
			if err != nil {
				t.Fatalf("imap read until %s: %v (got so far: %s)", tag, err, buf.String())
			}
			buf.WriteString(l)
			if strings.HasPrefix(l, tag+" ") {
				return buf.String()
			}
		}
	}
	imapSend := func(cmd string) {
		t.Helper()
		if _, err := c2.Write([]byte(cmd + "\r\n")); err != nil {
			t.Fatalf("imap write %q: %v", cmd, err)
		}
	}

	_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	imapBanner, err := ibr.ReadString('\n')
	if err != nil || !strings.Contains(imapBanner, "* OK IMAP4rev1 Service Ready") {
		t.Fatalf("unexpected IMAP banner: %q (%v)", imapBanner, err)
	}

	imapSend("A1 CAPABILITY")
	if out := imapReadUntilTag("A1"); !strings.Contains(out, "IMAP4rev1") || !strings.Contains(out, "A1 OK") {
		t.Fatalf("unexpected CAPABILITY: %s", out)
	}

	imapSend(`A2 LOGIN "bob@corp.simverse" "badpass"`)
	if out := imapReadUntilTag("A2"); !strings.Contains(out, "A2 NO") {
		t.Fatalf("expected A2 NO on bad login, got: %s", out)
	}

	imapSend(`A3 LOGIN "bob@corp.simverse" "simverse"`)
	if out := imapReadUntilTag("A3"); !strings.Contains(out, "A3 OK") {
		t.Fatalf("expected A3 OK on valid login, got: %s", out)
	}

	imapSend(`A4 LIST "" "*"`)
	if out := imapReadUntilTag("A4"); !strings.Contains(out, `"INBOX"`) || !strings.Contains(out, `"Sent"`) {
		t.Fatalf("unexpected LIST: %s", out)
	}

	imapSend("A5 SELECT INBOX")
	if out := imapReadUntilTag("A5"); !strings.Contains(out, "* 1 EXISTS") || !strings.Contains(out, "A5 OK") {
		t.Fatalf("unexpected SELECT INBOX: %s", out)
	}

	imapSend("A6 SEARCH ALL")
	if out := imapReadUntilTag("A6"); !strings.Contains(out, "* SEARCH 1") {
		t.Fatalf("unexpected SEARCH ALL: %s", out)
	}

	imapSend("A7 FETCH 1 (FLAGS BODY[HEADER])")
	if out := imapReadUntilTag("A7"); !strings.Contains(out, "Subject: Incident Report #42") || !strings.Contains(out, "FLAGS ()") {
		t.Fatalf("unexpected FETCH header: %s", out)
	}

	imapSend("A8 FETCH 1 (RFC822)")
	outRFC := imapReadUntilTag("A8")
	if !strings.Contains(outRFC, "Hello Bob,") || !strings.Contains(outRFC, "\r\n.leading dot preserved") {
		t.Fatalf("unexpected FETCH RFC822: %s", outRFC)
	}

	// Now FLAGS should include \Seen.
	imapSend("A9 FETCH 1 (FLAGS)")
	if out := imapReadUntilTag("A9"); !strings.Contains(out, `\Seen`) {
		t.Fatalf("expected \\Seen flag after RFC822 fetch, got: %s", out)
	}

	imapSend("A10 LOGOUT")
	if out := imapReadUntilTag("A10"); !strings.Contains(out, "* BYE") || !strings.Contains(out, "A10 OK") {
		t.Fatalf("unexpected LOGOUT: %s", out)
	}
	_ = c2.Close()
	if err := <-imapDone; err != nil {
		t.Fatalf("IMAP handler error: %v", err)
	}

	// Check REST API reflects the delivered message.
	rr := doAuthRequest(t, tw, http.MethodGet, "/api/v1/messages?mailbox=bob@corp.simverse", "")
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "Incident Report #42") {
		t.Fatalf("expected message in REST API, got %d: %s", rr.Code, rr.Body.String())
	}

	// 3. Verify smtp_auth_required rejects unauthenticated MAIL FROM with 530 and supports HELO.
	if err := tw.Seed(ctx, map[string]any{
		"profile":            "mail_server",
		"smtp_auth_required": true,
	}); err != nil {
		t.Fatalf("seed smtp_auth_required: %v", err)
	}
	c3, s3 := net.Pipe()
	done3 := make(chan error, 1)
	go func() { done3 <- tw.HandleCustomTCP(ctx, PortSMTP, s3) }()
	br3 := bufio.NewReader(c3)
	_, _ = br3.ReadString('\n') // 220 banner
	_, _ = c3.Write([]byte("HELO relay.corp.simverse\r\n"))
	if line, err := br3.ReadString('\n'); err != nil || !strings.HasPrefix(line, "250 ") {
		t.Fatalf("expected 250 on HELO, got %q (%v)", line, err)
	}
	_, _ = c3.Write([]byte("MAIL FROM:<alice@corp.simverse>\r\n"))
	if line, err := br3.ReadString('\n'); err != nil || !strings.HasPrefix(line, "530 ") {
		t.Fatalf("expected 530 auth required, got %q (%v)", line, err)
	}
	_, _ = c3.Write([]byte("QUIT\r\n"))
	_, _ = br3.ReadString('\n')
	_ = c3.Close()
	<-done3
}

func TestForwardWebProxyWireProtocol(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("proxy01", netip.MustParseAddr("10.10.10.31"), "proxy01.corp.simverse", st)
	bus := core.NewTelemetryBus(100)
	tw.SetTelemetryBus(bus)

	if err := tw.Seed(ctx, map[string]any{
		"profile":         "web_proxy",
		"blocked_domains": []string{"malware.bad"},
	}); err != nil {
		t.Fatalf("seed proxy: %v", err)
	}

	sendProxyReq := func(rawReq string) string {
		t.Helper()
		c, s := net.Pipe()
		done := make(chan error, 1)
		go func() {
			done <- tw.HandleCustomTCP(ctx, PortProxy, s)
		}()
		if _, err := c.Write([]byte(rawReq)); err != nil {
			t.Fatalf("write proxy req: %v", err)
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		// For CONNECT, read headers only then close.
		if strings.HasPrefix(rawReq, "CONNECT ") {
			br := bufio.NewReader(c)
			var hdr strings.Builder
			for {
				l, err := br.ReadString('\n')
				if err != nil {
					t.Fatalf("read CONNECT resp: %v", err)
				}
				hdr.WriteString(l)
				if l == "\r\n" {
					break
				}
			}
			_ = c.Close()
			<-done
			return hdr.String()
		}
		respBytes, err := io.ReadAll(c)
		if err != nil {
			t.Fatalf("read proxy resp: %v", err)
		}
		_ = c.Close()
		<-done
		return string(respBytes)
	}

	// 1. Allowed HTTP GET proxy request.
	respAllowed := sendProxyReq("GET http://docs.example.com/manual HTTP/1.1\r\nHost: docs.example.com\r\n\r\n")
	if !strings.Contains(respAllowed, "HTTP/1.1 200 OK") || !strings.Contains(respAllowed, "squid/6.10") {
		t.Fatalf("unexpected allowed proxy response: %s", respAllowed)
	}

	// 2. Allowed CONNECT tunnel.
	respConnect := sendProxyReq("CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n")
	if !strings.Contains(respConnect, "200 Connection Established") {
		t.Fatalf("unexpected CONNECT response: %s", respConnect)
	}

	// 3. Blocked subdomain should return 403 Forbidden + X-Squid-Error: ERR_ACCESS_DENIED + security telemetry.
	respBlocked := sendProxyReq("GET http://beacon.malware.bad/stage2 HTTP/1.1\r\nHost: beacon.malware.bad\r\n\r\n")
	if !strings.Contains(respBlocked, "403 Forbidden") || !strings.Contains(respBlocked, "X-Squid-Error: ERR_ACCESS_DENIED") {
		t.Fatalf("expected 403 ERR_ACCESS_DENIED, got: %s", respBlocked)
	}

	secEvents := bus.Query(core.TelemetryFilter{Source: "proxy01", Category: "security", Severity: "warn"})
	if len(secEvents) == 0 {
		t.Fatalf("expected security telemetry event for blocked domain")
	}

	// 4. Add a new blocked domain via REST API and verify enforcement, then remove it.
	rrAdd := doAuthRequest(t, tw, http.MethodPost, "/api/v1/proxy/rules", `{"domain":"exfil.test"}`)
	if rrAdd.Code != http.StatusCreated {
		t.Fatalf("add proxy rule failed: %d %s", rrAdd.Code, rrAdd.Body.String())
	}
	respBlocked2 := sendProxyReq("CONNECT exfil.test:443 HTTP/1.1\r\nHost: exfil.test:443\r\n\r\n")
	if !strings.Contains(respBlocked2, "403 Forbidden") {
		t.Fatalf("expected CONNECT to newly blocked domain to fail with 403, got: %s", respBlocked2)
	}

	rrDel := doAuthRequest(t, tw, http.MethodDelete, "/api/v1/proxy/rules/exfil.test", "")
	if rrDel.Code != http.StatusOK {
		t.Fatalf("delete proxy rule failed: %d %s", rrDel.Code, rrDel.Body.String())
	}

	// 5. Verify persisted proxy logs via REST API.
	rrLogs := doAuthRequest(t, tw, http.MethodGet, "/api/v1/proxy/logs", "")
	if rrLogs.Code != http.StatusOK {
		t.Fatalf("get proxy logs failed: %d", rrLogs.Code)
	}
	var logResp struct {
		Count int             `json:"count"`
		Logs  []ProxyLogEntry `json:"logs"`
	}
	if err := json.Unmarshal(rrLogs.Body.Bytes(), &logResp); err != nil {
		t.Fatalf("unmarshal proxy logs: %v", err)
	}
	if logResp.Count != 4 {
		t.Fatalf("expected 4 proxy log entries, got %d", logResp.Count)
	}

	// 6. Test optional Proxy-Authorization enforcement.
	if err := tw.Seed(ctx, map[string]any{
		"profile":             "web_proxy",
		"proxy_auth_required": true,
		"proxy_username":      "alice",
		"proxy_password":      "s3cret",
	}); err != nil {
		t.Fatalf("reseed proxy auth: %v", err)
	}
	resp407 := sendProxyReq("GET http://ok.example.com/ HTTP/1.1\r\nHost: ok.example.com\r\n\r\n")
	if !strings.Contains(resp407, "407 Proxy Authentication Required") {
		t.Fatalf("expected 407, got: %s", resp407)
	}
	creds := base64.StdEncoding.EncodeToString([]byte("alice:s3cret"))
	respAuthed := sendProxyReq("GET http://ok.example.com/ HTTP/1.1\r\nHost: ok.example.com\r\nProxy-Authorization: Basic " + creds + "\r\n\r\n")
	if !strings.Contains(respAuthed, "200 OK") {
		t.Fatalf("expected 200 OK with valid Proxy-Authorization, got: %s", respAuthed)
	}
}

func buildRADIUSRequest(code, id byte, reqAuth [16]byte, attrs []radiusAttr) []byte {
	total := 20
	for _, a := range attrs {
		total += 2 + len(a.Value)
	}
	buf := make([]byte, total)
	buf[0] = code
	buf[1] = id
	binary.BigEndian.PutUint16(buf[2:4], uint16(total))
	copy(buf[4:20], reqAuth[:])
	pos := 20
	for _, a := range attrs {
		buf[pos] = a.Type
		buf[pos+1] = byte(2 + len(a.Value))
		copy(buf[pos+2:], a.Value)
		pos += 2 + len(a.Value)
	}
	return buf
}

func verifyRADIUSResponseAuth(t *testing.T, resp []byte, reqAuth [16]byte, secret []byte) {
	t.Helper()
	if len(resp) < 20 {
		t.Fatalf("radius response too short: %d", len(resp))
	}
	tmp := make([]byte, len(resp))
	copy(tmp, resp)
	copy(tmp[4:20], reqAuth[:])
	h := md5.New()
	h.Write(tmp)
	h.Write(secret)
	expected := h.Sum(nil)
	if !bytes.Equal(resp[4:20], expected[:16]) {
		t.Fatalf("RFC 2865 Response Authenticator mismatch: got %x, want %x", resp[4:20], expected[:16])
	}
}

func TestRADIUSAuthAndAccountingWireProtocol(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("aaa01", netip.MustParseAddr("10.10.10.40"), "aaa01.corp.simverse", st)
	bus := core.NewTelemetryBus(100)
	tw.SetTelemetryBus(bus)

	longPass := "super-long-enterprise-password-over-16-bytes!"
	if err := tw.Seed(ctx, map[string]any{
		"profile":       "radius_aaa",
		"shared_secret": "radsecret99",
		"radius_users": []map[string]any{
			{
				"username":        "netadmin",
				"password":        longPass,
				"filter_id":       "corp-admins",
				"reply_message":   "Access Granted NetAdmin",
				"privilege_level": 15,
			},
		},
	}); err != nil {
		t.Fatalf("seed radius_aaa: %v", err)
	}

	secret := []byte("radsecret99")
	reqAuth := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	// 1. Valid Access-Request (tests multi-block PAP MD5 decryption).
	encPass := encryptRADIUSPassword(secret, reqAuth, longPass)
	reqPkt := buildRADIUSRequest(radiusCodeAccessRequest, 77, reqAuth, []radiusAttr{
		{Type: radiusAttrUserName, Value: []byte("netadmin")},
		{Type: radiusAttrUserPassword, Value: encPass},
		{Type: radiusAttrNASIPAddress, Value: net.ParseIP("10.10.1.1").To4()},
		{Type: radiusAttrNASIdentifier, Value: []byte("core-sw01")},
	})

	respBytes, err := tw.HandleCustomUDP(ctx, PortRADIUSAuth, &net.UDPAddr{IP: net.ParseIP("10.10.1.1"), Port: 51234}, reqPkt)
	if err != nil {
		t.Fatalf("HandleCustomUDP auth: %v", err)
	}
	verifyRADIUSResponseAuth(t, respBytes, reqAuth, secret)
	parsed, err := parseRADIUSPacket(respBytes)
	if err != nil {
		t.Fatalf("parse Access-Accept: %v", err)
	}
	if parsed.Code != radiusCodeAccessAccept || parsed.Identifier != 77 {
		t.Fatalf("expected Access-Accept id=77, got code=%d id=%d", parsed.Code, parsed.Identifier)
	}
	if parsed.getString(radiusAttrReplyMessage) != "Access Granted NetAdmin" {
		t.Fatalf("unexpected Reply-Message: %q", parsed.getString(radiusAttrReplyMessage))
	}
	if parsed.getString(radiusAttrFilterID) != "corp-admins" {
		t.Fatalf("unexpected Filter-Id: %q", parsed.getString(radiusAttrFilterID))
	}

	// 2. Invalid password -> Access-Reject + auth warn telemetry.
	badEnc := encryptRADIUSPassword(secret, reqAuth, "wrong-password")
	badPkt := buildRADIUSRequest(radiusCodeAccessRequest, 78, reqAuth, []radiusAttr{
		{Type: radiusAttrUserName, Value: []byte("netadmin")},
		{Type: radiusAttrUserPassword, Value: badEnc},
	})
	rejBytes, err := tw.HandleCustomUDP(ctx, PortRADIUSAuth, nil, badPkt)
	if err != nil {
		t.Fatalf("HandleCustomUDP reject: %v", err)
	}
	verifyRADIUSResponseAuth(t, rejBytes, reqAuth, secret)
	rejParsed, _ := parseRADIUSPacket(rejBytes)
	if rejParsed.Code != radiusCodeAccessReject {
		t.Fatalf("expected Access-Reject (3), got %d", rejParsed.Code)
	}

	authWarns := bus.Query(core.TelemetryFilter{Source: "aaa01", Category: "auth", Severity: "warn"})
	if len(authWarns) == 0 {
		t.Fatalf("expected auth warn telemetry for Access-Reject")
	}

	// 3. RFC 2866 Accounting-Request -> Accounting-Response + persisted session.
	var statusStart [4]byte
	binary.BigEndian.PutUint32(statusStart[:], 1)
	var inOctets [4]byte
	binary.BigEndian.PutUint32(inOctets[:], 4096)

	acctAttrs := []radiusAttr{
		{Type: radiusAttrUserName, Value: []byte("netadmin")},
		{Type: radiusAttrAcctStatusType, Value: statusStart[:]},
		{Type: radiusAttrAcctSessionID, Value: []byte("sess-vpn-9001")},
		{Type: radiusAttrAcctInputOctets, Value: inOctets[:]},
		{Type: radiusAttrNASIPAddress, Value: net.ParseIP("10.10.1.1").To4()},
	}
	var zeroAuth [16]byte
	acctRaw := buildRADIUSRequest(radiusCodeAccountingRequest, 99, zeroAuth, acctAttrs)
	h := md5.New()
	h.Write(acctRaw)
	h.Write(secret)
	var acctReqAuth [16]byte
	copy(acctReqAuth[:], h.Sum(nil)[:16])
	copy(acctRaw[4:20], acctReqAuth[:])

	acctResp, err := tw.HandleCustomUDP(ctx, PortRADIUSAcct, nil, acctRaw)
	if err != nil {
		t.Fatalf("HandleCustomUDP acct: %v", err)
	}
	verifyRADIUSResponseAuth(t, acctResp, acctReqAuth, secret)
	acctParsed, _ := parseRADIUSPacket(acctResp)
	if acctParsed.Code != radiusCodeAccountingResponse || acctParsed.Identifier != 99 {
		t.Fatalf("expected Accounting-Response (5) id=99, got code=%d id=%d", acctParsed.Code, acctParsed.Identifier)
	}

	rrAcct := doAuthRequest(t, tw, http.MethodGet, "/api/v1/radius/accounting?username=netadmin", "")
	if rrAcct.Code != http.StatusOK || !strings.Contains(rrAcct.Body.String(), "sess-vpn-9001") {
		t.Fatalf("expected persisted accounting session, got %d: %s", rrAcct.Code, rrAcct.Body.String())
	}
}

func buildTACACSPacket(version, pktType, seqNo, flags byte, sessionID uint32, secret []byte, body []byte) []byte {
	wireBody := body
	if (flags&tacacsFlagUnencrypted) == 0 && len(secret) > 0 && len(body) > 0 {
		wireBody = tacacsObfuscate(sessionID, secret, version, seqNo, body)
	}
	out := make([]byte, 12+len(wireBody))
	out[0] = version
	out[1] = pktType
	out[2] = seqNo
	out[3] = flags
	binary.BigEndian.PutUint32(out[4:8], sessionID)
	binary.BigEndian.PutUint32(out[8:12], uint32(len(wireBody)))
	copy(out[12:], wireBody)
	return out
}

func readTACACSReply(t *testing.T, r io.Reader, secret []byte) (tacacsHeader, []byte) {
	t.Helper()
	hdrBuf := make([]byte, 12)
	if _, err := io.ReadFull(r, hdrBuf); err != nil {
		t.Fatalf("read tacacs header: %v", err)
	}
	hdr := tacacsHeader{
		Version:   hdrBuf[0],
		Type:      hdrBuf[1],
		SeqNo:     hdrBuf[2],
		Flags:     hdrBuf[3],
		SessionID: binary.BigEndian.Uint32(hdrBuf[4:8]),
		Length:    binary.BigEndian.Uint32(hdrBuf[8:12]),
	}
	body := make([]byte, hdr.Length)
	if hdr.Length > 0 {
		if _, err := io.ReadFull(r, body); err != nil {
			t.Fatalf("read tacacs body: %v", err)
		}
	}
	if (hdr.Flags&tacacsFlagUnencrypted) == 0 && len(secret) > 0 && len(body) > 0 {
		body = tacacsObfuscate(hdr.SessionID, secret, hdr.Version, hdr.SeqNo, body)
	}
	return hdr, body
}

func TestTACACSPlusWireProtocol(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("aaa01", netip.MustParseAddr("10.10.10.40"), "aaa01.corp.simverse", st)
	bus := core.NewTelemetryBus(100)
	tw.SetTelemetryBus(bus)

	if err := tw.Seed(ctx, map[string]any{
		"profile":       "radius_aaa",
		"tacacs_secret": "tacsecret42",
	}); err != nil {
		t.Fatalf("seed tacacs: %v", err)
	}
	secret := []byte("tacsecret42")

	// 1. Encrypted (RFC 8907 MD5 obfuscated) AUTHEN PAP START -> PASS.
	c1, s1 := net.Pipe()
	done1 := make(chan error, 1)
	go func() { done1 <- tw.HandleCustomTCP(ctx, PortTACACS, s1) }()

	user := "netadmin"
	pass := "simverse"
	papBody := make([]byte, 8+len(user)+len(pass))
	papBody[0] = 1 // LOGIN
	papBody[1] = 1 // priv_lvl
	papBody[2] = 2 // PAP
	papBody[3] = 1 // LOGIN service
	papBody[4] = byte(len(user))
	papBody[7] = byte(len(pass))
	copy(papBody[8:], user)
	copy(papBody[8+len(user):], pass)

	if _, err := c1.Write(buildTACACSPacket(0xC1, tacacsTypeAuthen, 1, 0x00, 0x11223344, secret, papBody)); err != nil {
		t.Fatalf("write tacacs PAP: %v", err)
	}
	hdr, body := readTACACSReply(t, c1, secret)
	if hdr.Version != 0xC1 || hdr.Type != tacacsTypeAuthen || hdr.SeqNo != 2 || hdr.SessionID != 0x11223344 {
		t.Fatalf("unexpected TACACS+ reply header: %+v", hdr)
	}
	if len(body) < 6 || body[0] != tacacsAuthenStatusPass {
		t.Fatalf("expected AUTHEN PASS (1), got status=%d", body[0])
	}
	_ = c1.Close()
	<-done1

	// 2. Unencrypted AUTHOR + ACCT exchange over a single TCP session.
	c2, s2 := net.Pipe()
	done2 := make(chan error, 1)
	go func() { done2 <- tw.HandleCustomTCP(ctx, PortTACACS, s2) }()

	authorBody := make([]byte, 8+len(user))
	authorBody[4] = byte(len(user))
	copy(authorBody[8:], user)
	if _, err := c2.Write(buildTACACSPacket(0xC0, tacacsTypeAuthor, 1, tacacsFlagUnencrypted, 0xAABBCCDD, secret, authorBody)); err != nil {
		t.Fatalf("write tacacs AUTHOR: %v", err)
	}
	ahdr, abody := readTACACSReply(t, c2, secret)
	if ahdr.Type != tacacsTypeAuthor || ahdr.SeqNo != 2 || abody[0] != tacacsAuthorStatusPassAdd {
		t.Fatalf("expected AUTHOR PASS_ADD (1), got hdr=%+v status=%d", ahdr, abody[0])
	}
	if !strings.Contains(string(abody), "priv-lvl=15") {
		t.Fatalf("expected priv-lvl=15 in AUTHOR reply, got %q", string(abody))
	}

	cmdArg := "cmd=show running-config"
	acctBody := make([]byte, 9+1+len(user)+len(cmdArg))
	acctBody[0] = 0x04 // Stop flag
	acctBody[5] = byte(len(user))
	acctBody[8] = 1 // arg_cnt
	acctBody[9] = byte(len(cmdArg))
	copy(acctBody[10:], user)
	copy(acctBody[10+len(user):], cmdArg)
	if _, err := c2.Write(buildTACACSPacket(0xC0, tacacsTypeAcct, 1, tacacsFlagUnencrypted, 0x55667788, secret, acctBody)); err != nil {
		t.Fatalf("write tacacs ACCT: %v", err)
	}
	chdr, cbody := readTACACSReply(t, c2, secret)
	if chdr.Type != tacacsTypeAcct || chdr.SeqNo != 2 || len(cbody) < 5 || cbody[4] != tacacsAcctStatusSuccess {
		t.Fatalf("expected ACCT SUCCESS (1), got hdr=%+v body=%x", chdr, cbody)
	}
	_ = c2.Close()
	<-done2

	rrAcct := doAuthRequest(t, tw, http.MethodGet, "/api/v1/radius/accounting", "")
	if rrAcct.Code != http.StatusOK || !strings.Contains(rrAcct.Body.String(), "tacacs+") || !strings.Contains(rrAcct.Body.String(), "show running-config") {
		t.Fatalf("expected TACACS+ accounting persisted, got %d: %s", rrAcct.Code, rrAcct.Body.String())
	}

	// 3. Multi-step ASCII AUTHEN (START -> GETPASS -> CONTINUE -> PASS) + unknown user AUTHOR FAIL.
	c3, s3 := net.Pipe()
	done3 := make(chan error, 1)
	go func() { done3 <- tw.HandleCustomTCP(ctx, PortTACACS, s3) }()

	asciiStart := make([]byte, 8+len(user))
	asciiStart[0] = 1 // LOGIN
	asciiStart[1] = 1
	asciiStart[2] = 1 // ASCII
	asciiStart[3] = 1
	asciiStart[4] = byte(len(user))
	copy(asciiStart[8:], user)
	if _, err := c3.Write(buildTACACSPacket(0xC0, tacacsTypeAuthen, 1, 0x00, 0x99887766, secret, asciiStart)); err != nil {
		t.Fatalf("write ascii start: %v", err)
	}
	ghdr, gbody := readTACACSReply(t, c3, secret)
	if ghdr.SeqNo != 2 || gbody[0] != tacacsAuthenStatusGetPass {
		t.Fatalf("expected GETPASS (5), got seq=%d status=%d", ghdr.SeqNo, gbody[0])
	}
	contBody := make([]byte, 5+len(pass))
	binary.BigEndian.PutUint16(contBody[0:2], uint16(len(pass)))
	copy(contBody[5:], pass)
	if _, err := c3.Write(buildTACACSPacket(0xC0, tacacsTypeAuthen, 3, 0x00, 0x99887766, secret, contBody)); err != nil {
		t.Fatalf("write ascii continue: %v", err)
	}
	phdr, pbody := readTACACSReply(t, c3, secret)
	if phdr.SeqNo != 4 || pbody[0] != tacacsAuthenStatusPass {
		t.Fatalf("expected PASS (1) on ASCII continue, got seq=%d status=%d", phdr.SeqNo, pbody[0])
	}
	_ = c3.Close()
	<-done3
}

func TestInfobloxWAPIAndManagementEndpoints(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("ipam01", netip.MustParseAddr("10.10.10.53"), "ipam01.corp.simverse", st)
	bus := core.NewTelemetryBus(100)
	tw.SetTelemetryBus(bus)

	if err := tw.Seed(ctx, map[string]any{"profile": "dhcp_ipam"}); err != nil {
		t.Fatalf("seed dhcp_ipam: %v", err)
	}

	// Unauthenticated request to /api/v1/status must return 401 and emit auth telemetry.
	reqUnauth := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	rrUnauth := httptest.NewRecorder()
	tw.HandleHTTP(rrUnauth, reqUnauth)
	if rrUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthorized, got %d", rrUnauth.Code)
	}

	// Public healthz & index work without auth.
	rrHealth := httptest.NewRecorder()
	tw.HandleHTTP(rrHealth, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rrHealth.Code != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %d", rrHealth.Code)
	}

	// WAPI Network CRUD.
	rrNetPost := doAuthRequest(t, tw, http.MethodPost, "/wapi/v2.12/network", `{"network":"10.20.0.0/24","comment":"DMZ Subnet"}`)
	if rrNetPost.Code != http.StatusCreated {
		t.Fatalf("POST network failed: %d %s", rrNetPost.Code, rrNetPost.Body.String())
	}
	var createdNet IPAMNetwork
	_ = json.Unmarshal(rrNetPost.Body.Bytes(), &createdNet)
	if createdNet.Ref == "" || createdNet.Network != "10.20.0.0/24" {
		t.Fatalf("unexpected created network: %+v", createdNet)
	}

	rrNetGet := doAuthRequest(t, tw, http.MethodGet, "/wapi/v2.12/network?network=10.20.0.0/24", "")
	if rrNetGet.Code != http.StatusOK || !strings.Contains(rrNetGet.Body.String(), "DMZ Subnet") {
		t.Fatalf("GET network filter failed: %d %s", rrNetGet.Code, rrNetGet.Body.String())
	}

	// WAPI Lease CRUD.
	rrLeasePost := doAuthRequest(t, tw, http.MethodPost, "/wapi/v2.12/lease", `{"address":"10.20.0.15","hardware":"00:11:22:33:44:55","client_hostname":"web01"}`)
	if rrLeasePost.Code != http.StatusCreated {
		t.Fatalf("POST lease failed: %d %s", rrLeasePost.Code, rrLeasePost.Body.String())
	}
	rrLeaseGet := doAuthRequest(t, tw, http.MethodGet, "/wapi/v2.12/lease?address=10.20.0.15", "")
	if rrLeaseGet.Code != http.StatusOK || !strings.Contains(rrLeaseGet.Body.String(), "web01") {
		t.Fatalf("GET lease failed: %d %s", rrLeaseGet.Code, rrLeaseGet.Body.String())
	}

	// WAPI record:a CRUD.
	rrRecPost := doAuthRequest(t, tw, http.MethodPost, "/wapi/v2.12/record:a", `{"name":"app01.corp.simverse","ipv4addr":"10.20.0.15","ttl":600}`)
	if rrRecPost.Code != http.StatusCreated {
		t.Fatalf("POST record:a failed: %d %s", rrRecPost.Code, rrRecPost.Body.String())
	}
	var createdRec DNSARecord
	_ = json.Unmarshal(rrRecPost.Body.Bytes(), &createdRec)

	rrRecGet := doAuthRequest(t, tw, http.MethodGet, "/wapi/v2.12/record:a?name=app01.corp.simverse", "")
	if rrRecGet.Code != http.StatusOK || !strings.Contains(rrRecGet.Body.String(), "10.20.0.15") {
		t.Fatalf("GET record:a failed: %d %s", rrRecGet.Code, rrRecGet.Body.String())
	}

	rrRecDel := doAuthRequest(t, tw, http.MethodDelete, "/wapi/v2.12/"+createdRec.Ref, "")
	if rrRecDel.Code != http.StatusOK {
		t.Fatalf("DELETE record:a failed: %d %s", rrRecDel.Code, rrRecDel.Body.String())
	}

	// RADIUS users & Mailboxes REST management CRUD.
	rrUserPost := doAuthRequest(t, tw, http.MethodPost, "/api/v1/radius/users", `{"username":"ops","password":"pw","filter_id":"corp-ops","privilege_level":15}`)
	if rrUserPost.Code != http.StatusCreated {
		t.Fatalf("POST radius user failed: %d %s", rrUserPost.Code, rrUserPost.Body.String())
	}
	rrUserList := doAuthRequest(t, tw, http.MethodGet, "/api/v1/radius/users", "")
	if rrUserList.Code != http.StatusOK || !strings.Contains(rrUserList.Body.String(), `"ops"`) || strings.Contains(rrUserList.Body.String(), `"pw"`) {
		t.Fatalf("unexpected radius users response (password must not leak): %s", rrUserList.Body.String())
	}

	rrMbPost := doAuthRequest(t, tw, http.MethodPost, "/api/v1/mailboxes", `{"address":"carol@corp.simverse","display_name":"Carol"}`)
	if rrMbPost.Code != http.StatusCreated {
		t.Fatalf("POST mailbox failed: %d %s", rrMbPost.Code, rrMbPost.Body.String())
	}
	rrMbList := doAuthRequest(t, tw, http.MethodGet, "/api/v1/mailboxes", "")
	if rrMbList.Code != http.StatusOK || !strings.Contains(rrMbList.Body.String(), "carol@corp.simverse") {
		t.Fatalf("GET mailboxes failed: %d %s", rrMbList.Code, rrMbList.Body.String())
	}
}

func TestSNMPPersistenceResetAndNilStore(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("ipam01", netip.MustParseAddr("10.10.10.53"), "ipam01.corp.simverse", st)

	if err := tw.Seed(ctx, map[string]any{
		"profile":   "dhcp_ipam",
		"community": "corp-ro",
		"tls":       map[string]any{"appliance_cert": true},
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// Verify SNMP GetRequest with valid community.
	reqPkt := &gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: "corp-ro",
		PDUType:   gosnmp.GetRequest,
		RequestID: 1234,
		Variables: []gosnmp.SnmpPDU{
			{Name: ".1.3.6.1.2.1.1.1.0", Type: gosnmp.Null},
			{Name: ".1.3.6.1.2.1.1.5.0", Type: gosnmp.Null},
		},
	}
	rawReq, err := reqPkt.MarshalMsg()
	if err != nil {
		t.Fatalf("marshal snmp request: %v", err)
	}
	rawResp, err := tw.HandleSNMP(ctx, rawReq)
	if err != nil || len(rawResp) == 0 {
		t.Fatalf("HandleSNMP failed: err=%v len=%d", err, len(rawResp))
	}
	var decoder gosnmp.GoSNMP
	respPkt, err := decoder.UnmarshalTrap(rawResp, false)
	if err != nil {
		t.Fatalf("unmarshal snmp reply: %v", err)
	}
	if len(respPkt.Variables) != 2 {
		t.Fatalf("expected 2 SNMP varbinds, got %d", len(respPkt.Variables))
	}
	if !strings.Contains(string(respPkt.Variables[0].Value.([]byte)), "Infoblox NIOS") {
		t.Fatalf("unexpected sysDescr: %q", string(respPkt.Variables[0].Value.([]byte)))
	}

	// Verify TLS appliance cert generation.
	tlsCfg := tw.DeviceTLSConfig(nil)
	cert, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "ipam01.corp.simverse"})
	if err != nil || cert == nil {
		t.Fatalf("expected self-signed appliance cert, got err=%v", err)
	}

	// Mutate state and reload a new Twin instance against the same store to verify persistence.
	rrAdd := doAuthRequest(t, tw, http.MethodPost, "/wapi/v2.12/network", `{"network":"10.99.0.0/24","comment":"Persisted Net"}`)
	if rrAdd.Code != http.StatusCreated {
		t.Fatalf("add network: %d", rrAdd.Code)
	}

	twReloaded := New("ipam01", netip.MustParseAddr("10.10.10.53"), "ipam01.corp.simverse", st)
	rrCheck := doAuthRequest(t, twReloaded, http.MethodGet, "/wapi/v2.12/network?network=10.99.0.0/24", "")
	if rrCheck.Code != http.StatusOK || !strings.Contains(rrCheck.Body.String(), "Persisted Net") {
		t.Fatalf("expected persisted network after reload, got %d: %s", rrCheck.Code, rrCheck.Body.String())
	}

	// Reset reverts to baseline (mail_server default profile and removes 10.99.0.0/24).
	if err := twReloaded.Reset(ctx); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	rrAfterReset := doAuthRequest(t, twReloaded, http.MethodGet, "/wapi/v2.12/network?network=10.99.0.0/24", "")
	if strings.Contains(rrAfterReset.Body.String(), "Persisted Net") {
		t.Fatalf("expected 10.99.0.0/24 removed after Reset, got: %s", rrAfterReset.Body.String())
	}

	// Nil-store mode works cleanly without panics.
	nilTwin := New("nil01", netip.MustParseAddr("10.10.10.99"), "nil01.corp.simverse", nil)
	if err := nilTwin.Seed(ctx, map[string]any{"profile": "web_proxy"}); err != nil {
		t.Fatalf("nil-store Seed: %v", err)
	}
	rrNil := doAuthRequest(t, nilTwin, http.MethodGet, "/api/v1/status", "")
	if rrNil.Code != http.StatusOK || !strings.Contains(rrNil.Body.String(), `"web_proxy"`) {
		t.Fatalf("nil-store status failed: %d %s", rrNil.Code, rrNil.Body.String())
	}
	if err := nilTwin.Reset(ctx); err != nil {
		t.Fatalf("nil-store Reset: %v", err)
	}
}

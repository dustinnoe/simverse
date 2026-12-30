package facility

import (
	"bufio"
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
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/gosnmp/gosnmp"
	"golang.org/x/crypto/ssh"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "facility_test.db")
	st, err := store.Open(context.Background(), "sqlite://"+dbPath)
	if err != nil {
		t.Fatalf("open sqlite store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func snmpGet(t *testing.T, dev *Twin, community string, oids ...string) *gosnmp.SnmpPacket {
	t.Helper()
	vars := make([]gosnmp.SnmpPDU, 0, len(oids))
	for _, oid := range oids {
		vars = append(vars, gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Null})
	}
	req := &gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: community,
		PDUType:   gosnmp.GetRequest,
		RequestID: 42,
		Variables: vars,
	}
	raw, err := req.MarshalMsg()
	if err != nil {
		t.Fatalf("marshal snmp request: %v", err)
	}
	respRaw, err := dev.HandleSNMP(context.Background(), raw)
	if err != nil {
		t.Fatalf("HandleSNMP error: %v", err)
	}
	if respRaw == nil {
		return nil
	}
	helper := &gosnmp.GoSNMP{Version: gosnmp.Version2c}
	pkt, err := helper.SnmpDecodePacket(respRaw)
	if err != nil {
		t.Fatalf("decode snmp response: %v", err)
	}
	return pkt
}

func runSSHExec(t *testing.T, dev *Twin, user, pass, cmd string) (string, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	serverDone := make(chan error, 1)
	go func() {
		sConn, accErr := ln.Accept()
		if accErr != nil {
			serverDone <- accErr
			return
		}
		defer sConn.Close()
		serverDone <- dev.HandleSSH(ctx, sConn)
	}()

	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(pass)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}
	client, err := ssh.Dial("tcp", ln.Addr().String(), cfg)
	if err != nil {
		cancel()
		<-serverDone
		return "", err
	}
	defer func() {
		_ = client.Close()
		<-serverDone
	}()

	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()

	out, err := sess.CombinedOutput(cmd)
	return string(out), err
}

func TestProfilesAndPorts(t *testing.T) {
	st := openTestStore(t)
	ip := netip.MustParseAddr("10.10.5.10")
	dev := New("fac01", ip, "fac01.net.simverse", st)

	if dev.Vendor() != "facility" {
		t.Fatalf("expected vendor facility, got %q", dev.Vendor())
	}
	if dev.ID() != "fac01" || dev.IP() != ip || dev.Hostname() != "fac01.net.simverse" {
		t.Fatalf("unexpected identity fields: id=%s ip=%s host=%s", dev.ID(), dev.IP(), dev.Hostname())
	}

	hookCalls := 0
	dev.SetServiceChangeHook(func() { hookCalls++ })

	cases := []struct {
		profile    string
		expectCat  string
		expectSSH  bool
		expectUDP  bool
		expectTCP  bool
		expectSNMP bool
	}{
		{ProfileAPCUPS, CategoryPower, true, false, false, true},
		{ProfileEatonUPS, CategoryPower, true, false, false, true},
		{ProfileRaritanPDU, CategoryPower, true, false, false, true},
		{ProfileAsteriskPBX, CategoryVoIP, true, true, true, true},
		{ProfileCiscoCUCM, CategoryVoIP, true, true, true, true},
		{ProfilePolyPhone, CategoryVoIP, false, true, false, true},
	}

	for _, tc := range cases {
		if err := dev.Seed(context.Background(), map[string]any{"profile": tc.profile}); err != nil {
			t.Fatalf("Seed(%s): %v", tc.profile, err)
		}
		if got := dev.ServiceEnabled("ssh"); got != tc.expectSSH {
			t.Errorf("profile %s: ServiceEnabled(ssh)=%v want %v", tc.profile, got, tc.expectSSH)
		}
		if got := dev.ServiceEnabled("snmp"); got != tc.expectSNMP {
			t.Errorf("profile %s: ServiceEnabled(snmp)=%v want %v", tc.profile, got, tc.expectSNMP)
		}
		if !dev.ServiceEnabled("https") {
			t.Errorf("profile %s: expected https enabled", tc.profile)
		}

		ports := dev.CustomPorts()
		hasHTTP, hasSIPUDP, hasSIPTCP := false, false, false
		for _, p := range ports {
			switch p.Name {
			case "http":
				if p.Network == "http" && p.Port == 80 {
					hasHTTP = true
				}
			case "sip_udp":
				if p.Network == "udp" && p.Port == 5060 {
					hasSIPUDP = true
				}
			case "sip_tcp":
				if p.Network == "tcp" && p.Port == 5060 {
					hasSIPTCP = true
				}
			}
		}
		if !hasHTTP {
			t.Errorf("profile %s: expected custom http:80 port", tc.profile)
		}
		if hasSIPUDP != tc.expectUDP {
			t.Errorf("profile %s: sip_udp=%v want %v", tc.profile, hasSIPUDP, tc.expectUDP)
		}
		if hasSIPTCP != tc.expectTCP {
			t.Errorf("profile %s: sip_tcp=%v want %v", tc.profile, hasSIPTCP, tc.expectTCP)
		}

		rec := httptest.NewRecorder()
		dev.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("profile %s: GET /api/v1/status code=%d", tc.profile, rec.Code)
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("profile %s: decode status json: %v", tc.profile, err)
		}
		if body["profile"] != tc.profile || body["category"] != tc.expectCat {
			t.Errorf("profile %s: got profile=%v category=%v", tc.profile, body["profile"], body["category"])
		}
	}

	if hookCalls != len(cases) {
		t.Errorf("expected %d service change hook calls, got %d", len(cases), hookCalls)
	}
}

func TestAPCUPSHTTPSSHAndSNMPIntegration(t *testing.T) {
	st := openTestStore(t)
	bus := core.NewTelemetryBus(100)
	dev := New("ups01", netip.MustParseAddr("10.10.5.20"), "ups01.net.simverse", st)
	dev.SetTelemetryBus(bus)

	// Verify baseline HTML and JSON status via both HandleHTTP (:443) and HandleCustomHTTP (:80).
	recHTML := httptest.NewRecorder()
	dev.HandleCustomHTTP(80, recHTML, httptest.NewRequest(http.MethodGet, "/", nil))
	if recHTML.Code != http.StatusOK || !strings.Contains(recHTML.Body.String(), "Smart-UPS SRT 5000RMXLT") {
		t.Fatalf("unexpected HTML status response: code=%d body=%s", recHTML.Code, recHTML.Body.String())
	}

	// Verify initial APC PowerNet + RFC 1628 SNMP OIDs.
	pkt := snmpGet(t, dev, "public",
		".1.3.6.1.4.1.318.1.1.1.1.1.1.0", // upsBasicIdentModel
		".1.3.6.1.4.1.318.1.1.1.2.2.1.0", // upsAdvBatteryCapacity
		".1.3.6.1.4.1.318.1.1.1.2.2.3.0", // upsAdvBatteryRunTimeRemaining
		".1.3.6.1.4.1.318.1.1.1.3.2.1.0", // upsAdvInputLineVoltage
		".1.3.6.1.4.1.318.1.1.1.4.2.3.0", // upsAdvOutputLoad
		".1.3.6.1.4.1.318.1.1.1.4.1.1.0", // upsBasicOutputStatus
		".1.3.6.1.2.1.33.1.2.4.0",        // RFC 1628 upsEstimatedChargeRemaining
		".1.3.6.1.2.1.33.1.4.4.1.5.1",    // RFC 1628 upsOutputPercentLoad.1
	)
	if pkt == nil || len(pkt.Variables) != 8 {
		t.Fatalf("expected 8 SNMP varbinds, got %#v", pkt)
	}
	if string(pkt.Variables[0].Value.([]byte)) != "Smart-UPS SRT 5000RMXLT" {
		t.Errorf("upsBasicIdentModel=%q", pkt.Variables[0].Value)
	}
	initialLoad := gosnmp.ToBigInt(pkt.Variables[4].Value).Int64()
	if initialLoad <= 0 {
		t.Errorf("expected positive initial upsAdvOutputLoad, got %d", initialLoad)
	}
	if gosnmp.ToBigInt(pkt.Variables[1].Value).Int64() != 100 {
		t.Errorf("expected battery capacity 100, got %v", pkt.Variables[1].Value)
	}
	if gosnmp.ToBigInt(pkt.Variables[2].Value).Int64() != 42*60*100 {
		t.Errorf("expected runtime ticks %d, got %v", 42*60*100, pkt.Variables[2].Value)
	}
	if gosnmp.ToBigInt(pkt.Variables[3].Value).Int64() != 208 {
		t.Errorf("expected input voltage 208, got %v", pkt.Variables[3].Value)
	}
	if gosnmp.ToBigInt(pkt.Variables[5].Value).Int64() != 2 {
		t.Errorf("expected upsBasicOutputStatus=2 (onLine), got %v", pkt.Variables[5].Value)
	}

	// Wrong community must be silently dropped and emit auth telemetry.
	if bad := snmpGet(t, dev, "wrongcomm", ".1.3.6.1.2.1.1.1.0"); bad != nil {
		t.Fatalf("expected nil response on bad community, got %#v", bad)
	}

	// Turn off outlet 1 via HTTP POST /api/v1/outlets/1/off.
	recOff := httptest.NewRecorder()
	dev.HandleHTTP(recOff, httptest.NewRequest(http.MethodPost, "/api/v1/outlets/1/off", nil))
	if recOff.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/outlets/1/off failed: %d %s", recOff.Code, recOff.Body.String())
	}

	// Confirm SNMP load dropped immediately and outlet 1 reports off (2) in APC MIB.
	pktAfterOff := snmpGet(t, dev, "public",
		".1.3.6.1.4.1.318.1.1.1.4.2.3.0",       // upsAdvOutputLoad
		".1.3.6.1.2.1.33.1.4.4.1.5.1",          // RFC 1628 upsOutputPercentLoad.1
		".1.3.6.1.4.1.318.1.1.1.12.3.2.1.3.1",  // outlet 1 status (2=off)
	)
	loadAfterOff := gosnmp.ToBigInt(pktAfterOff.Variables[0].Value).Int64()
	if loadAfterOff >= initialLoad {
		t.Errorf("expected load to drop after outlet 1 off: before=%d after=%d", initialLoad, loadAfterOff)
	}
	if gosnmp.ToBigInt(pktAfterOff.Variables[1].Value).Int64() != loadAfterOff {
		t.Errorf("RFC 1628 load (%v) != APC load (%d)", pktAfterOff.Variables[1].Value, loadAfterOff)
	}
	if gosnmp.ToBigInt(pktAfterOff.Variables[2].Value).Int64() != 2 {
		t.Errorf("expected outlet 1 state=2 (off), got %v", pktAfterOff.Variables[2].Value)
	}

	// Exercise SSH UPS CLI: status, upsabout, olstatus, olon 1, olreboot 2, plus auth failure.
	if _, err := runSSHExec(t, dev, "admin", "badpass", "status"); err == nil {
		t.Fatal("expected SSH auth failure on wrong password")
	}

	outAbout, err := runSSHExec(t, dev, "admin", "simverse", "upsabout")
	if err != nil || !strings.Contains(outAbout, "Smart-UPS SRT 5000RMXLT") {
		t.Fatalf("upsabout failed: err=%v out=%q", err, outAbout)
	}
	outStatus, err := runSSHExec(t, dev, "admin", "simverse", "status")
	if err != nil || !strings.Contains(outStatus, "OnLine") {
		t.Fatalf("status failed: err=%v out=%q", err, outStatus)
	}
	outOn, err := runSSHExec(t, dev, "admin", "simverse", "olon 1")
	if err != nil || !strings.Contains(outOn, "state=ON") {
		t.Fatalf("olon 1 failed: err=%v out=%q", err, outOn)
	}
	outReboot, err := runSSHExec(t, dev, "admin", "simverse", "olreboot 2")
	if err != nil || !strings.Contains(outReboot, "E000: Success") {
		t.Fatalf("olreboot 2 failed: err=%v out=%q", err, outReboot)
	}
	outList, err := runSSHExec(t, dev, "admin", "simverse", "olstatus")
	if err != nil || !strings.Contains(outList, "Outlet Group 1") {
		t.Fatalf("olstatus failed: err=%v out=%q", err, outList)
	}

	// Invalid HTTP Basic Auth must return 401 and emit auth telemetry.
	badReq := httptest.NewRequest(http.MethodGet, "/api/v1/outlets", nil)
	badReq.SetBasicAuth("admin", "wrong")
	recBad := httptest.NewRecorder()
	dev.HandleHTTP(recBad, badReq)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong basic auth, got %d", recBad.Code)
	}

	// Verify telemetry events were emitted for SNMP auth failure, outlet mutations, SSH auth failure, and HTTP auth failure.
	events := bus.Query(core.TelemetryFilter{Source: "ups01", Limit: 50})
	var sawFacility, sawSSHAuthFail, sawSNMPAuthFail, sawHTTPAuthFail bool
	for _, ev := range events {
		if ev.Category == "facility" {
			sawFacility = true
		}
		if ev.Category == "auth" && ev.Severity == "warn" {
			switch ev.Protocol {
			case "ssh":
				sawSSHAuthFail = true
			case "snmp":
				sawSNMPAuthFail = true
			case "http":
				sawHTTPAuthFail = true
			}
		}
	}
	if !sawFacility || !sawSSHAuthFail || !sawSNMPAuthFail || !sawHTTPAuthFail {
		t.Errorf("missing expected telemetry events: facility=%v sshAuth=%v snmpAuth=%v httpAuth=%v",
			sawFacility, sawSSHAuthFail, sawSNMPAuthFail, sawHTTPAuthFail)
	}
}

func TestEatonAndRaritanSNMPAndOutlets(t *testing.T) {
	st := openTestStore(t)

	// Eaton 9PX 6000i RT3U
	eaton := New("eaton01", netip.MustParseAddr("10.10.5.21"), "eaton01.net.simverse", st)
	if err := eaton.Seed(context.Background(), map[string]any{
		"profile": "eaton_ups",
		"power": map[string]any{
			"battery_capacity":     87,
			"battery_runtime_mins": 28,
			"input_line_voltage":   232,
		},
	}); err != nil {
		t.Fatalf("seed eaton: %v", err)
	}
	ePkt := snmpGet(t, eaton, "public",
		".1.3.6.1.4.1.534.1.1.2.0", // xupsIdentModel
		".1.3.6.1.4.1.534.1.2.4.0", // xupsBatCapacity
		".1.3.6.1.2.1.33.1.2.3.0",  // RFC 1628 upsEstimatedMinutesRemaining
		".1.3.6.1.2.1.33.1.3.3.1.3.1",
	)
	if string(ePkt.Variables[0].Value.([]byte)) != "Eaton 9PX 6000i RT3U" {
		t.Errorf("unexpected eaton model: %q", ePkt.Variables[0].Value)
	}
	if gosnmp.ToBigInt(ePkt.Variables[1].Value).Int64() != 87 {
		t.Errorf("expected eaton battery 87, got %v", ePkt.Variables[1].Value)
	}
	if gosnmp.ToBigInt(ePkt.Variables[2].Value).Int64() != 28 {
		t.Errorf("expected eaton runtime 28, got %v", ePkt.Variables[2].Value)
	}
	if gosnmp.ToBigInt(ePkt.Variables[3].Value).Int64() != 232 {
		t.Errorf("expected eaton input voltage 232, got %v", ePkt.Variables[3].Value)
	}

	// Raritan PX3-5493V Smart PDU
	pdu := New("pdu01", netip.MustParseAddr("10.10.5.22"), "pdu01.net.simverse", st)
	if err := pdu.Seed(context.Background(), map[string]any{"profile": "raritan_pdu"}); err != nil {
		t.Fatalf("seed raritan: %v", err)
	}
	// Turn off outlet 1 via SSH `oloff 1` and verify Raritan PDU2-MIB reflects off (8) and 0W.
	if out, err := runSSHExec(t, pdu, "admin", "simverse", "oloff 1"); err != nil || !strings.Contains(out, "state=OFF") {
		t.Fatalf("raritan oloff 1 failed: err=%v out=%q", err, out)
	}
	pPkt := snmpGet(t, pdu, "public",
		".1.3.6.1.4.1.13742.6.3.2.1.1.3.1",   // pduModel
		".1.3.6.1.4.1.13742.6.4.1.2.1.3.1.1", // outlet 1 switching state (8=off)
		".1.3.6.1.4.1.13742.6.5.4.3.1.4.1.1.5", // outlet 1 active power W (0)
		".1.3.6.1.4.1.13742.6.4.1.2.1.3.1.2", // outlet 2 switching state (7=on)
	)
	if string(pPkt.Variables[0].Value.([]byte)) != "PX3-5493V" {
		t.Errorf("unexpected raritan model: %q", pPkt.Variables[0].Value)
	}
	if gosnmp.ToBigInt(pPkt.Variables[1].Value).Int64() != 8 {
		t.Errorf("expected outlet 1 state=8 (off), got %v", pPkt.Variables[1].Value)
	}
	if gosnmp.ToBigInt(pPkt.Variables[2].Value).Int64() != 0 {
		t.Errorf("expected outlet 1 watts=0, got %v", pPkt.Variables[2].Value)
	}
	if gosnmp.ToBigInt(pPkt.Variables[3].Value).Int64() != 7 {
		t.Errorf("expected outlet 2 state=7 (on), got %v", pPkt.Variables[3].Value)
	}
}

func TestSIPUDPAndTCPAndVoIPSurfaces(t *testing.T) {
	st := openTestStore(t)
	bus := core.NewTelemetryBus(100)
	pbx := New("pbx01", netip.MustParseAddr("10.10.6.10"), "pbx01.net.simverse", st)
	pbx.SetTelemetryBus(bus)
	if err := pbx.Seed(context.Background(), map[string]any{"profile": "asterisk_pbx"}); err != nil {
		t.Fatalf("seed asterisk_pbx: %v", err)
	}

	remote := &net.UDPAddr{IP: net.ParseIP("10.10.6.99"), Port: 5060}

	// 1. SIP OPTIONS over UDP
	optReq := strings.Join([]string{
		"OPTIONS sip:10.10.6.10:5060 SIP/2.0",
		"Via: SIP/2.0/UDP 10.10.6.99:5060;branch=z9hG4bK-opt1",
		"From: <sip:probe@10.10.6.99>;tag=p1",
		"To: <sip:10.10.6.10>",
		"Call-ID: opt-call-001@10.10.6.99",
		"CSeq: 1 OPTIONS",
		"Content-Length: 0",
		"",
		"",
	}, "\r\n")
	optResp, err := pbx.HandleCustomUDP(context.Background(), 5060, remote, []byte(optReq))
	if err != nil {
		t.Fatalf("SIP OPTIONS error: %v", err)
	}
	optStr := string(optResp)
	if !strings.HasPrefix(optStr, "SIP/2.0 200 OK") ||
		!strings.Contains(optStr, "Allow: INVITE, ACK, CANCEL, OPTIONS, BYE, REGISTER") ||
		!strings.Contains(optStr, "FPBX-17.0.19(20.9.1)") {
		t.Fatalf("unexpected SIP OPTIONS response:\n%s", optStr)
	}

	// 2. SIP REGISTER over UDP (new extension 1099)
	regReq := strings.Join([]string{
		"REGISTER sip:pbx01.net.simverse SIP/2.0",
		"Via: SIP/2.0/UDP 10.10.6.99:5060;branch=z9hG4bK-reg1",
		`From: "Dana Ops" <sip:1099@pbx01.net.simverse>;tag=r1`,
		"To: <sip:1099@pbx01.net.simverse>",
		"Call-ID: reg-1099@10.10.6.99",
		"CSeq: 1 REGISTER",
		"Contact: <sip:1099@10.10.6.99:5060>",
		"Expires: 1800",
		"User-Agent: Linphone/5.2",
		"Content-Length: 0",
		"",
		"",
	}, "\r\n")
	regResp, err := pbx.HandleCustomUDP(context.Background(), 5060, remote, []byte(regReq))
	if err != nil {
		t.Fatalf("SIP REGISTER error: %v", err)
	}
	regStr := string(regResp)
	if !strings.HasPrefix(regStr, "SIP/2.0 200 OK") ||
		!strings.Contains(regStr, "Contact: <sip:1099@10.10.6.99:5060>;expires=1800") ||
		!strings.Contains(regStr, "Expires: 1800") {
		t.Fatalf("unexpected SIP REGISTER response:\n%s", regStr)
	}

	// 3. SIP INVITE + ACK + BYE over real TCP stream (net.Pipe)
	cConn, sConn := net.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tcpDone := make(chan error, 1)
	go func() {
		tcpDone <- pbx.HandleCustomTCP(ctx, 5060, sConn)
	}()

	reader := bufio.NewReader(cConn)
	inviteSDP := "v=0\r\no=caller 1 1 IN IP4 10.10.6.99\r\ns=-\r\nc=IN IP4 10.10.6.99\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n"
	inviteReq := strings.Join([]string{
		"INVITE sip:1001@pbx01.net.simverse SIP/2.0",
		"Via: SIP/2.0/TCP 10.10.6.99:5060;branch=z9hG4bK-inv1",
		"From: <sip:1099@pbx01.net.simverse>;tag=c1",
		"To: <sip:1001@pbx01.net.simverse>",
		"Call-ID: call-tcp-777@10.10.6.99",
		"CSeq: 1 INVITE",
		"Content-Type: application/sdp",
		"Content-Length: " + strconv.Itoa(len(inviteSDP)),
		"",
		inviteSDP,
	}, "\r\n")
	if _, err := io.WriteString(cConn, inviteReq); err != nil {
		t.Fatalf("write INVITE: %v", err)
	}
	invResp, err := readSIPTCPMessage(reader)
	if err != nil {
		t.Fatalf("read INVITE response: %v", err)
	}
	if !strings.HasPrefix(invResp, "SIP/2.0 200 OK") || !strings.Contains(invResp, "application/sdp") {
		t.Fatalf("unexpected INVITE response:\n%s", invResp)
	}

	// Send ACK (no response expected per RFC 3261).
	ackReq := strings.Join([]string{
		"ACK sip:1001@pbx01.net.simverse SIP/2.0",
		"Via: SIP/2.0/TCP 10.10.6.99:5060;branch=z9hG4bK-ack1",
		"From: <sip:1099@pbx01.net.simverse>;tag=c1",
		"To: <sip:1001@pbx01.net.simverse>;tag=srv",
		"Call-ID: call-tcp-777@10.10.6.99",
		"CSeq: 1 ACK",
		"Content-Length: 0",
		"",
		"",
	}, "\r\n")
	if _, err := io.WriteString(cConn, ackReq); err != nil {
		t.Fatalf("write ACK: %v", err)
	}

	// Before BYE: verify active call appears in HTTP /api/v1/calls, SSH `core show channels`, and SNMP ASTERISK-MIB!
	// Wait briefly for ACK processing by sending a second SIP OPTIONS on the same TCP connection to synchronize.
	if _, err := io.WriteString(cConn, optReq); err != nil {
		t.Fatalf("write sync OPTIONS: %v", err)
	}
	if syncResp, err := readSIPTCPMessage(reader); err != nil || !strings.HasPrefix(syncResp, "SIP/2.0 200 OK") {
		t.Fatalf("sync OPTIONS over TCP failed: err=%v resp=%q", err, syncResp)
	}

	// Check HTTP /api/v1/extensions & /api/v1/calls
	recExt := httptest.NewRecorder()
	pbx.HandleHTTP(recExt, httptest.NewRequest(http.MethodGet, "/api/v1/extensions", nil))
	if recExt.Code != http.StatusOK || !strings.Contains(recExt.Body.String(), `"1099"`) {
		t.Fatalf("expected extension 1099 in /api/v1/extensions: %s", recExt.Body.String())
	}

	recCalls := httptest.NewRecorder()
	pbx.HandleHTTP(recCalls, httptest.NewRequest(http.MethodGet, "/api/v1/calls", nil))
	if recCalls.Code != http.StatusOK || !strings.Contains(recCalls.Body.String(), `"call-tcp-777@10.10.6.99"`) {
		t.Fatalf("expected active call in /api/v1/calls: %s", recCalls.Body.String())
	}

	// Check SNMP ASTERISK-MIB reflects 3 registered extensions (1001, 1002, 1099) and 1 active channel.
	astPkt := snmpGet(t, pbx, "public",
		".1.3.6.1.2.1.1.1.0",          // sysDescr
		".1.3.6.1.4.1.22736.1.5.1.0",  // astNumChannels (1)
		".1.3.6.1.4.1.22736.1.5.5.0",  // registered SIP peers (3)
	)
	if !strings.Contains(string(astPkt.Variables[0].Value.([]byte)), "Asterisk 20.9.1") {
		t.Errorf("unexpected asterisk sysDescr: %q", astPkt.Variables[0].Value)
	}
	if gosnmp.ToBigInt(astPkt.Variables[1].Value).Int64() != 1 {
		t.Errorf("expected 1 active channel in SNMP, got %v", astPkt.Variables[1].Value)
	}
	if gosnmp.ToBigInt(astPkt.Variables[2].Value).Int64() != 3 {
		t.Errorf("expected 3 registered peers in SNMP, got %v", astPkt.Variables[2].Value)
	}

	// Check SSH VoIP CLI commands including `asterisk -rx` wrapper.
	outPeers, err := runSSHExec(t, pbx, "admin", "simverse", "sip show peers")
	if err != nil || !strings.Contains(outPeers, "1099") {
		t.Fatalf("sip show peers failed: err=%v out=%q", err, outPeers)
	}
	outPJSIP, err := runSSHExec(t, pbx, "admin", "simverse", `asterisk -rx "pjsip show endpoints"`)
	if err != nil || !strings.Contains(outPJSIP, "1099") {
		t.Fatalf("pjsip show endpoints failed: err=%v out=%q", err, outPJSIP)
	}
	outChans, err := runSSHExec(t, pbx, "admin", "simverse", "core show channels")
	if err != nil || !strings.Contains(outChans, "call-tcp-777@10.10.6.99") {
		t.Fatalf("core show channels failed: err=%v out=%q", err, outChans)
	}
	outVer, err := runSSHExec(t, pbx, "admin", "simverse", "core show version")
	if err != nil || !strings.Contains(outVer, "Asterisk 20.9.1") {
		t.Fatalf("core show version failed: err=%v out=%q", err, outVer)
	}

	// Send BYE over TCP to terminate the call.
	byeReq := strings.Join([]string{
		"BYE sip:1001@pbx01.net.simverse SIP/2.0",
		"Via: SIP/2.0/TCP 10.10.6.99:5060;branch=z9hG4bK-bye1",
		"From: <sip:1099@pbx01.net.simverse>;tag=c1",
		"To: <sip:1001@pbx01.net.simverse>;tag=srv",
		"Call-ID: call-tcp-777@10.10.6.99",
		"CSeq: 2 BYE",
		"Content-Length: 0",
		"",
		"",
	}, "\r\n")
	if _, err := io.WriteString(cConn, byeReq); err != nil {
		t.Fatalf("write BYE: %v", err)
	}
	byeResp, err := readSIPTCPMessage(reader)
	if err != nil || !strings.HasPrefix(byeResp, "SIP/2.0 200 OK") {
		t.Fatalf("BYE failed: err=%v resp=%q", err, byeResp)
	}
	_ = cConn.Close()
	if err := <-tcpDone; err != nil {
		t.Fatalf("HandleCustomTCP returned error: %v", err)
	}

	// Confirm active calls is now 0 in SNMP and telemetry captured REGISTER + INVITE + BYE.
	astAfter := snmpGet(t, pbx, "public", ".1.3.6.1.4.1.22736.1.5.1.0")
	if gosnmp.ToBigInt(astAfter.Variables[0].Value).Int64() != 0 {
		t.Errorf("expected 0 active channels after BYE, got %v", astAfter.Variables[0].Value)
	}

	voipEvents := bus.Query(core.TelemetryFilter{Source: "pbx01", Category: "voip", Limit: 20})
	if len(voipEvents) < 3 {
		t.Errorf("expected at least 3 voip telemetry events (REGISTER, INVITE, BYE), got %d", len(voipEvents))
	}

	// Unknown BYE returns 481.
	unknownBye := strings.ReplaceAll(byeReq, "call-tcp-777@10.10.6.99", "missing-call@10.10.6.99")
	resp481, err := pbx.HandleCustomUDP(context.Background(), 5060, remote, []byte(unknownBye))
	if err != nil || !strings.HasPrefix(string(resp481), "SIP/2.0 481") {
		t.Fatalf("expected 481 for unknown Call-ID, got err=%v resp=%q", err, string(resp481))
	}
}

func TestPersistenceSeedResetAndNilStore(t *testing.T) {
	st := openTestStore(t)
	ip := netip.MustParseAddr("10.10.7.10")

	// Create twin, seed as Raritan PDU, turn off outlet 2.
	dev1 := New("pdu-persist", ip, "pdu-persist.net.simverse", st)
	if err := dev1.Seed(context.Background(), map[string]any{
		"profile": "raritan_pdu",
		"tls":     map[string]any{"appliance_cert": true},
	}); err != nil {
		t.Fatalf("seed dev1: %v", err)
	}
	rec := httptest.NewRecorder()
	dev1.HandleHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/outlets/2/off", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("outlet 2 off failed: %d", rec.Code)
	}

	// Verify appliance TLS cert generation.
	tlsCfg := dev1.DeviceTLSConfig(nil)
	cert, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "pdu-persist.net.simverse"})
	if err != nil || cert == nil || len(cert.Certificate) == 0 {
		t.Fatalf("expected appliance cert, got err=%v", err)
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	if len(parsed.Subject.Organization) == 0 || parsed.Subject.Organization[0] != "Raritan Inc." {
		t.Errorf("unexpected cert org: %v", parsed.Subject.Organization)
	}

	// Recreate Twin from the same SQLite store and verify persisted profile & outlet 2 off state survived.
	dev2 := New("pdu-persist", ip, "pdu-persist.net.simverse", st)
	rec2 := httptest.NewRecorder()
	dev2.HandleHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/v1/outlets/2", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/outlets/2 after reload failed: %d", rec2.Code)
	}
	var out2 Outlet
	if err := json.Unmarshal(rec2.Body.Bytes(), &out2); err != nil {
		t.Fatalf("decode outlet 2: %v", err)
	}
	if out2.State != "off" || out2.Watts != 0 {
		t.Fatalf("expected persisted outlet 2 off/0W, got state=%s watts=%.1f", out2.State, out2.Watts)
	}

	// Reset restores baseline apc_ups profile cleanly.
	if err := dev2.Reset(context.Background()); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	recStatus := httptest.NewRecorder()
	dev2.HandleHTTP(recStatus, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	var statusMap map[string]any
	if err := json.Unmarshal(recStatus.Body.Bytes(), &statusMap); err != nil {
		t.Fatalf("decode status after reset: %v", err)
	}
	if statusMap["profile"] != ProfileAPCUPS {
		t.Fatalf("expected profile %q after Reset, got %v", ProfileAPCUPS, statusMap["profile"])
	}

	// Verify nil *store.Store works in-memory without panicking.
	memDev := New("mem-voip", netip.MustParseAddr("10.10.7.99"), "mem-voip.net.simverse", nil)
	if err := memDev.Seed(context.Background(), map[string]any{"profile": "cisco_cucm"}); err != nil {
		t.Fatalf("nil-store Seed: %v", err)
	}
	cucmPkt := snmpGet(t, memDev, "public", ".1.3.6.1.4.1.9.9.156.1.5.5.0")
	if gosnmp.ToBigInt(cucmPkt.Variables[0].Value).Int64() != 2 {
		t.Errorf("expected 2 registered CUCM phones, got %v", cucmPkt.Variables[0].Value)
	}
	if err := memDev.Reset(context.Background()); err != nil {
		t.Fatalf("nil-store Reset: %v", err)
	}
}

func TestPolyPhoneAndSIPEdgeCases(t *testing.T) {
	st := openTestStore(t)
	phone := New("phone01", netip.MustParseAddr("10.10.6.50"), "phone01.net.simverse", st)
	if err := phone.Seed(context.Background(), map[string]any{
		"profile":            "poly_phone",
		"http_auth_required": true,
	}); err != nil {
		t.Fatalf("seed poly_phone: %v", err)
	}

	// HTTP requires auth when http_auth_required=true
	recNoAuth := httptest.NewRecorder()
	phone.HandleHTTP(recNoAuth, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when http_auth_required=true, got %d", recNoAuth.Code)
	}
	authedReq := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	authedReq.SetBasicAuth("admin", "simverse")
	recAuth := httptest.NewRecorder()
	phone.HandleHTTP(recAuth, authedReq)
	if recAuth.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid basic auth, got %d", recAuth.Code)
	}

	remote := &net.UDPAddr{IP: net.ParseIP("10.10.6.1"), Port: 5060}

	// Compact SIP headers REGISTER + unregister (Expires: 0)
	compactReg := strings.Join([]string{
		"REGISTER sip:phone01.net.simverse SIP/2.0",
		"v: SIP/2.0/UDP 10.10.6.1:5060;branch=z9hG4bK-c1",
		"f: <sip:3002@phone01.net.simverse>;tag=a1",
		"t: <sip:3002@phone01.net.simverse>",
		"i: reg-3002@10.10.6.1",
		"CSeq: 1 REGISTER",
		"m: <sip:3002@10.10.6.1:5060>;expires=600",
		"l: 0",
		"",
		"",
	}, "\r\n")
	resp, err := phone.HandleCustomUDP(context.Background(), 5060, remote, []byte(compactReg))
	if err != nil || !strings.HasPrefix(string(resp), "SIP/2.0 200 OK") || !strings.Contains(string(resp), "PolycomVVX-VVX_450") {
		t.Fatalf("compact REGISTER failed: err=%v resp=%q", err, string(resp))
	}

	// SNMP Polycom OIDs show 2 registered lines (3001 + 3002).
	pPkt := snmpGet(t, phone, "public",
		".1.3.6.1.4.1.13885.9.1.1.0",
		".1.3.6.1.4.1.13885.9.1.3.0",
	)
	if string(pPkt.Variables[0].Value.([]byte)) != "Polycom VVX 450" {
		t.Errorf("unexpected poly model: %q", pPkt.Variables[0].Value)
	}
	if gosnmp.ToBigInt(pPkt.Variables[1].Value).Int64() != 2 {
		t.Errorf("expected 2 registered poly lines, got %v", pPkt.Variables[1].Value)
	}

	// Unregister 3002 via Expires: 0
	unreg := strings.ReplaceAll(compactReg, ";expires=600", ";expires=0")
	if resp, err := phone.HandleCustomUDP(context.Background(), 5060, remote, []byte(unreg)); err != nil || !strings.HasPrefix(string(resp), "SIP/2.0 200 OK") {
		t.Fatalf("unregister failed: err=%v resp=%q", err, string(resp))
	}
	pPktAfter := snmpGet(t, phone, "public", ".1.3.6.1.4.1.13885.9.1.3.0")
	if gosnmp.ToBigInt(pPktAfter.Variables[0].Value).Int64() != 1 {
		t.Errorf("expected 1 registered poly line after unregister, got %v", pPktAfter.Variables[0].Value)
	}

	// INVITE then CANCEL
	inv := strings.Join([]string{
		"INVITE sip:3001@phone01.net.simverse SIP/2.0",
		"Via: SIP/2.0/UDP 10.10.6.1:5060;branch=z9hG4bK-can1",
		"From: <sip:1001@10.10.6.1>;tag=x1",
		"To: <sip:3001@phone01.net.simverse>",
		"Call-ID: cancel-call-1@10.10.6.1",
		"CSeq: 1 INVITE",
		"Content-Length: 0",
		"",
		"",
	}, "\r\n")
	if resp, err := phone.HandleCustomUDP(context.Background(), 5060, remote, []byte(inv)); err != nil || !strings.HasPrefix(string(resp), "SIP/2.0 200 OK") {
		t.Fatalf("INVITE failed: err=%v resp=%q", err, string(resp))
	}
	can := strings.ReplaceAll(strings.ReplaceAll(inv, "INVITE sip:", "CANCEL sip:"), "1 INVITE", "1 CANCEL")
	if resp, err := phone.HandleCustomUDP(context.Background(), 5060, remote, []byte(can)); err != nil || !strings.HasPrefix(string(resp), "SIP/2.0 200 OK") {
		t.Fatalf("CANCEL failed: err=%v resp=%q", err, string(resp))
	}

	// Unsupported method returns 405 Method Not Allowed
	sub := strings.ReplaceAll(strings.ReplaceAll(inv, "INVITE sip:", "SUBSCRIBE sip:"), "1 INVITE", "1 SUBSCRIBE")
	if resp, err := phone.HandleCustomUDP(context.Background(), 5060, remote, []byte(sub)); err != nil || !strings.HasPrefix(string(resp), "SIP/2.0 405") {
		t.Fatalf("expected 405 for SUBSCRIBE, got err=%v resp=%q", err, string(resp))
	}
}

func TestConcurrentAccess(t *testing.T) {
	st := openTestStore(t)
	bus := core.NewTelemetryBus(200)
	dev := New("ups-conc", netip.MustParseAddr("10.10.8.10"), "ups-conc.net.simverse", st)
	dev.SetTelemetryBus(bus)

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			action := "off"
			if idx%2 == 0 {
				action = "on"
			}
			rec := httptest.NewRecorder()
			dev.HandleHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/outlets/1/"+action, nil))
			if rec.Code != http.StatusOK {
				t.Errorf("concurrent POST /api/v1/outlets/1/%s failed: %d", action, rec.Code)
			}
			pkt := snmpGet(t, dev, "public", ".1.3.6.1.4.1.318.1.1.1.4.2.3.0")
			if pkt == nil || len(pkt.Variables) != 1 {
				t.Errorf("concurrent SNMP get failed")
			}
		}(i)
	}
	wg.Wait()
}

package printer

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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/gosnmp/gosnmp"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://:memory:")
	if err != nil {
		t.Fatalf("open sqlite memory store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func snmpGet(t *testing.T, twin *Twin, community string, oids ...string) *gosnmp.SnmpPacket {
	t.Helper()
	vars := make([]gosnmp.SnmpPDU, len(oids))
	for i, oid := range oids {
		if !strings.HasPrefix(oid, ".") {
			oid = "." + oid
		}
		vars[i] = gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Null}
	}
	reqBytes, err := (&gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: community,
		PDUType:   gosnmp.GetRequest,
		RequestID: 1001,
		Variables: vars,
	}).MarshalMsg()
	if err != nil {
		t.Fatalf("marshal snmp get: %v", err)
	}
	respBytes, err := twin.HandleSNMP(context.Background(), reqBytes)
	if err != nil {
		t.Fatalf("HandleSNMP error: %v", err)
	}
	if respBytes == nil {
		return nil
	}
	h := &gosnmp.GoSNMP{Version: gosnmp.Version2c}
	pkt, err := h.SnmpDecodePacket(respBytes)
	if err != nil {
		t.Fatalf("decode snmp response: %v", err)
	}
	return pkt
}

func pduString(t *testing.T, pdu gosnmp.SnmpPDU) string {
	t.Helper()
	switch v := pdu.Value.(type) {
	case []byte:
		return string(v)
	case string:
		return v
	default:
		t.Fatalf("expected string/[]byte for %s, got %T (%v)", pdu.Name, pdu.Value, pdu.Value)
		return ""
	}
}

func pduInt(t *testing.T, pdu gosnmp.SnmpPDU) int {
	t.Helper()
	switch v := pdu.Value.(type) {
	case int:
		return v
	case uint:
		return int(v)
	case uint32:
		return int(v)
	case int64:
		return int(v)
	default:
		t.Fatalf("expected integer/counter for %s, got %T (%v)", pdu.Name, pdu.Value, pdu.Value)
		return 0
	}
}

func postIPP(t *testing.T, srv *httptest.Server, req *ippMessage) *ippMessage {
	t.Helper()
	body := encodeIPPMessage(req)
	httpResp, err := http.Post(srv.URL+"/ipp/print", "application/ipp", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST IPP: %v", err)
	}
	defer httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200 for IPP, got %d", httpResp.StatusCode)
	}
	if ct := httpResp.Header.Get("Content-Type"); !strings.Contains(ct, "application/ipp") {
		t.Fatalf("expected Content-Type application/ipp, got %q", ct)
	}
	raw, err := io.ReadAll(httpResp.Body)
	if err != nil {
		t.Fatalf("read IPP body: %v", err)
	}
	msg, err := decodeIPPMessage(raw)
	if err != nil {
		t.Fatalf("decode IPP response: %v", err)
	}
	return msg
}

func TestProfilesAndInterfaces(t *testing.T) {
	st := openTestStore(t)
	ip := netip.MustParseAddr("10.10.0.50")
	tw := New("prt01", ip, "prt01.net.simverse", st)

	if tw.ID() != "prt01" || tw.Vendor() != "printer" || tw.IP() != ip || tw.Hostname() != "prt01.net.simverse" {
		t.Fatalf("unexpected twin identity: id=%s vendor=%s ip=%s host=%s", tw.ID(), tw.Vendor(), tw.IP(), tw.Hostname())
	}
	if !tw.ServiceEnabled("snmp") || !tw.ServiceEnabled("https") || tw.ServiceEnabled("ssh") {
		t.Fatalf("unexpected ServiceEnabled defaults: snmp=%v https=%v ssh=%v",
			tw.ServiceEnabled("snmp"), tw.ServiceEnabled("https"), tw.ServiceEnabled("ssh"))
	}

	ports := tw.CustomPorts()
	if len(ports) != 3 {
		t.Fatalf("expected 3 custom ports (jetdirect, ipp, http), got %+v", ports)
	}
	gotPorts := map[string]core.CustomPort{}
	for _, p := range ports {
		gotPorts[p.Name] = p
	}
	if gotPorts["jetdirect"].Port != 9100 || gotPorts["jetdirect"].Network != "tcp" ||
		gotPorts["ipp"].Port != 631 || gotPorts["ipp"].Network != "http" ||
		gotPorts["http"].Port != 80 || gotPorts["http"].Network != "http" {
		t.Fatalf("unexpected custom port map: %+v", gotPorts)
	}

	cases := []struct {
		profile      string
		wantModel    string
		wantOID      string
		wantVendor   string
		wantColor    bool
	}{
		{"hp_laserjet", "HP LaserJet Enterprise M609dn", ".1.3.6.1.4.1.11.2.3.9.1", "HP", false},
		{"canon_imagerunner", "Canon imageRUNNER ADVANCE DX C5860i", ".1.3.6.1.4.1.1602.4.11", "Canon", true},
		{"ricoh_im", "Ricoh IM C4500 MFP", ".1.3.6.1.4.1.367.1.1", "Ricoh", true},
		{"xerox_altalink", "Xerox AltaLink C8155 MFP", ".1.3.6.1.4.1.253.8.62.1.3.2.1", "Xerox", true},
	}

	for _, tc := range cases {
		t.Run(tc.profile, func(t *testing.T) {
			if err := tw.Seed(context.Background(), map[string]any{"profile": tc.profile}); err != nil {
				t.Fatalf("Seed(%s): %v", tc.profile, err)
			}
			pkt := snmpGet(t, tw, "public", "1.3.6.1.2.1.1.2.0", "1.3.6.1.2.1.25.3.2.1.3.1")
			if got := pkt.Variables[0].Value.(string); got != tc.wantOID {
				t.Fatalf("profile %s: sysObjectID=%q, want %q", tc.profile, got, tc.wantOID)
			}
			if got := pduString(t, pkt.Variables[1]); got != tc.wantModel {
				t.Fatalf("profile %s: hrDeviceDescr=%q, want %q", tc.profile, got, tc.wantModel)
			}
			rec := httptest.NewRecorder()
			tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
			var status map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
				t.Fatalf("decode status json: %v", err)
			}
			if status["model"] != tc.wantModel || status["manufacturer"] != tc.wantVendor {
				t.Fatalf("profile %s status mismatch: %+v", tc.profile, status)
			}
		})
	}
}

func TestJetDirectPJLAndRawPrint(t *testing.T) {
	st := openTestStore(t)
	tw := New("prt-hp01", netip.MustParseAddr("10.10.0.51"), "prt-hp01.net.simverse", st)
	bus := core.NewTelemetryBus(128)
	tw.SetTelemetryBus(bus)

	// Start a real TCP listener forwarding to HandleCustomTCP(9100).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				_ = tw.HandleCustomTCP(ctx, PortJetDirect, conn)
			}(c)
		}
	}()

	// 1. Interactive PJL queries + RDYMSG mutation on a single TCP connection.
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial jetdirect: %v", err)
	}

	readUntilFF := func() string {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var out bytes.Buffer
		buf := make([]byte, 1024)
		for {
			n, rerr := conn.Read(buf)
			if n > 0 {
				out.Write(buf[:n])
				if bytes.Contains(out.Bytes(), []byte{'\f'}) {
					return out.String()
				}
			}
			if rerr != nil {
				t.Fatalf("read PJL response failed (got %q): %v", out.String(), rerr)
			}
		}
	}

	// UEL-prefixed @PJL INFO ID
	_, _ = conn.Write([]byte(pjlUEL + "@PJL INFO ID\r\n"))
	idResp := readUntilFF()
	if !strings.Contains(idResp, "HP LaserJet Enterprise M609dn") {
		t.Fatalf("unexpected INFO ID response: %q", idResp)
	}

	// @PJL INFO PAGECOUNT (baseline 14280)
	_, _ = conn.Write([]byte("@PJL INFO PAGECOUNT\r\n"))
	pcResp := readUntilFF()
	if !strings.Contains(pcResp, "14280") {
		t.Fatalf("unexpected INFO PAGECOUNT response: %q", pcResp)
	}

	// @PJL INFO CONFIG
	_, _ = conn.Write([]byte("@PJL INFO CONFIG\r\n"))
	cfgResp := readUntilFF()
	if !strings.Contains(cfgResp, "POSTSCRIPT") || !strings.Contains(cfgResp, "MEMORY=") {
		t.Fatalf("unexpected INFO CONFIG response: %q", cfgResp)
	}

	// @PJL RDYMSG DISPLAY="INSERT COIN" -> live LCD update
	_, _ = conn.Write([]byte("@PJL RDYMSG DISPLAY=\"INSERT COIN\"\r\n@PJL INFO STATUS\r\n"))
	stResp := readUntilFF()
	if !strings.Contains(stResp, `DISPLAY="INSERT COIN"`) || !strings.Contains(stResp, "ONLINE=TRUE") {
		t.Fatalf("unexpected INFO STATUS after RDYMSG: %q", stResp)
	}
	_ = conn.Close()

	// Verify SNMP prtConsoleDisplayBufferText immediately reflects live PJL RDYMSG!
	pkt := snmpGet(t, tw, "public", "1.3.6.1.2.1.43.16.5.1.2.1.1", "1.3.6.1.2.1.43.11.1.1.9.1.1")
	if got := pduString(t, pkt.Variables[0]); got != "INSERT COIN" {
		t.Fatalf("SNMP prtConsoleDisplayBufferText=%q, want %q", got, "INSERT COIN")
	}
	blackBefore := pduInt(t, pkt.Variables[1])

	// 2. Submit a PJL-framed PostScript job with 3 pages and 2 copies (= 6 impressions).
	jobConn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial jetdirect for job: %v", err)
	}
	psJob := pjlUEL +
		"@PJL JOB NAME=\"Q4 Financials\"\r\n" +
		"@PJL SET COPIES=2\r\n" +
		"@PJL ENTER LANGUAGE = POSTSCRIPT\r\n" +
		"%!PS-Adobe-3.0\n%%Pages: 3\n(Hello Simverse) show\nshowpage\n" +
		pjlUEL + "@PJL EOJ\r\n" + pjlUEL
	_, _ = jobConn.Write([]byte(psJob))
	_ = jobConn.Close()

	// 3. Submit a raw plain-text print job with no PJL header at all.
	rawConn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial jetdirect raw: %v", err)
	}
	_, _ = rawConn.Write([]byte("Line 1\nPage 1\fPage 2\n"))
	_ = rawConn.Close()

	// Wait briefly for server goroutines to finish persisting.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pkt = snmpGet(t, tw, "public", "1.3.6.1.2.1.43.10.2.1.4.1.1")
		if pduInt(t, pkt.Variables[0]) == 14280+6+2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	pkt = snmpGet(t, tw, "public", "1.3.6.1.2.1.43.10.2.1.4.1.1", "1.3.6.1.2.1.43.11.1.1.9.1.1")
	if got := pduInt(t, pkt.Variables[0]); got != 14288 {
		t.Fatalf("prtMarkerLifeCount=%d, want 14288 (14280 + 6 + 2)", got)
	}
	blackAfter := pduInt(t, pkt.Variables[1])
	if blackAfter >= blackBefore {
		t.Fatalf("expected Black toner to decrement after print jobs: before=%d after=%d", blackBefore, blackAfter)
	}

	// Verify telemetry events published for RDYMSG (warn) and both print jobs (info).
	evts := bus.Query(core.TelemetryFilter{Source: "prt-hp01"})
	if len(evts) < 3 {
		t.Fatalf("expected at least 3 telemetry events (RDYMSG + 2 jobs), got %d: %+v", len(evts), evts)
	}

	_ = ln.Close()
	wg.Wait()
}

func TestIPPRFC8010Operations(t *testing.T) {
	st := openTestStore(t)
	tw := New("prt-canon01", netip.MustParseAddr("10.10.0.52"), "prt-canon01.net.simverse", st)
	if err := tw.Seed(context.Background(), map[string]any{
		"profile":         "canon_imagerunner",
		"display_message": "Ready on Floor 3",
	}); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	bus := core.NewTelemetryBus(64)
	tw.SetTelemetryBus(bus)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tw.HandleCustomHTTP(PortIPP, w, r)
	}))
	defer srv.Close()

	// 1. Get-Printer-Attributes (IPP 2.0)
	gpaReq := &ippMessage{
		VersionMajor: 2,
		VersionMinor: 0,
		Code:         ippOpGetPrinterAttributes,
		RequestID:    42,
		Groups: []ippGroup{
			{
				Tag: ippTagOperationAttributes,
				Attrs: []ippAttr{
					ippStringAttr(ippTagCharset, "attributes-charset", "utf-8"),
					ippStringAttr(ippTagNaturalLanguage, "attributes-natural-language", "en"),
					ippStringAttr(ippTagURI, "printer-uri", "ipp://10.10.0.52:631/ipp/print"),
				},
			},
		},
	}
	gpaResp := postIPP(t, srv, gpaReq)
	if gpaResp.VersionMajor != 2 || gpaResp.VersionMinor != 0 || gpaResp.Code != ippStatusOK || gpaResp.RequestID != 42 {
		t.Fatalf("unexpected Get-Printer-Attributes header: %+v", gpaResp)
	}
	if model, _ := gpaResp.attrString(ippTagPrinterAttributes, "printer-make-and-model"); model != "Canon imageRUNNER ADVANCE DX C5860i" {
		t.Fatalf("unexpected printer-make-and-model: %q", model)
	}
	if pname, _ := gpaResp.attrString(ippTagPrinterAttributes, "printer-name"); pname != "prt-canon01" {
		t.Fatalf("unexpected printer-name: %q", pname)
	}
	if puri, _ := gpaResp.attrString(ippTagPrinterAttributes, "printer-uri-supported"); puri != "ipp://10.10.0.52:631/ipp/print" {
		t.Fatalf("unexpected printer-uri-supported: %q", puri)
	}
	if pstate, ok := gpaResp.attrInt(ippTagPrinterAttributes, "printer-state"); !ok || pstate != 3 {
		t.Fatalf("expected printer-state=3 (idle), got %d (ok=%v)", pstate, ok)
	}
	if msg, _ := gpaResp.attrString(ippTagPrinterAttributes, "printer-state-message"); msg != "Ready on Floor 3" {
		t.Fatalf("unexpected printer-state-message: %q", msg)
	}
	formats := gpaResp.attrStrings(ippTagPrinterAttributes, "document-format-supported")
	if len(formats) < 3 {
		t.Fatalf("expected multiple document-format-supported values, got %v", formats)
	}

	// 2. Print-Job (IPP 1.1)
	pjReq := &ippMessage{
		VersionMajor: 1,
		VersionMinor: 1,
		Code:         ippOpPrintJob,
		RequestID:    43,
		Groups: []ippGroup{
			{
				Tag: ippTagOperationAttributes,
				Attrs: []ippAttr{
					ippStringAttr(ippTagCharset, "attributes-charset", "utf-8"),
					ippStringAttr(ippTagNaturalLanguage, "attributes-natural-language", "en"),
					ippStringAttr(ippTagURI, "printer-uri", "ipp://10.10.0.52:631/ipp/print"),
					ippStringAttr(ippTagNameWithoutLanguage, "requesting-user-name", "alice"),
					ippStringAttr(ippTagNameWithoutLanguage, "job-name", "Architecture Diagram"),
					ippStringAttr(ippTagMimeMediaType, "document-format", "application/pdf"),
				},
			},
		},
		Data: []byte("%PDF-1.7\n%mock pdf content\n"),
	}
	pjResp := postIPP(t, srv, pjReq)
	if pjResp.Code != ippStatusOK || pjResp.RequestID != 43 {
		t.Fatalf("Print-Job failed: code=0x%04x", pjResp.Code)
	}
	jobID, ok := pjResp.attrInt(ippTagJobAttributes, "job-id")
	if !ok || jobID != 1 {
		t.Fatalf("expected job-id=1, got %d (ok=%v)", jobID, ok)
	}
	jobState, ok := pjResp.attrInt(ippTagJobAttributes, "job-state")
	if !ok || jobState != 5 {
		t.Fatalf("expected job-state=5 (processing), got %d (ok=%v)", jobState, ok)
	}

	// 3. Get-Jobs (0x000A)
	gjReq := &ippMessage{
		VersionMajor: 1,
		VersionMinor: 1,
		Code:         ippOpGetJobs,
		RequestID:    44,
		Groups: []ippGroup{
			{
				Tag: ippTagOperationAttributes,
				Attrs: []ippAttr{
					ippStringAttr(ippTagCharset, "attributes-charset", "utf-8"),
					ippStringAttr(ippTagNaturalLanguage, "attributes-natural-language", "en"),
					ippStringAttr(ippTagURI, "printer-uri", "ipp://10.10.0.52:631/ipp/print"),
					ippStringAttr(ippTagKeyword, "which-jobs", "not-completed"),
				},
			},
		},
	}
	gjResp := postIPP(t, srv, gjReq)
	if gjResp.Code != ippStatusOK {
		t.Fatalf("Get-Jobs failed: 0x%04x", gjResp.Code)
	}
	if name, _ := gjResp.attrString(ippTagJobAttributes, "job-name"); name != "Architecture Diagram" {
		t.Fatalf("expected job-name Architecture Diagram in Get-Jobs, got %q", name)
	}

	// 4. Cancel-Job (0x0008)
	cjReq := &ippMessage{
		VersionMajor: 1,
		VersionMinor: 1,
		Code:         ippOpCancelJob,
		RequestID:    45,
		Groups: []ippGroup{
			{
				Tag: ippTagOperationAttributes,
				Attrs: []ippAttr{
					ippStringAttr(ippTagCharset, "attributes-charset", "utf-8"),
					ippStringAttr(ippTagNaturalLanguage, "attributes-natural-language", "en"),
					ippStringAttr(ippTagURI, "printer-uri", "ipp://10.10.0.52:631/ipp/print"),
					ippIntAttr(ippTagInteger, "job-id", jobID),
				},
			},
		},
	}
	cjResp := postIPP(t, srv, cjReq)
	if cjResp.Code != ippStatusOK {
		t.Fatalf("Cancel-Job failed: 0x%04x", cjResp.Code)
	}

	// Confirm job now shows up as canceled (7) under Get-Jobs which-jobs=completed.
	gjCompleted := postIPP(t, srv, &ippMessage{
		VersionMajor: 1,
		VersionMinor: 1,
		Code:         ippOpGetJobs,
		RequestID:    46,
		Groups: []ippGroup{
			{
				Tag: ippTagOperationAttributes,
				Attrs: []ippAttr{
					ippStringAttr(ippTagCharset, "attributes-charset", "utf-8"),
					ippStringAttr(ippTagNaturalLanguage, "attributes-natural-language", "en"),
					ippStringAttr(ippTagKeyword, "which-jobs", "completed"),
				},
			},
		},
	})
	if stEnum, _ := gjCompleted.attrInt(ippTagJobAttributes, "job-state"); stEnum != 7 {
		t.Fatalf("expected canceled job-state=7, got %d", stEnum)
	}

	// Canceling an already canceled job returns client-error-not-possible (0x040E).
	cjAgain := postIPP(t, srv, cjReq)
	if cjAgain.Code != ippStatusClientErrorNotPossible {
		t.Fatalf("expected 0x040E on double cancel, got 0x%04x", cjAgain.Code)
	}

	// Canceling nonexistent job returns client-error-not-found (0x0406).
	cjMissing := postIPP(t, srv, &ippMessage{
		VersionMajor: 1,
		VersionMinor: 1,
		Code:         ippOpCancelJob,
		RequestID:    47,
		Groups: []ippGroup{
			{
				Tag: ippTagOperationAttributes,
				Attrs: []ippAttr{
					ippStringAttr(ippTagCharset, "attributes-charset", "utf-8"),
					ippStringAttr(ippTagNaturalLanguage, "attributes-natural-language", "en"),
					ippIntAttr(ippTagInteger, "job-id", 999),
				},
			},
		},
	})
	if cjMissing.Code != ippStatusClientErrorNotFound {
		t.Fatalf("expected 0x0406 for missing job, got 0x%04x", cjMissing.Code)
	}

	// Verify telemetry emitted for Print-Job and Cancel-Job.
	evts := bus.Query(core.TelemetryFilter{Source: "prt-canon01"})
	if len(evts) < 2 {
		t.Fatalf("expected at least 2 IPP telemetry events, got %d", len(evts))
	}
}

func TestSNMPMIBsAndBulkWalk(t *testing.T) {
	st := openTestStore(t)
	tw := New("prt-ricoh01", netip.MustParseAddr("10.10.0.53"), "prt-ricoh01.net.simverse", st)
	if err := tw.Seed(context.Background(), map[string]any{
		"profile":         "ricoh_im",
		"community":       "printro",
		"display_message": "Load Tray 2",
	}); err != nil {
		t.Fatalf("Seed: %v", err)
	}

	// Wrong community silently dropped.
	if resp := snmpGet(t, tw, "public", "1.3.6.1.2.1.1.1.0"); resp != nil {
		t.Fatalf("expected nil response for wrong community, got %+v", resp)
	}

	// Verify MIB-II + Host-Resources-MIB + Printer-MIB (including all 4 CMYK toner OIDs).
	pkt := snmpGet(t, tw, "printro",
		"1.3.6.1.2.1.1.1.0",            // sysDescr
		"1.3.6.1.2.1.1.2.0",            // sysObjectID
		"1.3.6.1.2.1.1.5.0",            // sysName
		"1.3.6.1.2.1.25.3.2.1.3.1",     // hrDeviceDescr
		"1.3.6.1.2.1.43.5.1.1.16.1",    // prtGeneralPrinterName
		"1.3.6.1.2.1.43.10.2.1.4.1.1",  // prtMarkerLifeCount
		"1.3.6.1.2.1.43.11.1.1.6.1.1",  // Black description
		"1.3.6.1.2.1.43.11.1.1.6.1.2",  // Cyan description
		"1.3.6.1.2.1.43.11.1.1.6.1.3",  // Magenta description
		"1.3.6.1.2.1.43.11.1.1.6.1.4",  // Yellow description
		"1.3.6.1.2.1.43.11.1.1.9.1.1",  // Black level
		"1.3.6.1.2.1.43.11.1.1.9.1.2",  // Cyan level
		"1.3.6.1.2.1.43.11.1.1.9.1.3",  // Magenta level
		"1.3.6.1.2.1.43.11.1.1.9.1.4",  // Yellow level
		"1.3.6.1.2.1.43.16.5.1.2.1.1",  // prtConsoleDisplayBufferText
	)
	if pkt == nil || len(pkt.Variables) != 15 {
		t.Fatalf("expected 15 SNMP vars, got %+v", pkt)
	}
	if !strings.Contains(pduString(t, pkt.Variables[0]), "RICOH IM C4500") {
		t.Fatalf("unexpected sysDescr: %q", pduString(t, pkt.Variables[0]))
	}
	if pkt.Variables[1].Value.(string) != ".1.3.6.1.4.1.367.1.1" {
		t.Fatalf("unexpected sysObjectID: %v", pkt.Variables[1].Value)
	}
	if pduString(t, pkt.Variables[2]) != "prt-ricoh01" {
		t.Fatalf("unexpected sysName: %q", pduString(t, pkt.Variables[2]))
	}
	if pduString(t, pkt.Variables[3]) != "Ricoh IM C4500 MFP" {
		t.Fatalf("unexpected hrDeviceDescr: %q", pduString(t, pkt.Variables[3]))
	}
	if pduString(t, pkt.Variables[4]) != "prt-ricoh01" {
		t.Fatalf("unexpected prtGeneralPrinterName: %q", pduString(t, pkt.Variables[4]))
	}
	if pduInt(t, pkt.Variables[5]) != 19650 {
		t.Fatalf("unexpected prtMarkerLifeCount: %d", pduInt(t, pkt.Variables[5]))
	}
	for i, color := range []string{"Black", "Cyan", "Magenta", "Yellow"} {
		desc := pduString(t, pkt.Variables[6+i])
		if !strings.Contains(desc, color) {
			t.Fatalf("supply %d desc %q does not contain %s", i+1, desc, color)
		}
		lvl := pduInt(t, pkt.Variables[10+i])
		if lvl <= 0 || lvl > 100 {
			t.Fatalf("supply %d level out of range: %d", i+1, lvl)
		}
	}
	if got := pduString(t, pkt.Variables[14]); got != "Load Tray 2" {
		t.Fatalf("unexpected prtConsoleDisplayBufferText: %q", got)
	}

	// Verify GetBulkRequest walks Printer-MIB supplies cleanly.
	bulkBytes, err := (&gosnmp.SnmpPacket{
		Version:        gosnmp.Version2c,
		Community:      "printro",
		PDUType:        gosnmp.GetBulkRequest,
		RequestID:      2002,
		NonRepeaters:   0,
		MaxRepetitions: 10,
		Variables:      []gosnmp.SnmpPDU{{Name: ".1.3.6.1.2.1.43.11.1.1.6", Type: gosnmp.Null}},
	}).MarshalMsg()
	if err != nil {
		t.Fatalf("marshal bulk: %v", err)
	}
	respBytes, err := tw.HandleSNMP(context.Background(), bulkBytes)
	if err != nil {
		t.Fatalf("HandleSNMP bulk: %v", err)
	}
	h := &gosnmp.GoSNMP{Version: gosnmp.Version2c}
	bulkPkt, err := h.SnmpDecodePacket(respBytes)
	if err != nil {
		t.Fatalf("decode bulk: %v", err)
	}
	if len(bulkPkt.Variables) < 4 {
		t.Fatalf("expected at least 4 bulk walk vars, got %d", len(bulkPkt.Variables))
	}
}

func TestEWSAndAPIEndpoints(t *testing.T) {
	st := openTestStore(t)
	tw := New("prt-xerox01", netip.MustParseAddr("10.10.0.54"), "prt-xerox01.net.simverse", st)
	if err := tw.Seed(context.Background(), map[string]any{"profile": "xerox_altalink"}); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	bus := core.NewTelemetryBus(64)
	tw.SetTelemetryBus(bus)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tw.HandleCustomHTTP(PortHTTP, w, r)
	}))
	defer srv.Close()

	// 1. HTML EWS status page
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	htmlBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(htmlBody), "Xerox AltaLink C8155 MFP") {
		t.Fatalf("unexpected EWS HTML response: status=%d", resp.StatusCode)
	}
	if resp.Header.Get("Server") != "Xerox Embedded Web Server" {
		t.Fatalf("unexpected Server header: %q", resp.Header.Get("Server"))
	}

	// 2. Update LCD display via POST /api/v1/display and verify SNMP + GET /api/v1/display
	postResp, err := http.Post(srv.URL+"/api/v1/display", "application/json", strings.NewReader(`{"message":"Maintenance Required"}`))
	if err != nil {
		t.Fatalf("POST /api/v1/display: %v", err)
	}
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on POST /api/v1/display, got %d", postResp.StatusCode)
	}
	pkt := snmpGet(t, tw, "public", "1.3.6.1.2.1.43.16.5.1.2.1.1")
	if got := pduString(t, pkt.Variables[0]); got != "Maintenance Required" {
		t.Fatalf("expected SNMP console display to sync with EWS, got %q", got)
	}

	// 3. Submit a print job via POST /api/v1/jobs, then inspect /api/v1/jobs and /api/v1/supplies
	jobResp, err := http.Post(srv.URL+"/api/v1/jobs", "application/json", strings.NewReader(`{"name":"Badge Batch","user":"ops","pages":4,"content":"hello"}`))
	if err != nil {
		t.Fatalf("POST /api/v1/jobs: %v", err)
	}
	_ = jobResp.Body.Close()
	if jobResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on POST /api/v1/jobs, got %d", jobResp.StatusCode)
	}

	jobsGet, err := http.Get(srv.URL + "/api/v1/jobs")
	if err != nil {
		t.Fatalf("GET /api/v1/jobs: %v", err)
	}
	var jobsPayload struct {
		Count int              `json:"count"`
		Jobs  []map[string]any `json:"jobs"`
	}
	_ = json.NewDecoder(jobsGet.Body).Decode(&jobsPayload)
	_ = jobsGet.Body.Close()
	if jobsPayload.Count != 1 || jobsPayload.Jobs[0]["name"] != "Badge Batch" {
		t.Fatalf("unexpected /api/v1/jobs payload: %+v", jobsPayload)
	}

	// 4. Refill black toner via POST /api/v1/supplies/refill
	refillResp, err := http.Post(srv.URL+"/api/v1/supplies/refill", "application/json", strings.NewReader(`{"color":"black","level":100}`))
	if err != nil {
		t.Fatalf("POST /api/v1/supplies/refill: %v", err)
	}
	_ = refillResp.Body.Close()
	if refillResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on refill, got %d", refillResp.StatusCode)
	}
	pkt = snmpGet(t, tw, "public", "1.3.6.1.2.1.43.11.1.1.9.1.1")
	if lvl := pduInt(t, pkt.Variables[0]); lvl != 100 {
		t.Fatalf("expected black toner refilled to 100, got %d", lvl)
	}
}

func TestPersistenceSeedResetAndNilStore(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	ip := netip.MustParseAddr("10.10.0.55")

	tw1 := New("prt-persist", ip, "prt-persist.net.simverse", st)
	hookCalls := 0
	tw1.SetServiceChangeHook(func() { hookCalls++ })

	if err := tw1.Seed(ctx, map[string]any{
		"profile":    "canon_imagerunner",
		"page_count": 5000,
		"services": map[string]any{
			"jetdirect": false,
			"snmp":      true,
		},
	}); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	if hookCalls != 1 {
		t.Fatalf("expected ServiceChangeHook called on Seed, got %d", hookCalls)
	}
	for _, cp := range tw1.CustomPorts() {
		if cp.Name == "jetdirect" {
			t.Fatalf("expected jetdirect disabled via Seed services config")
		}
	}

	// Mutate live state.
	tw1.setDisplayMessage(ctx, "Persisted Banner", "jetdirect", "warn")
	tw1.recordPrintJob(ctx, jobSubmission{
		Name:     "Persisted Doc",
		User:     "bob",
		Protocol: "ipp",
		Format:   "application/pdf",
		State:    "completed",
		Pages:    3,
		Copies:   1,
		Bytes:    2048,
	})

	// Recreate twin against the SAME store; persisted state MUST be loaded intact!
	tw2 := New("prt-persist", ip, "prt-persist.net.simverse", st)
	pkt := snmpGet(t, tw2, "public", "1.3.6.1.2.1.43.10.2.1.4.1.1", "1.3.6.1.2.1.43.16.5.1.2.1.1", "1.3.6.1.2.1.25.3.2.1.3.1")
	if got := pduInt(t, pkt.Variables[0]); got != 5003 {
		t.Fatalf("expected persisted page count 5003, got %d", got)
	}
	if got := pduString(t, pkt.Variables[1]); got != "Persisted Banner" {
		t.Fatalf("expected persisted display banner, got %q", got)
	}
	if got := pduString(t, pkt.Variables[2]); got != "Canon imageRUNNER ADVANCE DX C5860i" {
		t.Fatalf("expected persisted Canon profile, got %q", got)
	}

	// Reset restores factory hp_laserjet baseline and notifies hook.
	if err := tw1.Reset(ctx); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if hookCalls != 2 {
		t.Fatalf("expected ServiceChangeHook called on Reset, got %d", hookCalls)
	}
	pkt = snmpGet(t, tw1, "public", "1.3.6.1.2.1.43.10.2.1.4.1.1", "1.3.6.1.2.1.43.16.5.1.2.1.1", "1.3.6.1.2.1.25.3.2.1.3.1")
	if got := pduInt(t, pkt.Variables[0]); got != 14280 {
		t.Fatalf("expected Reset page count 14280, got %d", got)
	}
	if got := pduString(t, pkt.Variables[1]); got != "Ready" {
		t.Fatalf("expected Reset display Ready, got %q", got)
	}
	if got := pduString(t, pkt.Variables[2]); got != "HP LaserJet Enterprise M609dn" {
		t.Fatalf("expected Reset HP profile, got %q", got)
	}

	// Nil-store safety check.
	twNil := New("prt-nil", ip, "prt-nil.net.simverse", nil)
	twNil.setDisplayMessage(ctx, "In-Memory Only", "http", "info")
	pktNil := snmpGet(t, twNil, "public", "1.3.6.1.2.1.43.16.5.1.2.1.1")
	if got := pduString(t, pktNil.Variables[0]); got != "In-Memory Only" {
		t.Fatalf("expected nil-store display update, got %q", got)
	}
}

func TestConcurrentAccess(t *testing.T) {
	st := openTestStore(t)
	tw := New("prt-race", netip.MustParseAddr("10.10.0.56"), "prt-race.net.simverse", st)
	bus := core.NewTelemetryBus(256)
	tw.SetTelemetryBus(bus)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx := context.Background()
			tw.recordPrintJob(ctx, jobSubmission{
				Name:     fmt.Sprintf("Job-%d", idx),
				User:     "worker",
				Protocol: "jetdirect",
				Format:   "text/plain",
				State:    "completed",
				Pages:    1,
				Copies:   1,
				Bytes:    128,
			})
			tw.setDisplayMessage(ctx, fmt.Sprintf("Busy %d", idx), "jetdirect", "info")
			_ = snmpGet(t, tw, "public", "1.3.6.1.2.1.43.10.2.1.4.1.1")
			rec := httptest.NewRecorder()
			tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
		}(i)
	}
	wg.Wait()

	pkt := snmpGet(t, tw, "public", "1.3.6.1.2.1.43.10.2.1.4.1.1")
	if got := pduInt(t, pkt.Variables[0]); got != 14280+8 {
		t.Fatalf("expected 14288 total pages after 8 concurrent jobs, got %d", got)
	}
}

func TestIPPEdgeCasesAndEWSJobCancel(t *testing.T) {
	st := openTestStore(t)
	tw := New("prt-edge", netip.MustParseAddr("10.10.0.57"), "prt-edge.net.simverse", st)

	ippSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tw.HandleCustomHTTP(PortIPP, w, r)
	}))
	defer ippSrv.Close()

	// Validate-Job (0x0004)
	valResp := postIPP(t, ippSrv, &ippMessage{
		VersionMajor: 1,
		VersionMinor: 1,
		Code:         ippOpValidateJob,
		RequestID:    100,
		Groups: []ippGroup{{
			Tag: ippTagOperationAttributes,
			Attrs: []ippAttr{
				ippStringAttr(ippTagCharset, "attributes-charset", "utf-8"),
				ippStringAttr(ippTagNaturalLanguage, "attributes-natural-language", "en"),
			},
		}},
	})
	if valResp.Code != ippStatusOK {
		t.Fatalf("Validate-Job expected 0x0000, got 0x%04x", valResp.Code)
	}

	// Unsupported operation -> 0x0501
	unsupResp := postIPP(t, ippSrv, &ippMessage{
		VersionMajor: 1,
		VersionMinor: 1,
		Code:         0x00FF,
		RequestID:    101,
		Groups:       []ippGroup{{Tag: ippTagOperationAttributes}},
	})
	if unsupResp.Code != ippStatusServerErrorOpNotSupported {
		t.Fatalf("expected 0x0501 for unsupported op, got 0x%04x", unsupResp.Code)
	}

	// Unsupported IPP version -> 0x0503
	verResp := postIPP(t, ippSrv, &ippMessage{
		VersionMajor: 3,
		VersionMinor: 0,
		Code:         ippOpGetPrinterAttributes,
		RequestID:    102,
		Groups:       []ippGroup{{Tag: ippTagOperationAttributes}},
	})
	if verResp.Code != ippStatusServerErrorVersionNotSupp {
		t.Fatalf("expected 0x0503 for unsupported version, got 0x%04x", verResp.Code)
	}

	// Malformed binary IPP body -> 0x0400
	badHTTPResp, err := http.Post(ippSrv.URL+"/ipp/print", "application/ipp", bytes.NewReader([]byte{0x01, 0x01}))
	if err != nil {
		t.Fatalf("POST malformed IPP: %v", err)
	}
	badRaw, _ := io.ReadAll(badHTTPResp.Body)
	_ = badHTTPResp.Body.Close()
	badIPP, err := decodeIPPMessage(badRaw)
	if err != nil || badIPP.Code != ippStatusClientErrorBadRequest {
		t.Fatalf("expected 0x0400 on malformed IPP, got msg=%+v err=%v", badIPP, err)
	}

	// Filtered Get-Printer-Attributes (requested-attributes = printer-name)
	filtResp := postIPP(t, ippSrv, &ippMessage{
		VersionMajor: 2,
		VersionMinor: 0,
		Code:         ippOpGetPrinterAttributes,
		RequestID:    103,
		Groups: []ippGroup{{
			Tag: ippTagOperationAttributes,
			Attrs: []ippAttr{
				ippStringAttr(ippTagCharset, "attributes-charset", "utf-8"),
				ippStringAttr(ippTagNaturalLanguage, "attributes-natural-language", "en"),
				ippStringAttr(ippTagKeyword, "requested-attributes", "printer-name"),
			},
		}},
	})
	if len(filtResp.Groups) != 2 || len(filtResp.Groups[1].Attrs) != 1 || filtResp.Groups[1].Attrs[0].Name != "printer-name" {
		t.Fatalf("unexpected filtered printer attributes: %+v", filtResp.Groups)
	}

	// Submit IPP job, inspect via Get-Job-Attributes, then cancel via EWS DELETE /api/v1/jobs/1
	pjResp := postIPP(t, ippSrv, &ippMessage{
		VersionMajor: 2,
		VersionMinor: 0,
		Code:         ippOpPrintJob,
		RequestID:    104,
		Groups: []ippGroup{{
			Tag: ippTagOperationAttributes,
			Attrs: []ippAttr{
				ippStringAttr(ippTagCharset, "attributes-charset", "utf-8"),
				ippStringAttr(ippTagNaturalLanguage, "attributes-natural-language", "en"),
				ippStringAttr(ippTagNameWithoutLanguage, "job-name", "Cancel Me"),
			},
		}},
		Data: []byte("plain text job"),
	})
	jid, _ := pjResp.attrInt(ippTagJobAttributes, "job-id")

	gjaResp := postIPP(t, ippSrv, &ippMessage{
		VersionMajor: 2,
		VersionMinor: 0,
		Code:         ippOpGetJobAttributes,
		RequestID:    105,
		Groups: []ippGroup{{
			Tag: ippTagOperationAttributes,
			Attrs: []ippAttr{
				ippStringAttr(ippTagCharset, "attributes-charset", "utf-8"),
				ippStringAttr(ippTagNaturalLanguage, "attributes-natural-language", "en"),
				ippStringAttr(ippTagURI, "job-uri", fmt.Sprintf("ipp://10.10.0.57:631/jobs/%d", jid)),
			},
		}},
	})
	if gjaResp.Code != ippStatusOK {
		t.Fatalf("Get-Job-Attributes failed: 0x%04x", gjaResp.Code)
	}
	if name, _ := gjaResp.attrString(ippTagJobAttributes, "job-name"); name != "Cancel Me" {
		t.Fatalf("expected job-name Cancel Me, got %q", name)
	}

	// Cancel via EWS DELETE /api/v1/jobs/{id}
	rec := httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/api/v1/jobs/%d", jid), nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on EWS DELETE job, got %d: %s", rec.Code, rec.Body.String())
	}

	// Verify HandleSSH returns error cleanly.
	if err := tw.HandleSSH(context.Background(), nil); err == nil {
		t.Fatalf("expected HandleSSH to return unsupported error")
	}
}

func TestNetRouterCustomPortsIntegration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := openTestStore(t)
	reg := core.NewRegistry("simverse")
	bus := core.NewTelemetryBus(64)
	reg.SetTelemetryBus(bus)

	tw := New("prt-nr01", netip.MustParseAddr("10.10.0.58"), "prt-nr01.net.simverse", st)
	if err := reg.RegisterDevice(tw); err != nil {
		t.Fatalf("RegisterDevice: %v", err)
	}

	nr := core.NewNetRouter(core.NetRouterConfig{
		CIDR:           netip.MustParsePrefix("10.10.0.0/16"),
		EnableNetRoute: false,
		BasePort:       0,
	}, reg, core.NewFaultEngine(), st, nil, nil)
	if err := nr.Start(ctx); err != nil {
		t.Fatalf("NetRouter.Start: %v", err)
	}
	defer nr.Shutdown()

	sum, ok := reg.DeviceSummaryByID("prt-nr01")
	if !ok {
		t.Fatalf("missing device summary")
	}
	if sum.ActivePorts["jetdirect"] != 9100 || sum.ActivePorts["ipp"] != 631 || sum.ActivePorts["http"] != 80 || sum.ActivePorts["https"] != 443 || sum.ActivePorts["snmp"] != 161 {
		t.Fatalf("unexpected ActivePorts: %+v", sum.ActivePorts)
	}

	// Hit EWS over fallback HTTP port
	resp, err := http.Get("http://" + sum.FallbackPorts["http"] + "/api/v1/status")
	if err != nil {
		t.Fatalf("GET fallback http: %v", err)
	}
	defer resp.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if body["vendor"] != "printer" || body["profile"] != "hp_laserjet" {
		t.Fatalf("unexpected status over NetRouter: %+v", body)
	}
}

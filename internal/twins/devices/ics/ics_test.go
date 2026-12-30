package ics

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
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
	st, err := store.Open(context.Background(), "sqlite://:memory:")
	if err != nil {
		t.Fatalf("open sqlite memory store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func startCustomTCPTestConn(t *testing.T, twin *Twin, port uint16) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = twin.HandleCustomTCP(ctx, port, server)
	}()
	t.Cleanup(func() {
		cancel()
		_ = client.Close()
		_ = server.Close()
		<-done
	})
	return client
}

func sendModbusFrame(t *testing.T, conn net.Conn, txID uint16, unitID byte, pdu []byte) (respTxID uint16, respUnit byte, respPDU []byte) {
	t.Helper()
	req := make([]byte, 7+len(pdu))
	binary.BigEndian.PutUint16(req[0:2], txID)
	binary.BigEndian.PutUint16(req[2:4], 0x0000)
	binary.BigEndian.PutUint16(req[4:6], uint16(1+len(pdu)))
	req[6] = unitID
	copy(req[7:], pdu)

	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write modbus request: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var hdr [7]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatalf("read modbus response header: %v", err)
	}
	protoID := binary.BigEndian.Uint16(hdr[2:4])
	if protoID != 0 {
		t.Fatalf("expected protocol id 0, got %d", protoID)
	}
	length := binary.BigEndian.Uint16(hdr[4:6])
	if length < 2 {
		t.Fatalf("invalid modbus response length %d", length)
	}
	respPDU = make([]byte, int(length)-1)
	if _, err := io.ReadFull(conn, respPDU); err != nil {
		t.Fatalf("read modbus response PDU: %v", err)
	}
	return binary.BigEndian.Uint16(hdr[0:2]), hdr[6], respPDU
}

func TestProfilesAndPorts(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	twin := New("plc01", netip.MustParseAddr("10.10.2.10"), "plc01.ot.simverse", st)

	if twin.Vendor() != "ics" {
		t.Fatalf("expected vendor 'ics', got %q", twin.Vendor())
	}
	if twin.ID() != "plc01" || twin.IP().String() != "10.10.2.10" || twin.Hostname() != "plc01.ot.simverse" {
		t.Fatalf("unexpected twin identity: id=%s ip=%s host=%s", twin.ID(), twin.IP(), twin.Hostname())
	}
	if twin.ServiceEnabled("ssh") {
		t.Fatalf("expected ssh disabled on ics twin")
	}
	if !twin.ServiceEnabled("https") || !twin.ServiceEnabled("snmp") {
		t.Fatalf("expected https and snmp enabled by default")
	}

	cases := []struct {
		profile     string
		wantModel   string
		wantPorts   []uint16
		absentPorts []uint16
	}{
		{
			profile:     ProfileSiemensS71500,
			wantModel:   "SIMATIC S7-1516-3 PN/DP",
			wantPorts:   []uint16{502, 102, 4840, 80},
			absentPorts: []uint16{44818},
		},
		{
			profile:     ProfileRockwellControlLog,
			wantModel:   "ControlLogix 5580",
			wantPorts:   []uint16{502, 44818, 4840, 80},
			absentPorts: []uint16{102},
		},
		{
			profile:     ProfileSchneiderModicon,
			wantModel:   "Modicon M580 ePAC",
			wantPorts:   []uint16{502, 80},
			absentPorts: []uint16{102, 4840, 44818},
		},
		{
			profile:     ProfileSCADAHMI,
			wantModel:   "SCADA HMI / Historian Station",
			wantPorts:   []uint16{502, 4840, 80},
			absentPorts: []uint16{102, 44818},
		},
	}

	for _, tc := range cases {
		if err := twin.Seed(ctx, map[string]any{"profile": tc.profile}); err != nil {
			t.Fatalf("seed profile %s: %v", tc.profile, err)
		}
		portSet := make(map[uint16]bool)
		for _, cp := range twin.CustomPorts() {
			portSet[cp.Port] = true
		}
		for _, want := range tc.wantPorts {
			if !portSet[want] {
				t.Errorf("profile %s: expected custom port %d, got %+v", tc.profile, want, twin.CustomPorts())
			}
		}
		for _, absent := range tc.absentPorts {
			if portSet[absent] {
				t.Errorf("profile %s: did not expect custom port %d", tc.profile, absent)
			}
		}

		// Verify /api/v1/status reflects profile model.
		req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
		rec := httptest.NewRecorder()
		twin.HandleHTTP(rec, req)
		var status map[string]any
		if err := json.NewDecoder(rec.Body).Decode(&status); err != nil {
			t.Fatalf("decode status for %s: %v", tc.profile, err)
		}
		if status["model"] != tc.wantModel {
			t.Errorf("profile %s: expected model %q, got %v", tc.profile, tc.wantModel, status["model"])
		}
	}
}

func TestModbusTCPWireProtocolAndTelemetry(t *testing.T) {
	st := openTestStore(t)
	bus := core.NewTelemetryBus(100)
	twin := New("plc-mb", netip.MustParseAddr("10.10.2.11"), "plc-mb.ot.simverse", st)
	twin.SetTelemetryBus(bus)

	conn := startCustomTCPTestConn(t, twin, PortModbusTCP)

	// 1. FC 0x01: Read Coils (baseline: coil 0=true, 1=true, 2=false, 3=false -> 0b0011 = 0x03)
	tx, uid, pdu := sendModbusFrame(t, conn, 1, 1, []byte{0x01, 0x00, 0x00, 0x00, 0x04})
	if tx != 1 || uid != 1 || len(pdu) != 3 || pdu[0] != 0x01 || pdu[1] != 1 || pdu[2] != 0x03 {
		t.Fatalf("FC 0x01 unexpected response: tx=%d uid=%d pdu=%x", tx, uid, pdu)
	}

	// 2. FC 0x02: Read Discrete Inputs (baseline: 0=true, 1=true, 2=false -> 0x03)
	_, _, pdu = sendModbusFrame(t, conn, 2, 1, []byte{0x02, 0x00, 0x00, 0x00, 0x03})
	if len(pdu) != 3 || pdu[0] != 0x02 || pdu[1] != 1 || pdu[2] != 0x03 {
		t.Fatalf("FC 0x02 unexpected response: %x", pdu)
	}

	// 3. FC 0x03: Read Holding Registers (baseline: 0=1450, 1=650)
	_, _, pdu = sendModbusFrame(t, conn, 3, 1, []byte{0x03, 0x00, 0x00, 0x00, 0x02})
	if len(pdu) != 6 || pdu[0] != 0x03 || pdu[1] != 4 ||
		binary.BigEndian.Uint16(pdu[2:4]) != 1450 || binary.BigEndian.Uint16(pdu[4:6]) != 650 {
		t.Fatalf("FC 0x03 unexpected response: %x", pdu)
	}

	// 4. FC 0x04: Read Input Registers (baseline: 0=642, 1=118)
	_, _, pdu = sendModbusFrame(t, conn, 4, 1, []byte{0x04, 0x00, 0x00, 0x00, 0x02})
	if len(pdu) != 6 || pdu[0] != 0x04 || pdu[1] != 4 ||
		binary.BigEndian.Uint16(pdu[2:4]) != 642 || binary.BigEndian.Uint16(pdu[4:6]) != 118 {
		t.Fatalf("FC 0x04 unexpected response: %x", pdu)
	}

	// 5. FC 0x05: Write Single Coil (set coil 2 = ON -> 0xFF00)
	_, _, pdu = sendModbusFrame(t, conn, 5, 1, []byte{0x05, 0x00, 0x02, 0xFF, 0x00})
	if !bytes.Equal(pdu, []byte{0x05, 0x00, 0x02, 0xFF, 0x00}) {
		t.Fatalf("FC 0x05 unexpected echo: %x", pdu)
	}
	// Verify read back: coils 0..3 = 0b0111 = 0x07
	_, _, pdu = sendModbusFrame(t, conn, 6, 1, []byte{0x01, 0x00, 0x00, 0x00, 0x04})
	if len(pdu) != 3 || pdu[2] != 0x07 {
		t.Fatalf("FC 0x01 after FC 0x05 expected 0x07, got %x", pdu)
	}

	// 6. FC 0x06: Write Single Register (set reg 1 = 777)
	_, _, pdu = sendModbusFrame(t, conn, 7, 1, []byte{0x06, 0x00, 0x01, 0x03, 0x09})
	if !bytes.Equal(pdu, []byte{0x06, 0x00, 0x01, 0x03, 0x09}) {
		t.Fatalf("FC 0x06 unexpected echo: %x", pdu)
	}
	_, _, pdu = sendModbusFrame(t, conn, 8, 1, []byte{0x03, 0x00, 0x01, 0x00, 0x01})
	if len(pdu) != 4 || binary.BigEndian.Uint16(pdu[2:4]) != 777 {
		t.Fatalf("FC 0x03 after FC 0x06 expected 777, got %x", pdu)
	}

	// 7. FC 0x0F: Write Multiple Coils (coils 4..7 = 0b1010 -> 0x0A)
	_, _, pdu = sendModbusFrame(t, conn, 9, 1, []byte{0x0F, 0x00, 0x04, 0x00, 0x04, 0x01, 0x0A})
	if !bytes.Equal(pdu, []byte{0x0F, 0x00, 0x04, 0x00, 0x04}) {
		t.Fatalf("FC 0x0F unexpected response: %x", pdu)
	}
	_, _, pdu = sendModbusFrame(t, conn, 10, 1, []byte{0x01, 0x00, 0x04, 0x00, 0x04})
	if len(pdu) != 3 || pdu[2] != 0x0A {
		t.Fatalf("FC 0x01 after FC 0x0F expected 0x0A, got %x", pdu)
	}

	// 8. FC 0x10: Write Multiple Registers (regs 10..11 = [100, 200])
	_, _, pdu = sendModbusFrame(t, conn, 11, 1, []byte{0x10, 0x00, 0x0A, 0x00, 0x02, 0x04, 0x00, 0x64, 0x00, 0xC8})
	if !bytes.Equal(pdu, []byte{0x10, 0x00, 0x0A, 0x00, 0x02}) {
		t.Fatalf("FC 0x10 unexpected response: %x", pdu)
	}
	_, _, pdu = sendModbusFrame(t, conn, 12, 1, []byte{0x03, 0x00, 0x0A, 0x00, 0x02})
	if len(pdu) != 6 || binary.BigEndian.Uint16(pdu[2:4]) != 100 || binary.BigEndian.Uint16(pdu[4:6]) != 200 {
		t.Fatalf("FC 0x03 after FC 0x10 expected [100, 200], got %x", pdu)
	}

	// 9. FC 0x2B / MEI 0x0E: Read Device Identification (Basic = 0x01)
	_, _, pdu = sendModbusFrame(t, conn, 13, 1, []byte{0x2B, 0x0E, 0x01, 0x00})
	if len(pdu) < 10 || pdu[0] != 0x2B || pdu[1] != 0x0E || pdu[2] != 0x01 || pdu[6] != 3 {
		t.Fatalf("FC 0x2B/0x0E unexpected header: %x", pdu)
	}
	if !strings.Contains(string(pdu), "Siemens AG") || !strings.Contains(string(pdu), "CPU 1516-3 PN/DP") || !strings.Contains(string(pdu), "V3.0.3") {
		t.Fatalf("FC 0x2B/0x0E missing vendor/product/revision strings: %q", string(pdu))
	}

	// 10. Exception responses:
	// 10a. Illegal function (0x99 -> 0x99|0x80=0x99? Use 0x22 -> 0xA2, 0x01)
	_, _, pdu = sendModbusFrame(t, conn, 14, 1, []byte{0x22, 0x00, 0x00})
	if !bytes.Equal(pdu, []byte{0xA2, exIllegalFunction}) {
		t.Fatalf("expected illegal function exception, got %x", pdu)
	}
	// 10b. Illegal data value (FC 0x05 invalid value 0x1234 -> 0x85, 0x03)
	_, _, pdu = sendModbusFrame(t, conn, 15, 1, []byte{0x05, 0x00, 0x00, 0x12, 0x34})
	if !bytes.Equal(pdu, []byte{0x85, exIllegalDataValue}) {
		t.Fatalf("expected illegal data value exception, got %x", pdu)
	}
	// 10c. Illegal data address (FC 0x03 out of bounds address 5000 -> 0x83, 0x02)
	_, _, pdu = sendModbusFrame(t, conn, 16, 1, []byte{0x03, 0x13, 0x88, 0x00, 0x01})
	if !bytes.Equal(pdu, []byte{0x83, exIllegalDataAddress}) {
		t.Fatalf("expected illegal data address exception, got %x", pdu)
	}

	// 11. Verify TelemetryBus recorded 4 write events (FC 0x05, 0x06, 0x0F, 0x10) with category=ics, severity=warn.
	evts := bus.Query(core.TelemetryFilter{Source: "plc-mb", Category: "ics", Severity: "warn"})
	if len(evts) != 4 {
		t.Fatalf("expected 4 modbus write telemetry events, got %d: %+v", len(evts), evts)
	}
	for _, ev := range evts {
		if ev.Protocol != "modbus" {
			t.Errorf("expected protocol 'modbus', got %q", ev.Protocol)
		}
	}

	// 12. Verify persistence across re-instantiation with the same store.
	twinReloaded := New("plc-mb", netip.MustParseAddr("10.10.2.11"), "plc-mb.ot.simverse", st)
	conn2 := startCustomTCPTestConn(t, twinReloaded, PortModbusTCP)
	_, _, pdu = sendModbusFrame(t, conn2, 1, 1, []byte{0x03, 0x00, 0x0A, 0x00, 0x02})
	if len(pdu) != 6 || binary.BigEndian.Uint16(pdu[2:4]) != 100 || binary.BigEndian.Uint16(pdu[4:6]) != 200 {
		t.Fatalf("persisted registers not preserved across restart: %x", pdu)
	}
}

func sendTPKTFrame(t *testing.T, conn net.Conn, payload []byte) []byte {
	t.Helper()
	req := make([]byte, 4+len(payload))
	req[0] = 0x03
	req[1] = 0x00
	binary.BigEndian.PutUint16(req[2:4], uint16(len(req)))
	copy(req[4:], payload)

	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write TPKT: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatalf("read TPKT header: %v", err)
	}
	if hdr[0] != 0x03 || hdr[1] != 0x00 {
		t.Fatalf("unexpected TPKT header: %x", hdr)
	}
	totalLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	resp := make([]byte, totalLen-4)
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("read TPKT body: %v", err)
	}
	return resp
}

func TestSiemensS7commWireProtocol(t *testing.T) {
	st := openTestStore(t)
	bus := core.NewTelemetryBus(64)
	twin := New("s7-01", netip.MustParseAddr("10.10.2.20"), "s7-01.ot.simverse", st)
	twin.SetTelemetryBus(bus)

	conn := startCustomTCPTestConn(t, twin, PortS7comm)

	// 1. COTP Connection Request (0xE0) -> Connection Confirm (0xD0)
	cotpCR := []byte{
		0x11, 0xE0, 0x00, 0x00, 0x00, 0x07, 0x00,
		0xC0, 0x01, 0x0A,
		0xC1, 0x02, 0x01, 0x00,
		0xC2, 0x02, 0x01, 0x02,
	}
	cc := sendTPKTFrame(t, conn, cotpCR)
	if len(cc) < 7 || cc[1] != 0xD0 || cc[2] != 0x00 || cc[3] != 0x07 {
		t.Fatalf("unexpected COTP CC: %x", cc)
	}

	// 2. S7comm Setup Communication (0x32 0x01, param 0xF0) -> Ack-Data (0x32 0x03)
	setupReq := []byte{
		0x02, 0xF0, 0x80, // COTP DT
		0x32, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x08, 0x00, 0x00, // S7 Job header (pduRef=5)
		0xF0, 0x00, 0x00, 0x01, 0x00, 0x01, 0x01, 0xE0, // Setup Comm (480 bytes)
	}
	setupResp := sendTPKTFrame(t, conn, setupReq)
	if len(setupResp) < 23 || setupResp[1] != 0xF0 || setupResp[3] != 0x32 || setupResp[4] != 0x03 {
		t.Fatalf("unexpected S7 Setup Comm response: %x", setupResp)
	}
	if binary.BigEndian.Uint16(setupResp[7:9]) != 5 {
		t.Fatalf("expected pduRef 5, got %d", binary.BigEndian.Uint16(setupResp[7:9]))
	}
	if binary.BigEndian.Uint16(setupResp[21:23]) != 480 {
		t.Fatalf("expected negotiated PDU length 480, got %d", binary.BigEndian.Uint16(setupResp[21:23]))
	}

	// 3. S7comm Userdata Read SZL 0x0011 (Module Identification)
	szl0011Req := []byte{
		0x02, 0xF0, 0x80,
		0x32, 0x07, 0x00, 0x00, 0x00, 0x06, 0x00, 0x08, 0x00, 0x08,
		0x00, 0x01, 0x12, 0x04, 0x11, 0x44, 0x01, 0x00,
		0xFF, 0x09, 0x00, 0x04, 0x00, 0x11, 0x00, 0x01,
	}
	szl0011Resp := sendTPKTFrame(t, conn, szl0011Req)
	if len(szl0011Resp) < 30 || szl0011Resp[3] != 0x32 || szl0011Resp[4] != 0x07 {
		t.Fatalf("unexpected SZL 0x0011 response: %x", szl0011Resp)
	}
	if !strings.Contains(string(szl0011Resp), "6ES7 516-3AN02-0AB0") {
		t.Fatalf("expected S7-1516 order number in SZL 0x0011 response, got %q", string(szl0011Resp))
	}

	// 4. S7comm Userdata Read SZL 0x001C (Component Identification)
	szl001CReq := []byte{
		0x02, 0xF0, 0x80,
		0x32, 0x07, 0x00, 0x00, 0x00, 0x07, 0x00, 0x08, 0x00, 0x08,
		0x00, 0x01, 0x12, 0x04, 0x11, 0x44, 0x01, 0x01,
		0xFF, 0x09, 0x00, 0x04, 0x00, 0x1C, 0x00, 0x01,
	}
	szl001CResp := sendTPKTFrame(t, conn, szl001CReq)
	if !strings.Contains(string(szl001CResp), "SIMATIC S7-1516-3 PN/DP") || !strings.Contains(string(szl001CResp), "Original Siemens Equipment") {
		t.Fatalf("expected component metadata in SZL 0x001C response, got %q", string(szl001CResp))
	}

	// 5. S7comm PLC Stop (0x29) updates mode to STOP and emits telemetry.
	stopReq := []byte{
		0x02, 0xF0, 0x80,
		0x32, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00,
		0x29,
	}
	stopResp := sendTPKTFrame(t, conn, stopReq)
	if len(stopResp) < 16 || stopResp[4] != 0x03 || stopResp[15] != 0x29 {
		t.Fatalf("unexpected S7 PLC Stop response: %x", stopResp)
	}
	evts := bus.Query(core.TelemetryFilter{Source: "s7-01", Category: "ics", Severity: "warn"})
	if len(evts) != 1 || evts[0].Protocol != "s7comm" {
		t.Fatalf("expected 1 s7comm telemetry event, got %+v", evts)
	}
}

func TestOPCUABinaryWireProtocol(t *testing.T) {
	st := openTestStore(t)
	twin := New("opc-01", netip.MustParseAddr("10.10.2.30"), "opc-01.ot.simverse", st)
	conn := startCustomTCPTestConn(t, twin, PortOPCUA)

	// 1. Send HEL message
	endpoint := "opc.tcp://10.10.2.30:4840"
	var helBody []byte
	helBody = binary.LittleEndian.AppendUint32(helBody, 0)     // ProtocolVersion
	helBody = binary.LittleEndian.AppendUint32(helBody, 32768) // ReceiveBufferSize
	helBody = binary.LittleEndian.AppendUint32(helBody, 32768) // SendBufferSize
	helBody = binary.LittleEndian.AppendUint32(helBody, 0)     // MaxMessageSize
	helBody = binary.LittleEndian.AppendUint32(helBody, 0)     // MaxChunkCount
	helBody = appendOPCUAString(helBody, endpoint)

	hel := make([]byte, 8+len(helBody))
	copy(hel[0:4], "HELF")
	binary.LittleEndian.PutUint32(hel[4:8], uint32(len(hel)))
	copy(hel[8:], helBody)

	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(hel); err != nil {
		t.Fatalf("write OPC-UA HEL: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	ack := make([]byte, 28)
	if _, err := io.ReadFull(conn, ack); err != nil {
		t.Fatalf("read OPC-UA ACK: %v", err)
	}
	if string(ack[0:4]) != "ACKF" {
		t.Fatalf("expected ACKF, got %q", string(ack[0:4]))
	}
	if binary.LittleEndian.Uint32(ack[4:8]) != 28 {
		t.Fatalf("expected ACK size 28, got %d", binary.LittleEndian.Uint32(ack[4:8]))
	}
	recvBuf := binary.LittleEndian.Uint32(ack[12:16])
	sendBuf := binary.LittleEndian.Uint32(ack[16:20])
	if recvBuf != 32768 || sendBuf != 32768 {
		t.Fatalf("expected negotiated buffer sizes 32768/32768, got %d/%d", recvBuf, sendBuf)
	}

	// 2. Send OPN message -> expect valid OPNF response
	var opnBody []byte
	opnBody = binary.LittleEndian.AppendUint32(opnBody, 0) // SecureChannelId
	opnBody = appendOPCUAString(opnBody, opcuaSecurityNoneURI)
	opnBody = binary.LittleEndian.AppendUint32(opnBody, 0xFFFFFFFF) // null cert
	opnBody = binary.LittleEndian.AppendUint32(opnBody, 0xFFFFFFFF) // null thumbprint
	opnBody = binary.LittleEndian.AppendUint32(opnBody, 1)          // SeqNum
	opnBody = binary.LittleEndian.AppendUint32(opnBody, 42)         // ReqID

	opn := make([]byte, 8+len(opnBody))
	copy(opn[0:4], "OPNF")
	binary.LittleEndian.PutUint32(opn[4:8], uint32(len(opn)))
	copy(opn[8:], opnBody)

	if _, err := conn.Write(opn); err != nil {
		t.Fatalf("write OPC-UA OPN: %v", err)
	}

	var respHdr [8]byte
	if _, err := io.ReadFull(conn, respHdr[:]); err != nil {
		t.Fatalf("read OPC-UA OPN header: %v", err)
	}
	if string(respHdr[0:4]) != "OPNF" {
		t.Fatalf("expected OPNF response, got %q", string(respHdr[0:4]))
	}
	respSize := binary.LittleEndian.Uint32(respHdr[4:8])
	respBody := make([]byte, respSize-8)
	if _, err := io.ReadFull(conn, respBody); err != nil {
		t.Fatalf("read OPC-UA OPN body: %v", err)
	}
	if !strings.Contains(string(respBody), opcuaSecurityNoneURI) {
		t.Fatalf("OPN response missing SecurityPolicy#None URI")
	}

	// 3. Send CLO message -> server closes cleanly
	clo := make([]byte, 12)
	copy(clo[0:4], "CLOF")
	binary.LittleEndian.PutUint32(clo[4:8], 12)
	binary.LittleEndian.PutUint32(clo[8:12], 1)
	if _, err := conn.Write(clo); err != nil {
		t.Fatalf("write OPC-UA CLO: %v", err)
	}
	buf := make([]byte, 1)
	_, err := conn.Read(buf)
	if err == nil {
		t.Fatalf("expected connection closed after CLO")
	}
}

func TestEtherNetIPWireProtocol(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	twin := New("clx01", netip.MustParseAddr("10.10.2.40"), "clx01.ot.simverse", st)
	if err := twin.Seed(ctx, map[string]any{"profile": ProfileRockwellControlLog}); err != nil {
		t.Fatalf("seed rockwell profile: %v", err)
	}

	conn := startCustomTCPTestConn(t, twin, PortEtherNetIP)

	// 1. Send ListIdentity (0x0063)
	senderCtx := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	req := buildENIPEncapFrame(enipCmdListIdentity, 0, 0, senderCtx, nil)
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write ENIP ListIdentity: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var hdr [24]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatalf("read ENIP header: %v", err)
	}
	cmd := binary.LittleEndian.Uint16(hdr[0:2])
	dataLen := binary.LittleEndian.Uint16(hdr[2:4])
	status := binary.LittleEndian.Uint32(hdr[8:12])
	if cmd != enipCmdListIdentity || status != enipStatusSuccess {
		t.Fatalf("unexpected ENIP response header: cmd=0x%04x status=%d", cmd, status)
	}
	if !bytes.Equal(hdr[12:20], senderCtx[:]) {
		t.Fatalf("sender context mismatch: got %x", hdr[12:20])
	}
	payload := make([]byte, dataLen)
	if _, err := io.ReadFull(conn, payload); err != nil {
		t.Fatalf("read ENIP payload: %v", err)
	}

	// Verify CPF item count (1), type (0x000C), VendorID (1=Rockwell), DeviceType (14=PLC), ProductCode (166), ProductName ("1756-L83E/B")
	itemCount := binary.LittleEndian.Uint16(payload[0:2])
	itemType := binary.LittleEndian.Uint16(payload[2:4])
	if itemCount != 1 || itemType != 0x000C {
		t.Fatalf("unexpected CPF header: count=%d type=0x%04x", itemCount, itemType)
	}
	item := payload[6:]
	sinFamily := binary.BigEndian.Uint16(item[2:4])
	sinPort := binary.BigEndian.Uint16(item[4:6])
	sinIP := netip.AddrFrom4([4]byte(item[6:10]))
	vendorID := binary.LittleEndian.Uint16(item[18:20])
	devType := binary.LittleEndian.Uint16(item[20:22])
	prodCode := binary.LittleEndian.Uint16(item[22:24])
	nameLen := int(item[32])
	prodName := string(item[33 : 33+nameLen])

	if sinFamily != 2 || sinPort != 44818 || sinIP.String() != "10.10.2.40" {
		t.Fatalf("unexpected socket addr: family=%d port=%d ip=%s", sinFamily, sinPort, sinIP)
	}
	if vendorID != 1 || devType != 14 || prodCode != 166 || prodName != "1756-L83E/B" {
		t.Fatalf("unexpected CIP identity: vendor=%d type=%d prod=%d name=%q", vendorID, devType, prodCode, prodName)
	}

	// 2. RegisterSession (0x0065) -> valid session handle
	regReq := buildENIPEncapFrame(enipCmdRegisterSession, 0, 0, senderCtx, []byte{0x01, 0x00, 0x00, 0x00})
	if _, err := conn.Write(regReq); err != nil {
		t.Fatalf("write RegisterSession: %v", err)
	}
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatalf("read RegisterSession header: %v", err)
	}
	sessionHandle := binary.LittleEndian.Uint32(hdr[4:8])
	regLen := binary.LittleEndian.Uint16(hdr[2:4])
	regPayload := make([]byte, regLen)
	_, _ = io.ReadFull(conn, regPayload)
	if sessionHandle == 0 || binary.LittleEndian.Uint32(hdr[8:12]) != enipStatusSuccess {
		t.Fatalf("expected non-zero session handle and success, got handle=%d", sessionHandle)
	}

	// 3. ListServices (0x0004)
	lsReq := buildENIPEncapFrame(enipCmdListServices, sessionHandle, 0, senderCtx, nil)
	if _, err := conn.Write(lsReq); err != nil {
		t.Fatalf("write ListServices: %v", err)
	}
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatalf("read ListServices header: %v", err)
	}
	lsPayload := make([]byte, binary.LittleEndian.Uint16(hdr[2:4]))
	_, _ = io.ReadFull(conn, lsPayload)
	if !strings.Contains(string(lsPayload), "Communications") {
		t.Fatalf("expected Communications in ListServices response, got %q", string(lsPayload))
	}
}

func TestHTTPAPIAndCrossProtocolSync(t *testing.T) {
	st := openTestStore(t)
	bus := core.NewTelemetryBus(64)
	twin := New("hmi01", netip.MustParseAddr("10.10.2.50"), "hmi01.ot.simverse", st)
	twin.SetTelemetryBus(bus)

	// 1. HTML dashboard on GET / via HandleCustomHTTP (:80)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	twin.HandleCustomHTTP(PortHTTP, rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "SIMATIC S7-1516-3 PN/DP") {
		t.Fatalf("unexpected HMI HTML response: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Switch mode via POST /api/v1/mode
	req = httptest.NewRequest(http.MethodPost, "/api/v1/mode", strings.NewReader(`{"mode":"PROGRAM"}`))
	rec = httptest.NewRecorder()
	twin.HandleHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"mode":"PROGRAM"`) {
		t.Fatalf("mode update failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// Invalid mode rejected with 400
	req = httptest.NewRequest(http.MethodPost, "/api/v1/mode", strings.NewReader(`{"mode":"INVALID"}`))
	rec = httptest.NewRecorder()
	twin.HandleHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid mode, got %d", rec.Code)
	}

	// 3. Update coils via POST /api/v1/coils
	req = httptest.NewRequest(http.MethodPost, "/api/v1/coils", strings.NewReader(`{"address":3,"value":true}`))
	rec = httptest.NewRecorder()
	twin.HandleHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("coil update failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 4. Update registers via POST /api/v1/registers
	req = httptest.NewRequest(http.MethodPost, "/api/v1/registers", strings.NewReader(`{"holding_registers":{"0":2200,"5":999}}`))
	rec = httptest.NewRecorder()
	twin.HandleHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("register update failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 5. Verify HTTP API mutations are immediately visible over Modbus TCP!
	conn := startCustomTCPTestConn(t, twin, PortModbusTCP)
	_, _, pdu := sendModbusFrame(t, conn, 1, 1, []byte{0x03, 0x00, 0x00, 0x00, 0x01})
	if binary.BigEndian.Uint16(pdu[2:4]) != 2200 {
		t.Fatalf("expected holding register 0 = 2200 via Modbus, got %d", binary.BigEndian.Uint16(pdu[2:4]))
	}
	_, _, pdu = sendModbusFrame(t, conn, 2, 1, []byte{0x01, 0x00, 0x03, 0x00, 0x01})
	if pdu[2] != 0x01 {
		t.Fatalf("expected coil 3 = true via Modbus, got %x", pdu)
	}

	// 6. Verify 3 HTTP telemetry events emitted (mode, coils, registers).
	evts := bus.Query(core.TelemetryFilter{Source: "hmi01", Category: "ics", Severity: "warn"})
	if len(evts) != 3 {
		t.Fatalf("expected 3 HTTP API telemetry events, got %d", len(evts))
	}
}

func TestSNMPMIBAndCommunity(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	twin := New("plc-snmp", netip.MustParseAddr("10.10.2.60"), "plc-snmp.ot.simverse", st)
	if err := twin.Seed(ctx, map[string]any{
		"profile":   ProfileSchneiderModicon,
		"community": "ot-readonly",
	}); err != nil {
		t.Fatalf("seed snmp: %v", err)
	}

	buildGet := func(community string, oids ...string) []byte {
		vars := make([]gosnmp.SnmpPDU, len(oids))
		for i, oid := range oids {
			vars[i] = gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Null}
		}
		pkt := &gosnmp.SnmpPacket{
			Version:   gosnmp.Version2c,
			Community: community,
			PDUType:   gosnmp.GetRequest,
			RequestID: 101,
			Variables: vars,
		}
		raw, err := pkt.MarshalMsg()
		if err != nil {
			t.Fatalf("marshal snmp get: %v", err)
		}
		return raw
	}

	// Wrong community silently dropped.
	respBytes, err := twin.HandleSNMP(ctx, buildGet("public", ".1.3.6.1.2.1.1.1.0"))
	if err != nil || respBytes != nil {
		t.Fatalf("expected silent drop for wrong community, got len=%d err=%v", len(respBytes), err)
	}

	// Valid community returns Schneider Modicon MIB-II + ENTITY-MIB values.
	respBytes, err = twin.HandleSNMP(ctx, buildGet("ot-readonly",
		".1.3.6.1.2.1.1.1.0",
		".1.3.6.1.2.1.1.2.0",
		".1.3.6.1.2.1.47.1.1.1.1.12.1",
	))
	if err != nil || len(respBytes) == 0 {
		t.Fatalf("expected SNMP response, got err=%v", err)
	}
	helper := &gosnmp.GoSNMP{Version: gosnmp.Version2c}
	decoded, err := helper.SnmpDecodePacket(respBytes)
	if err != nil {
		t.Fatalf("decode SNMP response: %v", err)
	}
	if len(decoded.Variables) != 3 {
		t.Fatalf("expected 3 SNMP variables, got %d", len(decoded.Variables))
	}
	sysDescr := string(decoded.Variables[0].Value.([]byte))
	sysObjID, _ := decoded.Variables[1].Value.(string)
	mfg := string(decoded.Variables[2].Value.([]byte))
	if !strings.Contains(sysDescr, "Modicon M580") {
		t.Fatalf("unexpected sysDescr: %q", sysDescr)
	}
	if sysObjID != ".1.3.6.1.4.1.3833.1.7.255.1" {
		t.Fatalf("unexpected sysObjectID: %q", sysObjID)
	}
	if mfg != "Schneider Electric" {
		t.Fatalf("unexpected ENTITY-MIB manufacturer: %q", mfg)
	}
}

func TestSeedResetNilStoreAndApplianceTLS(t *testing.T) {
	ctx := context.Background()

	// 1. Verify nil store works cleanly in memory.
	memTwin := New("mem-plc", netip.MustParseAddr("10.10.2.70"), "", nil)
	if memTwin.Hostname() != "mem-plc.ot.simverse" {
		t.Fatalf("expected default hostname mem-plc.ot.simverse, got %q", memTwin.Hostname())
	}
	hookCalls := 0
	memTwin.SetServiceChangeHook(func() { hookCalls++ })

	if err := memTwin.Seed(ctx, map[string]any{
		"profile": ProfileRockwellControlLog,
		"mode":    "STOP",
		"coils":   map[string]bool{"10": true},
		"holding_registers": map[string]uint16{
			"20": 4321,
		},
		"tls": map[string]any{"appliance_cert": true},
	}); err != nil {
		t.Fatalf("seed nil-store twin: %v", err)
	}
	if hookCalls != 1 {
		t.Fatalf("expected service change hook called on Seed, got %d", hookCalls)
	}

	// Verify appliance TLS cert subject uses vendor name.
	tlsCfg := memTwin.DeviceTLSConfig(nil)
	cert, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: memTwin.Hostname()})
	if err != nil || cert == nil {
		t.Fatalf("expected appliance cert, got err=%v", err)
	}
	x509Cert, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse appliance cert: %v", err)
	}
	if len(x509Cert.Subject.Organization) == 0 || x509Cert.Subject.Organization[0] != "Rockwell Automation/Allen-Bradley" {
		t.Fatalf("unexpected cert organization: %+v", x509Cert.Subject.Organization)
	}

	// Verify Reset reverts profile, mode, coils, and registers back to default siemens_s7_1500 baseline.
	if err := memTwin.Reset(ctx); err != nil {
		t.Fatalf("reset twin: %v", err)
	}
	if hookCalls != 2 {
		t.Fatalf("expected service change hook called on Reset, got %d", hookCalls)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	rec := httptest.NewRecorder()
	memTwin.HandleHTTP(rec, req)
	var status map[string]any
	_ = json.NewDecoder(rec.Body).Decode(&status)
	if status["profile"] != ProfileSiemensS71500 || status["mode"] != ModeRun {
		t.Fatalf("expected reset to siemens_s7_1500 / RUN, got %+v", status)
	}
}

func TestModbusStrictUnitIDAndMEIVariants(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	twin := New("plc-strict", netip.MustParseAddr("10.10.2.80"), "plc-strict.ot.simverse", st)
	if err := twin.Seed(ctx, map[string]any{
		"unit_id":        7,
		"strict_unit_id": true,
	}); err != nil {
		t.Fatalf("seed strict unit id: %v", err)
	}

	conn := startCustomTCPTestConn(t, twin, PortModbusTCP)

	// Mismatched unit ID -> exception 0x0B
	_, _, pdu := sendModbusFrame(t, conn, 1, 2, []byte{0x01, 0x00, 0x00, 0x00, 0x01})
	if !bytes.Equal(pdu, []byte{0x81, exGatewayTargetNoResponse}) {
		t.Fatalf("expected exception 0x0B for mismatched unit ID, got %x", pdu)
	}
	// Matching unit ID 7 succeeds
	_, _, pdu = sendModbusFrame(t, conn, 2, 7, []byte{0x01, 0x00, 0x00, 0x00, 0x01})
	if len(pdu) != 3 || pdu[0] != 0x01 {
		t.Fatalf("expected FC 0x01 success for unit ID 7, got %x", pdu)
	}
	// MEI Regular (0x02) returns 7 objects; Specific (0x04, object 0x04) returns model
	_, _, pdu = sendModbusFrame(t, conn, 3, 7, []byte{0x2B, 0x0E, 0x02, 0x00})
	if len(pdu) < 10 || pdu[6] != 7 {
		t.Fatalf("expected 7 MEI objects for regular device ID, got %x", pdu)
	}
	_, _, pdu = sendModbusFrame(t, conn, 4, 7, []byte{0x2B, 0x0E, 0x04, 0x04})
	if len(pdu) < 10 || pdu[6] != 1 || !strings.Contains(string(pdu), "SIMATIC S7-1516-3 PN/DP") {
		t.Fatalf("expected specific MEI object 0x04 model, got %q", string(pdu))
	}
}

func TestConcurrentMultiProtocolAccess(t *testing.T) {
	st := openTestStore(t)
	bus := core.NewTelemetryBus(256)
	twin := New("plc-conc", netip.MustParseAddr("10.10.2.90"), "plc-conc.ot.simverse", st)
	twin.SetTelemetryBus(bus)

	mbConn := startCustomTCPTestConn(t, twin, PortModbusTCP)
	s7Conn := startCustomTCPTestConn(t, twin, PortS7comm)
	opcConn := startCustomTCPTestConn(t, twin, PortOPCUA)

	errs := make(chan error, 4)
	done := make(chan struct{}, 4)

	// Worker 1: Modbus writes & reads
	go func() {
		defer func() { done <- struct{}{} }()
		for i := uint16(0); i < 10; i++ {
			req := []byte{
				byte(i >> 8), byte(i + 1), 0x00, 0x00, 0x00, 0x06, 0x01,
				0x06, 0x00, byte(i), 0x00, byte(i + 10),
			}
			if _, err := mbConn.Write(req); err != nil {
				errs <- err
				return
			}
			var resp [12]byte
			if _, err := io.ReadFull(mbConn, resp[:]); err != nil {
				errs <- err
				return
			}
			if resp[7] != 0x06 {
				errs <- io.ErrUnexpectedEOF
				return
			}
		}
	}()

	// Worker 2: HTTP API reads
	go func() {
		defer func() { done <- struct{}{} }()
		for i := 0; i < 10; i++ {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
			rec := httptest.NewRecorder()
			twin.HandleHTTP(rec, req)
			if rec.Code != http.StatusOK {
				errs <- io.ErrUnexpectedEOF
				return
			}
		}
	}()

	// Worker 3: S7comm COTP CR -> CC
	go func() {
		defer func() { done <- struct{}{} }()
		cr := []byte{
			0x03, 0x00, 0x00, 0x16,
			0x11, 0xE0, 0x00, 0x00, 0x00, 0x01, 0x00,
			0xC0, 0x01, 0x0A, 0xC1, 0x02, 0x01, 0x00, 0xC2, 0x02, 0x01, 0x02,
		}
		if _, err := s7Conn.Write(cr); err != nil {
			errs <- err
			return
		}
		var hdr [4]byte
		if _, err := io.ReadFull(s7Conn, hdr[:]); err != nil {
			errs <- err
			return
		}
		body := make([]byte, int(binary.BigEndian.Uint16(hdr[2:4]))-4)
		if _, err := io.ReadFull(s7Conn, body); err != nil {
			errs <- err
			return
		}
		if len(body) < 2 || body[1] != 0xD0 {
			errs <- io.ErrUnexpectedEOF
			return
		}
	}()

	// Worker 4: OPC-UA HEL -> ACK
	go func() {
		defer func() { done <- struct{}{} }()
		hel := make([]byte, 32)
		copy(hel[0:4], "HELF")
		binary.LittleEndian.PutUint32(hel[4:8], 32)
		binary.LittleEndian.PutUint32(hel[12:16], 65535)
		binary.LittleEndian.PutUint32(hel[16:20], 65535)
		binary.LittleEndian.PutUint32(hel[28:32], 0xFFFFFFFF)
		if _, err := opcConn.Write(hel); err != nil {
			errs <- err
			return
		}
		var ack [28]byte
		if _, err := io.ReadFull(opcConn, ack[:]); err != nil {
			errs <- err
			return
		}
		if string(ack[0:4]) != "ACKF" {
			errs <- io.ErrUnexpectedEOF
			return
		}
	}()

	for i := 0; i < 4; i++ {
		<-done
	}
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent worker failed: %v", err)
	}
}

package iot

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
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
	// Use a temp file per test to avoid shared :memory: state across tests.
	dsn := "sqlite://" + t.TempDir() + "/iot_test.db"
	st, err := store.Open(context.Background(), dsn)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestProfilesAndCustomPorts(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("iot01", netip.MustParseAddr("10.10.2.10"), "iot01.net.simverse", st)

	if tw.Vendor() != "iot" {
		t.Fatalf("expected vendor iot, got %q", tw.Vendor())
	}
	if tw.ID() != "iot01" || tw.IP().String() != "10.10.2.10" || tw.Hostname() != "iot01.net.simverse" {
		t.Fatalf("unexpected identity: %s %s %s", tw.ID(), tw.IP(), tw.Hostname())
	}

	hookCalls := 0
	tw.SetServiceChangeHook(func() { hookCalls++ })

	cases := []struct {
		profile     string
		wantModel   string
		wantPorts   map[uint16]string
		wantNoPorts []uint16
	}{
		{
			profile:     "axis_camera",
			wantModel:   "AXIS P3265-LVE",
			wantPorts:   map[uint16]string{80: "http", 554: "rtsp"},
			wantNoPorts: []uint16{1883, 47808},
		},
		{
			profile:     "hikvision_nvr",
			wantModel:   "DS-7616NI-K2",
			wantPorts:   map[uint16]string{80: "http", 554: "rtsp"},
			wantNoPorts: []uint16{1883, 47808},
		},
		{
			profile:     "mqtt_gateway",
			wantModel:   "SB-GW-400",
			wantPorts:   map[uint16]string{80: "http", 1883: "mqtt", 47808: "bacnet"},
			wantNoPorts: []uint16{554},
		},
		{
			profile:     "badge_controller",
			wantModel:   "VertX V1000",
			wantPorts:   map[uint16]string{80: "http", 1883: "mqtt"},
			wantNoPorts: []uint16{554, 47808},
		},
		{
			profile:     "smart_thermostat",
			wantModel:   "T10-BAC-Pro",
			wantPorts:   map[uint16]string{80: "http", 1883: "mqtt", 47808: "bacnet"},
			wantNoPorts: []uint16{554},
		},
	}

	for _, tc := range cases {
		if err := tw.Seed(ctx, map[string]any{"profile": tc.profile}); err != nil {
			t.Fatalf("seed profile %s: %v", tc.profile, err)
		}
		if !tw.ServiceEnabled("https") || !tw.ServiceEnabled("snmp") {
			t.Fatalf("profile %s: expected https and snmp enabled", tc.profile)
		}
		if tw.ServiceEnabled("ssh") {
			t.Fatalf("profile %s: expected ssh disabled", tc.profile)
		}
		got := make(map[uint16]string)
		for _, cp := range tw.CustomPorts() {
			got[cp.Port] = cp.Name
		}
		for port, name := range tc.wantPorts {
			if got[port] != name {
				t.Fatalf("profile %s: expected port %d (%s), got %+v", tc.profile, port, name, got)
			}
		}
		for _, forbidden := range tc.wantNoPorts {
			if _, ok := got[forbidden]; ok {
				t.Fatalf("profile %s: unexpected port %d in %+v", tc.profile, forbidden, got)
			}
		}

		// Verify /api/v1/info reports the profile model.
		req := httptest.NewRequest(http.MethodGet, "/api/v1/info", nil)
		req.SetBasicAuth("admin", "simverse")
		rec := httptest.NewRecorder()
		tw.HandleCustomHTTP(PortHTTP, rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("profile %s: /api/v1/info status=%d body=%s", tc.profile, rec.Code, rec.Body.String())
		}
		var info map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
			t.Fatalf("decode info: %v", err)
		}
		if info["model"] != tc.wantModel {
			t.Fatalf("profile %s: want model %q, got %v", tc.profile, tc.wantModel, info["model"])
		}
	}

	if hookCalls != len(cases) {
		t.Fatalf("expected %d service change hook calls, got %d", len(cases), hookCalls)
	}
}

func TestMQTTWireProtocol(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := openTestStore(t)
	tw := New("gw01", netip.MustParseAddr("10.10.2.20"), "gw01.net.simverse", st)
	if err := tw.Seed(ctx, map[string]any{"profile": "mqtt_gateway"}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	bus := core.NewTelemetryBus(64)
	tw.SetTelemetryBus(bus)

	// Client 1: connect, subscribe to wildcard building/#, receive retained messages, publish QoS 1, ping, disconnect.
	c1, s1 := net.Pipe()
	errCh1 := make(chan error, 1)
	go func() {
		errCh1 <- tw.HandleCustomTCP(ctx, PortMQTT, s1)
	}()
	defer c1.Close()

	r1 := bufio.NewReader(c1)

	// 1. CONNECT (0x10)
	connectBody := buildMQTTConnectBody("sensor-pub-1", "", "")
	if _, err := c1.Write(encodeMQTTPacket(mqttConnect, 0, connectBody)); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	pktType, _, body, err := readMQTTPacket(r1)
	if err != nil || pktType != mqttConnack || len(body) != 2 || body[1] != 0x00 {
		t.Fatalf("expected CONNACK(0), got type=%d body=%x err=%v", pktType, body, err)
	}

	// 2. SUBSCRIBE (0x82) to "building/+/temperature"
	subBody := make([]byte, 0, 32)
	subBody = append(subBody, 0x00, 0x0A) // Packet ID = 10
	subBody = appendMQTTString(subBody, "building/+/temperature")
	subBody = append(subBody, 0x01) // QoS 1
	if _, err := c1.Write(encodeMQTTPacket(mqttSubscribe, 0x02, subBody)); err != nil {
		t.Fatalf("write SUBSCRIBE: %v", err)
	}
	pktType, _, body, err = readMQTTPacket(r1)
	if err != nil || pktType != mqttSuback || len(body) != 3 || binary.BigEndian.Uint16(body[0:2]) != 10 || body[2] != 0x01 {
		t.Fatalf("expected SUBACK(id=10, qos=1), got type=%d body=%x err=%v", pktType, body, err)
	}

	// Expect retained PUBLISH delivered immediately for building/floor2/temperature!
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	pktType, flags, body, err := readMQTTPacket(r1)
	if err != nil || pktType != mqttPublish {
		t.Fatalf("expected retained PUBLISH after SUBSCRIBE, got type=%d err=%v", pktType, err)
	}
	if (flags & 0x01) == 0 {
		t.Fatalf("expected retain flag set on retained delivery, flags=%x", flags)
	}
	topic, _, payload, err := parseMQTTPublish(body, (flags&0x06)>>1)
	if err != nil || topic != "building/floor2/temperature" || string(payload) != "22.8" {
		t.Fatalf("unexpected retained message: topic=%q payload=%q err=%v", topic, string(payload), err)
	}

	// 3. Connect a second client (subscriber) to verify live fanout.
	c2, s2 := net.Pipe()
	go func() { _ = tw.HandleCustomTCP(ctx, PortMQTT, s2) }()
	defer c2.Close()
	r2 := bufio.NewReader(c2)

	_, _ = c2.Write(encodeMQTTPacket(mqttConnect, 0, buildMQTTConnectBody("sub-2", "", "")))
	_, _, _, _ = readMQTTPacket(r2) // CONNACK
	sub2 := append([]byte{0x00, 0x0B}, appendMQTTString(nil, "building/floor3/#")...)
	sub2 = append(sub2, 0x00)
	_, _ = c2.Write(encodeMQTTPacket(mqttSubscribe, 0x02, sub2))
	_, _, _, _ = readMQTTPacket(r2) // SUBACK

	// 4. Client 1 PUBLISH QoS 1 retained message on "building/floor3/humidity" -> PUBACK (0x40)
	pubFrame := encodeMQTTPublish("building/floor3/humidity", []byte("51.2"), 1, true, 42)
	if _, err := c1.Write(pubFrame); err != nil {
		t.Fatalf("write PUBLISH: %v", err)
	}
	pktType, _, body, err = readMQTTPacket(r1)
	if err != nil || pktType != mqttPuback || len(body) != 2 || binary.BigEndian.Uint16(body) != 42 {
		t.Fatalf("expected PUBACK(42), got type=%d body=%x err=%v", pktType, body, err)
	}

	// Verify Client 2 received live fanout PUBLISH!
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	pktType, _, body, err = readMQTTPacket(r2)
	if err != nil || pktType != mqttPublish {
		t.Fatalf("expected live fanout PUBLISH on client 2, got type=%d err=%v", pktType, err)
	}
	topic, _, payload, _ = parseMQTTPublish(body, 0)
	if topic != "building/floor3/humidity" || string(payload) != "51.2" {
		t.Fatalf("unexpected fanout payload: topic=%q payload=%q", topic, string(payload))
	}

	// 5. QoS 2 PUBLISH -> PUBREC -> PUBREL -> PUBCOMP
	pubQoS2 := encodeMQTTPublish("building/floor3/co2", []byte("610"), 2, false, 99)
	if _, err := c1.Write(pubQoS2); err != nil {
		t.Fatalf("write PUBLISH QoS2: %v", err)
	}
	pktType, _, body, err = readMQTTPacket(r1)
	if err != nil || pktType != mqttPubrec || len(body) != 2 || binary.BigEndian.Uint16(body) != 99 {
		t.Fatalf("expected PUBREC(99), got type=%d body=%x err=%v", pktType, body, err)
	}
	if _, err := c1.Write(encodeMQTTPacket(mqttPubrel, 0x02, []byte{0x00, 99})); err != nil {
		t.Fatalf("write PUBREL: %v", err)
	}
	pktType, _, body, err = readMQTTPacket(r1)
	if err != nil || pktType != mqttPubcomp || len(body) != 2 || binary.BigEndian.Uint16(body) != 99 {
		t.Fatalf("expected PUBCOMP(99), got type=%d body=%x err=%v", pktType, body, err)
	}

	// 6. UNSUBSCRIBE -> UNSUBACK
	unsubBody := append([]byte{0x00, 0x0C}, appendMQTTString(nil, "building/+/temperature")...)
	if _, err := c1.Write(encodeMQTTPacket(mqttUnsubscribe, 0x02, unsubBody)); err != nil {
		t.Fatalf("write UNSUBSCRIBE: %v", err)
	}
	pktType, _, body, err = readMQTTPacket(r1)
	if err != nil || pktType != mqttUnsuback || len(body) != 2 || binary.BigEndian.Uint16(body) != 12 {
		t.Fatalf("expected UNSUBACK(12), got type=%d body=%x err=%v", pktType, body, err)
	}

	// 7. PINGREQ (0xC0) -> PINGRESP (0xD0)
	if _, err := c1.Write([]byte{0xC0, 0x00}); err != nil {
		t.Fatalf("write PINGREQ: %v", err)
	}
	pktType, _, body, err = readMQTTPacket(r1)
	if err != nil || pktType != mqttPingresp || len(body) != 0 {
		t.Fatalf("expected PINGRESP, got type=%d body=%x err=%v", pktType, body, err)
	}

	// 8. DISCONNECT (0xE0)
	_, _ = c1.Write([]byte{0xE0, 0x00})
	select {
	case err := <-errCh1:
		if err != nil {
			t.Fatalf("expected clean disconnect, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for MQTT handler exit")
	}

	// 7. Verify topic persisted & visible over HTTP GET /api/v1/topics
	req := httptest.NewRequest(http.MethodGet, "/api/v1/topics/building/floor3/humidity", nil)
	req.SetBasicAuth("admin", "simverse")
	rec := httptest.NewRecorder()
	tw.HandleHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "51.2") {
		t.Fatalf("expected persisted MQTT topic over HTTP, got %d %s", rec.Code, rec.Body.String())
	}

	// 8. Verify TelemetryBus recorded MQTT publish event
	evts := bus.Query(core.TelemetryFilter{Source: "gw01", Category: "iot"})
	if len(evts) == 0 || evts[0].Protocol != "mqtt" {
		t.Fatalf("expected mqtt telemetry event, got %+v", evts)
	}

	// 9. Verify MQTT auth failure emits auth telemetry and returns CONNACK 0x04
	c3, s3 := net.Pipe()
	go func() { _ = tw.HandleCustomTCP(ctx, PortMQTT, s3) }()
	defer c3.Close()
	r3 := bufio.NewReader(c3)
	_, _ = c3.Write(encodeMQTTPacket(mqttConnect, 0, buildMQTTConnectBody("bad-client", "admin", "wrongpass")))
	pktType, _, body, err = readMQTTPacket(r3)
	if err != nil || pktType != mqttConnack || len(body) != 2 || body[1] != 0x04 {
		t.Fatalf("expected CONNACK(0x04) on bad creds, got type=%d body=%x err=%v", pktType, body, err)
	}
	authEvts := bus.Query(core.TelemetryFilter{Source: "gw01", Category: "auth"})
	if len(authEvts) == 0 {
		t.Fatalf("expected auth failure telemetry event for MQTT")
	}
}

func buildMQTTConnectBody(clientID, user, pass string) []byte {
	var flags byte = 0x02 // Clean Session
	if user != "" {
		flags |= 0x80
	}
	if pass != "" {
		flags |= 0x40
	}
	b := make([]byte, 0, 64)
	b = appendMQTTString(b, "MQTT")
	b = append(b, 0x04, flags, 0x00, 0x3C) // Level 4 (3.1.1), flags, keepalive=60
	b = appendMQTTString(b, clientID)
	if user != "" {
		b = appendMQTTString(b, user)
	}
	if pass != "" {
		b = appendMQTTString(b, pass)
	}
	return b
}

func TestRTSPWireProtocol(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := openTestStore(t)
	tw := New("cam01", netip.MustParseAddr("10.10.2.30"), "cam01.net.simverse", st)
	bus := core.NewTelemetryBus(64)
	tw.SetTelemetryBus(bus)

	client, server := net.Pipe()
	go func() {
		_ = tw.HandleCustomTCP(ctx, PortRTSP, server)
	}()
	defer client.Close()

	reader := bufio.NewReader(client)
	sendRTSP := func(raw string) (string, map[string]string, string) {
		t.Helper()
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := client.Write([]byte(raw)); err != nil {
			t.Fatalf("write rtsp: %v", err)
		}
		statusLine, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read status: %v", err)
		}
		hdrs := make(map[string]string)
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("read hdr: %v", err)
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				break
			}
			if idx := strings.IndexByte(line, ':'); idx > 0 {
				hdrs[strings.ToLower(strings.TrimSpace(line[:idx]))] = strings.TrimSpace(line[idx+1:])
			}
		}
		var body string
		if cl := hdrs["content-length"]; cl != "" {
			var n int
			for _, ch := range cl {
				n = n*10 + int(ch-'0')
			}
			buf := make([]byte, n)
			if _, err := io.ReadFull(reader, buf); err != nil {
				t.Fatalf("read sdp body: %v", err)
			}
			body = string(buf)
		}
		return strings.TrimSpace(statusLine), hdrs, body
	}

	// 1. OPTIONS
	status, hdrs, _ := sendRTSP("OPTIONS rtsp://10.10.2.30:554/axis-media/media.amp RTSP/1.0\r\nCSeq: 1\r\n\r\n")
	if status != "RTSP/1.0 200 OK" || hdrs["cseq"] != "1" || !strings.Contains(hdrs["public"], "DESCRIBE") {
		t.Fatalf("unexpected OPTIONS response: %s %+v", status, hdrs)
	}

	// 2. DESCRIBE -> SDP v=0 + H264
	status, hdrs, body := sendRTSP("DESCRIBE rtsp://10.10.2.30:554/axis-media/media.amp RTSP/1.0\r\nCSeq: 2\r\nAccept: application/sdp\r\n\r\n")
	if status != "RTSP/1.0 200 OK" || hdrs["cseq"] != "2" || hdrs["content-type"] != "application/sdp" {
		t.Fatalf("unexpected DESCRIBE response: %s %+v", status, hdrs)
	}
	if !strings.Contains(body, "v=0") || !strings.Contains(body, "H264/90000") || !strings.Contains(body, "10.10.2.30") {
		t.Fatalf("unexpected SDP body:\n%s", body)
	}

	// 3. SETUP -> returns Session ID
	status, hdrs, _ = sendRTSP("SETUP rtsp://10.10.2.30:554/axis-media/media.amp/trackID=1 RTSP/1.0\r\nCSeq: 3\r\nTransport: RTP/AVP;unicast;client_port=45000-45001\r\n\r\n")
	if status != "RTSP/1.0 200 OK" || hdrs["cseq"] != "3" || hdrs["session"] == "" {
		t.Fatalf("unexpected SETUP response: %s %+v", status, hdrs)
	}
	sessID := cleanRTSPSessionID(hdrs["session"])
	if !strings.Contains(hdrs["transport"], "server_port=") {
		t.Fatalf("expected server_port in Transport header, got %q", hdrs["transport"])
	}

	// 4. PLAY
	status, hdrs, _ = sendRTSP("PLAY rtsp://10.10.2.30:554/axis-media/media.amp RTSP/1.0\r\nCSeq: 4\r\nSession: " + sessID + "\r\n\r\n")
	if status != "RTSP/1.0 200 OK" || hdrs["cseq"] != "4" || !strings.Contains(hdrs["rtp-info"], "seq=1") {
		t.Fatalf("unexpected PLAY response: %s %+v", status, hdrs)
	}

	// 5. TEARDOWN
	status, hdrs, _ = sendRTSP("TEARDOWN rtsp://10.10.2.30:554/axis-media/media.amp RTSP/1.0\r\nCSeq: 5\r\nSession: " + sessID + "\r\n\r\n")
	if status != "RTSP/1.0 200 OK" || hdrs["cseq"] != "5" {
		t.Fatalf("unexpected TEARDOWN response: %s %+v", status, hdrs)
	}

	// 6. PLAY after TEARDOWN -> 454 Session Not Found
	status, _, _ = sendRTSP("PLAY rtsp://10.10.2.30:554/axis-media/media.amp RTSP/1.0\r\nCSeq: 6\r\nSession: " + sessID + "\r\n\r\n")
	if !strings.HasPrefix(status, "RTSP/1.0 454") {
		t.Fatalf("expected 454 after TEARDOWN, got %q", status)
	}

	evts := bus.Query(core.TelemetryFilter{Source: "cam01", Category: "iot"})
	if len(evts) < 2 {
		t.Fatalf("expected RTSP PLAY and TEARDOWN telemetry events, got %+v", evts)
	}
}

func TestBACnetIPWireProtocol(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("hvac01", netip.MustParseAddr("10.10.2.40"), "hvac01.net.simverse", st)
	if err := tw.Seed(ctx, map[string]any{
		"profile":          "smart_thermostat",
		"bacnet_device_id": 400555,
		"bacnet_vendor_id": 17,
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	bus := core.NewTelemetryBus(64)
	tw.SetTelemetryBus(bus)

	// 1. Standard BACnet/IP Broadcast Who-Is (BVLC 0x81 0x0B len=8, NPDU 0x01 0x00, APDU 0x10 0x08)
	whoIs := []byte{0x81, 0x0B, 0x00, 0x08, 0x01, 0x00, 0x10, 0x08}
	resp, err := tw.HandleCustomUDP(ctx, PortBACnet, &net.UDPAddr{IP: net.IPv4(10, 10, 2, 1), Port: 47808}, whoIs)
	if err != nil {
		t.Fatalf("HandleCustomUDP bacnet: %v", err)
	}
	if len(resp) < 18 {
		t.Fatalf("expected valid I-Am frame, got %d bytes: %x", len(resp), resp)
	}
	if resp[0] != 0x81 || resp[1] != 0x0B || int(binary.BigEndian.Uint16(resp[2:4])) != len(resp) {
		t.Fatalf("invalid BVLC header: %x", resp[:4])
	}
	if resp[4] != 0x01 || resp[5] != 0x00 || resp[6] != 0x10 || resp[7] != 0x00 {
		t.Fatalf("invalid NPDU/I-Am APDU header: %x", resp[4:8])
	}
	if resp[8] != 0xC4 {
		t.Fatalf("expected ObjectIdentifier tag 0xC4, got 0x%02x", resp[8])
	}
	objID := binary.BigEndian.Uint32(resp[9:13])
	objType := objID >> 22
	instID := objID & 0x3FFFFF
	if objType != 8 || instID != 400555 {
		t.Fatalf("expected Device:400555, got type=%d inst=%d", objType, instID)
	}
	// Vendor ID at end of I-Am (tag 0x21, 17)
	if resp[len(resp)-2] != 0x21 || resp[len(resp)-1] != 17 {
		t.Fatalf("expected vendor ID 17, got %x", resp[len(resp)-2:])
	}

	// 2. Who-Is with range NOT covering 400555 -> silent (nil, nil)
	whoIsOutOfRange := []byte{
		0x81, 0x0B, 0x00, 0x0C,
		0x01, 0x00,
		0x10, 0x08,
		0x09, 0x01, // low = 1
		0x19, 0x64, // high = 100
	}
	resp, err = tw.HandleCustomUDP(ctx, PortBACnet, nil, whoIsOutOfRange)
	if err != nil || len(resp) != 0 {
		t.Fatalf("expected silent drop for out-of-range Who-Is, got resp=%x err=%v", resp, err)
	}

	// 3. Confirmed ReadProperty for model-name (property 70 = 0x46)
	devObj := (uint32(8) << 22) | 400555
	readProp := []byte{
		0x81, 0x0A, 0x00, 0x11,
		0x01, 0x04, // expecting reply
		0x00, 0x05, 0x01, 0x0C, // Confirmed-REQ, invoke=1, ReadProperty
		0x0C, byte(devObj >> 24), byte(devObj >> 16), byte(devObj >> 8), byte(devObj),
		0x19, 70, // property 70 = model-name
	}
	resp, err = tw.HandleCustomUDP(ctx, PortBACnet, nil, readProp)
	if err != nil || len(resp) == 0 || !bytes.Contains(resp, []byte("T10-BAC-Pro")) {
		t.Fatalf("expected ReadProperty response containing T10-BAC-Pro, got %x err=%v", resp, err)
	}

	evts := bus.Query(core.TelemetryFilter{Source: "hvac01", Category: "iot"})
	if len(evts) == 0 || evts[0].Protocol != "bacnet" {
		t.Fatalf("expected bacnet telemetry event, got %+v", evts)
	}
}

func TestHTTPEndpointsAndAuth(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("iot-web", netip.MustParseAddr("10.10.2.50"), "iot-web.net.simverse", st)
	bus := core.NewTelemetryBus(64)
	tw.SetTelemetryBus(bus)

	// 1. Auth enforced by default (admin/simverse)
	rec := httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/info", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", rec.Code)
	}
	authEvts := bus.Query(core.TelemetryFilter{Source: "iot-web", Category: "auth"})
	if len(authEvts) == 0 {
		t.Fatalf("expected auth failure telemetry event on 401")
	}

	// 2. ONVIF SOAP GetCapabilities (pre-auth) and GetDeviceInformation (authed)
	capBody := `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><tds:GetCapabilities xmlns:tds="http://www.onvif.org/ver10/device/wsdl"/></s:Body></s:Envelope>`
	req := httptest.NewRequest(http.MethodPost, "/onvif/device_service", strings.NewReader(capBody))
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "GetCapabilitiesResponse") || !strings.Contains(rec.Body.String(), "10.10.2.50/onvif/device_service") {
		t.Fatalf("unexpected ONVIF GetCapabilities: %d %s", rec.Code, rec.Body.String())
	}

	infoBody := `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><tds:GetDeviceInformation xmlns:tds="http://www.onvif.org/ver10/device/wsdl"/></s:Body></s:Envelope>`
	req = httptest.NewRequest(http.MethodPost, "/onvif/device_service", strings.NewReader(infoBody))
	req.SetBasicAuth("admin", "simverse")
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<tds:Manufacturer>AXIS</tds:Manufacturer>") || !strings.Contains(rec.Body.String(), "<tds:Model>AXIS P3265-LVE</tds:Model>") {
		t.Fatalf("unexpected ONVIF GetDeviceInformation: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Axis /axis-cgi/param.cgi list & update
	req = httptest.NewRequest(http.MethodGet, "/axis-cgi/param.cgi?action=list&group=Brand", nil)
	req.SetBasicAuth("admin", "simverse")
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "root.Brand.Brand=AXIS") {
		t.Fatalf("unexpected Axis param.cgi list: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/axis-cgi/param.cgi?action=update&Network.HostName=cam-lobby-01", nil)
	req.SetBasicAuth("admin", "simverse")
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "OK" {
		t.Fatalf("unexpected Axis param.cgi update: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Hikvision /ISAPI/System/deviceInfo GET & PUT
	if err := tw.Seed(ctx, map[string]any{"profile": "hikvision_nvr"}); err != nil {
		t.Fatalf("seed hikvision: %v", err)
	}
	req = httptest.NewRequest(http.MethodGet, "/ISAPI/System/deviceInfo", nil)
	req.SetBasicAuth("admin", "simverse")
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<model>DS-7616NI-K2</model>") {
		t.Fatalf("unexpected ISAPI GET: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPut, "/ISAPI/System/deviceInfo", strings.NewReader(`<DeviceInfo><deviceName>nvr-hq-01</deviceName></DeviceInfo>`))
	req.SetBasicAuth("admin", "simverse")
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<statusString>OK</statusString>") {
		t.Fatalf("unexpected ISAPI PUT: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Topics, Sensors, Doors, Firmware APIs on badge_controller with open auth configured
	if err := tw.Seed(ctx, map[string]any{
		"profile":       "badge_controller",
		"auth_required": false,
	}); err != nil {
		t.Fatalf("seed badge_controller: %v", err)
	}

	// Open auth works without Authorization header
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/topics", strings.NewReader(`{"topic":"building/alerts/fire","payload":"clear","retain":true}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "building/alerts/fire") {
		t.Fatalf("POST /api/v1/topics failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/topics", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "building/alerts/fire") {
		t.Fatalf("GET /api/v1/topics failed: %d %s", rec.Code, rec.Body.String())
	}

	// Sensors GET / PUT
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/v1/sensors/battery_volts", strings.NewReader(`{"value":12.1,"status":"low"}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "12.1") {
		t.Fatalf("PUT /api/v1/sensors failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/sensors", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "12.1") {
		t.Fatalf("GET /api/v1/sensors failed: %d %s", rec.Code, rec.Body.String())
	}

	// Doors unlock, lock, swipe
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/doors/door-1/unlock", strings.NewReader(`{"badge_id":"HID-999999"}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"state":"unlocked"`) {
		t.Fatalf("unlock door failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/doors/door-1/lock", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"state":"locked"`) {
		t.Fatalf("lock door failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/doors", strings.NewReader(`{"door_id":"door-2","action":"swipe","badge_id":"HID-007777","cardholder":"Bob Chen","granted":false,"reason":"expired_badge"}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "expired_badge") {
		t.Fatalf("badge swipe failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/doors", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Bob Chen") {
		t.Fatalf("GET /api/v1/doors missing swipe: %d %s", rec.Code, rec.Body.String())
	}

	// Firmware GET / POST upgrade
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/firmware", strings.NewReader(`{"version":"2.3.0.100","sha256":"deadbeef"}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "2.3.0.100") {
		t.Fatalf("POST /api/v1/firmware failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/firmware", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "upgrade_history") {
		t.Fatalf("GET /api/v1/firmware failed: %d %s", rec.Code, rec.Body.String())
	}
	auditEvts := bus.Query(core.TelemetryFilter{Source: "iot-web", Category: "audit"})
	if len(auditEvts) == 0 {
		t.Fatalf("expected audit telemetry event on firmware upgrade")
	}
}

func TestSNMPMIBII(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("cam-snmp", netip.MustParseAddr("10.10.2.60"), "cam-snmp.net.simverse", st)
	if err := tw.Seed(ctx, map[string]any{
		"profile":   "axis_camera",
		"community": "lab-ro",
		"location":  "Parking Deck West",
	}); err != nil {
		t.Fatalf("seed: %v", err)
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
			RequestID: 1234,
			Variables: vars,
		}
		raw, err := pkt.MarshalMsg()
		if err != nil {
			t.Fatalf("marshal snmp: %v", err)
		}
		return raw
	}

	// Wrong community silently dropped
	respRaw, err := tw.HandleSNMP(ctx, buildGet("wrong", "1.3.6.1.2.1.1.1.0"))
	if err != nil || len(respRaw) != 0 {
		t.Fatalf("expected silent drop for wrong community, got %d bytes err=%v", len(respRaw), err)
	}

	// Valid community fetches sysDescr, sysObjectID, sysUpTime, sysName, sysLocation
	respRaw, err = tw.HandleSNMP(ctx, buildGet("lab-ro",
		"1.3.6.1.2.1.1.1.0",
		"1.3.6.1.2.1.1.2.0",
		"1.3.6.1.2.1.1.3.0",
		"1.3.6.1.2.1.1.5.0",
		"1.3.6.1.2.1.1.6.0",
	))
	if err != nil || len(respRaw) == 0 {
		t.Fatalf("HandleSNMP failed: err=%v len=%d", err, len(respRaw))
	}
	helper := &gosnmp.GoSNMP{Version: gosnmp.Version2c}
	decoded, err := helper.SnmpDecodePacket(respRaw)
	if err != nil {
		t.Fatalf("decode snmp resp: %v", err)
	}
	if len(decoded.Variables) != 5 {
		t.Fatalf("expected 5 varbinds, got %d", len(decoded.Variables))
	}
	sysDescr := string(decoded.Variables[0].Value.([]byte))
	if !strings.Contains(sysDescr, "AXIS P3265-LVE") {
		t.Fatalf("unexpected sysDescr: %q", sysDescr)
	}
	if decoded.Variables[1].Value != ".1.3.6.1.4.1.368.1.2.3265" {
		t.Fatalf("unexpected sysObjectID: %v", decoded.Variables[1].Value)
	}
	if decoded.Variables[2].Type != gosnmp.TimeTicks {
		t.Fatalf("expected TimeTicks for sysUpTime, got %v", decoded.Variables[2].Type)
	}
	if string(decoded.Variables[3].Value.([]byte)) != "cam-snmp" {
		t.Fatalf("unexpected sysName: %s", decoded.Variables[3].Value)
	}
	if string(decoded.Variables[4].Value.([]byte)) != "Parking Deck West" {
		t.Fatalf("unexpected sysLocation: %s", decoded.Variables[4].Value)
	}
}

func TestPersistenceSeedResetAndNilStore(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	// 1. Mutate state in Twin #1
	tw1 := New("persist01", netip.MustParseAddr("10.10.2.70"), "persist01.net.simverse", st)
	if err := tw1.Seed(ctx, map[string]any{
		"profile":       "smart_thermostat",
		"auth_required": false,
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	rec := httptest.NewRecorder()
	tw1.HandleHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/firmware", strings.NewReader(`{"version":"9.9.9"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("firmware upgrade failed: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	tw1.HandleHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/v1/sensors/setpoint_c", strings.NewReader(`{"value":24.5}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("sensor update failed: %d", rec.Code)
	}

	// 2. Reload fresh Twin #2 against the same store — persisted mutations must be present!
	tw2 := New("persist01", netip.MustParseAddr("10.10.2.70"), "persist01.net.simverse", st)
	rec = httptest.NewRecorder()
	tw2.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/firmware", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "9.9.9") {
		t.Fatalf("expected persisted firmware 9.9.9 on reload, got %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	tw2.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/sensors/setpoint_c", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "24.5") {
		t.Fatalf("expected persisted setpoint 24.5 on reload, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. Reset restores baseline axis_camera state
	if err := tw2.Reset(ctx); err != nil {
		t.Fatalf("reset: %v", err)
	}
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/info", nil)
	req.SetBasicAuth("admin", "simverse")
	tw2.HandleHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"profile":"axis_camera"`) {
		t.Fatalf("expected reset to axis_camera, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Stateless mode (st == nil) works without panicking
	memTwin := New("mem01", netip.MustParseAddr("10.10.2.71"), "mem01.net.simverse", nil)
	if err := memTwin.Seed(ctx, map[string]any{"profile": "mqtt_gateway", "auth_required": false}); err != nil {
		t.Fatalf("nil-store seed: %v", err)
	}
	rec = httptest.NewRecorder()
	memTwin.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/info", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "SB-GW-400") {
		t.Fatalf("nil-store info failed: %d %s", rec.Code, rec.Body.String())
	}
	if err := memTwin.Reset(ctx); err != nil {
		t.Fatalf("nil-store reset: %v", err)
	}
}

func TestTLSApplianceCertAndSSHDisabled(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("tls01", netip.MustParseAddr("10.10.2.80"), "tls01.net.simverse", st)

	// SSH disabled
	c, s := net.Pipe()
	_ = c.Close()
	if err := tw.HandleSSH(ctx, s); err == nil {
		t.Fatalf("expected error from HandleSSH on iot device")
	}

	// Appliance TLS cert generation
	if err := tw.Seed(ctx, map[string]any{
		"profile": "axis_camera",
		"tls":     map[string]any{"appliance_cert": true},
	}); err != nil {
		t.Fatalf("seed tls: %v", err)
	}
	tlsCfg := tw.DeviceTLSConfig(nil)
	cert, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "tls01.net.simverse"})
	if err != nil || cert == nil || len(cert.Certificate) == 0 {
		t.Fatalf("expected self-signed appliance cert, got err=%v", err)
	}
}


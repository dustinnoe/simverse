package bmc_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/devices/bmc"
	"github.com/gosnmp/gosnmp"
	"golang.org/x/crypto/ssh"
)

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "bmc_test.db")
	st, err := store.Open(context.Background(), "sqlite://"+dbPath)
	if err != nil {
		t.Fatalf("open sqlite store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func newTestTwin(t *testing.T, st *store.Store) (*bmc.Twin, *core.TelemetryBus) {
	t.Helper()
	ip := netip.MustParseAddr("10.10.2.50")
	tw := bmc.New("bmc01", ip, "bmc01.net.simverse", st)
	bus := core.NewTelemetryBus(256)
	tw.SetTelemetryBus(bus)
	return tw, bus
}

func doReq(t *testing.T, tw *bmc.Twin, method, target string, body any, headers map[string]string, basicUser, basicPass string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, target, rdr)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if basicUser != "" || basicPass != "" {
		req.SetBasicAuth(basicUser, basicPass)
	}
	rec := httptest.NewRecorder()
	tw.HandleHTTP(rec, req)
	return rec
}

func decodeJSON(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode json (status=%d, body=%q): %v", rec.Code, rec.Body.String(), err)
	}
	return out
}

func TestIdentityPortsAndNilStoreSafety(t *testing.T) {
	ip := netip.MustParseAddr("10.10.2.51")
	tw := bmc.New("bmc-mem", ip, "bmc-mem.net.simverse", nil)

	if tw.Vendor() != "bmc" {
		t.Fatalf("Vendor() = %q, want %q", tw.Vendor(), "bmc")
	}
	if tw.ID() != "bmc-mem" || tw.IP() != ip || tw.Hostname() != "bmc-mem.net.simverse" {
		t.Fatalf("unexpected identity: id=%s ip=%s host=%s", tw.ID(), tw.IP(), tw.Hostname())
	}

	for _, proto := range []string{"https", "http", "ssh", "snmp", "ipmi"} {
		if !tw.ServiceEnabled(proto) {
			t.Fatalf("expected service %q enabled by default", proto)
		}
	}
	if tw.ServiceEnabled("smb") {
		t.Fatalf("expected smb disabled")
	}

	cps := tw.CustomPorts()
	if len(cps) != 2 {
		t.Fatalf("CustomPorts() len = %d, want 2 (%+v)", len(cps), cps)
	}
	seen := map[string]uint16{}
	for _, cp := range cps {
		seen[cp.Network+":"+cp.Name] = cp.Port
	}
	if seen["http:http"] != 80 || seen["udp:ipmi"] != 623 {
		t.Fatalf("unexpected CustomPorts: %+v", cps)
	}

	// Verify HTTP port 80 custom handler delegates to Redfish ServiceRoot.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/redfish/v1", nil)
	tw.HandleCustomHTTP(80, rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HandleCustomHTTP(80) status = %d, want 200", rec.Code)
	}
	root := decodeJSON(t, rec)
	if root["Vendor"] != "Dell Inc." || root["Product"] != "PowerEdge R760" {
		t.Fatalf("unexpected default ServiceRoot: %+v", root)
	}
}

func TestAllBuiltInProfiles(t *testing.T) {
	cases := []struct {
		profile      string
		manufacturer string
		model        string
		bmcName      string
		fwVersion    string
		sysID        string
		mgrID        string
		user         string
		pass         string
		enterpriseID uint32
		sysObjID     string
	}{
		{
			profile:      "dell_idrac9",
			manufacturer: "Dell Inc.",
			model:        "PowerEdge R760",
			bmcName:      "iDRAC9",
			fwVersion:    "7.10.50.00",
			sysID:        "System.Embedded.1",
			mgrID:        "iDRAC.Embedded.1",
			user:         "root",
			pass:         "calvin",
			enterpriseID: 674,
			sysObjID:     ".1.3.6.1.4.1.674.10892.5",
		},
		{
			profile:      "hpe_ilo6",
			manufacturer: "HPE",
			model:        "ProLiant DL380 Gen11",
			bmcName:      "iLO 6",
			fwVersion:    "1.58",
			sysID:        "1",
			mgrID:        "1",
			user:         "Administrator",
			pass:         "simverse",
			enterpriseID: 232,
			sysObjID:     ".1.3.6.1.4.1.232.9.4.11",
		},
		{
			profile:      "supermicro_bmc",
			manufacturer: "Supermicro",
			model:        "SYS-221H-TNR",
			bmcName:      "AST2600 BMC",
			fwVersion:    "01.02.18",
			sysID:        "1",
			mgrID:        "1",
			user:         "ADMIN",
			pass:         "ADMIN",
			enterpriseID: 10876,
			sysObjID:     ".1.3.6.1.4.1.10876.101.1",
		},
		{
			profile:      "lenovo_xcc",
			manufacturer: "Lenovo",
			model:        "ThinkSystem SR650 V3",
			bmcName:      "XClarity Controller",
			fwVersion:    "3.20",
			sysID:        "1",
			mgrID:        "1",
			user:         "USERID",
			pass:         "simverse",
			enterpriseID: 19046,
			sysObjID:     ".1.3.6.1.4.1.19046.11.1",
		},
	}

	for _, tc := range cases {
		t.Run(tc.profile, func(t *testing.T) {
			st := newTestStore(t)
			tw, _ := newTestTwin(t, st)
			if err := tw.Seed(context.Background(), map[string]any{"profile": tc.profile}); err != nil {
				t.Fatalf("Seed(%s): %v", tc.profile, err)
			}

			// 1. Redfish ServiceRoot (unauthenticated)
			rec := doReq(t, tw, http.MethodGet, "/redfish/v1", nil, nil, "", "")
			if rec.Code != http.StatusOK {
				t.Fatalf("ServiceRoot status = %d", rec.Code)
			}
			root := decodeJSON(t, rec)
			if root["Vendor"] != tc.manufacturer || root["Product"] != tc.model {
				t.Fatalf("ServiceRoot mismatch: got %v / %v", root["Vendor"], root["Product"])
			}

			// 2. Redfish System & Manager using profile default credentials
			rec = doReq(t, tw, http.MethodGet, "/redfish/v1/Systems/"+tc.sysID, nil, nil, tc.user, tc.pass)
			if rec.Code != http.StatusOK {
				t.Fatalf("Systems/%s status = %d body=%s", tc.sysID, rec.Code, rec.Body.String())
			}
			sys := decodeJSON(t, rec)
			if sys["Model"] != tc.model || sys["PowerState"] != "On" {
				t.Fatalf("unexpected system: %+v", sys)
			}

			rec = doReq(t, tw, http.MethodGet, "/redfish/v1/Managers/"+tc.mgrID, nil, nil, tc.user, tc.pass)
			if rec.Code != http.StatusOK {
				t.Fatalf("Managers/%s status = %d", tc.mgrID, rec.Code)
			}
			mgr := decodeJSON(t, rec)
			if mgr["Model"] != tc.bmcName || mgr["FirmwareVersion"] != tc.fwVersion {
				t.Fatalf("unexpected manager: %+v", mgr)
			}

			// 3. IPMI GetChannelAuthenticationCapabilities reports profile EnterpriseID
			ipmiResp := sendIPMIGetAuthCaps(t, tw)
			gotOEM := uint32(ipmiResp[25]) | uint32(ipmiResp[26])<<8 | uint32(ipmiResp[27])<<16
			if gotOEM != tc.enterpriseID {
				t.Fatalf("IPMI OEM enterprise ID = %d, want %d", gotOEM, tc.enterpriseID)
			}

			// 4. SNMP sysObjectID matches profile
			vars := snmpGet(t, tw, "public", []string{"1.3.6.1.2.1.1.2.0"})
			if len(vars) != 1 || fmt.Sprint(vars[0].Value) != tc.sysObjID {
				t.Fatalf("SNMP sysObjectID = %+v, want %s", vars, tc.sysObjID)
			}
		})
	}
}

func TestRedfishFullWorkflowAndTelemetry(t *testing.T) {
	st := newTestStore(t)
	tw, bus := newTestTwin(t, st)

	// 1. Unauthenticated protected call returns 401 and emits auth telemetry
	rec := doReq(t, tw, http.MethodGet, "/redfish/v1/Systems", nil, nil, "", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	authEvs := bus.Query(core.TelemetryFilter{Source: "bmc01", Category: "auth", Severity: "warn"})
	if len(authEvs) == 0 {
		t.Fatalf("expected auth failure telemetry event on unauthenticated Redfish call")
	}

	// 2. Failed session login returns 401 and emits telemetry
	rec = doReq(t, tw, http.MethodPost, "/redfish/v1/SessionService/Sessions", map[string]any{
		"UserName": "root",
		"Password": "wrong",
	}, nil, "", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong session password, got %d", rec.Code)
	}

	// 3. Successful session creation returns 201 + X-Auth-Token + Location
	rec = doReq(t, tw, http.MethodPost, "/redfish/v1/SessionService/Sessions", map[string]any{
		"UserName": "root",
		"Password": "calvin",
	}, nil, "", "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("session create status = %d body=%s", rec.Code, rec.Body.String())
	}
	token := rec.Header().Get("X-Auth-Token")
	loc := rec.Header().Get("Location")
	if token == "" || !strings.HasPrefix(loc, "/redfish/v1/SessionService/Sessions/") {
		t.Fatalf("missing X-Auth-Token (%q) or Location (%q)", token, loc)
	}
	authHeaders := map[string]string{"X-Auth-Token": token}

	// 4. Systems GET & PATCH boot overrides using X-Auth-Token
	rec = doReq(t, tw, http.MethodGet, "/redfish/v1/Systems", nil, authHeaders, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("Systems collection status = %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodPatch, "/redfish/v1/Systems/System.Embedded.1", map[string]any{
		"Boot": map[string]any{
			"BootSourceOverrideEnabled": "Once",
			"BootSourceOverrideTarget":  "Pxe",
			"BootSourceOverrideMode":    "UEFI",
		},
		"IndicatorLED": "Blinking",
	}, authHeaders, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH System status = %d body=%s", rec.Code, rec.Body.String())
	}
	sys := decodeJSON(t, rec)
	boot := sys["Boot"].(map[string]any)
	if boot["BootSourceOverrideEnabled"] != "Once" || boot["BootSourceOverrideTarget"] != "Pxe" {
		t.Fatalf("boot override not persisted: %+v", boot)
	}
	if sys["IndicatorLED"] != "Blinking" {
		t.Fatalf("IndicatorLED = %v, want Blinking", sys["IndicatorLED"])
	}

	// 5. ComputerSystem.Reset across all 6 ResetTypes
	resetCases := []struct {
		resetType string
		wantState string
	}{
		{"ForceOff", "Off"},
		{"On", "On"},
		{"GracefulShutdown", "Off"},
		{"ForceRestart", "On"},
		{"GracefulRestart", "On"},
		{"PowerCycle", "On"},
	}
	for _, rc := range resetCases {
		rec = doReq(t, tw, http.MethodPost, "/redfish/v1/Systems/System.Embedded.1/Actions/ComputerSystem.Reset", map[string]any{
			"ResetType": rc.resetType,
		}, authHeaders, "", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("Reset(%s) status = %d body=%s", rc.resetType, rec.Code, rec.Body.String())
		}
		resp := decodeJSON(t, rec)
		if resp["PowerState"] != rc.wantState {
			t.Fatalf("Reset(%s) PowerState = %v, want %s", rc.resetType, resp["PowerState"], rc.wantState)
		}
	}

	// Verify telemetry emitted for power resets
	auditEvs := bus.Query(core.TelemetryFilter{Source: "bmc01", Category: "audit"})
	foundPowerCycle := false
	for _, ev := range auditEvs {
		if ev.Fields["reset_type"] == "PowerCycle" {
			foundPowerCycle = true
			break
		}
	}
	if !foundPowerCycle {
		t.Fatalf("expected TelemetryEvent for PowerCycle, got %+v", auditEvs)
	}

	// 6. Chassis, Thermal, and Power endpoints (On vs Off)
	rec = doReq(t, tw, http.MethodGet, "/redfish/v1/Chassis/System.Embedded.1/Thermal", nil, authHeaders, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("Thermal status = %d", rec.Code)
	}
	thermalOn := decodeJSON(t, rec)
	fansOn := thermalOn["Fans"].([]any)
	if len(fansOn) < 2 || fansOn[0].(map[string]any)["Reading"].(float64) <= 0 {
		t.Fatalf("expected spinning fans when PowerState=On: %+v", fansOn)
	}

	rec = doReq(t, tw, http.MethodGet, "/redfish/v1/Chassis/System.Embedded.1/Power", nil, authHeaders, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("Power status = %d", rec.Code)
	}
	powerOn := decodeJSON(t, rec)
	pcOn := powerOn["PowerControl"].([]any)[0].(map[string]any)
	if pcOn["PowerConsumedWatts"].(float64) < 100 {
		t.Fatalf("expected active power consumption when On, got %v", pcOn["PowerConsumedWatts"])
	}

	// Turn off and check standby watts
	_ = doReq(t, tw, http.MethodPost, "/redfish/v1/Systems/System.Embedded.1/Actions/ComputerSystem.Reset",
		map[string]any{"ResetType": "ForceOff"}, authHeaders, "", "")
	rec = doReq(t, tw, http.MethodGet, "/redfish/v1/Chassis/System.Embedded.1/Power", nil, authHeaders, "", "")
	powerOff := decodeJSON(t, rec)
	pcOff := powerOff["PowerControl"].([]any)[0].(map[string]any)
	if pcOff["PowerConsumedWatts"].(float64) >= 50 {
		t.Fatalf("expected low standby watts when Off, got %v", pcOff["PowerConsumedWatts"])
	}

	// 7. Managers SEL Entries (populated by resets!) + ClearLog
	rec = doReq(t, tw, http.MethodGet, "/redfish/v1/Managers/iDRAC.Embedded.1/LogServices/Sel/Entries", nil, authHeaders, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("SEL Entries status = %d", rec.Code)
	}
	selBefore := decodeJSON(t, rec)
	if selBefore["Members@odata.count"].(float64) < 6 {
		t.Fatalf("expected SEL entries recorded from resets, got %v", selBefore["Members@odata.count"])
	}

	rec = doReq(t, tw, http.MethodPost, "/redfish/v1/Managers/iDRAC.Embedded.1/LogServices/Sel/Actions/LogService.ClearLog", map[string]any{}, authHeaders, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("ClearLog status = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, tw, http.MethodGet, "/redfish/v1/Managers/iDRAC.Embedded.1/LogServices/Sel/Entries", nil, authHeaders, "", "")
	selAfter := decodeJSON(t, rec)
	if selAfter["Members@odata.count"].(float64) != 0 {
		t.Fatalf("expected 0 SEL entries after ClearLog, got %v", selAfter["Members@odata.count"])
	}
	secEvs := bus.Query(core.TelemetryFilter{Source: "bmc01", Category: "security"})
	if len(secEvs) == 0 {
		t.Fatalf("expected security telemetry event when SEL cleared")
	}

	// 8. AccountService GET / POST / DELETE
	rec = doReq(t, tw, http.MethodPost, "/redfish/v1/AccountService/Accounts", map[string]any{
		"UserName": "automation",
		"Password": "s3cr3t-password",
		"RoleId":   "Operator",
	}, authHeaders, "", "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create account status = %d body=%s", rec.Code, rec.Body.String())
	}
	accLoc := rec.Header().Get("Location")
	if accLoc == "" {
		t.Fatalf("missing Location header on created account")
	}

	// Authenticate as the newly created account via HTTP Basic Auth
	rec = doReq(t, tw, http.MethodGet, "/redfish/v1/AccountService/Accounts", nil, nil, "automation", "s3cr3t-password")
	if rec.Code != http.StatusOK {
		t.Fatalf("new account basic auth failed: status=%d", rec.Code)
	}
	accs := decodeJSON(t, rec)
	if accs["Members@odata.count"].(float64) != 2 {
		t.Fatalf("expected 2 accounts, got %v", accs["Members@odata.count"])
	}

	// Delete the created account
	rec = doReq(t, tw, http.MethodDelete, accLoc, nil, authHeaders, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("delete account status = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, tw, http.MethodGet, "/redfish/v1/Systems", nil, nil, "automation", "s3cr3t-password")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("deleted account should be unauthorized, got %d", rec.Code)
	}

	// 9. UpdateService / FirmwareInventory
	rec = doReq(t, tw, http.MethodGet, "/redfish/v1/UpdateService/FirmwareInventory", nil, authHeaders, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("FirmwareInventory status = %d", rec.Code)
	}
	fwList := decodeJSON(t, rec)
	if fwList["Members@odata.count"].(float64) < 2 {
		t.Fatalf("expected firmware inventory items, got %v", fwList["Members@odata.count"])
	}
	rec = doReq(t, tw, http.MethodGet, "/redfish/v1/UpdateService/FirmwareInventory/BMC", nil, authHeaders, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("FirmwareInventory/BMC status = %d", rec.Code)
	}
	bmcFW := decodeJSON(t, rec)
	if bmcFW["Version"] != "7.10.50.00" {
		t.Fatalf("BMC firmware version = %v, want 7.10.50.00", bmcFW["Version"])
	}

	// 10. DELETE Session invalidates X-Auth-Token
	rec = doReq(t, tw, http.MethodDelete, loc, nil, authHeaders, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE session status = %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/redfish/v1/Systems", nil, authHeaders, "", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("deleted session token should return 401, got %d", rec.Code)
	}
}

func sendIPMIGetAuthCaps(t *testing.T, tw *bmc.Twin) []byte {
	t.Helper()
	// Build spec-compliant IPMI v1.5 GetChannelAuthenticationCapabilities (NetFn=0x06, Cmd=0x38)
	// RMCP header: 06 00 ff 07
	// IPMI v1.5 session header: AuthType=00, Seq=00000000, SessID=00000000, MsgLen=09
	// Payload: rsAddr=20, netFn/rsLUN=18 (0x06<<2), chk1=c8, rqAddr=81, rqSeq/rqLUN=04 (seq=1), cmd=38, chan=8e, priv=04, chk2
	msg := []byte{0x20, 0x18, 0x00, 0x81, 0x04, 0x38, 0x8e, 0x04, 0x00}
	msg[2] = byte(-(int(msg[0]) + int(msg[1])))
	var s byte
	for _, b := range msg[3:8] {
		s += b
	}
	msg[8] = -s

	req := make([]byte, 14+len(msg))
	copy(req[0:4], []byte{0x06, 0x00, 0xff, 0x07})
	req[4] = 0x00
	req[13] = byte(len(msg))
	copy(req[14:], msg)

	resp, err := tw.HandleCustomUDP(context.Background(), 623, &net.UDPAddr{IP: net.ParseIP("10.10.0.100"), Port: 54321}, req)
	if err != nil {
		t.Fatalf("HandleCustomUDP(IPMI) err: %v", err)
	}
	if len(resp) != 30 {
		t.Fatalf("IPMI response len = %d, want 30", len(resp))
	}
	// Verify RMCP header and IPMI checksums
	if resp[0] != 0x06 || resp[3] != 0x07 || resp[13] != 16 {
		t.Fatalf("invalid RMCP/IPMI wrapper: %x", resp[:14])
	}
	payload := resp[14:]
	if byte(payload[0]+payload[1]+payload[2]) != 0 {
		t.Fatalf("invalid IPMI chk1 in response: %x", payload[:3])
	}
	var sum2 byte
	for _, b := range payload[3:] {
		sum2 += b
	}
	if sum2 != 0 {
		t.Fatalf("invalid IPMI chk2 in response: %x", payload[3:])
	}
	if payload[1]>>2 != 0x07 || payload[5] != 0x38 || payload[6] != 0x00 {
		t.Fatalf("unexpected NetFn/Cmd/CC: netFn=0x%02x cmd=0x%02x cc=0x%02x", payload[1]>>2, payload[5], payload[6])
	}
	// Verify sequence number echoed (rqSeq=1 -> 0x04)
	if payload[4]>>2 != 0x01 {
		t.Fatalf("expected echoed rqSeq=1, got %d", payload[4]>>2)
	}
	// Verify auth capabilities advertise IPMI v2.0 + Password + MD5
	if payload[8]&0x80 == 0 || payload[10]&0x02 == 0 {
		t.Fatalf("expected IPMI v2.0 capability bits set: authSupport=0x%02x extCap=0x%02x", payload[8], payload[10])
	}
	return resp
}

func TestIPMIASFPresencePingAndAuthCapabilities(t *testing.T) {
	st := newTestStore(t)
	tw, _ := newTestTwin(t, st)

	// 1. RMCP ASF Presence Ping (tag = 0x2a)
	ping := []byte{
		0x06, 0x00, 0xff, 0x06, // RMCP v1.0, ASF
		0x00, 0x00, 0x11, 0xbe, // IANA 4542
		0x80,       // Presence Ping
		0x2a,       // Message Tag
		0x00, 0x00, // Reserved, DataLen=0
	}
	pong, err := tw.HandleCustomUDP(context.Background(), 623, nil, ping)
	if err != nil {
		t.Fatalf("ASF ping error: %v", err)
	}
	if len(pong) != 28 {
		t.Fatalf("ASF pong len = %d, want 28", len(pong))
	}
	if pong[0] != 0x06 || pong[3] != 0x06 {
		t.Fatalf("unexpected RMCP header: %x", pong[:4])
	}
	if binary.BigEndian.Uint32(pong[4:8]) != 4542 {
		t.Fatalf("unexpected ASF IANA: %d", binary.BigEndian.Uint32(pong[4:8]))
	}
	if pong[8] != 0x40 || pong[9] != 0x2a || pong[11] != 0x10 {
		t.Fatalf("unexpected ASF pong header: type=0x%02x tag=0x%02x len=0x%02x", pong[8], pong[9], pong[11])
	}
	if binary.BigEndian.Uint32(pong[12:16]) != 674 {
		t.Fatalf("expected Dell enterprise ID 674 in pong, got %d", binary.BigEndian.Uint32(pong[12:16]))
	}
	if pong[20]&0x80 == 0 {
		t.Fatalf("expected IPMI supported bit (0x80) set in Supported Entities, got 0x%02x", pong[20])
	}

	// 2. IPMI v1.5 GetChannelAuthenticationCapabilities
	resp := sendIPMIGetAuthCaps(t, tw)
	gotOEM := uint32(resp[25]) | uint32(resp[26])<<8 | uint32(resp[27])<<16
	if gotOEM != 674 {
		t.Fatalf("Dell IPMI OEM ID = %d, want 674", gotOEM)
	}

	// 3. Malformed / wrong port packets are ignored cleanly
	if resp, err := tw.HandleCustomUDP(context.Background(), 999, nil, ping); err != nil || resp != nil {
		t.Fatalf("expected nil response on non-623 port")
	}
	if resp, err := tw.HandleCustomUDP(context.Background(), 623, nil, []byte{0x01, 0x02}); err != nil || resp != nil {
		t.Fatalf("expected nil response on short packet")
	}
}

func sshDialTCP(t *testing.T, tw *bmc.Twin, user, pass string) (*ssh.Client, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		_ = tw.HandleSSH(ctx, conn)
		_ = conn.Close()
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
		_ = ln.Close()
		<-done
		return nil, err
	}
	t.Cleanup(func() {
		_ = client.Close()
		cancel()
		_ = ln.Close()
		<-done
	})
	return client, nil
}

func sshExec(t *testing.T, client *ssh.Client, cmd string) string {
	t.Helper()
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession(%q): %v", cmd, err)
	}
	defer sess.Close()
	out, err := sess.CombinedOutput(cmd)
	if err != nil {
		t.Fatalf("CombinedOutput(%q): %v (out=%q)", cmd, err, string(out))
	}
	return string(out)
}

func TestSSHCLIAndCrossProtocolSync(t *testing.T) {
	st := newTestStore(t)
	tw, bus := newTestTwin(t, st)

	// 1. Invalid SSH credentials fail and emit auth telemetry
	if _, err := sshDialTCP(t, tw, "root", "badpass"); err == nil {
		t.Fatalf("expected SSH auth failure with wrong password")
	}
	sshAuthFails := bus.Query(core.TelemetryFilter{Source: "bmc01", Category: "auth", Severity: "warn"})
	if len(sshAuthFails) == 0 {
		t.Fatalf("expected SSH auth failure telemetry event")
	}

	// 2. Valid SSH login and commands
	client, err := sshDialTCP(t, tw, "root", "calvin")
	if err != nil {
		t.Fatalf("SSH dial failed: %v", err)
	}

	out := sshExec(t, client, "racadm getsysinfo")
	if !strings.Contains(out, "PowerEdge R760") || !strings.Contains(out, "7.10.50.00") || !strings.Contains(out, "Power Status            = ON") {
		t.Fatalf("unexpected racadm getsysinfo output:\n%s", out)
	}

	out = sshExec(t, client, "racadm serveraction powerstatus")
	if !strings.Contains(out, "Server power status: ON") {
		t.Fatalf("unexpected powerstatus output: %q", out)
	}

	// Power down via SSH and verify Redfish reflects PowerState == "Off"
	out = sshExec(t, client, "racadm serveraction powerdown")
	if !strings.Contains(out, "OFF") {
		t.Fatalf("unexpected powerdown output: %q", out)
	}
	rec := doReq(t, tw, http.MethodGet, "/redfish/v1/Systems/System.Embedded.1", nil, nil, "root", "calvin")
	sys := decodeJSON(t, rec)
	if sys["PowerState"] != "Off" {
		t.Fatalf("Redfish PowerState = %v after SSH powerdown, want Off", sys["PowerState"])
	}

	// Power up & powercycle via SSH
	out = sshExec(t, client, "racadm serveraction powerup")
	if !strings.Contains(out, "ON") {
		t.Fatalf("unexpected powerup output: %q", out)
	}
	out = sshExec(t, client, "racadm serveraction powercycle")
	if !strings.Contains(out, "PowerCycle") {
		t.Fatalf("unexpected powercycle output: %q", out)
	}

	// SMASH-CLP show /system1, version, help
	out = sshExec(t, client, "show /system1")
	if !strings.Contains(out, "powerstate=On") || !strings.Contains(out, "bmcmodel=iDRAC9") {
		t.Fatalf("unexpected show /system1 output:\n%s", out)
	}
	out = sshExec(t, client, "version")
	if !strings.Contains(out, "7.10.50.00") || !strings.Contains(out, "2.2.5") {
		t.Fatalf("unexpected version output:\n%s", out)
	}
	out = sshExec(t, client, "help")
	if !strings.Contains(out, "racadm getsysinfo") {
		t.Fatalf("unexpected help output:\n%s", out)
	}

	// Verify SSH exit in non-PTY interactive shell closes cleanly
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession(shell): %v", err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	var shellBuf bytes.Buffer
	sess.Stdout = &shellBuf
	if err := sess.Shell(); err != nil {
		t.Fatalf("Shell(): %v", err)
	}
	_, _ = io.WriteString(stdin, "version\nexit\n")
	if err := sess.Wait(); err != nil {
		t.Fatalf("Shell wait error: %v", err)
	}
	if !strings.Contains(shellBuf.String(), "racadm>>") || !strings.Contains(shellBuf.String(), "iDRAC9") {
		t.Fatalf("unexpected interactive shell output:\n%s", shellBuf.String())
	}
}

func snmpGet(t *testing.T, tw *bmc.Twin, community string, oids []string) []gosnmp.SnmpPDU {
	t.Helper()
	vars := make([]gosnmp.SnmpPDU, 0, len(oids))
	for _, oid := range oids {
		vars = append(vars, gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Null})
	}
	pkt := &gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: community,
		PDUType:   gosnmp.GetRequest,
		RequestID: 1001,
		Variables: vars,
	}
	rawReq, err := pkt.MarshalMsg()
	if err != nil {
		t.Fatalf("MarshalMsg: %v", err)
	}
	rawResp, err := tw.HandleSNMP(context.Background(), rawReq)
	if err != nil {
		t.Fatalf("HandleSNMP: %v", err)
	}
	if rawResp == nil {
		return nil
	}
	helper := &gosnmp.GoSNMP{Version: gosnmp.Version2c}
	resp, err := helper.SnmpDecodePacket(rawResp)
	if err != nil {
		t.Fatalf("SnmpDecodePacket: %v", err)
	}
	return resp.Variables
}

func TestSNMPMIBAndVendorOIDs(t *testing.T) {
	st := newTestStore(t)
	tw, _ := newTestTwin(t, st)

	// Wrong community silently dropped (nil response)
	if vars := snmpGet(t, tw, "wrong-community", []string{"1.3.6.1.2.1.1.1.0"}); vars != nil {
		t.Fatalf("expected nil response on wrong community, got %+v", vars)
	}

	// Valid MIB-II + Dell iDRAC9 firmware/health/power OIDs
	vars := snmpGet(t, tw, "public", []string{
		"1.3.6.1.2.1.1.1.0",
		"1.3.6.1.2.1.1.2.0",
		"1.3.6.1.2.1.1.5.0",
		"1.3.6.1.4.1.674.10892.5.1.1.2.0",
		"1.3.6.1.4.1.674.10892.5.1.1.8.0",
		"1.3.6.1.4.1.674.10892.5.2.1.0",
		"1.3.6.1.4.1.674.10892.5.2.4.0",
	})
	if len(vars) != 7 {
		t.Fatalf("expected 7 SNMP vars, got %d", len(vars))
	}
	if !strings.Contains(string(vars[0].Value.([]byte)), "iDRAC9") {
		t.Fatalf("sysDescr = %q", string(vars[0].Value.([]byte)))
	}
	if fmt.Sprint(vars[1].Value) != ".1.3.6.1.4.1.674.10892.5" {
		t.Fatalf("sysObjectID = %v", vars[1].Value)
	}
	if string(vars[2].Value.([]byte)) != "bmc01" {
		t.Fatalf("sysName = %q", string(vars[2].Value.([]byte)))
	}
	if string(vars[3].Value.([]byte)) != "iDRAC9" || string(vars[4].Value.([]byte)) != "7.10.50.00" {
		t.Fatalf("Dell BMC OIDs mismatch: %q / %q", string(vars[3].Value.([]byte)), string(vars[4].Value.([]byte)))
	}
	if vars[5].Value != 3 || vars[6].Value != 4 {
		t.Fatalf("expected health=3(OK), power=4(On), got health=%v power=%v", vars[5].Value, vars[6].Value)
	}
}

func TestPersistenceSeedResetAndTLS(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	ip := netip.MustParseAddr("10.10.2.60")

	tw1 := bmc.New("bmc-persist", ip, "bmc-persist.net.simverse", st)
	hookCalls := 0
	tw1.SetServiceChangeHook(func() { hookCalls++ })

	// Seed with HPE iLO 6 + custom creds + appliance TLS + disabled HTTP
	err := tw1.Seed(ctx, map[string]any{
		"profile":  "hpe_ilo6",
		"password": "lab-password",
		"services": map[string]any{
			"http": false,
		},
		"tls": map[string]any{
			"appliance_cert": true,
		},
	})
	if err != nil {
		t.Fatalf("Seed: %v", err)
	}
	if hookCalls != 1 {
		t.Fatalf("expected service change hook called once on Seed, got %d", hookCalls)
	}
	if tw1.ServiceEnabled("http") {
		t.Fatalf("expected http disabled after Seed")
	}
	if len(tw1.CustomPorts()) != 1 || tw1.CustomPorts()[0].Port != 623 {
		t.Fatalf("expected only IPMI 623 in CustomPorts when http disabled, got %+v", tw1.CustomPorts())
	}

	// Verify appliance TLS certificate has HPE organization
	tlsCfg := tw1.DeviceTLSConfig(nil)
	cert, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "bmc-persist.net.simverse"})
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if len(parsed.Subject.Organization) == 0 || parsed.Subject.Organization[0] != "Hewlett Packard Enterprise" {
		t.Fatalf("unexpected TLS cert Org: %+v", parsed.Subject.Organization)
	}

	// Mutate power state to Off
	rec := doReq(t, tw1, http.MethodPost, "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset",
		map[string]any{"ResetType": "ForceOff"}, nil, "Administrator", "lab-password")
	if rec.Code != http.StatusOK {
		t.Fatalf("ForceOff failed: %d %s", rec.Code, rec.Body.String())
	}

	// Re-instantiate twin from the same SQLite store -> must load persisted HPE state & PowerState=Off!
	tw2 := bmc.New("bmc-persist", ip, "bmc-persist.net.simverse", st)
	rec = doReq(t, tw2, http.MethodGet, "/redfish/v1/Systems/1", nil, nil, "Administrator", "lab-password")
	if rec.Code != http.StatusOK {
		t.Fatalf("reloaded twin GET System status = %d body=%s", rec.Code, rec.Body.String())
	}
	sys := decodeJSON(t, rec)
	if sys["Model"] != "ProLiant DL380 Gen11" || sys["PowerState"] != "Off" {
		t.Fatalf("persisted state not restored across restart: %+v", sys)
	}

	// Reset restores default Dell iDRAC9 baseline (PowerState=On, root/calvin)
	if err := tw2.Reset(ctx); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	rec = doReq(t, tw2, http.MethodGet, "/redfish/v1/Systems/System.Embedded.1", nil, nil, "root", "calvin")
	if rec.Code != http.StatusOK {
		t.Fatalf("post-Reset GET System.Embedded.1 status = %d body=%s", rec.Code, rec.Body.String())
	}
	sys = decodeJSON(t, rec)
	if sys["Model"] != "PowerEdge R760" || sys["PowerState"] != "On" {
		t.Fatalf("unexpected post-Reset system state: %+v", sys)
	}
}

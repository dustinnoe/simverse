package ad_dc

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
	dsn := "sqlite://" + t.TempDir() + "/ad_dc_test.db"
	st, err := store.Open(context.Background(), dsn)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// --- LDAP wire helpers for tests ---

func buildLDAPBindReq(msgID int64, dn, password string) []byte {
	op := encodeBERConcat(
		ldapTagBindRequest,
		encodeBERInt(3),
		encodeBEROctetString(dn),
		encodeBERContextPrimitive(0, []byte(password)),
	)
	return encodeLDAPMessage(msgID, op)
}

func buildLDAPSearchReq(msgID int64, baseDN string, scope int64, filter []byte, attrs ...string) []byte {
	attrElems := make([][]byte, 0, len(attrs))
	for _, a := range attrs {
		attrElems = append(attrElems, encodeBEROctetString(a))
	}
	op := encodeBERConcat(
		ldapTagSearchRequest,
		encodeBEROctetString(baseDN),
		encodeBEREnum(scope),
		encodeBEREnum(0), // derefAliases: never
		encodeBERInt(0),  // sizeLimit
		encodeBERInt(0),  // timeLimit
		encodeBERBool(false),
		filter,
		encodeBERSequence(attrElems...),
	)
	return encodeLDAPMessage(msgID, op)
}

func filterPresent(attr string) []byte {
	return encodeBERContextPrimitive(7, []byte(attr))
}

func filterEq(attr, val string) []byte {
	return encodeBERContextConstructed(3, encodeBEROctetString(attr), encodeBEROctetString(val))
}

func filterSubstr(attr, initial, anyPart, final string) []byte {
	var subs [][]byte
	if initial != "" {
		subs = append(subs, encodeBERContextPrimitive(0, []byte(initial)))
	}
	if anyPart != "" {
		subs = append(subs, encodeBERContextPrimitive(1, []byte(anyPart)))
	}
	if final != "" {
		subs = append(subs, encodeBERContextPrimitive(2, []byte(final)))
	}
	return encodeBERContextConstructed(4, encodeBEROctetString(attr), encodeBERSequence(subs...))
}

func filterAnd(parts ...[]byte) []byte {
	return encodeBERContextConstructed(0, parts...)
}

func filterOr(parts ...[]byte) []byte {
	return encodeBERContextConstructed(1, parts...)
}

func filterBitwiseAnd(attr, mask string) []byte {
	return encodeBERContextConstructed(9,
		encodeBERContextPrimitive(1, []byte(oidBitwiseAnd)),
		encodeBERContextPrimitive(2, []byte(attr)),
		encodeBERContextPrimitive(3, []byte(mask)),
	)
}

func buildLDAPAddReq(msgID int64, dn string, attrs map[string][]string) []byte {
	var attrSeqs [][]byte
	for k, vals := range attrs {
		valElems := make([][]byte, 0, len(vals))
		for _, v := range vals {
			valElems = append(valElems, encodeBEROctetString(v))
		}
		attrSeqs = append(attrSeqs, encodeBERSequence(encodeBEROctetString(k), encodeBERSet(valElems...)))
	}
	op := encodeBERConcat(ldapTagAddRequest, encodeBEROctetString(dn), encodeBERSequence(attrSeqs...))
	return encodeLDAPMessage(msgID, op)
}

func buildLDAPModifyReq(msgID int64, dn string, modOp int64, attr string, vals ...string) []byte {
	valElems := make([][]byte, 0, len(vals))
	for _, v := range vals {
		valElems = append(valElems, encodeBEROctetString(v))
	}
	change := encodeBERSequence(
		encodeBEREnum(modOp),
		encodeBERSequence(encodeBEROctetString(attr), encodeBERSet(valElems...)),
	)
	op := encodeBERConcat(ldapTagModifyRequest, encodeBEROctetString(dn), encodeBERSequence(change))
	return encodeLDAPMessage(msgID, op)
}

func buildLDAPDelReq(msgID int64, dn string) []byte {
	return encodeLDAPMessage(msgID, encodeBERTLV(ldapTagDelRequest, []byte(dn)))
}

func buildLDAPUnbindReq(msgID int64) []byte {
	return encodeLDAPMessage(msgID, encodeBERTLV(ldapTagUnbindRequest, nil))
}

func buildLDAPStartTLSReq(msgID int64) []byte {
	op := encodeBERConcat(ldapTagExtendedRequest, encodeBERContextPrimitive(0, []byte(oidStartTLS)))
	return encodeLDAPMessage(msgID, op)
}

type parsedLDAPEntry struct {
	DN    string
	Attrs map[string][]string
}

func readLDAPSearchResults(t *testing.T, r *bufio.Reader) ([]parsedLDAPEntry, int) {
	t.Helper()
	var entries []parsedLDAPEntry
	for {
		msg, err := readBERElement(r)
		if err != nil {
			t.Fatalf("read ldap search msg: %v", err)
		}
		op := msg.Children[1]
		switch op.TagByte {
		case ldapTagSearchResultEntry:
			dn := op.Children[0].String()
			attrs := make(map[string][]string)
			for _, a := range op.Children[1].Children {
				k := a.Children[0].String()
				var vals []string
				for _, v := range a.Children[1].Children {
					vals = append(vals, v.String())
				}
				attrs[k] = vals
			}
			entries = append(entries, parsedLDAPEntry{DN: dn, Attrs: attrs})
		case ldapTagSearchResultDone:
			code, _ := op.Children[0].Int64()
			return entries, int(code)
		default:
			t.Fatalf("unexpected ldap op tag 0x%x during search", op.TagByte)
		}
	}
}

func readLDAPResultCode(t *testing.T, r *bufio.Reader, expectedTag byte) (int, string) {
	t.Helper()
	msg, err := readBERElement(r)
	if err != nil {
		t.Fatalf("read ldap result: %v", err)
	}
	op := msg.Children[1]
	if op.TagByte != expectedTag {
		t.Fatalf("expected tag 0x%x, got 0x%x", expectedTag, op.TagByte)
	}
	code, _ := op.Children[0].Int64()
	diag := ""
	if len(op.Children) >= 3 {
		diag = op.Children[2].String()
	}
	return int(code), diag
}

// --- Kerberos wire helpers for tests ---

func buildKrbKDCReq(appTag int, realm string, cname, sname []string) []byte {
	var bodyFields [][]byte
	// [0] kdc-options BIT STRING (4 bytes zero flags with 0 unused bits)
	bodyFields = append(bodyFields, encodeBERContextConstructed(0, encodeBERTLV(berTagBitString, []byte{0, 0x40, 0x81, 0x00, 0x10})))
	if len(cname) > 0 {
		bodyFields = append(bodyFields, encodeBERContextConstructed(1, encodePrincipalName(krbNTPrincipal, cname)))
	}
	bodyFields = append(bodyFields, encodeBERContextConstructed(2, encodeBERGeneralString(realm)))
	if len(sname) > 0 {
		bodyFields = append(bodyFields, encodeBERContextConstructed(3, encodePrincipalName(krbNTSrvInst, sname)))
	}
	bodyFields = append(bodyFields,
		encodeBERContextConstructed(5, encodeBERGeneralizedTime("20300101000000Z")),
		encodeBERContextConstructed(7, encodeBERInt(123456789)),
		encodeBERContextConstructed(8, encodeBERSequence(encodeBERInt(krbEtypeAES256CTS), encodeBERInt(krbEtypeRC4HMAC))),
	)

	kdcReq := encodeBERSequence(
		encodeBERContextConstructed(1, encodeBERInt(krbVersion)),
		encodeBERContextConstructed(2, encodeBERInt(int64(appTag))),
		encodeBERContextConstructed(4, encodeBERSequence(bodyFields...)),
	)
	return encodeBERAppConstructed(appTag, kdcReq)
}

func parseKRBErrorCode(t *testing.T, raw []byte) (int, string, bool) {
	t.Helper()
	elem, err := parseBERElement(raw)
	if err != nil {
		t.Fatalf("parse KRB-ERROR: %v", err)
	}
	if elem.Class != berClassApplication || elem.TagNumber != krbAppError {
		t.Fatalf("expected APPLICATION 30 (KRB-ERROR), got class=0x%x tag=%d", elem.Class, elem.TagNumber)
	}
	seq := elem.Children[0]
	errCodeWrap := seq.findContext(6)
	if errCodeWrap == nil || len(errCodeWrap.Children) == 0 {
		t.Fatalf("KRB-ERROR missing error-code [6]")
	}
	code, _ := errCodeWrap.Children[0].Int64()
	etext := ""
	if et := seq.findContext(11); et != nil && len(et.Children) > 0 {
		etext = et.Children[0].String()
	}
	hasEData := seq.findContext(12) != nil
	return int(code), etext, hasEData
}

// --- Tests ---

func TestProfilesCustomPortsAndIdentity(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("dc01", netip.MustParseAddr("10.10.0.10"), "dc01.corp.simverse", st)

	if tw.Vendor() != "ad_dc" {
		t.Fatalf("expected vendor ad_dc, got %q", tw.Vendor())
	}
	if tw.ID() != "dc01" || tw.IP().String() != "10.10.0.10" || tw.Hostname() != "dc01.corp.simverse" {
		t.Fatalf("unexpected identity: %s %s %s", tw.ID(), tw.IP(), tw.Hostname())
	}

	hookCalls := 0
	tw.SetServiceChangeHook(func() { hookCalls++ })

	if !tw.ServiceEnabled("https") || !tw.ServiceEnabled("snmp") || tw.ServiceEnabled("ssh") {
		t.Fatalf("unexpected default standard port policy")
	}
	if err := tw.HandleSSH(ctx, nil); err == nil {
		t.Fatalf("expected HandleSSH error")
	}

	ports := tw.CustomPorts()
	wantPorts := map[string]uint16{
		"http:80":         80,
		"tcp:389":         389,
		"tcp:636":         636,
		"tcp:88":          88,
		"udp:88":          88,
	}
	if len(ports) != len(wantPorts) {
		t.Fatalf("expected %d custom ports for windows_ad_2022, got %d: %+v", len(wantPorts), len(ports), ports)
	}

	// Switch to windows_ad_2019.
	if err := tw.Seed(ctx, map[string]any{"profile": "windows_ad_2019"}); err != nil {
		t.Fatalf("seed windows_ad_2019: %v", err)
	}
	if hookCalls != 1 {
		t.Fatalf("expected service change hook on Seed, got %d", hookCalls)
	}
	rec := httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/domain", nil))
	var dom map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &dom)
	if dom["profile"] != "windows_ad_2019" || !strings.Contains(dom["os_name"].(string), "2019") {
		t.Fatalf("unexpected 2019 domain info: %+v", dom)
	}

	// Switch to openldap: Kerberos disabled by default, base DN dc=simverse,dc=local.
	if err := tw.Seed(ctx, map[string]any{"profile": "openldap"}); err != nil {
		t.Fatalf("seed openldap: %v", err)
	}
	openPorts := tw.CustomPorts()
	for _, p := range openPorts {
		if p.Port == PortKerberos {
			t.Fatalf("expected kerberos disabled by default on openldap, got %+v", openPorts)
		}
	}
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/domain", nil))
	_ = json.Unmarshal(rec.Body.Bytes(), &dom)
	if dom["base_dn"] != "dc=simverse,dc=local" {
		t.Fatalf("expected openldap base_dn dc=simverse,dc=local, got %v", dom["base_dn"])
	}
}

func TestLDAPv3WireProtocol(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := openTestStore(t)
	tw := New("dc01", netip.MustParseAddr("10.10.0.10"), "dc01.corp.simverse", st)
	bus := core.NewTelemetryBus(200)
	tw.SetTelemetryBus(bus)

	clientConn, serverConn := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- tw.HandleCustomTCP(ctx, PortLDAP, serverConn)
	}()
	r := bufio.NewReader(clientConn)

	// 1. Anonymous Bind for RootDSE.
	_, _ = clientConn.Write(buildLDAPBindReq(1, "", ""))
	if code, _ := readLDAPResultCode(t, r, ldapTagBindResponse); code != ldapResultSuccess {
		t.Fatalf("anonymous bind failed: code=%d", code)
	}

	// 2. RootDSE Search.
	_, _ = clientConn.Write(buildLDAPSearchReq(2, "", 0, filterPresent("objectClass")))
	entries, code := readLDAPSearchResults(t, r)
	if code != ldapResultSuccess || len(entries) != 1 {
		t.Fatalf("RootDSE search failed: code=%d count=%d", code, len(entries))
	}
	rootAttrs := entries[0].Attrs
	if got := rootAttrs["defaultNamingContext"]; len(got) == 0 || got[0] != "DC=corp,DC=simverse" {
		t.Fatalf("unexpected defaultNamingContext: %v", got)
	}
	if got := rootAttrs["rootDomainNamingContext"]; len(got) == 0 || got[0] != "DC=corp,DC=simverse" {
		t.Fatalf("unexpected rootDomainNamingContext: %v", got)
	}
	if got := rootAttrs["supportedLDAPVersion"]; len(got) == 0 || got[0] != "3" {
		t.Fatalf("unexpected supportedLDAPVersion: %v", got)
	}
	if got := rootAttrs["domainFunctionality"]; len(got) == 0 || got[0] != "7" {
		t.Fatalf("unexpected domainFunctionality: %v", got)
	}
	if got := rootAttrs["forestFunctionality"]; len(got) == 0 || got[0] != "7" {
		t.Fatalf("unexpected forestFunctionality: %v", got)
	}

	// 3. Simple Bind with DN, UPN, and DOMAIN\user forms.
	for i, ident := range []string{
		"CN=Jane Doe,OU=Employees,DC=corp,DC=simverse",
		"jdoe@corp.simverse",
		`CORP\jdoe`,
	} {
		_, _ = clientConn.Write(buildLDAPBindReq(int64(10+i), ident, "Winter2025!"))
		if code, diag := readLDAPResultCode(t, r, ldapTagBindResponse); code != ldapResultSuccess {
			t.Fatalf("bind %q failed: code=%d diag=%s", ident, code, diag)
		}
	}

	// 4. Disabled account bind fails with 49 + emits auth telemetry.
	_, _ = clientConn.Write(buildLDAPBindReq(20, `CORP\toffboarded`, "OldPass2024!"))
	if code, _ := readLDAPResultCode(t, r, ldapTagBindResponse); code != ldapResultInvalidCredentials {
		t.Fatalf("expected invalidCredentials (49) for disabled user, got %d", code)
	}

	// 5. Wrong password fails with 49 + increments failed logins until lockout.
	for attempt := 0; attempt < 5; attempt++ {
		_, _ = clientConn.Write(buildLDAPBindReq(int64(30+attempt), "asmith@corp.simverse", "WrongPassword"))
		if code, _ := readLDAPResultCode(t, r, ldapTagBindResponse); code != ldapResultInvalidCredentials {
			t.Fatalf("expected 49 on bad password, got %d", code)
		}
	}
	// Now even the right password must fail because asmith is locked out!
	_, _ = clientConn.Write(buildLDAPBindReq(36, "asmith@corp.simverse", "Spring2025!"))
	if code, diag := readLDAPResultCode(t, r, ldapTagBindResponse); code != ldapResultInvalidCredentials || !strings.Contains(diag, "775") {
		t.Fatalf("expected locked out error (49/775), got code=%d diag=%q", code, diag)
	}

	// 6. Directory Search filters: equalityMatch, substrings, and, or, memberOf, bitwise AND.
	_, _ = clientConn.Write(buildLDAPSearchReq(40, "DC=corp,DC=simverse", 2, filterEq("sAMAccountName", "jdoe")))
	entries, code = readLDAPSearchResults(t, r)
	if code != ldapResultSuccess || len(entries) != 1 || entries[0].Attrs["cn"][0] != "Jane Doe" {
		t.Fatalf("equalityMatch search failed: code=%d entries=%+v", code, entries)
	}

	_, _ = clientConn.Write(buildLDAPSearchReq(41, "DC=corp,DC=simverse", 2, filterSubstr("cn", "Jane", "", "Doe")))
	entries, code = readLDAPSearchResults(t, r)
	if code != ldapResultSuccess || len(entries) != 1 {
		t.Fatalf("substring search failed: code=%d count=%d", code, len(entries))
	}

	_, _ = clientConn.Write(buildLDAPSearchReq(42, "DC=corp,DC=simverse", 2,
		filterAnd(filterEq("objectClass", "user"), filterEq("memberOf", "CN=Domain Admins,CN=Users,DC=corp,DC=simverse"))))
	entries, code = readLDAPSearchResults(t, r)
	if code != ldapResultSuccess || len(entries) != 2 {
		t.Fatalf("and+memberOf search expected 2 Domain Admins, got code=%d count=%d", code, len(entries))
	}

	_, _ = clientConn.Write(buildLDAPSearchReq(43, "DC=corp,DC=simverse", 2,
		filterOr(filterEq("sAMAccountName", "jdoe"), filterEq("sAMAccountName", "svc-sql"))))
	entries, code = readLDAPSearchResults(t, r)
	if code != ldapResultSuccess || len(entries) != 2 {
		t.Fatalf("or search expected 2 users, got code=%d count=%d", code, len(entries))
	}

	_, _ = clientConn.Write(buildLDAPSearchReq(44, "DC=corp,DC=simverse", 2,
		filterAnd(filterEq("objectClass", "user"), filterBitwiseAnd("userAccountControl", "2"))))
	entries, code = readLDAPSearchResults(t, r)
	if code != ldapResultSuccess || len(entries) < 2 {
		t.Fatalf("bitwise disabled-user search expected >=2 (krbtgt, toffboarded), got %d", len(entries))
	}

	// 7. AddRequest: create a new user via LDAP.
	newDN := "CN=Charlie Ops,OU=Employees,DC=corp,DC=simverse"
	_, _ = clientConn.Write(buildLDAPAddReq(50, newDN, map[string][]string{
		"objectClass":    {"top", "person", "organizationalPerson", "user"},
		"cn":             {"Charlie Ops"},
		"sAMAccountName": {"cops"},
		"userPassword":   {"OpsPass2025!"},
		"title":          {"SRE"},
	}))
	if code, diag := readLDAPResultCode(t, r, ldapTagAddResponse); code != ldapResultSuccess {
		t.Fatalf("AddRequest failed: code=%d diag=%s", code, diag)
	}

	// Verify new user can bind immediately!
	_, _ = clientConn.Write(buildLDAPBindReq(51, "cops@corp.simverse", "OpsPass2025!"))
	if code, _ := readLDAPResultCode(t, r, ldapTagBindResponse); code != ldapResultSuccess {
		t.Fatalf("newly added user bind failed: code=%d", code)
	}

	// 8. ModifyRequest: update title & disable via userAccountControl=514, and add to group.
	_, _ = clientConn.Write(buildLDAPModifyReq(52, newDN, 2, "title", "Principal SRE"))
	if code, _ := readLDAPResultCode(t, r, ldapTagModifyResponse); code != ldapResultSuccess {
		t.Fatalf("ModifyRequest title failed: code=%d", code)
	}
	_, _ = clientConn.Write(buildLDAPModifyReq(53, newDN, 2, "userAccountControl", "514"))
	if code, _ := readLDAPResultCode(t, r, ldapTagModifyResponse); code != ldapResultSuccess {
		t.Fatalf("ModifyRequest UAC failed: code=%d", code)
	}
	_, _ = clientConn.Write(buildLDAPBindReq(54, "cops@corp.simverse", "OpsPass2025!"))
	if code, _ := readLDAPResultCode(t, r, ldapTagBindResponse); code != ldapResultInvalidCredentials {
		t.Fatalf("expected newly disabled user bind to fail with 49, got %d", code)
	}
	_, _ = clientConn.Write(buildLDAPModifyReq(55, "CN=Domain Admins,CN=Users,DC=corp,DC=simverse", 0, "member", newDN))
	if code, _ := readLDAPResultCode(t, r, ldapTagModifyResponse); code != ldapResultSuccess {
		t.Fatalf("ModifyRequest group member add failed: code=%d", code)
	}

	// 9. DelRequest: delete the added user.
	_, _ = clientConn.Write(buildLDAPDelReq(56, newDN))
	if code, _ := readLDAPResultCode(t, r, ldapTagDelResponse); code != ldapResultSuccess {
		t.Fatalf("DelRequest failed: code=%d", code)
	}
	_, _ = clientConn.Write(buildLDAPDelReq(57, newDN))
	if code, _ := readLDAPResultCode(t, r, ldapTagDelResponse); code != ldapResultNoSuchObject {
		t.Fatalf("expected noSuchObject (32) on second delete, got %d", code)
	}

	// 10. UnbindRequest closes cleanly.
	_, _ = clientConn.Write(buildLDAPUnbindReq(58))
	_ = clientConn.Close()
	if err := <-done; err != nil {
		t.Fatalf("LDAP server handler error: %v", err)
	}

	// Verify auth & audit telemetry emitted.
	authEvents := bus.Query(core.TelemetryFilter{Source: "dc01", Category: "auth"})
	if len(authEvents) < 5 {
		t.Fatalf("expected >=5 auth telemetry events, got %d", len(authEvents))
	}
	auditEvents := bus.Query(core.TelemetryFilter{Source: "dc01", Category: "audit"})
	if len(auditEvents) < 4 {
		t.Fatalf("expected >=4 audit telemetry events, got %d", len(auditEvents))
	}
}

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer func() { _ = ln.Close() }()

	srvCh := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		srvCh <- c
	}()

	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	srv := <-srvCh
	if srv == nil {
		_ = cli.Close()
		t.Fatalf("accept failed")
	}
	return cli, srv
}

func TestLDAPSTLSAndStartTLS(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := openTestStore(t)
	tw := New("dc01", netip.MustParseAddr("10.10.0.10"), "dc01.corp.simverse", st)
	bus := core.NewTelemetryBus(100)
	tw.SetTelemetryBus(bus)

	// Test direct LDAPS (:636).
	c1, s1 := tcpPair(t)
	done1 := make(chan error, 1)
	go func() {
		done1 <- tw.HandleCustomTCP(ctx, PortLDAPS, s1)
	}()

	tlsClient := tls.Client(c1, &tls.Config{InsecureSkipVerify: true, ServerName: "dc01.corp.simverse"})
	if err := tlsClient.Handshake(); err != nil {
		t.Fatalf("LDAPS TLS handshake failed: %v", err)
	}
	r1 := bufio.NewReader(tlsClient)
	_, _ = tlsClient.Write(buildLDAPBindReq(1, "Administrator@corp.simverse", "Simverse123!"))
	if code, diag := readLDAPResultCode(t, r1, ldapTagBindResponse); code != ldapResultSuccess {
		t.Fatalf("LDAPS bind failed: code=%d diag=%s", code, diag)
	}
	_, _ = tlsClient.Write(buildLDAPSearchReq(2, "", 0, filterPresent("objectClass")))
	entries, code := readLDAPSearchResults(t, r1)
	if code != ldapResultSuccess || len(entries) != 1 {
		t.Fatalf("LDAPS RootDSE failed: code=%d len=%d", code, len(entries))
	}
	_, _ = tlsClient.Write(buildLDAPUnbindReq(3))
	_ = tlsClient.Close()
	if err := <-done1; err != nil {
		t.Fatalf("LDAPS handler error: %v", err)
	}

	// Test StartTLS upgrade on :389.
	c2, s2 := tcpPair(t)
	done2 := make(chan error, 1)
	go func() {
		done2 <- tw.HandleCustomTCP(ctx, PortLDAP, s2)
	}()
	r2 := bufio.NewReader(c2)
	_, _ = c2.Write(buildLDAPStartTLSReq(1))
	if code, _ := readLDAPResultCode(t, r2, ldapTagExtendedResponse); code != ldapResultSuccess {
		t.Fatalf("StartTLS extended request failed: code=%d", code)
	}
	tlsUpgraded := tls.Client(c2, &tls.Config{InsecureSkipVerify: true, ServerName: "dc01.corp.simverse"})
	if err := tlsUpgraded.Handshake(); err != nil {
		t.Fatalf("StartTLS handshake failed: %v", err)
	}
	r2TLS := bufio.NewReader(tlsUpgraded)
	_, _ = tlsUpgraded.Write(buildLDAPBindReq(2, `CORP\jdoe`, "Winter2025!"))
	if code, _ := readLDAPResultCode(t, r2TLS, ldapTagBindResponse); code != ldapResultSuccess {
		t.Fatalf("bind after StartTLS failed: code=%d", code)
	}
	_, _ = tlsUpgraded.Write(buildLDAPUnbindReq(3))
	_ = tlsUpgraded.Close()
	if err := <-done2; err != nil {
		t.Fatalf("StartTLS handler error: %v", err)
	}

	events := bus.Query(core.TelemetryFilter{Source: "dc01", Category: "auth"})
	foundLDAPS := false
	for _, ev := range events {
		if ev.Protocol == "ldaps" {
			foundLDAPS = true
			break
		}
	}
	if !foundLDAPS {
		t.Fatalf("expected ldaps auth telemetry event")
	}
}

func TestKerberosKDCTCPAndUDP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := openTestStore(t)
	tw := New("dc01", netip.MustParseAddr("10.10.0.10"), "dc01.corp.simverse", st)
	bus := core.NewTelemetryBus(100)
	tw.SetTelemetryBus(bus)

	// --- TCP Kerberos (:88/tcp) with 4-byte RFC 4120 length prefix ---
	c, s := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- tw.HandleCustomTCP(ctx, PortKerberos, s)
	}()

	sendTCP := func(req []byte) (int, string, bool) {
		frame := make([]byte, 4+len(req))
		binary.BigEndian.PutUint32(frame[:4], uint32(len(req)))
		copy(frame[4:], req)
		if _, err := c.Write(frame); err != nil {
			t.Fatalf("write krb tcp: %v", err)
		}
		var lenBuf [4]byte
		if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
			t.Fatalf("read krb tcp len: %v", err)
		}
		resp := make([]byte, binary.BigEndian.Uint32(lenBuf[:]))
		if _, err := io.ReadFull(c, resp); err != nil {
			t.Fatalf("read krb tcp body: %v", err)
		}
		return parseKRBErrorCode(t, resp)
	}

	// Valid active user -> KDC_ERR_PREAUTH_REQUIRED (25) with PA-DATA e-data.
	code, _, hasEData := sendTCP(buildKrbKDCReq(krbAppASReq, "CORP.SIMVERSE", []string{"jdoe"}, []string{"krbtgt", "CORP.SIMVERSE"}))
	if code != krbErrPreauthRequired || !hasEData {
		t.Fatalf("expected KDC_ERR_PREAUTH_REQUIRED (25) with e-data, got code=%d hasEData=%v", code, hasEData)
	}

	// Unknown user -> KDC_ERR_C_PRINCIPAL_UNKNOWN (6).
	code, _, _ = sendTCP(buildKrbKDCReq(krbAppASReq, "CORP.SIMVERSE", []string{"nonexistent"}, []string{"krbtgt", "CORP.SIMVERSE"}))
	if code != krbErrCPrincipalUnknown {
		t.Fatalf("expected KDC_ERR_C_PRINCIPAL_UNKNOWN (6), got %d", code)
	}

	// Disabled user -> KDC_ERR_CLIENT_REVOKED (18).
	code, _, _ = sendTCP(buildKrbKDCReq(krbAppASReq, "CORP.SIMVERSE", []string{"toffboarded"}, []string{"krbtgt", "CORP.SIMVERSE"}))
	if code != krbErrClientRevoked {
		t.Fatalf("expected KDC_ERR_CLIENT_REVOKED (18), got %d", code)
	}

	// Wrong realm -> KDC_ERR_WRONG_REALM (68).
	code, _, _ = sendTCP(buildKrbKDCReq(krbAppASReq, "OTHER.REALM", []string{"jdoe"}, []string{"krbtgt", "OTHER.REALM"}))
	if code != krbErrWrongRealm {
		t.Fatalf("expected KDC_ERR_WRONG_REALM (68), got %d", code)
	}

	_ = c.Close()
	if err := <-done; err != nil {
		t.Fatalf("kerberos tcp handler error: %v", err)
	}

	// --- UDP Kerberos (:88/udp) ---
	remote := &net.UDPAddr{IP: net.ParseIP("10.10.0.50"), Port: 54321}

	udpResp, err := tw.HandleCustomUDP(ctx, PortKerberos, remote,
		buildKrbKDCReq(krbAppASReq, "CORP.SIMVERSE", []string{"Administrator"}, []string{"krbtgt", "CORP.SIMVERSE"}))
	if err != nil {
		t.Fatalf("kerberos udp AS-REQ error: %v", err)
	}
	if code, _, _ := parseKRBErrorCode(t, udpResp); code != krbErrPreauthRequired {
		t.Fatalf("expected UDP AS-REQ code 25, got %d", code)
	}

	// TGS-REQ for valid SPN -> 25; unknown SPN -> 7.
	tgsValid, err := tw.HandleCustomUDP(ctx, PortKerberos, remote,
		buildKrbKDCReq(krbAppTGSReq, "CORP.SIMVERSE", nil, []string{"MSSQLSvc", "srv-sql01.corp.simverse:1433"}))
	if err != nil {
		t.Fatalf("kerberos udp TGS-REQ valid error: %v", err)
	}
	if code, _, _ := parseKRBErrorCode(t, tgsValid); code != krbErrPreauthRequired {
		t.Fatalf("expected UDP TGS-REQ valid SPN code 25, got %d", code)
	}

	tgsUnknown, err := tw.HandleCustomUDP(ctx, PortKerberos, remote,
		buildKrbKDCReq(krbAppTGSReq, "CORP.SIMVERSE", nil, []string{"HTTP", "missing.corp.simverse"}))
	if err != nil {
		t.Fatalf("kerberos udp TGS-REQ unknown error: %v", err)
	}
	if code, _, _ := parseKRBErrorCode(t, tgsUnknown); code != krbErrSPrincipalUnknown {
		t.Fatalf("expected UDP TGS-REQ unknown SPN code 7, got %d", code)
	}

	events := bus.Query(core.TelemetryFilter{Source: "dc01", Category: "auth"})
	if len(events) < 7 {
		t.Fatalf("expected >=7 kerberos auth telemetry events, got %d", len(events))
	}
}

func TestHTTPAdminAPIAndADCS(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("dc01", netip.MustParseAddr("10.10.0.10"), "dc01.corp.simverse", st)
	bus := core.NewTelemetryBus(200)
	tw.SetTelemetryBus(bus)

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, r)
		rec := httptest.NewRecorder()
		tw.HandleCustomHTTP(PortHTTP, rec, req)
		return rec
	}

	// Landing, health, and ADCS /certsrv/.
	if rec := doReq(http.MethodGet, "/", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "corp.simverse") {
		t.Fatalf("landing failed: %d", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/healthz", nil); rec.Code != http.StatusOK {
		t.Fatalf("healthz failed: %d", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/certsrv/", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "CORP-DC01-CA") {
		t.Fatalf("certsrv HTML failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/certsrv/status", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "WebServer") {
		t.Fatalf("certsrv status failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/certsrv/certnew.cer", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "BEGIN CERTIFICATE") {
		t.Fatalf("certnew.cer failed: %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/certsrv/enroll", map[string]string{"subject": "CN=web01.corp.simverse", "template": "WebServer"}); rec.Code != http.StatusCreated {
		t.Fatalf("certsrv enroll failed: %d %s", rec.Code, rec.Body.String())
	}

	// Domain, Users, Disable/Enable/Reset-Password.
	if rec := doReq(http.MethodGet, "/api/v1/domain", nil); rec.Code != http.StatusOK {
		t.Fatalf("domain GET failed: %d", rec.Code)
	}
	rec := doReq(http.MethodGet, "/api/v1/users", nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "Winter2025!") {
		t.Fatalf("users GET failed or leaked password: %d", rec.Code)
	}

	// Disable jdoe via HTTP and verify Kerberos immediately reports CLIENT_REVOKED (18).
	if rec := doReq(http.MethodPost, "/api/v1/users/jdoe/disable", nil); rec.Code != http.StatusOK {
		t.Fatalf("disable jdoe failed: %d %s", rec.Code, rec.Body.String())
	}
	krbResp, _ := tw.HandleCustomUDP(ctx, PortKerberos, nil,
		buildKrbKDCReq(krbAppASReq, "CORP.SIMVERSE", []string{"jdoe"}, []string{"krbtgt", "CORP.SIMVERSE"}))
	if code, _, _ := parseKRBErrorCode(t, krbResp); code != krbErrClientRevoked {
		t.Fatalf("expected disabled jdoe to receive KDC_ERR_CLIENT_REVOKED (18), got %d", code)
	}

	// Re-enable jdoe and reset password.
	if rec := doReq(http.MethodPost, "/api/v1/users/jdoe/enable", nil); rec.Code != http.StatusOK {
		t.Fatalf("enable jdoe failed: %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/users/jdoe/reset-password", map[string]any{"password": "NewSecret2026!", "unlock": true}); rec.Code != http.StatusOK {
		t.Fatalf("reset-password failed: %d", rec.Code)
	}

	// Groups: add & remove member.
	if rec := doReq(http.MethodGet, "/api/v1/groups", nil); rec.Code != http.StatusOK {
		t.Fatalf("groups GET failed: %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/groups/Domain%20Admins/members", map[string]string{"member": "asmith"}); rec.Code != http.StatusOK {
		t.Fatalf("add group member failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodDelete, "/api/v1/groups/Domain%20Admins/members", map[string]string{"member": "asmith"}); rec.Code != http.StatusOK {
		t.Fatalf("remove group member failed: %d %s", rec.Code, rec.Body.String())
	}

	// Computers, OUs, GPOs.
	if rec := doReq(http.MethodGet, "/api/v1/computers", nil); rec.Code != http.StatusOK {
		t.Fatalf("computers GET failed: %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/computers", map[string]string{"cn": "WS-999", "operating_system": "Windows 11"}); rec.Code != http.StatusCreated {
		t.Fatalf("computers POST failed: %d", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/api/v1/ous", nil); rec.Code != http.StatusOK {
		t.Fatalf("ous GET failed: %d", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/api/v1/gpos", nil); rec.Code != http.StatusOK {
		t.Fatalf("gpos GET failed: %d", rec.Code)
	}

	// Basic Auth enforcement when auth_required=true.
	if err := tw.Seed(ctx, map[string]any{"auth_required": true}); err != nil {
		t.Fatalf("seed auth_required: %v", err)
	}
	if rec := doReq(http.MethodGet, "/api/v1/domain", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when auth_required=true, got %d", rec.Code)
	}
	reqOK := httptest.NewRequest(http.MethodGet, "/api/v1/domain", nil)
	reqOK.SetBasicAuth(`CORP\Administrator`, "Simverse123!")
	recOK := httptest.NewRecorder()
	tw.HandleHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid Basic Auth, got %d", recOK.Code)
	}
}

func TestSNMPMIBII(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("dc01", netip.MustParseAddr("10.10.0.10"), "dc01.corp.simverse", st)

	query := func(community string, pduType gosnmp.PDUType, oid string) (*gosnmp.SnmpPacket, []byte) {
		req := &gosnmp.SnmpPacket{
			Version:   gosnmp.Version2c,
			Community: community,
			PDUType:   pduType,
			RequestID: 42,
			Variables: []gosnmp.SnmpPDU{{Name: oid, Type: gosnmp.Null}},
		}
		rawReq, err := req.MarshalMsg()
		if err != nil {
			t.Fatalf("marshal snmp req: %v", err)
		}
		rawResp, err := tw.HandleSNMP(ctx, rawReq)
		if err != nil {
			t.Fatalf("HandleSNMP error: %v", err)
		}
		if len(rawResp) == 0 {
			return nil, nil
		}
		helper := &gosnmp.GoSNMP{Version: gosnmp.Version2c}
		pkt, err := helper.SnmpDecodePacket(rawResp)
		if err != nil {
			t.Fatalf("decode snmp resp: %v", err)
		}
		return pkt, rawResp
	}

	pkt, _ := query("public", gosnmp.GetRequest, ".1.3.6.1.2.1.1.1.0")
	if pkt == nil || len(pkt.Variables) != 1 || !strings.Contains(string(pkt.Variables[0].Value.([]byte)), "Active Directory") {
		t.Fatalf("unexpected SNMP sysDescr response: %+v", pkt)
	}

	pkt, _ = query("public", gosnmp.GetRequest, ".1.3.6.1.2.1.1.2.0")
	if pkt == nil || pkt.Variables[0].Value != ".1.3.6.1.4.1.311.1.1.3.1.2" {
		t.Fatalf("unexpected SNMP sysObjectID: %+v", pkt)
	}

	// Wrong community silently dropped.
	if pkt, raw := query("wrong", gosnmp.GetRequest, ".1.3.6.1.2.1.1.1.0"); pkt != nil || len(raw) != 0 {
		t.Fatalf("expected silent drop for wrong SNMP community")
	}
}

func TestPersistenceSeedResetAndNilStore(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	tw1 := New("dc01", netip.MustParseAddr("10.10.0.10"), "dc01.corp.simverse", st)
	// Mutate via HTTP: create user and disable jdoe.
	reqBody := bytes.NewBufferString(`{"sam_account_name":"persistuser","cn":"Persist User","password":"Persist123!"}`)
	rec := httptest.NewRecorder()
	tw1.HandleHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/users", reqBody))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create persistuser failed: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	tw1.HandleHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/users/jdoe/disable", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("disable jdoe failed: %d", rec.Code)
	}

	// Reconstruct twin on the same store and verify mutations persisted.
	tw2 := New("dc01", netip.MustParseAddr("10.10.0.10"), "dc01.corp.simverse", st)
	rec = httptest.NewRecorder()
	tw2.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/users/persistuser", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected persistuser to reload from store, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	tw2.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/users/jdoe", nil))
	var jdoe userAPIView
	_ = json.Unmarshal(rec.Body.Bytes(), &jdoe)
	if jdoe.Enabled {
		t.Fatalf("expected jdoe disabled state to persist across reload")
	}

	// Seed custom domain and user.
	if err := tw2.Seed(ctx, map[string]any{
		"profile": "windows_ad_2022",
		"domain":  "acme.simverse",
		"users": []map[string]any{
			{"sam_account_name": "mscott", "cn": "Michael Scott", "password": "Dunder123!", "enabled": true},
		},
	}); err != nil {
		t.Fatalf("seed custom domain: %v", err)
	}
	rec = httptest.NewRecorder()
	tw2.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/domain", nil))
	var dom map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &dom)
	if dom["domain"] != "acme.simverse" || dom["base_dn"] != "DC=acme,DC=simverse" || dom["realm"] != "ACME.SIMVERSE" {
		t.Fatalf("unexpected seeded domain: %+v", dom)
	}

	// Reset restores clean baseline state.
	if err := tw2.Reset(ctx); err != nil {
		t.Fatalf("reset failed: %v", err)
	}
	rec = httptest.NewRecorder()
	tw2.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/domain", nil))
	_ = json.Unmarshal(rec.Body.Bytes(), &dom)
	if dom["domain"] != "corp.simverse" {
		t.Fatalf("expected Reset to restore corp.simverse, got %v", dom["domain"])
	}
	rec = httptest.NewRecorder()
	tw2.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/users/persistuser", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected Reset to clear persistuser, got %d", rec.Code)
	}

	// Nil-store fallback works cleanly across protocols.
	nilTwin := New("dc-nil", netip.MustParseAddr("10.10.0.11"), "dc-nil.corp.simverse", nil)
	rec = httptest.NewRecorder()
	nilTwin.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/domain", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("nil-store HTTP failed: %d", rec.Code)
	}
	if err := nilTwin.Reset(ctx); err != nil {
		t.Fatalf("nil-store Reset failed: %v", err)
	}
	_ = time.Now()
}

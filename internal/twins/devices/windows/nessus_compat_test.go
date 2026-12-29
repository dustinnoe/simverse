package windows

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/sonroyaalmerol/go-smb-server/smb/ntlmssp"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
	"gopkg.in/yaml.v3"
)

func newTestWindowsTwin(t *testing.T, id, ipStr, hostname string) *Twin {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://"+filepath.ToSlash(filepath.Join(t.TempDir(), "state.db")))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return New(id, netip.MustParseAddr(ipStr), hostname, st)
}

func TestNessusWire_WinregExactSizesAndLayouts(t *testing.T) {
	ctx := context.Background()
	tw := newTestWindowsTwin(t, "ws-nessus", "10.10.0.50", "ws-nessus.corp.local")
	sess := newRPCPipeSession(tw, "winreg", "Administrator", "10.10.254.2:55000", true)

	// OpenLocalMachine (opnum 2)
	openResp, ok := sess.handleWinreg(ctx, 2, nil)
	if !ok || len(openResp) != 24 {
		t.Fatalf("OpenLocalMachine failed: ok=%v len=%d", ok, len(openResp))
	}
	if code := binary.LittleEndian.Uint32(openResp[20:24]); code != 0 {
		t.Fatalf("OpenLocalMachine error=%d", code)
	}
	var hklm [20]byte
	copy(hklm[:], openResp[:20])

	// BaseRegOpenKey (opnum 15): SOFTWARE\Microsoft\Windows NT\CurrentVersion
	openSub := newNDRWriter()
	openSub.writeRaw(hklm[:])
	openSub.writeRPCUnicodeString(`SOFTWARE\Microsoft\Windows NT\CurrentVersion`, true)
	openSub.writeU32(0)          // dwOptions
	openSub.writeU32(0x00020019) // KEY_READ
	subResp, ok := sess.handleWinreg(ctx, 15, openSub.bytes())
	if !ok || len(subResp) != 24 || binary.LittleEndian.Uint32(subResp[20:24]) != 0 {
		t.Fatalf("BaseRegOpenKey failed: ok=%v len=%d", ok, len(subResp))
	}
	var cvHandle [20]byte
	copy(cvHandle[:], subResp[:20])

	// 1. BaseRegQueryInfoKey (opnum 16): Nessus smb_reg.static:326 asserts exact 48 bytes!
	qiResp, ok := sess.handleWinreg(ctx, 16, cvHandle[:])
	if !ok {
		t.Fatalf("BaseRegQueryInfoKey not handled")
	}
	if len(qiResp) != 48 {
		t.Fatalf("BaseRegQueryInfoKey len=%d, want exact 48 (Nessus smb_reg.static:326)", len(qiResp))
	}
	if status := binary.LittleEndian.Uint32(qiResp[44:48]); status != 0 {
		t.Fatalf("BaseRegQueryInfoKey status=%d, want 0", status)
	}
	numSubkeys := binary.LittleEndian.Uint32(qiResp[8:12])
	numValues := binary.LittleEndian.Uint32(qiResp[20:24])
	if numSubkeys == 0 || numValues < 10 {
		t.Fatalf("unexpected QueryInfoKey counts: subkeys=%d values=%d", numSubkeys, numValues)
	}

	// 2. BaseRegEnumKey (opnum 9): Nessus smb_reg.static:601 asserts strlen(rep) >= pos + 20 with status at pos+16!
	ekReq := newNDRWriter()
	ekReq.writeRaw(cvHandle[:])
	ekReq.writeU32(0) // index 0
	ekResp, ok := sess.handleWinreg(ctx, 9, ekReq.bytes())
	if !ok || len(ekResp) < 24 {
		t.Fatalf("BaseRegEnumKey failed: ok=%v len=%d", ok, len(ekResp))
	}
	nameByteLen := int(binary.LittleEndian.Uint16(ekResp[0:2]))
	len2 := int(binary.LittleEndian.Uint32(ekResp[16:20]))
	pos := 20 + nameByteLen
	if len2%2 == 1 {
		pos += 2
	}
	if len(ekResp) < pos+20 {
		t.Fatalf("BaseRegEnumKey len=%d < pos+20 (%d) (Nessus smb_reg.static:601)", len(ekResp), pos+20)
	}
	if code := binary.LittleEndian.Uint32(ekResp[pos+16 : pos+20]); code != 0 {
		t.Fatalf("BaseRegEnumKey status at pos+16 = %d, want 0", code)
	}

	// 3. BaseRegEnumValue (opnum 10) with lpData=NULL: Nessus smb_reg.static:505 asserts pos+32 with status at pos+28!
	evReq := newNDRWriter()
	evReq.writeRaw(cvHandle[:])
	evReq.writeU32(0)          // index 0
	evReq.writeU32(0x20000000) // lpValueNameIn Len=0 Max=0x2000
	evReq.writeU32(0x00020000) // ref_id
	evReq.writeU32(0x1000)     // max_count
	evReq.writeU32(0)          // offset
	evReq.writeU32(0)          // actual_count
	evReq.writeU32(0x00020004) // lpType ptr
	evReq.writeU32(0)          // lpType val
	evReq.writeU32(0)          // lpData = NULL (exact Nessus direct_RegEnumValue layout)
	evReq.writeU32(0x00020008) // lpcbData ptr
	evReq.writeU32(0)          // lpcbData val
	evReq.writeU32(0x0002000C) // lpcbLen ptr
	evReq.writeU32(0)          // lpcbLen val

	evResp, ok := sess.handleWinreg(ctx, 10, evReq.bytes())
	if !ok || len(evResp) < 24 {
		t.Fatalf("BaseRegEnumValue failed: ok=%v len=%d", ok, len(evResp))
	}
	vLen := int(binary.LittleEndian.Uint16(evResp[0:2]))
	vLen2 := int(binary.LittleEndian.Uint32(evResp[16:20]))
	vPos := 20 + vLen
	if vLen2%2 == 1 {
		vPos += 2
	}
	if len(evResp) != vPos+32 {
		t.Fatalf("BaseRegEnumValue (lpData=NULL) len=%d, want exact pos+32 (%d) (Nessus smb_reg.static:505)", len(evResp), vPos+32)
	}
	if code := binary.LittleEndian.Uint32(evResp[vPos+28 : vPos+32]); code != 0 {
		t.Fatalf("BaseRegEnumValue status at pos+28 = %d, want 0", code)
	}
}

func TestNessusWire_SAMR_PolicyAndUserDisplayInfo(t *testing.T) {
	ctx := context.Background()
	tw := newTestWindowsTwin(t, "ws-samr", "10.10.0.51", "ws-samr.corp.local")
	sess := newRPCPipeSession(tw, "samr", "Administrator", "10.10.254.2:55001", true)

	// SamrConnect5 (64)
	connResp, ok := sess.handleSamr(ctx, 64, nil)
	if !ok || len(connResp) < 24 {
		t.Fatalf("SamrConnect5 failed")
	}
	var srvH [20]byte
	copy(srvH[:], connResp[len(connResp)-24:len(connResp)-4])

	// SamrLookupDomainInSamServer (opnum 5): Nessus smb_sam.static:210 reads SID from rep[8 : len-4]
	lookupReq := newNDRWriter()
	lookupReq.writeRaw(srvH[:])
	lookupReq.writeRPCUnicodeString("WS-SAMR", false)
	lookupResp, ok := sess.handleSamr(ctx, 5, lookupReq.bytes())
	if !ok || len(lookupResp) < 24 {
		t.Fatalf("SamrLookupDomainInSamServer failed: ok=%v len=%d", ok, len(lookupResp))
	}
	if code := binary.LittleEndian.Uint32(lookupResp[len(lookupResp)-4:]); code != 0 {
		t.Fatalf("SamrLookupDomainInSamServer status=%d", code)
	}
	rawSID := lookupResp[8 : len(lookupResp)-4]
	if rawSID[0] != 1 || rawSID[1] != 4 { // Revision=1, SubAuthorityCount=4 (S-1-5-21-x-y-z)
		t.Fatalf("unexpected binary SID header: rev=%d subAuth=%d", rawSID[0], rawSID[1])
	}

	// SamrOpenDomain (opnum 7)
	openDomResp, ok := sess.handleSamr(ctx, 7, nil)
	if !ok || len(openDomResp) != 24 {
		t.Fatalf("SamrOpenDomain failed")
	}
	var domH [20]byte
	copy(domH[:], openDomResp[:20])

	// SamrQueryInformationDomain2 (opnum 46 / 0x2E): exact lengths 36 (L1), 20 (L3), 32 (L12)
	for _, tc := range []struct {
		level   uint16
		wantLen int
	}{
		{level: 1, wantLen: 36},
		{level: 3, wantLen: 20},
		{level: 12, wantLen: 32},
	} {
		req := newNDRWriter()
		req.writeRaw(domH[:])
		req.writeU16(tc.level)
		resp, ok := sess.handleSamr(ctx, 46, req.bytes())
		if !ok {
			t.Fatalf("SamrQueryInformationDomain2 level %d unhandled", tc.level)
		}
		if len(resp) != tc.wantLen {
			t.Fatalf("SamrQueryInformationDomain2 level %d len=%d, want %d (Nessus smb_sam.static)", tc.level, len(resp), tc.wantLen)
		}
		if status := binary.LittleEndian.Uint32(resp[len(resp)-4:]); status != 0 {
			t.Fatalf("SamrQueryInformationDomain2 level %d status=%d", tc.level, status)
		}
		if gotLvl := binary.LittleEndian.Uint16(resp[4:6]); gotLvl != tc.level {
			t.Fatalf("level mismatch: got %d want %d", gotLvl, tc.level)
		}
	}

	// SamrQueryDisplayInformation (opnum 40 / 0x28): paginate with count=1 until STATUS_SUCCESS
	var seenUsers []string
	var seenRIDs []uint32
	for idx := uint32(0); idx < 10; idx++ {
		req := newNDRWriter()
		req.writeRaw(domH[:])
		req.writeU32(1)          // level 1 (DomainDisplayUser)
		req.writeU32(idx)        // index
		req.writeU32(1)          // entry count = 1 (exact Nessus smb_sam.static:1012)
		req.writeU32(0x7fffffff) // max len
		resp, ok := sess.handleSamr(ctx, 40, req.bytes())
		if !ok || len(resp) < 72 {
			t.Fatalf("SamrQueryDisplayInformation idx=%d failed: ok=%v len=%d", idx, ok, len(resp))
		}
		rid := binary.LittleEndian.Uint32(resp[28:32])
		strChars := int(binary.LittleEndian.Uint32(resp[68:72]))
		name := decodeUTF16LEBytes(resp[72 : 72+strChars*2])
		seenUsers = append(seenUsers, name)
		seenRIDs = append(seenRIDs, rid)

		status := binary.LittleEndian.Uint32(resp[len(resp)-4:])
		if status == 0 {
			break
		}
		if status != 0x00000105 { // STATUS_MORE_ENTRIES
			t.Fatalf("unexpected SamrQueryDisplayInformation status=0x%x", status)
		}
	}
	if len(seenUsers) < 2 || seenUsers[0] != "Administrator" || seenRIDs[0] != 500 {
		t.Fatalf("unexpected SamrQueryDisplayInformation users=%v rids=%v", seenUsers, seenRIDs)
	}
}

func TestNessusWire_EPMAP_TCP135_And_NamedPipe(t *testing.T) {
	ctx := context.Background()
	tw := newTestWindowsTwin(t, "ws-epm", "10.10.0.52", "ws-epm.corp.local")

	// 1. Over \pipe\epmapper
	sess := newRPCPipeSession(tw, "epmapper", "Administrator", "10.10.254.2:55002", true)
	req := newNDRWriter()
	req.writeU32(0) // inquiry_type = 0
	req.writeU32(0) // object = NULL
	req.writeU32(0) // interface = NULL
	req.writeU32(0) // vers_opt = 0
	var zeroH [20]byte
	req.writeRaw(zeroH[:])
	req.writeU32(10) // max_entries

	resp, ok := sess.handleEpmapper(ctx, 2, req.bytes())
	if !ok || len(resp) < 28 {
		t.Fatalf("epmapper ept_lookup failed: ok=%v len=%d", ok, len(resp))
	}
	if status := binary.LittleEndian.Uint32(resp[len(resp)-4:]); status != 0 {
		t.Fatalf("ept_lookup status=%d", status)
	}
	numEntries := binary.LittleEndian.Uint32(resp[20:24])
	if numEntries < 6 {
		t.Fatalf("expected >=6 EPMAP endpoints, got %d", numEntries)
	}
	// Since all endpoints fit in max_entries=10, handle should be all zeros (end of enum for dcetest.nasl).
	if !bytes.Equal(resp[0:20], zeroH[:]) {
		t.Fatalf("expected zero handle on final EPMAP page")
	}

	// 2. Over raw TCP :135 (net.Pipe) — verify 60-byte BindAck (msrpc_services.nasl) + ept_lookup!
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	go func() { _ = tw.HandleDCOM(ctx, serverConn, 135) }()

	// Build unauthenticated DCE/RPC Bind for epmapper UUID e1af8308-5d1f-11c9-91a4-08002b14a0fa
	bindPDU := buildTestEPMBindPDU(1, iidEpmapper, 3)
	if _, err := clientConn.Write(bindPDU); err != nil {
		t.Fatalf("write bind: %v", err)
	}
	ackHdr := make([]byte, 16)
	if _, err := io.ReadFull(clientConn, ackHdr); err != nil {
		t.Fatalf("read bind_ack hdr: %v", err)
	}
	fragLen := int(binary.LittleEndian.Uint16(ackHdr[8:10]))
	ackBody := make([]byte, fragLen-16)
	if _, err := io.ReadFull(clientConn, ackBody); err != nil {
		t.Fatalf("read bind_ack body: %v", err)
	}
	if fragLen != 60 {
		t.Fatalf("TCP :135 BindAck len=%d, want 60 (msrpc_services.nasl)", fragLen)
	}

	// Send ept_lookup request (opnum 2)
	rpcReq := buildTestRPCRequestPDU(2, 0, 2, req.bytes())
	if _, err := clientConn.Write(rpcReq); err != nil {
		t.Fatalf("write ept_lookup: %v", err)
	}
	respHdr := make([]byte, 24)
	if _, err := io.ReadFull(clientConn, respHdr); err != nil {
		t.Fatalf("read ept_lookup resp hdr: %v", err)
	}
	rLen := int(binary.LittleEndian.Uint16(respHdr[8:10]))
	rStub := make([]byte, rLen-24)
	if _, err := io.ReadFull(clientConn, rStub); err != nil {
		t.Fatalf("read ept_lookup resp stub: %v", err)
	}
	if got := binary.LittleEndian.Uint32(rStub[20:24]); got < 6 {
		t.Fatalf("TCP :135 ept_lookup returned %d entries, want >=6", got)
	}
}

func buildTestEPMBindPDU(callID uint32, ifaceUUID string, majorVer uint16) []byte {
	var body bytes.Buffer
	writeLE16(&body, 4280)
	writeLE16(&body, 4280)
	writeLE32(&body, 0)
	body.Write([]byte{1, 0, 0, 0}) // num_ctx=1
	writeLE16(&body, 0)            // ctx_id=0
	body.Write([]byte{1, 0})       // num_trans=1
	body.Write(parseGUID(ifaceUUID))
	writeLE16(&body, majorVer)
	writeLE16(&body, 0)
	ndr32 := [16]byte{0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60}
	body.Write(ndr32[:])
	writeLE32(&body, 2)

	total := 16 + body.Len()
	hdr := make([]byte, 16)
	hdr[0] = 5
	hdr[2] = rpcPDUTypeBind
	hdr[3] = 0x03
	hdr[4] = 0x10
	binary.LittleEndian.PutUint16(hdr[8:10], uint16(total))
	binary.LittleEndian.PutUint32(hdr[12:16], callID)
	return append(hdr, body.Bytes()...)
}

func buildTestRPCRequestPDU(callID uint32, ctxID, opnum uint16, stub []byte) []byte {
	total := 24 + len(stub)
	hdr := make([]byte, 24)
	hdr[0] = 5
	hdr[2] = rpcPDUTypeRequest
	hdr[3] = 0x03
	hdr[4] = 0x10
	binary.LittleEndian.PutUint16(hdr[8:10], uint16(total))
	binary.LittleEndian.PutUint32(hdr[12:16], callID)
	binary.LittleEndian.PutUint32(hdr[16:20], uint32(len(stub)))
	binary.LittleEndian.PutUint16(hdr[20:22], ctxID)
	binary.LittleEndian.PutUint16(hdr[22:24], opnum)
	return append(hdr, stub...)
}

func TestNessusWire_SMB2Create88Bytes_QueryInfo2Step_SMBv1_And_NTLMSSP(t *testing.T) {
	ctx := context.Background()
	tw := newTestWindowsTwin(t, "ws-smb", "10.10.0.53", "ws-smb.corp.local")

	// 1. appendSMB2CreateResponse must be exact 88 bytes (Nessus smb2_func.static:868)
	cr := appendSMB2CreateResponse(nil, wire.CreateResponse{
		CreateAction: 1,
		FileId:       [16]byte{1, 2, 3, 4},
	})
	if len(cr) != 88 {
		t.Fatalf("appendSMB2CreateResponse len=%d, want exact 88", len(cr))
	}

	// 2. NTLMSSP Challenge TargetInfo must contain MsvAvDnsTreeName (0x0005)
	st := tw.baselineState()
	st.DNSDomain = "corp.local"
	var chall [8]byte
	msg := buildWindowsNTLMChallenge(st, chall)
	tiLen := int(binary.LittleEndian.Uint16(msg[40:42]))
	tiOff := int(binary.LittleEndian.Uint32(msg[44:48]))
	ti := msg[tiOff : tiOff+tiLen]
	foundTree := false
	for off := 0; off+4 <= len(ti); {
		avID := binary.LittleEndian.Uint16(ti[off : off+2])
		avLen := int(binary.LittleEndian.Uint16(ti[off+2 : off+4]))
		if avID == 0 {
			break
		}
		if avID == 0x0005 {
			foundTree = true
			if got := decodeUTF16LEBytes(ti[off+4 : off+4+avLen]); got != "corp.local" {
				t.Fatalf("MsvAvDnsTreeName=%q, want corp.local", got)
			}
		}
		off += 4 + avLen
	}
	if !foundTree {
		t.Fatalf("MsvAvDnsTreeName (0x0005) missing from NTLMSSP Challenge TargetInfo")
	}

	// 3. SMBv1 probe when SMBv1Enabled=false closes connection cleanly (no 30s hang)
	smbv1OnlyPkt := func() []byte {
		body := make([]byte, 32+2+1+12)
		copy(body[0:4], []byte{0xFF, 'S', 'M', 'B'})
		body[4] = 0x72 // SMB_COM_NEGOTIATE
		dialect := append([]byte{0x02}, []byte("NT LM 0.12\x00")...)
		binary.LittleEndian.PutUint16(body[33:35], uint16(len(dialect)))
		copy(body[35:], dialect)
		nb := make([]byte, 4+len(body))
		nb[1] = byte(len(body) >> 16)
		nb[2] = byte(len(body) >> 8)
		nb[3] = byte(len(body))
		copy(nb[4:], body)
		return nb
	}()

	c1, s1 := net.Pipe()
	go func() { _ = tw.HandleSMB(ctx, s1) }()
	_, _ = c1.Write(smbv1OnlyPkt)
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, err := c1.Read(buf)
	_ = c1.Close()
	if !errors.Is(err, io.EOF) || n > 0 {
		t.Fatalf("expected immediate EOF on SMBv1-only probe when SMBv1Enabled=false; got n=%d err=%v", n, err)
	}

	// 4. SMBv1 probe when SMBv1Enabled=true returns valid \xFFSMB Negotiate response
	if err := tw.Seed(ctx, map[string]any{
		"smb": map[string]any{"enabled": true, "smbv1_enabled": true},
	}); err != nil {
		t.Fatalf("seed smbv1: %v", err)
	}
	c2, s2 := net.Pipe()
	go func() { _ = tw.HandleSMB(ctx, s2) }()
	_, _ = c2.Write(smbv1OnlyPkt)
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	respNB := make([]byte, 4)
	if _, err := io.ReadFull(c2, respNB); err != nil {
		t.Fatalf("read SMBv1 negotiate nb header: %v", err)
	}
	respLen := int(respNB[1])<<16 | int(respNB[2])<<8 | int(respNB[3])
	respPayload := make([]byte, respLen)
	if _, err := io.ReadFull(c2, respPayload); err != nil {
		t.Fatalf("read SMBv1 negotiate body: %v", err)
	}
	_ = c2.Close()
	if !bytes.HasPrefix(respPayload, []byte{0xFF, 'S', 'M', 'B', 0x72}) {
		t.Fatalf("unexpected SMBv1 negotiate response header: %x", respPayload[:8])
	}
}

func TestNessusWMI_WQLBooleans_StdRegProv_And_ExpandedClasses(t *testing.T) {
	ctx := context.Background()
	tw := newTestWindowsTwin(t, "ws-wmi", "10.10.0.54", "ws-wmi.corp.local")
	if err := tw.Seed(ctx, map[string]any{
		"schema_version": "v1",
		"os_profile":     "windows_11_24h2",
		"computer_name":  "WS-WMI",
		"hardware": map[string]any{
			"preset":      "vmware",
			"secure_boot": true,
		},
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	tw.mu.Lock()
	st := tw.loadStateLocked(ctx)
	tw.mu.Unlock()

	// 1. WQL boolean filtering: `WHERE IPEnabled = TRUE` (wmi_list_interfaces.nasl)
	_, _, nicRows := tw.evalWQL(st, `root\CIMV2`, `SELECT Description, IPAddress, MACAddress, InterfaceIndex, MTU FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = TRUE`)
	if len(nicRows) != 1 {
		t.Fatalf("WQL WHERE IPEnabled = TRUE returned %d rows, want 1", len(nicRows))
	}

	// 2. WQL numeric boolean filtering: `WHERE LocalAccount=1` (wmi_enum_local_users.nasl)
	_, _, userRows := tw.evalWQL(st, `root\CIMV2`, `SELECT Name, SID, Disabled, Lockout FROM Win32_UserAccount WHERE LocalAccount = 1`)
	if len(userRows) < 2 {
		t.Fatalf("WQL WHERE LocalAccount = 1 returned %d rows, want >=2", len(userRows))
	}
	_, _, enabledRows := tw.evalWQL(st, `root\CIMV2`, `SELECT Name FROM Win32_UserAccount WHERE Disabled = FALSE`)
	if len(enabledRows) != 1 || enabledRows[0]["Name"] != "Administrator" {
		t.Fatalf("WQL WHERE Disabled = FALSE unexpected: %v", enabledRows)
	}

	// 3. Win32_GroupUser full path format (wmi_enum_local_group_memberships.nasl)
	_, _, guRows := tw.evalWQL(st, `root\CIMV2`, `SELECT GroupComponent, PartComponent FROM Win32_GroupUser`)
	if len(guRows) == 0 {
		t.Fatalf("Win32_GroupUser empty")
	}
	gc := guRows[0]["GroupComponent"].(string)
	if !strings.HasPrefix(gc, `\\WS-WMI\root\cimv2:Win32_Group.Domain="WS-WMI"`) {
		t.Fatalf("Win32_GroupUser GroupComponent format mismatch: %q", gc)
	}

	// 4. Expanded WMI classes: Win32_Account, Win32_PhysicalMemory, Win32_NetworkAdapter, Win32_BIOS ReleaseDate
	_, _, acctRows := tw.evalWQL(st, `root\CIMV2`, `SELECT Name, SID FROM Win32_Account`)
	if len(acctRows) < 5 {
		t.Fatalf("Win32_Account returned %d rows, want >=5", len(acctRows))
	}
	_, _, memRows := tw.evalWQL(st, `root\CIMV2`, `SELECT BankLabel, Capacity FROM Win32_PhysicalMemory`)
	if len(memRows) != 1 || memRows[0]["Capacity"].(uint64) != 16384*1024*1024 {
		t.Fatalf("Win32_PhysicalMemory unexpected: %v", memRows)
	}
	_, _, naRows := tw.evalWQL(st, `root\CIMV2`, `SELECT Name, PNPDeviceID, PhysicalAdapter FROM Win32_NetworkAdapter`)
	if len(naRows) != 1 || !strings.HasPrefix(naRows[0]["PNPDeviceID"].(string), `PCI\`) {
		t.Fatalf("Win32_NetworkAdapter unexpected: %v", naRows)
	}
	_, _, biosRows := tw.evalWQL(st, `root\CIMV2`, `SELECT Manufacturer, SMBIOSBIOSVersion, ReleaseDate FROM Win32_BIOS`)
	if len(biosRows) != 1 || biosRows[0]["Manufacturer"] != "Phoenix Technologies LTD" || !strings.HasPrefix(biosRows[0]["ReleaseDate"].(string), "20201112") {
		t.Fatalf("Win32_BIOS unexpected: %v", biosRows)
	}

	// 5. StdRegProv.GetDWORDValue parameter decoding + execution (bios_get_info_wmi.nasl)
	inObj := encodeWMIOInstanceObject("__PARAMETERS", []wmioPropDef{
		{Name: "hDefKey", Type: cimTypeUint32},
		{Name: "sSubKeyName", Type: cimTypeString},
		{Name: "sValueName", Type: cimTypeString},
	}, map[string]any{
		"hDefKey":     uint32(0x80000002),
		"sSubKeyName": `SYSTEM\CurrentControlSet\Control\SecureBoot\State`,
		"sValueName":  "UEFISecureBootEnabled",
	})
	strs, u32s := extractWMIOExecMethodParams(inObj)
	if u32s["hDefKey"] != 0x80000002 || strs["sValueName"] != "UEFISecureBootEnabled" {
		t.Fatalf("extractWMIOExecMethodParams failed: strs=%v u32s=%v", strs, u32s)
	}
	rv, found := st.RegGetValue(`HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State`, "UEFISecureBootEnabled")
	if !found || toUint32(rv.Value) != 1 {
		t.Fatalf("SecureBoot registry value missing or wrong: found=%v rv=%+v", found, rv)
	}

	// 6. Regression: unhandled PowerShell cmdlet (Add-Type inside sajb) must not recurse infinitely.
	psRes := tw.ExecuteCommand(ctx, "Administrator", `C:\Windows\System32`,
		`C:\Windows\System32\WindowsPowershell\v1.0\powershell -Command "& {$j = sajb {Add-Type -AssemblyName System.IO.Compression.FileSystem; $d = $pwd.Drive}; $r = wjb $j -Timeout 30; rcjb $j;}"`)
	_ = psRes

	// 7. Regression: WQL compound AND + parenthesized OR, single-quoted relative GroupComponent, and <> NULL.
	_, _, dfRows := tw.evalWQL(st, `root\cimv2`, `select Name from cim_datafile where name = 'C:\\Windows\\System32\\nonexistent.exe' AND (Drive = 'C:' OR Drive = 'D:')`)
	if len(dfRows) != 0 {
		t.Fatalf("compound WQL AND+(OR) returned %d rows for nonexistent file, want 0", len(dfRows))
	}
	_, _, guShortRows := tw.evalWQL(st, `root\cimv2`, `Select PartComponent FROM Win32_GroupUser WHERE GroupComponent="Win32_Group.Domain='WS-WMI',Name='Administrators'"`)
	if len(guShortRows) != 1 {
		t.Fatalf("Win32_GroupUser relative single-quote match returned %d rows, want 1", len(guShortRows))
	}
	_, _, licRows := tw.evalWQL(st, `root\CIMV2`, `SELECT PartialProductKey FROM SoftwareLicensingProduct WHERE PartialProductKey <> NULL AND ApplicationId='55c92734-d682-4d71-983e-d6ec3f16059f'`)
	if len(licRows) != 1 {
		t.Fatalf("SoftwareLicensingProduct <> NULL returned %d rows, want 1", len(licRows))
	}
	if csvOut := tw.ExecuteCommand(ctx, "Administrator", `C:\`, `tasklist /FO csv /svc`).Stdout; !strings.Contains(csvOut, `"Image Name","PID","Services"`) {
		t.Fatalf("tasklist /FO csv /svc unexpected output:\n%s", csvOut)
	}
	if fwOut := tw.ExecuteCommand(ctx, "Administrator", `C:\`, `netsh advfirewall show allprofiles firewallpolicy`).Stdout; !strings.Contains(fwOut, "BlockInbound,AllowOutbound") {
		t.Fatalf("netsh advfirewall unexpected output:\n%s", fwOut)
	}
}

func TestWindowsScenarioSchemaV1_And_NessusLabYAML(t *testing.T) {
	ctx := context.Background()
	tw := newTestWindowsTwin(t, "win-v1", "10.10.0.60", "win-v1.corp.simverse")

	// Reject unsupported schema_version
	if err := tw.Seed(ctx, map[string]any{"schema_version": "v99"}); err == nil {
		t.Fatalf("expected error for unsupported schema_version")
	}

	// Load and seed every Windows device from examples/scenarios/windows-nessus-lab.yaml
	yamlPath := filepath.Join("..", "..", "..", "..", "examples", "scenarios", "windows-nessus-lab.yaml")
	raw, err := os.ReadFile(yamlPath)
	if err != nil {
		t.Fatalf("read %s: %v", yamlPath, err)
	}
	var sc struct {
		Name    string `yaml:"name"`
		Devices []struct {
			ID       string         `yaml:"id"`
			Vendor   string         `yaml:"vendor"`
			IP       string         `yaml:"ip"`
			Hostname string         `yaml:"hostname"`
			Config   map[string]any `yaml:"config"`
		} `yaml:"devices"`
	}
	if err := yaml.Unmarshal(raw, &sc); err != nil {
		t.Fatalf("unmarshal scenario yaml: %v", err)
	}

	winCount := 0
	for _, dev := range sc.Devices {
		if dev.Vendor != "windows" {
			continue
		}
		winCount++
		dtw := newTestWindowsTwin(t, dev.ID, dev.IP, dev.Hostname)
		if err := dtw.Seed(ctx, dev.Config); err != nil {
			t.Fatalf("seed device %s: %v", dev.ID, err)
		}

		dtw.mu.Lock()
		st := dtw.loadStateLocked(ctx)
		dtw.mu.Unlock()

		if st.SchemaVersion != CurrentSchemaVersion {
			t.Fatalf("%s schema_version=%q, want %q", dev.ID, st.SchemaVersion, CurrentSchemaVersion)
		}
		// Verify Registry BIOS, DNS, Network Adapters, MountedDevices, CBS InstallTime
		for _, check := range [][2]string{
			{`HKLM\HARDWARE\DESCRIPTION\System`, "Systembios_version"},
			{`HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State`, "UEFISecureBootEnabled"},
			{`HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, "NameServer"},
			{`HKLM\SYSTEM\MountedDevices`, `\DosDevices\C:`},
			{`HKLM\SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}\0000`, "DriverDesc"},
		} {
			if _, ok := st.RegGetValue(check[0], check[1]); !ok {
				t.Fatalf("%s missing registry value %s\\%s", dev.ID, check[0], check[1])
			}
		}

		// Verify systeminfo, ipconfig, netstat
		if out := dtw.ExecuteCommand(ctx, "Administrator", `C:\`, "systeminfo").Stdout; !strings.Contains(out, "BIOS Version:") {
			t.Fatalf("%s systeminfo missing BIOS Version", dev.ID)
		}
		if out := dtw.ExecuteCommand(ctx, "Administrator", `C:\`, "ipconfig").Stdout; !strings.Contains(out, dev.IP) {
			t.Fatalf("%s ipconfig missing %s", dev.ID, dev.IP)
		}
	}
	if winCount < 3 {
		t.Fatalf("expected >=3 Windows devices in windows-nessus-lab.yaml, got %d", winCount)
	}
}

func TestNessusTelemetry_DCERPC_Shares502_SecurityDescriptors_Wkssvc_Lsarpc_Samr(t *testing.T) {
	ctx := context.Background()
	tw := newTestWindowsTwin(t, "ws-rpc-ext", "10.10.0.61", "ws-rpc-ext.corp.simverse")
	if err := tw.Seed(ctx, map[string]any{
		"schema_version": "v1",
		"os_profile":     "windows_server_2022",
		"computer_name":  "WS-RPC-EXT",
		"storage": map[string]any{
			"volumes": []map[string]any{
				{"drive_letter": "C:", "label": "OS", "filesystem": "NTFS", "size_gb": 100, "free_gb": 50, "drive_type": 3},
				{"drive_letter": "D:", "label": "Apps", "filesystem": "NTFS", "size_gb": 200, "free_gb": 120, "drive_type": 3},
			},
		},
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// 1. srvsvc NetrShareEnum level 502 (SHARE_INFO_502_I) must include D$ and valid SDs
	srv := newRPCPipeSession(tw, "srvsvc", "Administrator", "10.10.254.2:55100", true)
	var enumReq502 ndrWriter
	enumReq502.writeU32(0)   // server_name = NULL
	enumReq502.writeU32(502) // level = 502
	enum502, ok := srv.handleSrvsvc(ctx, 15, enumReq502.bytes())
	if !ok {
		t.Fatalf("NetrShareEnum level 502 failed")
	}
	if status := binary.LittleEndian.Uint32(enum502[len(enum502)-4:]); status != 0 {
		t.Fatalf("NetrShareEnum level 502 status=%d", status)
	}
	if lvl := binary.LittleEndian.Uint32(enum502[0:4]); lvl != 502 {
		t.Fatalf("NetrShareEnum returned level=%d, want 502", lvl)
	}
	count := binary.LittleEndian.Uint32(enum502[12:16])
	if count < 4 { // IPC$, ADMIN$, C$, D$
		t.Fatalf("NetrShareEnum level 502 count=%d, want >=4 (including D$)", count)
	}
	if !bytes.Contains(enum502, utf16LEBytes("D$")) {
		t.Fatalf("NetrShareEnum level 502 missing D$ share")
	}
	// Verify NetrShareGetInfo (opnum 16) level 502 for D$
	var getInfoReq ndrWriter
	getInfoReq.writeU32(0) // server_name = NULL
	getInfoReq.writeConformantString("D$")
	getInfoReq.writeU32(502)
	getResp, ok := srv.handleSrvsvc(ctx, 16, getInfoReq.bytes())
	if !ok || binary.LittleEndian.Uint32(getResp[len(getResp)-4:]) != 0 {
		t.Fatalf("NetrShareGetInfo(D$, 502) failed: ok=%v", ok)
	}

	// 2. lsarpc LsarLookupSids (opnum 15) and LsarLookupSids2 (opnum 57)
	lsa := newRPCPipeSession(tw, "lsarpc", "Administrator", "10.10.254.2:55101", true)
	tw.mu.Lock()
	st := tw.loadStateLocked(ctx)
	tw.mu.Unlock()
	adminSIDBytes, adminSubCnt := encodeBinarySID(st.MachineSID + "-500")
	builtInAdminBytes, builtInSubCnt := encodeBinarySID("S-1-5-32-544")
	var lsaReq ndrWriter
	lsaReq.writeRaw(make([]byte, 20)) // policy handle
	lsaReq.writeU32(2)                // count = 2
	lsaReq.writeU32(0x00020000)       // pSids ptr
	lsaReq.writeU32(2)                // array max_count
	lsaReq.writeU32(0x00020004)       // sid[0] ptr
	lsaReq.writeU32(0x00020008)       // sid[1] ptr
	lsaReq.writeU32(uint32(adminSubCnt))
	lsaReq.writeRaw(adminSIDBytes)
	lsaReq.writeU32(uint32(builtInSubCnt))
	lsaReq.writeRaw(builtInAdminBytes)
	for _, op := range []uint16{15, 57} {
		lsaResp, ok := lsa.handleLsarpc(ctx, op, lsaReq.bytes())
		if !ok || binary.LittleEndian.Uint32(lsaResp[len(lsaResp)-4:]) != 0 {
			t.Fatalf("lsarpc opnum %d failed: ok=%v", op, ok)
		}
		if !bytes.Contains(lsaResp, utf16LEBytes("Administrator")) || !bytes.Contains(lsaResp, utf16LEBytes("Administrators")) {
			t.Fatalf("lsarpc opnum %d missing expected resolved names", op)
		}
	}

	// 3. winreg BaseRegGetKeySecurity (opnum 12) 2-step + BaseRegCreateKey (opnum 6)
	reg := newRPCPipeSession(tw, "winreg", "Administrator", "10.10.254.2:55102", true)
	openResp, ok := reg.handleWinreg(ctx, 2, nil)
	if !ok {
		t.Fatalf("OpenLocalMachine failed")
	}
	hklmHandle := openResp[:20]

	// Step 1: cbInSecurityDescriptor = 0 -> ERROR_INSUFFICIENT_BUFFER (122) with required size
	var secReq1 ndrWriter
	secReq1.writeRaw(hklmHandle)
	secReq1.writeU32(4) // DACL_SECURITY_INFORMATION
	secReq1.writeU32(0) // pRpcSecurityDescriptor.lpSecurityDescriptor = NULL
	secReq1.writeU32(0) // cbInSecurityDescriptor = 0
	secReq1.writeU32(0) // cbOutSecurityDescriptor = 0
	secResp1, ok := reg.handleWinreg(ctx, 12, secReq1.bytes())
	if !ok || binary.LittleEndian.Uint32(secResp1[len(secResp1)-4:]) != 122 {
		t.Fatalf("BaseRegGetKeySecurity step 1 expected status 122, got ok=%v status=%d", ok, binary.LittleEndian.Uint32(secResp1[len(secResp1)-4:]))
	}
	needed := binary.LittleEndian.Uint32(secResp1[4:8])
	if needed < 20 {
		t.Fatalf("BaseRegGetKeySecurity needed=%d, want >=20", needed)
	}
	// Step 2: request with cbInSecurityDescriptor = needed -> status 0 + valid SD revision 1
	var secReq2 ndrWriter
	secReq2.writeRaw(hklmHandle)
	secReq2.writeU32(4)
	secReq2.writeU32(0x00020000) // lpSecurityDescriptor ptr
	secReq2.writeU32(needed)     // cbInSecurityDescriptor
	secReq2.writeU32(0)          // cbOutSecurityDescriptor
	secReq2.writeU32(needed)     // deferred MaxCount
	secReq2.writeU32(0)          // deferred Offset
	secReq2.writeU32(0)          // deferred ActualCount
	secResp2, ok := reg.handleWinreg(ctx, 12, secReq2.bytes())
	if !ok || binary.LittleEndian.Uint32(secResp2[len(secResp2)-4:]) != 0 {
		t.Fatalf("BaseRegGetKeySecurity step 2 failed: ok=%v status=%d", ok, binary.LittleEndian.Uint32(secResp2[len(secResp2)-4:]))
	}
	// BaseRegCreateKey (opnum 6)
	var createKeyReq ndrWriter
	createKeyReq.writeRaw(hklmHandle)
	createKeyReq.writeRPCUnicodeString(`SOFTWARE\SimverseProbeTest`, true)
	createResp, ok := reg.handleWinreg(ctx, 6, createKeyReq.bytes())
	if !ok || binary.LittleEndian.Uint32(createResp[len(createResp)-4:]) != 0 {
		t.Fatalf("BaseRegCreateKey failed: ok=%v", ok)
	}

	// 4. svcctl RQueryServiceObjectSecurity (opnum 4) 2-step
	svc := newRPCPipeSession(tw, "svcctl", "Administrator", "10.10.254.2:55103", true)
	scmResp, _ := svc.handleSvcctl(ctx, 15, nil)
	var openSvcReq ndrWriter
	openSvcReq.writeRaw(scmResp[:20])
	openSvcReq.writeConformantString("LanmanServer")
	openSvcReq.writeU32(0x00020000)
	svcHandleResp, _ := svc.handleSvcctl(ctx, 16, openSvcReq.bytes())
	svcHandle := svcHandleResp[:20]

	var svcSecReq1 ndrWriter
	svcSecReq1.writeRaw(svcHandle)
	svcSecReq1.writeU32(4)
	svcSecReq1.writeU32(0) // cbBufSize = 0
	svcSec1, ok := svc.handleSvcctl(ctx, 4, svcSecReq1.bytes())
	if !ok || binary.LittleEndian.Uint32(svcSec1[len(svcSec1)-4:]) != 122 {
		t.Fatalf("RQueryServiceObjectSecurity step 1 expected 122, got ok=%v", ok)
	}
	var svcSecReq2 ndrWriter
	svcSecReq2.writeRaw(svcHandle)
	svcSecReq2.writeU32(4)
	svcSecReq2.writeU32(256)
	svcSec2, ok := svc.handleSvcctl(ctx, 4, svcSecReq2.bytes())
	if !ok || binary.LittleEndian.Uint32(svcSec2[len(svcSec2)-4:]) != 0 {
		t.Fatalf("RQueryServiceObjectSecurity step 2 failed: ok=%v", ok)
	}

	// 5. wkssvc NetrWkstaUserEnum (opnum 10) + NetrGetJoinInformation (opnum 32)
	wks := newRPCPipeSession(tw, "wkssvc", "Administrator", "10.10.254.2:55104", true)
	var wksUserReq ndrWriter
	wksUserReq.writeU32(0) // server = NULL
	wksUserReq.writeU32(1) // level = 1
	wksUserResp, ok := wks.handleWkssvc(ctx, 10, wksUserReq.bytes())
	if !ok || binary.LittleEndian.Uint32(wksUserResp[len(wksUserResp)-4:]) != 0 {
		t.Fatalf("NetrWkstaUserEnum failed: ok=%v", ok)
	}
	if !bytes.Contains(wksUserResp, utf16LEBytes("Administrator")) {
		t.Fatalf("NetrWkstaUserEnum missing Administrator")
	}
	joinResp, ok := wks.handleWkssvc(ctx, 32, nil)
	if !ok || binary.LittleEndian.Uint32(joinResp[len(joinResp)-4:]) != 0 {
		t.Fatalf("NetrGetJoinInformation failed: ok=%v", ok)
	}
	if !bytes.Contains(joinResp, utf16LEBytes("WORKGROUP")) {
		t.Fatalf("NetrGetJoinInformation missing WORKGROUP")
	}

	// 6. samr SamrLookupNamesInDomain (opnum 17)
	sam := newRPCPipeSession(tw, "samr", "Administrator", "10.10.254.2:55105", true)
	samReq := newNDRWriter()
	samReq.writeRaw(make([]byte, 20)) // domain handle
	samReq.writeU32(1)                // count = 1
	samReq.writeU32(1)                // max_count = 1
	samReq.writeU32(0)                // offset = 0
	samReq.writeU32(1)                // actual_count = 1
	samReq.writeRPCUnicodeStringHeader("Administrator", false)
	samReq.writeConformantVaryingUTF16("Administrator", false)
	samResp, ok := sam.handleSamr(ctx, 17, samReq.bytes())
	if !ok || binary.LittleEndian.Uint32(samResp[len(samResp)-4:]) != 0 {
		t.Fatalf("SamrLookupNamesInDomain failed: ok=%v", ok)
	}
	// Verify RID 500 appears in response
	if !bytes.Contains(samResp, []byte{0xF4, 0x01, 0x00, 0x00}) {
		t.Fatalf("SamrLookupNamesInDomain missing RID 500")
	}
}

func TestNessusTelemetry_Registry_VFS_WMI_CLI_PowerShell_And_WinRM(t *testing.T) {
	ctx := context.Background()
	tw := newTestWindowsTwin(t, "win2022-test", "10.10.0.62", "win2022-test.corp.simverse")
	if err := tw.Seed(ctx, map[string]any{
		"schema_version": "v1",
		"os_profile":     "windows_server_2022",
		"computer_name":  "WIN2022-TEST",
		"hardware": map[string]any{
			"preset":      "aws_ec2",
			"secure_boot": true,
		},
		"storage": map[string]any{
			"volumes": []map[string]any{
				{"drive_letter": "C:", "label": "OS", "filesystem": "NTFS", "size_gb": 100, "free_gb": 50, "drive_type": 3},
				{"drive_letter": "D:", "label": "Data", "filesystem": "NTFS", "size_gb": 250, "free_gb": 200, "drive_type": 3},
			},
		},
		"ssh": map[string]any{"installed": true, "running": true},
		"software": []map[string]any{
			{
				"name":                "Eclipse Temurin JDK with Hotspot 17.0.9+9 (x64)",
				"version":             "17.0.9.9",
				"publisher":           "Eclipse Adoptium",
				"install_dir":         `C:\Program Files\Eclipse Adoptium\jdk-17.0.9.9-hotspot`,
				"pe_binary":           "java.exe",
				"file_version":        "17.0.9.0",
				"jar_path":            `D:\Apps\BillingService\lib\log4j-core-2.14.1.jar`,
				"maven_group_id":      "org.apache.logging.log4j",
				"maven_artifact_id":   "log4j-core",
				"include_jndi_lookup": true,
			},
		},
		"services": []map[string]any{
			{
				"name":         "BillingSvc",
				"display_name": "Billing Service",
				"image_path":   `"C:\Program Files\Eclipse Adoptium\jdk-17.0.9.9-hotspot\bin\java.exe" -jar D:\Apps\BillingService\app.jar`,
				"start_type":   "automatic",
				"state":        "running",
				"account":      `WIN2022-TEST\svc_billing`,
				"pid":          3100,
			},
		},
		"processes": []map[string]any{
			{"pid": 4, "name": "System", "session": "Services", "mem_kb": 144, "user": `NT AUTHORITY\SYSTEM`},
			{"pid": 2480, "name": "explorer.exe", "session": "Console", "mem_kb": 64000, "user": `WIN2022-TEST\Administrator`},
			{"pid": 3100, "name": "java.exe", "session": "Services", "mem_kb": 262144, "user": `WIN2022-TEST\svc_billing`, "service": "BillingSvc"},
		},
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	tw.mu.Lock()
	st := tw.loadStateLocked(ctx)
	tw.mu.Unlock()

	// 1. Registry & VFS detections (.NET, Defender, PowerShell, Java/Adoptium, Logged-on Volatile Environment)
	for _, check := range [][2]string{
		{`HKLM\SOFTWARE\Microsoft\.NETFramework`, "InstallRoot"},
		{`HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full`, "InstallPath"},
		{`HKLM\SOFTWARE\Microsoft\Windows Defender`, "InstallLocation"},
		{`HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`, "DisableRealtimeMonitoring"},
		{`HKLM\SOFTWARE\Microsoft\PowerShell\3\PowerShellEngine`, "PowerShellVersion"},
		{`HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "SMB3"},
		{`HKLM\SYSTEM\CurrentControlSet\Control\Lsa`, "RunAsPPL"},
		{`HKLM\SOFTWARE\Eclipse Adoptium\JDK\17.0.9.9\hotspot\MSI`, "Path"},
		{`HKLM\SOFTWARE\JavaSoft\JDK\17.0.9.9`, "JavaHome"},
		{`HKU\` + st.MachineSID + `-500\Volatile Environment`, "USERNAME"},
		{`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\` + st.MachineSID + `-500`, "Sid"},
	} {
		if _, ok := st.RegGetValue(check[0], check[1]); !ok {
			t.Fatalf("missing expected registry value %s\\%s", check[0], check[1])
		}
	}
	for _, vfsPath := range []string{
		`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Wminet_utils.dll`,
		`C:\Program Files\Windows Defender\MpCmdRun.exe`,
		`C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe`,
		`C:\ProgramData\Microsoft\Windows Defender\Definition Updates\Default\mpengine.dll`,
		`C:\Program Files\Eclipse Adoptium\jdk-17.0.9.9-hotspot\bin\java.exe`,
		`C:\Program Files\Eclipse Adoptium\jdk-17.0.9.9-hotspot\release`,
		`C:\Windows\explorer.exe`,
		`D:\Apps\BillingService\lib\log4j-core-2.14.1.jar`,
	} {
		if n, ok := st.GetNode(vfsPath); !ok || n.IsDir {
			t.Fatalf("missing expected VFS file %s", vfsPath)
		}
	}

	// 2. WMI: Win32_Process Handle + accurate ExecutablePath, CIM_DataFile on D:\, CIM_ProcessExecutable, new classes
	_, procProps, procRows := tw.evalWQL(st, `root\CIMV2`, `SELECT caption, handle, ProcessId, ExecutablePath FROM Win32_Process`)
	if len(procRows) < 3 {
		t.Fatalf("Win32_Process rows=%d, want >=3", len(procRows))
	}
	foundJava := false
	for _, r := range procRows {
		if r["Handle"] == nil || r["Handle"] == "" {
			t.Fatalf("Win32_Process row missing Handle: %v", r)
		}
		if r["Name"] == "System" && r["ExecutablePath"] != "" {
			t.Fatalf("System process should have empty ExecutablePath, got %q", r["ExecutablePath"])
		}
		if r["Name"] == "java.exe" {
			foundJava = true
			if exe := r["ExecutablePath"].(string); !strings.HasSuffix(exe, `\bin\java.exe`) {
				t.Fatalf("java.exe ExecutablePath=%q, want ...\\bin\\java.exe", exe)
			}
		}
		// Ensure case-insensitive projection encodes non-NULL caption/handle
		body := encodeWMIOInstanceBody("Win32_Process", procProps, r)
		if len(body) == 0 {
			t.Fatalf("encodeWMIOInstanceBody returned empty")
		}
	}
	if !foundJava {
		t.Fatalf("java.exe not found in Win32_Process")
	}

	_, _, dFiles := tw.evalWQL(st, `root\CIMV2`, `SELECT Name, Drive, Extension FROM CIM_DataFile WHERE Drive = 'd:'`)
	if len(dFiles) == 0 {
		t.Fatalf("CIM_DataFile WHERE Drive = 'd:' returned 0 rows")
	}
	_, _, peRows := tw.evalWQL(st, `root\CIMV2`, `SELECT Antecedent, Dependent, BaseAddress FROM CIM_ProcessExecutable`)
	if len(peRows) == 0 {
		t.Fatalf("CIM_ProcessExecutable returned 0 rows")
	}
	for _, wql := range []string{
		`SELECT Name, PathName, State FROM Win32_SystemDriver`,
		`SELECT Destination, Mask, NextHop FROM Win32_IP4RouteTable`,
		`SELECT IPAddress, AddressFamily, InterfaceAlias FROM MSFT_NetIPAddress`,
		`SELECT ID, Name FROM Win32_ServerFeature`,
		`SELECT Name, InstallState FROM Win32_OptionalFeature`,
		`SELECT Name, DriverVersion FROM Win32_VideoController`,
		`SELECT SpecVersion FROM Win32_Tpm`,
		`SELECT DriveLetter, ProtectionStatus FROM Win32_EncryptableVolume`,
		`SELECT ActivationRequired FROM Win32_WindowsProductActivation`,
	} {
		_, _, rows := tw.evalWQL(st, `root\CIMV2`, wql)
		if len(rows) == 0 {
			t.Fatalf("WQL %q returned 0 rows", wql)
		}
	}
	_, _, shares := tw.evalWQL(st, `root\CIMV2`, `SELECT Name, Path FROM Win32_Share WHERE Name = 'D$'`)
	if len(shares) != 1 {
		t.Fatalf("Win32_Share missing D$: %v", shares)
	}

	// 3. CLI & PowerShell Nessus commands
	if out := tw.ExecuteCommand(ctx, "Administrator", `C:\`, `C:\Windows\System32\cmd.exe /c "C:\Windows\System32\cmd.exe /c C:\Windows\System32\netsh.exe advfirewall firewall show rule name=all verbose"`).Stdout; !strings.Contains(out, "Rule Name:") {
		t.Fatalf("nested cmd /c netsh show rule failed: %q", out)
	}
	if out := tw.ExecuteCommand(ctx, "Administrator", `C:\`, `echo %PATH%`).Stdout; !strings.Contains(out, `C:\Windows\system32`) {
		t.Fatalf("echo %%PATH%% failed: %q", out)
	}
	if res := tw.ExecuteCommand(ctx, "Administrator", `C:\`, `D:`); res.ExitCode != 0 || res.NewCWD != `D:\` {
		t.Fatalf("drive switch D: failed: %+v", res)
	}
	if out := tw.ExecuteCommand(ctx, "Administrator", `C:\`, `net sessions`).Stdout; !strings.Contains(out, "There are no entries") {
		t.Fatalf("net sessions failed: %q", out)
	}
	if out := tw.ExecuteCommand(ctx, "Administrator", `C:\`, `nbtstat -n`).Stdout; !strings.Contains(out, "WIN2022-TEST") {
		t.Fatalf("nbtstat -n failed: %q", out)
	}
	if out := tw.ExecuteCommand(ctx, "Administrator", `C:\`, `ipconfig /displaydns`).Stdout; !strings.Contains(out, "10.10.0.62") {
		t.Fatalf("ipconfig /displaydns failed: %q", out)
	}
	if out := tw.ExecuteCommand(ctx, "Administrator", `C:\`, `arp -a`).Stdout; !strings.Contains(out, "10.10.0.1") {
		t.Fatalf("arp -a failed: %q", out)
	}
	if out := tw.ExecuteCommand(ctx, "Administrator", `C:\`, `vssadmin list shadows`).Stdout; !strings.Contains(out, "No items found") {
		t.Fatalf("vssadmin failed: %q", out)
	}

	// Exact Nessus Log4j PowerShell scanner script
	log4jCmd := `C:\Windows\System32\cmd.exe /c C:\Windows\System32\WindowsPowershell\v1.0\powershell -NoProfile -Command "& {$j = sajb {$ErrorActionPreference = 'SilentlyContinue';$jars = $(Get-ChildItem -Path 'C:\*', 'D:\*' -Recurse -Include '*.jar','*.war','*.ear');$rxp_log4j = '(?:\\|\/)(log4j-?(?:core-?)?(\d[.\d]+)?\.jar)';$rxp_class = '(.*JndiLookup.class)?';-join('num_jars_found:',$num_jars_found);};$r = wjb $j -Timeout 2880; rcjb $j;}"`
	log4jOut := tw.ExecuteCommand(ctx, "Administrator", `C:\Windows\System32`, log4jCmd).Stdout
	if !strings.Contains(log4jOut, "num_jars_found:1") ||
		!strings.Contains(log4jOut, `f|D:\Apps\BillingService\lib\log4j-core-2.14.1.jar|Found|Not Found|Not Found`) {
		t.Fatalf("Log4j PowerShell scan output mismatch:\n%s", log4jOut)
	}

	// Nessus LocalGroup ADSI script
	lgCmd := `powershell -NoProfile -Command "& {$j = sajb {$groups = Get-LocalGroup | Select-Object Name, Domain, SID; $group = [ADSI]'WinNT://host/Administrators'};$r = wjb $j -Timeout 300; rcjb $j;}"`
	lgOut := tw.ExecuteCommand(ctx, "Administrator", `C:\`, lgCmd).Stdout
	if !strings.Contains(lgOut, "S-1-5-32-544|Administrators") || !strings.Contains(lgOut, `WIN2022-TEST\Administrator|User|Local`) {
		t.Fatalf("LocalGroup ADSI output mismatch:\n%s", lgOut)
	}

	// Nessus Get-CIMInstance Win32_Service | ? { ... } | Select-Object -Property StartName
	svcPSCmd := `powershell -NoProfile -Command "& {$j = sajb {$ErrorActionPreference = 'SilentlyContinue';Get-CIMInstance -Class Win32_Service | ? {(-not ($_.StartName -like '*LocalSystem*')) -and (-not ($_.StartName -like '*LocalService*')) -and (-not ($_.StartName -like '*NetworkService*')) -and (-not ($_.StartName -like '')) } | Select-Object -Property StartName};$r = wjb $j -Timeout 300; rcjb $j;}"`
	svcPSOut := tw.ExecuteCommand(ctx, "Administrator", `C:\`, svcPSCmd).Stdout
	if !strings.Contains(svcPSOut, `WIN2022-TEST\svc_billing`) || strings.Contains(svcPSOut, "LocalSystem") {
		t.Fatalf("Get-CIMInstance Win32_Service Where-Object filter mismatch:\n%s", svcPSOut)
	}

	// SecureBoot UEFI db check
	sbCmd := `C:\Windows\System32\cmd.exe /c %SystemRoot%\System32\WindowsPowershell\v1.0\powershell.exe -Command "[System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI db).bytes) -match \"Microsoft Corporation UEFI CA 2011\"";`
	if sbOut := tw.ExecuteCommand(ctx, "Administrator", `C:\`, sbCmd).Stdout; sbOut != "True" {
		t.Fatalf("Get-SecureBootUEFI output=%q, want True", sbOut)
	}

	// Azure AD Join script writes UTF-16LE JSON to VFS
	aadScript := `Add-Type -TypeDefinition 'public class NetAPI32{ public static extern int NetGetAadJoinInformation(); }'; $ret | ConvertTo-Json -Compress | Out-File -Encoding Unicode -FilePath $env:SystemRoot'\TEMP\nessus_azure_ad_join_TEST1234.txt'`
	aadB64 := base64.StdEncoding.EncodeToString(utf16LEBytes(aadScript))
	tw.ExecuteCommand(ctx, "Administrator", `C:\`, `powershell.exe -EncodedCommand `+aadB64)
	tw.mu.Lock()
	stAfter := tw.loadStateLocked(ctx)
	tw.mu.Unlock()
	aadNode, ok := stAfter.GetNode(`C:\Windows\TEMP\nessus_azure_ad_join_TEST1234.txt`)
	if !ok || len(aadNode.NodeBytes()) < 4 || aadNode.NodeBytes()[0] != 0xFF || aadNode.NodeBytes()[1] != 0xFE {
		t.Fatalf("Azure AD join UTF-16LE file not written properly: ok=%v", ok)
	}
	aadText := decodeUTF16LEBytes(aadNode.NodeBytes()[2:])
	if !strings.Contains(aadText, `"joinType":""`) {
		t.Fatalf("Azure AD join JSON unexpected: %q", aadText)
	}

	// Cloud IMDS probe on aws_ec2
	imdsCmd := `powershell.exe "& {echo nessus_cmd_AAA=_start; get-help Invoke-RestMethod; echo nessus_cmd_AAA=_stop;echo nessus_cmd_BBB=_start; Invoke-RestMethod -Method PUT http://169.254.169.254/latest/api/token; echo nessus_cmd_BBB=_stop;}"`
	imdsOut := tw.ExecuteCommand(ctx, "Administrator", `C:\`, imdsCmd).Stdout
	if !strings.Contains(imdsOut, "nessus_cmd_AAA=_start") || !strings.Contains(imdsOut, "AQAEAA-simverse-ec2-imds-v2-token") {
		t.Fatalf("IMDS probe output mismatch:\n%s", imdsOut)
	}

	// 4. WinRM hardening: Microsoft-HTTPAPI/2.0 404 on non-/wsman, 405 on GET /wsman, /wsman-anon/identify, NTLM auth
	rec404 := httptest.NewRecorder()
	tw.HandleWinRM(rec404, httptest.NewRequest(http.MethodGet, "http://10.10.0.62:5985/", nil))
	if rec404.Code != http.StatusNotFound || rec404.Header().Get("Server") != "Microsoft-HTTPAPI/2.0" {
		t.Fatalf("GET / expected 404 Microsoft-HTTPAPI/2.0, got %d Server=%q", rec404.Code, rec404.Header().Get("Server"))
	}

	rec405 := httptest.NewRecorder()
	tw.HandleWinRM(rec405, httptest.NewRequest(http.MethodGet, "http://10.10.0.62:5985/wsman", nil))
	if rec405.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /wsman expected 405, got %d", rec405.Code)
	}

	recAnon := httptest.NewRecorder()
	tw.HandleWinRM(recAnon, httptest.NewRequest(http.MethodPost, "http://10.10.0.62:5985/wsman-anon/identify", strings.NewReader("<Identify/>")))
	if recAnon.Code != http.StatusOK || !strings.Contains(recAnon.Body.String(), "IdentifyResponse") {
		t.Fatalf("POST /wsman-anon/identify expected 200 IdentifyResponse, got %d %q", recAnon.Code, recAnon.Body.String())
	}

	// Full NTLM Negotiate handshake on POST /wsman
	negMsg := make([]byte, 32)
	copy(negMsg[0:8], ntlmssp.Signature[:])
	binary.LittleEndian.PutUint32(negMsg[8:12], ntlmssp.MsgNegotiate)
	binary.LittleEndian.PutUint32(negMsg[12:16], ntlmssp.FlagNegotiateUnicode|ntlmssp.FlagNegotiateNTLM|ntlmssp.FlagNegotiateExtSecurity)

	req1 := httptest.NewRequest(http.MethodPost, "http://10.10.0.62:5985/wsman", strings.NewReader("<Identify/>"))
	req1.RemoteAddr = "10.10.254.2:60001"
	req1.Header.Set("Authorization", "NTLM "+base64.StdEncoding.EncodeToString(negMsg))
	rec1 := httptest.NewRecorder()
	tw.HandleWinRM(rec1, req1)
	if rec1.Code != http.StatusUnauthorized || !strings.HasPrefix(rec1.Header().Get("WWW-Authenticate"), "NTLM ") {
		t.Fatalf("NTLM Type 1 expected 401 with NTLM challenge, got %d hdr=%q", rec1.Code, rec1.Header().Get("WWW-Authenticate"))
	}
	challB64 := strings.TrimPrefix(rec1.Header().Get("WWW-Authenticate"), "NTLM ")
	challRaw, err := base64.StdEncoding.DecodeString(challB64)
	if err != nil || len(challRaw) < 32 {
		t.Fatalf("invalid NTLM Type 2 challenge: err=%v len=%d", err, len(challRaw))
	}
	serverChall := challRaw[24:32]
	authMsg := buildTestNTLMType3("Administrator", "WORKGROUP", "Password123!", serverChall)
	req2 := httptest.NewRequest(http.MethodPost, "http://10.10.0.62:5985/wsman", strings.NewReader(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><Identify/></s:Body></s:Envelope>`))
	req2.RemoteAddr = "10.10.254.2:60002"
	req2.Header.Set("Authorization", "NTLM "+base64.StdEncoding.EncodeToString(authMsg))
	rec2 := httptest.NewRecorder()
	tw.HandleWinRM(rec2, req2)
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), "IdentifyResponse") {
		t.Fatalf("NTLM Type 3 expected 200 IdentifyResponse, got %d body=%q", rec2.Code, rec2.Body.String())
	}
}

func buildTestNTLMType3(user, domain, password string, serverChallenge []byte) []byte {
	key := ntlmssp.NTOWFv2(password, user, domain)
	// Minimal NTLMv2 blob: 16-byte proof + 28-byte NTLMv2_CLIENT_CHALLENGE
	clientBlob := make([]byte, 28)
	clientBlob[0] = 1 // RespType
	clientBlob[1] = 1 // HiRespType
	ntResp := make([]byte, 16+len(clientBlob))
	copy(ntResp[16:], clientBlob)
	proof := ntlmssp.ComputeNTProofStr(key, serverChallenge, ntResp)
	copy(ntResp[:16], proof)

	domBytes := utf16LEBytes(domain)
	userBytes := utf16LEBytes(user)
	wsBytes := utf16LEBytes("SCANNER")

	const hdrLen = 72
	off := hdrLen
	domOff := off
	off += len(domBytes)
	userOff := off
	off += len(userBytes)
	wsOff := off
	off += len(wsBytes)
	ntOff := off
	off += len(ntResp)

	out := make([]byte, off)
	copy(out[0:8], ntlmssp.Signature[:])
	binary.LittleEndian.PutUint32(out[8:12], ntlmssp.MsgAuthenticate)
	// NtChallengeResponse security buffer at offset 20
	binary.LittleEndian.PutUint16(out[20:22], uint16(len(ntResp)))
	binary.LittleEndian.PutUint16(out[22:24], uint16(len(ntResp)))
	binary.LittleEndian.PutUint32(out[24:28], uint32(ntOff))
	// DomainName at offset 28
	binary.LittleEndian.PutUint16(out[28:30], uint16(len(domBytes)))
	binary.LittleEndian.PutUint16(out[30:32], uint16(len(domBytes)))
	binary.LittleEndian.PutUint32(out[32:36], uint32(domOff))
	// UserName at offset 36
	binary.LittleEndian.PutUint16(out[36:38], uint16(len(userBytes)))
	binary.LittleEndian.PutUint16(out[38:40], uint16(len(userBytes)))
	binary.LittleEndian.PutUint32(out[40:44], uint32(userOff))
	// Workstation at offset 44
	binary.LittleEndian.PutUint16(out[44:46], uint16(len(wsBytes)))
	binary.LittleEndian.PutUint16(out[46:48], uint16(len(wsBytes)))
	binary.LittleEndian.PutUint32(out[48:52], uint32(wsOff))
	// Flags at offset 60
	binary.LittleEndian.PutUint32(out[60:64], ntlmssp.FlagNegotiateUnicode|ntlmssp.FlagNegotiateNTLM|ntlmssp.FlagNegotiateExtSecurity)

	copy(out[domOff:], domBytes)
	copy(out[userOff:], userBytes)
	copy(out[wsOff:], wsBytes)
	copy(out[ntOff:], ntResp)
	return out
}

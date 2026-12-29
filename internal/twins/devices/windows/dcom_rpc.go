package windows

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/ntlmssp"
)

// DCOM / WMI RPC Interface and Class GUIDs (MS-DCOM / MS-WMI).
const (
	iidEpmapper                 = "e1af8308-5d1f-11c9-91a4-08002b14a0fa"
	iidISystemActivator         = "000001a0-0000-0000-c000-000000000046"
	iidIActivationPropertiesIn  = "000001a2-0000-0000-c000-000000000046"
	iidIActivationPropertiesOut = "000001a3-0000-0000-c000-000000000046"
	iidIScmReplyInfo            = "000001b6-0000-0000-c000-000000000046"
	iidIRemUnknown              = "00000131-0000-0000-c000-000000000046"
	iidIRemUnknown2             = "00000143-0000-0000-c000-000000000046"

	clsidActivationPropertiesOut = "00000339-0000-0000-c000-000000000046"
	clsidIWbemClassObject        = "4590f812-1d3a-11d0-891f-00aa004b2e24"

	iidIWbemLoginClientID  = "d4781cd6-e5d3-44df-ad94-930efe48a887"
	iidIWbemLevel1Login    = "f309ad18-d86a-11d0-a075-00c04fb68820"
	iidIWbemServices       = "9556dc99-828c-11cf-a37e-00aa003240c7"
	iidIEnumWbemClassObj   = "027947e1-d731-11ce-a357-000000000001"
	iidIWbemFetchSmartEnum = "1c1c45ee-4395-11d2-b60b-00104b703efd"
	iidIWbemWCOSmartEnum   = "423ec01e-2e35-11d2-b604-00104b703efd"
	iidIWbemClassObject    = "dc12a681-737f-11cf-884d-00aa004b2e24"

	rpcPDUTypeAuth3 uint8 = 0x10

	rpcAuthSvcSPNEGO  uint8 = 9
	rpcAuthSvcNTLMSSP uint8 = 10

	rpcAuthLevelNone       uint8 = 1
	rpcAuthLevelConnect    uint8 = 2
	rpcAuthLevelCall       uint8 = 3
	rpcAuthLevelPkt        uint8 = 4
	rpcAuthLevelIntegrity  uint8 = 5
	rpcAuthLevelPrivacy    uint8 = 6

	dcomDynamicWMIPort = 49152
)

type dcomObjKind int

const (
	dcomObjRemUnknown dcomObjKind = iota + 1
	dcomObjLevel1Login
	dcomObjLoginClientID
	dcomObjWbemServices
	dcomObjQueryEnum
	dcomObjFetchSmartEnum
	dcomObjWCOSmartEnum
)

type dcomObject struct {
	kind      dcomObjKind
	ipid      [16]byte
	namespace string
	queryID   [16]byte
	// For dcomObjQueryEnum:
	className string
	props     []wmioPropDef
	rows      []map[string]any
	cursor    int
}

// dcomManager holds cross-connection DCOM objects (IPIDs minted on :135 and invoked on :49152).
type dcomManager struct {
	mu      sync.Mutex
	oxid    uint64
	objects map[[16]byte]*dcomObject
}

func (t *Twin) getDCOMManager() *dcomManager {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dcomMgr == nil {
		var oxidBytes [8]byte
		_, _ = rand.Read(oxidBytes[:])
		t.dcomMgr = &dcomManager{
			oxid:    binary.LittleEndian.Uint64(oxidBytes[:]),
			objects: make(map[[16]byte]*dcomObject),
		}
	}
	return t.dcomMgr
}

func (m *dcomManager) newObject(obj *dcomObject) [16]byte {
	var ipid [16]byte
	_, _ = rand.Read(ipid[:])
	obj.ipid = ipid
	m.mu.Lock()
	// Bound memory in long-running labs.
	if len(m.objects) > 4096 {
		m.objects = make(map[[16]byte]*dcomObject)
	}
	m.objects[ipid] = obj
	m.mu.Unlock()
	return ipid
}

func (m *dcomManager) get(ipid [16]byte) *dcomObject {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.objects[ipid]
}

func (m *dcomManager) release(ipid [16]byte) {
	m.mu.Lock()
	delete(m.objects, ipid)
	m.mu.Unlock()
}

// HandleDCOM serves MS-DCOM Endpoint Mapper (:135) and WMI DCOM object server (:49152)
// over ncacn_ip_tcp with NTLMSSP PKT_PRIVACY / PKT_INTEGRITY / CONNECT authentication.
func (t *Twin) HandleDCOM(ctx context.Context, conn net.Conn, port int) error {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()
	if !st.WMI.Enabled {
		return conn.Close()
	}

	var remoteAddr string
	if addr := conn.RemoteAddr(); addr != nil {
		remoteAddr = addr.String()
	}

	sess := &dcomTCPSession{
		twin:       t,
		mgr:        t.getDCOMManager(),
		conn:       conn,
		port:       port,
		remoteAddr: remoteAddr,
		contexts:   make(map[uint16]string),
	}
	return sess.serve(ctx)
}

type dcomTCPSession struct {
	twin       *Twin
	mgr        *dcomManager
	conn       net.Conn
	port       int
	remoteAddr string

	contexts map[uint16]string // p_cont_id -> interface UUID string (lowercase)

	// NTLMSSP authentication & PKT_PRIVACY state
	authType      uint8
	authLevel     uint8
	authContextID uint32
	spnegoWrapped bool
	authenticated bool
	user          string
	isAdmin       bool
	challenge     [8]byte
	clientSignKey []byte
	serverSignKey []byte
	clientSealRC4 *rc4.Cipher
	serverSealRC4 *rc4.Cipher
	serverSeq     uint32
}

func (s *dcomTCPSession) serve(ctx context.Context) error {
	var fragStub bytes.Buffer
	var fragCtxID uint16
	var fragOpnum uint16
	var fragObjUUID [16]byte
	var fragHasObj bool
	var fragCallID uint32

	for {
		if ctx.Err() != nil {
			return nil
		}
		_ = s.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		hdr := make([]byte, 16)
		if _, err := io.ReadFull(s.conn, hdr); err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return nil
		}
		_ = s.conn.SetReadDeadline(time.Time{})

		if hdr[0] != 5 {
			return nil
		}
		pduType := hdr[2]
		flags := hdr[3]
		fragLen := int(binary.LittleEndian.Uint16(hdr[8:10]))
		authLen := int(binary.LittleEndian.Uint16(hdr[10:12]))
		callID := binary.LittleEndian.Uint32(hdr[12:16])
		if fragLen < 16 || fragLen > 65536 {
			return nil
		}

		body := make([]byte, fragLen-16)
		if len(body) > 0 {
			if _, err := io.ReadFull(s.conn, body); err != nil {
				return nil
			}
		}

		switch pduType {
		case rpcPDUTypeBind:
			resp, err := s.handleBind(ctx, callID, body, authLen)
			if err != nil {
				return nil
			}
			if _, err := s.conn.Write(resp); err != nil {
				return nil
			}

		case rpcPDUTypeAlterContext:
			resp, err := s.handleAlterContext(callID, body, authLen)
			if err != nil {
				return nil
			}
			if _, err := s.conn.Write(resp); err != nil {
				return nil
			}

		case rpcPDUTypeAuth3:
			if err := s.handleAuth3(ctx, body, authLen); err != nil {
				return nil
			}

		case rpcPDUTypeRequest:
			stub, ctxID, opnum, objUUID, hasObj, err := s.parseAndDecryptRequest(flags, body, authLen)
			if err != nil {
				_ = s.writeFault(callID, 0x1C01000B) // nca_s_proto_error
				continue
			}
			if flags&0x01 != 0 { // FIRST_FRAGMENT
				fragStub.Reset()
				fragCtxID = ctxID
				fragOpnum = opnum
				fragObjUUID = objUUID
				fragHasObj = hasObj
				fragCallID = callID
			}
			fragStub.Write(stub)
			if flags&0x02 == 0 { // Not LAST_FRAGMENT yet
				continue
			}

			respStub, faultCode := s.dispatchDCOM(ctx, fragCtxID, fragOpnum, fragObjUUID, fragHasObj, fragStub.Bytes())
			fragStub.Reset()
			if faultCode != 0 {
				if err := s.writeFault(fragCallID, faultCode); err != nil {
					return nil
				}
				continue
			}
			if err := s.writeResponse(fragCallID, fragCtxID, respStub); err != nil {
				return nil
			}

		default:
			_ = s.writeFault(callID, 0x1C010002)
		}
	}
}

func (s *dcomTCPSession) parseContextBindItems(body []byte, authLen int) (uint16, string) {
	bodyEnd := len(body)
	if authLen > 0 && bodyEnd >= authLen+8 {
		bodyEnd -= authLen + 8
	}
	if bodyEnd < 12 {
		return 0, ""
	}
	// Body: max_xmit(2) + max_recv(2) + assoc_group(4) + num_ctx(1) + pad(3) = 12 bytes
	off := 12
	if off+24 > bodyEnd {
		return 0, ""
	}
	ctxID := binary.LittleEndian.Uint16(body[off : off+2])
	// num_trans_items(1), pad(1), abstract_syntax UUID(16) at off+4..off+20
	ifaceUUID := formatGUID(body[off+4 : off+20])
	return ctxID, ifaceUUID
}

func (s *dcomTCPSession) handleBind(ctx context.Context, callID uint32, body []byte, authLen int) ([]byte, error) {
	ctxID, ifaceUUID := s.parseContextBindItems(body, authLen)
	if ifaceUUID != "" {
		s.contexts[ctxID] = ifaceUUID
	}

	var respAuth []byte
	var secTrailer []byte
	if authLen > 0 && len(body) >= authLen+8 {
		trailerOff := len(body) - authLen - 8
		trailer := body[trailerOff : trailerOff+8]
		authToken := body[trailerOff+8:]

		s.authType = trailer[0]
		s.authLevel = trailer[1]
		s.authContextID = binary.LittleEndian.Uint32(trailer[4:8])

		rawToken := authToken
		s.spnegoWrapped = false
		if !bytes.HasPrefix(authToken, ntlmssp.Signature[:]) {
			if unwrapped, err := ntlmssp.UnwrapSPNEGOToken(authToken); err == nil {
				rawToken = unwrapped
				s.spnegoWrapped = true
			}
		}

		if _, err := ntlmssp.ParseNegotiateMessage(rawToken); err != nil {
			return nil, err
		}

		_, _ = rand.Read(s.challenge[:])
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()

		chall := buildWindowsNTLMChallenge(st, s.challenge)
		if s.spnegoWrapped {
			wrapped, err := ntlmssp.WrapSPNEGOChallenge(chall)
			if err != nil {
				return nil, err
			}
			respAuth = wrapped
		} else {
			respAuth = chall
		}

		secTrailer = make([]byte, 8)
		secTrailer[0] = s.authType
		secTrailer[1] = s.authLevel
		secTrailer[2] = 0 // auth_pad_len
		secTrailer[3] = 0
		binary.LittleEndian.PutUint32(secTrailer[4:8], s.authContextID)
	}

	secAddr := fmt.Sprintf("%d\x00", s.port)
	return buildDCOMBindAck(callID, rpcPDUTypeBindAck, secAddr, secTrailer, respAuth), nil
}

func (s *dcomTCPSession) handleAlterContext(callID uint32, body []byte, authLen int) ([]byte, error) {
	ctxID, ifaceUUID := s.parseContextBindItems(body, authLen)
	if ifaceUUID != "" {
		s.contexts[ctxID] = ifaceUUID
	}
	return buildDCOMBindAck(callID, rpcPDUTypeAlterContextResp, "", nil, nil), nil
}

func (s *dcomTCPSession) handleAuth3(ctx context.Context, body []byte, authLen int) error {
	if authLen == 0 || len(body) < authLen+8 {
		return errors.New("missing auth3 payload")
	}
	trailerOff := len(body) - authLen - 8
	authToken := body[trailerOff+8:]
	rawToken := authToken
	if !bytes.HasPrefix(authToken, ntlmssp.Signature[:]) {
		if unwrapped, err := ntlmssp.UnwrapSPNEGOToken(authToken); err == nil {
			rawToken = unwrapped
		}
	}

	am, err := ntlmssp.ParseAuthenticateMessage(rawToken)
	if err != nil {
		return err
	}
	domain := ntlmssp.UTF16String(am.DomainName)
	user := ntlmssp.UTF16String(am.UserName)

	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	acct, ok := st.FindUser(user)
	if !ok || !acct.Enabled || len(am.NtChallengeResponse) < 16 {
		s.twin.recordActivity(ctx, "dcom", "AUTH_FAIL", fmt.Sprintf("/dcom/%d", s.port), s.remoteAddr, 401, "user="+user)
		return errors.New("dcom ntlm authentication failed")
	}

	var exportedKey []byte
	verified := false
	for _, domCand := range []string{domain, st.Domain, st.ComputerName, ""} {
		key := ntlmssp.NTOWFv2(acct.Password, user, domCand)
		proof := ntlmssp.ComputeNTProofStr(key, s.challenge[:], am.NtChallengeResponse)
		if subtle.ConstantTimeCompare(proof, am.NtChallengeResponse[:16]) == 1 {
			baseKey := ntlmssp.SessionBaseKey(key, proof)
			exportedKey = baseKey
			if am.Flags&ntlmssp.FlagNegotiateKeyExch != 0 && len(am.EncryptedSessionKey) == 16 {
				if ciph, cErr := rc4.NewCipher(baseKey); cErr == nil {
					dec := make([]byte, 16)
					ciph.XORKeyStream(dec, am.EncryptedSessionKey)
					exportedKey = dec
				}
			}
			verified = true
			break
		}
	}
	if !verified {
		s.twin.recordActivity(ctx, "dcom", "AUTH_FAIL", fmt.Sprintf("/dcom/%d", s.port), s.remoteAddr, 401, "user="+user)
		return errors.New("dcom ntlm proof mismatch")
	}

	s.authenticated = true
	s.user = acct.Username
	s.isAdmin = st.CanAccessAdminRemote(acct.Username)

	if len(exportedKey) > 0 {
		s.clientSignKey = deriveNTLMSSPKey(exportedKey, "session key to client-to-server signing key magic constant")
		s.serverSignKey = deriveNTLMSSPKey(exportedKey, "session key to server-to-client signing key magic constant")
		clientSealKey := deriveNTLMSSPKey(exportedKey, "session key to client-to-server sealing key magic constant")
		serverSealKey := deriveNTLMSSPKey(exportedKey, "session key to server-to-client sealing key magic constant")
		s.clientSealRC4, _ = rc4.NewCipher(clientSealKey)
		s.serverSealRC4, _ = rc4.NewCipher(serverSealKey)
	}

	s.twin.recordActivity(ctx, "dcom", "AUTH", fmt.Sprintf("/dcom/%d", s.port), s.remoteAddr, 200,
		fmt.Sprintf("user=%s level=%d", s.user, s.authLevel))
	return nil
}

func deriveNTLMSSPKey(sessionKey []byte, magic string) []byte {
	h := md5.New()
	_, _ = h.Write(sessionKey)
	_, _ = h.Write([]byte(magic))
	_, _ = h.Write([]byte{0})
	return h.Sum(nil)
}

func (s *dcomTCPSession) parseAndDecryptRequest(flags uint8, body []byte, authLen int) ([]byte, uint16, uint16, [16]byte, bool, error) {
	var objUUID [16]byte
	if len(body) < 8 {
		return nil, 0, 0, objUUID, false, errors.New("short request body")
	}
	ctxID := binary.LittleEndian.Uint16(body[4:6])
	opnum := binary.LittleEndian.Uint16(body[6:8])
	stubStart := 8
	hasObj := flags&0x80 != 0
	if hasObj {
		if len(body) < 24 {
			return nil, 0, 0, objUUID, false, errors.New("short request object uuid")
		}
		copy(objUUID[:], body[8:24])
		stubStart = 24
	}

	stubEnd := len(body)
	var authPadLen int
	var authVerifier []byte
	if authLen > 0 {
		if len(body) < stubStart+8+authLen {
			return nil, 0, 0, objUUID, false, errors.New("short request auth trailer")
		}
		trailerOff := len(body) - authLen - 8
		authPadLen = int(body[trailerOff+2])
		authVerifier = body[trailerOff+8:]
		stubEnd = trailerOff
	}

	rawStub := append([]byte(nil), body[stubStart:stubEnd]...)
	if s.authLevel == rpcAuthLevelPrivacy && s.clientSealRC4 != nil && authLen > 0 {
		s.clientSealRC4.XORKeyStream(rawStub, rawStub)
		// Advance the continuous RC4 keystream across the 8-byte encrypted checksum in the 16-byte verifier
		// so subsequent requests stay synchronized with the client (MS-NLMP §3.4.4.2).
		if len(authVerifier) >= 12 {
			var discard [8]byte
			s.clientSealRC4.XORKeyStream(discard[:], authVerifier[4:12])
		}
	}

	if authPadLen > 0 && authPadLen <= len(rawStub) {
		rawStub = rawStub[:len(rawStub)-authPadLen]
	}
	return rawStub, ctxID, opnum, objUUID, hasObj, nil
}

func (s *dcomTCPSession) writeResponse(callID uint32, ctxID uint16, stub []byte) error {
	// Align stub to 4-byte boundary so auth_pad_len stays 0 on PKT_PRIVACY responses.
	aligned := append([]byte(nil), stub...)
	for len(aligned)%4 != 0 {
		aligned = append(aligned, 0)
	}

	const maxFragPayload = 4000
	if len(aligned) == 0 {
		return s.writeResponseFragment(callID, ctxID, 0, 0x03, nil)
	}

	for off := 0; off < len(aligned); off += maxFragPayload {
		end := off + maxFragPayload
		if end > len(aligned) {
			end = len(aligned)
		}
		var flags uint8
		if off == 0 {
			flags |= 0x01 // FIRST_FRAGMENT
		}
		if end == len(aligned) {
			flags |= 0x02 // LAST_FRAGMENT
		}
		if err := s.writeResponseFragment(callID, ctxID, uint32(len(aligned)-off), flags, aligned[off:end]); err != nil {
			return err
		}
	}
	return nil
}

func (s *dcomTCPSession) writeResponseFragment(callID uint32, ctxID uint16, allocHint uint32, flags uint8, plainStub []byte) error {
	useAuth := s.authenticated && (s.authLevel == rpcAuthLevelPrivacy || s.authLevel == rpcAuthLevelIntegrity || s.authLevel == rpcAuthLevelPkt) && s.serverSignKey != nil
	var authLen uint16
	if useAuth {
		authLen = 16
	}

	fragLen := 24 + len(plainStub)
	if useAuth {
		fragLen += 8 + int(authLen)
	}

	hdr := make([]byte, 24)
	hdr[0] = 5 // rpc_vers
	hdr[1] = 0 // rpc_vers_minor
	hdr[2] = rpcPDUTypeResponse
	hdr[3] = flags
	hdr[4] = 0x10 // little-endian
	binary.LittleEndian.PutUint16(hdr[8:10], uint16(fragLen))
	binary.LittleEndian.PutUint16(hdr[10:12], authLen)
	binary.LittleEndian.PutUint32(hdr[12:16], callID)
	binary.LittleEndian.PutUint32(hdr[16:20], allocHint)
	binary.LittleEndian.PutUint16(hdr[20:22], ctxID)

	if !useAuth {
		pkt := append(hdr, plainStub...)
		_, err := s.conn.Write(pkt)
		return err
	}

	secTrailer := make([]byte, 8)
	secTrailer[0] = s.authType
	secTrailer[1] = s.authLevel
	secTrailer[2] = 0 // auth_pad_len
	secTrailer[3] = 0
	binary.LittleEndian.PutUint32(secTrailer[4:8], s.authContextID)

	// Compute HMAC-MD5 signature over plaintext header + stub + sec_trailer (MS-NLMP §3.4.4.2).
	var seqBuf [4]byte
	binary.LittleEndian.PutUint32(seqBuf[:], s.serverSeq)
	mac := hmac.New(md5.New, s.serverSignKey)
	_, _ = mac.Write(seqBuf[:])
	_, _ = mac.Write(hdr)
	_, _ = mac.Write(plainStub)
	_, _ = mac.Write(secTrailer)
	sig := mac.Sum(nil)[:8]

	payload := append([]byte(nil), plainStub...)
	if s.authLevel == rpcAuthLevelPrivacy && s.serverSealRC4 != nil {
		s.serverSealRC4.XORKeyStream(payload, payload)
	}

	encSig := make([]byte, 8)
	if s.serverSealRC4 != nil {
		s.serverSealRC4.XORKeyStream(encSig, sig)
	} else {
		copy(encSig, sig)
	}

	verifier := make([]byte, 16)
	binary.LittleEndian.PutUint32(verifier[0:4], 1) // Version = 1
	copy(verifier[4:12], encSig)
	binary.LittleEndian.PutUint32(verifier[12:16], s.serverSeq)
	s.serverSeq++

	out := make([]byte, 0, fragLen)
	out = append(out, hdr...)
	out = append(out, payload...)
	out = append(out, secTrailer...)
	out = append(out, verifier...)
	_, err := s.conn.Write(out)
	return err
}

func (s *dcomTCPSession) writeFault(callID, status uint32) error {
	_, err := s.conn.Write(buildRPCFault(callID, status))
	return err
}

func buildDCOMBindAck(callID uint32, pduType uint8, secAddr string, secTrailer, authBlob []byte) []byte {
	secLen := len(secAddr)
	secPad := (4 - ((2 + secLen) % 4)) % 4

	// Body: max_xmit(2) + max_recv(2) + assoc_group(4) + sec_addr_len(2) + sec_addr + pad + num_results(4) + 1 result(24)
	bodyLen := 8 + (2 + secLen + secPad) + 4 + 24
	total := 16 + bodyLen + len(secTrailer) + len(authBlob)

	b := make([]byte, total)
	b[0] = 5
	b[1] = 0
	b[2] = pduType
	b[3] = 0x03 // FIRST | LAST
	b[4] = 0x10 // little-endian
	binary.LittleEndian.PutUint16(b[8:10], uint16(total))
	binary.LittleEndian.PutUint16(b[10:12], uint16(len(authBlob)))
	binary.LittleEndian.PutUint32(b[12:16], callID)

	binary.LittleEndian.PutUint16(b[16:18], 4280)
	binary.LittleEndian.PutUint16(b[18:20], 4280)
	binary.LittleEndian.PutUint32(b[20:24], 0x0000A1B2)

	off := 24
	binary.LittleEndian.PutUint16(b[off:off+2], uint16(secLen))
	off += 2
	copy(b[off:], secAddr)
	off += secLen + secPad

	binary.LittleEndian.PutUint32(b[off:off+4], 1) // num_results = 1
	off += 4
	binary.LittleEndian.PutUint16(b[off:off+2], 0) // acceptance
	binary.LittleEndian.PutUint16(b[off+2:off+4], 0)
	off += 4
	ndr32UUID := [16]byte{0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60}
	copy(b[off:off+16], ndr32UUID[:])
	off += 16
	binary.LittleEndian.PutUint32(b[off:off+4], 2)
	off += 4

	if len(secTrailer) > 0 {
		copy(b[off:], secTrailer)
		off += len(secTrailer)
		copy(b[off:], authBlob)
	}
	return b
}

// --- DCOM Dispatcher (ISystemActivator, IRemUnknown, IWbem*) ---

func (s *dcomTCPSession) dispatchDCOM(ctx context.Context, ctxID, opnum uint16, objUUID [16]byte, hasObj bool, stub []byte) ([]byte, uint32) {
	iface := strings.ToLower(s.contexts[ctxID])
	_ = hasObj

	switch iface {
	case iidEpmapper:
		if opnum == 2 { // ept_lookup
			s.twin.mu.Lock()
			st := s.twin.loadStateLocked(ctx)
			s.twin.mu.Unlock()
			s.twin.recordActivity(ctx, "dcom", "ept_lookup", fmt.Sprintf("/dcom/%d", s.port), s.remoteAddr, 200, "epmap")
			return buildEptLookupStub(s.twin.ip.String(), st, stub), 0
		}
		return nil, 0x1C010002

	case iidISystemActivator:
		if opnum == 4 { // RemoteCreateInstance
			return s.handleRemoteCreateInstance(ctx, stub), 0
		}
		return nil, 0x1C010002

	case iidIRemUnknown, iidIRemUnknown2:
		switch opnum {
		case 3: // RemQueryInterface
			return s.handleRemQueryInterface(ctx, stub), 0
		case 5: // RemRelease
			return s.handleRemRelease(stub), 0
		default:
			return nil, 0x1C010002
		}

	case iidIWbemLoginClientID:
		// SetClientInfo (opnum 3) -> ORPCTHAT + S_OK
		return encodeORPCTHATStatus(0), 0

	case iidIWbemLevel1Login:
		if opnum == 6 { // NTLMLogin
			return s.handleWbemNTLMLogin(ctx, stub), 0
		}
		return nil, 0x1C010002

	case iidIWbemServices:
		switch opnum {
		case 6: // GetObject
			return s.handleWbemGetObject(ctx, objUUID, stub), 0
		case 20: // ExecQuery
			return s.handleWbemExecQuery(ctx, objUUID, stub), 0
		case 24: // ExecMethod
			return s.handleWbemExecMethod(ctx, objUUID, stub), 0
		default:
			return nil, 0x1C010002
		}

	case iidIWbemFetchSmartEnum:
		if opnum == 3 { // GetSmartEnum
			return s.handleWbemGetSmartEnum(objUUID), 0
		}
		return nil, 0x1C010002

	case iidIWbemWCOSmartEnum:
		if opnum == 3 { // Next
			return s.handleWbemSmartEnumNext(objUUID, stub), 0
		}
		return nil, 0x1C010002

	default:
		return nil, 0x1C010003 // nca_s_unk_if
	}
}

// handleRemoteCreateInstance handles ISystemActivator::RemoteCreateInstance (opnum 4 on :135),
// minting IWbemLevel1Login + IRemUnknown IPIDs and advertising <twin_ip>[49152] in DUALSTRINGARRAY.
func (s *dcomTCPSession) handleRemoteCreateInstance(ctx context.Context, _ []byte) []byte {
	remUnknownIPID := s.mgr.newObject(&dcomObject{kind: dcomObjRemUnknown})
	level1IPID := s.mgr.newObject(&dcomObject{kind: dcomObjLevel1Login})

	s.twin.recordActivity(ctx, "dcom", "RemoteCreateInstance", "/dcom/135", s.remoteAddr, 200,
		fmt.Sprintf("user=%s target=%s[%d]", s.user, s.twin.ip.String(), dcomDynamicWMIPort))

	dsa := encodeDualStringArray(fmt.Sprintf("%s[%d]", s.twin.ip.String(), dcomDynamicWMIPort))

	// Section 0: CActivationPropertiesOut (PropsOutInfo) containing IWbemLevel1Login OBJREF_STANDARD
	level1ObjRef := encodeOBJREFStandard(parseGUID(iidIWbemLevel1Login), s.mgr.oxid, 1, level1IPID, dsa)
	level1MIP := encodeMInterfacePointer(level1ObjRef)

	var propsBody bytes.Buffer
	writeLE32(&propsBody, 1)          // Interfaces = 1
	writeLE32(&propsBody, 0x00020000) // ptr1 (piids)
	writeLE32(&propsBody, 0x00020004) // ptr2 (phresults)
	writeLE32(&propsBody, 0x00020008) // ptr3 (ppIntfData)
	// piids conformant array
	writeLE32(&propsBody, 1)
	propsBody.Write(parseGUID(iidIWbemLevel1Login))
	// phresults conformant array
	writeLE32(&propsBody, 1)
	writeLE32(&propsBody, 0) // S_OK
	// ppIntfData conformant array
	writeLE32(&propsBody, 1)
	writeLE32(&propsBody, 0x0002000C) // non-NULL MInterfacePointer ptr
	propsBody.Write(level1MIP)
	propsSection := encodeMesType(align8Bytes(propsBody.Bytes()))

	// Section 1: ScmReplyInfo containing RemoteReplyScmInfo (OXID, DualStringArray, IPID_IRemUnknown)
	var scmBody bytes.Buffer
	writeLE32(&scmBody, 0)          // pResolverInfo = NULL
	writeLE32(&scmBody, 0x00020000) // pRemoteInfo != NULL
	writeLE64(&scmBody, s.mgr.oxid) // oxid
	writeLE32(&scmBody, 0x00020004) // ptrDualStringArray != NULL
	scmBody.Write(remUnknownIPID[:])
	writeLE32(&scmBody, uint32(rpcAuthLevelPrivacy)) // authnHint = 6
	writeLE16(&scmBody, 5)                           // COM major version
	writeLE16(&scmBody, 7)                           // COM minor version
	writeLE32(&scmBody, uint32(len(dsa)/2))          // conformant count before DUALSTRINGARRAY
	scmBody.Write(dsa)
	scmSection := encodeMesType(align8Bytes(scmBody.Bytes()))

	// CustomHeader referencing CLSID_ActivationPropertiesOut & IID_IScmReplyInfo
	customHdr := encodeCustomHeader(
		[][]byte{parseGUID(clsidActivationPropertiesOut), parseGUID(iidIScmReplyInfo)},
		[]uint32{uint32(len(propsSection)), uint32(len(scmSection))},
	)

	var apo bytes.Buffer
	totalPayloadLen := uint32(len(customHdr) + len(propsSection) + len(scmSection))
	writeLE32(&apo, totalPayloadLen)
	writeLE32(&apo, 0) // dwUnknown1 = 0
	apo.Write(customHdr)
	apo.Write(propsSection)
	apo.Write(scmSection)

	outerObjRef := encodeOBJREFCustom(parseGUID(iidIActivationPropertiesOut), parseGUID(clsidActivationPropertiesOut), apo.Bytes())
	outerMIP := encodeMInterfacePointer(outerObjRef)

	var out bytes.Buffer
	writeORPCTHAT(&out)
	writeLE32(&out, 0x00020000) // ppActProperties != NULL
	out.Write(outerMIP)
	writeLE32(&out, 0) // HRESULT S_OK
	return out.Bytes()
}

// handleRemQueryInterface handles IRemUnknown::RemQueryInterface (opnum 3 on :49152).
func (s *dcomTCPSession) handleRemQueryInterface(ctx context.Context, stub []byte) []byte {
	// Skip ORPCTHIS (32 bytes: COMVERSION(4) + flags(4) + reserved(4) + cid(16) + pExt(4))
	if len(stub) < 32+16+12 {
		return encodeORPCTHATStatus(0x80070057) // E_INVALIDARG
	}
	var targetIPID [16]byte
	copy(targetIPID[:], stub[32:48])
	// cRefs(4) at 48..52, cIids(4) at 52..56, maxCount(4) at 56..60
	cIids := int(binary.LittleEndian.Uint32(stub[52:56]))
	off := 60
	if cIids <= 0 || cIids > 16 || off+cIids*16 > len(stub) {
		return encodeORPCTHATStatus(0x80070057)
	}

	var out bytes.Buffer
	writeORPCTHAT(&out)
	writeLE32(&out, 0x00020000) // ppQIResults != NULL
	writeLE32(&out, uint32(cIids))

	for i := 0; i < cIids; i++ {
		reqIID := formatGUID(stub[off : off+16])
		off += 16

		var newIPID [16]byte
		switch strings.ToLower(reqIID) {
		case iidIWbemFetchSmartEnum:
			newIPID = s.mgr.newObject(&dcomObject{
				kind:    dcomObjFetchSmartEnum,
				queryID: targetIPID,
			})
		case iidIWbemLoginClientID:
			newIPID = s.mgr.newObject(&dcomObject{kind: dcomObjLoginClientID})
		default:
			newIPID = targetIPID
		}

		s.twin.recordActivity(ctx, "dcom", "RemQueryInterface", fmt.Sprintf("/dcom/%d", s.port), s.remoteAddr, 200, "iid="+reqIID)

		writeLE32(&out, 0) // hResult = S_OK
		writeLE32(&out, 0) // reserved/padding
		writeSTDOBJREF(&out, s.mgr.oxid, uint64(i+2), newIPID)
	}
	writeLE32(&out, 0) // status = S_OK
	return out.Bytes()
}

// handleRemRelease handles IRemUnknown::RemRelease (opnum 5 on :49152).
func (s *dcomTCPSession) handleRemRelease(stub []byte) []byte {
	// Skip ORPCTHIS(32) + cInterfaceRefs(2) + pad(2) + maxCount(4) = 40 bytes
	if len(stub) >= 40 {
		count := int(binary.LittleEndian.Uint16(stub[32:34]))
		off := 40
		for i := 0; i < count && off+24 <= len(stub); i++ {
			var ipid [16]byte
			copy(ipid[:], stub[off:off+16])
			s.mgr.release(ipid)
			off += 24
		}
	}
	return encodeORPCTHATStatus(0)
}

// --- DCOM Marshaling Helpers ---

func writeORPCTHAT(b *bytes.Buffer) {
	writeLE32(b, 0) // flags
	writeLE32(b, 0) // pExtension = NULL
}

func encodeORPCTHATStatus(status uint32) []byte {
	var b bytes.Buffer
	writeORPCTHAT(&b)
	writeLE32(&b, status)
	return b.Bytes()
}

func encodeMesType(data []byte) []byte {
	var b bytes.Buffer
	writeLE32(&b, 0x00081001)
	writeLE32(&b, 0xCCCCCCCC)
	writeLE32(&b, uint32(len(data)))
	writeLE32(&b, 0)
	b.Write(data)
	return b.Bytes()
}

func align8Bytes(p []byte) []byte {
	out := append([]byte(nil), p...)
	for len(out)%8 != 0 {
		out = append(out, 0)
	}
	return out
}

func encodeCustomHeader(iids [][]byte, sizes []uint32) []byte {
	var body bytes.Buffer
	var miids bytes.Buffer
	writeLE32(&miids, uint32(len(iids)))
	for _, g := range iids {
		miids.Write(g)
	}
	var msizes bytes.Buffer
	writeLE32(&msizes, uint32(len(sizes)))
	var totalData uint32
	for _, sz := range sizes {
		writeLE32(&msizes, sz)
		totalData += sz
	}

	var rest bytes.Buffer
	writeLE32(&rest, 0)                   // unknowns
	writeLE32(&rest, 2)                   // udword1
	writeLE32(&rest, uint32(len(iids)))   // sections
	rest.Write(make([]byte, 16))          // zero GUID
	writeLE32(&rest, 0x00020000)          // ptr iids
	writeLE32(&rest, 0x00020004)          // ptr sizes
	writeLE32(&rest, 0)                   // ptr extensions = NULL
	rest.Write(miids.Bytes())
	rest.Write(msizes.Bytes())

	// chsize = 16 (MesHeader) + 8 (tssize+chsize) + len(rest), aligned to 8
	chBody := make([]byte, 8+rest.Len())
	chBodyLen := len(chBody)
	for chBodyLen%8 != 0 {
		chBodyLen++
	}
	chSize := uint32(16 + chBodyLen)
	tsSize := chSize + totalData

	writeLE32(&body, tsSize)
	writeLE32(&body, chSize)
	body.Write(rest.Bytes())
	return encodeMesType(align8Bytes(body.Bytes()))
}

func encodeDualStringArray(tcpBinding string) []byte {
	var strb bytes.Buffer
	writeLE16(&strb, 7) // TowerId = NCACN_IP_TCP (7)
	strb.Write(encodeUTF16LENull(tcpBinding))
	writeLE16(&strb, 0) // end of string bindings

	var secb bytes.Buffer
	writeLE16(&secb, uint16(rpcAuthSvcNTLMSSP)) // wAuthnSvc = 10
	writeLE16(&secb, 0xFFFF)                    // wAuthzSvc = default
	writeLE16(&secb, 0)                         // aPrincName = ""
	writeLE16(&secb, 0)                         // end of security bindings

	var out bytes.Buffer
	writeLE16(&out, uint16((strb.Len()+secb.Len())/2))
	writeLE16(&out, uint16(strb.Len()/2))
	out.Write(strb.Bytes())
	out.Write(secb.Bytes())
	return out.Bytes()
}

func writeSTDOBJREF(b *bytes.Buffer, oxid, oid uint64, ipid [16]byte) {
	writeLE32(b, 0) // flags
	writeLE32(b, 5) // cPublicRefs
	writeLE64(b, oxid)
	writeLE64(b, oid)
	b.Write(ipid[:])
}

func encodeOBJREFStandard(iid []byte, oxid, oid uint64, ipid [16]byte, dsa []byte) []byte {
	var b bytes.Buffer
	writeLE32(&b, 0x574f454d) // 'MEOW'
	writeLE32(&b, 1)          // OBJREF_STANDARD
	b.Write(iid)
	writeSTDOBJREF(&b, oxid, oid, ipid)
	b.Write(dsa)
	return b.Bytes()
}

func encodeOBJREFCustom(iid, clsid, data []byte) []byte {
	var b bytes.Buffer
	writeLE32(&b, 0x574f454d) // 'MEOW'
	writeLE32(&b, 4)          // OBJREF_CUSTOM
	b.Write(iid)
	b.Write(clsid)
	writeLE32(&b, 0)                 // cbExtension = 0
	writeLE32(&b, uint32(len(data))) // size
	b.Write(data)
	return b.Bytes()
}

func encodeMInterfacePointer(objref []byte) []byte {
	var b bytes.Buffer
	writeLE32(&b, uint32(len(objref)))
	writeLE32(&b, uint32(len(objref)))
	b.Write(objref)
	return b.Bytes()
}

// --- GUID & Little-Endian Helpers ---

func parseGUID(s string) []byte {
	clean := strings.ReplaceAll(strings.Trim(strings.TrimSpace(s), "{}"), "-", "")
	if len(clean) != 32 {
		return make([]byte, 16)
	}
	var raw [16]byte
	for i := 0; i < 16; i++ {
		raw[i] = (hexNibble(clean[i*2]) << 4) | hexNibble(clean[i*2+1])
	}
	// Microsoft mixed-endian GUID wire order: Data1(LE32), Data2(LE16), Data3(LE16), Data4(BE8)
	out := make([]byte, 16)
	out[0], out[1], out[2], out[3] = raw[3], raw[2], raw[1], raw[0]
	out[4], out[5] = raw[5], raw[4]
	out[6], out[7] = raw[7], raw[6]
	copy(out[8:16], raw[8:16])
	return out
}

func formatGUID(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	d1 := binary.LittleEndian.Uint32(b[0:4])
	d2 := binary.LittleEndian.Uint16(b[4:6])
	d3 := binary.LittleEndian.Uint16(b[6:8])
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

func hexNibble(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	default:
		return 0
	}
}

func writeLE16(b *bytes.Buffer, v uint16) {
	var tmp [2]byte
	binary.LittleEndian.PutUint16(tmp[:], v)
	b.Write(tmp[:])
}

func writeLE32(b *bytes.Buffer, v uint32) {
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], v)
	b.Write(tmp[:])
}

func writeLE64(b *bytes.Buffer, v uint64) {
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], v)
	b.Write(tmp[:])
}

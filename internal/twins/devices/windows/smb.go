package windows

import (
	"context"
	"crypto/rand"
	"crypto/rc4"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/sonroyaalmerol/go-smb-server/smb/auth"
	"github.com/sonroyaalmerol/go-smb-server/smb/ntlmssp"
	"github.com/sonroyaalmerol/go-smb-server/smb/signing"
	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

// HandleSMB serves SMB2/SMB3 connections on TCP :445 for this Windows twin,
// supporting SMBv1-to-SMB2 multi-protocol negotiate upgrade, NTLMSSP/NTLMv2 with Windows OS TargetInfo,
// configurable signing posture, disk shares (C$, ADMIN$, custom), and IPC$ DCE/RPC named pipes.
func (t *Twin) HandleSMB(ctx context.Context, rawConn net.Conn) error {
	defer rawConn.Close()
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()
	if !st.SMB.Enabled {
		return nil
	}

	var guid [16]byte
	_, _ = rand.Read(guid[:])

	var remoteAddr string
	if addr := rawConn.RemoteAddr(); addr != nil {
		remoteAddr = addr.String()
	}

	sc := &smbConn{
		twin:          t,
		fc:            transport.NewFramedConn(rawConn),
		remoteAddr:    remoteAddr,
		guid:          guid,
		sessions:      make(map[uint64]*smbSession),
		creditBalance: 1,
	}

	for {
		if ctx.Err() != nil {
			return nil
		}
		_ = sc.fc.Underlying().SetReadDeadline(time.Now().Add(30 * time.Second))
		msg, err := sc.fc.ReadMessage()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return nil
		}
		_ = sc.fc.Underlying().SetReadDeadline(time.Time{})

		// Handle SMBv1 Negotiate (0xFF 'S' 'M' 'B') -> upgrade to SMB2 wildcard (0x02FF) or handle SMBv1-only probe.
		if len(msg) >= 32 && msg[0] == 0xFF && msg[1] == 'S' && msg[2] == 'M' && msg[3] == 'B' {
			resp, closeConn := sc.handleSMBv1Negotiate(ctx, msg)
			if len(resp) > 0 {
				if err := sc.fc.WriteMessage(resp); err != nil {
					return nil
				}
			}
			if closeConn {
				return nil
			}
			continue
		}

		sc.out = sc.out[:0]
		sc.handleSMB2Compound(ctx, msg)
		if len(sc.out) > 0 {
			if err := sc.fc.WriteMessage(sc.out); err != nil {
				return nil
			}
		}
	}
}

type smbConn struct {
	twin          *Twin
	fc            *transport.FramedConn
	remoteAddr    string
	guid          [16]byte
	dialect       uint16
	sessions      map[uint64]*smbSession
	nextSessID    uint64
	creditBalance uint32
	out           []byte
}

type smbSession struct {
	auth          *winNTLMAuth
	username      string
	domain        string
	isGuest       bool
	isAdmin       bool
	authenticated bool
	signer        *signing.Signer
	requireSign   bool
	trees         map[uint32]*smbTree
	nextTreeID    uint32
}

type smbTree struct {
	shareName string
	shareType uint8  // wire.ShareTypeDisk or wire.ShareTypePipe
	rootPath  string // Windows path for disk shares (e.g., "C:\", "C:\Windows")
	readOnly  bool
	opens     map[[16]byte]*smbOpen
	nextID    uint64
}

type smbOpen struct {
	fileID        [16]byte
	isPipe        bool
	pipe          *rpcPipeSession
	winPath       string
	deletePending bool
	enumStarted   bool
	enumIdx       int
	enumCache     []*VFSNode
}

// spnegoNegTokenInitNTLM is a DER-encoded GSS-API/SPNEGO NegTokenInit advertising NTLMSSP (1.3.6.1.4.1.311.2.2.10).
// Windows mrxsmb20.sys expects this security blob in SMB2 NEGOTIATE responses so SSPI InitializeSecurityContext selects NTLMSSP cleanly.
var spnegoNegTokenInitNTLM = []byte{
	0x60, 0x1c,
	0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02, // SPNEGO OID 1.3.6.1.5.5.2
	0xa0, 0x12,
	0x30, 0x10,
	0xa0, 0x0e,
	0x30, 0x0c,
	0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a, // NTLMSSP OID 1.3.6.1.4.1.311.2.2.10
}

// spnegoAcceptCompleted is a DER-encoded SPNEGO NegTokenResp with negState=accept-completed (0) and no supportedMech.
var spnegoAcceptCompleted = []byte{0xa1, 0x07, 0x30, 0x05, 0xa0, 0x03, 0x0a, 0x01, 0x00}

func (c *smbConn) handleSMBv1Negotiate(ctx context.Context, msg []byte) ([]byte, bool) {
	// SMB_COM_NEGOTIATE = 0x72.
	if msg[4] != 0x72 {
		return nil, true
	}
	c.twin.mu.Lock()
	st := c.twin.loadStateLocked(ctx)
	c.twin.mu.Unlock()

	// If client offers any "SMB 2." dialect, upgrade to SMB2 wildcard 0x02FF.
	if strings.Contains(string(msg), "SMB 2.") {
		secMode := wire.SigningEnabled
		if st.SMB.SigningRequired {
			secMode |= wire.SigningRequired
		}
		var hdr wire.Header
		hdr.Command = wire.CmdNegotiate
		hdr.Credit = 1
		hdr.Flags = wire.FlagServerToRedir
		hdr.Status = wire.StatusSuccess

		out := make([]byte, wire.HeaderSize)
		hdr.EncodeAt(out)
		nowFT := wire.TimeToFiletime(time.Now().UTC())
		resp := wire.NegotiateResponse{
			SecurityMode:    secMode,
			DialectRevision: wire.DialectWildcard,
			ServerGuid:      c.guid,
			Capabilities:    wire.CapLargeMTU,
			MaxTransactSize: 65536,
			MaxReadSize:     1 << 20,
			MaxWriteSize:    1 << 20,
			SystemTime:      nowFT,
			ServerStartTime: wire.TimeToFiletime(c.twin.startedAt),
			SecurityBuffer:  spnegoNegTokenInitNTLM,
		}
		return resp.Append(out), false
	}

	// SMBv1-only Negotiate probe (e.g. Nessus smb_nativelanman / smb_versions_enabled):
	// When SMBv1 is disabled, close the connection immediately (matching real Windows) so scanners do not hang.
	if !st.SMB.SMBv1Enabled {
		return nil, true
	}

	// When SMBv1 is explicitly enabled in a scenario, reply with a valid SMBv1 NT LM 0.12 Negotiate response.
	dialectIdx := findSMBv1DialectIndex(msg, "NT LM 0.12")
	if dialectIdx < 0 {
		return nil, true
	}
	return buildSMBv1NegotiateResponse(msg, uint16(dialectIdx), c.guid, st.SMB.SigningRequired), false
}

func findSMBv1DialectIndex(msg []byte, target string) int {
	// SMBv1 Negotiate request: 32-byte header + WordCount(1) + ByteCount(2) + dialects (0x02 + ASCIIZ).
	if len(msg) < 35 {
		return -1
	}
	off := 35
	idx := 0
	for off < len(msg) {
		if msg[off] != 0x02 {
			break
		}
		off++
		end := off
		for end < len(msg) && msg[end] != 0 {
			end++
		}
		if string(msg[off:end]) == target {
			return idx
		}
		off = end + 1
		idx++
	}
	return -1
}

func buildSMBv1NegotiateResponse(req []byte, dialectIdx uint16, guid [16]byte, signingRequired bool) []byte {
	// 32-byte SMBv1 header + 1-byte WordCount(17) + 34 bytes Words + 2-byte ByteCount + 16-byte GUID + SPNEGO blob.
	dataLen := 16 + len(spnegoNegTokenInitNTLM)
	out := make([]byte, 32+1+34+2+dataLen)
	out[0] = 0xFF
	out[1] = 'S'
	out[2] = 'M'
	out[3] = 'B'
	out[4] = 0x72 // SMB_COM_NEGOTIATE
	out[9] = 0x98 // Reply | Caseless | Canonical
	// Flags2: Unicode | NT Status | Extended Security | Security Signatures
	flags2 := uint16(0xC805)
	binary.LittleEndian.PutUint16(out[10:12], flags2)
	if len(req) >= 32 {
		copy(out[24:32], req[24:32]) // Echo TID, PID, UID, MID
	}

	out[32] = 17 // WordCount = 17 (NT LM 0.12)
	w := out[33 : 33+34]
	binary.LittleEndian.PutUint16(w[0:2], dialectIdx)
	secMode := byte(0x07) // User-level | Encrypt passwords | Signatures enabled
	if signingRequired {
		secMode |= 0x08 // Signatures required
	}
	w[2] = secMode
	binary.LittleEndian.PutUint16(w[3:5], 50)        // MaxMpxCount
	binary.LittleEndian.PutUint16(w[5:7], 1)         // MaxNumberVcs
	binary.LittleEndian.PutUint32(w[7:11], 16644)    // MaxBufferSize
	binary.LittleEndian.PutUint32(w[11:15], 65536)   // MaxRawSize
	binary.LittleEndian.PutUint32(w[15:19], 0)       // SessionKey
	binary.LittleEndian.PutUint32(w[19:23], 0x8000E3FC) // Capabilities (Unicode, NT SMBs, Status32, Extended Security)
	binary.LittleEndian.PutUint64(w[23:31], wire.TimeToFiletime(time.Now().UTC()))
	binary.LittleEndian.PutUint16(w[31:33], 0) // ServerTimeZone (UTC)
	w[33] = 0                                  // ChallengeLength (0 with Extended Security)

	binary.LittleEndian.PutUint16(out[67:69], uint16(dataLen))
	copy(out[69:85], guid[:])
	copy(out[85:], spnegoNegTokenInitNTLM)
	return out
}

func (c *smbConn) handleSMB2Compound(ctx context.Context, msg []byte) {
	off := 0
	first := true
	chainFailed := false
	lastStatus := uint32(wire.StatusSuccess)
	var lastSessionID uint64
	var lastTreeID uint32
	var lastFileID [16]byte

	type compoundResp struct {
		buf  []byte
		hdr  wire.Header
		sess *smbSession
	}
	var resps []compoundResp

	for off+wire.HeaderSize <= len(msg) {
		sub := msg[off:]
		var hdr wire.Header
		if err := hdr.Parse(sub); err != nil {
			return
		}
		nextCmd := int(hdr.NextCommand)
		if nextCmd > 0 && off+nextCmd <= len(msg) {
			sub = msg[off : off+nextCmd]
		}

		related := hdr.Flags&wire.FlagRelatedOps != 0 && !first
		if related {
			hdr.SessionId = lastSessionID
			hdr.TreeId = lastTreeID
			if fo := smbFileIDOffset(hdr.Command); fo >= 0 && fo+16 <= len(sub) {
				copy(sub[fo:fo+16], lastFileID[:])
			}
		}

		// Build each sub-response starting at offset 0 so all wire.*Append helpers emit
		// offsets relative to this command's own 64-byte SMB2 header (required by MS-SMB2).
		c.out = make([]byte, wire.HeaderSize)
		var status uint32
		if chainFailed && related {
			status = c.errBody(lastStatus)
		} else {
			status = c.dispatch(ctx, sub, &hdr, &lastFileID)
		}
		lastStatus = status
		lastSessionID = hdr.SessionId
		lastTreeID = hdr.TreeId
		if status != wire.StatusSuccess && status != wire.StatusMoreProcessingRequired {
			chainFailed = true
		}

		hdr.Credit = 64
		hdr.Flags |= wire.FlagServerToRedir
		if related {
			hdr.Flags |= wire.FlagRelatedOps
		} else {
			hdr.Flags &^= wire.FlagRelatedOps
		}
		hdr.Flags &^= wire.FlagAsyncCommand
		hdr.NextCommand = 0
		hdr.Status = status

		var sess *smbSession
		if hdr.Command != wire.CmdNegotiate && hdr.Command != wire.CmdSessionSetup {
			sess = c.sessions[hdr.SessionId]
		}
		resps = append(resps, compoundResp{buf: c.out, hdr: hdr, sess: sess})

		first = false
		if nextCmd == 0 {
			break
		}
		off += nextCmd
	}

	var assembled []byte
	for i := range resps {
		r := &resps[i]
		if i+1 < len(resps) {
			for len(r.buf)%8 != 0 {
				r.buf = append(r.buf, 0)
			}
			r.hdr.NextCommand = uint32(len(r.buf))
		}
		r.hdr.EncodeAt(r.buf)
		if r.sess != nil && r.sess.signer != nil {
			r.hdr.Flags |= wire.FlagSigned
			binary.LittleEndian.PutUint32(r.buf[16:20], r.hdr.Flags)
			_ = r.sess.signer.Sign(r.buf)
		}
		assembled = append(assembled, r.buf...)
	}
	c.out = assembled
}

func (c *smbConn) dispatch(ctx context.Context, msg []byte, hdr *wire.Header, lastFileID *[16]byte) uint32 {
	var sess *smbSession
	var tr *smbTree
	if hdr.Command != wire.CmdNegotiate {
		sess = c.sessions[hdr.SessionId]
		if hdr.Command != wire.CmdSessionSetup {
			if sess == nil || !sess.authenticated {
				return c.errBody(wire.StatusUserSessionDeleted)
			}
			if hdr.Command != wire.CmdTreeConnect && hdr.Command != wire.CmdLogoff && hdr.Command != wire.CmdEcho {
				tr = sess.trees[hdr.TreeId]
				if tr == nil {
					return c.errBody(wire.StatusNetworkNameDeleted)
				}
			}
		}
	}

	switch hdr.Command {
	case wire.CmdNegotiate:
		return c.handleNegotiate(ctx, msg)
	case wire.CmdSessionSetup:
		return c.handleSessionSetup(ctx, msg, hdr)
	case wire.CmdLogoff:
		delete(c.sessions, hdr.SessionId)
		var r wire.LogoffResponse
		c.out = r.Append(c.out)
		return wire.StatusSuccess
	case wire.CmdTreeConnect:
		return c.handleTreeConnect(ctx, msg, hdr, sess)
	case wire.CmdTreeDisconnect:
		delete(sess.trees, hdr.TreeId)
		var r wire.TreeDisconnectResponse
		c.out = r.Append(c.out)
		return wire.StatusSuccess
	case wire.CmdCreate:
		return c.handleCreate(ctx, msg, hdr, sess, tr, lastFileID)
	case wire.CmdClose:
		return c.handleClose(ctx, msg, tr)
	case wire.CmdRead:
		return c.handleRead(ctx, msg, tr)
	case wire.CmdWrite:
		return c.handleWrite(ctx, msg, tr)
	case wire.CmdQueryDirectory:
		return c.handleQueryDirectory(ctx, msg, tr)
	case wire.CmdQueryInfo:
		return c.handleQueryInfo(ctx, msg, tr)
	case wire.CmdSetInfo:
		return c.handleSetInfo(ctx, msg, tr)
	case wire.CmdFlush:
		c.out = wire.FlushResponseAppend(c.out)
		return wire.StatusSuccess
	case wire.CmdIoctl:
		return c.handleIoctl(ctx, msg, tr)
	case wire.CmdEcho:
		c.out = append(c.out, 0x04, 0x00, 0x00, 0x00)
		return wire.StatusSuccess
	default:
		return c.errBody(wire.StatusNotImplemented)
	}
}

func (c *smbConn) errBody(status uint32) uint32 {
	var e wire.ErrorResponse
	c.out = e.Append(c.out)
	return status
}

func (c *smbConn) handleNegotiate(ctx context.Context, msg []byte) uint32 {
	var req wire.NegotiateRequest
	if err := req.Parse(msg[wire.HeaderSize:]); err != nil {
		return c.errBody(wire.StatusInvalidParameter)
	}
	// Negotiate up to SMB 3.0.2 (universally supported by Windows, smbclient, impacket, go-smb2).
	var best uint16
	for _, d := range req.Dialects {
		if d == wire.DialectSMB202 || d == wire.DialectSMB21 || d == wire.DialectSMB30 || d == wire.DialectSMB302 {
			if d > best {
				best = d
			}
		}
	}
	if best == 0 {
		return c.errBody(wire.StatusNotSupported)
	}
	c.dialect = best

	c.twin.mu.Lock()
	st := c.twin.loadStateLocked(ctx)
	c.twin.mu.Unlock()

	secMode := wire.SigningEnabled
	if st.SMB.SigningRequired {
		secMode |= wire.SigningRequired
	}
	nowFT := wire.TimeToFiletime(time.Now().UTC())
	resp := wire.NegotiateResponse{
		SecurityMode:    secMode,
		DialectRevision: best,
		ServerGuid:      c.guid,
		Capabilities:    wire.CapLargeMTU,
		MaxTransactSize: 65536,
		MaxReadSize:     1 << 20,
		MaxWriteSize:    1 << 20,
		SystemTime:      nowFT,
		ServerStartTime: wire.TimeToFiletime(c.twin.startedAt),
		SecurityBuffer:  spnegoNegTokenInitNTLM,
	}
	c.out = resp.Append(c.out)
	return wire.StatusSuccess
}

func (c *smbConn) handleSessionSetup(ctx context.Context, msg []byte, hdr *wire.Header) uint32 {
	var req wire.SessionSetupRequest
	if err := req.Parse(msg); err != nil {
		return c.errBody(wire.StatusInvalidParameter)
	}
	c.twin.mu.Lock()
	st := c.twin.loadStateLocked(ctx)
	c.twin.mu.Unlock()

	sess := c.sessions[hdr.SessionId]
	if sess == nil {
		c.nextSessID++
		sessID := c.nextSessID
		sess = &smbSession{
			auth:        &winNTLMAuth{twin: c.twin},
			trees:       make(map[uint32]*smbTree),
			nextTreeID:  1,
			requireSign: st.SMB.SigningRequired,
		}
		c.sessions[sessID] = sess
		hdr.SessionId = sessID
	}

	res, isGuest, err := sess.auth.Accept(ctx, req.SecurityBuffer)
	if err != nil {
		c.twin.appendEphemeralEvent("Security", 4625, "Microsoft-Windows-Security-Auditing",
			fmt.Sprintf("SMB logon failure from %s (user=%s)", c.remoteAddr, sess.auth.user))
		c.twin.recordActivity(ctx, "smb", "AUTH_FAIL", "/smb/session", c.remoteAddr, 401, "user="+sess.auth.user)
		return c.errBody(wire.StatusLogonFailure)
	}

	ssr := wire.SessionSetupResponse{SecurityBuffer: res.OutputToken}
	if res.Identity != nil {
		sess.authenticated = true
		sess.username = res.Identity.Username
		sess.domain = res.Identity.Domain
		sess.isGuest = isGuest
		sess.isAdmin = !isGuest && st.CanAccessAdminRemote(res.Identity.Username)
		if isGuest {
			ssr.SessionFlags |= wire.SessionFlagIsGuest
		}
		if len(res.SessionKey) > 0 && !isGuest {
			if c.dialect >= wire.DialectSMB30 {
				signKey := signing.DeriveSigningKey(res.SessionKey)
				sess.signer, _ = signing.NewSigner(signKey, signing.AlgoAESCMAC)
			} else {
				sess.signer, _ = signing.NewSigner(res.SessionKey, signing.AlgoHMACSHA256)
			}
		}

		c.twin.appendEphemeralEvent("Security", 4624, "Microsoft-Windows-Security-Auditing",
			fmt.Sprintf("SMB logon succeeded from %s (user=%s\\%s)", c.remoteAddr, sess.domain, sess.username))
		c.twin.recordActivity(ctx, "smb", "AUTH", "/smb/session", c.remoteAddr, 200,
			fmt.Sprintf("user=%s\\%s admin=%v", sess.domain, sess.username, sess.isAdmin))
	}

	c.out = ssr.Append(c.out)
	if sess.authenticated {
		return wire.StatusSuccess
	}
	return wire.StatusMoreProcessingRequired
}

func (c *smbConn) handleTreeConnect(ctx context.Context, msg []byte, hdr *wire.Header, sess *smbSession) uint32 {
	var req wire.TreeConnectRequest
	if err := req.Parse(msg); err != nil {
		return c.errBody(wire.StatusInvalidParameter)
	}
	unc := wire.UTF16FromBytes(req.Path)
	shareName := extractShareName(unc)
	upper := strings.ToUpper(shareName)

	c.twin.mu.Lock()
	st := c.twin.loadStateLocked(ctx)
	c.twin.mu.Unlock()

	var tr *smbTree
	switch upper {
	case "IPC$":
		tr = &smbTree{
			shareName: "IPC$",
			shareType: wire.ShareTypePipe,
			opens:     make(map[[16]byte]*smbOpen),
		}
	case "ADMIN$":
		if !st.SMB.AutoShareWks {
			return c.errBody(wire.StatusBadNetworkName)
		}
		if !sess.isAdmin {
			return c.errBody(wire.StatusAccessDenied)
		}
		tr = &smbTree{
			shareName: "ADMIN$",
			shareType: wire.ShareTypeDisk,
			rootPath:  `C:\Windows`,
			opens:     make(map[[16]byte]*smbOpen),
		}
	case "C$":
		if !st.SMB.AutoShareWks {
			return c.errBody(wire.StatusBadNetworkName)
		}
		if !sess.isAdmin {
			return c.errBody(wire.StatusAccessDenied)
		}
		tr = &smbTree{
			shareName: "C$",
			shareType: wire.ShareTypeDisk,
			rootPath:  `C:\`,
			opens:     make(map[[16]byte]*smbOpen),
		}
	default:
		// Check automatic administrative drive shares (<DRIVE>$ for every fixed volume in Storage.Volumes, e.g. D$).
		if len(upper) == 2 && upper[1] == '$' && upper[0] >= 'A' && upper[0] <= 'Z' {
			for _, v := range st.effectiveVolumes() {
				if v.DriveType != 0 && v.DriveType != 3 {
					continue
				}
				dl := strings.ToUpper(strings.TrimSuffix(strings.TrimSpace(v.DriveLetter), `\`))
				dl = strings.TrimSuffix(dl, ":")
				if dl == string(upper[0]) {
					if !st.SMB.AutoShareWks {
						return c.errBody(wire.StatusBadNetworkName)
					}
					if !sess.isAdmin {
						return c.errBody(wire.StatusAccessDenied)
					}
					tr = &smbTree{
						shareName: dl + "$",
						shareType: wire.ShareTypeDisk,
						rootPath:  dl + `:\`,
						opens:     make(map[[16]byte]*smbOpen),
					}
					break
				}
			}
		}
		if tr == nil {
			for _, sh := range st.SMB.Shares {
				if strings.EqualFold(sh.Name, shareName) {
					if sess.isGuest && !sh.AllowGuest {
						return c.errBody(wire.StatusAccessDenied)
					}
					disp, _ := NormalizeWinPath(sh.Path)
					tr = &smbTree{
						shareName: sh.Name,
						shareType: wire.ShareTypeDisk,
						rootPath:  disp,
						readOnly:  sh.ReadOnly,
						opens:     make(map[[16]byte]*smbOpen),
					}
					break
				}
			}
		}
	}

	if tr == nil {
		return c.errBody(wire.StatusBadNetworkName)
	}

	treeID := sess.nextTreeID
	sess.nextTreeID++
	sess.trees[treeID] = tr
	hdr.TreeId = treeID

	c.twin.appendEphemeralEvent("Security", 5140, "Microsoft-Windows-Security-Auditing",
		fmt.Sprintf("A network share object was accessed: Share=%s Account=%s Source=%s", tr.shareName, sess.username, c.remoteAddr))
	c.twin.recordActivity(ctx, "smb", "TREE_CONNECT", "/smb/"+tr.shareName, c.remoteAddr, 200, "user="+sess.username)

	resp := wire.TreeConnectResponse{
		ShareType:     tr.shareType,
		ShareFlags:    0x00000030,
		Capabilities:  0,
		MaximalAccess: 0x001f01ff,
	}
	c.out = resp.Append(c.out)
	return wire.StatusSuccess
}

func (c *smbConn) handleCreate(ctx context.Context, msg []byte, hdr *wire.Header, sess *smbSession, tr *smbTree, lastFileID *[16]byte) uint32 {
	var req wire.CreateRequest
	if err := req.Parse(msg); err != nil {
		return c.errBody(wire.StatusInvalidParameter)
	}
	relName := wire.UTF16FromBytes(req.Name)

	// Named Pipe open on IPC$
	if tr.shareType == wire.ShareTypePipe {
		pipeName := strings.ToLower(strings.TrimLeft(relName, `\`))
		pipeName = strings.TrimPrefix(pipeName, `pipe\`)
		switch pipeName {
		case "srvsvc", "winreg", "svcctl", "ntsvcs", "wkssvc", "lsarpc", "samr", "epmapper":
		default:
			return c.errBody(wire.StatusObjectNameNotFound)
		}
		tr.nextID++
		fid := makeSMBFileID(hdr.SessionId, hdr.TreeId, tr.nextID)
		tr.opens[fid] = &smbOpen{
			fileID: fid,
			isPipe: true,
			pipe:   newRPCPipeSession(c.twin, pipeName, sess.username, c.remoteAddr, sess.isAdmin),
		}
		*lastFileID = fid

		nowFT := wire.TimeToFiletime(time.Now().UTC())
		resp := wire.CreateResponse{
			CreateAction:   wire.FileOpened,
			CreationTime:   nowFT,
			LastAccessTime: nowFT,
			LastWriteTime:  nowFT,
			ChangeTime:     nowFT,
			FileAttributes: 0x80, // FILE_ATTRIBUTE_NORMAL
			FileId:         fid,
		}
		c.out = appendSMB2CreateResponse(c.out, resp)
		return wire.StatusSuccess
	}

	// Disk share open (C$, ADMIN$, custom)
	winPath := joinSharePath(tr.rootPath, relName)
	wantDir := req.CreateOptions&wire.FileDirectoryFile != 0

	c.twin.mu.Lock()
	st := c.twin.loadStateLocked(ctx)
	node, exists := st.GetNode(winPath)
	action := wire.FileOpened

	switch req.CreateDisposition {
	case wire.FileOpen:
		if !exists {
			c.twin.mu.Unlock()
			return c.errBody(wire.StatusObjectNameNotFound)
		}
	case wire.FileCreate:
		if tr.readOnly {
			c.twin.mu.Unlock()
			return c.errBody(wire.StatusAccessDenied)
		}
		if exists {
			c.twin.mu.Unlock()
			return c.errBody(wire.StatusObjectNameCollision)
		}
		if wantDir {
			node = st.EnsureDir(winPath)
		} else {
			node = st.PutFile(winPath, nil)
		}
		action = wire.FileCreated
		_ = c.twin.saveStateLocked(ctx, st)
	case wire.FileOpenIf:
		if !exists {
			if tr.readOnly {
				c.twin.mu.Unlock()
				return c.errBody(wire.StatusAccessDenied)
			}
			if wantDir {
				node = st.EnsureDir(winPath)
			} else {
				node = st.PutFile(winPath, nil)
			}
			action = wire.FileCreated
			_ = c.twin.saveStateLocked(ctx, st)
		}
	case wire.FileOverwrite:
		if tr.readOnly {
			c.twin.mu.Unlock()
			return c.errBody(wire.StatusAccessDenied)
		}
		if !exists {
			c.twin.mu.Unlock()
			return c.errBody(wire.StatusObjectNameNotFound)
		}
		node = st.PutFile(winPath, nil)
		action = wire.FileOverwritten
		_ = c.twin.saveStateLocked(ctx, st)
	case wire.FileSupersede, wire.FileOverwriteIf:
		if tr.readOnly {
			c.twin.mu.Unlock()
			return c.errBody(wire.StatusAccessDenied)
		}
		if wantDir {
			node = st.EnsureDir(winPath)
		} else {
			node = st.PutFile(winPath, nil)
		}
		if exists {
			action = wire.FileOverwritten
		} else {
			action = wire.FileCreated
		}
		_ = c.twin.saveStateLocked(ctx, st)
	}
	sz := uint64(0)
	if !node.IsDir {
		sz = uint64(len(node.NodeBytes()))
	}
	attrs := nodeFileAttributes(node)
	ctime := wire.TimeToFiletime(node.CreatedTime)
	mtime := wire.TimeToFiletime(node.ModTime)
	dispPath := node.Path
	c.twin.mu.Unlock()

	tr.nextID++
	fid := makeSMBFileID(hdr.SessionId, hdr.TreeId, tr.nextID)
	tr.opens[fid] = &smbOpen{
		fileID:        fid,
		winPath:       dispPath,
		deletePending: req.CreateOptions&wire.FileDeleteOnClose != 0,
	}
	*lastFileID = fid

	c.twin.recordActivity(ctx, "smb", "OPEN", "/smb/"+tr.shareName+"/"+strings.ReplaceAll(relName, `\`, "/"),
		c.remoteAddr, 200, "path="+dispPath)

	resp := wire.CreateResponse{
		CreateAction:   action,
		CreationTime:   ctime,
		LastAccessTime: mtime,
		LastWriteTime:  mtime,
		ChangeTime:     mtime,
		AllocationSize: sz,
		EndOfFile:      sz,
		FileAttributes: attrs,
		FileId:         fid,
	}
	c.out = appendSMB2CreateResponse(c.out, resp)
	return wire.StatusSuccess
}

func (c *smbConn) handleClose(ctx context.Context, msg []byte, tr *smbTree) uint32 {
	var req wire.CloseRequest
	if err := req.Parse(msg); err != nil {
		return c.errBody(wire.StatusInvalidParameter)
	}
	oh, ok := tr.opens[req.FileId]
	if !ok {
		return c.errBody(wire.StatusInvalidHandle)
	}
	delete(tr.opens, req.FileId)

	var resp wire.CloseResponse
	if !oh.isPipe {
		c.twin.mu.Lock()
		st := c.twin.loadStateLocked(ctx)
		if node, exists := st.GetNode(oh.winPath); exists {
			if req.Flags&wire.CloseFlagPostQueryAttrib != 0 {
				resp.Flags = wire.CloseFlagPostQueryAttrib
				resp.CreationTime = wire.TimeToFiletime(node.CreatedTime)
				resp.LastAccessTime = wire.TimeToFiletime(node.ModTime)
				resp.LastWriteTime = wire.TimeToFiletime(node.ModTime)
				resp.ChangeTime = wire.TimeToFiletime(node.ModTime)
				if !node.IsDir {
					sz := uint64(len(node.NodeBytes()))
					resp.AllocationSize = sz
					resp.EndOfFile = sz
				}
				resp.FileAttributes = nodeFileAttributes(node)
			}
			if oh.deletePending && !tr.readOnly {
				_ = st.DeleteNode(oh.winPath)
				_ = c.twin.saveStateLocked(ctx, st)
			}
		}
		c.twin.mu.Unlock()
	}
	c.out = resp.Append(c.out)
	return wire.StatusSuccess
}

func (c *smbConn) handleRead(ctx context.Context, msg []byte, tr *smbTree) uint32 {
	var req wire.ReadRequest
	if err := req.Parse(msg); err != nil {
		return c.errBody(wire.StatusInvalidParameter)
	}
	oh, ok := tr.opens[req.FileId]
	if !ok {
		return c.errBody(wire.StatusInvalidHandle)
	}

	if oh.isPipe {
		if len(oh.pipe.pendingOut) == 0 {
			return c.errBody(wire.StatusEndOfFile)
		}
		n := len(oh.pipe.pendingOut)
		if int(req.Length) < n {
			n = int(req.Length)
		}
		chunk := oh.pipe.pendingOut[:n]
		oh.pipe.pendingOut = oh.pipe.pendingOut[n:]
		c.out = wire.ReadResponseAppend(c.out, chunk)
		return wire.StatusSuccess
	}

	c.twin.mu.Lock()
	st := c.twin.loadStateLocked(ctx)
	node, exists := st.GetNode(oh.winPath)
	c.twin.mu.Unlock()
	if !exists {
		return c.errBody(wire.StatusObjectNameNotFound)
	}
	if node.IsDir {
		return c.errBody(wire.StatusFileIsADirectory)
	}
	data := node.NodeBytes()
	if int(req.Offset) >= len(data) {
		return c.errBody(wire.StatusEndOfFile)
	}
	end := int(req.Offset) + int(req.Length)
	if end > len(data) {
		end = len(data)
	}
	c.out = wire.ReadResponseAppend(c.out, data[req.Offset:end])
	return wire.StatusSuccess
}

func (c *smbConn) handleWrite(ctx context.Context, msg []byte, tr *smbTree) uint32 {
	var req wire.WriteRequest
	if err := req.Parse(msg); err != nil {
		return c.errBody(wire.StatusInvalidParameter)
	}
	oh, ok := tr.opens[req.FileId]
	if !ok {
		return c.errBody(wire.StatusInvalidHandle)
	}

	if oh.isPipe {
		respPDU := oh.pipe.ProcessPDU(ctx, req.Data)
		oh.pipe.pendingOut = append(oh.pipe.pendingOut, respPDU...)
		c.out = wire.WriteResponseAppend(c.out, uint32(len(req.Data)))
		return wire.StatusSuccess
	}

	if tr.readOnly {
		return c.errBody(wire.StatusAccessDenied)
	}
	c.twin.mu.Lock()
	st := c.twin.loadStateLocked(ctx)
	node, exists := st.GetNode(oh.winPath)
	var existing []byte
	if exists && !node.IsDir {
		existing = append([]byte(nil), node.NodeBytes()...)
	}
	end := int(req.Offset) + len(req.Data)
	if end > len(existing) {
		grown := make([]byte, end)
		copy(grown, existing)
		existing = grown
	}
	copy(existing[req.Offset:], req.Data)
	st.PutFile(oh.winPath, existing)
	_ = c.twin.saveStateLocked(ctx, st)
	c.twin.mu.Unlock()

	c.out = wire.WriteResponseAppend(c.out, uint32(len(req.Data)))
	return wire.StatusSuccess
}

func (c *smbConn) handleIoctl(ctx context.Context, msg []byte, tr *smbTree) uint32 {
	var req wire.IoctlRequest
	if err := req.Parse(msg); err != nil {
		return c.errBody(wire.StatusInvalidParameter)
	}
	switch req.CtlCode {
	case wire.FSCTLValidateNegotiateInfo:
		c.twin.mu.Lock()
		st := c.twin.loadStateLocked(ctx)
		c.twin.mu.Unlock()
		secMode := wire.SigningEnabled
		if st.SMB.SigningRequired {
			secMode |= wire.SigningRequired
		}
		out := make([]byte, 24)
		binary.LittleEndian.PutUint32(out[0:4], wire.CapLargeMTU)
		copy(out[4:20], c.guid[:])
		binary.LittleEndian.PutUint16(out[20:22], secMode)
		binary.LittleEndian.PutUint16(out[22:24], c.dialect)
		c.out = wire.IoctlResponseAppend(c.out, req.CtlCode, req.FileId, nil, out, req.Flags)
		return wire.StatusSuccess

	case wire.FSCTLPipeWait:
		c.out = wire.IoctlResponseAppend(c.out, req.CtlCode, req.FileId, nil, nil, req.Flags)
		return wire.StatusSuccess

	case wire.FSCTLPipeTransceive:
		oh, ok := tr.opens[req.FileId]
		if !ok || !oh.isPipe {
			return c.errBody(wire.StatusInvalidHandle)
		}
		respPDU := oh.pipe.ProcessPDU(ctx, req.Input)
		c.out = wire.IoctlResponseAppend(c.out, req.CtlCode, req.FileId, nil, respPDU, req.Flags)
		return wire.StatusSuccess

	default:
		return c.errBody(wire.StatusNotSupported)
	}
}

func (c *smbConn) handleQueryDirectory(ctx context.Context, msg []byte, tr *smbTree) uint32 {
	var req wire.QueryDirectoryRequest
	if err := req.Parse(msg); err != nil {
		return c.errBody(wire.StatusInvalidParameter)
	}
	oh, ok := tr.opens[req.FileId]
	if !ok || oh.isPipe {
		return c.errBody(wire.StatusInvalidHandle)
	}
	if req.Flags&0x01 != 0 { // SL_RESTART_SCAN
		oh.enumStarted = false
		oh.enumIdx = 0
		oh.enumCache = nil
	}

	if !oh.enumStarted {
		pattern := wire.UTF16FromBytes(req.FileName)
		c.twin.mu.Lock()
		st := c.twin.loadStateLocked(ctx)
		children, err := st.ListDir(oh.winPath, pattern)
		c.twin.mu.Unlock()
		if err != nil {
			return c.errBody(wire.StatusNotADirectory)
		}
		oh.enumStarted = true
		oh.enumIdx = 0
		oh.enumCache = children
		if len(children) == 0 {
			return c.errBody(wire.StatusNoSuchFile)
		}
	}

	if oh.enumIdx >= len(oh.enumCache) {
		return c.errBody(wire.StatusNoMoreFiles)
	}

	maxOut := int(req.OutputBufferLength)
	if maxOut <= 0 {
		maxOut = 65536
	}

	var buf []byte
	prevStart := -1
	for oh.enumIdx < len(oh.enumCache) {
		n := oh.enumCache[oh.enumIdx]
		sz := uint64(0)
		if !n.IsDir {
			sz = uint64(len(n.NodeBytes()))
		}
		fi := wire.FileInfo{
			Name:           BaseWinName(n.Path),
			EndOfFile:      sz,
			AllocationSize: sz,
			FileAttributes: nodeFileAttributes(n),
			CreationTime:   wire.TimeToFiletime(n.CreatedTime),
			LastAccessTime: wire.TimeToFiletime(n.ModTime),
			LastWriteTime:  wire.TimeToFiletime(n.ModTime),
			ChangeTime:     wire.TimeToFiletime(n.ModTime),
		}
		var cand []byte
		var start int
		switch req.FileInformationClass {
		case wire.FileDirectoryInformation:
			cand, start = wire.AppendFileDirInfo(buf, fi)
		case 0x02: // FileFullDirectoryInformation
			cand, start = appendFileFullDirInfo(buf, fi)
		case 0x03: // FileBothDirectoryInformation
			cand, start = appendFileBothDirInfo(buf, fi)
		case 0x0C: // FileNamesInformation
			cand, start = appendFileNamesInfo(buf, fi.Name)
		default: // 0x25 FileIdBothDirectoryInformation
			cand, start = wire.AppendFileIdBothDirInfo(buf, fi)
		}
		if len(buf) > 0 && len(cand) > maxOut {
			break
		}
		buf = cand
		if prevStart >= 0 {
			wire.SetNextEntryOffset(buf, prevStart, start)
		}
		prevStart = start
		oh.enumIdx++
		if req.Flags&0x02 != 0 { // SL_RETURN_SINGLE_ENTRY
			break
		}
	}
	c.out = wire.QueryInfoResponseAppend(c.out, buf)
	return wire.StatusSuccess
}

func (c *smbConn) handleQueryInfo(ctx context.Context, msg []byte, tr *smbTree) uint32 {
	var req wire.QueryInfoRequest
	if err := req.Parse(msg); err != nil {
		return c.errBody(wire.StatusInvalidParameter)
	}
	oh, ok := tr.opens[req.FileId]
	if !ok {
		return c.errBody(wire.StatusInvalidHandle)
	}

	switch req.InfoType {
	case wire.InfoFile:
		var attrs uint32 = 0x80
		var sz uint64
		var isDir bool
		nowFT := wire.TimeToFiletime(time.Now().UTC())
		ctime, mtime := nowFT, nowFT
		if !oh.isPipe {
			c.twin.mu.Lock()
			st := c.twin.loadStateLocked(ctx)
			node, exists := st.GetNode(oh.winPath)
			c.twin.mu.Unlock()
			if !exists {
				return c.errBody(wire.StatusObjectNameNotFound)
			}
			attrs = nodeFileAttributes(node)
			isDir = node.IsDir
			if !isDir {
				sz = uint64(len(node.NodeBytes()))
			}
			ctime = wire.TimeToFiletime(node.CreatedTime)
			mtime = wire.TimeToFiletime(node.ModTime)
		}
		basic := wire.FileBasicInformation{
			CreationTime:   ctime,
			LastAccessTime: mtime,
			LastWriteTime:  mtime,
			ChangeTime:     mtime,
			FileAttributes: attrs,
		}
		var dirU8, delU8 uint8
		if isDir {
			dirU8 = 1
		}
		if oh.deletePending {
			delU8 = 1
		}
		std := wire.FileStandardInformation{
			AllocationSize: sz,
			EndOfFile:      sz,
			NumberOfLinks:  1,
			DeletePending:  delU8,
			Directory:      dirU8,
		}
		var info []byte
		switch req.FileInfoClass {
		case wire.FileBasicInfoClass:
			info = basic.Append(nil)
		case wire.FileStandardInfoClass:
			info = std.Append(nil)
		case 0x06: // FileInternalInformation
			info = make([]byte, 8)
			binary.LittleEndian.PutUint64(info[0:8], binary.LittleEndian.Uint64(oh.fileID[0:8]))
		case 0x07: // FileEaInformation
			info = make([]byte, 4)
		case wire.FileAllInformation:
			info = wire.FileAllInformationAppend(nil, basic, std)
		case wire.FileNetworkOpenInformation:
			info = make([]byte, 56)
			binary.LittleEndian.PutUint64(info[0:8], basic.CreationTime)
			binary.LittleEndian.PutUint64(info[8:16], basic.LastAccessTime)
			binary.LittleEndian.PutUint64(info[16:24], basic.LastWriteTime)
			binary.LittleEndian.PutUint64(info[24:32], basic.ChangeTime)
			binary.LittleEndian.PutUint64(info[32:40], sz)
			binary.LittleEndian.PutUint64(info[40:48], sz)
			binary.LittleEndian.PutUint32(info[48:52], attrs)
		case 0x23: // FileAttributeTagInformation
			info = make([]byte, 8)
			binary.LittleEndian.PutUint32(info[0:4], attrs)
		default:
			return c.errBody(wire.StatusNotSupported)
		}
		if uint32(len(info)) > req.OutputBufferLength {
			var need [4]byte
			binary.LittleEndian.PutUint32(need[:], uint32(len(info)))
			errResp := wire.ErrorResponse{ErrorData: need[:]}
			c.out = errResp.Append(c.out)
			return wire.StatusBufferTooSmall
		}
		c.out = wire.QueryInfoResponseAppend(c.out, info)
		return wire.StatusSuccess

	case wire.InfoFilesystem:
		var info []byte
		switch req.FileInfoClass {
		case wire.FileFsAttributeInformation:
			name := wire.UTF16ToBytes("NTFS")
			info = make([]byte, 12+len(name))
			binary.LittleEndian.PutUint32(info[0:4], 0x0000000F)
			binary.LittleEndian.PutUint32(info[4:8], 255)
			binary.LittleEndian.PutUint32(info[8:12], uint32(len(name)))
			copy(info[12:], name)
		case wire.FileFsSizeInformation:
			info = make([]byte, 24)
			binary.LittleEndian.PutUint64(info[0:8], 10000000)
			binary.LittleEndian.PutUint64(info[8:16], 5000000)
			binary.LittleEndian.PutUint32(info[16:20], 8)
			binary.LittleEndian.PutUint32(info[20:24], 512)
		case wire.FileFsDeviceInformation:
			info = make([]byte, 8)
			binary.LittleEndian.PutUint32(info[0:4], 0x00000007) // FILE_DEVICE_DISK
			binary.LittleEndian.PutUint32(info[4:8], 0x00000020) // FILE_DEVICE_IS_MOUNTED
		case wire.FileFsFullSizeInformation:
			info = make([]byte, 32)
			binary.LittleEndian.PutUint64(info[0:8], 10000000)
			binary.LittleEndian.PutUint64(info[8:16], 5000000)
			binary.LittleEndian.PutUint64(info[16:24], 5000000)
			binary.LittleEndian.PutUint32(info[24:28], 8)
			binary.LittleEndian.PutUint32(info[28:32], 512)
		case wire.FileFsSectorSizeInformation:
			info = make([]byte, 28)
			binary.LittleEndian.PutUint32(info[0:4], 512)
			binary.LittleEndian.PutUint32(info[4:8], 4096)
			binary.LittleEndian.PutUint32(info[8:12], 4096)
			binary.LittleEndian.PutUint32(info[12:16], 4096)
			binary.LittleEndian.PutUint32(info[16:20], 0x00000003)
		case wire.FileFsVolumeInformation:
			label := wire.UTF16ToBytes("OS")
			info = make([]byte, 18+len(label))
			binary.LittleEndian.PutUint32(info[12:16], uint32(len(label)))
			copy(info[18:], label)
		default:
			return c.errBody(wire.StatusNotSupported)
		}
		if uint32(len(info)) > req.OutputBufferLength {
			var need [4]byte
			binary.LittleEndian.PutUint32(need[:], uint32(len(info)))
			errResp := wire.ErrorResponse{ErrorData: need[:]}
			c.out = errResp.Append(c.out)
			return wire.StatusBufferTooSmall
		}
		c.out = wire.QueryInfoResponseAppend(c.out, info)
		return wire.StatusSuccess

	default:
		return c.errBody(wire.StatusNotSupported)
	}
}

func (c *smbConn) handleSetInfo(ctx context.Context, msg []byte, tr *smbTree) uint32 {
	var req wire.SetInfoRequest
	if err := req.Parse(msg); err != nil {
		return c.errBody(wire.StatusInvalidParameter)
	}
	oh, ok := tr.opens[req.FileId]
	if !ok || oh.isPipe {
		return c.errBody(wire.StatusInvalidHandle)
	}
	if tr.readOnly {
		return c.errBody(wire.StatusAccessDenied)
	}
	if req.InfoType == wire.InfoFile {
		switch req.FileInfoClass {
		case wire.FileDispositionInformation:
			if len(req.Buffer) >= 1 {
				oh.deletePending = req.Buffer[0] != 0
			}
		case wire.FileEndOfFileInformation:
			if len(req.Buffer) >= 8 {
				newSize := int(binary.LittleEndian.Uint64(req.Buffer[0:8]))
				c.twin.mu.Lock()
				st := c.twin.loadStateLocked(ctx)
				if node, exists := st.GetNode(oh.winPath); exists && !node.IsDir {
					data := node.NodeBytes()
					if newSize < len(data) {
						data = data[:newSize]
					} else if newSize > len(data) {
						grown := make([]byte, newSize)
						copy(grown, data)
						data = grown
					}
					st.PutFile(oh.winPath, data)
					_ = c.twin.saveStateLocked(ctx, st)
				}
				c.twin.mu.Unlock()
			}
		case wire.FileRenameInformation:
			if len(req.Buffer) >= 20 {
				replace := req.Buffer[0] != 0
				fnLen := int(binary.LittleEndian.Uint32(req.Buffer[16:20]))
				if 20+fnLen <= len(req.Buffer) {
					newRel := wire.UTF16FromBytes(req.Buffer[20 : 20+fnLen])
					newPath := joinSharePath(tr.rootPath, newRel)
					c.twin.mu.Lock()
					st := c.twin.loadStateLocked(ctx)
					err := st.RenameNode(oh.winPath, newPath, replace)
					if err == nil {
						oh.winPath = newPath
						_ = c.twin.saveStateLocked(ctx, st)
					}
					c.twin.mu.Unlock()
					if errors.Is(err, os.ErrExist) {
						return c.errBody(wire.StatusObjectNameCollision)
					}
				}
			}
		}
		c.out = wire.SetInfoResponseAppend(c.out)
		return wire.StatusSuccess
	}
	return c.errBody(wire.StatusNotSupported)
}

// --- Windows-Realistic NTLMSSP Authenticator (with OS Version + full AV_PAIR TargetInfo) ---

type winNTLMAuth struct {
	twin      *Twin
	stage     int
	challenge [8]byte
	user      string
	domain    string
}

func (a *winNTLMAuth) Accept(ctx context.Context, token []byte) (auth.AcceptResult, bool, error) {
	msg, err := ntlmssp.UnwrapSPNEGOToken(token)
	if err != nil {
		return auth.AcceptResult{}, false, err
	}
	a.twin.mu.Lock()
	st := a.twin.loadStateLocked(ctx)
	a.twin.mu.Unlock()

	switch a.stage {
	case 0:
		if _, err := ntlmssp.ParseNegotiateMessage(msg); err != nil {
			return auth.AcceptResult{}, false, err
		}
		_, _ = rand.Read(a.challenge[:])
		a.stage = 1
		challBytes := buildWindowsNTLMChallenge(st, a.challenge)
		wrapped, err := ntlmssp.WrapSPNEGOChallenge(challBytes)
		if err != nil {
			return auth.AcceptResult{}, false, err
		}
		return auth.AcceptResult{OutputToken: wrapped}, false, nil

	case 1:
		am, err := ntlmssp.ParseAuthenticateMessage(msg)
		if err != nil {
			return auth.AcceptResult{}, false, err
		}
		a.domain = ntlmssp.UTF16String(am.DomainName)
		a.user = ntlmssp.UTF16String(am.UserName)

		// Anonymous / Null / Guest session handling
		if a.user == "" || strings.EqualFold(a.user, "guest") {
			if !st.SMB.AllowNullSession {
				return auth.AcceptResult{}, false, auth.ErrLogonFailed
			}
			a.stage = 2
			return auth.AcceptResult{
				Identity:    &auth.Identity{Username: "Guest", Domain: st.Domain},
				OutputToken: spnegoAcceptCompleted,
			}, true, nil
		}

		acct, ok := st.FindUser(a.user)
		if !ok || !acct.Enabled || len(am.NtChallengeResponse) < 16 {
			return auth.AcceptResult{}, false, auth.ErrLogonFailed
		}

		// Try validating NTLMv2 proof with client-supplied domain, then local computer/domain fallback.
		var sessionKey []byte
		verified := false
		for _, domCandidate := range []string{a.domain, st.Domain, st.ComputerName, ""} {
			key := ntlmssp.NTOWFv2(acct.Password, a.user, domCandidate)
			proof := ntlmssp.ComputeNTProofStr(key, a.challenge[:], am.NtChallengeResponse)
			if subtle.ConstantTimeCompare(proof, am.NtChallengeResponse[:16]) == 1 {
				sessionKey = ntlmssp.SessionBaseKey(key, proof)
				if am.Flags&ntlmssp.FlagNegotiateKeyExch != 0 && len(am.EncryptedSessionKey) == 16 {
					if ciph, cErr := rc4.NewCipher(sessionKey); cErr == nil {
						dec := make([]byte, 16)
						ciph.XORKeyStream(dec, am.EncryptedSessionKey)
						sessionKey = dec
					}
				}
				verified = true
				break
			}
		}
		if !verified {
			return auth.AcceptResult{}, false, auth.ErrLogonFailed
		}

		a.stage = 2
		return auth.AcceptResult{
			Identity:    &auth.Identity{Username: acct.Username, Domain: st.Domain},
			SessionKey:  sessionKey,
			OutputToken: spnegoAcceptCompleted,
		}, false, nil

	default:
		return auth.AcceptResult{}, false, errors.New("ntlmssp handshake already finished")
	}
}

// buildWindowsNTLMChallenge builds a Type-2 NTLMSSP CHALLENGE_MESSAGE including the
// Windows Version struct (offset 48..56) and full AV_PAIR TargetInfo (NetBIOS/DNS names & timestamp)
// that Windows clients and nmap smb-os-discovery read to fingerprint Windows OS versions.
func buildWindowsNTLMChallenge(st WindowsState, challenge [8]byte) []byte {
	const fixedLen = 56
	flags := ntlmssp.FlagNegotiateUnicode |
		ntlmssp.FlagRequestTarget |
		ntlmssp.FlagNegotiateNTLM |
		ntlmssp.FlagNegotiateSign |
		ntlmssp.FlagNegotiateSeal |
		ntlmssp.FlagNegotiateAlwaysSign |
		ntlmssp.FlagNegotiateExtSecurity |
		ntlmssp.FlagNegotiateTargetInfo |
		ntlmssp.FlagTargetTypeServer |
		ntlmssp.FlagNegotiate128 |
		ntlmssp.FlagNegotiateVersion |
		ntlmssp.FlagNegotiateKeyExch

	targetName := utf16LEBytes(st.ComputerName)
	var targetInfo []byte
	appendAV := func(id uint16, val []byte) {
		targetInfo = binary.LittleEndian.AppendUint16(targetInfo, id)
		targetInfo = binary.LittleEndian.AppendUint16(targetInfo, uint16(len(val)))
		targetInfo = append(targetInfo, val...)
	}
	appendAV(0x0002, utf16LEBytes(st.Domain))       // MsvAvNbDomainName
	appendAV(0x0001, utf16LEBytes(st.ComputerName)) // MsvAvNbComputerName
	if st.DNSDomain != "" {
		appendAV(0x0004, utf16LEBytes(st.DNSDomain))                                      // MsvAvDnsDomainName
		appendAV(0x0003, utf16LEBytes(strings.ToLower(st.ComputerName)+"."+st.DNSDomain)) // MsvAvDnsComputerName
		appendAV(0x0005, utf16LEBytes(st.DNSDomain))                                      // MsvAvDnsTreeName
	} else {
		appendAV(0x0003, utf16LEBytes(st.ComputerName))
	}
	var ft [8]byte
	binary.LittleEndian.PutUint64(ft[:], wire.TimeToFiletime(time.Now().UTC()))
	appendAV(0x0007, ft[:]) // MsvAvTimestamp
	appendAV(0x0000, nil)   // MsvAvEOL

	out := make([]byte, fixedLen+len(targetName)+len(targetInfo))
	copy(out[0:8], ntlmssp.Signature[:])
	binary.LittleEndian.PutUint32(out[8:12], ntlmssp.MsgChallenge)
	binary.LittleEndian.PutUint16(out[12:14], uint16(len(targetName)))
	binary.LittleEndian.PutUint16(out[14:16], uint16(len(targetName)))
	binary.LittleEndian.PutUint32(out[16:20], fixedLen)
	binary.LittleEndian.PutUint32(out[20:24], flags)
	copy(out[24:32], challenge[:])
	binary.LittleEndian.PutUint16(out[40:42], uint16(len(targetInfo)))
	binary.LittleEndian.PutUint16(out[42:44], uint16(len(targetInfo)))
	binary.LittleEndian.PutUint32(out[44:48], uint32(fixedLen+len(targetName)))
	// Windows NTLMSSP Version structure (8 bytes at offset 48..56)
	out[48] = st.OS.MajorVersion
	out[49] = st.OS.MinorVersion
	binary.LittleEndian.PutUint16(out[50:52], st.OS.BuildNumber)
	out[55] = 0x0F // NTLMSSP_REVISION_W2K3

	copy(out[fixedLen:], targetName)
	copy(out[fixedLen+len(targetName):], targetInfo)
	return out
}

// --- SMB Helpers ---

// appendSMB2CreateResponse encodes an exact 88-byte SMB2 CREATE Response (MS-SMB2 §2.2.14)
// with StructureSize=89 and CreateContextsOffset/Length=0 (no trailing variable byte).
// Real Windows servers send 88 bytes when no create contexts are present, and Nessus's
// smb2_create() strictly asserts strlen(data) == 88.
func appendSMB2CreateResponse(dst []byte, r wire.CreateResponse) []byte {
	const fixed = 88
	start := len(dst)
	out := append(dst, make([]byte, fixed)...)
	b := out[start:]
	binary.LittleEndian.PutUint16(b[0:2], 89)
	b[2] = r.OplockLevel
	b[3] = r.Flags
	binary.LittleEndian.PutUint32(b[4:8], r.CreateAction)
	binary.LittleEndian.PutUint64(b[8:16], r.CreationTime)
	binary.LittleEndian.PutUint64(b[16:24], r.LastAccessTime)
	binary.LittleEndian.PutUint64(b[24:32], r.LastWriteTime)
	binary.LittleEndian.PutUint64(b[32:40], r.ChangeTime)
	binary.LittleEndian.PutUint64(b[40:48], r.AllocationSize)
	binary.LittleEndian.PutUint64(b[48:56], r.EndOfFile)
	binary.LittleEndian.PutUint32(b[56:60], r.FileAttributes)
	binary.LittleEndian.PutUint32(b[60:64], 0)
	copy(b[64:80], r.FileId[:])
	binary.LittleEndian.PutUint32(b[80:84], 0)
	binary.LittleEndian.PutUint32(b[84:88], 0)
	return out
}

func smbFileIDOffset(cmd uint16) int {
	switch cmd {
	case wire.CmdClose, wire.CmdFlush, wire.CmdQueryDirectory:
		return 64 + 8
	case wire.CmdRead, wire.CmdWrite, wire.CmdLock, wire.CmdIoctl, wire.CmdSetInfo:
		return 64 + 16
	case wire.CmdQueryInfo:
		return 64 + 24
	default:
		return -1
	}
}

func extractShareName(unc string) string {
	s := strings.TrimLeft(unc, `\`)
	if idx := strings.IndexByte(s, '\\'); idx >= 0 {
		s = s[idx+1:]
	}
	if idx := strings.IndexByte(s, '\\'); idx >= 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

func joinSharePath(rootPath, rel string) string {
	rel = strings.ReplaceAll(strings.TrimSpace(rel), "/", `\`)
	rel = strings.TrimLeft(rel, `\`)
	if rel == "" || rel == "." {
		return rootPath
	}
	base := strings.TrimRight(rootPath, `\`)
	return base + `\` + rel
}

func nodeFileAttributes(n *VFSNode) uint32 {
	var a uint32
	if n.IsDir {
		a |= 0x10 // FILE_ATTRIBUTE_DIRECTORY
	} else {
		a |= 0x20 // FILE_ATTRIBUTE_ARCHIVE
	}
	if n.ReadOnly {
		a |= 0x01
	}
	if n.Hidden {
		a |= 0x02
	}
	if n.System {
		a |= 0x04
	}
	return a
}

func makeSMBFileID(sessID uint64, treeID uint32, seq uint64) [16]byte {
	var fid [16]byte
	binary.LittleEndian.PutUint64(fid[0:8], seq)
	binary.LittleEndian.PutUint32(fid[8:12], treeID)
	binary.LittleEndian.PutUint32(fid[12:16], uint32(sessID))
	return fid
}

func utf16LEBytes(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(out[i*2:i*2+2], v)
	}
	return out
}

func appendFileFullDirInfo(dst []byte, fi wire.FileInfo) ([]byte, int) {
	name := wire.UTF16ToBytes(fi.Name)
	start := len(dst)
	out := append(dst, make([]byte, 68)...)
	out = append(out, name...)
	b := out[start:]
	binary.LittleEndian.PutUint64(b[8:16], fi.CreationTime)
	binary.LittleEndian.PutUint64(b[16:24], fi.LastAccessTime)
	binary.LittleEndian.PutUint64(b[24:32], fi.LastWriteTime)
	binary.LittleEndian.PutUint64(b[32:40], fi.ChangeTime)
	binary.LittleEndian.PutUint64(b[40:48], fi.EndOfFile)
	binary.LittleEndian.PutUint64(b[48:56], fi.AllocationSize)
	binary.LittleEndian.PutUint32(b[56:60], fi.FileAttributes)
	binary.LittleEndian.PutUint32(b[60:64], uint32(len(name)))
	pad := (8 - len(out[start:])%8) % 8
	if pad > 0 {
		out = append(out, make([]byte, pad)...)
	}
	return out, start
}

func appendFileBothDirInfo(dst []byte, fi wire.FileInfo) ([]byte, int) {
	name := wire.UTF16ToBytes(fi.Name)
	start := len(dst)
	out := append(dst, make([]byte, 94)...)
	out = append(out, name...)
	b := out[start:]
	binary.LittleEndian.PutUint64(b[8:16], fi.CreationTime)
	binary.LittleEndian.PutUint64(b[16:24], fi.LastAccessTime)
	binary.LittleEndian.PutUint64(b[24:32], fi.LastWriteTime)
	binary.LittleEndian.PutUint64(b[32:40], fi.ChangeTime)
	binary.LittleEndian.PutUint64(b[40:48], fi.EndOfFile)
	binary.LittleEndian.PutUint64(b[48:56], fi.AllocationSize)
	binary.LittleEndian.PutUint32(b[56:60], fi.FileAttributes)
	binary.LittleEndian.PutUint32(b[60:64], uint32(len(name)))
	pad := (8 - len(out[start:])%8) % 8
	if pad > 0 {
		out = append(out, make([]byte, pad)...)
	}
	return out, start
}

func appendFileNamesInfo(dst []byte, nameStr string) ([]byte, int) {
	name := wire.UTF16ToBytes(nameStr)
	start := len(dst)
	out := append(dst, make([]byte, 12)...)
	out = append(out, name...)
	b := out[start:]
	binary.LittleEndian.PutUint32(b[8:12], uint32(len(name)))
	pad := (8 - len(out[start:])%8) % 8
	if pad > 0 {
		out = append(out, make([]byte, pad)...)
	}
	return out, start
}

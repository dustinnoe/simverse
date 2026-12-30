package ad_dc

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// RFC 4120 Kerberos v5 application tags and error codes.
const (
	krbVersion   = 5
	krbAppASReq  = 10
	krbAppTGSReq = 12
	krbAppError  = 30

	krbErrCPrincipalUnknown = 6  // KDC_ERR_C_PRINCIPAL_UNKNOWN
	krbErrSPrincipalUnknown = 7  // KDC_ERR_S_PRINCIPAL_UNKNOWN
	krbErrClientRevoked     = 18 // KDC_ERR_CLIENT_REVOKED
	krbErrPreauthRequired   = 25 // KDC_ERR_PREAUTH_REQUIRED
	krbErrGeneric           = 60 // KRB_ERR_GENERIC
	krbErrWrongRealm        = 68 // KDC_ERR_WRONG_REALM

	krbNTPrincipal = 1 // NT-PRINCIPAL
	krbNTSrvInst   = 2 // NT-SRV-INST

	krbPATypeEncTimestamp = 2
	krbPATypeEtypeInfo2   = 19

	krbEtypeAES256CTS = 18
	krbEtypeAES128CTS = 17
	krbEtypeRC4HMAC   = 23

	maxKerberosTCPMsg = 1 << 20 // 1 MiB
)

type krbRequestInfo struct {
	MsgType    int
	PVNO       int
	Realm      string
	CName      []string
	SName      []string
	HasPreauth bool
}

func (t *Twin) handleKerberosTCP(ctx context.Context, conn net.Conn) error {
	if conn == nil {
		return nil
	}
	defer func() { _ = conn.Close() }()

	remoteAddr := ""
	if conn.RemoteAddr() != nil {
		remoteAddr = conn.RemoteAddr().String()
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))

		var lenBuf [4]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil
			}
			return err
		}

		msgLen := binary.BigEndian.Uint32(lenBuf[:])
		if msgLen == 0 || msgLen > maxKerberosTCPMsg {
			return fmt.Errorf("kerberos tcp: invalid frame length %d", msgLen)
		}
		payload := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return err
		}

		resp, err := t.processKerberosPacket(ctx, payload, remoteAddr, "tcp")
		if err != nil {
			return err
		}
		if len(resp) == 0 {
			continue
		}

		frame := make([]byte, 4+len(resp))
		binary.BigEndian.PutUint32(frame[:4], uint32(len(resp)))
		copy(frame[4:], resp)
		if _, err := conn.Write(frame); err != nil {
			return err
		}
	}
}

func (t *Twin) handleKerberosUDP(ctx context.Context, remoteAddr net.Addr, pkt []byte) ([]byte, error) {
	raddr := ""
	if remoteAddr != nil {
		raddr = remoteAddr.String()
	}
	return t.processKerberosPacket(ctx, pkt, raddr, "udp")
}

func (t *Twin) processKerberosPacket(ctx context.Context, pkt []byte, remoteAddr, transport string) ([]byte, error) {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	req, err := parseKerberosRequest(pkt)
	if err != nil {
		t.emitEvent("auth", "warn", "kerberos", fmt.Sprintf("Malformed Kerberos KDC request (%s)", transport), map[string]any{
			"transport":   transport,
			"remote_addr": remoteAddr,
			"error":       err.Error(),
		})
		return encodeKRBError(krbErrGeneric, st.Domain.Realm, nil, []string{"krbtgt", st.Domain.Realm}, "malformed KDC request", nil), nil
	}

	reqKind := "AS-REQ"
	if req.MsgType == krbAppTGSReq {
		reqKind = "TGS-REQ"
	}
	cnameStr := strings.Join(req.CName, "/")
	snameStr := strings.Join(req.SName, "/")
	targetSName := req.SName
	if len(targetSName) == 0 {
		targetSName = []string{"krbtgt", st.Domain.Realm}
	}

	// Validate realm if supplied.
	if req.Realm != "" && !strings.EqualFold(req.Realm, st.Domain.Realm) {
		t.emitEvent("auth", "warn", "kerberos", fmt.Sprintf("Kerberos %s rejected: wrong realm %q for %q", reqKind, req.Realm, cnameStr), map[string]any{
			"msg_type":    reqKind,
			"realm":       req.Realm,
			"expected":    st.Domain.Realm,
			"cname":       cnameStr,
			"sname":       snameStr,
			"transport":   transport,
			"remote_addr": remoteAddr,
			"error_code":  krbErrWrongRealm,
		})
		return encodeKRBError(krbErrWrongRealm, st.Domain.Realm, req.CName, targetSName, "KDC_ERR_WRONG_REALM", nil), nil
	}

	// Validate client principal when present (always for AS-REQ, and for TGS-REQ when provided).
	if len(req.CName) > 0 || req.MsgType == krbAppASReq {
		status, canonical := lookupKerberosPrincipal(st, cnameStr)
		switch status {
		case principalNotFound:
			t.emitEvent("auth", "warn", "kerberos", fmt.Sprintf("Kerberos %s failed: unknown client principal %q", reqKind, cnameStr), map[string]any{
				"msg_type":    reqKind,
				"realm":       st.Domain.Realm,
				"cname":       cnameStr,
				"sname":       snameStr,
				"transport":   transport,
				"remote_addr": remoteAddr,
				"error_code":  krbErrCPrincipalUnknown,
			})
			return encodeKRBError(krbErrCPrincipalUnknown, st.Domain.Realm, req.CName, targetSName, "KDC_ERR_C_PRINCIPAL_UNKNOWN", nil), nil

		case principalRevoked:
			t.emitEvent("auth", "warn", "kerberos", fmt.Sprintf("Kerberos %s denied: client principal %s is disabled or locked", reqKind, canonical), map[string]any{
				"msg_type":    reqKind,
				"realm":       st.Domain.Realm,
				"cname":       canonical,
				"sname":       snameStr,
				"transport":   transport,
				"remote_addr": remoteAddr,
				"error_code":  krbErrClientRevoked,
			})
			return encodeKRBError(krbErrClientRevoked, st.Domain.Realm, req.CName, targetSName, "KDC_ERR_CLIENT_REVOKED", nil), nil

		case principalActive:
			t.emitEvent("auth", "info", "kerberos", fmt.Sprintf("Kerberos %s pre-authentication required for %s@%s", reqKind, canonical, st.Domain.Realm), map[string]any{
				"msg_type":    reqKind,
				"realm":       st.Domain.Realm,
				"cname":       canonical,
				"sname":       snameStr,
				"has_preauth": req.HasPreauth,
				"transport":   transport,
				"remote_addr": remoteAddr,
				"error_code":  krbErrPreauthRequired,
			})
			edata := encodePreauthMethodData(st.Domain.Realm, canonical)
			return encodeKRBError(krbErrPreauthRequired, st.Domain.Realm, req.CName, targetSName, "KDC_ERR_PREAUTH_REQUIRED", edata), nil
		}
	}

	// TGS-REQ without cname in req-body: validate requested service principal (SPN).
	if snameStr != "" && !hasKerberosSPN(st, snameStr) {
		t.emitEvent("auth", "warn", "kerberos", fmt.Sprintf("Kerberos TGS-REQ failed: unknown service principal %q", snameStr), map[string]any{
			"msg_type":    reqKind,
			"realm":       st.Domain.Realm,
			"sname":       snameStr,
			"transport":   transport,
			"remote_addr": remoteAddr,
			"error_code":  krbErrSPrincipalUnknown,
		})
		return encodeKRBError(krbErrSPrincipalUnknown, st.Domain.Realm, nil, targetSName, "KDC_ERR_S_PRINCIPAL_UNKNOWN", nil), nil
	}

	t.emitEvent("auth", "info", "kerberos", fmt.Sprintf("Kerberos TGS-REQ pre-authentication required for service %s", snameStr), map[string]any{
		"msg_type":    reqKind,
		"realm":       st.Domain.Realm,
		"sname":       snameStr,
		"transport":   transport,
		"remote_addr": remoteAddr,
		"error_code":  krbErrPreauthRequired,
	})
	edata := encodePreauthMethodData(st.Domain.Realm, snameStr)
	return encodeKRBError(krbErrPreauthRequired, st.Domain.Realm, nil, targetSName, "KDC_ERR_PREAUTH_REQUIRED", edata), nil
}

type principalStatus int

const (
	principalNotFound principalStatus = iota
	principalRevoked
	principalActive
)

func lookupKerberosPrincipal(st DeviceState, principal string) (principalStatus, string) {
	p := strings.TrimSpace(principal)
	if p == "" {
		return principalNotFound, ""
	}
	// Strip realm suffix if caller included user@REALM inside cname.
	if at := strings.IndexByte(p, '@'); at > 0 {
		p = p[:at]
	}

	if idx := st.findUserIndexByIdentifier(p); idx >= 0 {
		u := st.Users[idx]
		if !u.Enabled || u.Locked || (u.UserAccountControl&(UACAccountDisable|UACLockout)) != 0 {
			return principalRevoked, u.SAMAccountName
		}
		return principalActive, u.SAMAccountName
	}

	if idx := st.findComputerIndexByName(p); idx >= 0 {
		c := st.Computers[idx]
		if !c.Enabled || (c.UserAccountControl&UACAccountDisable) != 0 {
			return principalRevoked, c.SAMAccountName
		}
		return principalActive, c.SAMAccountName
	}

	return principalNotFound, ""
}

func hasKerberosSPN(st DeviceState, spn string) bool {
	target := strings.TrimSpace(spn)
	if strings.EqualFold(target, "krbtgt/"+st.Domain.Realm) || strings.EqualFold(target, "krbtgt/"+st.Domain.Name) {
		return true
	}
	for _, u := range st.Users {
		for _, s := range u.SPNs {
			if strings.EqualFold(s, target) {
				return true
			}
		}
	}
	for _, c := range st.Computers {
		if strings.EqualFold(c.SAMAccountName, target) || strings.EqualFold(c.CN, target) {
			return true
		}
		for _, s := range c.SPNs {
			if strings.EqualFold(s, target) {
				return true
			}
		}
	}
	return false
}

func parseKerberosRequest(pkt []byte) (krbRequestInfo, error) {
	var info krbRequestInfo
	root, err := parseBERElement(pkt)
	if err != nil {
		return info, err
	}
	if root.Class != berClassApplication || (root.TagNumber != krbAppASReq && root.TagNumber != krbAppTGSReq) {
		return info, fmt.Errorf("unexpected Kerberos application tag %d", root.TagNumber)
	}
	info.MsgType = root.TagNumber

	if len(root.Children) == 0 || root.Children[0].TagByte != berTagSequence {
		return info, errors.New("missing KDC-REQ sequence")
	}
	kdcReq := root.Children[0]

	if pvnoElem := kdcReq.findContext(1); pvnoElem != nil && len(pvnoElem.Children) > 0 {
		if v, err := pvnoElem.Children[0].Int64(); err == nil {
			info.PVNO = int(v)
		}
	}
	if msgTypeElem := kdcReq.findContext(2); msgTypeElem != nil && len(msgTypeElem.Children) > 0 {
		if v, err := msgTypeElem.Children[0].Int64(); err == nil {
			info.MsgType = int(v)
		}
	}
	if padataWrap := kdcReq.findContext(3); padataWrap != nil && len(padataWrap.Children) > 0 {
		for _, pa := range padataWrap.Children[0].Children {
			if pt := pa.findContext(1); pt != nil && len(pt.Children) > 0 {
				if v, err := pt.Children[0].Int64(); err == nil && v == krbPATypeEncTimestamp {
					info.HasPreauth = true
				}
			}
		}
	}

	bodyWrap := kdcReq.findContext(4)
	if bodyWrap == nil || len(bodyWrap.Children) == 0 {
		return info, errors.New("missing KDC-REQ-BODY")
	}
	body := bodyWrap.Children[0]

	if cnameWrap := body.findContext(1); cnameWrap != nil && len(cnameWrap.Children) > 0 {
		info.CName = parsePrincipalName(cnameWrap.Children[0])
	}
	if realmWrap := body.findContext(2); realmWrap != nil && len(realmWrap.Children) > 0 {
		info.Realm = strings.TrimSpace(realmWrap.Children[0].String())
	}
	if snameWrap := body.findContext(3); snameWrap != nil && len(snameWrap.Children) > 0 {
		info.SName = parsePrincipalName(snameWrap.Children[0])
	}

	return info, nil
}

func parsePrincipalName(seq *berElem) []string {
	if seq == nil {
		return nil
	}
	nsWrap := seq.findContext(1)
	if nsWrap == nil || len(nsWrap.Children) == 0 {
		return nil
	}
	var out []string
	for _, item := range nsWrap.Children[0].Children {
		if s := strings.TrimSpace(item.String()); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func encodePrincipalName(nameType int, parts []string) []byte {
	strElems := make([][]byte, 0, len(parts))
	for _, p := range parts {
		strElems = append(strElems, encodeBERGeneralString(p))
	}
	return encodeBERSequence(
		encodeBERContextConstructed(0, encodeBERInt(int64(nameType))),
		encodeBERContextConstructed(1, encodeBERSequence(strElems...)),
	)
}

func encodePreauthMethodData(realm, principal string) []byte {
	salt := strings.ToUpper(realm) + principal
	etypeEntry := func(etype int, withSalt bool) []byte {
		fields := [][]byte{
			encodeBERContextConstructed(0, encodeBERInt(int64(etype))),
		}
		if withSalt {
			fields = append(fields, encodeBERContextConstructed(1, encodeBERGeneralString(salt)))
		}
		return encodeBERSequence(fields...)
	}

	etypeInfo2 := encodeBERSequence(
		etypeEntry(krbEtypeAES256CTS, true),
		etypeEntry(krbEtypeAES128CTS, true),
		etypeEntry(krbEtypeRC4HMAC, false),
	)

	paEncTS := encodeBERSequence(
		encodeBERContextConstructed(1, encodeBERInt(krbPATypeEncTimestamp)),
		encodeBERContextConstructed(2, encodeBEROctetBytes(nil)),
	)
	paEtypeInfo := encodeBERSequence(
		encodeBERContextConstructed(1, encodeBERInt(krbPATypeEtypeInfo2)),
		encodeBERContextConstructed(2, encodeBEROctetBytes(etypeInfo2)),
	)
	return encodeBERSequence(paEncTS, paEtypeInfo)
}

// encodeKRBError encodes an RFC 4120 KRB-ERROR ([APPLICATION 30] SEQUENCE).
func encodeKRBError(errCode int, realm string, cname, sname []string, etext string, edata []byte) []byte {
	now := time.Now().UTC()
	fields := [][]byte{
		encodeBERContextConstructed(0, encodeBERInt(krbVersion)),
		encodeBERContextConstructed(1, encodeBERInt(krbAppError)),
		encodeBERContextConstructed(4, encodeBERGeneralizedTime(now.Format("20060102150405Z"))),
		encodeBERContextConstructed(5, encodeBERInt(int64(now.Nanosecond()/1000))),
		encodeBERContextConstructed(6, encodeBERInt(int64(errCode))),
	}
	if len(cname) > 0 {
		fields = append(fields,
			encodeBERContextConstructed(7, encodeBERGeneralString(realm)),
			encodeBERContextConstructed(8, encodePrincipalName(krbNTPrincipal, cname)),
		)
	}
	if len(sname) == 0 {
		sname = []string{"krbtgt", realm}
	}
	fields = append(fields,
		encodeBERContextConstructed(9, encodeBERGeneralString(realm)),
		encodeBERContextConstructed(10, encodePrincipalName(krbNTSrvInst, sname)),
	)
	if etext != "" {
		fields = append(fields, encodeBERContextConstructed(11, encodeBERGeneralString(etext)))
	}
	if len(edata) > 0 {
		fields = append(fields, encodeBERContextConstructed(12, encodeBEROctetBytes(edata)))
	}

	return encodeBERAppConstructed(krbAppError, encodeBERSequence(fields...))
}

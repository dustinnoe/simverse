package netservices

import (
	"context"
	"crypto/md5"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const (
	tacacsMajorVersionMask byte = 0xF0
	tacacsMajorVersion     byte = 0xC0

	tacacsTypeAuthen byte = 1
	tacacsTypeAuthor byte = 2
	tacacsTypeAcct   byte = 3

	tacacsFlagUnencrypted byte = 0x01

	tacacsAuthenStatusPass    byte = 0x01
	tacacsAuthenStatusFail    byte = 0x02
	tacacsAuthenStatusGetUser byte = 0x04
	tacacsAuthenStatusGetPass byte = 0x05
	tacacsAuthenStatusError   byte = 0x07

	tacacsAuthenReplyNoEcho byte = 0x01

	tacacsAuthorStatusPassAdd byte = 0x01
	tacacsAuthorStatusFail    byte = 0x10

	tacacsAcctStatusSuccess byte = 0x01
	tacacsAcctStatusError   byte = 0x02
)

type tacacsHeader struct {
	Version   byte
	Type      byte
	SeqNo     byte
	Flags     byte
	SessionID uint32
	Length    uint32
}

func (t *Twin) handleTACACSConn(ctx context.Context, conn net.Conn) error {
	defer conn.Close()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	var (
		pendingUser   string
		awaitingField string // "user" | "pass"
	)

	for {
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		hdrBuf := make([]byte, 12)
		if _, err := io.ReadFull(conn, hdrBuf); err != nil {
			return nil
		}

		hdr := tacacsHeader{
			Version:   hdrBuf[0],
			Type:      hdrBuf[1],
			SeqNo:     hdrBuf[2],
			Flags:     hdrBuf[3],
			SessionID: binary.BigEndian.Uint32(hdrBuf[4:8]),
			Length:    binary.BigEndian.Uint32(hdrBuf[8:12]),
		}

		if (hdr.Version & tacacsMajorVersionMask) != tacacsMajorVersion {
			return fmt.Errorf("invalid tacacs+ major version 0x%02x", hdr.Version)
		}
		if hdr.Length > 65535 {
			return fmt.Errorf("tacacs+ body too large: %d", hdr.Length)
		}

		body := make([]byte, hdr.Length)
		if hdr.Length > 0 {
			if _, err := io.ReadFull(conn, body); err != nil {
				return nil
			}
		}

		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		secret := []byte(st.effectiveTACACSSecret())
		t.mu.Unlock()

		unencrypted := (hdr.Flags & tacacsFlagUnencrypted) != 0
		if !unencrypted && len(secret) > 0 && len(body) > 0 {
			body = tacacsObfuscate(hdr.SessionID, secret, hdr.Version, hdr.SeqNo, body)
		}

		var replyBody []byte
		switch hdr.Type {
		case tacacsTypeAuthen:
			replyBody = t.handleTACACSAuthen(ctx, hdr, body, &pendingUser, &awaitingField)
		case tacacsTypeAuthor:
			replyBody = t.handleTACACSAuthor(ctx, hdr, body)
		case tacacsTypeAcct:
			replyBody = t.handleTACACSAcct(ctx, conn.RemoteAddr(), hdr, body)
		default:
			replyBody = encodeTACACSAuthenReply(tacacsAuthenStatusError, 0, "Unsupported TACACS+ packet type", "")
		}

		replySeq := hdr.SeqNo + 1
		outBody := replyBody
		if !unencrypted && len(secret) > 0 && len(outBody) > 0 {
			outBody = tacacsObfuscate(hdr.SessionID, secret, hdr.Version, replySeq, outBody)
		}

		resp := make([]byte, 12+len(outBody))
		resp[0] = hdr.Version
		resp[1] = hdr.Type
		resp[2] = replySeq
		resp[3] = hdr.Flags
		binary.BigEndian.PutUint32(resp[4:8], hdr.SessionID)
		binary.BigEndian.PutUint32(resp[8:12], uint32(len(outBody)))
		copy(resp[12:], outBody)

		if _, err := conn.Write(resp); err != nil {
			return err
		}

		// Close single-exchange AUTHOR/ACCT or completed AUTHEN cleanly if client stops sending.
		if hdr.Type == tacacsTypeAuthor || hdr.Type == tacacsTypeAcct {
			continue
		}
	}
}

func (t *Twin) handleTACACSAuthen(ctx context.Context, hdr tacacsHeader, body []byte, pendingUser, awaitingField *string) []byte {
	if hdr.SeqNo == 1 {
		// RFC 8907 Section 5.1 AUTHEN START
		if len(body) < 8 {
			return encodeTACACSAuthenReply(tacacsAuthenStatusError, 0, "Malformed AUTHEN START", "")
		}
		authenType := body[2]
		userLen := int(body[4])
		portLen := int(body[5])
		remAddrLen := int(body[6])
		dataLen := int(body[7])
		if 8+userLen+portLen+remAddrLen+dataLen > len(body) {
			return encodeTACACSAuthenReply(tacacsAuthenStatusError, 0, "Truncated AUTHEN START", "")
		}
		off := 8
		user := string(body[off : off+userLen])
		off += userLen
		off += portLen
		off += remAddrLen
		data := string(body[off : off+dataLen])

		*pendingUser = user

		// PAP (2) or ASCII with inline password data.
		if authenType == 2 || (user != "" && data != "") {
			return t.verifyTACACSCredentials(ctx, hdr.SessionID, user, data)
		}
		if user == "" {
			*awaitingField = "user"
			return encodeTACACSAuthenReply(tacacsAuthenStatusGetUser, 0, "Username: ", "")
		}
		*awaitingField = "pass"
		return encodeTACACSAuthenReply(tacacsAuthenStatusGetPass, tacacsAuthenReplyNoEcho, "Password: ", "")
	}

	// RFC 8907 Section 5.3 AUTHEN CONTINUE
	if len(body) < 5 {
		return encodeTACACSAuthenReply(tacacsAuthenStatusError, 0, "Malformed AUTHEN CONTINUE", "")
	}
	userMsgLen := int(binary.BigEndian.Uint16(body[0:2]))
	if 5+userMsgLen > len(body) {
		return encodeTACACSAuthenReply(tacacsAuthenStatusError, 0, "Truncated AUTHEN CONTINUE", "")
	}
	userMsg := string(body[5 : 5+userMsgLen])

	if *awaitingField == "user" {
		*pendingUser = strings.TrimSpace(userMsg)
		*awaitingField = "pass"
		return encodeTACACSAuthenReply(tacacsAuthenStatusGetPass, tacacsAuthenReplyNoEcho, "Password: ", "")
	}

	*awaitingField = ""
	return t.verifyTACACSCredentials(ctx, hdr.SessionID, *pendingUser, userMsg)
}

func (t *Twin) verifyTACACSCredentials(ctx context.Context, sessionID uint32, username, password string) []byte {
	username = strings.TrimSpace(username)
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	user, ok := st.RADIUS.Users[username]
	t.mu.Unlock()

	if ok && user.isEnabled() && user.Password == password {
		t.emitEvent("auth", "info", "tacacs+", fmt.Sprintf("TACACS+ AUTHEN PASS for %q (session %d)", username, sessionID), map[string]any{
			"username":   username,
			"session_id": sessionID,
			"result":     "pass",
		})
		return encodeTACACSAuthenReply(tacacsAuthenStatusPass, 0, "Authentication succeeded", "")
	}

	t.emitEvent("auth", "warn", "tacacs+", fmt.Sprintf("TACACS+ AUTHEN FAIL for %q (session %d)", username, sessionID), map[string]any{
		"username":   username,
		"session_id": sessionID,
		"result":     "fail",
	})
	return encodeTACACSAuthenReply(tacacsAuthenStatusFail, 0, "Authentication failed", "")
}

func (t *Twin) handleTACACSAuthor(ctx context.Context, hdr tacacsHeader, body []byte) []byte {
	// RFC 8907 Section 6.1 AUTHOR REQUEST
	if len(body) < 8 {
		return encodeTACACSAuthorReply(tacacsAuthorStatusFail, "Malformed AUTHOR REQUEST", "", nil)
	}
	userLen := int(body[4])
	portLen := int(body[5])
	remAddrLen := int(body[6])
	argCnt := int(body[7])
	if 8+argCnt+userLen+portLen+remAddrLen > len(body) {
		return encodeTACACSAuthorReply(tacacsAuthorStatusFail, "Truncated AUTHOR REQUEST", "", nil)
	}
	off := 8 + argCnt
	user := strings.TrimSpace(string(body[off : off+userLen]))

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	aaaUser, ok := st.RADIUS.Users[user]
	t.mu.Unlock()

	if ok && aaaUser.isEnabled() {
		priv := aaaUser.PrivilegeLevel
		if priv <= 0 {
			priv = 1
		}
		replyArgs := []string{fmt.Sprintf("priv-lvl=%d", priv)}
		t.emitEvent("auth", "info", "tacacs+", fmt.Sprintf("TACACS+ AUTHOR PASS for %q (priv-lvl=%d)", user, priv), map[string]any{
			"username":        user,
			"session_id":      hdr.SessionID,
			"privilege_level": priv,
			"result":          "pass",
		})
		return encodeTACACSAuthorReply(tacacsAuthorStatusPassAdd, "Authorized", "", replyArgs)
	}

	t.emitEvent("auth", "warn", "tacacs+", fmt.Sprintf("TACACS+ AUTHOR FAIL for %q", user), map[string]any{
		"username":   user,
		"session_id": hdr.SessionID,
		"result":     "fail",
	})
	return encodeTACACSAuthorReply(tacacsAuthorStatusFail, "Authorization denied", "", nil)
}

func (t *Twin) handleTACACSAcct(ctx context.Context, remoteAddr net.Addr, hdr tacacsHeader, body []byte) []byte {
	// RFC 8907 Section 7.1 ACCT REQUEST
	if len(body) < 9 {
		return encodeTACACSAcctReply(tacacsAcctStatusError, "Malformed ACCT REQUEST", "")
	}
	acctFlags := body[0]
	userLen := int(body[5])
	portLen := int(body[6])
	remAddrLen := int(body[7])
	argCnt := int(body[8])
	if 9+argCnt+userLen+portLen+remAddrLen > len(body) {
		return encodeTACACSAcctReply(tacacsAcctStatusError, "Truncated ACCT REQUEST", "")
	}

	argLens := body[9 : 9+argCnt]
	off := 9 + argCnt
	user := strings.TrimSpace(string(body[off : off+userLen]))
	off += userLen
	off += portLen
	remAddr := string(body[off : off+remAddrLen])
	off += remAddrLen

	var args []string
	for _, al := range argLens {
		if off+int(al) > len(body) {
			break
		}
		args = append(args, string(body[off:off+int(al)]))
		off += int(al)
	}

	statusType := "Watchdog"
	switch {
	case (acctFlags & 0x02) != 0:
		statusType = "Start"
	case (acctFlags & 0x04) != 0:
		statusType = "Stop"
	}

	nasIP := ""
	if remoteAddr != nil {
		nasIP = remoteAddr.String()
		if h, _, err := net.SplitHostPort(nasIP); err == nil {
			nasIP = h
		}
	}

	cmdStr := strings.Join(args, " ")

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	st.RADIUS.AcctSeq++
	rec := AccountingSession{
		ID:             fmt.Sprintf("acct-%06d", st.RADIUS.AcctSeq),
		Protocol:       "tacacs+",
		SessionID:      fmt.Sprintf("%08x", hdr.SessionID),
		Username:       user,
		StatusType:     statusType,
		NASIP:          nasIP,
		CallingStation: remAddr,
		Command:        cmdStr,
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
	}
	st.RADIUS.Accounting = append(st.RADIUS.Accounting, rec)
	const maxAcct = 500
	if len(st.RADIUS.Accounting) > maxAcct {
		st.RADIUS.Accounting = st.RADIUS.Accounting[len(st.RADIUS.Accounting)-maxAcct:]
	}
	_ = t.saveStateLocked(ctx, st)
	t.mu.Unlock()

	t.emitEvent("audit", "info", "tacacs+", fmt.Sprintf("TACACS+ ACCT (%s) for %q", statusType, user), map[string]any{
		"username":    user,
		"session_id":  fmt.Sprintf("%08x", hdr.SessionID),
		"status_type": statusType,
		"command":     cmdStr,
		"nas_ip":      nasIP,
	})

	return encodeTACACSAcctReply(tacacsAcctStatusSuccess, "Accounting recorded", "")
}

func encodeTACACSAuthenReply(status, flags byte, serverMsg, data string) []byte {
	buf := make([]byte, 6+len(serverMsg)+len(data))
	buf[0] = status
	buf[1] = flags
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(serverMsg)))
	binary.BigEndian.PutUint16(buf[4:6], uint16(len(data)))
	copy(buf[6:], serverMsg)
	copy(buf[6+len(serverMsg):], data)
	return buf
}

func encodeTACACSAuthorReply(status byte, serverMsg, data string, args []string) []byte {
	argBytes := 0
	for _, a := range args {
		argBytes += len(a)
	}
	buf := make([]byte, 6+len(args)+len(serverMsg)+len(data)+argBytes)
	buf[0] = status
	buf[1] = byte(len(args))
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(serverMsg)))
	binary.BigEndian.PutUint16(buf[4:6], uint16(len(data)))
	pos := 6
	for _, a := range args {
		buf[pos] = byte(len(a))
		pos++
	}
	copy(buf[pos:], serverMsg)
	pos += len(serverMsg)
	copy(buf[pos:], data)
	pos += len(data)
	for _, a := range args {
		copy(buf[pos:], a)
		pos += len(a)
	}
	return buf
}

func encodeTACACSAcctReply(status byte, serverMsg, data string) []byte {
	buf := make([]byte, 5+len(serverMsg)+len(data))
	binary.BigEndian.PutUint16(buf[0:2], uint16(len(serverMsg)))
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(data)))
	buf[4] = status
	copy(buf[5:], serverMsg)
	copy(buf[5+len(serverMsg):], data)
	return buf
}

// tacacsObfuscate applies the symmetric RFC 8907 Section 4.5 MD5 pseudo-pad XOR to body.
func tacacsObfuscate(sessionID uint32, key []byte, version, seqNo byte, body []byte) []byte {
	out := make([]byte, len(body))
	var sid [4]byte
	binary.BigEndian.PutUint32(sid[:], sessionID)

	var prev []byte
	for off := 0; off < len(body); off += 16 {
		h := md5.New()
		h.Write(sid[:])
		h.Write(key)
		h.Write([]byte{version, seqNo})
		if len(prev) > 0 {
			h.Write(prev)
		}
		pad := h.Sum(nil)
		prev = pad
		for j := 0; j < 16 && off+j < len(body); j++ {
			out[off+j] = body[off+j] ^ pad[j]
		}
	}
	return out
}

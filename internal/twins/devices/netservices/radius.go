package netservices

import (
	"context"
	"crypto/md5"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	radiusCodeAccessRequest      byte = 1
	radiusCodeAccessAccept       byte = 2
	radiusCodeAccessReject       byte = 3
	radiusCodeAccountingRequest  byte = 4
	radiusCodeAccountingResponse byte = 5

	radiusAttrUserName         byte = 1
	radiusAttrUserPassword     byte = 2
	radiusAttrNASIPAddress     byte = 4
	radiusAttrServiceType      byte = 6
	radiusAttrFilterID         byte = 11
	radiusAttrReplyMessage     byte = 18
	radiusAttrCallingStationID byte = 31
	radiusAttrNASIdentifier    byte = 32
	radiusAttrAcctStatusType   byte = 40
	radiusAttrAcctInputOctets  byte = 42
	radiusAttrAcctOutputOctets byte = 43
	radiusAttrAcctSessionID    byte = 44
	radiusAttrAcctSessionTime  byte = 46
)

type radiusAttr struct {
	Type  byte
	Value []byte
}

type radiusPacket struct {
	Code          byte
	Identifier    byte
	Authenticator [16]byte
	Attrs         []radiusAttr
}

func (p *radiusPacket) getString(attrType byte) string {
	for _, a := range p.Attrs {
		if a.Type == attrType {
			return string(a.Value)
		}
	}
	return ""
}

func (p *radiusPacket) getBytes(attrType byte) []byte {
	for _, a := range p.Attrs {
		if a.Type == attrType {
			return a.Value
		}
	}
	return nil
}

func (p *radiusPacket) getUint32(attrType byte) uint32 {
	for _, a := range p.Attrs {
		if a.Type == attrType && len(a.Value) == 4 {
			return binary.BigEndian.Uint32(a.Value)
		}
	}
	return 0
}

func (p *radiusPacket) getIPv4(attrType byte) string {
	for _, a := range p.Attrs {
		if a.Type == attrType && len(a.Value) == 4 {
			return net.IP(a.Value).String()
		}
	}
	return ""
}

func parseRADIUSPacket(raw []byte) (*radiusPacket, error) {
	if len(raw) < 20 {
		return nil, fmt.Errorf("radius packet too short: %d bytes", len(raw))
	}
	pktLen := int(binary.BigEndian.Uint16(raw[2:4]))
	if pktLen < 20 || pktLen > len(raw) || pktLen > 4096 {
		return nil, fmt.Errorf("invalid radius packet length %d (received %d)", pktLen, len(raw))
	}

	pkt := &radiusPacket{
		Code:       raw[0],
		Identifier: raw[1],
	}
	copy(pkt.Authenticator[:], raw[4:20])

	pos := 20
	for pos < pktLen {
		if pos+2 > pktLen {
			return nil, fmt.Errorf("truncated radius attribute header at offset %d", pos)
		}
		aType := raw[pos]
		aLen := int(raw[pos+1])
		if aLen < 2 || pos+aLen > pktLen {
			return nil, fmt.Errorf("invalid radius attribute length %d at offset %d", aLen, pos)
		}
		val := make([]byte, aLen-2)
		copy(val, raw[pos+2:pos+aLen])
		pkt.Attrs = append(pkt.Attrs, radiusAttr{Type: aType, Value: val})
		pos += aLen
	}
	return pkt, nil
}

// encodeRADIUSResponse encodes a RADIUS reply and computes the RFC 2865 / RFC 2866
// MD5 Response Authenticator over Code || ID || Length || RequestAuth || Attrs || Secret.
func encodeRADIUSResponse(code, id byte, reqAuth [16]byte, secret []byte, attrs []radiusAttr) []byte {
	totalLen := 20
	for _, a := range attrs {
		val := a.Value
		if len(val) > 253 {
			val = val[:253]
		}
		totalLen += 2 + len(val)
	}
	buf := make([]byte, totalLen)
	buf[0] = code
	buf[1] = id
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	copy(buf[4:20], reqAuth[:])

	pos := 20
	for _, a := range attrs {
		val := a.Value
		if len(val) > 253 {
			val = val[:253]
		}
		buf[pos] = a.Type
		buf[pos+1] = byte(2 + len(val))
		copy(buf[pos+2:], val)
		pos += 2 + len(val)
	}

	h := md5.New()
	h.Write(buf)
	h.Write(secret)
	sum := h.Sum(nil)
	copy(buf[4:20], sum[:16])
	return buf
}

// decryptRADIUSPassword decrypts an RFC 2865 Section 5.2 PAP User-Password attribute.
func decryptRADIUSPassword(secret []byte, reqAuth [16]byte, enc []byte) (string, error) {
	if len(enc) == 0 || len(enc)%16 != 0 || len(enc) > 128 {
		return "", fmt.Errorf("invalid PAP User-Password length %d", len(enc))
	}
	plain := make([]byte, len(enc))
	prev := reqAuth[:]
	for i := 0; i < len(enc); i += 16 {
		h := md5.New()
		h.Write(secret)
		h.Write(prev)
		b := h.Sum(nil)
		for j := 0; j < 16; j++ {
			plain[i+j] = enc[i+j] ^ b[j]
		}
		prev = enc[i : i+16]
	}
	// Strip trailing NUL padding bytes.
	end := len(plain)
	for end > 0 && plain[end-1] == 0 {
		end--
	}
	return string(plain[:end]), nil
}

// encryptRADIUSPassword encrypts a plaintext password into an RFC 2865 PAP User-Password value.
func encryptRADIUSPassword(secret []byte, reqAuth [16]byte, password string) []byte {
	raw := []byte(password)
	paddedLen := ((len(raw) + 15) / 16) * 16
	if paddedLen == 0 {
		paddedLen = 16
	}
	if paddedLen > 128 {
		paddedLen = 128
		raw = raw[:128]
	}
	padded := make([]byte, paddedLen)
	copy(padded, raw)

	enc := make([]byte, paddedLen)
	prev := reqAuth[:]
	for i := 0; i < paddedLen; i += 16 {
		h := md5.New()
		h.Write(secret)
		h.Write(prev)
		b := h.Sum(nil)
		for j := 0; j < 16; j++ {
			enc[i+j] = padded[i+j] ^ b[j]
		}
		prev = enc[i : i+16]
	}
	return enc
}

func (t *Twin) handleRADIUSPacket(ctx context.Context, port uint16, remoteAddr net.Addr, raw []byte) ([]byte, error) {
	pkt, err := parseRADIUSPacket(raw)
	if err != nil {
		return nil, err
	}

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	secret := []byte(st.effectiveRADIUSSecret())
	t.mu.Unlock()

	nasIP := pkt.getIPv4(radiusAttrNASIPAddress)
	if nasIP == "" && remoteAddr != nil {
		nasIP = remoteAddr.String()
		if h, _, splitErr := net.SplitHostPort(nasIP); splitErr == nil {
			nasIP = h
		}
	}
	nasID := pkt.getString(radiusAttrNASIdentifier)

	switch pkt.Code {
	case radiusCodeAccessRequest:
		username := strings.TrimSpace(pkt.getString(radiusAttrUserName))
		encPass := pkt.getBytes(radiusAttrUserPassword)
		password, decErr := decryptRADIUSPassword(secret, pkt.Authenticator, encPass)

		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		user, exists := cur.RADIUS.Users[username]
		t.mu.Unlock()

		if decErr == nil && exists && user.isEnabled() && user.Password == password {
			replyMsg := user.ReplyMessage
			if replyMsg == "" {
				replyMsg = fmt.Sprintf("Access granted for %s", username)
			}
			filterID := user.FilterID
			if filterID == "" {
				filterID = "corp-default"
			}
			attrs := []radiusAttr{
				{Type: radiusAttrReplyMessage, Value: []byte(replyMsg)},
				{Type: radiusAttrFilterID, Value: []byte(filterID)},
			}
			t.emitEvent("auth", "info", "radius", fmt.Sprintf("RADIUS Access-Accept for %q from NAS %s", username, nasIP), map[string]any{
				"username":  username,
				"nas_ip":    nasIP,
				"nas_id":    nasID,
				"filter_id": filterID,
				"result":    "accept",
				"port":      port,
			})
			return encodeRADIUSResponse(radiusCodeAccessAccept, pkt.Identifier, pkt.Authenticator, secret, attrs), nil
		}

		reason := "invalid_credentials"
		if decErr != nil {
			reason = "invalid_password_attribute"
		} else if !exists {
			reason = "unknown_user"
		} else if !user.isEnabled() {
			reason = "user_disabled"
		}
		attrs := []radiusAttr{
			{Type: radiusAttrReplyMessage, Value: []byte("Authentication failed")},
		}
		t.emitEvent("auth", "warn", "radius", fmt.Sprintf("RADIUS Access-Reject for %q from NAS %s (%s)", username, nasIP, reason), map[string]any{
			"username": username,
			"nas_ip":   nasIP,
			"nas_id":   nasID,
			"result":   "reject",
			"reason":   reason,
			"port":     port,
		})
		return encodeRADIUSResponse(radiusCodeAccessReject, pkt.Identifier, pkt.Authenticator, secret, attrs), nil

	case radiusCodeAccountingRequest:
		username := strings.TrimSpace(pkt.getString(radiusAttrUserName))
		sessionID := pkt.getString(radiusAttrAcctSessionID)
		statusCode := pkt.getUint32(radiusAttrAcctStatusType)
		statusName := radiusAcctStatusName(statusCode)
		inOctets := pkt.getUint32(radiusAttrAcctInputOctets)
		outOctets := pkt.getUint32(radiusAttrAcctOutputOctets)
		sessTime := pkt.getUint32(radiusAttrAcctSessionTime)
		callingStation := pkt.getString(radiusAttrCallingStationID)

		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		cur.RADIUS.AcctSeq++
		rec := AccountingSession{
			ID:             fmt.Sprintf("acct-%06d", cur.RADIUS.AcctSeq),
			Protocol:       "radius",
			SessionID:      sessionID,
			Username:       username,
			StatusType:     statusName,
			NASIP:          nasIP,
			NASIdentifier:  nasID,
			CallingStation: callingStation,
			InputOctets:    inOctets,
			OutputOctets:   outOctets,
			SessionTime:    sessTime,
			Timestamp:      time.Now().UTC().Format(time.RFC3339),
		}
		cur.RADIUS.Accounting = append(cur.RADIUS.Accounting, rec)
		const maxAcct = 500
		if len(cur.RADIUS.Accounting) > maxAcct {
			cur.RADIUS.Accounting = cur.RADIUS.Accounting[len(cur.RADIUS.Accounting)-maxAcct:]
		}
		_ = t.saveStateLocked(ctx, cur)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "radius", fmt.Sprintf("RADIUS Accounting-Request (%s) for %q session %s", statusName, username, sessionID), map[string]any{
			"username":      username,
			"session_id":    sessionID,
			"status_type":   statusName,
			"nas_ip":        nasIP,
			"nas_id":        nasID,
			"input_octets":  inOctets,
			"output_octets": outOctets,
			"session_time":  sessTime,
			"port":          port,
		})

		return encodeRADIUSResponse(radiusCodeAccountingResponse, pkt.Identifier, pkt.Authenticator, secret, nil), nil

	default:
		return nil, fmt.Errorf("unsupported radius packet code %d", pkt.Code)
	}
}

func radiusAcctStatusName(code uint32) string {
	switch code {
	case 1:
		return "Start"
	case 2:
		return "Stop"
	case 3:
		return "Interim-Update"
	case 7:
		return "Accounting-On"
	case 8:
		return "Accounting-Off"
	default:
		return fmt.Sprintf("Type-%d", code)
	}
}

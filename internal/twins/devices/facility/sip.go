package facility

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	sipAllowHeader = "INVITE, ACK, CANCEL, OPTIONS, BYE, REGISTER"
	maxSIPHeaders  = 64 * 1024
	maxSIPBody     = 256 * 1024
)

type sipRequest struct {
	Method        string
	RequestURI    string
	Version       string
	Vias          []string
	Headers       map[string]string // lowercase canonical header name -> value
	Body          string
	ContentLength int
}

// HandleCustomUDP implements core.CustomUDPTwin for SIP over UDP (:5060/udp).
func (t *Twin) HandleCustomUDP(ctx context.Context, _ uint16, remoteAddr net.Addr, pkt []byte) ([]byte, error) {
	if len(strings.TrimSpace(string(pkt))) == 0 {
		return nil, nil
	}
	req, err := parseSIPRequest(string(pkt))
	if err != nil {
		return []byte(buildSimpleSIPResponse(400, "Bad Request", nil, "")), nil
	}
	remote := ""
	if remoteAddr != nil {
		remote = remoteAddr.String()
	}
	resp := t.handleSIPRequest(ctx, "udp", remote, req)
	if resp == "" {
		return nil, nil
	}
	return []byte(resp), nil
}

// HandleCustomTCP implements core.CustomTCPTwin for SIP over TCP (:5060/tcp).
func (t *Twin) HandleCustomTCP(ctx context.Context, _ uint16, conn net.Conn) error {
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

	reader := bufio.NewReader(conn)
	remote := ""
	if conn.RemoteAddr() != nil {
		remote = conn.RemoteAddr().String()
	}

	for {
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		rawMsg, err := readSIPTCPMessage(reader)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				return nil
			}
			return err
		}
		if strings.TrimSpace(rawMsg) == "" {
			continue
		}
		req, parseErr := parseSIPRequest(rawMsg)
		var resp string
		if parseErr != nil {
			resp = buildSimpleSIPResponse(400, "Bad Request", nil, "")
		} else {
			resp = t.handleSIPRequest(ctx, "tcp", remote, req)
		}
		if resp != "" {
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.WriteString(conn, resp); err != nil {
				return err
			}
		}
	}
}

func readSIPTCPMessage(r *bufio.Reader) (string, error) {
	var hdrBuf strings.Builder
	contentLen := 0
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			if hdrBuf.Len() > 0 && errors.Is(err, io.EOF) {
				return hdrBuf.String(), nil
			}
			return "", err
		}
		// Skip leading CRLF keepalives before request line.
		if hdrBuf.Len() == 0 && strings.TrimSpace(line) == "" {
			continue
		}
		hdrBuf.WriteString(line)
		if hdrBuf.Len() > maxSIPHeaders {
			return "", fmt.Errorf("SIP header exceeds %d bytes", maxSIPHeaders)
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			break
		}
		if colon := strings.IndexByte(trimmed, ':'); colon > 0 {
			name := canonicalSIPHeaderName(trimmed[:colon])
			if name == "content-length" {
				if n, convErr := strconv.Atoi(strings.TrimSpace(trimmed[colon+1:])); convErr == nil && n > 0 {
					contentLen = n
				}
			}
		}
	}
	if contentLen > maxSIPBody {
		return "", fmt.Errorf("SIP body exceeds %d bytes", maxSIPBody)
	}
	if contentLen > 0 {
		body := make([]byte, contentLen)
		if _, err := io.ReadFull(r, body); err != nil {
			return "", err
		}
		hdrBuf.Write(body)
	}
	return hdrBuf.String(), nil
}

func parseSIPRequest(raw string) (*sipRequest, error) {
	var head, body string
	if idx := strings.Index(raw, "\r\n\r\n"); idx >= 0 {
		head = raw[:idx]
		body = raw[idx+4:]
	} else if idx := strings.Index(raw, "\n\n"); idx >= 0 {
		head = raw[:idx]
		body = raw[idx+2:]
	} else {
		head = raw
	}

	head = strings.ReplaceAll(head, "\r\n", "\n")
	lines := strings.Split(head, "\n")
	if len(lines) == 0 {
		return nil, fmt.Errorf("empty SIP message")
	}

	reqLine := strings.TrimSpace(lines[0])
	parts := strings.Fields(reqLine)
	if len(parts) < 3 || !strings.HasPrefix(strings.ToUpper(parts[2]), "SIP/") {
		return nil, fmt.Errorf("invalid SIP request line %q", reqLine)
	}

	req := &sipRequest{
		Method:     strings.ToUpper(parts[0]),
		RequestURI: parts[1],
		Version:    strings.ToUpper(parts[2]),
		Headers:    make(map[string]string),
		Body:       body,
	}

	for _, ln := range lines[1:] {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		colon := strings.IndexByte(ln, ':')
		if colon <= 0 {
			continue
		}
		name := canonicalSIPHeaderName(ln[:colon])
		val := strings.TrimSpace(ln[colon+1:])
		if name == "via" {
			req.Vias = append(req.Vias, val)
		}
		if _, exists := req.Headers[name]; !exists {
			req.Headers[name] = val
		}
		if name == "content-length" {
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				req.ContentLength = n
			}
		}
	}
	return req, nil
}

func canonicalSIPHeaderName(raw string) string {
	n := strings.ToLower(strings.TrimSpace(raw))
	switch n {
	case "v":
		return "via"
	case "f":
		return "from"
	case "t":
		return "to"
	case "i":
		return "call-id"
	case "m":
		return "contact"
	case "l":
		return "content-length"
	case "c":
		return "content-type"
	default:
		return n
	}
}

func (t *Twin) handleSIPRequest(ctx context.Context, transport, remoteAddr string, req *sipRequest) string {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	serverUA := st.SIPServer
	if serverUA == "" {
		serverUA = st.Model
	}
	localHost := t.ip.String()
	if !t.ip.IsValid() {
		localHost = st.Hostname
	}

	switch req.Method {
	case "OPTIONS":
		extra := []string{
			"Allow: " + sipAllowHeader,
			"Accept: application/sdp",
			fmt.Sprintf("Contact: <sip:%s:5060>", localHost),
		}
		return buildSIPResponse(200, "OK", req, serverUA, extra, "", "")

	case "REGISTER":
		return t.handleSIPRegister(ctx, transport, remoteAddr, req, serverUA)

	case "INVITE":
		return t.handleSIPInvite(ctx, transport, remoteAddr, req, serverUA, localHost)

	case "ACK":
		callID := req.Headers["call-id"]
		if callID != "" {
			t.mu.Lock()
			cur := t.loadStateLocked(ctx)
			for i := range cur.Calls {
				if cur.Calls[i].CallID == callID && cur.Calls[i].State == "active" {
					cur.Calls[i].State = "established"
					_ = t.saveStateLocked(ctx, cur)
					break
				}
			}
			t.mu.Unlock()
		}
		return "" // RFC 3261: ACK never receives a response

	case "BYE":
		return t.handleSIPBye(ctx, transport, remoteAddr, req, serverUA)

	case "CANCEL":
		return t.handleSIPCancel(ctx, transport, remoteAddr, req, serverUA)

	default:
		extra := []string{"Allow: " + sipAllowHeader}
		return buildSIPResponse(405, "Method Not Allowed", req, serverUA, extra, "", "")
	}
}

func (t *Twin) handleSIPRegister(ctx context.Context, transport, remoteAddr string, req *sipRequest, serverUA string) string {
	extID := extractSIPUser(req.Headers["to"])
	if extID == "" {
		extID = extractSIPUser(req.Headers["from"])
	}
	if extID == "" {
		return buildSIPResponse(400, "Bad Request", req, serverUA, nil, "", "")
	}

	contactRaw := req.Headers["contact"]
	contactURI := extractSIPURI(contactRaw)
	if contactURI == "" && contactRaw != "*" {
		if remoteAddr != "" {
			contactURI = fmt.Sprintf("sip:%s@%s", extID, remoteAddr)
		} else {
			contactURI = fmt.Sprintf("sip:%s@%s:5060", extID, t.ip.String())
		}
	}

	expires := parseSIPExpires(req.Headers["expires"], contactRaw)
	unregister := expires == 0 || strings.TrimSpace(contactRaw) == "*"
	ua := req.Headers["user-agent"]
	now := time.Now().UTC().Format(time.RFC3339)

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	idx := -1
	for i := range st.Extensions {
		if strings.EqualFold(st.Extensions[i].Extension, extID) {
			idx = i
			break
		}
	}
	if unregister {
		if idx >= 0 {
			st.Extensions[idx].Registered = false
			st.Extensions[idx].Status = "unregistered"
			st.Extensions[idx].Contact = ""
			st.Extensions[idx].Expires = 0
		}
	} else {
		rec := SIPExtension{
			Extension:    extID,
			DisplayName:  extractSIPDisplayName(req.Headers["from"], extID),
			Status:       "registered",
			Registered:   true,
			Contact:      contactURI,
			UserAgent:    ua,
			RemoteAddr:   remoteAddr,
			Expires:      expires,
			RegisteredAt: now,
		}
		if idx >= 0 {
			if st.Extensions[idx].DisplayName != "" && rec.DisplayName == extID {
				rec.DisplayName = st.Extensions[idx].DisplayName
			}
			st.Extensions[idx] = rec
		} else {
			st.Extensions = append(st.Extensions, rec)
		}
	}
	_ = t.saveStateLocked(ctx, st)
	t.mu.Unlock()

	action := "register"
	msg := fmt.Sprintf("SIP extension %s registered contact %s (expires=%ds)", extID, contactURI, expires)
	if unregister {
		action = "unregister"
		msg = fmt.Sprintf("SIP extension %s unregistered", extID)
	}
	t.emitTelemetry("voip", "info", "sip", msg, map[string]any{
		"profile":     st.Profile,
		"action":      action,
		"extension":   extID,
		"contact":     contactURI,
		"expires":     expires,
		"user_agent":  ua,
		"transport":   transport,
		"remote_addr": remoteAddr,
	})

	var extra []string
	if !unregister && contactURI != "" {
		extra = append(extra, fmt.Sprintf("Contact: <%s>;expires=%d", contactURI, expires))
	}
	extra = append(extra, fmt.Sprintf("Expires: %d", expires))
	return buildSIPResponse(200, "OK", req, serverUA, extra, "", "")
}

func (t *Twin) handleSIPInvite(ctx context.Context, transport, remoteAddr string, req *sipRequest, serverUA, localHost string) string {
	callID := req.Headers["call-id"]
	if callID == "" {
		return buildSIPResponse(400, "Bad Request", req, serverUA, nil, "", "")
	}
	caller := extractSIPURI(req.Headers["from"])
	if caller == "" {
		caller = req.Headers["from"]
	}
	callee := extractSIPURI(req.Headers["to"])
	if callee == "" {
		callee = req.RequestURI
	}
	now := time.Now().UTC().Format(time.RFC3339)

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	updated := false
	for i := range st.Calls {
		if st.Calls[i].CallID == callID {
			st.Calls[i].State = "active"
			st.Calls[i].EndedAt = ""
			updated = true
			break
		}
	}
	if !updated {
		st.Calls = append(st.Calls, SIPCall{
			CallID:     callID,
			Caller:     caller,
			Callee:     callee,
			State:      "active",
			Transport:  transport,
			RemoteAddr: remoteAddr,
			StartedAt:  now,
		})
		if len(st.Calls) > 100 {
			st.Calls = st.Calls[len(st.Calls)-100:]
		}
	}
	_ = t.saveStateLocked(ctx, st)
	t.mu.Unlock()

	t.emitTelemetry("voip", "info", "sip",
		fmt.Sprintf("SIP call INVITE started: call_id=%s from=%s to=%s", callID, caller, callee),
		map[string]any{
			"profile":     st.Profile,
			"action":      "call_started",
			"call_id":     callID,
			"caller":      caller,
			"callee":      callee,
			"transport":   transport,
			"remote_addr": remoteAddr,
		},
	)

	sdp := strings.Join([]string{
		"v=0",
		fmt.Sprintf("o=simverse 1000 1000 IN IP4 %s", localHost),
		"s=Simverse VoIP Session",
		fmt.Sprintf("c=IN IP4 %s", localHost),
		"t=0 0",
		"m=audio 10000 RTP/AVP 0 8",
		"a=rtpmap:0 PCMU/8000",
		"a=rtpmap:8 PCMA/8000",
		"a=sendrecv",
		"",
	}, "\r\n")

	extra := []string{
		fmt.Sprintf("Contact: <sip:%s:5060>", localHost),
		"Allow: " + sipAllowHeader,
	}
	return buildSIPResponse(200, "OK", req, serverUA, extra, "application/sdp", sdp)
}

func (t *Twin) handleSIPBye(ctx context.Context, transport, remoteAddr string, req *sipRequest, serverUA string) string {
	callID := req.Headers["call-id"]
	if callID == "" {
		return buildSIPResponse(400, "Bad Request", req, serverUA, nil, "", "")
	}
	now := time.Now().UTC().Format(time.RFC3339)

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	found := false
	var caller, callee string
	for i := range st.Calls {
		if st.Calls[i].CallID == callID {
			found = true
			caller = st.Calls[i].Caller
			callee = st.Calls[i].Callee
			st.Calls[i].State = "terminated"
			st.Calls[i].EndedAt = now
			break
		}
	}
	if found {
		_ = t.saveStateLocked(ctx, st)
	}
	t.mu.Unlock()

	if !found {
		return buildSIPResponse(481, "Call/Transaction Does Not Exist", req, serverUA, nil, "", "")
	}

	t.emitTelemetry("voip", "info", "sip",
		fmt.Sprintf("SIP call BYE terminated: call_id=%s", callID),
		map[string]any{
			"profile":     st.Profile,
			"action":      "call_ended",
			"call_id":     callID,
			"caller":      caller,
			"callee":      callee,
			"transport":   transport,
			"remote_addr": remoteAddr,
		},
	)
	return buildSIPResponse(200, "OK", req, serverUA, nil, "", "")
}

func (t *Twin) handleSIPCancel(ctx context.Context, transport, remoteAddr string, req *sipRequest, serverUA string) string {
	callID := req.Headers["call-id"]
	if callID == "" {
		return buildSIPResponse(400, "Bad Request", req, serverUA, nil, "", "")
	}
	now := time.Now().UTC().Format(time.RFC3339)

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	found := false
	for i := range st.Calls {
		if st.Calls[i].CallID == callID {
			found = true
			st.Calls[i].State = "cancelled"
			st.Calls[i].EndedAt = now
			break
		}
	}
	if found {
		_ = t.saveStateLocked(ctx, st)
	}
	t.mu.Unlock()

	if !found {
		return buildSIPResponse(481, "Call/Transaction Does Not Exist", req, serverUA, nil, "", "")
	}

	t.emitTelemetry("voip", "info", "sip",
		fmt.Sprintf("SIP call CANCELLED: call_id=%s", callID),
		map[string]any{
			"profile":     st.Profile,
			"action":      "call_cancelled",
			"call_id":     callID,
			"transport":   transport,
			"remote_addr": remoteAddr,
		},
	)
	return buildSIPResponse(200, "OK", req, serverUA, nil, "", "")
}

func buildSIPResponse(code int, reason string, req *sipRequest, serverUA string, extraHeaders []string, contentType, body string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "SIP/2.0 %d %s\r\n", code, reason)
	if req != nil {
		for _, via := range req.Vias {
			fmt.Fprintf(&b, "Via: %s\r\n", via)
		}
		if v := req.Headers["from"]; v != "" {
			fmt.Fprintf(&b, "From: %s\r\n", v)
		}
		if v := req.Headers["to"]; v != "" {
			if !strings.Contains(strings.ToLower(v), ";tag=") {
				v = v + ";tag=" + sipTag(req.Headers["call-id"]+v)
			}
			fmt.Fprintf(&b, "To: %s\r\n", v)
		}
		if v := req.Headers["call-id"]; v != "" {
			fmt.Fprintf(&b, "Call-ID: %s\r\n", v)
		}
		if v := req.Headers["cseq"]; v != "" {
			fmt.Fprintf(&b, "CSeq: %s\r\n", v)
		}
	}
	if serverUA != "" {
		fmt.Fprintf(&b, "Server: %s\r\n", serverUA)
		fmt.Fprintf(&b, "User-Agent: %s\r\n", serverUA)
	}
	for _, h := range extraHeaders {
		if strings.TrimSpace(h) != "" {
			fmt.Fprintf(&b, "%s\r\n", h)
		}
	}
	if contentType != "" {
		fmt.Fprintf(&b, "Content-Type: %s\r\n", contentType)
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n", len(body))
	if body != "" {
		b.WriteString(body)
	}
	return b.String()
}

func buildSimpleSIPResponse(code int, reason string, req *sipRequest, serverUA string) string {
	return buildSIPResponse(code, reason, req, serverUA, nil, "", "")
}

func sipTag(seed string) string {
	h := sha256.Sum256([]byte("simverse:sip:" + seed))
	return hex.EncodeToString(h[:4])
}

func extractSIPURI(header string) string {
	header = strings.TrimSpace(header)
	if header == "" {
		return ""
	}
	if start := strings.IndexByte(header, '<'); start >= 0 {
		if end := strings.IndexByte(header[start+1:], '>'); end > 0 {
			return strings.TrimSpace(header[start+1 : start+1+end])
		}
	}
	if semi := strings.IndexByte(header, ';'); semi >= 0 {
		header = header[:semi]
	}
	return strings.TrimSpace(header)
}

func extractSIPUser(header string) string {
	uri := extractSIPURI(header)
	if uri == "" {
		return ""
	}
	low := strings.ToLower(uri)
	switch {
	case strings.HasPrefix(low, "sip:"):
		uri = uri[4:]
	case strings.HasPrefix(low, "sips:"):
		uri = uri[5:]
	}
	if at := strings.IndexByte(uri, '@'); at > 0 {
		return strings.TrimSpace(uri[:at])
	}
	return ""
}

func extractSIPDisplayName(header, fallback string) string {
	header = strings.TrimSpace(header)
	if lt := strings.IndexByte(header, '<'); lt > 0 {
		disp := strings.TrimSpace(strings.Trim(header[:lt], `"`))
		if disp != "" {
			return disp
		}
	}
	return fallback
}

func parseSIPExpires(expiresHdr, contactHdr string) int {
	if s := strings.TrimSpace(expiresHdr); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n >= 0 {
			return n
		}
	}
	low := strings.ToLower(contactHdr)
	if idx := strings.Index(low, "expires="); idx >= 0 {
		rest := contactHdr[idx+len("expires="):]
		if semi := strings.IndexAny(rest, ";, \t>"); semi >= 0 {
			rest = rest[:semi]
		}
		if n, err := strconv.Atoi(strings.TrimSpace(rest)); err == nil && n >= 0 {
			return n
		}
	}
	return 3600
}

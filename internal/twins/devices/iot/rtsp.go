package iot

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

type rtspSession struct {
	ID         string
	URI        string
	Transport  string
	Playing    bool
	CreatedAt  time.Time
}

func (t *Twin) handleRTSPConn(ctx context.Context, conn net.Conn) error {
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

	for {
		method, uri, headers, _, err := readRTSPRequest(reader)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return err
		}

		cseq := headers["cseq"]
		if cseq == "" {
			cseq = "0"
		}

		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		t.mu.Unlock()

		var resp string
		switch strings.ToUpper(method) {
		case "OPTIONS":
			resp = buildRTSPResponse(200, "OK", cseq, st.RTSPServer, map[string]string{
				"Public": "OPTIONS, DESCRIBE, SETUP, PLAY, PAUSE, TEARDOWN, GET_PARAMETER",
			}, "")

		case "DESCRIBE":
			ipStr := t.ipString()
			streamPath := st.RTSPPath
			if streamPath == "" {
				streamPath = "/axis-media/media.amp"
			}
			contentBase := fmt.Sprintf("rtsp://%s:%d%s/", ipStr, PortRTSP, streamPath)
			sdp := strings.Join([]string{
				"v=0",
				fmt.Sprintf("o=- %d 1 IN IP4 %s", t.startedAt.Unix(), ipStr),
				fmt.Sprintf("s=%s Live Stream", st.Model),
				fmt.Sprintf("c=IN IP4 %s", ipStr),
				"t=0 0",
				"a=tool:Simverse-RTSP",
				"a=type:broadcast",
				"a=control:*",
				"m=video 0 RTP/AVP 96",
				"a=rtpmap:96 H264/90000",
				"a=fmtp:96 packetization-mode=1;profile-level-id=42001f;sprop-parameter-sets=Z0IAH5WoFAFuQA==,aM48gA==",
				"a=framerate:30.0",
				"a=control:trackID=1",
				"",
			}, "\r\n")
			resp = buildRTSPResponse(200, "OK", cseq, st.RTSPServer, map[string]string{
				"Content-Base": contentBase,
				"Content-Type": "application/sdp",
			}, sdp)

		case "SETUP":
			transport := headers["transport"]
			if transport == "" {
				transport = "RTP/AVP;unicast;client_port=50000-50001"
			}
			replyTransport := buildRTSPTransportReply(transport)

			sessID := cleanRTSPSessionID(headers["session"])
			t.mu.Lock()
			if sessID == "" {
				t.rtspSeq++
				sessID = fmt.Sprintf("SV%08X", t.rtspSeq)
			}
			t.rtspSessions[sessID] = &rtspSession{
				ID:        sessID,
				URI:       uri,
				Transport: replyTransport,
				CreatedAt: time.Now().UTC(),
			}
			t.mu.Unlock()

			resp = buildRTSPResponse(200, "OK", cseq, st.RTSPServer, map[string]string{
				"Session":   sessID + ";timeout=60",
				"Transport": replyTransport,
			}, "")

		case "PLAY":
			sessID := cleanRTSPSessionID(headers["session"])
			t.mu.Lock()
			sess, ok := t.rtspSessions[sessID]
			if ok {
				sess.Playing = true
			}
			t.mu.Unlock()

			if !ok {
				resp = buildRTSPResponse(454, "Session Not Found", cseq, st.RTSPServer, nil, "")
			} else {
				rtpURL := uri
				if rtpURL == "" {
					rtpURL = fmt.Sprintf("rtsp://%s:%d%s/trackID=1", t.ipString(), PortRTSP, st.RTSPPath)
				}
				resp = buildRTSPResponse(200, "OK", cseq, st.RTSPServer, map[string]string{
					"Session":  sessID,
					"Range":    "npt=0.000-",
					"RTP-Info": fmt.Sprintf("url=%s;seq=1;rtptime=0", rtpURL),
				}, "")
				t.emitEvent("iot", "info", "rtsp", fmt.Sprintf("RTSP PLAY started for session %s (%s)", sessID, uri), map[string]any{
					"session": sessID,
					"uri":     uri,
				})
			}

		case "PAUSE":
			sessID := cleanRTSPSessionID(headers["session"])
			t.mu.Lock()
			sess, ok := t.rtspSessions[sessID]
			if ok {
				sess.Playing = false
			}
			t.mu.Unlock()
			if !ok {
				resp = buildRTSPResponse(454, "Session Not Found", cseq, st.RTSPServer, nil, "")
			} else {
				resp = buildRTSPResponse(200, "OK", cseq, st.RTSPServer, map[string]string{
					"Session": sessID,
				}, "")
			}

		case "GET_PARAMETER":
			extra := map[string]string{}
			if sessID := cleanRTSPSessionID(headers["session"]); sessID != "" {
				extra["Session"] = sessID
			}
			resp = buildRTSPResponse(200, "OK", cseq, st.RTSPServer, extra, "")

		case "TEARDOWN":
			sessID := cleanRTSPSessionID(headers["session"])
			t.mu.Lock()
			_, existed := t.rtspSessions[sessID]
			delete(t.rtspSessions, sessID)
			t.mu.Unlock()
			if sessID != "" && !existed {
				resp = buildRTSPResponse(454, "Session Not Found", cseq, st.RTSPServer, nil, "")
			} else {
				extra := map[string]string{}
				if sessID != "" {
					extra["Session"] = sessID
				}
				resp = buildRTSPResponse(200, "OK", cseq, st.RTSPServer, extra, "")
				t.emitEvent("iot", "info", "rtsp", fmt.Sprintf("RTSP TEARDOWN completed for session %s", sessID), map[string]any{
					"session": sessID,
					"uri":     uri,
				})
			}

		default:
			resp = buildRTSPResponse(501, "Not Implemented", cseq, st.RTSPServer, nil, "")
		}

		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte(resp)); err != nil {
			return err
		}
	}
}

func readRTSPRequest(r *bufio.Reader) (method, uri string, headers map[string]string, body []byte, err error) {
	headers = make(map[string]string)

	var reqLine string
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", "", nil, nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		reqLine = line
		break
	}

	parts := strings.Fields(reqLine)
	if len(parts) < 2 {
		return "", "", nil, nil, fmt.Errorf("malformed rtsp request line: %q", reqLine)
	}
	method = parts[0]
	uri = parts[1]

	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", "", nil, nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if colon := strings.IndexByte(line, ':'); colon > 0 {
			k := strings.ToLower(strings.TrimSpace(line[:colon]))
			v := strings.TrimSpace(line[colon+1:])
			headers[k] = v
		}
	}

	if clStr := headers["content-length"]; clStr != "" {
		if cl, err := strconv.Atoi(clStr); err == nil && cl > 0 && cl <= 65536 {
			body = make([]byte, cl)
			if _, err := io.ReadFull(r, body); err != nil {
				return "", "", nil, nil, err
			}
		}
	}
	return method, uri, headers, body, nil
}

func cleanRTSPSessionID(raw string) string {
	raw = strings.TrimSpace(raw)
	if semi := strings.IndexByte(raw, ';'); semi >= 0 {
		raw = raw[:semi]
	}
	return strings.TrimSpace(raw)
}

func buildRTSPTransportReply(req string) string {
	if strings.Contains(strings.ToUpper(req), "TCP") || strings.Contains(strings.ToLower(req), "interleaved") {
		if strings.Contains(strings.ToLower(req), "interleaved=") {
			return req
		}
		return "RTP/AVP/TCP;unicast;interleaved=0-1"
	}
	if strings.Contains(strings.ToLower(req), "server_port=") {
		return req
	}
	return req + ";server_port=50000-50001"
}

func buildRTSPResponse(code int, reason, cseq, server string, headers map[string]string, body string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "RTSP/1.0 %d %s\r\n", code, reason)
	fmt.Fprintf(&b, "CSeq: %s\r\n", cseq)
	if server != "" {
		fmt.Fprintf(&b, "Server: %s\r\n", server)
	}
	fmt.Fprintf(&b, "Date: %s\r\n", time.Now().UTC().Format(time.RFC1123))
	// Deterministic header order for key headers.
	orderedKeys := []string{"Public", "Session", "Transport", "Range", "RTP-Info", "Content-Base", "Content-Type"}
	written := make(map[string]bool, len(headers))
	for _, k := range orderedKeys {
		if v, ok := headers[k]; ok {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
			written[k] = true
		}
	}
	for k, v := range headers {
		if !written[k] {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	if len(body) > 0 {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	}
	b.WriteString("\r\n")
	b.WriteString(body)
	return b.String()
}

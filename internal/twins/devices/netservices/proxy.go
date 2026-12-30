package netservices

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

func (t *Twin) handleProxyConn(ctx context.Context, conn net.Conn) error {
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

	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		if err != io.EOF {
			_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nServer: squid/6.10\r\nX-Squid-Error: ERR_INVALID_REQ 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		}
		return nil
	}
	defer req.Body.Close()

	clientIP := ""
	if conn.RemoteAddr() != nil {
		clientIP = conn.RemoteAddr().String()
		if h, _, splitErr := net.SplitHostPort(clientIP); splitErr == nil {
			clientIP = h
		}
	}

	targetHost := req.Host
	if targetHost == "" && req.URL != nil {
		targetHost = req.URL.Host
	}
	normHost := normalizeDomain(targetHost)

	targetURL := req.RequestURI
	if targetURL == "" && req.URL != nil {
		targetURL = req.URL.String()
	}

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	proxyCfg := st.Proxy
	fqdn := st.FQDN
	if fqdn == "" {
		fqdn = t.hostname
	}
	t.mu.Unlock()

	// Check optional Proxy-Authorization: Basic header.
	proxyUser, authOK := checkProxyBasicAuth(req.Header.Get("Proxy-Authorization"), proxyCfg)
	if !authOK {
		t.recordProxyLog(ctx, ProxyLogEntry{
			ClientIP: clientIP,
			Username: proxyUser,
			Method:   req.Method,
			Host:     normHost,
			URL:      targetURL,
			Status:   http.StatusProxyAuthRequired,
			Action:   "AUTH_REQUIRED",
		})
		t.emitEvent("auth", "warn", "http_proxy", fmt.Sprintf("Proxy authentication failed for %s %s", req.Method, targetURL), map[string]any{
			"client_ip": clientIP,
			"username":  proxyUser,
			"method":    req.Method,
			"host":      normHost,
			"url":       targetURL,
		})
		body := "Proxy authentication required.\n"
		resp := fmt.Sprintf(
			"HTTP/1.1 407 Proxy Authentication Required\r\n"+
				"Server: squid/6.10\r\n"+
				"Proxy-Authenticate: Basic realm=\"Squid proxy-caching web server\"\r\n"+
				"X-Squid-Error: ERR_CACHE_ACCESS_DENIED 0\r\n"+
				"X-Cache: MISS from %s\r\n"+
				"Content-Type: text/plain; charset=utf-8\r\n"+
				"Content-Length: %d\r\n"+
				"Connection: close\r\n\r\n%s",
			fqdn, len(body), body,
		)
		_, _ = conn.Write([]byte(resp))
		return nil
	}

	// Evaluate blocked_domains policy.
	if rule, blocked := matchBlockedDomain(normHost, proxyCfg.BlockedDomains); blocked {
		t.recordProxyLog(ctx, ProxyLogEntry{
			ClientIP:    clientIP,
			Username:    proxyUser,
			Method:      req.Method,
			Host:        normHost,
			URL:         targetURL,
			Status:      http.StatusForbidden,
			Action:      "DENIED",
			RuleMatched: rule,
		})
		t.emitEvent("security", "warn", "http_proxy", fmt.Sprintf("Squid proxy blocked %s %s (matched %s)", req.Method, normHost, rule), map[string]any{
			"client_ip":   clientIP,
			"username":    proxyUser,
			"method":      req.Method,
			"host":        normHost,
			"url":         targetURL,
			"rule":        rule,
			"squid_error": "ERR_ACCESS_DENIED",
		})
		body := fmt.Sprintf(
			"<!DOCTYPE html><html><head><title>ERROR: The requested URL could not be retrieved</title></head>"+
				"<body><h1>Access Denied</h1><p>Access to <code>%s</code> is denied by proxy policy (ERR_ACCESS_DENIED).</p></body></html>\n",
			xmlEscape(normHost),
		)
		resp := fmt.Sprintf(
			"HTTP/1.1 403 Forbidden\r\n"+
				"Server: squid/6.10\r\n"+
				"X-Squid-Error: ERR_ACCESS_DENIED 0\r\n"+
				"X-Cache: MISS from %s\r\n"+
				"Content-Type: text/html; charset=utf-8\r\n"+
				"Content-Length: %d\r\n"+
				"Connection: close\r\n\r\n%s",
			fqdn, len(body), body,
		)
		_, _ = conn.Write([]byte(resp))
		return nil
	}

	// Handle CONNECT tunneling.
	if strings.EqualFold(req.Method, http.MethodConnect) {
		t.recordProxyLog(ctx, ProxyLogEntry{
			ClientIP: clientIP,
			Username: proxyUser,
			Method:   req.Method,
			Host:     normHost,
			URL:      targetURL,
			Status:   http.StatusOK,
			Action:   "TUNNEL",
		})
		t.emitEvent("syslog", "info", "http_proxy", fmt.Sprintf("Squid proxy established CONNECT tunnel to %s", targetHost), map[string]any{
			"client_ip": clientIP,
			"username":  proxyUser,
			"method":    req.Method,
			"host":      normHost,
			"target":    targetHost,
		})
		resp := fmt.Sprintf(
			"HTTP/1.1 200 Connection Established\r\n"+
				"Proxy-Agent: squid/6.10\r\n"+
				"X-Cache: MISS from %s\r\n\r\n",
			fqdn,
		)
		if _, err := conn.Write([]byte(resp)); err != nil {
			return err
		}
		// Keep tunnel open cleanly until client closes or brief idle timeout expires.
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 512)
		_, _ = br.Read(buf)
		return nil
	}

	// Handle standard HTTP proxy request (GET/POST/HEAD/etc.) with deterministic simulated response.
	t.recordProxyLog(ctx, ProxyLogEntry{
		ClientIP: clientIP,
		Username: proxyUser,
		Method:   req.Method,
		Host:     normHost,
		URL:      targetURL,
		Status:   http.StatusOK,
		Action:   "ALLOWED",
	})
	t.emitEvent("syslog", "info", "http_proxy", fmt.Sprintf("Squid proxy allowed %s %s", req.Method, targetURL), map[string]any{
		"client_ip": clientIP,
		"username":  proxyUser,
		"method":    req.Method,
		"host":      normHost,
		"url":       targetURL,
	})

	payload, _ := json.Marshal(map[string]any{
		"proxied":    true,
		"proxy_host": fqdn,
		"method":     req.Method,
		"host":       normHost,
		"url":        targetURL,
		"status":     200,
	})
	payload = append(payload, '\n')

	bodyOut := string(payload)
	if strings.EqualFold(req.Method, http.MethodHead) {
		bodyOut = ""
	}
	resp := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\n"+
			"Server: squid/6.10\r\n"+
			"Via: 1.1 %s (squid/6.10)\r\n"+
			"X-Cache: MISS from %s\r\n"+
			"Content-Type: application/json\r\n"+
			"Content-Length: %d\r\n"+
			"Connection: close\r\n\r\n%s",
		fqdn, fqdn, len(payload), bodyOut,
	)
	_, _ = conn.Write([]byte(resp))
	return nil
}

func checkProxyBasicAuth(header string, cfg ProxyConfig) (string, bool) {
	header = strings.TrimSpace(header)
	if header == "" {
		return "", !cfg.AuthRequired
	}
	if !strings.HasPrefix(strings.ToLower(header), "basic ") {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[6:]))
	if err != nil {
		return "", false
	}
	parts := strings.SplitN(string(raw), ":", 2)
	if len(parts) != 2 {
		return "", false
	}
	user, pass := parts[0], parts[1]
	if user == cfg.Username && pass == cfg.Password {
		return user, true
	}
	return user, false
}

func matchBlockedDomain(host string, blocked []string) (string, bool) {
	host = normalizeDomain(host)
	if host == "" {
		return "", false
	}
	for _, rule := range blocked {
		r := normalizeDomain(rule)
		if r == "" {
			continue
		}
		if host == r || strings.HasSuffix(host, "."+r) {
			return r, true
		}
	}
	return "", false
}

func (t *Twin) recordProxyLog(ctx context.Context, entry ProxyLogEntry) {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	st.Proxy.LogSeq++
	entry.ID = fmt.Sprintf("pxy-%06d", st.Proxy.LogSeq)
	entry.Timestamp = time.Now().UTC().Format(time.RFC3339)
	st.Proxy.Logs = append(st.Proxy.Logs, entry)
	const maxLogs = 500
	if len(st.Proxy.Logs) > maxLogs {
		st.Proxy.Logs = st.Proxy.Logs[len(st.Proxy.Logs)-maxLogs:]
	}
	_ = t.saveStateLocked(ctx, st)
	t.mu.Unlock()
}

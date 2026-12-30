package netservices

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// HandleHTTP serves HTTP (:80) and HTTPS (:443) management endpoints (/api/v1/*)
// and Infoblox NIOS WAPI v2.12 endpoints (/wapi/v2.12/*).
func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	switch {
	case path == "/":
		t.handleIndex(w, r)
	case path == "/healthz":
		t.handleHealthz(w, r)
	case path == "/status":
		t.handleStatusAPI(w, r, false)
	case path == "/api/v1/status":
		t.handleStatusAPI(w, r, true)
	case path == "/api/v1/mailboxes" || strings.HasPrefix(path, "/api/v1/mailboxes/"):
		t.handleMailboxesAPI(w, r)
	case path == "/api/v1/messages" || strings.HasPrefix(path, "/api/v1/messages/"):
		t.handleMessagesAPI(w, r)
	case path == "/api/v1/proxy/rules" || strings.HasPrefix(path, "/api/v1/proxy/rules/"):
		t.handleProxyRulesAPI(w, r)
	case path == "/api/v1/proxy/logs":
		t.handleProxyLogsAPI(w, r)
	case path == "/api/v1/radius/users" || strings.HasPrefix(path, "/api/v1/radius/users/"):
		t.handleRADIUSUsersAPI(w, r)
	case path == "/api/v1/radius/accounting":
		t.handleRADIUSAccountingAPI(w, r)
	case path == "/wapi/v2.12/network" || strings.HasPrefix(path, "/wapi/v2.12/network/"):
		t.handleWAPINetwork(w, r)
	case path == "/wapi/v2.12/lease" || strings.HasPrefix(path, "/wapi/v2.12/lease/"):
		t.handleWAPILease(w, r)
	case path == "/wapi/v2.12/record:a" || strings.HasPrefix(path, "/wapi/v2.12/record:a/"):
		t.handleWAPIRecordA(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (t *Twin) checkBasicAuth(w http.ResponseWriter, r *http.Request, st DeviceState) bool {
	if !st.isHTTPAuthRequired() {
		return true
	}
	u, p, ok := r.BasicAuth()
	if !ok {
		t.emitEvent("auth", "warn", "http", fmt.Sprintf("HTTP auth required for %s %s", r.Method, r.URL.Path), map[string]any{
			"path":   r.URL.Path,
			"method": r.Method,
		})
		w.Header().Set("WWW-Authenticate", `Basic realm="Simverse Network Services"`)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return false
	}
	if u != st.Username || p != st.Password {
		t.emitEvent("auth", "warn", "http", fmt.Sprintf("HTTP basic auth failed for %q on %s", u, r.URL.Path), map[string]any{
			"username": u,
			"path":     r.URL.Path,
			"method":   r.Method,
		})
		w.Header().Set("WWW-Authenticate", `Basic realm="Simverse Network Services"`)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid credentials"})
		return false
	}
	return true
}

func (t *Twin) handleIndex(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8" /><title>%s - %s</title></head>
<body>
<h1>%s (%s)</h1>
<p>Profile: %s | Hostname: %s | Version: %s | Serial: %s</p>
<p>Location: %s</p>
</body>
</html>`,
		xmlEscape(st.Model), xmlEscape(st.Hostname),
		xmlEscape(st.Manufacturer), xmlEscape(st.Model),
		xmlEscape(st.Profile), xmlEscape(st.Hostname), xmlEscape(st.SoftwareVersion), xmlEscape(st.Serial),
		xmlEscape(st.Location),
	)
}

func (t *Twin) handleHealthz(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"id":      t.id,
		"vendor":  "netservices",
		"profile": st.Profile,
	})
}

func (t *Twin) handleStatusAPI(w http.ResponseWriter, r *http.Request, requireAuth bool) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	if requireAuth && !t.checkBasicAuth(w, r, st) {
		return
	}

	ports := t.CustomPorts()
	portMap := make(map[string]uint16, len(ports)+2)
	for _, p := range ports {
		portMap[p.Name] = p.Port
	}
	if st.serviceEnabled("https") {
		portMap["https"] = 443
	}
	if st.serviceEnabled("snmp") {
		portMap["snmp"] = 161
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "ok",
		"id":               t.id,
		"vendor":           "netservices",
		"profile":          st.Profile,
		"hostname":         st.Hostname,
		"fqdn":             st.FQDN,
		"ip":               t.ipString(),
		"manufacturer":     st.Manufacturer,
		"model":            st.Model,
		"service_role":     st.ServiceRole,
		"software_version": st.SoftwareVersion,
		"serial":           st.Serial,
		"mac_address":      st.MACAddress,
		"location":         st.Location,
		"uptime_seconds":   int(time.Since(t.startedAt).Seconds()),
		"active_ports":     portMap,
		"counts": map[string]int{
			"mailboxes":           len(st.Mail.Mailboxes),
			"messages":            len(st.Mail.Messages),
			"blocked_domains":     len(st.Proxy.BlockedDomains),
			"proxy_logs":          len(st.Proxy.Logs),
			"radius_users":        len(st.RADIUS.Users),
			"accounting_sessions": len(st.RADIUS.Accounting),
			"networks":            len(st.IPAM.Networks),
			"leases":              len(st.IPAM.Leases),
			"dns_records":         len(st.IPAM.DNSRecords),
		},
	})
}

func (t *Twin) handleMailboxesAPI(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()
	if !t.checkBasicAuth(w, r, st) {
		return
	}

	subPath := strings.TrimPrefix(r.URL.Path, "/api/v1/mailboxes")
	subPath = strings.TrimPrefix(subPath, "/")
	if decoded, err := url.PathUnescape(subPath); err == nil {
		subPath = decoded
	}

	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		t.mu.Unlock()

		if subPath != "" {
			addr := normalizeMailAddress(subPath, cur.Mail.Domain)
			mb, ok := cur.Mail.Mailboxes[addr]
			if !ok {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "mailbox not found"})
				return
			}
			msgs := make([]EmailMessage, 0)
			for _, m := range cur.Mail.Messages {
				if strings.EqualFold(m.Mailbox, addr) {
					msgs = append(msgs, m)
				}
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"address":       mb.Address,
				"display_name":  mb.DisplayName,
				"message_count": len(msgs),
				"messages":      msgs,
			})
			return
		}

		addrs := make([]string, 0, len(cur.Mail.Mailboxes))
		for addr := range cur.Mail.Mailboxes {
			addrs = append(addrs, addr)
		}
		sort.Strings(addrs)

		items := make([]map[string]any, 0, len(addrs))
		for _, addr := range addrs {
			mb := cur.Mail.Mailboxes[addr]
			total, unread := 0, 0
			for _, m := range cur.Mail.Messages {
				if strings.EqualFold(m.Mailbox, addr) && strings.EqualFold(m.Folder, "INBOX") {
					total++
					if !hasFlag(m.Flags, `\Seen`) {
						unread++
					}
				}
			}
			items = append(items, map[string]any{
				"address":       mb.Address,
				"display_name":  mb.DisplayName,
				"message_count": total,
				"unread_count":  unread,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"domain":    cur.Mail.Domain,
			"mailboxes": items,
			"count":     len(items),
		})

	case http.MethodPost:
		var req struct {
			Address     string `json:"address"`
			DisplayName string `json:"display_name"`
			Password    string `json:"password"`
		}
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		addr := normalizeMailAddress(req.Address, cur.Mail.Domain)
		if addr == "" {
			t.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "address is required"})
			return
		}
		if req.Password == "" {
			req.Password = "simverse"
		}
		if req.DisplayName == "" {
			req.DisplayName = strings.SplitN(addr, "@", 2)[0]
		}
		cur.Mail.Mailboxes[addr] = Mailbox{
			Address:     addr,
			DisplayName: req.DisplayName,
			Password:    req.Password,
		}
		_ = t.saveStateLocked(ctx, cur)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "http", fmt.Sprintf("Created mailbox %s", addr), map[string]any{
			"address": addr,
		})
		writeJSON(w, http.StatusCreated, map[string]any{
			"address":      addr,
			"display_name": req.DisplayName,
		})

	case http.MethodDelete:
		if subPath == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "mailbox address is required"})
			return
		}
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		addr := normalizeMailAddress(subPath, cur.Mail.Domain)
		if _, ok := cur.Mail.Mailboxes[addr]; !ok {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "mailbox not found"})
			return
		}
		delete(cur.Mail.Mailboxes, addr)
		_ = t.saveStateLocked(ctx, cur)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "http", fmt.Sprintf("Deleted mailbox %s", addr), map[string]any{
			"address": addr,
		})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": addr})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (t *Twin) handleMessagesAPI(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()
	if !t.checkBasicAuth(w, r, st) {
		return
	}

	msgID := strings.TrimPrefix(r.URL.Path, "/api/v1/messages")
	msgID = strings.TrimPrefix(msgID, "/")

	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		t.mu.Unlock()

		if msgID != "" {
			for _, m := range cur.Mail.Messages {
				if m.ID == msgID {
					writeJSON(w, http.StatusOK, m)
					return
				}
			}
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "message not found"})
			return
		}

		qMailbox := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("mailbox")))
		qFolder := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("folder")))
		qFrom := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("from")))
		qTo := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("to")))

		out := make([]EmailMessage, 0, len(cur.Mail.Messages))
		for _, m := range cur.Mail.Messages {
			if qMailbox != "" && !strings.EqualFold(m.Mailbox, qMailbox) {
				continue
			}
			if qFolder != "" && !strings.EqualFold(m.Folder, qFolder) {
				continue
			}
			if qFrom != "" && !strings.Contains(strings.ToLower(m.From), qFrom) {
				continue
			}
			if qTo != "" {
				matchedTo := false
				for _, rcpt := range m.To {
					if strings.Contains(strings.ToLower(rcpt), qTo) {
						matchedTo = true
						break
					}
				}
				if !matchedTo {
					continue
				}
			}
			out = append(out, m)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"messages": out,
			"count":    len(out),
		})

	case http.MethodPost:
		var req struct {
			From    string   `json:"from"`
			To      []string `json:"to"`
			Subject string   `json:"subject"`
			Body    string   `json:"body"`
		}
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if strings.TrimSpace(req.From) == "" || len(req.To) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "from and to are required"})
			return
		}
		raw := buildRawRFC5322(req.From, req.To, req.Subject, time.Now().UTC().Format(time.RFC1123Z), "", req.Body)
		queueID, err := t.deliverEmail(ctx, req.From, req.To, raw, st.Username, PortHTTP)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"queued":   true,
			"queue_id": queueID,
			"from":     req.From,
			"to":       req.To,
			"subject":  req.Subject,
		})

	case http.MethodDelete:
		if msgID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "message id is required"})
			return
		}
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		idx := -1
		for i, m := range cur.Mail.Messages {
			if m.ID == msgID {
				idx = i
				break
			}
		}
		if idx < 0 {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "message not found"})
			return
		}
		cur.Mail.Messages = append(cur.Mail.Messages[:idx], cur.Mail.Messages[idx+1:]...)
		_ = t.saveStateLocked(ctx, cur)
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"deleted": msgID})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (t *Twin) handleProxyRulesAPI(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()
	if !t.checkBasicAuth(w, r, st) {
		return
	}

	pathDomain := strings.TrimPrefix(r.URL.Path, "/api/v1/proxy/rules")
	pathDomain = strings.TrimPrefix(pathDomain, "/")

	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		t.mu.Unlock()
		domains := append([]string(nil), cur.Proxy.BlockedDomains...)
		sort.Strings(domains)
		writeJSON(w, http.StatusOK, map[string]any{
			"blocked_domains": domains,
			"count":           len(domains),
			"auth_required":   cur.Proxy.AuthRequired,
		})

	case http.MethodPost:
		var req struct {
			Domain  string   `json:"domain"`
			Domains []string `json:"domains"`
		}
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		toAdd := make([]string, 0, len(req.Domains)+1)
		if req.Domain != "" {
			toAdd = append(toAdd, req.Domain)
		}
		toAdd = append(toAdd, req.Domains...)
		if len(toAdd) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "domain or domains is required"})
			return
		}

		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		existing := make(map[string]bool, len(cur.Proxy.BlockedDomains))
		for _, d := range cur.Proxy.BlockedDomains {
			existing[normalizeDomain(d)] = true
		}
		added := make([]string, 0, len(toAdd))
		for _, d := range toAdd {
			norm := normalizeDomain(d)
			if norm == "" || existing[norm] {
				continue
			}
			existing[norm] = true
			cur.Proxy.BlockedDomains = append(cur.Proxy.BlockedDomains, norm)
			added = append(added, norm)
		}
		sort.Strings(cur.Proxy.BlockedDomains)
		_ = t.saveStateLocked(ctx, cur)
		domainsCopy := append([]string(nil), cur.Proxy.BlockedDomains...)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "http_proxy", fmt.Sprintf("Added blocked proxy domains: %s", strings.Join(added, ", ")), map[string]any{
			"added": added,
		})
		writeJSON(w, http.StatusCreated, map[string]any{
			"added":           added,
			"blocked_domains": domainsCopy,
		})

	case http.MethodDelete:
		target := normalizeDomain(pathDomain)
		if target == "" {
			target = normalizeDomain(r.URL.Query().Get("domain"))
		}
		if target == "" && r.Body != nil {
			var req struct {
				Domain string `json:"domain"`
			}
			if err := decodeJSONBody(r, &req); err == nil {
				target = normalizeDomain(req.Domain)
			}
		}
		if target == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "domain is required"})
			return
		}

		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		filtered := make([]string, 0, len(cur.Proxy.BlockedDomains))
		removed := false
		for _, d := range cur.Proxy.BlockedDomains {
			if normalizeDomain(d) == target {
				removed = true
				continue
			}
			filtered = append(filtered, d)
		}
		if !removed {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "domain rule not found"})
			return
		}
		cur.Proxy.BlockedDomains = filtered
		_ = t.saveStateLocked(ctx, cur)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "http_proxy", fmt.Sprintf("Removed blocked proxy domain %s", target), map[string]any{
			"removed": target,
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"deleted":         target,
			"blocked_domains": filtered,
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (t *Twin) handleProxyLogsAPI(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()
	if !t.checkBasicAuth(w, r, st) {
		return
	}

	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		t.mu.Unlock()

		qAction := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("action")))
		qHost := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("host")))

		logs := make([]ProxyLogEntry, 0, len(cur.Proxy.Logs))
		for _, entry := range cur.Proxy.Logs {
			if qAction != "" && !strings.EqualFold(entry.Action, qAction) {
				continue
			}
			if qHost != "" && !strings.Contains(strings.ToLower(entry.Host), qHost) {
				continue
			}
			logs = append(logs, entry)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"logs":  logs,
			"count": len(logs),
		})

	case http.MethodDelete:
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		cur.Proxy.Logs = []ProxyLogEntry{}
		_ = t.saveStateLocked(ctx, cur)
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"cleared": true})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (t *Twin) handleRADIUSUsersAPI(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()
	if !t.checkBasicAuth(w, r, st) {
		return
	}

	targetUser := strings.TrimPrefix(r.URL.Path, "/api/v1/radius/users")
	targetUser = strings.TrimPrefix(targetUser, "/")

	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		t.mu.Unlock()

		if targetUser != "" {
			u, ok := cur.RADIUS.Users[targetUser]
			if !ok {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "user not found"})
				return
			}
			writeJSON(w, http.StatusOK, sanitizeAAAUser(u))
			return
		}

		names := make([]string, 0, len(cur.RADIUS.Users))
		for name := range cur.RADIUS.Users {
			names = append(names, name)
		}
		sort.Strings(names)

		users := make([]map[string]any, 0, len(names))
		for _, name := range names {
			users = append(users, sanitizeAAAUser(cur.RADIUS.Users[name]))
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"users": users,
			"count": len(users),
		})

	case http.MethodPost:
		var req AAAUser
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		req.Username = strings.TrimSpace(req.Username)
		if req.Username == "" || req.Password == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "username and password are required"})
			return
		}
		if req.Enabled == nil {
			req.Enabled = boolPtr(true)
		}
		if req.PrivilegeLevel == 0 {
			req.PrivilegeLevel = 1
		}
		if req.FilterID == "" {
			req.FilterID = "corp-default"
		}

		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		cur.RADIUS.Users[req.Username] = req
		_ = t.saveStateLocked(ctx, cur)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "radius", fmt.Sprintf("Upserted AAA user %q", req.Username), map[string]any{
			"username":        req.Username,
			"filter_id":       req.FilterID,
			"privilege_level": req.PrivilegeLevel,
		})
		writeJSON(w, http.StatusCreated, sanitizeAAAUser(req))

	case http.MethodDelete:
		if targetUser == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "username is required"})
			return
		}
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		if _, ok := cur.RADIUS.Users[targetUser]; !ok {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "user not found"})
			return
		}
		delete(cur.RADIUS.Users, targetUser)
		_ = t.saveStateLocked(ctx, cur)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "radius", fmt.Sprintf("Deleted AAA user %q", targetUser), map[string]any{
			"username": targetUser,
		})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": targetUser})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (t *Twin) handleRADIUSAccountingAPI(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()
	if !t.checkBasicAuth(w, r, st) {
		return
	}

	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		t.mu.Unlock()

		qUser := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("username")))
		qStatus := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))

		out := make([]AccountingSession, 0, len(cur.RADIUS.Accounting))
		for _, rec := range cur.RADIUS.Accounting {
			if qUser != "" && !strings.EqualFold(rec.Username, qUser) {
				continue
			}
			if qStatus != "" && !strings.EqualFold(rec.StatusType, qStatus) {
				continue
			}
			out = append(out, rec)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"sessions": out,
			"count":    len(out),
		})

	case http.MethodDelete:
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		cur.RADIUS.Accounting = []AccountingSession{}
		_ = t.saveStateLocked(ctx, cur)
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"cleared": true})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (t *Twin) handleWAPINetwork(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()
	if !t.checkBasicAuth(w, r, st) {
		return
	}

	refSuffix := strings.TrimPrefix(r.URL.Path, "/wapi/v2.12/")
	hasRef := strings.HasPrefix(refSuffix, "network/")

	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		t.mu.Unlock()

		if hasRef {
			for _, n := range cur.IPAM.Networks {
				if n.Ref == refSuffix {
					writeJSON(w, http.StatusOK, n)
					return
				}
			}
			writeJSON(w, http.StatusNotFound, map[string]any{"Error": "AdmConDataNotFoundError", "text": "network not found"})
			return
		}

		qNet := strings.TrimSpace(r.URL.Query().Get("network"))
		qView := strings.TrimSpace(r.URL.Query().Get("network_view"))
		out := make([]IPAMNetwork, 0, len(cur.IPAM.Networks))
		for _, n := range cur.IPAM.Networks {
			if qNet != "" && n.Network != qNet {
				continue
			}
			if qView != "" && n.NetworkView != qView {
				continue
			}
			out = append(out, n)
		}
		writeJSON(w, http.StatusOK, out)

	case http.MethodPost:
		var req IPAMNetwork
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"Error": "AdmConProtoError", "text": err.Error()})
			return
		}
		req.Network = strings.TrimSpace(req.Network)
		if req.Network == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"Error": "AdmConDataError", "text": "network CIDR is required"})
			return
		}
		if req.NetworkView == "" {
			req.NetworkView = "default"
		}
		req.Ref = makeNetworkRef(req.Network, req.NetworkView)

		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		for _, existing := range cur.IPAM.Networks {
			if existing.Ref == req.Ref {
				t.mu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]any{"Error": "AdmConDataConflictError", "text": "network already exists"})
				return
			}
		}
		cur.IPAM.Networks = append(cur.IPAM.Networks, req)
		_ = t.saveStateLocked(ctx, cur)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "wapi", fmt.Sprintf("Created IPAM network %s (%s)", req.Network, req.NetworkView), map[string]any{
			"ref":          req.Ref,
			"network":      req.Network,
			"network_view": req.NetworkView,
		})
		writeJSON(w, http.StatusCreated, req)

	case http.MethodPut:
		if !hasRef {
			writeJSON(w, http.StatusBadRequest, map[string]any{"Error": "AdmConProtoError", "text": "network _ref is required"})
			return
		}
		var req IPAMNetwork
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"Error": "AdmConProtoError", "text": err.Error()})
			return
		}
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		updatedIdx := -1
		for i := range cur.IPAM.Networks {
			if cur.IPAM.Networks[i].Ref == refSuffix {
				if req.Comment != "" {
					cur.IPAM.Networks[i].Comment = req.Comment
				}
				if req.ExtAttrs != nil {
					cur.IPAM.Networks[i].ExtAttrs = req.ExtAttrs
				}
				updatedIdx = i
				break
			}
		}
		if updatedIdx < 0 {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]any{"Error": "AdmConDataNotFoundError", "text": "network not found"})
			return
		}
		updated := cur.IPAM.Networks[updatedIdx]
		_ = t.saveStateLocked(ctx, cur)
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, updated)

	case http.MethodDelete:
		if !hasRef {
			writeJSON(w, http.StatusBadRequest, map[string]any{"Error": "AdmConProtoError", "text": "network _ref is required"})
			return
		}
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		idx := -1
		for i, n := range cur.IPAM.Networks {
			if n.Ref == refSuffix {
				idx = i
				break
			}
		}
		if idx < 0 {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]any{"Error": "AdmConDataNotFoundError", "text": "network not found"})
			return
		}
		removed := cur.IPAM.Networks[idx]
		cur.IPAM.Networks = append(cur.IPAM.Networks[:idx], cur.IPAM.Networks[idx+1:]...)
		_ = t.saveStateLocked(ctx, cur)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "wapi", fmt.Sprintf("Deleted IPAM network %s", removed.Network), map[string]any{
			"ref":     removed.Ref,
			"network": removed.Network,
		})
		writeJSON(w, http.StatusOK, map[string]any{"_ref": removed.Ref})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (t *Twin) handleWAPILease(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()
	if !t.checkBasicAuth(w, r, st) {
		return
	}

	refSuffix := strings.TrimPrefix(r.URL.Path, "/wapi/v2.12/")
	hasRef := strings.HasPrefix(refSuffix, "lease/")

	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		t.mu.Unlock()

		if hasRef {
			for _, l := range cur.IPAM.Leases {
				if l.Ref == refSuffix {
					writeJSON(w, http.StatusOK, l)
					return
				}
			}
			writeJSON(w, http.StatusNotFound, map[string]any{"Error": "AdmConDataNotFoundError", "text": "lease not found"})
			return
		}

		qAddr := strings.TrimSpace(r.URL.Query().Get("address"))
		qHW := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("hardware")))
		qState := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("binding_state")))
		qHost := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("client_hostname")))

		out := make([]DHCPLease, 0, len(cur.IPAM.Leases))
		for _, l := range cur.IPAM.Leases {
			if qAddr != "" && l.Address != qAddr {
				continue
			}
			if qHW != "" && !strings.EqualFold(l.Hardware, qHW) {
				continue
			}
			if qState != "" && !strings.EqualFold(l.BindingState, qState) {
				continue
			}
			if qHost != "" && !strings.Contains(strings.ToLower(l.ClientHostname), qHost) {
				continue
			}
			out = append(out, l)
		}
		writeJSON(w, http.StatusOK, out)

	case http.MethodPost:
		var req DHCPLease
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"Error": "AdmConProtoError", "text": err.Error()})
			return
		}
		req.Address = strings.TrimSpace(req.Address)
		if req.Address == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"Error": "AdmConDataError", "text": "address is required"})
			return
		}
		if req.NetworkView == "" {
			req.NetworkView = "default"
		}
		if req.BindingState == "" {
			req.BindingState = "ACTIVE"
		}
		if req.Starts == "" {
			req.Starts = time.Now().UTC().Format(time.RFC3339)
		}
		if req.Ends == "" {
			req.Ends = time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
		}
		req.Ref = makeLeaseRef(req.Address, req.NetworkView)

		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		replaced := false
		for i := range cur.IPAM.Leases {
			if cur.IPAM.Leases[i].Ref == req.Ref {
				cur.IPAM.Leases[i] = req
				replaced = true
				break
			}
		}
		if !replaced {
			cur.IPAM.Leases = append(cur.IPAM.Leases, req)
		}
		_ = t.saveStateLocked(ctx, cur)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "wapi", fmt.Sprintf("Recorded DHCP lease %s (%s)", req.Address, req.Hardware), map[string]any{
			"ref":             req.Ref,
			"address":         req.Address,
			"hardware":        req.Hardware,
			"client_hostname": req.ClientHostname,
		})
		writeJSON(w, http.StatusCreated, req)

	case http.MethodDelete:
		if !hasRef {
			writeJSON(w, http.StatusBadRequest, map[string]any{"Error": "AdmConProtoError", "text": "lease _ref is required"})
			return
		}
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		idx := -1
		for i, l := range cur.IPAM.Leases {
			if l.Ref == refSuffix {
				idx = i
				break
			}
		}
		if idx < 0 {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]any{"Error": "AdmConDataNotFoundError", "text": "lease not found"})
			return
		}
		removed := cur.IPAM.Leases[idx]
		cur.IPAM.Leases = append(cur.IPAM.Leases[:idx], cur.IPAM.Leases[idx+1:]...)
		_ = t.saveStateLocked(ctx, cur)
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"_ref": removed.Ref})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func (t *Twin) handleWAPIRecordA(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()
	if !t.checkBasicAuth(w, r, st) {
		return
	}

	refSuffix := strings.TrimPrefix(r.URL.Path, "/wapi/v2.12/")
	hasRef := strings.HasPrefix(refSuffix, "record:a/")

	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		t.mu.Unlock()

		if hasRef {
			for _, rec := range cur.IPAM.DNSRecords {
				if rec.Ref == refSuffix {
					writeJSON(w, http.StatusOK, rec)
					return
				}
			}
			writeJSON(w, http.StatusNotFound, map[string]any{"Error": "AdmConDataNotFoundError", "text": "record:a not found"})
			return
		}

		qName := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("name")))
		qIP := strings.TrimSpace(r.URL.Query().Get("ipv4addr"))
		qView := strings.TrimSpace(r.URL.Query().Get("view"))

		out := make([]DNSARecord, 0, len(cur.IPAM.DNSRecords))
		for _, rec := range cur.IPAM.DNSRecords {
			if qName != "" && !strings.EqualFold(rec.Name, qName) {
				continue
			}
			if qIP != "" && rec.IPv4Addr != qIP {
				continue
			}
			if qView != "" && rec.View != qView {
				continue
			}
			out = append(out, rec)
		}
		writeJSON(w, http.StatusOK, out)

	case http.MethodPost:
		var req DNSARecord
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"Error": "AdmConProtoError", "text": err.Error()})
			return
		}
		req.Name = strings.ToLower(strings.TrimSpace(req.Name))
		req.IPv4Addr = strings.TrimSpace(req.IPv4Addr)
		if req.Name == "" || req.IPv4Addr == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"Error": "AdmConDataError", "text": "name and ipv4addr are required"})
			return
		}
		if req.View == "" {
			req.View = "default"
		}
		if req.TTL == 0 {
			req.TTL = 3600
		}
		req.Ref = makeRecordARef(req.Name, req.IPv4Addr, req.View)

		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		for _, existing := range cur.IPAM.DNSRecords {
			if existing.Ref == req.Ref {
				t.mu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]any{"Error": "AdmConDataConflictError", "text": "record:a already exists"})
				return
			}
		}
		cur.IPAM.DNSRecords = append(cur.IPAM.DNSRecords, req)
		_ = t.saveStateLocked(ctx, cur)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "wapi", fmt.Sprintf("Created DNS A record %s -> %s", req.Name, req.IPv4Addr), map[string]any{
			"ref":      req.Ref,
			"name":     req.Name,
			"ipv4addr": req.IPv4Addr,
			"view":     req.View,
		})
		writeJSON(w, http.StatusCreated, req)

	case http.MethodPut:
		if !hasRef {
			writeJSON(w, http.StatusBadRequest, map[string]any{"Error": "AdmConProtoError", "text": "record:a _ref is required"})
			return
		}
		var req DNSARecord
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"Error": "AdmConProtoError", "text": err.Error()})
			return
		}
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		idx := -1
		for i := range cur.IPAM.DNSRecords {
			if cur.IPAM.DNSRecords[i].Ref == refSuffix {
				if req.IPv4Addr != "" {
					cur.IPAM.DNSRecords[i].IPv4Addr = strings.TrimSpace(req.IPv4Addr)
				}
				if req.TTL > 0 {
					cur.IPAM.DNSRecords[i].TTL = req.TTL
				}
				if req.Comment != "" {
					cur.IPAM.DNSRecords[i].Comment = req.Comment
				}
				cur.IPAM.DNSRecords[i].Ref = makeRecordARef(cur.IPAM.DNSRecords[i].Name, cur.IPAM.DNSRecords[i].IPv4Addr, cur.IPAM.DNSRecords[i].View)
				idx = i
				break
			}
		}
		if idx < 0 {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]any{"Error": "AdmConDataNotFoundError", "text": "record:a not found"})
			return
		}
		updated := cur.IPAM.DNSRecords[idx]
		_ = t.saveStateLocked(ctx, cur)
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, updated)

	case http.MethodDelete:
		if !hasRef {
			writeJSON(w, http.StatusBadRequest, map[string]any{"Error": "AdmConProtoError", "text": "record:a _ref is required"})
			return
		}
		t.mu.Lock()
		cur := t.loadStateLocked(ctx)
		idx := -1
		for i, rec := range cur.IPAM.DNSRecords {
			if rec.Ref == refSuffix {
				idx = i
				break
			}
		}
		if idx < 0 {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]any{"Error": "AdmConDataNotFoundError", "text": "record:a not found"})
			return
		}
		removed := cur.IPAM.DNSRecords[idx]
		cur.IPAM.DNSRecords = append(cur.IPAM.DNSRecords[:idx], cur.IPAM.DNSRecords[idx+1:]...)
		_ = t.saveStateLocked(ctx, cur)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "wapi", fmt.Sprintf("Deleted DNS A record %s -> %s", removed.Name, removed.IPv4Addr), map[string]any{
			"ref":      removed.Ref,
			"name":     removed.Name,
			"ipv4addr": removed.IPv4Addr,
		})
		writeJSON(w, http.StatusOK, map[string]any{"_ref": removed.Ref})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func sanitizeAAAUser(u AAAUser) map[string]any {
	return map[string]any{
		"username":        u.Username,
		"filter_id":       u.FilterID,
		"reply_message":   u.ReplyMessage,
		"privilege_level": u.PrivilegeLevel,
		"enabled":         u.isEnabled(),
	}
}

func decodeJSONBody(r *http.Request, dst any) error {
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return fmt.Errorf("empty request body")
	}
	return json.Unmarshal(body, dst)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func xmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&#39;",
	)
	return r.Replace(s)
}

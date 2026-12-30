package facility

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
)

// HandleCustomHTTP implements core.CustomHTTPTwin (serving HTTP on :80).
func (t *Twin) HandleCustomHTTP(_ uint16, w http.ResponseWriter, r *http.Request) {
	t.HandleHTTP(w, r)
}

// HandleHTTP serves the vendor status HTML page and JSON REST API on :80 and :443.
func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	p := st.effectiveProfile()
	if p.HTTPServerHdr != "" {
		w.Header().Set("Server", p.HTTPServerHdr)
	}

	// Enforce Basic Auth if explicitly provided (reject invalid credentials) or if required.
	if !t.checkHTTPAuth(w, r, st) {
		return
	}

	path := r.URL.Path
	switch {
	case path == "/" || path == "/index.html":
		t.serveStatusHTML(w, st)
		return

	case path == "/api/v1/status" || path == "/status":
		t.serveStatusJSON(w, st)
		return

	case path == "/api/v1/outlets":
		t.serveOutletsList(w, r, st)
		return

	case strings.HasPrefix(path, "/api/v1/outlets/"):
		t.serveOutletPath(w, r, st)
		return

	case path == "/api/v1/extensions":
		t.serveExtensions(w, r, st)
		return

	case path == "/api/v1/calls":
		t.serveCalls(w, r, st)
		return

	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": "not found",
			"path":  path,
		})
	}
}

func (t *Twin) checkHTTPAuth(w http.ResponseWriter, r *http.Request, st DeviceState) bool {
	user, pass, hasBasic := r.BasicAuth()
	if hasBasic {
		if user != st.Username || pass != st.Password {
			t.emitTelemetry("auth", "warn", "http",
				fmt.Sprintf("HTTP Basic authentication failed for user %q on %s %s", user, r.Method, r.URL.Path),
				map[string]any{
					"username":    user,
					"method":      r.Method,
					"path":        r.URL.Path,
					"remote_addr": r.RemoteAddr,
				},
			)
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm="%s"`, st.Model))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "unauthorized"})
			return false
		}
		return true
	}
	if st.HTTPAuthRequired && strings.HasPrefix(r.URL.Path, "/api/") {
		t.emitTelemetry("auth", "warn", "http",
			fmt.Sprintf("Missing HTTP credentials on %s %s", r.Method, r.URL.Path),
			map[string]any{
				"method":      r.Method,
				"path":        r.URL.Path,
				"remote_addr": r.RemoteAddr,
			},
		)
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm="%s"`, st.Model))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "authentication required"})
		return false
	}
	return true
}

func (t *Twin) serveStatusJSON(w http.ResponseWriter, st DeviceState) {
	uptimeSec := int64(time.Since(t.startedAt).Seconds())
	if uptimeSec < 0 {
		uptimeSec = 0
	}
	payload := map[string]any{
		"id":             t.id,
		"vendor":         "facility",
		"profile":        st.Profile,
		"category":       st.Category,
		"kind":           st.Kind,
		"manufacturer":   st.Manufacturer,
		"model":          st.Model,
		"firmware":       st.Firmware,
		"agent_version":  st.AgentVersion,
		"serial":         st.Serial,
		"hostname":       st.Hostname,
		"ip":             t.ip.String(),
		"uptime_seconds": uptimeSec,
	}
	if st.Category == CategoryPower {
		onCount := 0
		for _, o := range st.Outlets {
			if strings.EqualFold(o.State, "on") {
				onCount++
			}
		}
		payload["power"] = st.Power
		payload["outlets_total"] = len(st.Outlets)
		payload["outlets_on"] = onCount
	} else {
		payload["voip"] = map[string]any{
			"sip_server":            st.SIPServer,
			"sip_port":              5060,
			"sip_udp_enabled":       st.serviceEnabled("sip_udp"),
			"sip_tcp_enabled":       st.serviceEnabled("sip_tcp"),
			"total_extensions":      len(st.Extensions),
			"registered_extensions": st.registeredExtensionCount(),
			"active_calls":          st.activeCallCount(),
			"total_calls":           len(st.Calls),
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(payload)
}

func (t *Twin) serveOutletsList(w http.ResponseWriter, r *http.Request, st DeviceState) {
	if r.Method != http.MethodGet {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "method not allowed"})
		return
	}
	outlets := st.Outlets
	if outlets == nil {
		outlets = []Outlet{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"profile":         st.Profile,
		"model":           st.Model,
		"outlets":         outlets,
		"total_watts":     st.Power.TotalWatts,
		"total_amps":      st.Power.TotalAmps,
		"output_load_pct": st.Power.OutputLoadPct,
	})
}

func (t *Twin) serveOutletPath(w http.ResponseWriter, r *http.Request, st DeviceState) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/outlets/")
	rest = strings.Trim(rest, "/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || parts[0] == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "missing outlet id"})
		return
	}

	id, err := strconv.Atoi(parts[0])
	if err != nil || id <= 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid outlet id"})
		return
	}

	// GET /api/v1/outlets/{id}
	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "method not allowed"})
			return
		}
		for _, o := range st.Outlets {
			if o.ID == id {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(o)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "outlet not found"})
		return
	}

	// POST /api/v1/outlets/{id}/{action}
	if len(parts) == 2 {
		if r.Method != http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "POST required for outlet control"})
			return
		}
		action := parts[1]
		actor := r.RemoteAddr
		if u, _, ok := r.BasicAuth(); ok && u != "" {
			actor = u
		}
		updated, power, err := t.mutateOutlet(r.Context(), id, action, "http", actor)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			if errors.Is(err, core.ErrNotFound) {
				w.WriteHeader(http.StatusNotFound)
			} else {
				w.WriteHeader(http.StatusBadRequest)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":          "ok",
			"action":          strings.ToLower(action),
			"outlet":          updated,
			"total_watts":     power.TotalWatts,
			"total_amps":      power.TotalAmps,
			"output_load_pct": power.OutputLoadPct,
		})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": "not found"})
}

func (t *Twin) serveExtensions(w http.ResponseWriter, r *http.Request, st DeviceState) {
	if r.Method != http.MethodGet {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "method not allowed"})
		return
	}
	exts := st.Extensions
	if exts == nil {
		exts = []SIPExtension{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"profile":          st.Profile,
		"model":            st.Model,
		"sip_server":       st.SIPServer,
		"registered_count": st.registeredExtensionCount(),
		"extensions":       exts,
	})
}

func (t *Twin) serveCalls(w http.ResponseWriter, r *http.Request, st DeviceState) {
	if r.Method != http.MethodGet {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "method not allowed"})
		return
	}
	calls := st.Calls
	if calls == nil {
		calls = []SIPCall{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"profile":      st.Profile,
		"model":        st.Model,
		"active_count": st.activeCallCount(),
		"calls":        calls,
	})
}

func (t *Twin) serveStatusHTML(w http.ResponseWriter, st DeviceState) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)

	var body strings.Builder
	fmt.Fprintf(&body, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>%s - %s</title>
</head>
<body>
<h1>%s</h1>
<p><strong>Manufacturer:</strong> %s | <strong>Profile:</strong> %s | <strong>Firmware:</strong> %s | <strong>Serial:</strong> %s</p>
<p><strong>Hostname:</strong> %s | <strong>IP:</strong> %s</p>
`,
		html.EscapeString(st.Model), html.EscapeString(st.Hostname),
		html.EscapeString(st.Model),
		html.EscapeString(st.Manufacturer), html.EscapeString(st.Profile),
		html.EscapeString(st.Firmware), html.EscapeString(st.Serial),
		html.EscapeString(st.Hostname), html.EscapeString(t.ip.String()),
	)

	if st.Category == CategoryPower {
		fmt.Fprintf(&body, `<h2>Power Telemetry</h2>
<ul>
<li>Output Status: %s</li>
<li>Input Voltage: %d V (%d Hz)</li>
<li>Output Voltage: %d V | Load: %d%% | Total: %.1f W (%.2f A)</li>
<li>Battery: %d%% | Runtime Remaining: %d min | Temp: %d C</li>
</ul>
<h2>Outlets</h2>
<table border="1" cellpadding="4" cellspacing="0">
<tr><th>ID</th><th>Name</th><th>State</th><th>Amps</th><th>Watts</th></tr>
`,
			html.EscapeString(st.Power.OutputStatusText),
			st.Power.InputLineVoltage, st.Power.InputFrequencyHz,
			st.Power.OutputVoltage, st.Power.OutputLoadPct, st.Power.TotalWatts, st.Power.TotalAmps,
			st.Power.BatteryCapacity, st.Power.BatteryRunTimeMins, st.Power.BatteryTempC,
		)
		for _, o := range st.Outlets {
			fmt.Fprintf(&body, "<tr><td>%d</td><td>%s</td><td>%s</td><td>%.2f</td><td>%.1f</td></tr>\n",
				o.ID, html.EscapeString(o.Name), html.EscapeString(o.State), o.Amps, o.Watts)
		}
		body.WriteString("</table>\n")
	} else {
		fmt.Fprintf(&body, `<h2>VoIP / SIP Status</h2>
<ul>
<li>SIP Server: %s</li>
<li>Registered Extensions: %d / %d</li>
<li>Active Calls: %d</li>
</ul>
<h2>SIP Extensions</h2>
<table border="1" cellpadding="4" cellspacing="0">
<tr><th>Extension</th><th>Display Name</th><th>Status</th><th>Contact</th><th>User-Agent</th></tr>
`,
			html.EscapeString(st.SIPServer),
			st.registeredExtensionCount(), len(st.Extensions),
			st.activeCallCount(),
		)
		for _, ext := range st.Extensions {
			fmt.Fprintf(&body, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
				html.EscapeString(ext.Extension), html.EscapeString(ext.DisplayName),
				html.EscapeString(ext.Status), html.EscapeString(ext.Contact), html.EscapeString(ext.UserAgent))
		}
		body.WriteString("</table>\n")
	}

	body.WriteString("<p>REST API: <code>/api/v1/status</code>, <code>/api/v1/outlets</code>, <code>/api/v1/extensions</code>, <code>/api/v1/calls</code></p>\n</body>\n</html>\n")
	_, _ = w.Write([]byte(body.String()))
}

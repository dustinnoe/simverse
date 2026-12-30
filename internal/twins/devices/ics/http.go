package ics

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// HandleHTTP serves the ICS HMI HTML status dashboard and JSON REST API on both
// HTTP (:80) and HTTPS (:443).
func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/", "/index.html":
		t.handleHMIHTML(w, r)
	case "/status", "/api/v1/status":
		t.handleAPIStatus(w, r)
	case "/api/v1/mode":
		t.handleAPIMode(w, r)
	case "/api/v1/coils":
		t.handleAPICoils(w, r)
	case "/api/v1/registers":
		t.handleAPIRegisters(w, r)
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "not found"})
	}
}

func (t *Twin) handleHMIHTML(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	var coilRows strings.Builder
	for _, addr := range sortedBoolKeys(st.Coils) {
		stateLabel := "OFF"
		if st.Coils[addr] {
			stateLabel = "ON"
		}
		fmt.Fprintf(&coilRows, "<tr><td>%d</td><td>%s</td></tr>", addr, stateLabel)
	}

	var regRows strings.Builder
	for _, addr := range sortedUint16Keys(st.HoldingRegisters) {
		fmt.Fprintf(&regRows, "<tr><td>%d</td><td>%d</td></tr>", addr, st.HoldingRegisters[addr])
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>%s - %s HMI</title>
</head>
<body>
  <h1>%s (%s)</h1>
  <p><strong>Manufacturer:</strong> %s | <strong>Profile:</strong> %s | <strong>Order No:</strong> %s | <strong>Firmware:</strong> %s</p>
  <p><strong>Hostname:</strong> %s | <strong>IP:</strong> %s | <strong>Plant ID:</strong> %s</p>
  <p><strong>CPU Mode:</strong> <span id="plc-mode">%s</span> | <strong>Modbus Unit ID:</strong> %d</p>
  <p><strong>Active Protocols:</strong> %s</p>
  <h2>Coils</h2>
  <table><thead><tr><th>Address</th><th>State</th></tr></thead><tbody>%s</tbody></table>
  <h2>Holding Registers</h2>
  <table><thead><tr><th>Address</th><th>Value</th></tr></thead><tbody>%s</tbody></table>
  <h2>REST API</h2>
  <ul>
    <li><code>GET /api/v1/status</code></li>
    <li><code>GET/POST /api/v1/mode</code></li>
    <li><code>GET/POST /api/v1/coils</code></li>
    <li><code>GET/POST /api/v1/registers</code></li>
  </ul>
</body>
</html>`,
		html.EscapeString(st.Hostname),
		html.EscapeString(st.Model),
		html.EscapeString(st.Model),
		html.EscapeString(st.Hostname),
		html.EscapeString(st.VendorName),
		html.EscapeString(st.Profile),
		html.EscapeString(st.OrderNumber),
		html.EscapeString(st.Firmware),
		html.EscapeString(st.Hostname),
		html.EscapeString(t.ip.String()),
		html.EscapeString(st.PlantID),
		html.EscapeString(st.effectiveMode()),
		st.UnitID,
		html.EscapeString(strings.Join(st.activeProtocolNames(), ", ")),
		coilRows.String(),
		regRows.String(),
	)
}

func (t *Twin) handleAPIStatus(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":             t.id,
		"vendor":         "ics",
		"manufacturer":   st.VendorName,
		"profile":        st.Profile,
		"model":          st.Model,
		"order_number":   st.OrderNumber,
		"product_code":   st.ProductCode,
		"firmware":       st.Firmware,
		"serial":         st.Serial,
		"hostname":       st.Hostname,
		"ip":             t.ip.String(),
		"plant_id":       st.PlantID,
		"mode":           st.effectiveMode(),
		"unit_id":        st.UnitID,
		"uptime_seconds": int64(time.Since(t.startedAt).Seconds()),
		"protocols":      st.activeProtocolNames(),
	})
}

func (t *Twin) handleAPIMode(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"id":   t.id,
			"mode": st.effectiveMode(),
		})

	case http.MethodPost, http.MethodPut:
		var body struct {
			Mode string `json:"mode"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		newMode, err := validateMode(body.Mode)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		prevMode := st.effectiveMode()
		st.Mode = newMode
		err = t.saveStateLocked(ctx, st)
		t.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}

		t.emitTelemetry("ics", "warn", "http",
			fmt.Sprintf("PLC operating mode changed from %s to %s via HTTP API", prevMode, newMode),
			map[string]any{
				"previous_mode": prevMode,
				"mode":          newMode,
				"remote_addr":   r.RemoteAddr,
			})
		writeJSON(w, http.StatusOK, map[string]any{
			"id":            t.id,
			"previous_mode": prevMode,
			"mode":          newMode,
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (t *Twin) handleAPICoils(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"coils":           boolMapToStringMap(st.Coils),
			"discrete_inputs": boolMapToStringMap(st.DiscreteInputs),
		})

	case http.MethodPost, http.MethodPut:
		var body struct {
			Address *uint16         `json:"address"`
			Value   *bool           `json:"value"`
			Coils   map[string]bool `json:"coils"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}

		updates := make(map[uint16]bool)
		if body.Address != nil && body.Value != nil {
			updates[*body.Address] = *body.Value
		}
		for k, v := range body.Coils {
			parsed, err := strconv.ParseUint(strings.TrimSpace(k), 10, 16)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("invalid coil address %q", k)})
				return
			}
			updates[uint16(parsed)] = v
		}
		if len(updates) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "provide address/value or coils map"})
			return
		}

		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		maxAddr := st.effectiveAddressSpace()
		for addr := range updates {
			if int(addr) >= maxAddr {
				t.mu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("coil address %d out of range (max %d)", addr, maxAddr-1)})
				return
			}
		}
		for addr, val := range updates {
			st.Coils[addr] = val
		}
		err := t.saveStateLocked(ctx, st)
		t.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}

		t.emitTelemetry("ics", "warn", "http",
			fmt.Sprintf("HTTP API updated %d PLC coil(s)", len(updates)),
			map[string]any{
				"updated":     boolMapToStringMap(updates),
				"remote_addr": r.RemoteAddr,
			})
		writeJSON(w, http.StatusOK, map[string]any{
			"coils": boolMapToStringMap(st.Coils),
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (t *Twin) handleAPIRegisters(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"holding_registers": uint16MapToStringMap(st.HoldingRegisters),
			"input_registers":   uint16MapToStringMap(st.InputRegisters),
		})

	case http.MethodPost, http.MethodPut:
		var body struct {
			Address          *uint16           `json:"address"`
			Value            *uint16           `json:"value"`
			HoldingRegisters map[string]uint16 `json:"holding_registers"`
			Registers        map[string]uint16 `json:"registers"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}

		updates := make(map[uint16]uint16)
		if body.Address != nil && body.Value != nil {
			updates[*body.Address] = *body.Value
		}
		for k, v := range body.HoldingRegisters {
			parsed, err := strconv.ParseUint(strings.TrimSpace(k), 10, 16)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("invalid register address %q", k)})
				return
			}
			updates[uint16(parsed)] = v
		}
		for k, v := range body.Registers {
			parsed, err := strconv.ParseUint(strings.TrimSpace(k), 10, 16)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("invalid register address %q", k)})
				return
			}
			updates[uint16(parsed)] = v
		}
		if len(updates) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "provide address/value or holding_registers map"})
			return
		}

		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		maxAddr := st.effectiveAddressSpace()
		for addr := range updates {
			if int(addr) >= maxAddr {
				t.mu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("register address %d out of range (max %d)", addr, maxAddr-1)})
				return
			}
		}
		for addr, val := range updates {
			st.HoldingRegisters[addr] = val
		}
		err := t.saveStateLocked(ctx, st)
		t.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}

		t.emitTelemetry("ics", "warn", "http",
			fmt.Sprintf("HTTP API updated %d PLC holding register(s)", len(updates)),
			map[string]any{
				"updated":     uint16MapToStringMap(updates),
				"remote_addr": r.RemoteAddr,
			})
		writeJSON(w, http.StatusOK, map[string]any{
			"holding_registers": uint16MapToStringMap(st.HoldingRegisters),
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func sortedBoolKeys(m map[uint16]bool) []uint16 {
	keys := make([]uint16, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	return keys
}

func sortedUint16Keys(m map[uint16]uint16) []uint16 {
	keys := make([]uint16, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	return keys
}

func boolMapToStringMap(m map[uint16]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k, v := range m {
		out[strconv.FormatUint(uint64(k), 10)] = v
	}
	return out
}

func uint16MapToStringMap(m map[uint16]uint16) map[string]uint16 {
	out := make(map[string]uint16, len(m))
	for k, v := range m {
		out[strconv.FormatUint(uint64(k), 10)] = v
	}
	return out
}

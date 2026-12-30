package printer

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// HandleHTTP serves the printer Embedded Web Server (EWS) over HTTP (:80) and HTTPS (:443),
// including the HTML device status page and the JSON REST API under /api/v1/*.
func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	p := st.effectiveProfile()
	if p.ServerHeader != "" {
		w.Header().Set("Server", p.ServerHeader)
	}

	path := r.URL.Path
	switch {
	case path == "/" || path == "/index.html" || path == "/hp/device/DeviceStatus/Index":
		t.handleEWSDashboard(w, st)
	case path == "/api/v1/status" || path == "/status":
		t.handleAPIStatus(w, r, st)
	case path == "/api/v1/supplies" || path == "/api/v1/supplies/refill":
		t.handleAPISupplies(w, r)
	case path == "/api/v1/jobs":
		t.handleAPIJobs(w, r)
	case strings.HasPrefix(path, "/api/v1/jobs/"):
		t.handleAPIJobByID(w, r)
	case path == "/api/v1/display":
		t.handleAPIDisplay(w, r)
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": "not found",
			"path":  path,
		})
	}
}

func (t *Twin) deviceStatusLabel(st DeviceState) string {
	if !st.Online {
		return "Offline"
	}
	if st.emptyToner() {
		return "Replace Toner"
	}
	if st.lowToner() {
		return "Low Toner"
	}
	if st.activeJobCount() > 0 {
		return "Printing"
	}
	return "Ready"
}

func (t *Twin) handleEWSDashboard(w http.ResponseWriter, st DeviceState) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)

	var supplyRows strings.Builder
	for _, sup := range st.Supplies {
		pct := supplyPercent(sup)
		fmt.Fprintf(&supplyRows,
			`<tr><td>%s</td><td>%s</td><td><div class="bar"><div class="fill %s" style="width:%d%%"></div></div></td><td>%d%%</td></tr>`,
			html.EscapeString(sup.Description),
			html.EscapeString(strings.ToUpper(sup.Color)),
			html.EscapeString(strings.ToLower(sup.Color)),
			pct, pct,
		)
	}

	var trayRows strings.Builder
	for _, tr := range st.Trays {
		fmt.Fprintf(&trayRows,
			`<tr><td>%s</td><td>%s</td><td>%s</td><td>%d / %d</td></tr>`,
			html.EscapeString(tr.Name),
			html.EscapeString(tr.Description),
			html.EscapeString(tr.MediaSize),
			tr.Level, tr.MaxCapacity,
		)
	}

	var jobRows strings.Builder
	start := 0
	if len(st.Jobs) > 10 {
		start = len(st.Jobs) - 10
	}
	for i := len(st.Jobs) - 1; i >= start; i-- {
		j := st.Jobs[i]
		fmt.Fprintf(&jobRows,
			`<tr><td>#%d</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td>%s</td></tr>`,
			j.ID,
			html.EscapeString(j.Name),
			html.EscapeString(j.User),
			html.EscapeString(j.Protocol),
			html.EscapeString(j.Format),
			j.Pages*max(j.Copies, 1),
			html.EscapeString(j.State),
		)
	}
	if jobRows.Len() == 0 {
		jobRows.WriteString(`<tr><td colspan="7">No print jobs recorded.</td></tr>`)
	}

	page := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>%s - Embedded Web Server</title>
<style>
body { font-family: system-ui, -apple-system, sans-serif; margin: 24px; color: #1f2937; background: #f8fafc; }
header { display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid #0f4c81; padding-bottom: 12px; margin-bottom: 20px; }
.lcd { background: #0f172a; color: #38bdf8; font-family: monospace; padding: 12px 16px; border-radius: 6px; margin-bottom: 20px; font-size: 1.05rem; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-bottom: 20px; }
.card { background: #fff; border: 1px solid #e2e8f0; border-radius: 6px; padding: 12px 16px; }
table { width: 100%%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; margin-bottom: 20px; }
th, td { text-align: left; padding: 8px 12px; border-bottom: 1px solid #e2e8f0; font-size: 0.9rem; }
th { background: #f1f5f9; }
.bar { width: 140px; height: 12px; background: #e2e8f0; border-radius: 6px; overflow: hidden; }
.fill { height: 100%%; background: #334155; }
.fill.black { background: #0f172a; }
.fill.cyan { background: #06b6d4; }
.fill.magenta { background: #ec4899; }
.fill.yellow { background: #eab308; }
</style>
</head>
<body>
<header>
  <div>
    <h1>%s</h1>
    <div>%s &middot; Hostname: %s &middot; IP: %s</div>
  </div>
  <div><strong>Status:</strong> %s</div>
</header>
<div class="lcd">LCD DISPLAY: %s</div>
<div class="grid">
  <div class="card"><strong>Serial Number</strong><div>%s</div></div>
  <div class="card"><strong>Firmware</strong><div>%s</div></div>
  <div class="card"><strong>MAC Address</strong><div>%s</div></div>
  <div class="card"><strong>Life Page Count</strong><div>%d</div></div>
</div>
<h2>Supplies</h2>
<table>
  <thead><tr><th>Consumable</th><th>Color</th><th>Level</th><th>Percent</th></tr></thead>
  <tbody>%s</tbody>
</table>
<h2>Input Trays</h2>
<table>
  <thead><tr><th>Tray</th><th>Description</th><th>Media</th><th>Sheets</th></tr></thead>
  <tbody>%s</tbody>
</table>
<h2>Recent Print Jobs</h2>
<table>
  <thead><tr><th>ID</th><th>Name</th><th>User</th><th>Protocol</th><th>Format</th><th>Pages</th><th>State</th></tr></thead>
  <tbody>%s</tbody>
</table>
</body>
</html>`,
		html.EscapeString(st.Model),
		html.EscapeString(st.Model),
		html.EscapeString(st.Manufacturer),
		html.EscapeString(st.Hostname),
		html.EscapeString(t.ip.String()),
		html.EscapeString(t.deviceStatusLabel(st)),
		html.EscapeString(st.DisplayMessage),
		html.EscapeString(st.Serial),
		html.EscapeString(st.Firmware),
		html.EscapeString(st.MACAddress),
		st.PageCount,
		supplyRows.String(),
		trayRows.String(),
		jobRows.String(),
	)
	_, _ = w.Write([]byte(page))
}

func (t *Twin) handleAPIStatus(w http.ResponseWriter, r *http.Request, st DeviceState) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":                 t.id,
		"vendor":             t.Vendor(),
		"profile":            st.Profile,
		"manufacturer":       st.Manufacturer,
		"model":              st.Model,
		"firmware":           st.Firmware,
		"serial":             st.Serial,
		"mac_address":        st.MACAddress,
		"hostname":           st.Hostname,
		"fqdn":               t.hostname,
		"ip":                 t.ip.String(),
		"status":             t.deviceStatusLabel(st),
		"online":             st.Online,
		"display_message":    st.DisplayMessage,
		"page_count":         st.PageCount,
		"session_page_count": st.SessionPageCount,
		"active_jobs":        st.activeJobCount(),
		"total_jobs":         len(st.Jobs),
		"uptime_seconds":     int(time.Since(t.startedAt).Seconds()),
		"location":           st.SNMP.SysLocation,
		"contact":            st.SNMP.SysContact,
		"supplies":           formatSuppliesAPI(st.Supplies),
		"trays":              st.Trays,
	})
}

func (t *Twin) handleAPISupplies(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		t.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"supplies": formatSuppliesAPI(st.Supplies),
			"trays":    st.Trays,
		})

	case http.MethodPost, http.MethodPut:
		var req struct {
			Color string `json:"color"`
			Level *int   `json:"level"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)

		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		targetColor := strings.ToLower(strings.TrimSpace(req.Color))
		for i := range st.Supplies {
			if targetColor == "" || strings.EqualFold(st.Supplies[i].Color, targetColor) {
				lvl := st.Supplies[i].MaxCapacity
				if req.Level != nil {
					lvl = *req.Level
				}
				if lvl < 0 {
					lvl = 0
				}
				if lvl > st.Supplies[i].MaxCapacity {
					lvl = st.Supplies[i].MaxCapacity
				}
				st.Supplies[i].Level = lvl
			}
		}
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		t.publishTelemetry("audit", "info", "http", "printer supplies updated via EWS", map[string]any{
			"color": targetColor,
		})

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"supplies": formatSuppliesAPI(st.Supplies),
			"trays":    st.Trays,
		})

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (t *Twin) handleAPIJobs(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		t.mu.Unlock()

		items := make([]map[string]any, 0, len(st.Jobs))
		for _, j := range st.Jobs {
			items = append(items, t.formatJobAPI(j))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"count": len(items),
			"jobs":  items,
		})

	case http.MethodPost:
		var req struct {
			Name    string `json:"name"`
			User    string `json:"user"`
			Format  string `json:"format"`
			Pages   int    `json:"pages"`
			Copies  int    `json:"copies"`
			Content string `json:"content"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid json payload"})
			return
		}
		if req.Pages <= 0 {
			req.Pages = estimatePageCount([]byte(req.Content), len(req.Content))
		}
		if req.Format == "" {
			req.Format = "text/plain"
		}
		if req.User == "" {
			req.User = "ews-user"
		}
		job, _ := t.recordPrintJob(r.Context(), jobSubmission{
			Name:     req.Name,
			User:     req.User,
			Protocol: "ews",
			Format:   req.Format,
			State:    "completed",
			Pages:    req.Pages,
			Copies:   req.Copies,
			Bytes:    len(req.Content),
			Preview:  makePreview([]byte(req.Content)),
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(t.formatJobAPI(job))

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (t *Twin) handleAPIJobByID(w http.ResponseWriter, r *http.Request) {
	trimmed := strings.TrimPrefix(r.URL.Path, "/api/v1/jobs/")
	trimmed = strings.TrimSuffix(trimmed, "/")
	isCancelAction := false
	if strings.HasSuffix(trimmed, "/cancel") {
		isCancelAction = true
		trimmed = strings.TrimSuffix(trimmed, "/cancel")
	}
	jobID, err := strconv.Atoi(trimmed)
	if err != nil || jobID <= 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid job id"})
		return
	}

	if r.Method == http.MethodGet && !isCancelAction {
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		t.mu.Unlock()
		for _, j := range st.Jobs {
			if j.ID == jobID {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(t.formatJobAPI(j))
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "job not found"})
		return
	}

	if r.Method == http.MethodDelete || (r.Method == http.MethodPost && isCancelAction) {
		job, found, canceled := t.cancelJob(r.Context(), jobID, "http")
		if !found {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "job not found"})
			return
		}
		if !canceled {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": "job already in terminal state",
				"job":   t.formatJobAPI(job),
			})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(t.formatJobAPI(job))
		return
	}

	w.WriteHeader(http.StatusMethodNotAllowed)
}

func (t *Twin) handleAPIDisplay(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		t.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"display_message": st.DisplayMessage,
			"online":          st.Online,
			"status":          t.deviceStatusLabel(st),
		})

	case http.MethodPost, http.MethodPut:
		var req struct {
			Message        string `json:"message"`
			Display        string `json:"display"`
			DisplayMessage string `json:"display_message"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid json payload"})
			return
		}
		msg := req.Message
		if msg == "" {
			msg = req.DisplayMessage
		}
		if msg == "" {
			msg = req.Display
		}
		if strings.TrimSpace(msg) == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "message is required"})
			return
		}
		st := t.setDisplayMessage(r.Context(), msg, "http", "info")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"display_message": st.DisplayMessage,
			"online":          st.Online,
			"status":          t.deviceStatusLabel(st),
		})

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func supplyPercent(s Supply) int {
	if s.MaxCapacity <= 0 {
		return 0
	}
	pct := (s.Level * 100) / s.MaxCapacity
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return pct
}

func formatSuppliesAPI(supplies []Supply) []map[string]any {
	out := make([]map[string]any, 0, len(supplies))
	for _, s := range supplies {
		pct := supplyPercent(s)
		status := "ok"
		if pct == 0 {
			status = "empty"
		} else if pct <= 15 {
			status = "low"
		}
		out = append(out, map[string]any{
			"index":        s.Index,
			"color":        s.Color,
			"description":  s.Description,
			"level":        s.Level,
			"max_capacity": s.MaxCapacity,
			"percent":      pct,
			"status":       status,
		})
	}
	return out
}

func (t *Twin) formatJobAPI(j PrintJob) map[string]any {
	m := map[string]any{
		"id":         j.ID,
		"uri":        t.jobURI(j.ID),
		"name":       j.Name,
		"user":       j.User,
		"protocol":   j.Protocol,
		"format":     j.Format,
		"state":      j.State,
		"pages":      j.Pages,
		"copies":     max(j.Copies, 1),
		"bytes":      j.Bytes,
		"created_at": j.CreatedAt.UTC().Format(time.RFC3339),
	}
	if !j.CompletedAt.IsZero() {
		m["completed_at"] = j.CompletedAt.UTC().Format(time.RFC3339)
	}
	return m
}

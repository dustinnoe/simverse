package bamboohr

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

var validTimeOffStatuses = map[string]bool{
	"requested":  true,
	"approved":   true,
	"denied":     true,
	"canceled":   true,
	"superseded": true,
}

var validTimeOffTransitions = map[string]bool{
	"approved":   true,
	"denied":     true,
	"canceled":   true,
	"superseded": true,
}

func (t *Twin) buildSeedTimeOffLocked(ctx context.Context, m map[string]any, counters *Counters, now time.Time) (TimeOffRequest, error) {
	id := stringFromAny(m["id"])
	if id == "" {
		id = strconv.FormatInt(counters.NextTimeOffID, 10)
		counters.NextTimeOffID++
	} else if n, err := strconv.ParseInt(id, 10, 64); err == nil && n >= counters.NextTimeOffID {
		counters.NextTimeOffID = n + 1
	}

	empID := stringFromAny(m["employeeId"])
	if empID == "" {
		empID = stringFromAny(m["employee_id"])
	}

	name := stringFromAny(m["name"])
	if name == "" && empID != "" {
		if emp, err := t.getEmployeeLocked(ctx, empID); err == nil {
			name = emp.DisplayName()
		}
	}

	start := stringFromAny(m["start"])
	end := stringFromAny(m["end"])
	if end == "" {
		end = start
	}

	statusStr := "requested"
	lastChanged := now.Format("2006-01-02")
	lastChangedBy := "1"
	switch st := m["status"].(type) {
	case string:
		if strings.TrimSpace(st) != "" {
			statusStr = strings.ToLower(strings.TrimSpace(st))
		}
	case map[string]any:
		if s := stringFromAny(st["status"]); s != "" {
			statusStr = strings.ToLower(s)
		}
		if lc := stringFromAny(st["lastChanged"]); lc != "" {
			lastChanged = lc
		}
		if by := stringFromAny(st["lastChangedByUserId"]); by != "" {
			lastChangedBy = by
		}
	}
	if !validTimeOffStatuses[statusStr] {
		statusStr = "requested"
	}

	typeKey := stringFromAny(m["timeOffTypeId"])
	if typeKey == "" {
		typeKey = stringFromAny(m["time_off_type_id"])
	}
	if typeKey == "" {
		switch tv := m["type"].(type) {
		case string:
			typeKey = tv
		case map[string]any:
			typeKey = stringFromAny(tv["id"])
			if typeKey == "" {
				typeKey = stringFromAny(tv["name"])
			}
		}
	}
	toType := resolveTimeOffType(typeKey)

	datesMap := parseTimeOffDates(m["dates"], start, end)
	amountStr := extractTimeOffAmount(m["amount"], datesMap, start, end)
	unit := "hours"
	if am, ok := m["amount"].(map[string]any); ok {
		if u := stringFromAny(am["unit"]); u != "" {
			unit = u
		}
	}

	notes := parseTimeOffNotes(m["notes"])
	created := stringFromAny(m["created"])
	if created == "" {
		created = now.Format("2006-01-02")
	}

	return TimeOffRequest{
		ID:         id,
		EmployeeID: empID,
		Name:       name,
		Status: TimeOffStatus{
			LastChanged:         lastChanged,
			LastChangedByUserID: lastChangedBy,
			Status:              statusStr,
		},
		Start:   start,
		End:     end,
		Created: created,
		Type:    toType,
		Amount: TimeOffAmount{
			Unit:   unit,
			Amount: amountStr,
		},
		Dates: datesMap,
		Notes: notes,
	}, nil
}

func (t *Twin) routeTimeOff(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, companyDomain string, parts []string) {
	if len(parts) == 0 {
		writeBambooError(w, http.StatusNotFound, "Not Found", "Time-off endpoint not found.")
		return
	}

	switch parts[0] {
	case "requests":
		// GET /v1/time_off/requests
		if len(parts) == 1 {
			if r.Method != http.MethodGet {
				writeBambooError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Only GET is allowed for /v1/time_off/requests.")
				return
			}
			t.handleListTimeOffRequests(w, r)
			return
		}
		// PUT /v1/time_off/requests/{requestId}/status
		if len(parts) == 3 && parts[2] == "status" {
			if r.Method != http.MethodPut && r.Method != http.MethodPost {
				writeBambooError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Use PUT /v1/time_off/requests/{requestId}/status to change request status.")
				return
			}
			t.handleUpdateTimeOffStatus(w, r, cred, companyDomain, parts[1])
			return
		}
		// GET /v1/time_off/requests/{requestId} (convenience lookup)
		if len(parts) == 2 && r.Method == http.MethodGet {
			req, err := t.getTimeOffRequestLocked(r.Context(), parts[1])
			if err != nil {
				writeBambooError(w, http.StatusNotFound, "Not Found", "Time-off request not found.")
				return
			}
			saasutil.WriteJSON(w, http.StatusOK, req)
			return
		}
		writeBambooError(w, http.StatusNotFound, "Not Found", "Time-off request endpoint not found.")

	case "whos_out":
		if len(parts) == 1 {
			if r.Method != http.MethodGet {
				writeBambooError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Only GET is allowed for /v1/time_off/whos_out.")
				return
			}
			t.handleWhosOut(w, r)
			return
		}
		writeBambooError(w, http.StatusNotFound, "Not Found", "Endpoint not found.")

	default:
		writeBambooError(w, http.StatusNotFound, "Not Found", "Time-off endpoint not found.")
	}
}

func (t *Twin) handleCreateTimeOffRequest(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, companyDomain, empID string) {
	emp, err := t.getEmployeeLocked(r.Context(), empID)
	if err != nil || emp.Deleted {
		writeBambooError(w, http.StatusNotFound, "Not Found", "Employee not found.")
		return
	}

	body, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeBambooError(w, http.StatusBadRequest, "Bad Request", "Malformed request body.")
		return
	}

	startStr := stringFromAny(body["start"])
	endStr := stringFromAny(body["end"])
	if startStr == "" || endStr == "" {
		writeBambooError(w, http.StatusBadRequest, "Bad Request", "start and end dates (YYYY-MM-DD) are required.")
		return
	}
	startDate, okStart := parseDateYMD(startStr)
	endDate, okEnd := parseDateYMD(endStr)
	if !okStart || !okEnd {
		writeBambooError(w, http.StatusBadRequest, "Bad Request", "Invalid date format: expected YYYY-MM-DD for start and end.")
		return
	}
	if endDate.Before(startDate) {
		writeBambooError(w, http.StatusBadRequest, "Bad Request", "end date cannot be before start date.")
		return
	}

	statusStr := strings.ToLower(stringFromAny(body["status"]))
	if statusStr == "" {
		statusStr = "requested"
	} else if !validTimeOffStatuses[statusStr] {
		writeBambooError(w, http.StatusBadRequest, "Bad Request", fmt.Sprintf("Invalid time-off status %q.", statusStr))
		return
	}

	typeKey := stringFromAny(body["timeOffTypeId"])
	if typeKey == "" {
		typeKey = stringFromAny(body["time_off_type_id"])
	}
	if typeKey == "" {
		typeKey = stringFromAny(body["type"])
	}
	toType := resolveTimeOffType(typeKey)

	datesMap := parseTimeOffDates(body["dates"], startStr, endStr)
	amountStr := extractTimeOffAmount(body["amount"], datesMap, startStr, endStr)
	notes := parseTimeOffNotes(body["notes"])
	if singleNote := stringFromAny(body["note"]); singleNote != "" && notes.Employee == "" {
		notes.Employee = singleNote
	}

	now := time.Now().UTC()
	today := now.Format("2006-01-02")

	counters := t.loadCountersLocked(r.Context())
	reqID := strconv.FormatInt(counters.NextTimeOffID, 10)
	counters.NextTimeOffID++

	actorID := emp.ID
	if cred.Owner != "" && emp.ID == "" {
		actorID = cred.Owner
	}

	toReq := TimeOffRequest{
		ID:         reqID,
		EmployeeID: emp.ID,
		Name:       emp.DisplayName(),
		Status: TimeOffStatus{
			LastChanged:         today,
			LastChangedByUserID: actorID,
			Status:              statusStr,
		},
		Start:   startStr,
		End:     endStr,
		Created: today,
		Type:    toType,
		Amount: TimeOffAmount{
			Unit:   "hours",
			Amount: amountStr,
		},
		Dates: datesMap,
		Notes: notes,
	}

	if err := t.repo.Put(r.Context(), kindTimeOffRequest, toReq.ID, toReq); err != nil {
		writeBambooError(w, http.StatusInternalServerError, "Internal Server Error", "Failed to save time-off request.")
		return
	}
	if err := t.saveCountersLocked(r.Context(), counters); err != nil {
		writeBambooError(w, http.StatusInternalServerError, "Internal Server Error", "Failed to update counter.")
		return
	}

	w.Header().Set("Location", t.locationURL(r, companyDomain, "/time_off/requests/"+toReq.ID))
	saasutil.WriteJSON(w, http.StatusCreated, toReq)
}

func (t *Twin) handleListTimeOffRequests(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	startFilter := strings.TrimSpace(q.Get("start"))
	endFilter := strings.TrimSpace(q.Get("end"))
	empFilter := strings.TrimSpace(q.Get("employeeId"))
	statusFilter := strings.TrimSpace(q.Get("status"))
	typeFilter := strings.TrimSpace(q.Get("type"))
	idFilter := strings.TrimSpace(q.Get("id"))

	if startFilter != "" {
		if _, ok := parseDateYMD(startFilter); !ok {
			writeBambooError(w, http.StatusBadRequest, "Bad Request", "Invalid start date: expected YYYY-MM-DD.")
			return
		}
	}
	if endFilter != "" {
		if _, ok := parseDateYMD(endFilter); !ok {
			writeBambooError(w, http.StatusBadRequest, "Bad Request", "Invalid end date: expected YYYY-MM-DD.")
			return
		}
	}

	var allowedStatuses map[string]bool
	if statusFilter != "" {
		allowedStatuses = make(map[string]bool)
		for _, s := range strings.Split(statusFilter, ",") {
			s = strings.ToLower(strings.TrimSpace(s))
			if s != "" {
				allowedStatuses[s] = true
			}
		}
	}

	var allowedTypes map[string]bool
	if typeFilter != "" {
		allowedTypes = make(map[string]bool)
		for _, tp := range strings.Split(typeFilter, ",") {
			tp = strings.ToLower(strings.TrimSpace(tp))
			if tp != "" {
				allowedTypes[tp] = true
			}
		}
	}

	all, err := t.listTimeOffRequestsLocked(r.Context())
	if err != nil {
		writeBambooError(w, http.StatusInternalServerError, "Internal Server Error", "Failed to load time-off requests.")
		return
	}

	out := make([]TimeOffRequest, 0, len(all))
	for _, req := range all {
		if idFilter != "" && req.ID != idFilter {
			continue
		}
		if empFilter != "" && req.EmployeeID != empFilter {
			continue
		}
		if len(allowedStatuses) > 0 && !allowedStatuses[strings.ToLower(req.Status.Status)] {
			continue
		}
		if len(allowedTypes) > 0 && !allowedTypes[strings.ToLower(req.Type.ID)] && !allowedTypes[strings.ToLower(req.Type.Name)] {
			continue
		}
		if startFilter != "" && req.End < startFilter {
			continue
		}
		if endFilter != "" && req.Start > endFilter {
			continue
		}
		out = append(out, req)
	}

	saasutil.WriteJSON(w, http.StatusOK, out)
}

func (t *Twin) handleUpdateTimeOffStatus(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, companyDomain, requestID string) {
	req, err := t.getTimeOffRequestLocked(r.Context(), requestID)
	if err != nil {
		writeBambooError(w, http.StatusNotFound, "Not Found", "Time-off request not found.")
		return
	}

	body, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeBambooError(w, http.StatusBadRequest, "Bad Request", "Malformed request body.")
		return
	}

	newStatus := strings.ToLower(stringFromAny(body["status"]))
	if newStatus == "" {
		writeBambooError(w, http.StatusBadRequest, "Bad Request", "status is required.")
		return
	}
	if !validTimeOffTransitions[newStatus] {
		writeBambooError(w, http.StatusBadRequest, "Bad Request", "Invalid status: must be one of approved, denied, canceled, superseded.")
		return
	}

	note := stringFromAny(body["note"])
	if note != "" {
		req.Notes.Manager = note
	}

	actorID := "1"
	if cred.ID != "" && cred.Owner == "" {
		actorID = cred.ID
	}
	req.Status = TimeOffStatus{
		LastChanged:         time.Now().UTC().Format("2006-01-02"),
		LastChangedByUserID: actorID,
		Status:              newStatus,
	}

	if err := t.repo.Put(r.Context(), kindTimeOffRequest, req.ID, req); err != nil {
		writeBambooError(w, http.StatusInternalServerError, "Internal Server Error", "Failed to update time-off request status.")
		return
	}

	_ = companyDomain
	saasutil.WriteJSON(w, http.StatusOK, req)
}

func (t *Twin) handleWhosOut(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	now := time.Now().UTC()

	startStr := strings.TrimSpace(q.Get("start"))
	endStr := strings.TrimSpace(q.Get("end"))

	var startDate time.Time
	if startStr == "" {
		startDate = time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		startStr = startDate.Format("2006-01-02")
	} else {
		var ok bool
		startDate, ok = parseDateYMD(startStr)
		if !ok {
			writeBambooError(w, http.StatusBadRequest, "Bad Request", "Invalid start date: expected YYYY-MM-DD.")
			return
		}
	}

	if endStr == "" {
		endStr = startDate.AddDate(0, 0, 14).Format("2006-01-02")
	} else {
		endDate, ok := parseDateYMD(endStr)
		if !ok {
			writeBambooError(w, http.StatusBadRequest, "Bad Request", "Invalid end date: expected YYYY-MM-DD.")
			return
		}
		if endDate.Before(startDate) {
			writeBambooError(w, http.StatusBadRequest, "Bad Request", "end date cannot be before start date.")
			return
		}
	}

	items := make([]WhosOutItem, 0)

	reqs, err := t.listTimeOffRequestsLocked(r.Context())
	if err != nil {
		writeBambooError(w, http.StatusInternalServerError, "Internal Server Error", "Failed to load time-off requests.")
		return
	}
	for _, req := range reqs {
		if !strings.EqualFold(req.Status.Status, "approved") {
			continue
		}
		if req.End < startStr || req.Start > endStr {
			continue
		}
		name := req.Name
		if name == "" {
			if emp, err := t.getEmployeeLocked(r.Context(), req.EmployeeID); err == nil {
				name = emp.DisplayName()
			}
		}
		items = append(items, WhosOutItem{
			ID:         idOrInt(req.ID),
			Type:       "timeOff",
			EmployeeID: idOrInt(req.EmployeeID),
			Name:       name,
			Start:      req.Start,
			End:        req.End,
		})
	}

	hols, err := t.listHolidaysLocked(r.Context())
	if err == nil {
		for _, h := range hols {
			if h.End < startStr || h.Start > endStr {
				continue
			}
			items = append(items, WhosOutItem{
				ID:    idOrInt(h.ID),
				Type:  "holiday",
				Name:  h.Name,
				Start: h.Start,
				End:   h.End,
			})
		}
	}

	saasutil.WriteJSON(w, http.StatusOK, items)
}

func parseTimeOffDates(raw any, startStr, endStr string) map[string]string {
	out := make(map[string]string)
	switch v := raw.(type) {
	case map[string]any:
		for k, val := range v {
			out[strings.TrimSpace(k)] = stringFromAny(val)
		}
	case []any:
		for _, elem := range v {
			if m, ok := elem.(map[string]any); ok {
				ymd := stringFromAny(m["ymd"])
				amt := stringFromAny(m["amount"])
				if ymd != "" {
					if amt == "" {
						amt = "8"
					}
					out[ymd] = amt
				}
			}
		}
	}
	if len(out) == 0 {
		sDate, okS := parseDateYMD(startStr)
		eDate, okE := parseDateYMD(endStr)
		if okS && okE && !eDate.Before(sDate) {
			for d := sDate; !d.After(eDate); d = d.AddDate(0, 0, 1) {
				out[d.Format("2006-01-02")] = "8"
			}
		}
	}
	return out
}

func extractTimeOffAmount(raw any, dates map[string]string, startStr, endStr string) string {
	switch v := raw.(type) {
	case string:
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	case float64, int, int64:
		return stringFromAny(v)
	case map[string]any:
		if s := stringFromAny(v["amount"]); s != "" {
			return s
		}
	}
	if len(dates) > 0 {
		total := 0.0
		for _, a := range dates {
			if f, err := strconv.ParseFloat(a, 64); err == nil {
				total += f
			}
		}
		if total > 0 {
			if total == float64(int64(total)) {
				return strconv.FormatInt(int64(total), 10)
			}
			return strconv.FormatFloat(total, 'f', -1, 64)
		}
	}
	sDate, okS := parseDateYMD(startStr)
	eDate, okE := parseDateYMD(endStr)
	if okS && okE && !eDate.Before(sDate) {
		days := int(eDate.Sub(sDate).Hours()/24) + 1
		return strconv.Itoa(days * 8)
	}
	return "8"
}

func parseTimeOffNotes(raw any) TimeOffNotes {
	var notes TimeOffNotes
	switch v := raw.(type) {
	case string:
		notes.Employee = strings.TrimSpace(v)
	case map[string]any:
		notes.Employee = stringFromAny(v["employee"])
		notes.Manager = stringFromAny(v["manager"])
	case []any:
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				from := strings.ToLower(stringFromAny(m["from"]))
				text := stringFromAny(m["note"])
				if text == "" {
					continue
				}
				if from == "manager" {
					notes.Manager = text
				} else {
					notes.Employee = text
				}
			}
		}
	}
	return notes
}

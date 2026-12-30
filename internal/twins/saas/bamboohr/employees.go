package bamboohr

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// snakeToCamelField maps common snake_case scenario seed keys onto canonical BambooHR camelCase field names.
var snakeToCamelField = map[string]string{
	"first_name":                "firstName",
	"last_name":                 "lastName",
	"display_name":              "displayName",
	"preferred_name":            "preferredName",
	"job_title":                 "jobTitle",
	"work_email":                "workEmail",
	"work_phone":                "workPhone",
	"mobile_phone":              "mobilePhone",
	"hire_date":                 "hireDate",
	"termination_date":          "terminationDate",
	"employment_history_status": "employmentHistoryStatus",
	"employee_number":           "employeeNumber",
	"supervisor_id":             "supervisorId",
	"supervisor_eid":            "supervisorEId",
	"work_phone_extension":      "workPhoneExtension",
	"photo_url":                 "photoUrl",
	"linked_in":                 "linkedIn",
}

func canonicalFieldName(raw string) string {
	k := strings.TrimSpace(raw)
	if mapped, ok := snakeToCamelField[strings.ToLower(k)]; ok {
		return mapped
	}
	return k
}

func normalizeEmployeeStatus(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "active":
		return "Active", true
	case "inactive":
		return "Inactive", true
	default:
		return "", false
	}
}

func buildSeedEmployee(m map[string]any, counters *Counters, nowStr string, nowNano int64) Employee {
	id := stringFromAny(m["id"])
	if id == "" {
		id = strconv.FormatInt(counters.NextEmployeeID, 10)
		counters.NextEmployeeID++
	} else if n, err := strconv.ParseInt(id, 10, 64); err == nil && n >= counters.NextEmployeeID {
		counters.NextEmployeeID = n + 1
	}

	fields := make(map[string]string)
	photoUploaded := false
	lastChanged := nowStr
	lastChangedNano := nowNano
	changeAction := "Inserted"

	for k, v := range m {
		if k == "id" || v == nil {
			continue
		}
		if k == "photoUploaded" || k == "photo_uploaded" {
			if b, ok := v.(bool); ok {
				photoUploaded = b
			}
			continue
		}
		if k == "lastChanged" || k == "last_changed" {
			if ts, ok := parseSinceTime(stringFromAny(v)); ok {
				lastChanged = ts.UTC().Format(time.RFC3339)
				lastChangedNano = ts.UTC().UnixNano()
			}
			continue
		}
		if k == "changeAction" || k == "change_action" {
			if s := stringFromAny(v); s != "" {
				changeAction = s
			}
			continue
		}
		if k == "fields" {
			if nested, ok := v.(map[string]any); ok {
				for nk, nv := range nested {
					if nv != nil {
						fields[canonicalFieldName(nk)] = stringFromAny(nv)
					}
				}
			}
			continue
		}
		canon := canonicalFieldName(k)
		fields[canon] = stringFromAny(v)
	}

	if st, ok := fields["status"]; ok && st != "" {
		if norm, valid := normalizeEmployeeStatus(st); valid {
			fields["status"] = norm
		}
	} else {
		fields["status"] = "Active"
	}

	if strings.TrimSpace(fields["displayName"]) == "" {
		fn := strings.TrimSpace(fields["firstName"])
		ln := strings.TrimSpace(fields["lastName"])
		if full := strings.TrimSpace(fn + " " + ln); full != "" {
			fields["displayName"] = full
		}
	}

	return Employee{
		ID:                  id,
		Fields:              fields,
		PhotoUploaded:       photoUploaded,
		LastChanged:         lastChanged,
		LastChangedUnixNano: lastChangedNano,
		ChangeAction:        changeAction,
	}
}

func (t *Twin) routeEmployees(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, companyDomain string, parts []string) {
	// POST /v1/employees/ or POST /v1/employees
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodPost:
			t.handleCreateEmployee(w, r, companyDomain)
		default:
			writeBambooError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Use POST /v1/employees/ to create an employee or GET /v1/employees/directory to list employees.")
		}
		return
	}

	// GET /v1/employees/directory
	if len(parts) == 1 && parts[0] == "directory" {
		if r.Method != http.MethodGet {
			writeBambooError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Only GET is allowed for /v1/employees/directory.")
			return
		}
		t.handleEmployeeDirectory(w, r, companyDomain)
		return
	}

	// GET /v1/employees/changed?since=...
	if len(parts) == 1 && parts[0] == "changed" {
		if r.Method != http.MethodGet {
			writeBambooError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Only GET is allowed for /v1/employees/changed.")
			return
		}
		t.handleEmployeesChanged(w, r)
		return
	}

	// PUT /v1/employees/{id}/time_off/request
	if len(parts) == 3 && parts[1] == "time_off" && parts[2] == "request" {
		if r.Method != http.MethodPut && r.Method != http.MethodPost {
			writeBambooError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Use PUT /v1/employees/{id}/time_off/request to create a time-off request.")
			return
		}
		t.handleCreateTimeOffRequest(w, r, cred, companyDomain, parts[0])
		return
	}

	// GET /v1/employees/{id} or POST /v1/employees/{id}
	if len(parts) == 1 {
		empID := parts[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetEmployee(w, r, empID)
		case http.MethodPost:
			t.handleUpdateEmployee(w, r, companyDomain, empID)
		default:
			writeBambooError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Use GET or POST for /v1/employees/{id}.")
		}
		return
	}

	writeBambooError(w, http.StatusNotFound, "Not Found", "Employee endpoint not found.")
}

func (t *Twin) handleEmployeeDirectory(w http.ResponseWriter, r *http.Request, companyDomain string) {
	emps, err := t.listEmployeesLocked(r.Context())
	if err != nil {
		writeBambooError(w, http.StatusInternalServerError, "Internal Server Error", "Failed to load employees.")
		return
	}

	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
	deptFilter := strings.TrimSpace(r.URL.Query().Get("department"))

	dirFields := StandardDirectoryFields()
	rows := make([]map[string]any, 0, len(emps))
	for _, emp := range emps {
		if emp.Deleted {
			continue
		}
		if statusFilter != "" {
			st, _ := emp.GetField("status")
			if !strings.EqualFold(st, statusFilter) {
				continue
			}
		}
		if deptFilter != "" {
			dept, _ := emp.GetField("department")
			if !strings.EqualFold(dept, deptFilter) {
				continue
			}
		}

		row := map[string]any{
			"id":            emp.ID,
			"displayName":   nullableString(emp.DisplayName()),
			"photoUploaded": emp.PhotoUploaded,
			"photoUrl":      t.employeePhotoURL(companyDomain, emp),
		}
		for _, f := range dirFields {
			if f.ID == "displayName" || f.ID == "photoUploaded" || f.ID == "photoUrl" {
				continue
			}
			v, _ := emp.GetField(f.ID)
			row[f.ID] = nullableString(v)
		}
		rows = append(rows, row)
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"fields":    dirFields,
		"employees": rows,
	})
}

func (t *Twin) employeePhotoURL(companyDomain string, emp Employee) string {
	if u, ok := emp.GetField("photoUrl"); ok && strings.TrimSpace(u) != "" {
		return u
	}
	return "https://bamboohr." + t.tld + "/employees/photos/?company=" + companyDomain + "&id=" + emp.ID
}

func (t *Twin) handleCreateEmployee(w http.ResponseWriter, r *http.Request, companyDomain string) {
	body, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeBambooError(w, http.StatusBadRequest, "Bad Request", "Malformed request body.")
		return
	}

	fields := make(map[string]string)
	for k, v := range body {
		if v == nil || k == "id" {
			continue
		}
		fields[canonicalFieldName(k)] = stringFromAny(v)
	}

	firstName := strings.TrimSpace(fields["firstName"])
	lastName := strings.TrimSpace(fields["lastName"])
	if firstName == "" || lastName == "" {
		writeBambooError(w, http.StatusBadRequest, "Bad Request", "firstName and lastName are required.")
		return
	}

	if rawStatus, ok := fields["status"]; ok && strings.TrimSpace(rawStatus) != "" {
		norm, valid := normalizeEmployeeStatus(rawStatus)
		if !valid {
			writeBambooError(w, http.StatusBadRequest, "Bad Request", "Invalid status: must be Active or Inactive.")
			return
		}
		fields["status"] = norm
	} else {
		fields["status"] = "Active"
	}

	if strings.TrimSpace(fields["displayName"]) == "" {
		fields["displayName"] = strings.TrimSpace(firstName + " " + lastName)
	}

	now := time.Now().UTC()
	if strings.TrimSpace(fields["hireDate"]) == "" {
		fields["hireDate"] = now.Format("2006-01-02")
	}

	counters := t.loadCountersLocked(r.Context())
	id := strconv.FormatInt(counters.NextEmployeeID, 10)
	counters.NextEmployeeID++

	emp := Employee{
		ID:                  id,
		Fields:              fields,
		PhotoUploaded:       false,
		LastChanged:         now.Format(time.RFC3339),
		LastChangedUnixNano: now.UnixNano(),
		ChangeAction:        "Inserted",
	}

	if err := t.repo.Put(r.Context(), kindEmployee, emp.ID, emp); err != nil {
		writeBambooError(w, http.StatusInternalServerError, "Internal Server Error", "Failed to save employee.")
		return
	}
	if err := t.saveCountersLocked(r.Context(), counters); err != nil {
		writeBambooError(w, http.StatusInternalServerError, "Internal Server Error", "Failed to update ID counter.")
		return
	}

	changedFields := make([]string, 0, len(fields))
	for k := range fields {
		changedFields = append(changedFields, k)
	}
	sort.Strings(changedFields)

	t.dispatchEmployeeWebhookLocked(r.Context(), companyDomain, "employee.created", emp, changedFields)

	loc := t.locationURL(r, companyDomain, "/employees/"+emp.ID)
	w.Header().Set("Location", loc)

	resp := map[string]any{"id": emp.ID}
	for k, v := range emp.Fields {
		resp[k] = v
	}
	saasutil.WriteJSON(w, http.StatusCreated, resp)
}

func (t *Twin) handleGetEmployee(w http.ResponseWriter, r *http.Request, empID string) {
	emp, err := t.getEmployeeLocked(r.Context(), empID)
	if err != nil || emp.Deleted {
		writeBambooError(w, http.StatusNotFound, "Not Found", "Employee not found.")
		return
	}

	fieldsParam := strings.TrimSpace(r.URL.Query().Get("fields"))
	resp := map[string]any{
		"id": emp.ID,
	}

	if fieldsParam != "" {
		requested := strings.Split(fieldsParam, ",")
		for _, rawField := range requested {
			f := strings.TrimSpace(rawField)
			if f == "" || strings.EqualFold(f, "id") {
				continue
			}
			if strings.EqualFold(f, "photoUploaded") {
				resp[f] = emp.PhotoUploaded
				continue
			}
			if v, ok := emp.GetField(f); ok && v != "" {
				resp[f] = v
			} else if strings.EqualFold(f, "displayName") {
				resp[f] = emp.DisplayName()
			} else {
				resp[f] = nil
			}
		}
	} else {
		// Return all standard populated fields plus any custom fields.
		for k, v := range emp.Fields {
			resp[k] = nullableString(v)
		}
		if _, exists := resp["displayName"]; !exists {
			resp["displayName"] = emp.DisplayName()
		}
		resp["photoUploaded"] = emp.PhotoUploaded
	}

	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) handleUpdateEmployee(w http.ResponseWriter, r *http.Request, companyDomain, empID string) {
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
	if len(body) == 0 {
		writeBambooError(w, http.StatusBadRequest, "Bad Request", "Request body must contain at least one field to update.")
		return
	}

	oldDefaultDisplay := strings.TrimSpace(emp.Fields["firstName"] + " " + emp.Fields["lastName"])
	displayExplicitlyUpdated := false
	changedSet := make(map[string]bool)

	for k, v := range body {
		if k == "id" {
			continue
		}
		canon := canonicalFieldName(k)
		if canon == "photoUploaded" {
			if b, ok := v.(bool); ok {
				if emp.PhotoUploaded != b {
					emp.PhotoUploaded = b
					changedSet["photoUploaded"] = true
				}
			}
			continue
		}
		val := ""
		if v != nil {
			val = stringFromAny(v)
		}
		if canon == "status" && val != "" {
			norm, valid := normalizeEmployeeStatus(val)
			if !valid {
				writeBambooError(w, http.StatusBadRequest, "Bad Request", "Invalid status: must be Active or Inactive.")
				return
			}
			val = norm
		}
		if canon == "terminationDate" && val != "" && val != "0000-00-00" {
			if _, ok := parseDateYMD(val); !ok {
				writeBambooError(w, http.StatusBadRequest, "Bad Request", "Invalid terminationDate: expected YYYY-MM-DD.")
				return
			}
		}
		if canon == "displayName" {
			displayExplicitlyUpdated = true
		}
		if prev, existed := emp.Fields[canon]; !existed || prev != val {
			emp.Fields[canon] = val
			changedSet[canon] = true
		}
	}

	// Keep displayName synchronized when firstName/lastName changed and displayName wasn't customized.
	if !displayExplicitlyUpdated && (changedSet["firstName"] || changedSet["lastName"]) {
		curDisplay := strings.TrimSpace(emp.Fields["displayName"])
		if curDisplay == "" || curDisplay == oldDefaultDisplay {
			emp.Fields["displayName"] = strings.TrimSpace(emp.Fields["firstName"] + " " + emp.Fields["lastName"])
			changedSet["displayName"] = true
		}
	}

	now := time.Now().UTC()
	emp.LastChanged = now.Format(time.RFC3339)
	emp.LastChangedUnixNano = now.UnixNano()
	emp.ChangeAction = "Updated"

	if err := t.repo.Put(r.Context(), kindEmployee, emp.ID, emp); err != nil {
		writeBambooError(w, http.StatusInternalServerError, "Internal Server Error", "Failed to update employee.")
		return
	}

	changedFields := make([]string, 0, len(changedSet))
	for k := range changedSet {
		changedFields = append(changedFields, k)
	}
	sort.Strings(changedFields)

	t.dispatchEmployeeWebhookLocked(r.Context(), companyDomain, "employee.updated", emp, changedFields)

	resp := map[string]any{"id": emp.ID}
	for k, v := range emp.Fields {
		resp[k] = nullableString(v)
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) handleEmployeesChanged(w http.ResponseWriter, r *http.Request) {
	rawSince := strings.TrimSpace(r.URL.Query().Get("since"))
	if rawSince == "" {
		writeBambooError(w, http.StatusBadRequest, "Bad Request", "Missing required query parameter: since.")
		return
	}
	sinceTime, ok := parseSinceTime(rawSince)
	if !ok {
		writeBambooError(w, http.StatusBadRequest, "Bad Request", "Invalid since timestamp: expected ISO 8601 / RFC 3339 format.")
		return
	}
	sinceUTC := sinceTime.UTC()
	typeFilter := strings.TrimSpace(r.URL.Query().Get("type"))
	if typeFilter != "" {
		switch strings.ToLower(typeFilter) {
		case "inserted", "updated", "deleted":
		default:
			writeBambooError(w, http.StatusBadRequest, "Bad Request", "Invalid type filter: expected inserted, updated, or deleted.")
			return
		}
	}

	emps, err := t.listEmployeesLocked(r.Context())
	if err != nil {
		writeBambooError(w, http.StatusInternalServerError, "Internal Server Error", "Failed to load employees.")
		return
	}

	changed := make(map[string]ChangedEmployee)
	var latestNano int64
	latestStr := ""

	for _, emp := range emps {
		empNano := emp.LastChangedUnixNano
		if empNano == 0 && emp.LastChanged != "" {
			if parsed, ok := parseSinceTime(emp.LastChanged); ok {
				empNano = parsed.UTC().UnixNano()
			}
		}
		if empNano < sinceUTC.UnixNano() {
			continue
		}
		action := emp.ChangeAction
		if action == "" {
			action = "Updated"
		}
		if typeFilter != "" && !strings.EqualFold(action, typeFilter) {
			continue
		}
		lastChanged := emp.LastChanged
		if lastChanged == "" {
			lastChanged = time.Unix(0, empNano).UTC().Format(time.RFC3339)
		}
		changed[emp.ID] = ChangedEmployee{
			ID:          emp.ID,
			Action:      action,
			LastChanged: lastChanged,
		}
		if empNano > latestNano {
			latestNano = empNano
			latestStr = lastChanged
		}
	}

	if latestStr == "" {
		latestStr = time.Now().UTC().Format(time.RFC3339)
	}

	saasutil.WriteJSON(w, http.StatusOK, ChangedEmployeesResponse{
		Latest:    latestStr,
		Employees: changed,
	})
}

func nullableString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func parseSinceTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05-0700",
		"2006-01-02T15:04:05Z0700",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if ts, err := time.Parse(layout, s); err == nil {
			return ts, true
		}
	}
	return time.Time{}, false
}

func parseDateYMD(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if len(s) != 10 {
		return time.Time{}, false
	}
	ts, err := time.Parse("2006-01-02", s)
	if err != nil {
		return time.Time{}, false
	}
	return ts, true
}

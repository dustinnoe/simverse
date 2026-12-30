package servicenow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func prepareNewRecord(table string, input map[string]any, actor, now string, meta *twinMeta) map[string]any {
	rec := make(map[string]any, len(input)+8)
	for k, v := range input {
		rec[k] = v
	}

	sysID := strings.TrimSpace(fieldStringValue(rec, "sys_id"))
	if sysID == "" {
		sysID = newSysID()
	}
	rec["sys_id"] = sysID

	className := normalizeTableName(fieldStringValue(rec, "sys_class_name"))
	if isCMDBTable(table) {
		if table == "cmdb_ci" {
			if className == "" || !isCMDBTable(className) {
				className = "cmdb_ci"
			}
		} else {
			className = table
		}
	} else {
		className = table
	}
	rec["sys_class_name"] = className

	// Auto-number supported task tables if caller didn't supply a number.
	if _, hasRule := tableNumberRules[table]; hasRule {
		num := strings.TrimSpace(fieldStringValue(rec, "number"))
		if num == "" {
			num = nextNumberForTable(meta, table)
			rec["number"] = num
		} else {
			advanceCounterFromNumber(meta, table, num)
		}
	}

	// Table-specific sensible ServiceNow defaults.
	switch table {
	case "incident":
		setDefaultField(rec, "active", "true")
		setDefaultField(rec, "state", "1")
		setDefaultField(rec, "impact", "3")
		setDefaultField(rec, "urgency", "3")
		setDefaultField(rec, "priority", "4")
	case "change_request":
		setDefaultField(rec, "active", "true")
		setDefaultField(rec, "state", "-5")
		setDefaultField(rec, "approval", "not requested")
		setDefaultField(rec, "type", "normal")
		setDefaultField(rec, "risk", "3")
		setDefaultField(rec, "impact", "3")
	case "problem":
		setDefaultField(rec, "active", "true")
		setDefaultField(rec, "state", "101")
	case "sc_request":
		setDefaultField(rec, "active", "true")
		setDefaultField(rec, "request_state", "requested")
		setDefaultField(rec, "approval", "requested")
	case "sys_user", "sys_user_group":
		setDefaultField(rec, "active", "true")
	default:
		if isCMDBTable(table) {
			setDefaultField(rec, "operational_status", "1")
			setDefaultField(rec, "install_status", "1")
		}
	}

	setDefaultField(rec, "sys_created_on", now)
	setDefaultField(rec, "sys_created_by", actor)
	setDefaultField(rec, "sys_updated_on", now)
	setDefaultField(rec, "sys_updated_by", actor)
	setDefaultField(rec, "sys_mod_count", "0")

	return rec
}

func setDefaultField(rec map[string]any, key, val string) {
	if existing, ok := rec[key]; !ok || existing == nil || strings.TrimSpace(fmt.Sprint(existing)) == "" {
		rec[key] = val
	}
}

func (t *Twin) listTableRecordsLocked(ctx context.Context, table string) ([]map[string]any, error) {
	// Special parent table "task" aggregates core task child tables if queried.
	if table == "task" {
		childTables := []string{"incident", "change_request", "problem", "sc_request", "task"}
		out := make([]map[string]any, 0)
		for _, ct := range childTables {
			recs, err := t.db.List(ctx, storageKindForTable(ct))
			if err != nil {
				return nil, err
			}
			for _, rec := range recs {
				var m map[string]any
				if err := json.Unmarshal(rec.Payload, &m); err == nil {
					out = append(out, m)
				}
			}
		}
		return out, nil
	}

	recs, err := t.db.List(ctx, storageKindForTable(table))
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(recs))
	for _, rec := range recs {
		var m map[string]any
		if err := json.Unmarshal(rec.Payload, &m); err != nil {
			continue
		}
		// When querying a specific CMDB subclass (e.g. cmdb_ci_server), filter by sys_class_name.
		if isCMDBTable(table) && table != "cmdb_ci" {
			if !strings.EqualFold(fieldStringValue(m, "sys_class_name"), table) {
				continue
			}
		}
		out = append(out, m)
	}
	return out, nil
}

func (t *Twin) getTableRecordLocked(ctx context.Context, table, sysID string) (map[string]any, error) {
	var m map[string]any
	err := t.db.Get(ctx, storageKindForTable(table), sysID, &m)
	if err != nil {
		return nil, err
	}
	if isCMDBTable(table) && table != "cmdb_ci" {
		if !strings.EqualFold(fieldStringValue(m, "sys_class_name"), table) {
			return nil, store.ErrNotFound
		}
	}
	return m, nil
}

func (t *Twin) handleTableCollection(w http.ResponseWriter, r *http.Request, actor, table string) {
	switch r.Method {
	case http.MethodGet:
		t.handleTableList(w, r, table)
	case http.MethodPost:
		t.handleTableCreate(w, r, actor, table)
	default:
		writeMethodNotAllowed(w, r.Method)
	}
}

func (t *Twin) handleTableList(w http.ResponseWriter, r *http.Request, table string) {
	ctx := r.Context()

	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		writeSnowError(w, http.StatusInternalServerError, "Internal error", err.Error())
		return
	}
	records, err := t.listTableRecordsLocked(ctx, table)
	t.mu.Unlock()
	if err != nil {
		writeSnowError(w, http.StatusInternalServerError, "Internal error", err.Error())
		return
	}

	pq := parseSysparmQuery(r.URL.Query().Get("sysparm_query"))
	matched := make([]map[string]any, 0, len(records))
	for _, rec := range records {
		if pq.matches(rec) {
			matched = append(matched, rec)
		}
	}
	pq.applySort(matched)

	total := len(matched)
	w.Header().Set("X-Total-Count", strconv.Itoa(total))

	offset := saasutil.IntQuery(r, "sysparm_offset", 0, 1000000)
	limitRaw := strings.TrimSpace(r.URL.Query().Get("sysparm_limit"))
	var page []map[string]any
	if limitRaw == "0" {
		page = []map[string]any{}
	} else {
		limit := saasutil.IntQuery(r, "sysparm_limit", 1000, 10000)
		page, _ = saasutil.PaginateSlice(matched, offset, limit)
	}

	fields := parseSysparmFields(r.URL.Query().Get("sysparm_fields"))
	result := make([]map[string]any, 0, len(page))
	for _, rec := range page {
		result = append(result, projectRecord(rec, fields))
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"result": result,
	})
}

func (t *Twin) handleTableCreate(w http.ResponseWriter, r *http.Request, actor, table string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeBadRequest(w, "Invalid JSON payload: "+err.Error())
		return
	}
	if body == nil {
		body = map[string]any{}
	}

	ctx := r.Context()
	now := snowNow()

	t.mu.Lock()
	meta, err := t.ensureBootstrappedLocked(ctx)
	if err != nil {
		t.mu.Unlock()
		writeSnowError(w, http.StatusInternalServerError, "Internal error", err.Error())
		return
	}

	rec := prepareNewRecord(table, body, actor, now, &meta)
	sysID := fieldStringValue(rec, "sys_id")

	if err := t.db.Put(ctx, storageKindForTable(table), sysID, rec); err != nil {
		t.mu.Unlock()
		writeSnowError(w, http.StatusInternalServerError, "Failed to persist record", err.Error())
		return
	}
	if err := t.saveMetaLocked(ctx, meta); err != nil {
		t.mu.Unlock()
		writeSnowError(w, http.StatusInternalServerError, "Failed to update counters", err.Error())
		return
	}
	t.mu.Unlock()

	t.emitCreateTelemetry(table, actor, rec)

	fields := parseSysparmFields(r.URL.Query().Get("sysparm_fields"))
	saasutil.WriteJSON(w, http.StatusCreated, map[string]any{
		"result": projectRecord(rec, fields),
	})
}

func (t *Twin) handleTableRecord(w http.ResponseWriter, r *http.Request, actor, table, sysID string) {
	switch r.Method {
	case http.MethodGet:
		t.handleTableGet(w, r, table, sysID)
	case http.MethodPatch, http.MethodPut:
		t.handleTableUpdate(w, r, actor, table, sysID)
	case http.MethodDelete:
		t.handleTableDelete(w, r, actor, table, sysID)
	default:
		writeMethodNotAllowed(w, r.Method)
	}
}

func (t *Twin) handleTableGet(w http.ResponseWriter, r *http.Request, table, sysID string) {
	ctx := r.Context()
	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		writeSnowError(w, http.StatusInternalServerError, "Internal error", err.Error())
		return
	}
	rec, err := t.getTableRecordLocked(ctx, table, sysID)
	t.mu.Unlock()
	if errors.Is(err, store.ErrNotFound) {
		writeNotFoundRecord(w)
		return
	}
	if err != nil {
		writeSnowError(w, http.StatusInternalServerError, "Internal error", err.Error())
		return
	}

	fields := parseSysparmFields(r.URL.Query().Get("sysparm_fields"))
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"result": projectRecord(rec, fields),
	})
}

func (t *Twin) handleTableUpdate(w http.ResponseWriter, r *http.Request, actor, table, sysID string) {
	var patch map[string]any
	if err := saasutil.DecodeJSON(r, &patch); err != nil {
		writeBadRequest(w, "Invalid JSON payload: "+err.Error())
		return
	}
	if patch == nil {
		patch = map[string]any{}
	}

	ctx := r.Context()
	now := snowNow()

	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		writeSnowError(w, http.StatusInternalServerError, "Internal error", err.Error())
		return
	}
	existing, err := t.getTableRecordLocked(ctx, table, sysID)
	if errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeNotFoundRecord(w)
		return
	}
	if err != nil {
		t.mu.Unlock()
		writeSnowError(w, http.StatusInternalServerError, "Internal error", err.Error())
		return
	}

	prevState := fieldStringValue(existing, "state")
	prevApproval := fieldStringValue(existing, "approval")

	updated := make(map[string]any, len(existing)+len(patch))
	for k, v := range existing {
		updated[k] = v
	}
	for k, v := range patch {
		// Prevent mutating immutable identity metadata.
		switch k {
		case "sys_id", "sys_created_on", "sys_created_by":
			continue
		case "sys_class_name":
			if isCMDBTable(table) && isCMDBTable(normalizeTableName(fmt.Sprint(v))) {
				updated[k] = normalizeTableName(fmt.Sprint(v))
			}
			continue
		default:
			updated[k] = v
		}
	}

	modCount, _ := strconv.Atoi(fieldStringValue(existing, "sys_mod_count"))
	updated["sys_mod_count"] = strconv.Itoa(modCount + 1)
	updated["sys_updated_on"] = now
	updated["sys_updated_by"] = actor

	// Incident lifecycle helpers: populate resolved_at / closed_at automatically.
	if table == "incident" {
		newState := strings.ToLower(strings.TrimSpace(fieldStringValue(updated, "state")))
		if newState == "6" || newState == "resolved" {
			setDefaultField(updated, "resolved_at", now)
			setDefaultField(updated, "resolved_by", actor)
		}
		if newState == "7" || newState == "closed" {
			setDefaultField(updated, "closed_at", now)
			setDefaultField(updated, "closed_by", actor)
			updated["active"] = "false"
		}
	}

	if err := t.db.Put(ctx, storageKindForTable(table), sysID, updated); err != nil {
		t.mu.Unlock()
		writeSnowError(w, http.StatusInternalServerError, "Failed to update record", err.Error())
		return
	}
	t.mu.Unlock()

	t.emitUpdateTelemetry(table, actor, prevState, prevApproval, updated)

	fields := parseSysparmFields(r.URL.Query().Get("sysparm_fields"))
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"result": projectRecord(updated, fields),
	})
}

func (t *Twin) handleTableDelete(w http.ResponseWriter, r *http.Request, actor, table, sysID string) {
	ctx := r.Context()

	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		writeSnowError(w, http.StatusInternalServerError, "Internal error", err.Error())
		return
	}
	existing, err := t.getTableRecordLocked(ctx, table, sysID)
	if errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeNotFoundRecord(w)
		return
	}
	if err != nil {
		t.mu.Unlock()
		writeSnowError(w, http.StatusInternalServerError, "Internal error", err.Error())
		return
	}
	deleted, err := t.db.Delete(ctx, storageKindForTable(table), sysID)
	t.mu.Unlock()
	if err != nil {
		writeSnowError(w, http.StatusInternalServerError, "Failed to delete record", err.Error())
		return
	}
	if !deleted {
		writeNotFoundRecord(w)
		return
	}

	if isCMDBTable(table) {
		t.emitAudit("info", fmt.Sprintf("CMDB CI %s deleted", fieldStringValue(existing, "name")), map[string]any{
			"action":         "cmdb.deleted",
			"table":          table,
			"sys_class_name": fieldStringValue(existing, "sys_class_name"),
			"sys_id":         sysID,
			"name":           fieldStringValue(existing, "name"),
			"actor":          actor,
		})
	}

	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleStats(w http.ResponseWriter, r *http.Request, table string) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, r.Method)
		return
	}
	ctx := r.Context()
	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		writeSnowError(w, http.StatusInternalServerError, "Internal error", err.Error())
		return
	}
	records, err := t.listTableRecordsLocked(ctx, table)
	t.mu.Unlock()
	if err != nil {
		writeSnowError(w, http.StatusInternalServerError, "Internal error", err.Error())
		return
	}

	q := r.URL.Query()
	pq := parseSysparmQuery(q.Get("sysparm_query"))
	matched := make([]map[string]any, 0, len(records))
	for _, rec := range records {
		if pq.matches(rec) {
			matched = append(matched, rec)
		}
	}

	includeCount := !strings.EqualFold(strings.TrimSpace(q.Get("sysparm_count")), "false")
	groupBy := strings.TrimSpace(q.Get("sysparm_group_by"))

	if groupBy != "" {
		groups := make(map[string]int)
		for _, rec := range matched {
			v := fieldStringValue(rec, groupBy)
			groups[v]++
		}
		keys := make([]string, 0, len(groups))
		for k := range groups {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		results := make([]map[string]any, 0, len(keys))
		for _, k := range keys {
			stats := map[string]any{}
			if includeCount {
				stats["count"] = strconv.Itoa(groups[k])
			}
			results = append(results, map[string]any{
				"stats": stats,
				"groupby_fields": []map[string]any{
					{
						"field": groupBy,
						"value": k,
					},
				},
			})
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"result": results,
		})
		return
	}

	stats := map[string]any{}
	if includeCount {
		stats["count"] = strconv.Itoa(len(matched))
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"result": map[string]any{
			"stats": stats,
		},
	})
}

func isResolvedIncidentState(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return s == "6" || s == "resolved" || s == "7" || s == "closed"
}

func (t *Twin) emitCreateTelemetry(table, actor string, rec map[string]any) {
	sysID := fieldStringValue(rec, "sys_id")
	number := fieldStringValue(rec, "number")

	switch {
	case table == "incident":
		priority := fieldStringValue(rec, "priority")
		sev := "info"
		if priority == "1" || priority == "2" {
			sev = "warn"
		}
		t.emitAudit(sev, fmt.Sprintf("Incident %s created: %s", number, fieldStringValue(rec, "short_description")), map[string]any{
			"action":            "incident.created",
			"table":             "incident",
			"sys_id":            sysID,
			"number":            number,
			"priority":          priority,
			"state":             fieldStringValue(rec, "state"),
			"short_description": fieldStringValue(rec, "short_description"),
			"actor":             actor,
		})
		if isResolvedIncidentState(fieldStringValue(rec, "state")) {
			t.emitAudit("info", fmt.Sprintf("Incident %s resolved", number), map[string]any{
				"action": "incident.resolved",
				"table":  "incident",
				"sys_id": sysID,
				"number": number,
				"state":  fieldStringValue(rec, "state"),
				"actor":  actor,
			})
		}
	case table == "change_request":
		approval := strings.ToLower(strings.TrimSpace(fieldStringValue(rec, "approval")))
		if approval == "approved" || approval == "rejected" {
			t.emitAudit("info", fmt.Sprintf("Change request %s %s", number, approval), map[string]any{
				"action":   "change." + approval,
				"table":    "change_request",
				"sys_id":   sysID,
				"number":   number,
				"approval": approval,
				"actor":    actor,
			})
		}
	case isCMDBTable(table):
		t.emitAudit("info", fmt.Sprintf("CMDB CI %s created", fieldStringValue(rec, "name")), map[string]any{
			"action":         "cmdb.created",
			"table":          table,
			"sys_class_name": fieldStringValue(rec, "sys_class_name"),
			"sys_id":         sysID,
			"name":           fieldStringValue(rec, "name"),
			"ip_address":     fieldStringValue(rec, "ip_address"),
			"actor":          actor,
		})
	}
}

func (t *Twin) emitUpdateTelemetry(table, actor, prevState, prevApproval string, rec map[string]any) {
	sysID := fieldStringValue(rec, "sys_id")
	number := fieldStringValue(rec, "number")

	switch {
	case table == "incident":
		newState := fieldStringValue(rec, "state")
		if !isResolvedIncidentState(prevState) && isResolvedIncidentState(newState) {
			t.emitAudit("info", fmt.Sprintf("Incident %s resolved", number), map[string]any{
				"action":     "incident.resolved",
				"table":      "incident",
				"sys_id":     sysID,
				"number":     number,
				"state":      newState,
				"close_code": fieldStringValue(rec, "close_code"),
				"actor":      actor,
			})
		}
	case table == "change_request":
		newApproval := strings.ToLower(strings.TrimSpace(fieldStringValue(rec, "approval")))
		if !strings.EqualFold(prevApproval, newApproval) && (newApproval == "approved" || newApproval == "rejected") {
			t.emitAudit("info", fmt.Sprintf("Change request %s %s", number, newApproval), map[string]any{
				"action":   "change." + newApproval,
				"table":    "change_request",
				"sys_id":   sysID,
				"number":   number,
				"approval": newApproval,
				"state":    fieldStringValue(rec, "state"),
				"actor":    actor,
			})
		}
	case isCMDBTable(table):
		t.emitAudit("info", fmt.Sprintf("CMDB CI %s updated", fieldStringValue(rec, "name")), map[string]any{
			"action":         "cmdb.updated",
			"table":          table,
			"sys_class_name": fieldStringValue(rec, "sys_class_name"),
			"sys_id":         sysID,
			"name":           fieldStringValue(rec, "name"),
			"ip_address":     fieldStringValue(rec, "ip_address"),
			"actor":          actor,
		})
	}
}

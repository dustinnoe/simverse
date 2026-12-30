package bamboohr

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func buildSeedWebhook(m map[string]any, counters *Counters, nowStr string) Webhook {
	id := stringFromAny(m["id"])
	if id == "" {
		id = strconv.FormatInt(counters.NextWebhookID, 10)
		counters.NextWebhookID++
	} else if n, err := strconv.ParseInt(id, 10, 64); err == nil && n >= counters.NextWebhookID {
		counters.NextWebhookID = n + 1
	}

	name := stringFromAny(m["name"])
	if name == "" {
		name = "Webhook " + id
	}
	urlStr := stringFromAny(m["url"])
	format := stringFromAny(m["format"])
	if format == "" {
		format = "json"
	}

	privateKey := stringFromAny(m["privateKey"])
	if privateKey == "" {
		privateKey = stringFromAny(m["private_key"])
	}
	if privateKey == "" {
		privateKey = stringFromAny(m["secret"])
	}
	if privateKey == "" {
		privateKey = saasutil.RandomID("", 32)
	}

	monitorFields := parseStringList(m["monitorFields"])
	if len(monitorFields) == 0 {
		monitorFields = parseStringList(m["monitor_fields"])
	}

	postFields := parsePostFields(m["postFields"])
	if len(postFields) == 0 {
		postFields = parsePostFields(m["post_fields"])
	}

	events := parseStringList(m["events"])

	active := true
	if rawActive, ok := m["active"].(bool); ok {
		active = rawActive
	}

	includeDomain := false
	if rawInc, ok := m["includeCompanyDomain"].(bool); ok {
		includeDomain = rawInc
	} else if rawInc, ok := m["include_company_domain"].(bool); ok {
		includeDomain = rawInc
	}

	created := stringFromAny(m["created"])
	if created == "" {
		created = nowStr
	}

	wh := Webhook{
		ID:                   id,
		Name:                 name,
		Created:              created,
		MonitorFields:        monitorFields,
		PostFields:           postFields,
		URL:                  urlStr,
		Format:               format,
		IncludeCompanyDomain: includeDomain,
		Events:               events,
		PrivateKey:           privateKey,
		Active:               active,
	}
	if freq, ok := m["frequency"].(map[string]any); ok {
		wh.Frequency = freq
	}
	if lim, ok := m["limit"].(map[string]any); ok {
		wh.Limit = lim
	}
	return wh
}

func (t *Twin) routeWebhooks(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, companyDomain string, parts []string) {
	_ = cred
	_ = companyDomain

	// GET/POST /v1/webhooks/ (or /v1/webhooks)
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListWebhooks(w, r)
		case http.MethodPost:
			t.handleCreateWebhook(w, r)
		default:
			writeBambooError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Use GET or POST for /v1/webhooks/.")
		}
		return
	}

	// GET/PUT/DELETE /v1/webhooks/{id}
	if len(parts) == 1 {
		whID := parts[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetWebhook(w, r, whID)
		case http.MethodPut:
			t.handleUpdateWebhook(w, r, whID)
		case http.MethodDelete:
			t.handleDeleteWebhook(w, r, whID)
		default:
			writeBambooError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Use GET, PUT, or DELETE for /v1/webhooks/{id}.")
		}
		return
	}

	// GET /v1/webhooks/{id}/log
	if len(parts) == 2 && parts[1] == "log" {
		if r.Method != http.MethodGet {
			writeBambooError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Only GET is allowed for /v1/webhooks/{id}/log.")
			return
		}
		t.handleWebhookLog(w, r, parts[0])
		return
	}

	writeBambooError(w, http.StatusNotFound, "Not Found", "Webhook endpoint not found.")
}

func (t *Twin) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	hooks, err := t.listWebhooksLocked(r.Context())
	if err != nil {
		writeBambooError(w, http.StatusInternalServerError, "Internal Server Error", "Failed to load webhooks.")
		return
	}
	views := make([]Webhook, 0, len(hooks))
	for _, wh := range hooks {
		views = append(views, wh.PublicView())
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"webhooks": views,
	})
}

func (t *Twin) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	body, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeBambooError(w, http.StatusBadRequest, "Bad Request", "Malformed request body.")
		return
	}

	name := stringFromAny(body["name"])
	urlStr := stringFromAny(body["url"])
	if name == "" || urlStr == "" {
		writeBambooError(w, http.StatusBadRequest, "Bad Request", "name and url are required to create a webhook.")
		return
	}

	format := strings.ToLower(stringFromAny(body["format"]))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "form" {
		writeBambooError(w, http.StatusBadRequest, "Bad Request", "format must be json or form.")
		return
	}

	privateKey := stringFromAny(body["privateKey"])
	if privateKey == "" {
		privateKey = stringFromAny(body["secret"])
	}
	if privateKey == "" {
		privateKey = saasutil.RandomID("", 32)
	}

	monitorFields := parseStringList(body["monitorFields"])
	postFields := parsePostFields(body["postFields"])
	events := parseStringList(body["events"])

	active := true
	if rawActive, ok := body["active"].(bool); ok {
		active = rawActive
	}
	includeDomain := false
	if rawInc, ok := body["includeCompanyDomain"].(bool); ok {
		includeDomain = rawInc
	}

	counters := t.loadCountersLocked(r.Context())
	id := strconv.FormatInt(counters.NextWebhookID, 10)
	counters.NextWebhookID++

	wh := Webhook{
		ID:                   id,
		Name:                 name,
		Created:              time.Now().UTC().Format("2006-01-02 15:04:05"),
		MonitorFields:        monitorFields,
		PostFields:           postFields,
		URL:                  urlStr,
		Format:               format,
		IncludeCompanyDomain: includeDomain,
		Events:               events,
		PrivateKey:           privateKey,
		Active:               active,
	}
	if freq, ok := body["frequency"].(map[string]any); ok {
		wh.Frequency = freq
	}
	if lim, ok := body["limit"].(map[string]any); ok {
		wh.Limit = lim
	}

	if err := t.repo.Put(r.Context(), kindWebhook, wh.ID, wh); err != nil {
		writeBambooError(w, http.StatusInternalServerError, "Internal Server Error", "Failed to save webhook.")
		return
	}
	if err := t.saveCountersLocked(r.Context(), counters); err != nil {
		writeBambooError(w, http.StatusInternalServerError, "Internal Server Error", "Failed to update counter.")
		return
	}

	// BambooHR returns privateKey in the 201 Created response.
	saasutil.WriteJSON(w, http.StatusCreated, wh)
}

func (t *Twin) handleGetWebhook(w http.ResponseWriter, r *http.Request, whID string) {
	wh, err := t.getWebhookLocked(r.Context(), whID)
	if err != nil {
		writeBambooError(w, http.StatusNotFound, "Not Found", "Webhook not found.")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, wh.PublicView())
}

func (t *Twin) handleUpdateWebhook(w http.ResponseWriter, r *http.Request, whID string) {
	wh, err := t.getWebhookLocked(r.Context(), whID)
	if err != nil {
		writeBambooError(w, http.StatusNotFound, "Not Found", "Webhook not found.")
		return
	}

	body, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeBambooError(w, http.StatusBadRequest, "Bad Request", "Malformed request body.")
		return
	}

	if v, ok := body["name"]; ok {
		s := stringFromAny(v)
		if s == "" {
			writeBambooError(w, http.StatusBadRequest, "Bad Request", "name cannot be empty.")
			return
		}
		wh.Name = s
	}
	if v, ok := body["url"]; ok {
		s := stringFromAny(v)
		if s == "" {
			writeBambooError(w, http.StatusBadRequest, "Bad Request", "url cannot be empty.")
			return
		}
		wh.URL = s
	}
	if v, ok := body["format"]; ok {
		f := strings.ToLower(stringFromAny(v))
		if f != "json" && f != "form" {
			writeBambooError(w, http.StatusBadRequest, "Bad Request", "format must be json or form.")
			return
		}
		wh.Format = f
	}
	if v, ok := body["monitorFields"]; ok {
		wh.MonitorFields = parseStringList(v)
	}
	if v, ok := body["postFields"]; ok {
		wh.PostFields = parsePostFields(v)
	}
	if v, ok := body["events"]; ok {
		wh.Events = parseStringList(v)
	}
	if v, ok := body["privateKey"]; ok {
		if s := stringFromAny(v); s != "" {
			wh.PrivateKey = s
		}
	} else if v, ok := body["secret"]; ok {
		if s := stringFromAny(v); s != "" {
			wh.PrivateKey = s
		}
	}
	if rawActive, ok := body["active"].(bool); ok {
		wh.Active = rawActive
	}
	if rawInc, ok := body["includeCompanyDomain"].(bool); ok {
		wh.IncludeCompanyDomain = rawInc
	}
	if freq, ok := body["frequency"].(map[string]any); ok {
		wh.Frequency = freq
	}
	if lim, ok := body["limit"].(map[string]any); ok {
		wh.Limit = lim
	}

	if err := t.repo.Put(r.Context(), kindWebhook, wh.ID, wh); err != nil {
		writeBambooError(w, http.StatusInternalServerError, "Internal Server Error", "Failed to update webhook.")
		return
	}

	saasutil.WriteJSON(w, http.StatusOK, wh.PublicView())
}

func (t *Twin) handleDeleteWebhook(w http.ResponseWriter, r *http.Request, whID string) {
	if _, err := t.getWebhookLocked(r.Context(), whID); err != nil {
		writeBambooError(w, http.StatusNotFound, "Not Found", "Webhook not found.")
		return
	}
	if _, err := t.repo.Delete(r.Context(), kindWebhook, whID); err != nil {
		writeBambooError(w, http.StatusInternalServerError, "Internal Server Error", "Failed to delete webhook.")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"id":      whID,
		"deleted": true,
	})
}

func (t *Twin) handleWebhookLog(w http.ResponseWriter, r *http.Request, whID string) {
	if _, err := t.getWebhookLocked(r.Context(), whID); err != nil {
		writeBambooError(w, http.StatusNotFound, "Not Found", "Webhook not found.")
		return
	}
	deliveries, err := t.webhooks.ListDeliveries(r.Context())
	if err != nil {
		writeBambooError(w, http.StatusInternalServerError, "Internal Server Error", "Failed to load webhook deliveries.")
		return
	}
	filtered := make([]saasutil.WebhookDelivery, 0)
	for _, d := range deliveries {
		if d.HookID == whID {
			filtered = append(filtered, d)
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"logs": filtered,
	})
}

// dispatchEmployeeWebhookLocked dispatches HMAC-SHA256 signed BambooHR JSON payloads to matching active webhooks.
// BambooHR signs deliveries using:
//
//	X-BambooHR-Timestamp: <unix_timestamp>
//	X-BambooHR-Signature: hex(HMAC-SHA256(privateKey, rawBody + timestamp))
func (t *Twin) dispatchEmployeeWebhookLocked(ctx context.Context, companyDomain, event string, emp Employee, changedFields []string) {
	hooks, err := t.listWebhooksLocked(ctx)
	if err != nil || len(hooks) == 0 {
		return
	}

	now := time.Now().UTC()
	tsHeader := strconv.FormatInt(now.Unix(), 10)
	lastSent := now.Format("2006-01-02 15:04:05")

	for _, wh := range hooks {
		if !wh.Active || strings.TrimSpace(wh.URL) == "" {
			continue
		}
		if !webhookMatchesEmployeeEvent(wh, event, changedFields) {
			continue
		}

		postedFields := make(map[string]any)
		if len(wh.PostFields) > 0 {
			for fk, label := range wh.PostFields {
				val, _ := emp.GetField(fk)
				if label == "" {
					if known, ok := fieldNameLookup[fk]; ok {
						label = known
					} else {
						label = fk
					}
				}
				postedFields[fk] = map[string]any{
					"name":  label,
					"value": nullableString(val),
				}
			}
		} else {
			for fk, fv := range emp.Fields {
				label := fk
				if known, ok := fieldNameLookup[fk]; ok {
					label = known
				}
				postedFields[fk] = map[string]any{
					"name":  label,
					"value": nullableString(fv),
				}
			}
		}

		envelope := map[string]any{
			"event": event,
			"employees": []map[string]any{
				{
					"id":            emp.ID,
					"action":        emp.ChangeAction,
					"timestamp":     emp.LastChanged,
					"changedFields": changedFields,
					"fields":        postedFields,
				},
			},
		}
		if wh.IncludeCompanyDomain || companyDomain != "" {
			envelope["companyDomain"] = companyDomain
		}

		payload, err := json.Marshal(envelope)
		if err != nil {
			continue
		}

		signedMsg := make([]byte, 0, len(payload)+len(tsHeader))
		signedMsg = append(signedMsg, payload...)
		signedMsg = append(signedMsg, tsHeader...)
		sig := saasutil.HMACSHA256Hex(wh.PrivateKey, signedMsg)

		headers := map[string]string{
			"X-BambooHR-Signature": sig,
			"X-BambooHR-Timestamp": tsHeader,
			"X-BambooHR-Event":     event,
		}

		t.webhooks.DispatchAsync(wh.ID, event, wh.URL, payload, headers)

		wh.LastSent = &lastSent
		_ = t.repo.Put(ctx, kindWebhook, wh.ID, wh)
	}
}

func webhookMatchesEmployeeEvent(wh Webhook, event string, changedFields []string) bool {
	if len(wh.Events) > 0 {
		matchedEvent := false
		for _, ev := range wh.Events {
			ev = strings.TrimSpace(ev)
			if ev == "*" || strings.EqualFold(ev, event) {
				matchedEvent = true
				break
			}
		}
		if !matchedEvent {
			return false
		}
	}

	// For updates, if monitorFields is configured (and doesn't contain "*"), require overlap with changedFields.
	if event == "employee.updated" && len(wh.MonitorFields) > 0 {
		for _, mf := range wh.MonitorFields {
			if strings.TrimSpace(mf) == "*" {
				return true
			}
			for _, cf := range changedFields {
				if strings.EqualFold(strings.TrimSpace(mf), cf) {
					return true
				}
			}
		}
		return false
	}

	return true
}

func parseStringList(raw any) []string {
	if raw == nil {
		return []string{}
	}
	out := make([]string, 0)
	switch v := raw.(type) {
	case []string:
		for _, s := range v {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	case []any:
		for _, elem := range v {
			if s := stringFromAny(elem); s != "" {
				out = append(out, s)
			}
		}
	case string:
		for _, s := range strings.Split(v, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

func parsePostFields(raw any) map[string]string {
	out := make(map[string]string)
	if raw == nil {
		return out
	}
	switch v := raw.(type) {
	case map[string]any:
		for k, val := range v {
			k = strings.TrimSpace(k)
			if k != "" {
				out[k] = stringFromAny(val)
			}
		}
	case map[string]string:
		for k, val := range v {
			k = strings.TrimSpace(k)
			if k != "" {
				out[k] = strings.TrimSpace(val)
			}
		}
	case []any:
		for _, elem := range v {
			if k := stringFromAny(elem); k != "" {
				label := k
				if known, ok := fieldNameLookup[k]; ok {
					label = known
				}
				out[k] = label
			}
		}
	}
	return out
}

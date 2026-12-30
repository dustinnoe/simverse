package greenhouse

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func buildSeedWebhook(m map[string]any, counters *Counters, now string) Webhook {
	id := stringFromAny(m["id"])
	if id == "" {
		id = strconv.FormatInt(counters.NextWebhookID, 10)
		counters.NextWebhookID++
	} else if n, err := strconv.ParseInt(id, 10, 64); err == nil && n >= counters.NextWebhookID {
		counters.NextWebhookID = n + 1
	}

	name := stringFromAny(m["name"])
	if name == "" {
		name = "Greenhouse Webhook " + id
	}
	urlStr := stringFromAny(m["url"])
	if urlStr == "" {
		urlStr = stringFromAny(m["endpoint"])
	}
	secret := stringFromAny(m["secret"])
	if secret == "" {
		secret = stringFromAny(m["secret_key"])
	}
	if secret == "" {
		secret = saasutil.RandomID("gh_whsec_", 16)
	}

	events := parseStringSlice(m["events"])
	if len(events) == 0 {
		if ev := stringFromAny(m["event"]); ev != "" {
			events = []string{ev}
		} else if act := stringFromAny(m["action"]); act != "" {
			events = []string{act}
		} else if when := stringFromAny(m["when"]); when != "" {
			events = []string{when}
		} else {
			events = []string{"*"}
		}
	}

	active := boolFromAny(m["active"], true)
	createdAt := stringFromAny(m["created_at"])
	if createdAt == "" {
		createdAt = now
	}

	return Webhook{
		ID:        id,
		Name:      name,
		URL:       urlStr,
		Secret:    secret,
		Events:    events,
		Active:    active,
		CreatedAt: createdAt,
	}
}

func (t *Twin) routeWebhooks(w http.ResponseWriter, r *http.Request, parts []string) {
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			hooks, err := t.listWebhooksLocked(r.Context())
			if err != nil {
				writeGreenhouseError(w, http.StatusInternalServerError, "Failed to load webhooks")
				return
			}
			saasutil.WriteJSON(w, http.StatusOK, paginateHarvest(w, r, hooks))
		case http.MethodPost:
			t.handleCreateWebhook(w, r)
		default:
			writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	whID := parts[0]
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			var wh Webhook
			if err := t.repo.Get(r.Context(), kindWebhook, whID, &wh); err != nil {
				writeGreenhouseError(w, http.StatusNotFound, "Webhook not found")
				return
			}
			saasutil.WriteJSON(w, http.StatusOK, wh)
		case http.MethodDelete:
			deleted, err := t.repo.Delete(r.Context(), kindWebhook, whID)
			if err != nil {
				writeGreenhouseError(w, http.StatusInternalServerError, "Failed to delete webhook")
				return
			}
			if !deleted {
				writeGreenhouseError(w, http.StatusNotFound, "Webhook not found")
				return
			}
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{"message": "Webhook deleted", "id": whID})
		default:
			writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	if len(parts) == 2 && parts[1] == "deliveries" {
		if r.Method != http.MethodGet {
			writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		var wh Webhook
		if err := t.repo.Get(r.Context(), kindWebhook, whID, &wh); err != nil {
			writeGreenhouseError(w, http.StatusNotFound, "Webhook not found")
			return
		}
		deliveries, err := t.webhooks.ListDeliveries(r.Context())
		if err != nil {
			writeGreenhouseError(w, http.StatusInternalServerError, "Failed to load deliveries")
			return
		}
		filtered := make([]saasutil.WebhookDelivery, 0)
		for _, d := range deliveries {
			if d.HookID == whID {
				filtered = append(filtered, d)
			}
		}
		saasutil.WriteJSON(w, http.StatusOK, filtered)
		return
	}

	writeGreenhouseError(w, http.StatusNotFound, "Not found")
}

func (t *Twin) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	onBehalfOf, err := parseOnBehalfOf(r)
	if err != nil {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGreenhouseError(w, http.StatusBadRequest, "Malformed JSON body")
		return
	}
	urlStr := stringFromAny(body["url"])
	if urlStr == "" {
		urlStr = stringFromAny(body["endpoint"])
	}
	if urlStr == "" {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, "Invalid parameters", FieldError{
			Message: "url is required",
			Field:   "url",
		})
		return
	}

	counters := t.loadCountersLocked(r.Context())
	wh := buildSeedWebhook(body, &counters, store.NowUTC())
	if err := t.repo.Put(r.Context(), kindWebhook, wh.ID, wh); err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to save webhook")
		return
	}
	_ = t.saveCountersLocked(r.Context(), counters)
	t.recordAuditLocked(r.Context(), r, onBehalfOf, "webhook", wh.ID)
	saasutil.WriteJSON(w, http.StatusCreated, wh)
}

// dispatchWebhookLocked sends Greenhouse-formatted webhook payloads asynchronously to all
// matching active webhooks, signing each delivery with:
//
//	Signature: sha256 <hmac_sha256_hex>
func (t *Twin) dispatchWebhookLocked(ctx context.Context, action string, payloadObj map[string]any) {
	hooks, err := t.listWebhooksLocked(ctx)
	if err != nil || len(hooks) == 0 {
		return
	}

	envelope := map[string]any{
		"action":  action,
		"payload": payloadObj,
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		return
	}

	for _, wh := range hooks {
		if !wh.Active || strings.TrimSpace(wh.URL) == "" {
			continue
		}
		if !webhookMatchesEvent(wh, action) {
			continue
		}
		sigHex := saasutil.HMACSHA256Hex(wh.Secret, raw)
		headers := map[string]string{
			"Signature":           "sha256 " + sigHex,
			"Greenhouse-Event-ID": store.NewUUIDv7(),
		}
		t.webhooks.DispatchAsync(wh.ID, action, wh.URL, raw, headers)
	}
}

func webhookMatchesEvent(wh Webhook, action string) bool {
	if len(wh.Events) == 0 {
		return true
	}
	for _, ev := range wh.Events {
		ev = strings.TrimSpace(ev)
		if ev == "*" || strings.EqualFold(ev, action) {
			return true
		}
	}
	return false
}

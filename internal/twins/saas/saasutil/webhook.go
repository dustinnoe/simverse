package saasutil

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
)

// WebhookDelivery records an outbound webhook delivery attempt for inspection and auditing.
type WebhookDelivery struct {
	ID          string `json:"id"`
	HookID      string `json:"hook_id"`
	Event       string `json:"event"`
	URL         string `json:"url"`
	StatusCode  int    `json:"status_code"`
	Error       string `json:"error,omitempty"`
	DeliveredAt string `json:"delivered_at"`
}

// WebhookDispatcher sends real outbound HTTP POST webhook payloads asynchronously and logs deliveries.
type WebhookDispatcher struct {
	repo   *store.RecordRepository
	client *http.Client
}

// NewWebhookDispatcher creates a dispatcher backed by repo with a 2-second HTTP timeout.
func NewWebhookDispatcher(repo *store.RecordRepository) *WebhookDispatcher {
	return &WebhookDispatcher{
		repo: repo,
		client: &http.Client{
			Timeout: 2 * time.Second,
		},
	}
}

// DispatchAsync sends payload bytes to targetURL asynchronously with custom headers and records the result.
func (d *WebhookDispatcher) DispatchAsync(hookID, event, targetURL string, payload []byte, headers map[string]string) {
	if targetURL == "" {
		return
	}
	go func() {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, targetURL, bytes.NewReader(payload))
		delivery := WebhookDelivery{
			ID:          store.NewUUIDv7(),
			HookID:      hookID,
			Event:       event,
			URL:         targetURL,
			DeliveredAt: store.NowUTC(),
		}
		if err != nil {
			delivery.Error = err.Error()
		} else {
			req.Header.Set("Content-Type", "application/json")
			for k, v := range headers {
				req.Header.Set(k, v)
			}
			resp, err := d.client.Do(req)
			if err != nil {
				delivery.Error = err.Error()
			} else {
				delivery.StatusCode = resp.StatusCode
				_ = resp.Body.Close()
			}
		}
		if d.repo != nil {
			_ = d.repo.Put(context.Background(), "webhook_delivery", delivery.ID, delivery)
		}
	}()
}

// ListDeliveries returns all recorded webhook deliveries for this twin.
func (d *WebhookDispatcher) ListDeliveries(ctx context.Context) ([]WebhookDelivery, error) {
	recs, err := d.repo.List(ctx, "webhook_delivery")
	if err != nil {
		return nil, err
	}
	out := make([]WebhookDelivery, 0, len(recs))
	for _, rec := range recs {
		var del WebhookDelivery
		if err := json.Unmarshal(rec.Payload, &del); err == nil {
			out = append(out, del)
		}
	}
	return out, nil
}

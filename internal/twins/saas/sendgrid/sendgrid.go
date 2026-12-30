package sendgrid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time verification that Twin satisfies core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

const (
	// DefaultAPIKeyID is the built-in SendGrid API key identifier.
	DefaultAPIKeyID = "simverse_sendgrid_key"
	// DefaultAPIKey is the built-in SendGrid v3 Bearer API key.
	DefaultAPIKey = "SG.simverse_sendgrid_key.simverse_secret"
	// DefaultWebhookSigningSecret is the default HMAC-SHA256 signing secret used for
	// X-Twilio-Email-Event-Webhook-Signature headers when no custom signing_secret is configured.
	DefaultWebhookSigningSecret = "simverse_sendgrid_webhook_secret"

	// WebhookSignatureHeader is the official SendGrid Event Webhook signature header.
	WebhookSignatureHeader = "X-Twilio-Email-Event-Webhook-Signature"
	// WebhookTimestampHeader is the official SendGrid Event Webhook timestamp header.
	WebhookTimestampHeader = "X-Twilio-Email-Event-Webhook-Timestamp"

	kindMessage         = "message"
	kindTemplate        = "template"
	kindBounce          = "suppression_bounce"
	kindBlock           = "suppression_block"
	kindWebhookSettings = "webhook_settings"
)

var defaultScopes = []string{
	"api_keys.create",
	"api_keys.delete",
	"api_keys.read",
	"api_keys.update",
	"email_activity.read",
	"mail.send",
	"suppression.create",
	"suppression.delete",
	"suppression.read",
	"templates.create",
	"templates.delete",
	"templates.read",
	"templates.update",
	"user.webhooks.event.settings.read",
	"user.webhooks.event.settings.update",
}

// Twin implements the high-fidelity SendGrid Web API v3 SaaS twin
// (sendgrid.<tld>, api.sendgrid.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

func defaultCredentials() []saasutil.Credential {
	scopes := append([]string(nil), defaultScopes...)
	return []saasutil.Credential{
		{
			ID:     DefaultAPIKeyID,
			Kind:   saasutil.AuthKindAPIKey,
			Token:  DefaultAPIKey,
			Owner:  "simverse-sendgrid",
			Scopes: scopes,
			Metadata: map[string]string{
				"name": "Simverse Default API Key",
			},
		},
	}
}

func defaultWebhookSettings() EventWebhookSettings {
	now := store.NowUTC()
	return EventWebhookSettings{
		ID:               "simverse_default_event_webhook",
		Enabled:          false,
		URL:              "",
		FriendlyName:     "Simverse Event Webhook",
		GroupResubscribe: true,
		Delivered:        true,
		GroupUnsubscribe: true,
		SpamReport:       true,
		Bounce:           true,
		Deferred:         true,
		Unsubscribe:      true,
		Processed:        true,
		Open:             true,
		Click:            true,
		Dropped:          true,
		Signed:           true,
		SigningSecret:    DefaultWebhookSigningSecret,
		CreatedDate:      now,
		UpdatedDate:      now,
	}
}

// New creates a new SendGrid SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("sendgrid")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin name.
func (t *Twin) Name() string { return "sendgrid" }

// Hostnames returns the virtual hostnames routed to the SendGrid twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"sendgrid." + t.tld,
		"api.sendgrid." + t.tld,
	}
}

// Handler returns the HTTP handler for the SendGrid twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset wipes all persisted SendGrid records, returning the twin to built-in defaults.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// AuthStore exposes the twin's credential store for testing and administration.
func (t *Twin) AuthStore() *saasutil.AuthStore {
	return t.auth
}

// WebhookDispatcher exposes the twin's outbound webhook dispatcher for auditing and tests.
func (t *Twin) WebhookDispatcher() *saasutil.WebhookDispatcher {
	return t.webhooks
}

// Seed populates credentials, templates, suppressions, outbox messages, and event webhook settings.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}

	// Copy data without api_keys so seedAPIKeys can accept both SendGrid-native and Credential shapes.
	authMap := make(map[string]any, len(data))
	for k, v := range data {
		if k == "api_keys" {
			continue
		}
		authMap[k] = v
	}
	if err := t.auth.SeedFromMap(ctx, authMap, saasutil.AuthKindAPIKey); err != nil {
		return fmt.Errorf("seed sendgrid auth: %w", err)
	}
	if rawKeys, ok := data["api_keys"]; ok && rawKeys != nil {
		if err := t.seedAPIKeys(ctx, rawKeys); err != nil {
			return fmt.Errorf("seed sendgrid api_keys: %w", err)
		}
	}

	if rawTemplates, ok := data["templates"]; ok && rawTemplates != nil {
		if err := t.seedTemplates(ctx, rawTemplates); err != nil {
			return fmt.Errorf("seed sendgrid templates: %w", err)
		}
	}
	if rawBounces, ok := data["bounces"]; ok && rawBounces != nil {
		if err := t.seedSuppressions(ctx, kindBounce, rawBounces, "550 5.1.1 User unknown"); err != nil {
			return fmt.Errorf("seed sendgrid bounces: %w", err)
		}
	}
	if rawBlocks, ok := data["blocks"]; ok && rawBlocks != nil {
		if err := t.seedSuppressions(ctx, kindBlock, rawBlocks, "554 5.7.1 Message blocked"); err != nil {
			return fmt.Errorf("seed sendgrid blocks: %w", err)
		}
	}
	if rawMessages, ok := data["messages"]; ok && rawMessages != nil {
		if err := t.seedMessages(ctx, rawMessages); err != nil {
			return fmt.Errorf("seed sendgrid messages: %w", err)
		}
	}
	for _, key := range []string{"event_webhook", "webhook_settings"} {
		if rawWH, ok := data[key]; ok && rawWH != nil {
			if err := t.seedWebhookSettings(ctx, rawWH); err != nil {
				return fmt.Errorf("seed sendgrid %s: %w", key, err)
			}
		}
	}

	return nil
}

func (t *Twin) seedAPIKeys(ctx context.Context, raw any) error {
	b, err := json.Marshal(raw)
	if err != nil {
		return err
	}

	var strList []string
	if err := json.Unmarshal(b, &strList); err == nil {
		for _, tok := range strList {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			id := extractAPIKeyID(tok)
			if err := t.auth.Put(ctx, saasutil.Credential{
				ID:       id,
				Kind:     saasutil.AuthKindAPIKey,
				Token:    tok,
				Owner:    "simverse-sendgrid",
				Scopes:   append([]string(nil), defaultScopes...),
				Metadata: map[string]string{"name": "Seeded API Key " + id},
			}); err != nil {
				return err
			}
		}
		return nil
	}

	var items []map[string]any
	if err := json.Unmarshal(b, &items); err != nil {
		return err
	}
	for _, item := range items {
		tok := firstNonEmpty(saasutil.StringParam(item, "api_key"), saasutil.StringParam(item, "token"))
		id := firstNonEmpty(saasutil.StringParam(item, "api_key_id"), saasutil.StringParam(item, "id"))
		if id == "" && tok != "" {
			id = extractAPIKeyID(tok)
		}
		if id == "" {
			id = saasutil.RandomID("", 11)
		}
		if tok == "" {
			tok = "SG." + id + "." + saasutil.RandomID("", 22)
		}
		name := saasutil.StringParam(item, "name")
		if name == "" {
			if meta, ok := item["metadata"].(map[string]any); ok {
				name = saasutil.StringParam(meta, "name")
			}
		}
		if name == "" {
			name = "Seeded API Key " + id
		}
		scopes := extractStringSlice(item["scopes"])
		if len(scopes) == 0 {
			scopes = append([]string(nil), defaultScopes...)
		}
		owner := saasutil.StringParam(item, "owner")
		if owner == "" {
			owner = "simverse-sendgrid"
		}
		revoked, _ := item["revoked"].(bool)
		cred := saasutil.Credential{
			ID:        id,
			Kind:      saasutil.AuthKindAPIKey,
			Token:     tok,
			Owner:     owner,
			Scopes:    scopes,
			ExpiresAt: saasutil.StringParam(item, "expires_at"),
			Revoked:   revoked,
			Metadata:  map[string]string{"name": name},
		}
		if err := t.auth.Put(ctx, cred); err != nil {
			return err
		}
	}
	return nil
}

func (t *Twin) seedTemplates(ctx context.Context, raw any) error {
	b, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	var templates []Template
	if err := json.Unmarshal(b, &templates); err != nil {
		return err
	}
	now := sendgridTimestamp(time.Now().UTC())
	for _, tpl := range templates {
		if tpl.Generation == "" {
			tpl.Generation = "dynamic"
		}
		if tpl.ID == "" {
			if tpl.Generation == "dynamic" {
				tpl.ID = "d-" + saasutil.RandomID("", 16)
			} else {
				tpl.ID = store.NewUUIDv7()
			}
		}
		if tpl.Name == "" {
			tpl.Name = "Untitled Template"
		}
		if tpl.UpdatedAt == "" {
			tpl.UpdatedAt = now
		}
		if tpl.Versions == nil {
			tpl.Versions = []TemplateVersion{}
		}
		for i := range tpl.Versions {
			if tpl.Versions[i].ID == "" {
				tpl.Versions[i].ID = store.NewUUIDv7()
			}
			tpl.Versions[i].TemplateID = tpl.ID
			if tpl.Versions[i].UpdatedAt == "" {
				tpl.Versions[i].UpdatedAt = now
			}
			if tpl.Versions[i].Editor == "" {
				tpl.Versions[i].Editor = "code"
			}
		}
		if err := t.repo.Put(ctx, kindTemplate, tpl.ID, tpl); err != nil {
			return err
		}
	}
	return nil
}

func (t *Twin) seedSuppressions(ctx context.Context, kind string, raw any, defaultReason string) error {
	b, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	nowUnix := time.Now().UTC().Unix()

	var strList []string
	if err := json.Unmarshal(b, &strList); err == nil {
		for _, email := range strList {
			email = normalizeEmail(email)
			if email == "" {
				continue
			}
			rec := SuppressionRecord{
				Created: nowUnix,
				Email:   email,
				Reason:  defaultReason,
				Status:  "5.1.1",
			}
			if err := t.repo.Put(ctx, kind, email, rec); err != nil {
				return err
			}
		}
		return nil
	}

	var recs []SuppressionRecord
	if err := json.Unmarshal(b, &recs); err != nil {
		return err
	}
	for _, rec := range recs {
		rec.Email = normalizeEmail(rec.Email)
		if rec.Email == "" {
			continue
		}
		if rec.Created == 0 {
			rec.Created = nowUnix
		}
		if rec.Reason == "" {
			rec.Reason = defaultReason
		}
		if err := t.repo.Put(ctx, kind, rec.Email, rec); err != nil {
			return err
		}
	}
	return nil
}

func (t *Twin) seedMessages(ctx context.Context, raw any) error {
	b, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	var msgs []OutboxMessage
	if err := json.Unmarshal(b, &msgs); err != nil {
		return err
	}
	for _, msg := range msgs {
		if msg.MsgID == "" {
			msg.MsgID = saasutil.RandomID("", 11)
		}
		if msg.XMessageID == "" {
			msg.XMessageID = msg.MsgID
		}
		if msg.Status == "" {
			msg.Status = "delivered"
		}
		if msg.LastEventTime == "" {
			msg.LastEventTime = store.NowUTC()
		}
		if err := t.repo.Put(ctx, kindMessage, msg.MsgID, msg); err != nil {
			return err
		}
	}
	return nil
}

func (t *Twin) seedWebhookSettings(ctx context.Context, raw any) error {
	b, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	settings := defaultWebhookSettings()
	if err := json.Unmarshal(b, &settings); err != nil {
		return err
	}
	if settings.ID == "" {
		settings.ID = "simverse_default_event_webhook"
	}
	if settings.SigningSecret == "" {
		settings.SigningSecret = DefaultWebhookSigningSecret
	}
	settings.UpdatedDate = store.NowUTC()
	return t.repo.Put(ctx, kindWebhookSettings, "default", settings)
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if path == "/" && r.Method == http.MethodGet {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"service":     "simverse-sendgrid",
			"status":      "ok",
			"api_version": "v3",
		})
		return
	}

	// All SendGrid Web API v3 endpoints require Authorization: Bearer <SG.api_key>.
	if _, ok := t.authenticate(r); !ok {
		writeAuthError(w)
		return
	}

	// Normalize trailing slash (except root).
	trimmed := strings.TrimSuffix(path, "/")

	switch {
	case trimmed == "/v3/mail/send":
		if r.Method != http.MethodPost {
			writeMethodNotAllowed(w)
			return
		}
		t.handleMailSend(w, r)

	case trimmed == "/v3/messages":
		if r.Method != http.MethodGet {
			writeMethodNotAllowed(w)
			return
		}
		t.handleListMessages(w, r)

	case strings.HasPrefix(trimmed, "/v3/messages/"):
		msgID, err := url.PathUnescape(strings.TrimPrefix(trimmed, "/v3/messages/"))
		if err != nil || msgID == "" || strings.Contains(msgID, "/") {
			writeNotFound(w, "resource not found")
			return
		}
		if r.Method != http.MethodGet {
			writeMethodNotAllowed(w)
			return
		}
		t.handleGetMessage(w, r, msgID)

	case trimmed == "/v3/templates":
		switch r.Method {
		case http.MethodGet:
			t.handleListTemplates(w, r)
		case http.MethodPost:
			t.handleCreateTemplate(w, r)
		default:
			writeMethodNotAllowed(w)
		}

	case strings.HasPrefix(trimmed, "/v3/templates/"):
		t.routeTemplates(w, r, strings.TrimPrefix(trimmed, "/v3/templates/"))

	case trimmed == "/v3/suppression/bounces":
		t.routeSuppressionCollection(w, r, kindBounce)

	case strings.HasPrefix(trimmed, "/v3/suppression/bounces/"):
		email, err := url.PathUnescape(strings.TrimPrefix(trimmed, "/v3/suppression/bounces/"))
		if err != nil || email == "" || strings.Contains(email, "/") {
			writeNotFound(w, "resource not found")
			return
		}
		t.routeSuppressionItem(w, r, kindBounce, email)

	case trimmed == "/v3/suppression/blocks":
		t.routeSuppressionCollection(w, r, kindBlock)

	case strings.HasPrefix(trimmed, "/v3/suppression/blocks/"):
		email, err := url.PathUnescape(strings.TrimPrefix(trimmed, "/v3/suppression/blocks/"))
		if err != nil || email == "" || strings.Contains(email, "/") {
			writeNotFound(w, "resource not found")
			return
		}
		t.routeSuppressionItem(w, r, kindBlock, email)

	case trimmed == "/v3/api_keys":
		switch r.Method {
		case http.MethodGet:
			t.handleListAPIKeys(w, r)
		case http.MethodPost:
			t.handleCreateAPIKey(w, r)
		default:
			writeMethodNotAllowed(w)
		}

	case strings.HasPrefix(trimmed, "/v3/api_keys/"):
		keyID, err := url.PathUnescape(strings.TrimPrefix(trimmed, "/v3/api_keys/"))
		if err != nil || keyID == "" || strings.Contains(keyID, "/") {
			writeNotFound(w, "resource not found")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleGetAPIKey(w, r, keyID)
		case http.MethodPatch, http.MethodPut:
			t.handleUpdateAPIKey(w, r, keyID)
		case http.MethodDelete:
			t.handleDeleteAPIKey(w, r, keyID)
		default:
			writeMethodNotAllowed(w)
		}

	case trimmed == "/v3/user/webhooks/event/settings":
		switch r.Method {
		case http.MethodGet:
			t.handleGetEventWebhookSettings(w, r)
		case http.MethodPatch, http.MethodPut:
			t.handleUpdateEventWebhookSettings(w, r)
		default:
			writeMethodNotAllowed(w)
		}

	default:
		writeNotFound(w, "resource not found")
	}
}

func (t *Twin) routeTemplates(w http.ResponseWriter, r *http.Request, tail string) {
	parts := strings.Split(tail, "/")
	switch len(parts) {
	case 1:
		tplID, err := url.PathUnescape(parts[0])
		if err != nil || tplID == "" {
			writeNotFound(w, "resource not found")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleGetTemplate(w, r, tplID)
		case http.MethodPatch:
			t.handleUpdateTemplate(w, r, tplID)
		case http.MethodDelete:
			t.handleDeleteTemplate(w, r, tplID)
		default:
			writeMethodNotAllowed(w)
		}
	case 2:
		if parts[1] != "versions" {
			writeNotFound(w, "resource not found")
			return
		}
		tplID, err := url.PathUnescape(parts[0])
		if err != nil || tplID == "" {
			writeNotFound(w, "resource not found")
			return
		}
		if r.Method != http.MethodPost {
			writeMethodNotAllowed(w)
			return
		}
		t.handleCreateTemplateVersion(w, r, tplID)
	case 3:
		if parts[1] != "versions" {
			writeNotFound(w, "resource not found")
			return
		}
		tplID, err1 := url.PathUnescape(parts[0])
		verID, err2 := url.PathUnescape(parts[2])
		if err1 != nil || err2 != nil || tplID == "" || verID == "" {
			writeNotFound(w, "resource not found")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleGetTemplateVersion(w, r, tplID, verID)
		case http.MethodPatch:
			t.handleUpdateTemplateVersion(w, r, tplID, verID)
		case http.MethodDelete:
			t.handleDeleteTemplateVersion(w, r, tplID, verID)
		default:
			writeMethodNotAllowed(w)
		}
	default:
		writeNotFound(w, "resource not found")
	}
}

func (t *Twin) routeSuppressionCollection(w http.ResponseWriter, r *http.Request, kind string) {
	switch r.Method {
	case http.MethodGet:
		t.handleListSuppressions(w, r, kind)
	case http.MethodPost:
		t.handleCreateSuppressions(w, r, kind)
	case http.MethodDelete:
		t.handleBulkDeleteSuppressions(w, r, kind)
	default:
		writeMethodNotAllowed(w)
	}
}

func (t *Twin) routeSuppressionItem(w http.ResponseWriter, r *http.Request, kind, email string) {
	switch r.Method {
	case http.MethodGet:
		t.handleGetSuppression(w, r, kind, email)
	case http.MethodDelete:
		t.handleDeleteSuppression(w, r, kind, email)
	default:
		writeMethodNotAllowed(w)
	}
}

func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, bool) {
	token, ok := saasutil.ExtractBearer(r)
	if !ok {
		return saasutil.Credential{}, false
	}
	return t.auth.ValidateToken(r.Context(), token)
}

func writeAuthError(w http.ResponseWriter) {
	saasutil.WriteJSON(w, http.StatusUnauthorized, ErrorResponse{
		Errors: []ErrorItem{
			{
				Message: "The provided authorization grant is invalid, expired, or revoked",
				Field:   nil,
				Help:    nil,
			},
		},
	})
}

func writeError(w http.ResponseWriter, status int, message string, field string) {
	var f *string
	if field != "" {
		f = &field
	}
	saasutil.WriteJSON(w, status, ErrorResponse{
		Errors: []ErrorItem{
			{
				Message: message,
				Field:   f,
				Help:    nil,
			},
		},
	})
}

func writeErrors(w http.ResponseWriter, status int, items []ErrorItem) {
	saasutil.WriteJSON(w, status, ErrorResponse{Errors: items})
}

func writeNotFound(w http.ResponseWriter, message string) {
	writeError(w, http.StatusNotFound, message, "")
}

func writeMethodNotAllowed(w http.ResponseWriter) {
	writeError(w, http.StatusMethodNotAllowed, "method not allowed", "")
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func isValidEmail(email string) bool {
	email = strings.TrimSpace(email)
	at := strings.IndexByte(email, '@')
	if at <= 0 || at >= len(email)-1 {
		return false
	}
	if strings.ContainsAny(email, " \t\r\n") {
		return false
	}
	return true
}

func sendgridTimestamp(tm time.Time) string {
	return tm.UTC().Format("2006-01-02 15:04:05")
}

func extractAPIKeyID(token string) string {
	if strings.HasPrefix(token, "SG.") {
		parts := strings.Split(token, ".")
		if len(parts) >= 2 && parts[1] != "" {
			return parts[1]
		}
	}
	return saasutil.RandomID("", 11)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func extractStringSlice(raw any) []string {
	if raw == nil {
		return nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var out []string
	if err := json.Unmarshal(b, &out); err != nil {
		return nil
	}
	return out
}

func (t *Twin) loadWebhookSettings(ctx context.Context) EventWebhookSettings {
	var settings EventWebhookSettings
	err := t.repo.Get(ctx, kindWebhookSettings, "default", &settings)
	if errors.Is(err, store.ErrNotFound) || err != nil {
		return defaultWebhookSettings()
	}
	if settings.SigningSecret == "" {
		settings.SigningSecret = DefaultWebhookSigningSecret
	}
	return settings
}

package openai

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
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
	// DefaultAPIKey is the built-in OpenAI API key for Simverse.
	DefaultAPIKey = "sk-simverse-openai-api-key"
	// DefaultAPIVersion is advertised via the openai-version response header.
	DefaultAPIVersion = "2020-10-01"
	// DefaultSystemFingerprint is included on Chat Completions responses.
	DefaultSystemFingerprint = "fp_simverse_01"

	kindModel       = "model"
	kindRule        = "rule"
	kindResponse    = "response"
	kindFile        = "file"
	kindFileContent = "file_content"
	kindBatch       = "batch"
	kindWebhook     = "webhook"
)

// Twin implements the high-fidelity OpenAI REST API v1 SaaS twin
// (openai.<tld>, api.openai.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

func defaultCredentials() []saasutil.Credential {
	return []saasutil.Credential{
		{
			ID:    "default-openai-api-key",
			Kind:  saasutil.AuthKindAPIKey,
			Token: DefaultAPIKey,
			Owner: "org-simverse-default",
		},
	}
}

func defaultModels() []Model {
	return []Model{
		{ID: "gpt-4o", Object: "model", Created: 1715367049, OwnedBy: "system"},
		{ID: "gpt-4o-mini", Object: "model", Created: 1721172741, OwnedBy: "system"},
		{ID: "o3-mini", Object: "model", Created: 1737146383, OwnedBy: "system"},
		{ID: "text-embedding-3-small", Object: "model", Created: 1705948997, OwnedBy: "system"},
		{ID: "text-embedding-3-large", Object: "model", Created: 1705953180, OwnedBy: "system"},
	}
}

// New creates a new OpenAI SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("openai")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin name.
func (t *Twin) Name() string { return "openai" }

// Hostnames returns the virtual hostnames routed to the OpenAI twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"openai." + t.tld,
		"api.openai." + t.tld,
	}
}

// Handler returns the HTTP handler for the OpenAI twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset wipes all persisted OpenAI records, returning the twin to built-in defaults.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// AuthStore exposes the twin's credential store for testing and administration.
func (t *Twin) AuthStore() *saasutil.AuthStore {
	return t.auth
}

type reqMeta struct {
	reqID        string
	organization string
	project      string
	cred         saasutil.Credential
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	reqID := saasutil.RandomID("req_", 12)
	w.Header().Set("x-request-id", reqID)
	w.Header().Set("openai-version", DefaultAPIVersion)
	w.Header().Set("openai-processing-ms", "1")

	// Unauthenticated health probe at root only.
	if r.URL.Path == "/" && r.Method == http.MethodGet {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"service": "simverse-openai",
			"status":  "ok",
		})
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	cred, ok := t.authenticate(r)
	if !ok {
		writeOpenAIError(w, http.StatusUnauthorized, "invalid_request_error", "Incorrect API key provided.", nil, strPtr("invalid_api_key"))
		return
	}

	org := strings.TrimSpace(r.Header.Get("OpenAI-Organization"))
	if org != "" {
		w.Header().Set("OpenAI-Organization", org)
	}
	proj := strings.TrimSpace(r.Header.Get("OpenAI-Project"))
	if proj != "" {
		w.Header().Set("OpenAI-Project", proj)
	}

	meta := reqMeta{
		reqID:        reqID,
		organization: org,
		project:      proj,
		cred:         cred,
	}

	t.route(w, r, meta)
}

// authenticate enforces OpenAI's documented Bearer token authentication:
// Authorization: Bearer <sk-...>
func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, bool) {
	tok, ok := saasutil.ExtractBearer(r)
	if !ok {
		return saasutil.Credential{}, false
	}
	return t.auth.ValidateToken(r.Context(), tok)
}

func strPtr(s string) *string {
	return &s
}

func writeOpenAIError(w http.ResponseWriter, status int, errType, message string, param, code *string) {
	saasutil.WriteJSON(w, status, ErrorEnvelope{
		Error: APIError{
			Message: message,
			Type:    errType,
			Param:   param,
			Code:    code,
		},
	})
}

func (t *Twin) route(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if !strings.HasPrefix(path, "/v1/") {
		writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Invalid URL (%s %s)", r.Method, r.URL.Path), nil, nil)
		return
	}
	rel := strings.TrimPrefix(path, "/v1/")
	parts := strings.Split(rel, "/")

	switch parts[0] {
	case "models":
		t.routeModels(w, r, parts[1:])
	case "chat":
		if len(parts) == 2 && parts[1] == "completions" {
			t.handleChatCompletions(w, r, meta)
			return
		}
		writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Invalid URL (%s %s)", r.Method, r.URL.Path), nil, nil)
	case "responses":
		t.routeResponses(w, r, parts[1:], meta)
	case "embeddings":
		if len(parts) == 1 {
			t.handleEmbeddings(w, r, meta)
			return
		}
		writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Invalid URL (%s %s)", r.Method, r.URL.Path), nil, nil)
	case "files":
		t.routeFiles(w, r, parts[1:], meta)
	case "batches":
		t.routeBatches(w, r, parts[1:], meta)
	default:
		writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Invalid URL (%s %s)", r.Method, r.URL.Path), nil, nil)
	}
}

// emitWebhook asynchronously delivers an OpenAI Standard Webhooks signed event
// to any active webhook subscriptions matching eventType (or "*").
func (t *Twin) emitWebhook(ctx context.Context, eventType string, data map[string]any) {
	recs, err := t.repo.List(ctx, kindWebhook)
	if err != nil || len(recs) == 0 {
		return
	}
	evt := WebhookEvent{
		ID:        saasutil.RandomID("evt_", 12),
		Object:    "event",
		CreatedAt: time.Now().Unix(),
		Type:      eventType,
		Data:      data,
	}
	payload, err := json.Marshal(evt)
	if err != nil {
		return
	}

	for _, rec := range recs {
		var sub WebhookSubscription
		if err := json.Unmarshal(rec.Payload, &sub); err != nil {
			continue
		}
		if sub.Active != nil && !*sub.Active {
			continue
		}
		if !webhookMatches(sub.Events, eventType) {
			continue
		}
		msgID := saasutil.RandomID("wh_", 12)
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		signedContent := msgID + "." + ts + "." + string(payload)
		sig := saasutil.HMACSHA256Base64(sub.Secret, []byte(signedContent))
		headers := map[string]string{
			"webhook-id":        msgID,
			"webhook-timestamp": ts,
			"webhook-signature": "v1," + sig,
			"User-Agent":        "OpenAI/1.0 (+https://platform.openai.com/docs/guides/webhooks)",
		}
		t.webhooks.DispatchAsync(sub.ID, eventType, sub.URL, payload, headers)
	}
}

func webhookMatches(events []string, eventType string) bool {
	if len(events) == 0 {
		return true
	}
	for _, e := range events {
		if e == "*" || e == eventType {
			return true
		}
	}
	return false
}

// Seed populates initial OpenAI credentials, models, scripted rules, files, batches,
// responses, and webhooks from scenario YAML data.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindAPIKey); err != nil {
		return err
	}

	now := time.Now().Unix()

	if err := seedSlice(data, "models", func(m Model) error {
		if strings.TrimSpace(m.ID) == "" {
			return fmt.Errorf("seeded model requires non-empty id")
		}
		m.Object = "model"
		if m.Created == 0 {
			m.Created = now
		}
		if m.OwnedBy == "" {
			m.OwnedBy = "organization-owner"
		}
		return t.repo.Put(ctx, kindModel, m.ID, m)
	}); err != nil {
		return err
	}

	ruleOrder := 0
	if err := seedSlice(data, "rules", func(rule Rule) error {
		ruleOrder++
		if rule.ID == "" {
			rule.ID = fmt.Sprintf("rule_%04d_%s", ruleOrder, saasutil.RandomID("", 4))
		}
		if rule.Order == 0 {
			rule.Order = ruleOrder
		}
		return t.repo.Put(ctx, kindRule, rule.ID, rule)
	}); err != nil {
		return err
	}

	type seedFile struct {
		ID          string `json:"id"`
		Filename    string `json:"filename"`
		Purpose     string `json:"purpose"`
		Content     string `json:"content"`
		ContentType string `json:"content_type"`
		CreatedAt   int64  `json:"created_at"`
		Status      string `json:"status"`
	}
	if err := seedSlice(data, "files", func(sf seedFile) error {
		if sf.ID == "" {
			sf.ID = saasutil.RandomID("file-", 12)
		}
		if sf.Filename == "" {
			sf.Filename = "data.jsonl"
		}
		if sf.Purpose == "" {
			sf.Purpose = "batch"
		}
		if sf.CreatedAt == 0 {
			sf.CreatedAt = now
		}
		if sf.Status == "" {
			sf.Status = "processed"
		}
		rawBytes := []byte(sf.Content)
		fObj := FileObject{
			ID:        sf.ID,
			Object:    "file",
			Bytes:     int64(len(rawBytes)),
			CreatedAt: sf.CreatedAt,
			Filename:  sf.Filename,
			Purpose:   sf.Purpose,
			Status:    sf.Status,
		}
		if err := t.repo.Put(ctx, kindFile, fObj.ID, fObj); err != nil {
			return err
		}
		ct := sf.ContentType
		if ct == "" {
			ct = "application/octet-stream"
		}
		return t.repo.Put(ctx, kindFileContent, fObj.ID, fileContentRecord{
			ID:          fObj.ID,
			ContentType: ct,
			DataBase64:  base64.StdEncoding.EncodeToString(rawBytes),
		})
	}); err != nil {
		return err
	}

	if err := seedSlice(data, "batches", func(b BatchObject) error {
		if b.ID == "" {
			b.ID = saasutil.RandomID("batch_", 12)
		}
		b.Object = "batch"
		if b.Endpoint == "" {
			b.Endpoint = "/v1/chat/completions"
		}
		if b.CompletionWindow == "" {
			b.CompletionWindow = "24h"
		}
		if b.Status == "" {
			b.Status = "in_progress"
		}
		if b.CreatedAt == 0 {
			b.CreatedAt = now
		}
		if b.ExpiresAt == nil {
			exp := b.CreatedAt + 86400
			b.ExpiresAt = &exp
		}
		if b.Metadata == nil {
			b.Metadata = map[string]string{}
		}
		return t.repo.Put(ctx, kindBatch, b.ID, b)
	}); err != nil {
		return err
	}

	if err := seedSlice(data, "responses", func(resp ResponseObject) error {
		if resp.ID == "" {
			resp.ID = saasutil.RandomID("resp_", 12)
		}
		resp.Object = "response"
		if resp.CreatedAt == 0 {
			resp.CreatedAt = now
		}
		if resp.Status == "" {
			resp.Status = "completed"
		}
		if resp.Model == "" {
			resp.Model = "gpt-4o"
		}
		if resp.Metadata == nil {
			resp.Metadata = map[string]string{}
		}
		if resp.Tools == nil {
			resp.Tools = []any{}
		}
		if resp.ToolChoice == nil {
			resp.ToolChoice = "auto"
		}
		return t.repo.Put(ctx, kindResponse, resp.ID, resp)
	}); err != nil {
		return err
	}

	if err := seedSlice(data, "webhooks", func(wh WebhookSubscription) error {
		if wh.ID == "" {
			wh.ID = saasutil.RandomID("whsub_", 8)
		}
		if wh.Secret == "" {
			wh.Secret = saasutil.RandomID("whsec_", 12)
		}
		if wh.Active == nil {
			active := true
			wh.Active = &active
		}
		return t.repo.Put(ctx, kindWebhook, wh.ID, wh)
	}); err != nil {
		return err
	}

	return nil
}

func seedSlice[T any](data map[string]any, key string, fn func(T) error) error {
	raw, ok := data[key]
	if !ok || raw == nil {
		return nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return fmt.Errorf("marshal seed %s: %w", key, err)
	}
	var list []T
	if err := json.Unmarshal(b, &list); err != nil {
		return fmt.Errorf("unmarshal seed %s: %w", key, err)
	}
	for _, item := range list {
		if err := fn(item); err != nil {
			return err
		}
	}
	return nil
}

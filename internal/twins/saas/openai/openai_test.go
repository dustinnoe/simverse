package openai_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"math"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/openai"
)

func newTestTwin(t *testing.T) (*openai.Twin, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://"+filepath.Join(t.TempDir(), "openai.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return openai.New("simverse", st), st
}

func authHeaders(key string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + key}
}

func doJSON(t *testing.T, tw *openai.Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, r)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, req)
	return rec
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode JSON (status %d): %v\nbody: %s", rec.Code, err, rec.Body.String())
	}
	return m
}

func assertInvalidAPIKey(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d: %s", rec.Code, rec.Body.String())
	}
	const want = `{"error":{"message":"Incorrect API key provided.","type":"invalid_request_error","param":null,"code":"invalid_api_key"}}`
	got := strings.TrimSpace(rec.Body.String())
	if got != want {
		t.Fatalf("exact 401 error mismatch:\n got: %s\nwant: %s", got, want)
	}
}

func TestMetadataAndHealth(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "openai" {
		t.Fatalf("expected name 'openai', got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "openai.simverse" || hosts[1] != "api.openai.simverse" {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}

	rec := doJSON(t, tw, http.MethodGet, "/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /, got %d", rec.Code)
	}
	m := decodeMap(t, rec)
	if m["service"] != "simverse-openai" || m["status"] != "ok" {
		t.Fatalf("unexpected health response: %v", m)
	}
}

func TestAuthenticationAndHeaders(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	// 1. Missing Authorization header -> 401 exact OpenAI error envelope.
	assertInvalidAPIKey(t, doJSON(t, tw, http.MethodGet, "/v1/models", nil, nil))

	// 2. Wrong schemes (Basic, Token, raw key without Bearer) -> 401.
	basicVal := base64.StdEncoding.EncodeToString([]byte(openai.DefaultAPIKey + ":"))
	assertInvalidAPIKey(t, doJSON(t, tw, http.MethodGet, "/v1/models", nil, map[string]string{
		"Authorization": "Basic " + basicVal,
	}))
	assertInvalidAPIKey(t, doJSON(t, tw, http.MethodGet, "/v1/models", nil, map[string]string{
		"Authorization": "Token " + openai.DefaultAPIKey,
	}))
	assertInvalidAPIKey(t, doJSON(t, tw, http.MethodGet, "/v1/models", nil, map[string]string{
		"Authorization": openai.DefaultAPIKey,
	}))

	// 3. Unknown key -> 401.
	assertInvalidAPIKey(t, doJSON(t, tw, http.MethodGet, "/v1/models", nil, authHeaders("sk-invalid-key")))

	// 4. Valid default key + optional org/project headers echoed back.
	rec := doJSON(t, tw, http.MethodGet, "/v1/models", nil, map[string]string{
		"Authorization":       "Bearer " + openai.DefaultAPIKey,
		"OpenAI-Organization": "org-acme-01",
		"OpenAI-Project":      "proj-llm-01",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default key, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("OpenAI-Organization") != "org-acme-01" {
		t.Fatalf("expected OpenAI-Organization echoed, got %q", rec.Header().Get("OpenAI-Organization"))
	}
	if rec.Header().Get("OpenAI-Project") != "proj-llm-01" {
		t.Fatalf("expected OpenAI-Project echoed, got %q", rec.Header().Get("OpenAI-Project"))
	}
	if !strings.HasPrefix(rec.Header().Get("x-request-id"), "req_") {
		t.Fatalf("expected req_ x-request-id header, got %q", rec.Header().Get("x-request-id"))
	}

	// 5. Seed custom API key and verify it works.
	if err := tw.Seed(ctx, map[string]any{
		"api_keys": []string{"sk-proj-seeded-custom-key"},
	}); err != nil {
		t.Fatalf("seed api_keys: %v", err)
	}
	rec = doJSON(t, tw, http.MethodGet, "/v1/models", nil, authHeaders("sk-proj-seeded-custom-key"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded key, got %d", rec.Code)
	}

	// 6. Revoke seeded key -> 401.
	revoked, err := tw.AuthStore().RevokeByToken(ctx, "sk-proj-seeded-custom-key")
	if err != nil || !revoked {
		t.Fatalf("expected revoke to succeed, revoked=%v err=%v", revoked, err)
	}
	assertInvalidAPIKey(t, doJSON(t, tw, http.MethodGet, "/v1/models", nil, authHeaders("sk-proj-seeded-custom-key")))
}

func TestModelsEndpoints(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()
	hdr := authHeaders(openai.DefaultAPIKey)

	rec := doJSON(t, tw, http.MethodGet, "/v1/models", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var list struct {
		Object string         `json:"object"`
		Data   []openai.Model `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("unmarshal models: %v", err)
	}
	if list.Object != "list" {
		t.Fatalf("expected object=list, got %q", list.Object)
	}
	wantModels := map[string]bool{
		"gpt-4o":                 false,
		"gpt-4o-mini":            false,
		"o3-mini":                false,
		"text-embedding-3-small": false,
		"text-embedding-3-large": false,
	}
	for _, m := range list.Data {
		if _, ok := wantModels[m.ID]; ok {
			wantModels[m.ID] = true
		}
	}
	for id, seen := range wantModels {
		if !seen {
			t.Fatalf("expected default model %q in catalog", id)
		}
	}

	// Retrieve individual model.
	rec = doJSON(t, tw, http.MethodGet, "/v1/models/gpt-4o", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for gpt-4o, got %d", rec.Code)
	}
	m := decodeMap(t, rec)
	if m["id"] != "gpt-4o" || m["object"] != "model" {
		t.Fatalf("unexpected model response: %v", m)
	}

	// Unknown model -> 404 model_not_found.
	rec = doJSON(t, tw, http.MethodGet, "/v1/models/does-not-exist", nil, hdr)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
	errObj := decodeMap(t, rec)["error"].(map[string]any)
	if errObj["code"] != "model_not_found" {
		t.Fatalf("expected model_not_found, got %v", errObj)
	}

	// Built-in model cannot be deleted -> 403.
	rec = doJSON(t, tw, http.MethodDelete, "/v1/models/gpt-4o", nil, hdr)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 deleting built-in model, got %d", rec.Code)
	}

	// Seeded custom fine-tuned model can be fetched and deleted.
	if err := tw.Seed(ctx, map[string]any{
		"models": []map[string]any{
			{"id": "ft:gpt-4o-mini:acme:classifier:001", "owned_by": "acme"},
		},
	}); err != nil {
		t.Fatalf("seed models: %v", err)
	}
	rec = doJSON(t, tw, http.MethodGet, "/v1/models/ft:gpt-4o-mini:acme:classifier:001", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for seeded custom model, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodDelete, "/v1/models/ft:gpt-4o-mini:acme:classifier:001", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 deleting custom model, got %d", rec.Code)
	}
	if decodeMap(t, rec)["deleted"] != true {
		t.Fatalf("expected deleted=true")
	}
}

func TestChatCompletionsRulesToolsJSONAndStreaming(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()
	hdr := authHeaders(openai.DefaultAPIKey)

	// 1. Validation errors.
	rec := doJSON(t, tw, http.MethodPost, "/v1/chat/completions", map[string]any{
		"messages": []map[string]any{{"role": "user", "content": "hi"}},
	}, hdr)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing model, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodPost, "/v1/chat/completions", map[string]any{
		"model":    "gpt-4o",
		"messages": []any{},
	}, hdr)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty messages, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodPost, "/v1/chat/completions", map[string]any{
		"model":    "nonexistent-model",
		"messages": []map[string]any{{"role": "user", "content": "hi"}},
	}, hdr)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for nonexistent model, got %d", rec.Code)
	}

	// 2. Default deterministic completion referencing last user prompt (including multipart array content).
	rec = doJSON(t, tw, http.MethodPost, "/v1/chat/completions", map[string]any{
		"model": "gpt-4o",
		"messages": []map[string]any{
			{"role": "system", "content": "You are a helpful SOC assistant."},
			{"role": "user", "content": []map[string]any{{"type": "text", "text": "Summarize firewall alert 904"}}},
		},
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var cmpl openai.ChatCompletionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &cmpl); err != nil {
		t.Fatalf("unmarshal completion: %v", err)
	}
	if !strings.HasPrefix(cmpl.ID, "chatcmpl-") || cmpl.Object != "chat.completion" {
		t.Fatalf("unexpected completion metadata: id=%q object=%q", cmpl.ID, cmpl.Object)
	}
	if len(cmpl.Choices) != 1 || cmpl.Choices[0].Message.Content == nil {
		t.Fatalf("expected 1 text choice, got %+v", cmpl.Choices)
	}
	if !strings.Contains(*cmpl.Choices[0].Message.Content, "Summarize firewall alert 904") {
		t.Fatalf("expected completion to reference last user prompt, got %q", *cmpl.Choices[0].Message.Content)
	}
	if cmpl.Usage.PromptTokens <= 0 || cmpl.Usage.CompletionTokens <= 0 || cmpl.Usage.TotalTokens != cmpl.Usage.PromptTokens+cmpl.Usage.CompletionTokens {
		t.Fatalf("unexpected token usage: %+v", cmpl.Usage)
	}

	// 3. Seed scripted rules (substring text rule + regex tool_calls rule + model-specific rule).
	if err := tw.Seed(ctx, map[string]any{
		"rules": []map[string]any{
			{
				"contains": "rotate keys",
				"response": "Key rotation initiated for staging cluster.",
			},
			{
				"regex": `weather in ([A-Za-z]+)`,
				"tool_calls": []map[string]any{
					{
						"id":   "call_weather_1",
						"type": "function",
						"function": map[string]any{
							"name":      "get_weather",
							"arguments": map[string]any{"city": "Austin", "unit": "celsius"},
						},
					},
				},
			},
			{
				"model":    "o3-mini",
				"contains": "verify",
				"response": "o3-mini deterministic verification passed.",
				"priority": 10,
			},
		},
	}); err != nil {
		t.Fatalf("seed rules: %v", err)
	}

	// Substring rule match.
	rec = doJSON(t, tw, http.MethodPost, "/v1/chat/completions", map[string]any{
		"model":    "gpt-4o-mini",
		"messages": []map[string]any{{"role": "user", "content": "Please ROTATE KEYS immediately"}},
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cmpl); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if *cmpl.Choices[0].Message.Content != "Key rotation initiated for staging cluster." {
		t.Fatalf("unexpected scripted rule response: %q", *cmpl.Choices[0].Message.Content)
	}

	// Regex rule returning tool_calls.
	rec = doJSON(t, tw, http.MethodPost, "/v1/chat/completions", map[string]any{
		"model":    "gpt-4o",
		"messages": []map[string]any{{"role": "user", "content": "What is the weather in Austin?"}},
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cmpl); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if cmpl.Choices[0].FinishReason != "tool_calls" || cmpl.Choices[0].Message.Content != nil {
		t.Fatalf("expected finish_reason=tool_calls and nil content, got %+v", cmpl.Choices[0])
	}
	if len(cmpl.Choices[0].Message.ToolCalls) != 1 || cmpl.Choices[0].Message.ToolCalls[0].Function.Name != "get_weather" {
		t.Fatalf("unexpected tool calls: %+v", cmpl.Choices[0].Message.ToolCalls)
	}
	var argsMap map[string]any
	if err := json.Unmarshal([]byte(cmpl.Choices[0].Message.ToolCalls[0].Function.Arguments), &argsMap); err != nil || argsMap["city"] != "Austin" {
		t.Fatalf("unexpected tool call arguments: %q", cmpl.Choices[0].Message.ToolCalls[0].Function.Arguments)
	}

	// Model-specific rule match.
	rec = doJSON(t, tw, http.MethodPost, "/v1/chat/completions", map[string]any{
		"model":    "o3-mini",
		"messages": []map[string]any{{"role": "user", "content": "verify topology"}},
	}, hdr)
	if err := json.Unmarshal(rec.Body.Bytes(), &cmpl); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if *cmpl.Choices[0].Message.Content != "o3-mini deterministic verification passed." {
		t.Fatalf("unexpected model-scoped rule response: %q", *cmpl.Choices[0].Message.Content)
	}

	// 4. Forced tool_choice without rule.
	rec = doJSON(t, tw, http.MethodPost, "/v1/chat/completions", map[string]any{
		"model":    "gpt-4o",
		"messages": []map[string]any{{"role": "user", "content": "lookup host 10.200.0.5"}},
		"tools": []map[string]any{
			{
				"type": "function",
				"function": map[string]any{
					"name":        "lookup_host",
					"description": "Lookup host details",
					"parameters": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"ip":    map[string]any{"type": "string"},
							"limit": map[string]any{"type": "integer"},
						},
					},
				},
			},
		},
		"tool_choice": map[string]any{
			"type":     "function",
			"function": map[string]any{"name": "lookup_host"},
		},
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for forced tool_choice, got %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cmpl); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(cmpl.Choices[0].Message.ToolCalls) != 1 || cmpl.Choices[0].Message.ToolCalls[0].Function.Name != "lookup_host" {
		t.Fatalf("expected lookup_host tool call, got %+v", cmpl.Choices[0].Message.ToolCalls)
	}

	// Invalid forced tool_choice -> 400.
	rec = doJSON(t, tw, http.MethodPost, "/v1/chat/completions", map[string]any{
		"model":       "gpt-4o",
		"messages":    []map[string]any{{"role": "user", "content": "hi"}},
		"tool_choice": map[string]any{"type": "function", "function": map[string]any{"name": "missing_fn"}},
	}, hdr)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for undefined tool_choice function, got %d", rec.Code)
	}

	// 5. response_format: json_object produces valid JSON object.
	rec = doJSON(t, tw, http.MethodPost, "/v1/chat/completions", map[string]any{
		"model":           "gpt-4o",
		"messages":        []map[string]any{{"role": "user", "content": "Return status as JSON"}},
		"response_format": map[string]any{"type": "json_object"},
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for json_object, got %d", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &cmpl); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	var jsonContent map[string]any
	if err := json.Unmarshal([]byte(*cmpl.Choices[0].Message.Content), &jsonContent); err != nil {
		t.Fatalf("expected valid JSON object content, got %q: %v", *cmpl.Choices[0].Message.Content, err)
	}

	// 6. Streaming SSE (text + include_usage).
	rec = doJSON(t, tw, http.MethodPost, "/v1/chat/completions", map[string]any{
		"model":          "gpt-4o",
		"messages":       []map[string]any{{"role": "user", "content": "Please rotate keys now"}},
		"stream":         true,
		"stream_options": map[string]any{"include_usage": true},
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for stream, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream, got %q", ct)
	}
	body := rec.Body.String()
	if !strings.HasSuffix(body, "data: [DONE]\n\n") {
		t.Fatalf("expected SSE stream to end with data: [DONE]\\n\\n, got tail: %q", body[max(0, len(body)-40):])
	}
	var assembled strings.Builder
	sawUsage := false
	sawStop := false
	for _, block := range strings.Split(body, "\n\n") {
		block = strings.TrimSpace(block)
		if block == "" || block == "data: [DONE]" {
			continue
		}
		if !strings.HasPrefix(block, "data: ") {
			t.Fatalf("unexpected SSE line: %q", block)
		}
		var chunk openai.ChatCompletionChunk
		if err := json.Unmarshal([]byte(strings.TrimPrefix(block, "data: ")), &chunk); err != nil {
			t.Fatalf("unmarshal SSE chunk: %v", err)
		}
		if chunk.Object != "chat.completion.chunk" {
			t.Fatalf("expected chat.completion.chunk, got %q", chunk.Object)
		}
		if chunk.Usage != nil && chunk.Usage.TotalTokens > 0 {
			sawUsage = true
		}
		for _, ch := range chunk.Choices {
			if ch.Delta.Content != nil {
				assembled.WriteString(*ch.Delta.Content)
			}
			if ch.FinishReason != nil && *ch.FinishReason == "stop" {
				sawStop = true
			}
		}
	}
	if assembled.String() != "Key rotation initiated for staging cluster." {
		t.Fatalf("reassembled stream mismatch: got %q", assembled.String())
	}
	if !sawStop || !sawUsage {
		t.Fatalf("expected stop finish_reason (%v) and usage chunk (%v)", sawStop, sawUsage)
	}

	// 7. Streaming SSE with tool_calls.
	rec = doJSON(t, tw, http.MethodPost, "/v1/chat/completions", map[string]any{
		"model":    "gpt-4o",
		"messages": []map[string]any{{"role": "user", "content": "What is the weather in Austin?"}},
		"stream":   true,
	}, hdr)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"get_weather"`) || !strings.Contains(rec.Body.String(), "data: [DONE]") {
		t.Fatalf("unexpected streamed tool_calls SSE body: %s", rec.Body.String())
	}
}

func TestResponsesAPILifecycleAndStreaming(t *testing.T) {
	tw, _ := newTestTwin(t)
	hdr := authHeaders(openai.DefaultAPIKey)

	// 1. Create persisted response.
	rec := doJSON(t, tw, http.MethodPost, "/v1/responses", map[string]any{
		"model":        "gpt-4o",
		"instructions": "Be concise.",
		"input":        "Explain BGP route hijacking in one sentence.",
		"metadata":     map[string]string{"env": "lab"},
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var created openai.ResponseObject
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if !strings.HasPrefix(created.ID, "resp_") || created.Object != "response" || created.Status != "completed" {
		t.Fatalf("unexpected response object: %+v", created)
	}
	if created.Instructions == nil || *created.Instructions != "Be concise." {
		t.Fatalf("expected instructions preserved, got %v", created.Instructions)
	}
	if !strings.Contains(created.OutputText, "Explain BGP route hijacking") {
		t.Fatalf("expected output_text to reference input, got %q", created.OutputText)
	}

	// 2. Retrieve persisted response via GET /v1/responses/{id}.
	rec = doJSON(t, tw, http.MethodGet, "/v1/responses/"+created.ID, nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET response, got %d: %s", rec.Code, rec.Body.String())
	}
	var fetched openai.ResponseObject
	if err := json.Unmarshal(rec.Body.Bytes(), &fetched); err != nil {
		t.Fatalf("unmarshal fetched response: %v", err)
	}
	if fetched.ID != created.ID || fetched.OutputText != created.OutputText {
		t.Fatalf("fetched response mismatch: %+v", fetched)
	}

	// 3. Chain follow-up response using previous_response_id + tools.
	rec = doJSON(t, tw, http.MethodPost, "/v1/responses", map[string]any{
		"model":                "gpt-4o",
		"previous_response_id": created.ID,
		"input": []map[string]any{
			{"role": "user", "content": "Run a RPKI check on AS64512"},
		},
		"tools": []map[string]any{
			{
				"type": "function",
				"name": "check_rpki",
				"parameters": map[string]any{
					"type":       "object",
					"properties": map[string]any{"asn": map[string]any{"type": "string"}},
				},
			},
		},
		"tool_choice": "required",
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on chained response, got %d: %s", rec.Code, rec.Body.String())
	}
	var chained openai.ResponseObject
	if err := json.Unmarshal(rec.Body.Bytes(), &chained); err != nil {
		t.Fatalf("unmarshal chained response: %v", err)
	}
	if chained.PreviousResponseID == nil || *chained.PreviousResponseID != created.ID {
		t.Fatalf("expected previous_response_id=%s, got %v", created.ID, chained.PreviousResponseID)
	}
	if len(chained.Output) != 1 || chained.Output[0].Type != "function_call" || chained.Output[0].Name != "check_rpki" {
		t.Fatalf("expected function_call output item, got %+v", chained.Output)
	}

	// 4. Streaming Responses API SSE.
	rec = doJSON(t, tw, http.MethodPost, "/v1/responses", map[string]any{
		"model":  "gpt-4o-mini",
		"input":  "Stream this response",
		"stream": true,
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for streaming response, got %d", rec.Code)
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/event-stream") {
		t.Fatalf("expected text/event-stream, got %q", rec.Header().Get("Content-Type"))
	}
	sse := rec.Body.String()
	for _, ev := range []string{"event: response.created", "event: response.output_text.delta", "event: response.completed"} {
		if !strings.Contains(sse, ev) {
			t.Fatalf("expected SSE to contain %q, got:\n%s", ev, sse)
		}
	}

	// 5. Delete response -> subsequent GET returns 404.
	rec = doJSON(t, tw, http.MethodDelete, "/v1/responses/"+created.ID, nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE response, got %d", rec.Code)
	}
	if decodeMap(t, rec)["deleted"] != true {
		t.Fatalf("expected deleted=true")
	}
	rec = doJSON(t, tw, http.MethodGet, "/v1/responses/"+created.ID, nil, hdr)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rec.Code)
	}

	// Invalid previous_response_id -> 404.
	rec = doJSON(t, tw, http.MethodPost, "/v1/responses", map[string]any{
		"model":                "gpt-4o",
		"input":                "follow up",
		"previous_response_id": "resp_missing",
	}, hdr)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown previous_response_id, got %d", rec.Code)
	}
}

func TestEmbeddingsDeterministicNormalizedVectors(t *testing.T) {
	tw, _ := newTestTwin(t)
	hdr := authHeaders(openai.DefaultAPIKey)

	// 1. Custom dimensions + batch input.
	reqBody := map[string]any{
		"model":      "text-embedding-3-small",
		"input":      []string{"simverse network twin", "simverse network twin", "different text"},
		"dimensions": 64,
	}
	rec1 := doJSON(t, tw, http.MethodPost, "/v1/embeddings", reqBody, hdr)
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec1.Code, rec1.Body.String())
	}

	var embResp struct {
		Object string `json:"object"`
		Model  string `json:"model"`
		Data   []struct {
			Object    string    `json:"object"`
			Index     int       `json:"index"`
			Embedding []float64 `json:"embedding"`
		} `json:"data"`
		Usage openai.EmbeddingUsage `json:"usage"`
	}
	if err := json.Unmarshal(rec1.Body.Bytes(), &embResp); err != nil {
		t.Fatalf("unmarshal embeddings: %v", err)
	}
	if embResp.Object != "list" || len(embResp.Data) != 3 {
		t.Fatalf("unexpected embeddings envelope: object=%q len=%d", embResp.Object, len(embResp.Data))
	}

	v0 := embResp.Data[0].Embedding
	v1 := embResp.Data[1].Embedding
	v2 := embResp.Data[2].Embedding
	if len(v0) != 64 || len(v1) != 64 || len(v2) != 64 {
		t.Fatalf("expected 64 dimensions, got %d, %d, %d", len(v0), len(v1), len(v2))
	}

	// Verify L2 norm == 1.0 and determinism.
	var sumSq float64
	diffCount := 0
	for i := range v0 {
		sumSq += v0[i] * v0[i]
		if v0[i] != v1[i] {
			t.Fatalf("identical inputs produced different value at index %d: %v vs %v", i, v0[i], v1[i])
		}
		if v0[i] != v2[i] {
			diffCount++
		}
	}
	norm := math.Sqrt(sumSq)
	if math.Abs(norm-1.0) > 1e-6 {
		t.Fatalf("expected unit L2 norm, got %f", norm)
	}
	if diffCount == 0 {
		t.Fatalf("expected different inputs to produce distinct embeddings")
	}

	// 2. Default dimensions for text-embedding-3-large (3072) and base64 encoding.
	recB64 := doJSON(t, tw, http.MethodPost, "/v1/embeddings", map[string]any{
		"model":           "text-embedding-3-large",
		"input":           "encode me",
		"dimensions":      32,
		"encoding_format": "base64",
	}, hdr)
	if recB64.Code != http.StatusOK {
		t.Fatalf("expected 200 for base64 embedding, got %d: %s", recB64.Code, recB64.Body.String())
	}
	var b64Resp struct {
		Data []struct {
			Embedding string `json:"embedding"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recB64.Body.Bytes(), &b64Resp); err != nil {
		t.Fatalf("unmarshal base64 embedding: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(b64Resp.Data[0].Embedding)
	if err != nil || len(raw) != 32*4 {
		t.Fatalf("expected 128 decoded bytes for 32 float32 dims, got %d (err=%v)", len(raw), err)
	}
	var b64SumSq float64
	for i := 0; i < 32; i++ {
		f := math.Float32frombits(binary.LittleEndian.Uint32(raw[i*4 : (i+1)*4]))
		b64SumSq += float64(f) * float64(f)
	}
	if math.Abs(math.Sqrt(b64SumSq)-1.0) > 1e-4 {
		t.Fatalf("expected unit L2 norm in base64 float32 vector, got %f", math.Sqrt(b64SumSq))
	}

	// 3. Invalid dimensions -> 400.
	recBad := doJSON(t, tw, http.MethodPost, "/v1/embeddings", map[string]any{
		"model":      "text-embedding-3-small",
		"input":      "hello",
		"dimensions": -5,
	}, hdr)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative dimensions, got %d", recBad.Code)
	}
}

func TestFilesAndBatchesLifecycle(t *testing.T) {
	tw, _ := newTestTwin(t)
	hdr := authHeaders(openai.DefaultAPIKey)

	// 1. Upload file via multipart/form-data.
	jsonlPayload := strings.Join([]string{
		`{"custom_id":"req-1","method":"POST","url":"/v1/chat/completions","body":{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Hello 1"}]}}`,
		`{"custom_id":"req-2","method":"POST","url":"/v1/chat/completions","body":{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Hello 2"}]}}`,
	}, "\n") + "\n"

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("purpose", "batch")
	fw, err := mw.CreateFormFile("file", "requests.jsonl")
	if err != nil {
		t.Fatalf("create form file: %v", err)
	}
	_, _ = fw.Write([]byte(jsonlPayload))
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/v1/files", &buf)
	req.Header.Set("Authorization", "Bearer "+openai.DefaultAPIKey)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on multipart file upload, got %d: %s", rec.Code, rec.Body.String())
	}
	var batchFile openai.FileObject
	if err := json.Unmarshal(rec.Body.Bytes(), &batchFile); err != nil {
		t.Fatalf("unmarshal file: %v", err)
	}
	if !strings.HasPrefix(batchFile.ID, "file-") || batchFile.Filename != "requests.jsonl" || batchFile.Purpose != "batch" || batchFile.Bytes != int64(len(jsonlPayload)) {
		t.Fatalf("unexpected uploaded file metadata: %+v", batchFile)
	}

	// 2. Upload second file via JSON.
	rec = doJSON(t, tw, http.MethodPost, "/v1/files", map[string]any{
		"purpose":  "assistants",
		"filename": "runbook.txt",
		"content":  "Incident response checklist",
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on JSON file upload, got %d: %s", rec.Code, rec.Body.String())
	}
	var jsonFile openai.FileObject
	_ = json.Unmarshal(rec.Body.Bytes(), &jsonFile)

	// 3. List files with purpose filter.
	rec = doJSON(t, tw, http.MethodGet, "/v1/files?purpose=batch", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 listing files, got %d", rec.Code)
	}
	var fileList openai.ListResponse[openai.FileObject]
	_ = json.Unmarshal(rec.Body.Bytes(), &fileList)
	if len(fileList.Data) != 1 || fileList.Data[0].ID != batchFile.ID {
		t.Fatalf("expected 1 batch file, got %+v", fileList.Data)
	}

	// 4. Get file metadata and raw content.
	rec = doJSON(t, tw, http.MethodGet, "/v1/files/"+batchFile.ID, nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 getting file, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/v1/files/"+batchFile.ID+"/content", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 getting file content, got %d", rec.Code)
	}
	if rec.Body.String() != jsonlPayload {
		t.Fatalf("file content mismatch:\n got: %q\nwant: %q", rec.Body.String(), jsonlPayload)
	}

	// 5. Create Batch referencing uploaded JSONL file.
	rec = doJSON(t, tw, http.MethodPost, "/v1/batches", map[string]any{
		"input_file_id":     batchFile.ID,
		"endpoint":          "/v1/chat/completions",
		"completion_window": "24h",
		"metadata":          map[string]string{"job": "nightly-eval"},
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 creating batch, got %d: %s", rec.Code, rec.Body.String())
	}
	var batch openai.BatchObject
	if err := json.Unmarshal(rec.Body.Bytes(), &batch); err != nil {
		t.Fatalf("unmarshal batch: %v", err)
	}
	if !strings.HasPrefix(batch.ID, "batch_") || batch.Status != "in_progress" || batch.RequestCounts.Total != 2 {
		t.Fatalf("unexpected batch object: %+v", batch)
	}

	// 6. List and Get batches.
	rec = doJSON(t, tw, http.MethodGet, "/v1/batches", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 listing batches, got %d", rec.Code)
	}
	var batchList openai.ListResponse[openai.BatchObject]
	_ = json.Unmarshal(rec.Body.Bytes(), &batchList)
	if len(batchList.Data) != 1 || batchList.Data[0].ID != batch.ID {
		t.Fatalf("unexpected batch list: %+v", batchList.Data)
	}

	rec = doJSON(t, tw, http.MethodGet, "/v1/batches/"+batch.ID, nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 getting batch, got %d", rec.Code)
	}

	// 7. Cancel batch -> status transitions to cancelling; second cancel -> 400.
	rec = doJSON(t, tw, http.MethodPost, "/v1/batches/"+batch.ID+"/cancel", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 cancelling batch, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &batch)
	if batch.Status != "cancelling" || batch.CancellingAt == nil {
		t.Fatalf("expected cancelling status with timestamp, got %+v", batch)
	}

	rec = doJSON(t, tw, http.MethodPost, "/v1/batches/"+batch.ID+"/cancel", nil, hdr)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 cancelling already-cancelling batch, got %d", rec.Code)
	}

	// Batch validation errors.
	rec = doJSON(t, tw, http.MethodPost, "/v1/batches", map[string]any{
		"input_file_id":     "file-missing",
		"endpoint":          "/v1/chat/completions",
		"completion_window": "24h",
	}, hdr)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown input_file_id, got %d", rec.Code)
	}

	// 8. Delete file -> subsequent GET and content return 404.
	rec = doJSON(t, tw, http.MethodDelete, "/v1/files/"+jsonFile.ID, nil, hdr)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["deleted"] != true {
		t.Fatalf("expected 200 deleted=true, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/v1/files/"+jsonFile.ID+"/content", nil, hdr)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for deleted file content, got %d", rec.Code)
	}
}

func TestWebhooksAndSeedReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()
	hdr := authHeaders(openai.DefaultAPIKey)

	const secret = "whsec_simverse_openai_test_secret"
	var mu sync.Mutex
	received := make([]string, 0)
	sigValid := true
	doneCh := make(chan struct{}, 2)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		msgID := r.Header.Get("webhook-id")
		ts := r.Header.Get("webhook-timestamp")
		sig := r.Header.Get("webhook-signature")

		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write([]byte(msgID + "." + ts + "." + string(body)))
		wantSig := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))

		var evt openai.WebhookEvent
		_ = json.Unmarshal(body, &evt)

		mu.Lock()
		if sig != wantSig || msgID == "" || ts == "" {
			sigValid = false
		}
		received = append(received, evt.Type)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		doneCh <- struct{}{}
	}))
	defer srv.Close()

	if err := tw.Seed(ctx, map[string]any{
		"api_keys": []string{"sk-seeded-temp-key"},
		"rules": []map[string]any{
			{"contains": "hello", "response": "Seeded hello reply"},
		},
		"files": []map[string]any{
			{"id": "file-seed-01", "filename": "seed.jsonl", "purpose": "batch", "content": `{"custom_id":"1"}`},
		},
		"batches": []map[string]any{
			{"id": "batch_seed_01", "input_file_id": "file-seed-01", "endpoint": "/v1/chat/completions", "status": "in_progress"},
		},
		"webhooks": []map[string]any{
			{"id": "wh_test_1", "url": srv.URL, "events": []string{"response.completed", "batch.cancelled"}, "secret": secret},
		},
	}); err != nil {
		t.Fatalf("seed twin: %v", err)
	}

	// Trigger response.completed and batch.cancelled webhooks.
	rec := doJSON(t, tw, http.MethodPost, "/v1/responses", map[string]any{
		"model": "gpt-4o",
		"input": "hello world",
	}, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 creating response, got %d", rec.Code)
	}
	var respObj openai.ResponseObject
	_ = json.Unmarshal(rec.Body.Bytes(), &respObj)
	if respObj.OutputText != "Seeded hello reply" {
		t.Fatalf("expected seeded rule on Responses API, got %q", respObj.OutputText)
	}

	rec = doJSON(t, tw, http.MethodPost, "/v1/batches/batch_seed_01/cancel", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 cancelling seeded batch, got %d", rec.Code)
	}

	for i := 0; i < 2; i++ {
		select {
		case <-doneCh:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for webhook delivery %d", i+1)
		}
	}

	mu.Lock()
	if !sigValid || len(received) != 2 {
		t.Fatalf("unexpected webhook deliveries: sigValid=%v events=%v", sigValid, received)
	}
	mu.Unlock()

	// Reset wipes all seeded credentials, rules, files, batches, responses.
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("reset twin: %v", err)
	}
	assertInvalidAPIKey(t, doJSON(t, tw, http.MethodGet, "/v1/models", nil, authHeaders("sk-seeded-temp-key")))

	// Default key still works after Reset.
	rec = doJSON(t, tw, http.MethodGet, "/v1/models", nil, hdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default key after reset, got %d", rec.Code)
	}
	// Seeded file, batch, and response are gone.
	if doJSON(t, tw, http.MethodGet, "/v1/files/file-seed-01", nil, hdr).Code != http.StatusNotFound {
		t.Fatalf("expected seeded file cleared after reset")
	}
	if doJSON(t, tw, http.MethodGet, "/v1/batches/batch_seed_01", nil, hdr).Code != http.StatusNotFound {
		t.Fatalf("expected seeded batch cleared after reset")
	}
	if doJSON(t, tw, http.MethodGet, "/v1/responses/"+respObj.ID, nil, hdr).Code != http.StatusNotFound {
		t.Fatalf("expected persisted response cleared after reset")
	}
}

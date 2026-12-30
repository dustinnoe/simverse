package openai

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func (t *Twin) routeResponses(w http.ResponseWriter, r *http.Request, parts []string, meta reqMeta) {
	if len(parts) == 0 {
		if r.Method != http.MethodPost {
			writeOpenAIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed. Use POST.", nil, nil)
			return
		}
		t.createResponse(w, r, meta)
		return
	}
	if len(parts) == 1 {
		id := parts[0]
		switch r.Method {
		case http.MethodGet:
			t.getResponse(w, r, id)
		case http.MethodDelete:
			t.deleteResponse(w, r, id)
		default:
			writeOpenAIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", nil, nil)
		}
		return
	}
	writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Invalid URL (%s %s)", r.Method, r.URL.Path), nil, nil)
}

func (t *Twin) createResponse(w http.ResponseWriter, r *http.Request, meta reqMeta) {
	var req ResponseCreateRequest
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "We could not parse the JSON body of your request.", nil, nil)
		return
	}

	req.Model = strings.TrimSpace(req.Model)
	if req.Model == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "Missing required parameter: 'model'.", strPtr("model"), strPtr("missing_required_parameter"))
		return
	}
	if len(strings.TrimSpace(string(req.Input))) == 0 || strings.TrimSpace(string(req.Input)) == "null" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "Missing required parameter: 'input'.", strPtr("input"), strPtr("missing_required_parameter"))
		return
	}

	ctx := r.Context()
	if !t.modelAccessible(ctx, req.Model) {
		writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("The model '%s' does not exist", req.Model), strPtr("model"), strPtr("model_not_found"))
		return
	}

	var prevPtr *string
	if strings.TrimSpace(req.PreviousResponseID) != "" {
		var prev ResponseObject
		if err := t.repo.Get(ctx, kindResponse, req.PreviousResponseID, &prev); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Previous response with id '%s' not found.", req.PreviousResponseID), strPtr("previous_response_id"), strPtr("previous_response_not_found"))
				return
			}
			writeOpenAIError(w, http.StatusInternalServerError, "server_error", "Failed to load previous response.", nil, nil)
			return
		}
		p := req.PreviousResponseID
		prevPtr = &p
	}

	tools, rawTools := parseResponseTools(req.Tools)
	toolChoiceMode, forcedToolName, tcErr := parseToolChoice(req.ToolChoice)
	if tcErr != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", tcErr.Error(), strPtr("tool_choice"), nil)
		return
	}
	if forcedToolName != "" && findToolByName(tools, forcedToolName) == nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("Invalid value for 'tool_choice': function '%s' is not defined in 'tools'.", forcedToolName), strPtr("tool_choice"), nil)
		return
	}

	inputText, lastIsTool := extractResponsesInputText(req.Input)
	var respFmt *ResponseFormat
	if req.Text != nil && req.Text.Format != nil {
		respFmt = req.Text.Format
	}

	gen := t.generateCompletion(ctx, req.Model, inputText, inputText, lastIsTool, tools, toolChoiceMode, forcedToolName, respFmt)

	inTokens := estimateTokens(inputText) + estimateTokens(req.Instructions)
	if inTokens < 1 {
		inTokens = 1
	}
	outTokens := estimateGenerationTokens(gen)

	respID := saasutil.RandomID("resp_", 12)
	created := time.Now().Unix()

	var instrPtr *string
	if req.Instructions != "" {
		s := req.Instructions
		instrPtr = &s
	}

	temp := 1.0
	if req.Temperature != nil {
		temp = *req.Temperature
	}
	topP := 1.0
	if req.TopP != nil {
		topP = *req.TopP
	}
	parallelTools := true
	if req.ParallelToolCalls != nil {
		parallelTools = *req.ParallelToolCalls
	}
	var tcAny any = "auto"
	if len(strings.TrimSpace(string(req.ToolChoice))) > 0 && strings.TrimSpace(string(req.ToolChoice)) != "null" {
		_ = json.Unmarshal(req.ToolChoice, &tcAny)
	}
	metadata := req.Metadata
	if metadata == nil {
		metadata = map[string]string{}
	}

	outputs := make([]ResponseOutput, 0, 1)
	outputText := ""
	if len(gen.toolCalls) > 0 {
		for _, tc := range gen.toolCalls {
			outputs = append(outputs, ResponseOutput{
				Type:      "function_call",
				ID:        saasutil.RandomID("fc_", 10),
				Status:    "completed",
				CallID:    tc.ID,
				Name:      tc.Function.Name,
				Arguments: tc.Function.Arguments,
			})
		}
	} else {
		outputText = gen.text
		outputs = append(outputs, ResponseOutput{
			Type:   "message",
			ID:     saasutil.RandomID("msg_", 10),
			Status: "completed",
			Role:   "assistant",
			Content: []ResponseContent{
				{
					Type:        "output_text",
					Text:        gen.text,
					Annotations: []any{},
				},
			},
		})
	}

	respObj := ResponseObject{
		ID:                 respID,
		Object:             "response",
		CreatedAt:          created,
		Status:             "completed",
		Error:              nil,
		IncompleteDetails:  nil,
		Instructions:       instrPtr,
		MaxOutputTokens:    req.MaxOutputTokens,
		Model:              req.Model,
		Output:             outputs,
		OutputText:         outputText,
		ParallelToolCalls:  parallelTools,
		PreviousResponseID: prevPtr,
		Temperature:        temp,
		TopP:               topP,
		Tools:              rawTools,
		ToolChoice:         tcAny,
		Usage: ResponseUsage{
			InputTokens:         inTokens,
			InputTokensDetails:  InputTokensDetails{CachedTokens: 0},
			OutputTokens:        outTokens,
			OutputTokensDetails: OutputTokensDetails{ReasoningTokens: 0},
			TotalTokens:         inTokens + outTokens,
		},
		Metadata:     metadata,
		Organization: meta.organization,
		Project:      meta.project,
	}

	shouldStore := true
	if req.Store != nil {
		shouldStore = *req.Store
	}
	if shouldStore {
		if err := t.repo.Put(ctx, kindResponse, respObj.ID, respObj); err != nil {
			writeOpenAIError(w, http.StatusInternalServerError, "server_error", "Failed to persist response.", nil, nil)
			return
		}
	}

	t.emitWebhook(ctx, "response.completed", map[string]any{"id": respObj.ID})

	if req.Stream {
		writeResponsesStream(w, respObj)
		return
	}

	saasutil.WriteJSON(w, http.StatusOK, respObj)
}

func (t *Twin) getResponse(w http.ResponseWriter, r *http.Request, id string) {
	var resp ResponseObject
	if err := t.repo.Get(r.Context(), kindResponse, id, &resp); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Response with id '%s' not found.", id), nil, strPtr("not_found"))
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "Failed to retrieve response.", nil, nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) deleteResponse(w http.ResponseWriter, r *http.Request, id string) {
	deleted, err := t.repo.Delete(r.Context(), kindResponse, id)
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "Failed to delete response.", nil, nil)
		return
	}
	if !deleted {
		writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Response with id '%s' not found.", id), nil, strPtr("not_found"))
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, DeleteResponse{
		ID:      id,
		Object:  "response",
		Deleted: true,
	})
}

func parseResponseTools(raw []json.RawMessage) ([]Tool, []any) {
	tools := make([]Tool, 0, len(raw))
	rawOut := make([]any, 0, len(raw))
	for _, r := range raw {
		var generic any
		if json.Unmarshal(r, &generic) == nil {
			rawOut = append(rawOut, generic)
		}
		// Responses API allows flat {"type":"function","name":"...","parameters":{...}}
		// as well as Chat Completions nested {"type":"function","function":{"name":"..."}}.
		var flat struct {
			Type        string         `json:"type"`
			Name        string         `json:"name"`
			Description string         `json:"description"`
			Parameters  map[string]any `json:"parameters"`
			Function    *ToolFunction  `json:"function"`
		}
		if json.Unmarshal(r, &flat) != nil {
			continue
		}
		if flat.Type != "function" {
			continue
		}
		if flat.Function != nil && flat.Function.Name != "" {
			tools = append(tools, Tool{Type: "function", Function: *flat.Function})
		} else if flat.Name != "" {
			tools = append(tools, Tool{
				Type: "function",
				Function: ToolFunction{
					Name:        flat.Name,
					Description: flat.Description,
					Parameters:  flat.Parameters,
				},
			})
		}
	}
	return tools, rawOut
}

func extractResponsesInputText(raw json.RawMessage) (string, bool) {
	trimmed := strings.TrimSpace(string(raw))
	var str string
	if json.Unmarshal(raw, &str) == nil {
		return str, false
	}
	var items []struct {
		Type    string          `json:"type"`
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
		Output  string          `json:"output"`
	}
	if json.Unmarshal(raw, &items) == nil && len(items) > 0 {
		var lastUser string
		var lastAny string
		last := items[len(items)-1]
		if last.Type == "function_call_output" {
			return last.Output, true
		}
		for _, it := range items {
			txt := extractContentText(it.Content)
			if txt == "" && it.Output != "" {
				txt = it.Output
			}
			if txt != "" {
				lastAny = txt
				if strings.EqualFold(it.Role, "user") {
					lastUser = txt
				}
			}
		}
		if lastUser != "" {
			return lastUser, false
		}
		return lastAny, false
	}
	return trimmed, false
}

func writeResponsesStream(w http.ResponseWriter, final ResponseObject) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	seq := 0
	sendEvent := func(eventName string, payload map[string]any) {
		payload["type"] = eventName
		payload["sequence_number"] = seq
		seq++
		b, err := json.Marshal(payload)
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventName, b)
		if flusher != nil {
			flusher.Flush()
		}
	}

	inProgress := final
	inProgress.Status = "in_progress"
	inProgress.Output = []ResponseOutput{}
	inProgress.OutputText = ""

	sendEvent("response.created", map[string]any{"response": inProgress})
	sendEvent("response.in_progress", map[string]any{"response": inProgress})

	for idx, out := range final.Output {
		if out.Type == "function_call" {
			added := out
			added.Status = "in_progress"
			added.Arguments = ""
			sendEvent("response.output_item.added", map[string]any{
				"output_index": idx,
				"item":         added,
			})
			for _, piece := range splitStreamPieces(out.Arguments, 24) {
				sendEvent("response.function_call_arguments.delta", map[string]any{
					"item_id":      out.ID,
					"output_index": idx,
					"delta":        piece,
				})
			}
			sendEvent("response.function_call_arguments.done", map[string]any{
				"item_id":      out.ID,
				"output_index": idx,
				"arguments":    out.Arguments,
			})
			sendEvent("response.output_item.done", map[string]any{
				"output_index": idx,
				"item":         out,
			})
			continue
		}

		// Message output item.
		added := out
		added.Status = "in_progress"
		added.Content = []ResponseContent{}
		sendEvent("response.output_item.added", map[string]any{
			"output_index": idx,
			"item":         added,
		})

		text := ""
		if len(out.Content) > 0 {
			text = out.Content[0].Text
		}
		sendEvent("response.content_part.added", map[string]any{
			"item_id":       out.ID,
			"output_index":  idx,
			"content_index": 0,
			"part": ResponseContent{
				Type:        "output_text",
				Text:        "",
				Annotations: []any{},
			},
		})
		for _, piece := range splitWordsPreserveSpaces(text) {
			sendEvent("response.output_text.delta", map[string]any{
				"item_id":       out.ID,
				"output_index":  idx,
				"content_index": 0,
				"delta":         piece,
			})
		}
		sendEvent("response.output_text.done", map[string]any{
			"item_id":       out.ID,
			"output_index":  idx,
			"content_index": 0,
			"text":          text,
		})
		sendEvent("response.content_part.done", map[string]any{
			"item_id":       out.ID,
			"output_index":  idx,
			"content_index": 0,
			"part": ResponseContent{
				Type:        "output_text",
				Text:        text,
				Annotations: []any{},
			},
		})
		sendEvent("response.output_item.done", map[string]any{
			"output_index": idx,
			"item":         out,
		})
	}

	sendEvent("response.completed", map[string]any{"response": final})
}

package openai

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func (t *Twin) handleChatCompletions(w http.ResponseWriter, r *http.Request, _ reqMeta) {
	if r.Method != http.MethodPost {
		writeOpenAIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed. Use POST.", nil, nil)
		return
	}

	var req ChatCompletionRequest
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "We could not parse the JSON body of your request.", nil, nil)
		return
	}

	req.Model = strings.TrimSpace(req.Model)
	if req.Model == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "you must provide a model parameter", strPtr("model"), nil)
		return
	}
	if len(req.Messages) == 0 {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "Missing required parameter: 'messages'.", strPtr("messages"), strPtr("missing_required_parameter"))
		return
	}

	ctx := r.Context()
	if !t.modelAccessible(ctx, req.Model) {
		writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("The model '%s' does not exist", req.Model), strPtr("model"), strPtr("model_not_found"))
		return
	}

	n := req.N
	if n <= 0 {
		n = 1
	}
	if n > 10 {
		n = 10
	}

	// Parse tool_choice if provided.
	toolChoiceMode, forcedToolName, tcErr := parseToolChoice(req.ToolChoice)
	if tcErr != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", tcErr.Error(), strPtr("tool_choice"), nil)
		return
	}
	if forcedToolName != "" && findToolByName(req.Tools, forcedToolName) == nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("Invalid value for 'tool_choice': function '%s' is not defined in 'tools'.", forcedToolName), strPtr("tool_choice"), nil)
		return
	}

	promptText, lastUserText, lastIsTool := extractChatPrompt(req.Messages)
	gen := t.generateCompletion(ctx, req.Model, lastUserText, promptText, lastIsTool, req.Tools, toolChoiceMode, forcedToolName, req.ResponseFormat)

	promptTokens := estimateMessagesTokens(req.Messages)
	completionTokens := estimateGenerationTokens(gen)
	usage := Usage{
		PromptTokens:     promptTokens,
		CompletionTokens: completionTokens,
		TotalTokens:      promptTokens + completionTokens,
		PromptTokensDetails: &PromptTokensDetails{
			CachedTokens: 0,
			AudioTokens:  0,
		},
		CompletionTokensDetails: &CompletionTokensDetails{
			ReasoningTokens:          0,
			AudioTokens:              0,
			AcceptedPredictionTokens: 0,
			RejectedPredictionTokens: 0,
		},
	}

	cmplID := saasutil.RandomID("chatcmpl-", 12)
	created := time.Now().Unix()

	if req.Stream {
		includeUsage := req.StreamOptions != nil && req.StreamOptions.IncludeUsage
		writeChatCompletionStream(w, cmplID, created, req.Model, gen, usage, n, includeUsage)
		return
	}

	choices := make([]ChatCompletionChoice, n)
	for i := 0; i < n; i++ {
		msg := ChatCompletionMessage{
			Role:    "assistant",
			Refusal: nil,
		}
		if len(gen.toolCalls) > 0 {
			msg.Content = nil
			msg.ToolCalls = gen.toolCalls
		} else {
			txt := gen.text
			msg.Content = &txt
		}
		choices[i] = ChatCompletionChoice{
			Index:        i,
			Message:      msg,
			Logprobs:     nil,
			FinishReason: gen.finishReason,
		}
	}

	resp := ChatCompletionResponse{
		ID:                cmplID,
		Object:            "chat.completion",
		Created:           created,
		Model:             req.Model,
		SystemFingerprint: DefaultSystemFingerprint,
		Choices:           choices,
		Usage:             usage,
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

type generatedOutput struct {
	text         string
	toolCalls    []ToolCall
	finishReason string
}

func (t *Twin) generateCompletion(
	ctx context.Context,
	model string,
	targetText string,
	fallbackText string,
	lastIsTool bool,
	tools []Tool,
	toolChoiceMode string,
	forcedToolName string,
	respFormat *ResponseFormat,
) generatedOutput {
	matchText := targetText
	if matchText == "" {
		matchText = fallbackText
	}

	// 1. Evaluate deterministic scripted rules first.
	if rule, ok := t.matchRule(ctx, model, matchText); ok {
		if len(rule.ToolCalls) > 0 && toolChoiceMode != "none" {
			tcs := materializeRuleToolCalls(rule.ToolCalls)
			fr := rule.FinishReason
			if fr == "" {
				fr = "tool_calls"
			}
			return generatedOutput{
				toolCalls:    tcs,
				finishReason: fr,
			}
		}
		txt := rule.Response
		if txt == "" {
			txt = rule.Content
		}
		txt = enforceResponseFormat(txt, model, matchText, respFormat)
		fr := rule.FinishReason
		if fr == "" {
			fr = "stop"
		}
		return generatedOutput{
			text:         txt,
			finishReason: fr,
		}
	}

	// 2. Honor explicit tool_choice ("required" or named function).
	if toolChoiceMode != "none" && len(tools) > 0 {
		var chosen *Tool
		if forcedToolName != "" {
			chosen = findToolByName(tools, forcedToolName)
		} else if toolChoiceMode == "required" {
			chosen = &tools[0]
		}
		if chosen != nil {
			args := synthesizeToolArguments(chosen.Function.Parameters, matchText)
			return generatedOutput{
				toolCalls: []ToolCall{
					{
						ID:   saasutil.RandomID("call_", 10),
						Type: "function",
						Function: ToolCallFunction{
							Name:      chosen.Function.Name,
							Arguments: args,
						},
					},
				},
				finishReason: "tool_calls",
			}
		}
	}

	// 3. Deterministic helpful fallback referencing the last user prompt (or tool result).
	var txt string
	if lastIsTool {
		txt = fmt.Sprintf("Processed tool output for %s: %s", model, truncateText(matchText, 240))
	} else if matchText != "" {
		txt = fmt.Sprintf("Simulated response from %s for prompt: %s", model, truncateText(matchText, 240))
	} else {
		txt = fmt.Sprintf("Simulated response from %s.", model)
	}
	txt = enforceResponseFormat(txt, model, matchText, respFormat)

	return generatedOutput{
		text:         txt,
		finishReason: "stop",
	}
}

func (t *Twin) loadRules(ctx context.Context) []Rule {
	recs, err := t.repo.List(ctx, kindRule)
	if err != nil {
		return nil
	}
	rules := make([]Rule, 0, len(recs))
	for _, rec := range recs {
		var rule Rule
		if err := json.Unmarshal(rec.Payload, &rule); err == nil {
			rules = append(rules, rule)
		}
	}
	sort.SliceStable(rules, func(i, j int) bool {
		if rules[i].Priority != rules[j].Priority {
			return rules[i].Priority > rules[j].Priority
		}
		return rules[i].Order < rules[j].Order
	})
	return rules
}

func (t *Twin) matchRule(ctx context.Context, model, text string) (Rule, bool) {
	rules := t.loadRules(ctx)
	lowerText := strings.ToLower(text)
	for _, rule := range rules {
		if rule.Model != "" && rule.Model != "*" && !strings.EqualFold(rule.Model, model) {
			continue
		}
		substr := rule.Contains
		if substr == "" {
			substr = rule.Match
		}
		if substr != "" && !strings.Contains(lowerText, strings.ToLower(substr)) {
			continue
		}
		if rule.Regex != "" {
			re, err := regexp.Compile(rule.Regex)
			if err != nil || !re.MatchString(text) {
				continue
			}
		}
		return rule, true
	}
	return Rule{}, false
}

func materializeRuleToolCalls(rtcs []RuleToolCall) []ToolCall {
	out := make([]ToolCall, 0, len(rtcs))
	for i, rtc := range rtcs {
		id := rtc.ID
		if id == "" {
			id = fmt.Sprintf("call_sim_%d_%s", i, saasutil.RandomID("", 6))
		}
		typ := rtc.Type
		if typ == "" {
			typ = "function"
		}
		name := rtc.Name
		rawArgs := rtc.Arguments
		if rtc.Function != nil {
			if rtc.Function.Name != "" {
				name = rtc.Function.Name
			}
			if len(rtc.Function.Arguments) > 0 {
				rawArgs = rtc.Function.Arguments
			}
		}
		argsStr := normalizeToolArgs(rawArgs)
		out = append(out, ToolCall{
			ID:   id,
			Type: typ,
			Function: ToolCallFunction{
				Name:      name,
				Arguments: argsStr,
			},
		})
	}
	return out
}

func normalizeToolArgs(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "{}"
	}
	// If already a JSON string (e.g. "{\"city\":\"Austin\"}"), unquote it.
	var asStr string
	if err := json.Unmarshal(raw, &asStr); err == nil {
		if strings.TrimSpace(asStr) == "" {
			return "{}"
		}
		return asStr
	}
	// Otherwise keep compact JSON representation of the object/value.
	var anyVal any
	if err := json.Unmarshal(raw, &anyVal); err == nil {
		if b, err := json.Marshal(anyVal); err == nil {
			return string(b)
		}
	}
	return trimmed
}

func synthesizeToolArguments(params map[string]any, prompt string) string {
	if params == nil {
		return "{}"
	}
	props, ok := params["properties"].(map[string]any)
	if !ok || len(props) == 0 {
		return "{}"
	}
	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	result := make(map[string]any, len(keys))
	for _, k := range keys {
		spec, _ := props[k].(map[string]any)
		typ, _ := spec["type"].(string)
		switch typ {
		case "integer", "number":
			result[k] = 1
		case "boolean":
			result[k] = true
		case "array":
			result[k] = []string{}
		case "object":
			result[k] = map[string]any{}
		default:
			if enumVals, ok := spec["enum"].([]any); ok && len(enumVals) > 0 {
				result[k] = enumVals[0]
			} else if prompt != "" {
				result[k] = truncateText(prompt, 80)
			} else {
				result[k] = "simverse"
			}
		}
	}
	b, err := json.Marshal(result)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func enforceResponseFormat(text, model, prompt string, rf *ResponseFormat) string {
	if rf == nil {
		return text
	}
	if rf.Type != "json_object" && rf.Type != "json_schema" {
		return text
	}
	var check any
	if json.Unmarshal([]byte(text), &check) == nil {
		// Already valid JSON; verify it is an object for json_object.
		if _, isObj := check.(map[string]any); isObj {
			return text
		}
	}
	b, _ := json.Marshal(map[string]any{
		"response": text,
		"model":    model,
		"prompt":   prompt,
	})
	return string(b)
}

func parseToolChoice(raw json.RawMessage) (mode string, forcedName string, err error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "auto", "", nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		switch s {
		case "none", "auto", "required":
			return s, "", nil
		default:
			return "", "", fmt.Errorf("Invalid value for 'tool_choice': '%s'.", s)
		}
	}
	var obj struct {
		Type     string `json:"type"`
		Name     string `json:"name"`
		Function *struct {
			Name string `json:"name"`
		} `json:"function"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "", "", fmt.Errorf("Invalid value for 'tool_choice'.")
	}
	if obj.Type == "function" {
		name := obj.Name
		if obj.Function != nil && obj.Function.Name != "" {
			name = obj.Function.Name
		}
		if name == "" {
			return "", "", fmt.Errorf("Invalid value for 'tool_choice': function name is required.")
		}
		return "function", name, nil
	}
	return "auto", "", nil
}

func findToolByName(tools []Tool, name string) *Tool {
	for i := range tools {
		if tools[i].Function.Name == name {
			return &tools[i]
		}
	}
	return nil
}

func extractContentText(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &parts) == nil {
		var sb strings.Builder
		for _, p := range parts {
			if p.Text != "" {
				if sb.Len() > 0 {
					sb.WriteString(" ")
				}
				sb.WriteString(p.Text)
			}
		}
		return sb.String()
	}
	return trimmed
}

func extractChatPrompt(messages []ChatMessage) (fullText string, targetText string, lastIsTool bool) {
	var parts []string
	var lastUser string
	var lastTool string
	for _, m := range messages {
		txt := strings.TrimSpace(extractContentText(m.Content))
		if txt != "" {
			parts = append(parts, txt)
		}
		if strings.EqualFold(m.Role, "user") && txt != "" {
			lastUser = txt
		}
		if strings.EqualFold(m.Role, "tool") && txt != "" {
			lastTool = txt
		}
	}
	if len(messages) > 0 && strings.EqualFold(messages[len(messages)-1].Role, "tool") {
		return strings.Join(parts, "\n"), lastTool, true
	}
	if lastUser != "" {
		return strings.Join(parts, "\n"), lastUser, false
	}
	if len(parts) > 0 {
		return strings.Join(parts, "\n"), parts[len(parts)-1], false
	}
	return "", "", false
}

func writeChatCompletionStream(w http.ResponseWriter, id string, created int64, model string, gen generatedOutput, usage Usage, n int, includeUsage bool) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	sendChunk := func(chunk ChatCompletionChunk) {
		b, err := json.Marshal(chunk)
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
		if flusher != nil {
			flusher.Flush()
		}
	}

	for choiceIdx := 0; choiceIdx < n; choiceIdx++ {
		if len(gen.toolCalls) > 0 {
			// Initial role delta.
			sendChunk(ChatCompletionChunk{
				ID:                id,
				Object:            "chat.completion.chunk",
				Created:           created,
				Model:             model,
				SystemFingerprint: DefaultSystemFingerprint,
				Choices: []ChatCompletionChunkChoice{
					{
						Index:    choiceIdx,
						Delta:    ChatCompletionDelta{Role: "assistant"},
						Logprobs: nil,
					},
				},
			})
			for tcIdx, tc := range gen.toolCalls {
				sendChunk(ChatCompletionChunk{
					ID:                id,
					Object:            "chat.completion.chunk",
					Created:           created,
					Model:             model,
					SystemFingerprint: DefaultSystemFingerprint,
					Choices: []ChatCompletionChunkChoice{
						{
							Index: choiceIdx,
							Delta: ChatCompletionDelta{
								ToolCalls: []ToolCallDelta{
									{
										Index: tcIdx,
										ID:    tc.ID,
										Type:  tc.Type,
										Function: &ToolCallFunctionDelta{
											Name:      tc.Function.Name,
											Arguments: "",
										},
									},
								},
							},
							Logprobs: nil,
						},
					},
				})
				for _, piece := range splitStreamPieces(tc.Function.Arguments, 24) {
					sendChunk(ChatCompletionChunk{
						ID:                id,
						Object:            "chat.completion.chunk",
						Created:           created,
						Model:             model,
						SystemFingerprint: DefaultSystemFingerprint,
						Choices: []ChatCompletionChunkChoice{
							{
								Index: choiceIdx,
								Delta: ChatCompletionDelta{
									ToolCalls: []ToolCallDelta{
										{
											Index: tcIdx,
											Function: &ToolCallFunctionDelta{
												Arguments: piece,
											},
										},
									},
								},
								Logprobs: nil,
							},
						},
					})
				}
			}
		} else {
			empty := ""
			sendChunk(ChatCompletionChunk{
				ID:                id,
				Object:            "chat.completion.chunk",
				Created:           created,
				Model:             model,
				SystemFingerprint: DefaultSystemFingerprint,
				Choices: []ChatCompletionChunkChoice{
					{
						Index: choiceIdx,
						Delta: ChatCompletionDelta{
							Role:    "assistant",
							Content: &empty,
						},
						Logprobs: nil,
					},
				},
			})
			for _, piece := range splitWordsPreserveSpaces(gen.text) {
				p := piece
				sendChunk(ChatCompletionChunk{
					ID:                id,
					Object:            "chat.completion.chunk",
					Created:           created,
					Model:             model,
					SystemFingerprint: DefaultSystemFingerprint,
					Choices: []ChatCompletionChunkChoice{
						{
							Index: choiceIdx,
							Delta: ChatCompletionDelta{
								Content: &p,
							},
							Logprobs: nil,
						},
					},
				})
			}
		}

		fr := gen.finishReason
		sendChunk(ChatCompletionChunk{
			ID:                id,
			Object:            "chat.completion.chunk",
			Created:           created,
			Model:             model,
			SystemFingerprint: DefaultSystemFingerprint,
			Choices: []ChatCompletionChunkChoice{
				{
					Index:        choiceIdx,
					Delta:        ChatCompletionDelta{},
					Logprobs:     nil,
					FinishReason: &fr,
				},
			},
		})
	}

	if includeUsage {
		u := usage
		sendChunk(ChatCompletionChunk{
			ID:                id,
			Object:            "chat.completion.chunk",
			Created:           created,
			Model:             model,
			SystemFingerprint: DefaultSystemFingerprint,
			Choices:           []ChatCompletionChunkChoice{},
			Usage:             &u,
		})
	}

	_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	if flusher != nil {
		flusher.Flush()
	}
}

func splitWordsPreserveSpaces(s string) []string {
	if s == "" {
		return nil
	}
	words := strings.Split(s, " ")
	out := make([]string, 0, len(words))
	for i, w := range words {
		if i > 0 {
			out = append(out, " "+w)
		} else {
			out = append(out, w)
		}
	}
	return out
}

func splitStreamPieces(s string, chunkLen int) []string {
	if s == "" {
		return nil
	}
	if chunkLen <= 0 {
		chunkLen = 24
	}
	out := make([]string, 0, (len(s)+chunkLen-1)/chunkLen)
	for i := 0; i < len(s); i += chunkLen {
		end := i + chunkLen
		if end > len(s) {
			end = len(s)
		}
		out = append(out, s[i:end])
	}
	return out
}

func estimateTokens(s string) int {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	toks := (len(s) + 3) / 4
	if toks < 1 {
		return 1
	}
	return toks
}

func estimateMessagesTokens(msgs []ChatMessage) int {
	total := 3
	for _, m := range msgs {
		total += 4 + estimateTokens(extractContentText(m.Content))
		for _, tc := range m.ToolCalls {
			total += 4 + estimateTokens(tc.Function.Name) + estimateTokens(tc.Function.Arguments)
		}
	}
	return total
}

func estimateGenerationTokens(gen generatedOutput) int {
	if len(gen.toolCalls) > 0 {
		total := 0
		for _, tc := range gen.toolCalls {
			total += 5 + estimateTokens(tc.Function.Name) + estimateTokens(tc.Function.Arguments)
		}
		return total
	}
	t := estimateTokens(gen.text)
	if t < 1 {
		return 1
	}
	return t
}

func truncateText(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

package google_workspace

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

const (
	kindGmailMessage = "gmail_message"
	kindGmailDraft   = "gmail_draft"
	kindGmailLabel   = "gmail_label"
)

// GmailHeader represents a single RFC 2822 header on a Gmail message payload.
type GmailHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// GmailMessageBody represents the base64url-encoded body of a MIME part.
type GmailMessageBody struct {
	Size int    `json:"size"`
	Data string `json:"data,omitempty"`
}

// GmailPayload represents the MIME structure of a Gmail message.
type GmailPayload struct {
	PartID   string            `json:"partId,omitempty"`
	MimeType string            `json:"mimeType,omitempty"`
	Filename string            `json:"filename,omitempty"`
	Headers  []GmailHeader     `json:"headers,omitempty"`
	Body     *GmailMessageBody `json:"body,omitempty"`
	Parts    []GmailPayload    `json:"parts,omitempty"`
}

// GmailMessage represents a persisted Gmail message resource.
type GmailMessage struct {
	ID           string        `json:"id"`
	ThreadID     string        `json:"threadId"`
	LabelIDs     []string      `json:"labelIds,omitempty"`
	Snippet      string        `json:"snippet,omitempty"`
	HistoryID    string        `json:"historyId,omitempty"`
	InternalDate string        `json:"internalDate,omitempty"`
	Payload      *GmailPayload `json:"payload,omitempty"`
	SizeEstimate int           `json:"sizeEstimate,omitempty"`
	Raw          string        `json:"raw,omitempty"`
}

// GmailThread represents a Gmail conversation thread containing one or more messages.
type GmailThread struct {
	ID        string         `json:"id"`
	Snippet   string         `json:"snippet,omitempty"`
	HistoryID string         `json:"historyId,omitempty"`
	Messages  []GmailMessage `json:"messages,omitempty"`
}

// GmailDraft represents a Gmail draft resource.
type GmailDraft struct {
	ID      string       `json:"id"`
	Message GmailMessage `json:"message"`
}

// GmailLabel represents a Gmail system or user label.
type GmailLabel struct {
	ID                    string `json:"id"`
	Name                  string `json:"name"`
	Type                  string `json:"type"`
	MessageListVisibility string `json:"messageListVisibility,omitempty"`
	LabelListVisibility   string `json:"labelListVisibility,omitempty"`
	MessagesTotal         int    `json:"messagesTotal"`
	MessagesUnread        int    `json:"messagesUnread"`
	ThreadsTotal          int    `json:"threadsTotal"`
	ThreadsUnread         int    `json:"threadsUnread"`
}

var systemGmailLabels = []GmailLabel{
	{ID: "INBOX", Name: "INBOX", Type: "system", MessageListVisibility: "show", LabelListVisibility: "labelShow"},
	{ID: "SENT", Name: "SENT", Type: "system", MessageListVisibility: "show", LabelListVisibility: "labelShow"},
	{ID: "DRAFT", Name: "DRAFT", Type: "system", MessageListVisibility: "show", LabelListVisibility: "labelShow"},
	{ID: "TRASH", Name: "TRASH", Type: "system", MessageListVisibility: "hide", LabelListVisibility: "labelHide"},
	{ID: "SPAM", Name: "SPAM", Type: "system", MessageListVisibility: "hide", LabelListVisibility: "labelHide"},
	{ID: "UNREAD", Name: "UNREAD", Type: "system", MessageListVisibility: "show", LabelListVisibility: "labelShow"},
	{ID: "STARRED", Name: "STARRED", Type: "system", MessageListVisibility: "show", LabelListVisibility: "labelShow"},
	{ID: "IMPORTANT", Name: "IMPORTANT", Type: "system", MessageListVisibility: "show", LabelListVisibility: "labelShow"},
}

func isSystemGmailLabel(id string) bool {
	for _, l := range systemGmailLabels {
		if strings.EqualFold(l.ID, id) {
			return true
		}
	}
	return false
}

func (t *Twin) handleGmail(w http.ResponseWriter, r *http.Request, path string) {
	allowAPIKey := r.Method == http.MethodGet || r.Method == http.MethodHead
	cred, ok := t.authenticate(w, r, allowAPIKey)
	if !ok {
		return
	}

	const prefix = "/gmail/v1/users/"
	if !strings.HasPrefix(path, prefix) {
		writeGoogleError(w, http.StatusNotFound, "Gmail endpoint not found.", "NOT_FOUND")
		return
	}
	rest := strings.TrimPrefix(path, prefix)
	slash := strings.Index(rest, "/")
	if slash <= 0 {
		writeGoogleError(w, http.StatusNotFound, "Gmail user resource path missing.", "NOT_FOUND")
		return
	}
	userID := unescapeSegment(rest[:slash])
	if userID == "" || userID == "me" {
		if cred.Email != "" {
			userID = cred.Email
		} else {
			userID = "me"
		}
	}
	sub := strings.TrimSuffix(rest[slash:], "/")

	switch {
	case sub == "/messages":
		switch r.Method {
		case http.MethodGet:
			t.gmailListMessages(w, r)
		case http.MethodPost:
			t.gmailCreateMessage(w, r, userID, false)
		default:
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
		}
	case sub == "/messages/send":
		if r.Method != http.MethodPost {
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			return
		}
		t.gmailCreateMessage(w, r, userID, true)
	case strings.HasPrefix(sub, "/messages/"):
		msgRest := strings.TrimPrefix(sub, "/messages/")
		parts := strings.Split(msgRest, "/")
		msgID := unescapeSegment(parts[0])
		if len(parts) == 1 {
			switch r.Method {
			case http.MethodGet:
				t.gmailGetMessage(w, r, msgID)
			case http.MethodDelete:
				t.gmailDeleteMessage(w, r, msgID)
			default:
				writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			}
			return
		}
		if len(parts) == 2 && r.Method == http.MethodPost {
			switch parts[1] {
			case "modify":
				t.gmailModifyMessage(w, r, msgID)
				return
			case "trash":
				t.gmailTrashMessage(w, r, msgID, true)
				return
			case "untrash":
				t.gmailTrashMessage(w, r, msgID, false)
				return
			}
		}
		writeGoogleError(w, http.StatusNotFound, "Gmail message endpoint not found.", "NOT_FOUND")

	case sub == "/threads":
		if r.Method != http.MethodGet {
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			return
		}
		t.gmailListThreads(w, r)
	case strings.HasPrefix(sub, "/threads/"):
		threadID := unescapeSegment(strings.TrimPrefix(sub, "/threads/"))
		if strings.Contains(threadID, "/") {
			writeGoogleError(w, http.StatusNotFound, "Gmail thread endpoint not found.", "NOT_FOUND")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.gmailGetThread(w, r, threadID)
		case http.MethodDelete:
			t.gmailDeleteThread(w, r, threadID)
		default:
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
		}

	case sub == "/drafts":
		switch r.Method {
		case http.MethodGet:
			t.gmailListDrafts(w, r)
		case http.MethodPost:
			t.gmailCreateDraft(w, r, userID)
		default:
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
		}
	case sub == "/drafts/send":
		if r.Method != http.MethodPost {
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			return
		}
		t.gmailSendDraft(w, r, userID)
	case strings.HasPrefix(sub, "/drafts/"):
		draftID := unescapeSegment(strings.TrimPrefix(sub, "/drafts/"))
		switch r.Method {
		case http.MethodGet:
			t.gmailGetDraft(w, r, draftID)
		case http.MethodDelete:
			t.gmailDeleteDraft(w, r, draftID)
		default:
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
		}

	case sub == "/labels":
		switch r.Method {
		case http.MethodGet:
			t.gmailListLabels(w, r)
		case http.MethodPost:
			t.gmailCreateLabel(w, r)
		default:
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
		}
	case strings.HasPrefix(sub, "/labels/"):
		labelID := unescapeSegment(strings.TrimPrefix(sub, "/labels/"))
		switch r.Method {
		case http.MethodGet:
			t.gmailGetLabel(w, r, labelID)
		case http.MethodDelete:
			t.gmailDeleteLabel(w, r, labelID)
		default:
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
		}

	default:
		writeGoogleError(w, http.StatusNotFound, "Gmail endpoint not found.", "NOT_FOUND")
	}
}

func (t *Twin) loadGmailMessages(ctx context.Context) ([]GmailMessage, error) {
	recs, err := t.repo.List(ctx, kindGmailMessage)
	if err != nil {
		return nil, err
	}
	out := make([]GmailMessage, 0, len(recs))
	for _, rec := range recs {
		var m GmailMessage
		if err := json.Unmarshal(rec.Payload, &m); err == nil {
			out = append(out, m)
		}
	}
	return out, nil
}

func (t *Twin) loadGmailLabels(ctx context.Context) ([]GmailLabel, error) {
	recs, err := t.repo.List(ctx, kindGmailLabel)
	if err != nil {
		return nil, err
	}
	out := append([]GmailLabel(nil), systemGmailLabels...)
	for _, rec := range recs {
		var l GmailLabel
		if err := json.Unmarshal(rec.Payload, &l); err == nil {
			out = append(out, l)
		}
	}
	return out, nil
}

type gmailMessageInput struct {
	ID       string        `json:"id"`
	ThreadID string        `json:"threadId"`
	Thread   string        `json:"thread_id"`
	Raw      string        `json:"raw"`
	From     string        `json:"from"`
	To       string        `json:"to"`
	Cc       string        `json:"cc"`
	Subject  string        `json:"subject"`
	Body     string        `json:"body"`
	Text     string        `json:"text"`
	Snippet  string        `json:"snippet"`
	LabelIDs []string      `json:"labelIds"`
	Labels   []string      `json:"label_ids"`
	Payload  *GmailPayload `json:"payload"`
}

func buildGmailMessage(in gmailMessageInput, defaultFrom string, defaultLabels []string) GmailMessage {
	id := strings.TrimSpace(in.ID)
	if id == "" {
		id = saasutil.RandomID("msg_", 8)
	}
	threadID := strings.TrimSpace(in.ThreadID)
	if threadID == "" {
		threadID = strings.TrimSpace(in.Thread)
	}
	if threadID == "" {
		threadID = saasutil.RandomID("thr_", 8)
	}

	var headers []GmailHeader
	var plainBody string
	rawStr := strings.TrimSpace(in.Raw)

	if rawStr != "" {
		decoded, err := decodeBase64Flexible(rawStr)
		if err == nil {
			if parsed, err := mail.ReadMessage(strings.NewReader(string(decoded))); err == nil {
				for _, hk := range []string{"From", "To", "Cc", "Subject", "Date", "Message-ID"} {
					if v := parsed.Header.Get(hk); v != "" {
						headers = append(headers, GmailHeader{Name: hk, Value: v})
					}
				}
				for k, vals := range parsed.Header {
					if isStandardHeader(k) {
						continue
					}
					for _, v := range vals {
						headers = append(headers, GmailHeader{Name: k, Value: v})
					}
				}
				bodyBytes, _ := io.ReadAll(parsed.Body)
				plainBody = strings.TrimSpace(string(bodyBytes))
			} else {
				plainBody = strings.TrimSpace(string(decoded))
			}
		}
	}

	if in.Payload != nil {
		if len(in.Payload.Headers) > 0 {
			headers = append(headers, in.Payload.Headers...)
		}
		if plainBody == "" {
			plainBody = extractPayloadText(in.Payload)
		}
	}

	if in.From != "" {
		headers = upsertHeader(headers, "From", in.From)
	} else if getHeaderValue(headers, "From") == "" && defaultFrom != "" {
		headers = upsertHeader(headers, "From", defaultFrom)
	}
	if in.To != "" {
		headers = upsertHeader(headers, "To", in.To)
	}
	if in.Cc != "" {
		headers = upsertHeader(headers, "Cc", in.Cc)
	}
	if in.Subject != "" {
		headers = upsertHeader(headers, "Subject", in.Subject)
	}
	if getHeaderValue(headers, "Date") == "" {
		headers = upsertHeader(headers, "Date", time.Now().UTC().Format(time.RFC1123Z))
	}

	if plainBody == "" {
		if in.Body != "" {
			plainBody = in.Body
		} else if in.Text != "" {
			plainBody = in.Text
		}
	}

	snippet := strings.TrimSpace(in.Snippet)
	if snippet == "" {
		snippet = plainBody
		if len(snippet) > 160 {
			snippet = snippet[:160]
		}
	}

	var payload *GmailPayload
	if in.Payload != nil {
		cp := *in.Payload
		cp.Headers = headers
		if cp.MimeType == "" {
			cp.MimeType = "text/plain"
		}
		if cp.Body == nil && len(cp.Parts) == 0 {
			enc := base64.RawURLEncoding.EncodeToString([]byte(plainBody))
			cp.Body = &GmailMessageBody{Size: len(plainBody), Data: enc}
		}
		payload = &cp
	} else {
		enc := base64.RawURLEncoding.EncodeToString([]byte(plainBody))
		payload = &GmailPayload{
			MimeType: "text/plain",
			Headers:  headers,
			Body: &GmailMessageBody{
				Size: len(plainBody),
				Data: enc,
			},
		}
	}

	labels := in.LabelIDs
	if len(labels) == 0 {
		labels = in.Labels
	}
	if len(labels) == 0 {
		labels = append([]string(nil), defaultLabels...)
	} else {
		labels = uniqueStrings(labels)
	}

	if rawStr == "" {
		var rfc strings.Builder
		for _, h := range headers {
			rfc.WriteString(h.Name + ": " + h.Value + "\r\n")
		}
		rfc.WriteString("\r\n")
		rfc.WriteString(plainBody)
		rawStr = base64.RawURLEncoding.EncodeToString([]byte(rfc.String()))
	}

	return GmailMessage{
		ID:           id,
		ThreadID:     threadID,
		LabelIDs:     labels,
		Snippet:      snippet,
		HistoryID:    strconv.FormatInt(time.Now().UTC().UnixNano()/1e6, 10),
		InternalDate: strconv.FormatInt(time.Now().UTC().UnixMilli(), 10),
		Payload:      payload,
		SizeEstimate: len(plainBody) + len(headers)*24,
		Raw:          rawStr,
	}
}

func isStandardHeader(name string) bool {
	switch strings.ToLower(name) {
	case "from", "to", "cc", "subject", "date", "message-id":
		return true
	default:
		return false
	}
}

func getHeaderValue(headers []GmailHeader, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

func upsertHeader(headers []GmailHeader, name, value string) []GmailHeader {
	for i := range headers {
		if strings.EqualFold(headers[i].Name, name) {
			headers[i].Value = value
			return headers
		}
	}
	return append(headers, GmailHeader{Name: name, Value: value})
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64 encoding")
}

func extractPayloadText(p *GmailPayload) string {
	if p == nil {
		return ""
	}
	var parts []string
	if p.Body != nil && p.Body.Data != "" {
		if b, err := decodeBase64Flexible(p.Body.Data); err == nil {
			parts = append(parts, string(b))
		}
	}
	for i := range p.Parts {
		if txt := extractPayloadText(&p.Parts[i]); txt != "" {
			parts = append(parts, txt)
		}
	}
	return strings.Join(parts, "\n")
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func hasLabel(labels []string, target string) bool {
	for _, l := range labels {
		if strings.EqualFold(l, target) {
			return true
		}
	}
	return false
}

// tokenizeQuery splits a search query while keeping quoted phrases (e.g. subject:"status update") intact.
func tokenizeQuery(q string) []string {
	var tokens []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(q); i++ {
		ch := q[i]
		if ch == '"' {
			inQuote = !inQuote
			continue
		}
		if (ch == ' ' || ch == '\t') && !inQuote {
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func matchesGmailQuery(m GmailMessage, q string, labelMap map[string]string) bool {
	q = strings.TrimSpace(q)
	if q == "" {
		return true
	}
	var headers []GmailHeader
	if m.Payload != nil {
		headers = m.Payload.Headers
	}
	fromVal := strings.ToLower(getHeaderValue(headers, "From"))
	toVal := strings.ToLower(getHeaderValue(headers, "To"))
	subjectVal := strings.ToLower(getHeaderValue(headers, "Subject"))
	bodyVal := strings.ToLower(extractPayloadText(m.Payload))
	snippetVal := strings.ToLower(m.Snippet)

	tokens := tokenizeQuery(q)
	for _, tok := range tokens {
		lower := strings.ToLower(tok)
		switch {
		case strings.HasPrefix(lower, "from:"):
			want := strings.TrimPrefix(lower, "from:")
			if !strings.Contains(fromVal, want) {
				return false
			}
		case strings.HasPrefix(lower, "to:"):
			want := strings.TrimPrefix(lower, "to:")
			if !strings.Contains(toVal, want) {
				return false
			}
		case strings.HasPrefix(lower, "subject:"):
			want := strings.TrimPrefix(lower, "subject:")
			if !strings.Contains(subjectVal, want) {
				return false
			}
		case lower == "is:unread":
			if !hasLabel(m.LabelIDs, "UNREAD") {
				return false
			}
		case lower == "is:read":
			if hasLabel(m.LabelIDs, "UNREAD") {
				return false
			}
		case lower == "is:starred":
			if !hasLabel(m.LabelIDs, "STARRED") {
				return false
			}
		case lower == "is:sent":
			if !hasLabel(m.LabelIDs, "SENT") {
				return false
			}
		case lower == "is:important":
			if !hasLabel(m.LabelIDs, "IMPORTANT") {
				return false
			}
		case strings.HasPrefix(lower, "label:") || strings.HasPrefix(lower, "in:"):
			want := strings.TrimPrefix(strings.TrimPrefix(lower, "label:"), "in:")
			if want == "anywhere" {
				continue
			}
			matched := hasLabel(m.LabelIDs, want)
			if !matched {
				if resolvedID, ok := labelMap[want]; ok {
					matched = hasLabel(m.LabelIDs, resolvedID)
				}
			}
			if !matched {
				return false
			}
		default:
			if !strings.Contains(subjectVal, lower) &&
				!strings.Contains(fromVal, lower) &&
				!strings.Contains(toVal, lower) &&
				!strings.Contains(snippetVal, lower) &&
				!strings.Contains(bodyVal, lower) {
				return false
			}
		}
	}
	return true
}

func (t *Twin) filterGmailMessages(ctx context.Context, r *http.Request) ([]GmailMessage, error) {
	all, err := t.loadGmailMessages(ctx)
	if err != nil {
		return nil, err
	}
	labels, _ := t.loadGmailLabels(ctx)
	labelMap := make(map[string]string, len(labels))
	for _, l := range labels {
		labelMap[strings.ToLower(l.Name)] = l.ID
		labelMap[strings.ToLower(l.ID)] = l.ID
	}

	q := strings.TrimSpace(r.URL.Query().Get("q"))
	qLower := strings.ToLower(q)
	reqLabelIDs := r.URL.Query()["labelIds"]
	includeSpamTrash := strings.EqualFold(r.URL.Query().Get("includeSpamTrash"), "true") ||
		strings.Contains(qLower, "in:trash") || strings.Contains(qLower, "label:trash") ||
		strings.Contains(qLower, "in:spam") || strings.Contains(qLower, "label:spam") ||
		strings.Contains(qLower, "in:anywhere")
	for _, lid := range reqLabelIDs {
		if strings.EqualFold(lid, "TRASH") || strings.EqualFold(lid, "SPAM") {
			includeSpamTrash = true
		}
	}

	filtered := make([]GmailMessage, 0, len(all))
	for _, m := range all {
		if !includeSpamTrash && (hasLabel(m.LabelIDs, "TRASH") || hasLabel(m.LabelIDs, "SPAM")) {
			continue
		}
		allLabelsMatch := true
		for _, lid := range reqLabelIDs {
			if !hasLabel(m.LabelIDs, lid) {
				allLabelsMatch = false
				break
			}
		}
		if !allLabelsMatch {
			continue
		}
		if !matchesGmailQuery(m, q, labelMap) {
			continue
		}
		filtered = append(filtered, m)
	}
	return filtered, nil
}

func (t *Twin) gmailListMessages(w http.ResponseWriter, r *http.Request) {
	filtered, err := t.filterGmailMessages(r.Context(), r)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	maxResults := saasutil.IntQuery(r, "maxResults", 100, 500)
	if len(filtered) > maxResults {
		filtered = filtered[:maxResults]
	}
	refs := make([]map[string]string, 0, len(filtered))
	for _, m := range filtered {
		refs = append(refs, map[string]string{
			"id":       m.ID,
			"threadId": m.ThreadID,
		})
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"messages":           refs,
		"resultSizeEstimate": len(refs),
	})
}

func (t *Twin) gmailCreateMessage(w http.ResponseWriter, r *http.Request, userID string, isSend bool) {
	var in gmailMessageInput
	if err := saasutil.DecodeJSON(r, &in); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}
	defaultLabels := []string{"INBOX", "UNREAD"}
	if isSend {
		defaultLabels = []string{"SENT", "INBOX"}
	}
	msg := buildGmailMessage(in, userID, defaultLabels)
	if isSend {
		if !hasLabel(msg.LabelIDs, "SENT") {
			msg.LabelIDs = append(msg.LabelIDs, "SENT")
		}
		if !hasLabel(msg.LabelIDs, "INBOX") {
			msg.LabelIDs = append(msg.LabelIDs, "INBOX")
		}
	}

	t.mu.Lock()
	err := t.repo.Put(r.Context(), kindGmailMessage, msg.ID, msg)
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, formatGmailMessage(msg, "full"))
}

func formatGmailMessage(msg GmailMessage, format string) GmailMessage {
	switch strings.ToLower(format) {
	case "minimal":
		return GmailMessage{
			ID:           msg.ID,
			ThreadID:     msg.ThreadID,
			LabelIDs:     msg.LabelIDs,
			Snippet:      msg.Snippet,
			HistoryID:    msg.HistoryID,
			InternalDate: msg.InternalDate,
			SizeEstimate: msg.SizeEstimate,
		}
	case "raw":
		return GmailMessage{
			ID:           msg.ID,
			ThreadID:     msg.ThreadID,
			LabelIDs:     msg.LabelIDs,
			Snippet:      msg.Snippet,
			HistoryID:    msg.HistoryID,
			InternalDate: msg.InternalDate,
			SizeEstimate: msg.SizeEstimate,
			Raw:          msg.Raw,
		}
	default:
		out := msg
		out.Raw = ""
		return out
	}
}

func (t *Twin) gmailGetMessage(w http.ResponseWriter, r *http.Request, msgID string) {
	var msg GmailMessage
	if err := t.repo.Get(r.Context(), kindGmailMessage, msgID, &msg); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Requested entity was not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	format := r.URL.Query().Get("format")
	saasutil.WriteJSON(w, http.StatusOK, formatGmailMessage(msg, format))
}

func (t *Twin) gmailDeleteMessage(w http.ResponseWriter, r *http.Request, msgID string) {
	t.mu.Lock()
	deleted, err := t.repo.Delete(r.Context(), kindGmailMessage, msgID)
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !deleted {
		writeGoogleError(w, http.StatusNotFound, "Requested entity was not found.", "NOT_FOUND")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) gmailModifyMessage(w http.ResponseWriter, r *http.Request, msgID string) {
	var req struct {
		AddLabelIDs    []string `json:"addLabelIds"`
		RemoveLabelIDs []string `json:"removeLabelIds"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	var msg GmailMessage
	if err := t.repo.Get(r.Context(), kindGmailMessage, msgID, &msg); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Requested entity was not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}

	removeSet := make(map[string]bool, len(req.RemoveLabelIDs))
	for _, id := range req.RemoveLabelIDs {
		removeSet[id] = true
	}
	updated := make([]string, 0, len(msg.LabelIDs)+len(req.AddLabelIDs))
	for _, id := range msg.LabelIDs {
		if !removeSet[id] {
			updated = append(updated, id)
		}
	}
	updated = append(updated, req.AddLabelIDs...)
	msg.LabelIDs = uniqueStrings(updated)

	if err := t.repo.Put(r.Context(), kindGmailMessage, msg.ID, msg); err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, formatGmailMessage(msg, "full"))
}

func (t *Twin) gmailTrashMessage(w http.ResponseWriter, r *http.Request, msgID string, trash bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var msg GmailMessage
	if err := t.repo.Get(r.Context(), kindGmailMessage, msgID, &msg); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Requested entity was not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if trash {
		next := make([]string, 0, len(msg.LabelIDs)+1)
		for _, id := range msg.LabelIDs {
			if id != "INBOX" {
				next = append(next, id)
			}
		}
		next = append(next, "TRASH")
		msg.LabelIDs = uniqueStrings(next)
	} else {
		next := make([]string, 0, len(msg.LabelIDs)+1)
		for _, id := range msg.LabelIDs {
			if id != "TRASH" {
				next = append(next, id)
			}
		}
		next = append(next, "INBOX")
		msg.LabelIDs = uniqueStrings(next)
	}
	if err := t.repo.Put(r.Context(), kindGmailMessage, msg.ID, msg); err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, formatGmailMessage(msg, "full"))
}

func (t *Twin) gmailListThreads(w http.ResponseWriter, r *http.Request) {
	filtered, err := t.filterGmailMessages(r.Context(), r)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	seen := make(map[string]bool)
	threads := make([]map[string]string, 0)
	for _, m := range filtered {
		if seen[m.ThreadID] {
			continue
		}
		seen[m.ThreadID] = true
		threads = append(threads, map[string]string{
			"id":        m.ThreadID,
			"snippet":   m.Snippet,
			"historyId": m.HistoryID,
		})
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"threads":            threads,
		"resultSizeEstimate": len(threads),
	})
}

func (t *Twin) gmailGetThread(w http.ResponseWriter, r *http.Request, threadID string) {
	all, err := t.loadGmailMessages(r.Context())
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	var msgs []GmailMessage
	for _, m := range all {
		if m.ThreadID == threadID {
			msgs = append(msgs, formatGmailMessage(m, "full"))
		}
	}
	if len(msgs) == 0 {
		writeGoogleError(w, http.StatusNotFound, "Requested thread was not found.", "NOT_FOUND")
		return
	}
	sort.Slice(msgs, func(i, j int) bool { return msgs[i].InternalDate < msgs[j].InternalDate })
	last := msgs[len(msgs)-1]
	saasutil.WriteJSON(w, http.StatusOK, GmailThread{
		ID:        threadID,
		Snippet:   last.Snippet,
		HistoryID: last.HistoryID,
		Messages:  msgs,
	})
}

func (t *Twin) gmailDeleteThread(w http.ResponseWriter, r *http.Request, threadID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	all, err := t.loadGmailMessages(r.Context())
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	found := false
	for _, m := range all {
		if m.ThreadID == threadID {
			found = true
			_, _ = t.repo.Delete(r.Context(), kindGmailMessage, m.ID)
		}
	}
	if !found {
		writeGoogleError(w, http.StatusNotFound, "Requested thread was not found.", "NOT_FOUND")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) gmailListDrafts(w http.ResponseWriter, r *http.Request) {
	recs, err := t.repo.List(r.Context(), kindGmailDraft)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	drafts := make([]map[string]any, 0, len(recs))
	for _, rec := range recs {
		var d GmailDraft
		if err := json.Unmarshal(rec.Payload, &d); err == nil {
			drafts = append(drafts, map[string]any{
				"id": d.ID,
				"message": map[string]string{
					"id":       d.Message.ID,
					"threadId": d.Message.ThreadID,
				},
			})
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"drafts":             drafts,
		"resultSizeEstimate": len(drafts),
	})
}

func (t *Twin) gmailCreateDraft(w http.ResponseWriter, r *http.Request, userID string) {
	var body struct {
		ID      string             `json:"id"`
		Message *gmailMessageInput `json:"message"`
		Raw     string             `json:"raw"`
		From    string             `json:"from"`
		To      string             `json:"to"`
		Subject string             `json:"subject"`
		Body    string             `json:"body"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}
	var msgIn gmailMessageInput
	if body.Message != nil {
		msgIn = *body.Message
	} else {
		msgIn = gmailMessageInput{
			Raw:     body.Raw,
			From:    body.From,
			To:      body.To,
			Subject: body.Subject,
			Body:    body.Body,
		}
	}
	draftID := strings.TrimSpace(body.ID)
	if draftID == "" {
		draftID = saasutil.RandomID("drf_", 8)
	}
	msg := buildGmailMessage(msgIn, userID, []string{"DRAFT"})
	draft := GmailDraft{
		ID:      draftID,
		Message: msg,
	}

	t.mu.Lock()
	err := t.repo.Put(r.Context(), kindGmailDraft, draft.ID, draft)
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	draft.Message = formatGmailMessage(draft.Message, "full")
	saasutil.WriteJSON(w, http.StatusOK, draft)
}

func (t *Twin) gmailGetDraft(w http.ResponseWriter, r *http.Request, draftID string) {
	var draft GmailDraft
	if err := t.repo.Get(r.Context(), kindGmailDraft, draftID, &draft); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Requested draft was not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	draft.Message = formatGmailMessage(draft.Message, "full")
	saasutil.WriteJSON(w, http.StatusOK, draft)
}

func (t *Twin) gmailDeleteDraft(w http.ResponseWriter, r *http.Request, draftID string) {
	t.mu.Lock()
	deleted, err := t.repo.Delete(r.Context(), kindGmailDraft, draftID)
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !deleted {
		writeGoogleError(w, http.StatusNotFound, "Requested draft was not found.", "NOT_FOUND")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) gmailSendDraft(w http.ResponseWriter, r *http.Request, userID string) {
	var body struct {
		ID      string             `json:"id"`
		Message *gmailMessageInput `json:"message"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var msg GmailMessage
	if body.ID != "" {
		var draft GmailDraft
		if err := t.repo.Get(r.Context(), kindGmailDraft, body.ID, &draft); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeGoogleError(w, http.StatusNotFound, "Requested draft was not found.", "NOT_FOUND")
				return
			}
			writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
			return
		}
		msg = draft.Message
		_, _ = t.repo.Delete(r.Context(), kindGmailDraft, body.ID)
	}
	if body.Message != nil {
		msg = buildGmailMessage(*body.Message, userID, []string{"SENT", "INBOX"})
	}
	if msg.ID == "" {
		writeGoogleError(w, http.StatusBadRequest, "Draft id or message is required.", "INVALID_ARGUMENT")
		return
	}
	// Replace DRAFT label with SENT and INBOX.
	nextLabels := make([]string, 0, len(msg.LabelIDs)+2)
	for _, l := range msg.LabelIDs {
		if l != "DRAFT" {
			nextLabels = append(nextLabels, l)
		}
	}
	nextLabels = append(nextLabels, "SENT", "INBOX")
	msg.LabelIDs = uniqueStrings(nextLabels)

	if err := t.repo.Put(r.Context(), kindGmailMessage, msg.ID, msg); err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, formatGmailMessage(msg, "full"))
}

func (t *Twin) computeLabelCounts(ctx context.Context, labels []GmailLabel) []GmailLabel {
	msgs, _ := t.loadGmailMessages(ctx)
	for i := range labels {
		lid := labels[i].ID
		threads := make(map[string]bool)
		unreadThreads := make(map[string]bool)
		total := 0
		unread := 0
		for _, m := range msgs {
			if hasLabel(m.LabelIDs, lid) {
				total++
				threads[m.ThreadID] = true
				if hasLabel(m.LabelIDs, "UNREAD") {
					unread++
					unreadThreads[m.ThreadID] = true
				}
			}
		}
		labels[i].MessagesTotal = total
		labels[i].MessagesUnread = unread
		labels[i].ThreadsTotal = len(threads)
		labels[i].ThreadsUnread = len(unreadThreads)
	}
	return labels
}

func (t *Twin) gmailListLabels(w http.ResponseWriter, r *http.Request) {
	labels, err := t.loadGmailLabels(r.Context())
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	labels = t.computeLabelCounts(r.Context(), labels)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"labels": labels})
}

func (t *Twin) gmailCreateLabel(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID                    string `json:"id"`
		Name                  string `json:"name"`
		MessageListVisibility string `json:"messageListVisibility"`
		LabelListVisibility   string `json:"labelListVisibility"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeGoogleError(w, http.StatusBadRequest, "Label name is required.", "INVALID_ARGUMENT")
		return
	}
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = saasutil.RandomID("Label_", 6)
	}
	lbl := GmailLabel{
		ID:                    id,
		Name:                  name,
		Type:                  "user",
		MessageListVisibility: req.MessageListVisibility,
		LabelListVisibility:   req.LabelListVisibility,
	}
	if lbl.MessageListVisibility == "" {
		lbl.MessageListVisibility = "show"
	}
	if lbl.LabelListVisibility == "" {
		lbl.LabelListVisibility = "labelShow"
	}

	t.mu.Lock()
	err := t.repo.Put(r.Context(), kindGmailLabel, lbl.ID, lbl)
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, lbl)
}

func (t *Twin) gmailGetLabel(w http.ResponseWriter, r *http.Request, labelID string) {
	labels, err := t.loadGmailLabels(r.Context())
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	labels = t.computeLabelCounts(r.Context(), labels)
	for _, l := range labels {
		if l.ID == labelID {
			saasutil.WriteJSON(w, http.StatusOK, l)
			return
		}
	}
	writeGoogleError(w, http.StatusNotFound, "Requested label was not found.", "NOT_FOUND")
}

func (t *Twin) gmailDeleteLabel(w http.ResponseWriter, r *http.Request, labelID string) {
	if isSystemGmailLabel(labelID) {
		writeGoogleError(w, http.StatusBadRequest, "Cannot delete system label.", "INVALID_ARGUMENT")
		return
	}
	t.mu.Lock()
	deleted, err := t.repo.Delete(r.Context(), kindGmailLabel, labelID)
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !deleted {
		writeGoogleError(w, http.StatusNotFound, "Requested label was not found.", "NOT_FOUND")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) seedGmail(ctx context.Context, data map[string]any) error {
	// Support nested "gmail": { ... } block as well as top-level keys.
	sources := []map[string]any{data}
	if nested, ok := data["gmail"].(map[string]any); ok {
		sources = append(sources, nested)
	}
	for _, src := range sources {
		labels, err := decodeSeedList[GmailLabel](src, "gmail_labels", "labels")
		if err != nil {
			return fmt.Errorf("decode labels: %w", err)
		}
		for _, l := range labels {
			if l.Name == "" {
				continue
			}
			if l.ID == "" {
				l.ID = saasutil.RandomID("Label_", 6)
			}
			if l.Type == "" {
				l.Type = "user"
			}
			if err := t.repo.Put(ctx, kindGmailLabel, l.ID, l); err != nil {
				return err
			}
		}

		msgs, err := decodeSeedList[gmailMessageInput](src, "gmail_messages", "messages")
		if err != nil {
			return fmt.Errorf("decode messages: %w", err)
		}
		for _, in := range msgs {
			msg := buildGmailMessage(in, "admin@simverse.local", []string{"INBOX", "UNREAD"})
			if err := t.repo.Put(ctx, kindGmailMessage, msg.ID, msg); err != nil {
				return err
			}
		}

		drafts, err := decodeSeedList[struct {
			ID      string            `json:"id"`
			Message gmailMessageInput `json:"message"`
		}](src, "gmail_drafts", "drafts")
		if err != nil {
			return fmt.Errorf("decode drafts: %w", err)
		}
		for _, d := range drafts {
			id := d.ID
			if id == "" {
				id = saasutil.RandomID("drf_", 8)
			}
			msg := buildGmailMessage(d.Message, "admin@simverse.local", []string{"DRAFT"})
			if err := t.repo.Put(ctx, kindGmailDraft, id, GmailDraft{ID: id, Message: msg}); err != nil {
				return err
			}
		}
	}
	return nil
}

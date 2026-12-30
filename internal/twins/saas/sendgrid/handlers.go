package sendgrid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// --- 1. Mail Send (POST /v3/mail/send) ---

func (t *Twin) handleMailSend(w http.ResponseWriter, r *http.Request) {
	var req MailSendRequest
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "Bad Request: invalid JSON payload", "")
		return
	}

	validationErrs := validateMailSendRequest(&req)
	if len(validationErrs) > 0 {
		writeErrors(w, http.StatusBadRequest, validationErrs)
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()

	// Optionally hydrate subject/content from an active template version if template_id exists.
	var activeVersion *TemplateVersion
	if strings.TrimSpace(req.TemplateID) != "" {
		var tpl Template
		if err := t.repo.Get(ctx, kindTemplate, strings.TrimSpace(req.TemplateID), &tpl); err == nil {
			for i := range tpl.Versions {
				if tpl.Versions[i].Active == 1 {
					v := tpl.Versions[i]
					activeVersion = &v
					break
				}
			}
			if activeVersion == nil && len(tpl.Versions) > 0 {
				v := tpl.Versions[len(tpl.Versions)-1]
				activeVersion = &v
			}
		}
	}

	xMessageID := saasutil.RandomID("", 11)
	sandbox := req.MailSettings != nil && req.MailSettings.SandboxMode != nil && req.MailSettings.SandboxMode.Enable

	// Flatten all recipients across personalizations to determine msg_id allocation.
	type recipientTarget struct {
		persIdx int
		kind    string // to, cc, bcc
		addr    EmailAddress
	}
	var targets []recipientTarget
	for i, p := range req.Personalizations {
		for _, addr := range p.To {
			targets = append(targets, recipientTarget{persIdx: i, kind: "to", addr: addr})
		}
		for _, addr := range p.CC {
			targets = append(targets, recipientTarget{persIdx: i, kind: "cc", addr: addr})
		}
		for _, addr := range p.BCC {
			targets = append(targets, recipientTarget{persIdx: i, kind: "bcc", addr: addr})
		}
	}

	settings := t.loadWebhookSettings(ctx)
	nowTime := time.Now().UTC()
	nowRFC3339 := nowTime.Format(time.RFC3339)
	nowUnix := nowTime.Unix()

	webhookEvents := make([]WebhookEvent, 0, len(targets)*2)

	for idx, target := range targets {
		p := req.Personalizations[target.persIdx]
		msgID := xMessageID
		if len(targets) > 1 {
			msgID = fmt.Sprintf("%s.%d", xMessageID, idx)
		}

		// Resolve subject: personalization subject -> top-level subject -> template active version subject.
		subject := strings.TrimSpace(p.Subject)
		if subject == "" {
			subject = strings.TrimSpace(req.Subject)
		}
		if subject == "" && activeVersion != nil {
			subject = activeVersion.Subject
		}
		subject = applyTemplateSubstitutions(subject, p.Substitutions, p.DynamicTemplateData)

		// Resolve content: request content -> template active version content.
		content := make([]MailContent, 0, len(req.Content))
		if len(req.Content) > 0 {
			for _, c := range req.Content {
				content = append(content, MailContent{
					Type:  c.Type,
					Value: applyTemplateSubstitutions(c.Value, p.Substitutions, p.DynamicTemplateData),
				})
			}
		} else if activeVersion != nil {
			if activeVersion.PlainContent != "" {
				content = append(content, MailContent{
					Type:  "text/plain",
					Value: applyTemplateSubstitutions(activeVersion.PlainContent, p.Substitutions, p.DynamicTemplateData),
				})
			}
			if activeVersion.HTMLContent != "" {
				content = append(content, MailContent{
					Type:  "text/html",
					Value: applyTemplateSubstitutions(activeVersion.HTMLContent, p.Substitutions, p.DynamicTemplateData),
				})
			}
		}

		mergedArgs := mergeStringMaps(req.CustomArgs, p.CustomArgs)
		mergedHeaders := mergeStringMaps(req.Headers, p.Headers)

		normTo := normalizeEmail(target.addr.Email)
		status := "delivered"
		reason := ""
		var msgEvents []MessageEvent

		if sandbox {
			status = "sandbox"
		} else {
			suppressed, supReason := t.checkSuppression(ctx, normTo)
			if suppressed {
				status = "dropped"
				reason = supReason
				msgEvents = []MessageEvent{
					{EventName: "dropped", Processed: nowRFC3339, Reason: supReason},
				}
				if settings.Enabled && settings.URL != "" && settings.Dropped {
					webhookEvents = append(webhookEvents, WebhookEvent{
						Email:       normTo,
						Timestamp:   nowUnix,
						SMTPID:      fmt.Sprintf("<%s@sendgrid.%s>", msgID, t.tld),
						Event:       "dropped",
						Category:    req.Categories,
						SGEventID:   saasutil.RandomID("evt_", 10),
						SGMessageID: msgID,
						Reason:      supReason,
						Status:      "5.0.0",
					})
				}
			} else {
				msgEvents = []MessageEvent{
					{EventName: "processed", Processed: nowRFC3339},
					{EventName: "delivered", Processed: nowRFC3339, Response: "250 OK"},
				}
				if settings.Enabled && settings.URL != "" {
					if settings.Processed {
						webhookEvents = append(webhookEvents, WebhookEvent{
							Email:       normTo,
							Timestamp:   nowUnix,
							SMTPID:      fmt.Sprintf("<%s@sendgrid.%s>", msgID, t.tld),
							Event:       "processed",
							Category:    req.Categories,
							SGEventID:   saasutil.RandomID("evt_", 10),
							SGMessageID: msgID,
						})
					}
					if settings.Delivered {
						webhookEvents = append(webhookEvents, WebhookEvent{
							Email:       normTo,
							Timestamp:   nowUnix,
							SMTPID:      fmt.Sprintf("<%s@sendgrid.%s>", msgID, t.tld),
							Event:       "delivered",
							Category:    req.Categories,
							SGEventID:   saasutil.RandomID("evt_", 10),
							SGMessageID: msgID,
							Response:    "250 OK",
						})
					}
				}
			}
		}

		replyTo := ""
		if req.ReplyTo != nil {
			replyTo = strings.TrimSpace(req.ReplyTo.Email)
		}

		msg := OutboxMessage{
			MsgID:               msgID,
			XMessageID:          xMessageID,
			FromEmail:           normalizeEmail(req.From.Email),
			FromName:            req.From.Name,
			ReplyTo:             replyTo,
			ToEmail:             normTo,
			ToName:              target.addr.Name,
			RecipientType:       target.kind,
			Subject:             subject,
			Status:              status,
			Reason:              reason,
			OpensCount:          0,
			ClicksCount:         0,
			LastEventTime:       nowRFC3339,
			TemplateID:          strings.TrimSpace(req.TemplateID),
			Content:             content,
			Categories:          req.Categories,
			CustomArgs:          mergedArgs,
			Headers:             mergedHeaders,
			DynamicTemplateData: p.DynamicTemplateData,
			Events:              msgEvents,
		}

		if err := t.repo.Put(ctx, kindMessage, msg.MsgID, msg); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to persist message", "")
			return
		}
	}

	if len(webhookEvents) > 0 && settings.Enabled && settings.URL != "" {
		t.dispatchEventWebhookBatch(settings, webhookEvents)
	}

	w.Header().Set("X-Message-Id", xMessageID)
	w.WriteHeader(http.StatusAccepted)
}

func validateMailSendRequest(req *MailSendRequest) []ErrorItem {
	var errs []ErrorItem
	hasTemplate := strings.TrimSpace(req.TemplateID) != ""

	if len(req.Personalizations) == 0 {
		errs = append(errs, ErrorItem{
			Message: "The personalizations field is required and must have at least one personalization.",
			Field:   strPtr("personalizations"),
			Help:    nil,
		})
	} else {
		for i, p := range req.Personalizations {
			if len(p.To) == 0 {
				errs = append(errs, ErrorItem{
					Message: "The to array is required for all personalization objects, and must have at least one email object with a valid email address.",
					Field:   strPtr(fmt.Sprintf("personalizations.%d.to", i)),
					Help:    nil,
				})
			} else {
				for j, to := range p.To {
					if !isValidEmail(to.Email) {
						errs = append(errs, ErrorItem{
							Message: "Does not contain a valid address.",
							Field:   strPtr(fmt.Sprintf("personalizations.%d.to.%d.email", i, j)),
							Help:    nil,
						})
					}
				}
			}
			for j, cc := range p.CC {
				if !isValidEmail(cc.Email) {
					errs = append(errs, ErrorItem{
						Message: "Does not contain a valid address.",
						Field:   strPtr(fmt.Sprintf("personalizations.%d.cc.%d.email", i, j)),
						Help:    nil,
					})
				}
			}
			for j, bcc := range p.BCC {
				if !isValidEmail(bcc.Email) {
					errs = append(errs, ErrorItem{
						Message: "Does not contain a valid address.",
						Field:   strPtr(fmt.Sprintf("personalizations.%d.bcc.%d.email", i, j)),
						Help:    nil,
					})
				}
			}
			if !hasTemplate && strings.TrimSpace(req.Subject) == "" && strings.TrimSpace(p.Subject) == "" {
				errs = append(errs, ErrorItem{
					Message: "The subject is required. You can get around this requirement if you use a template with a subject defined or if every personalization has a subject defined.",
					Field:   strPtr("subject"),
					Help:    nil,
				})
			}
		}
	}

	if !isValidEmail(req.From.Email) {
		errs = append(errs, ErrorItem{
			Message: "The from object must be provided for every email send. It is an object that requires the email parameter, but may also contain a name parameter.",
			Field:   strPtr("from.email"),
			Help:    nil,
		})
	}

	if !hasTemplate {
		if len(req.Content) == 0 {
			errs = append(errs, ErrorItem{
				Message: "Unless a valid template_id is provided, the content parameter is required. There must be at least one defined content block.",
				Field:   strPtr("content"),
				Help:    nil,
			})
		} else {
			for i, c := range req.Content {
				if strings.TrimSpace(c.Type) == "" {
					errs = append(errs, ErrorItem{
						Message: "The content type is required.",
						Field:   strPtr(fmt.Sprintf("content.%d.type", i)),
						Help:    nil,
					})
				}
				if c.Value == "" {
					errs = append(errs, ErrorItem{
						Message: "The content value must be a string at least one character in length.",
						Field:   strPtr(fmt.Sprintf("content.%d.value", i)),
						Help:    nil,
					})
				}
			}
		}
	}

	return errs
}

func (t *Twin) checkSuppression(ctx context.Context, email string) (bool, string) {
	var bounce SuppressionRecord
	if err := t.repo.Get(ctx, kindBounce, email, &bounce); err == nil {
		reason := bounce.Reason
		if reason == "" {
			reason = "Bounced Address"
		}
		return true, "Bounced Address: " + reason
	}
	var block SuppressionRecord
	if err := t.repo.Get(ctx, kindBlock, email, &block); err == nil {
		reason := block.Reason
		if reason == "" {
			reason = "Blocked Address"
		}
		return true, "Blocked Address: " + reason
	}
	return false, ""
}

func (t *Twin) dispatchEventWebhookBatch(settings EventWebhookSettings, events []WebhookEvent) {
	payload, err := json.Marshal(events)
	if err != nil {
		return
	}
	headers := map[string]string{
		"User-Agent": "SendGrid Event API",
	}
	if settings.Signed {
		ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
		secret := settings.SigningSecret
		if secret == "" {
			secret = DefaultWebhookSigningSecret
		}
		signedInput := append([]byte(ts), payload...)
		sig := saasutil.HMACSHA256Base64(secret, signedInput)
		headers[WebhookTimestampHeader] = ts
		headers[WebhookSignatureHeader] = sig
	}
	eventName := events[0].Event
	if len(events) > 1 {
		eventName = "batch"
	}
	t.webhooks.DispatchAsync(settings.ID, eventName, settings.URL, payload, headers)
}

func applyTemplateSubstitutions(text string, subs map[string]string, dyn map[string]any) string {
	out := text
	for k, v := range subs {
		out = strings.ReplaceAll(out, k, v)
	}
	for k, v := range dyn {
		val := fmt.Sprint(v)
		out = strings.ReplaceAll(out, "{{"+k+"}}", val)
		out = strings.ReplaceAll(out, "{{ "+k+" }}", val)
	}
	return out
}

func mergeStringMaps(base, override map[string]string) map[string]string {
	if len(base) == 0 && len(override) == 0 {
		return nil
	}
	out := make(map[string]string, len(base)+len(override))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range override {
		out[k] = v
	}
	return out
}

// --- 2. Messages / Outbox (GET /v3/messages, GET /v3/messages/{msg_id}) ---

func (t *Twin) handleListMessages(w http.ResponseWriter, r *http.Request) {
	recs, err := t.repo.List(r.Context(), kindMessage)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list messages", "")
		return
	}

	q := r.URL.Query()
	queryExpr := strings.TrimSpace(q.Get("query"))
	toFilter := strings.ToLower(strings.TrimSpace(q.Get("to_email")))
	fromFilter := strings.ToLower(strings.TrimSpace(q.Get("from_email")))
	subjectFilter := strings.ToLower(strings.TrimSpace(q.Get("subject")))
	statusFilter := strings.ToLower(strings.TrimSpace(q.Get("status")))
	limit := saasutil.IntQuery(r, "limit", 50, 1000)

	messages := make([]OutboxMessage, 0, len(recs))
	for _, rec := range recs {
		var msg OutboxMessage
		if err := json.Unmarshal(rec.Payload, &msg); err != nil {
			continue
		}
		if toFilter != "" && !strings.Contains(strings.ToLower(msg.ToEmail), toFilter) {
			continue
		}
		if fromFilter != "" && !strings.Contains(strings.ToLower(msg.FromEmail), fromFilter) {
			continue
		}
		if subjectFilter != "" && !strings.Contains(strings.ToLower(msg.Subject), subjectFilter) {
			continue
		}
		if statusFilter != "" && !strings.EqualFold(msg.Status, statusFilter) {
			continue
		}
		if queryExpr != "" && !matchesMessageQuery(msg, queryExpr) {
			continue
		}
		messages = append(messages, msg)
	}

	// Sort newest first.
	sort.Slice(messages, func(i, j int) bool {
		if messages[i].LastEventTime != messages[j].LastEventTime {
			return messages[i].LastEventTime > messages[j].LastEventTime
		}
		return messages[i].MsgID > messages[j].MsgID
	})

	if limit > 0 && len(messages) > limit {
		messages = messages[:limit]
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"messages": messages,
	})
}

func (t *Twin) handleGetMessage(w http.ResponseWriter, r *http.Request, msgID string) {
	var msg OutboxMessage
	err := t.repo.Get(r.Context(), kindMessage, msgID, &msg)
	if err == nil {
		saasutil.WriteJSON(w, http.StatusOK, msg)
		return
	}
	if !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "failed to load message", "")
		return
	}

	// Fallback: match by x_message_id (helpful when multi-recipient send returned X-Message-Id).
	recs, err := t.repo.List(r.Context(), kindMessage)
	if err == nil {
		for _, rec := range recs {
			var candidate OutboxMessage
			if json.Unmarshal(rec.Payload, &candidate) == nil && candidate.XMessageID == msgID {
				saasutil.WriteJSON(w, http.StatusOK, candidate)
				return
			}
		}
	}

	writeNotFound(w, "message not found")
}

// matchesMessageQuery evaluates SendGrid Email Activity query syntax such as:
//
//	to_email="alice@example.com" AND status="delivered"
//	subject LIKE "%Invoice%"
//
// as well as plain free-text search fallback.
func matchesMessageQuery(msg OutboxMessage, query string) bool {
	clauses := splitAND(query)
	for _, clause := range clauses {
		clause = strings.TrimSpace(clause)
		if clause == "" {
			continue
		}
		if !matchSingleClause(msg, clause) {
			return false
		}
	}
	return true
}

func splitAND(expr string) []string {
	var parts []string
	var cur strings.Builder
	inQuote := byte(0)
	upper := strings.ToUpper(expr)
	for i := 0; i < len(expr); i++ {
		ch := expr[i]
		if inQuote != 0 {
			if ch == inQuote {
				inQuote = 0
			}
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = ch
			cur.WriteByte(ch)
			continue
		}
		if strings.HasPrefix(upper[i:], " AND ") {
			parts = append(parts, cur.String())
			cur.Reset()
			i += 4
			continue
		}
		cur.WriteByte(ch)
	}
	parts = append(parts, cur.String())
	return parts
}

func matchSingleClause(msg OutboxMessage, clause string) bool {
	upper := strings.ToUpper(clause)
	var field, op, rawVal string

	switch {
	case strings.Contains(clause, "!="):
		idx := strings.Index(clause, "!=")
		field = strings.TrimSpace(clause[:idx])
		op = "!="
		rawVal = strings.TrimSpace(clause[idx+2:])
	case strings.Contains(clause, "="):
		idx := strings.Index(clause, "=")
		field = strings.TrimSpace(clause[:idx])
		op = "="
		rawVal = strings.TrimSpace(clause[idx+1:])
	case strings.Contains(upper, " LIKE "):
		idx := strings.Index(upper, " LIKE ")
		field = strings.TrimSpace(clause[:idx])
		op = "LIKE"
		rawVal = strings.TrimSpace(clause[idx+6:])
	default:
		needle := strings.ToLower(strings.Trim(clause, `"'`))
		return strings.Contains(strings.ToLower(msg.ToEmail), needle) ||
			strings.Contains(strings.ToLower(msg.FromEmail), needle) ||
			strings.Contains(strings.ToLower(msg.Subject), needle) ||
			strings.Contains(strings.ToLower(msg.Status), needle) ||
			strings.Contains(strings.ToLower(msg.MsgID), needle)
	}

	val := strings.ToLower(strings.Trim(rawVal, `"'`))
	var fieldVal string
	switch strings.ToLower(field) {
	case "to_email":
		fieldVal = strings.ToLower(msg.ToEmail)
	case "from_email":
		fieldVal = strings.ToLower(msg.FromEmail)
	case "subject":
		fieldVal = strings.ToLower(msg.Subject)
	case "status":
		fieldVal = strings.ToLower(msg.Status)
	case "msg_id":
		fieldVal = strings.ToLower(msg.MsgID)
	case "template_id":
		fieldVal = strings.ToLower(msg.TemplateID)
	default:
		return false
	}

	switch op {
	case "=":
		return fieldVal == val
	case "!=":
		return fieldVal != val
	case "LIKE":
		pattern := strings.Trim(val, "%")
		return strings.Contains(fieldVal, pattern)
	default:
		return false
	}
}

// --- 3. Dynamic Templates (/v3/templates) ---

func (t *Twin) handleListTemplates(w http.ResponseWriter, r *http.Request) {
	recs, err := t.repo.List(r.Context(), kindTemplate)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list templates", "")
		return
	}

	gensRaw := strings.TrimSpace(r.URL.Query().Get("generations"))
	allowedGens := map[string]bool{}
	if gensRaw != "" {
		for _, g := range strings.Split(gensRaw, ",") {
			g = strings.ToLower(strings.TrimSpace(g))
			if g != "" {
				allowedGens[g] = true
			}
		}
	}
	pageSize := saasutil.IntQuery(r, "page_size", 200, 200)

	result := make([]Template, 0, len(recs))
	for _, rec := range recs {
		var tpl Template
		if err := json.Unmarshal(rec.Payload, &tpl); err != nil {
			continue
		}
		if len(allowedGens) > 0 && !allowedGens[strings.ToLower(tpl.Generation)] {
			continue
		}
		if tpl.Versions == nil {
			tpl.Versions = []TemplateVersion{}
		}
		result = append(result, tpl)
	}

	total := len(result)
	if pageSize > 0 && len(result) > pageSize {
		result = result[:pageSize]
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"result": result,
		"_metadata": map[string]any{
			"self":  r.URL.RequestURI(),
			"count": total,
		},
	})
}

func (t *Twin) handleCreateTemplate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name       string `json:"name"`
		Generation string `json:"generation"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload", "")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required", "name")
		return
	}
	gen := strings.ToLower(strings.TrimSpace(body.Generation))
	if gen == "" {
		gen = "dynamic"
	}
	if gen != "dynamic" && gen != "legacy" {
		writeError(w, http.StatusBadRequest, "generation must be 'dynamic' or 'legacy'", "generation")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	tplID := store.NewUUIDv7()
	if gen == "dynamic" {
		tplID = "d-" + saasutil.RandomID("", 16)
	}

	tpl := Template{
		ID:         tplID,
		Name:       body.Name,
		Generation: gen,
		UpdatedAt:  sendgridTimestamp(time.Now().UTC()),
		Versions:   []TemplateVersion{},
	}

	if err := t.repo.Put(r.Context(), kindTemplate, tpl.ID, tpl); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save template", "")
		return
	}

	saasutil.WriteJSON(w, http.StatusCreated, tpl)
}

func (t *Twin) handleGetTemplate(w http.ResponseWriter, r *http.Request, tplID string) {
	var tpl Template
	err := t.repo.Get(r.Context(), kindTemplate, tplID, &tpl)
	if errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "template not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to get template", "")
		return
	}
	if tpl.Versions == nil {
		tpl.Versions = []TemplateVersion{}
	}
	saasutil.WriteJSON(w, http.StatusOK, tpl)
}

func (t *Twin) handleUpdateTemplate(w http.ResponseWriter, r *http.Request, tplID string) {
	var body struct {
		Name string `json:"name"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload", "")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required", "name")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var tpl Template
	err := t.repo.Get(r.Context(), kindTemplate, tplID, &tpl)
	if errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "template not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load template", "")
		return
	}

	tpl.Name = body.Name
	tpl.UpdatedAt = sendgridTimestamp(time.Now().UTC())
	if tpl.Versions == nil {
		tpl.Versions = []TemplateVersion{}
	}

	if err := t.repo.Put(r.Context(), kindTemplate, tpl.ID, tpl); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update template", "")
		return
	}

	saasutil.WriteJSON(w, http.StatusOK, tpl)
}

func (t *Twin) handleDeleteTemplate(w http.ResponseWriter, r *http.Request, tplID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	deleted, err := t.repo.Delete(r.Context(), kindTemplate, tplID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete template", "")
		return
	}
	if !deleted {
		writeNotFound(w, "template not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleCreateTemplateVersion(w http.ResponseWriter, r *http.Request, tplID string) {
	var body struct {
		Name                 string `json:"name"`
		Subject              string `json:"subject"`
		HTMLContent          string `json:"html_content"`
		PlainContent         string `json:"plain_content"`
		Active               *int   `json:"active"`
		Editor               string `json:"editor"`
		GeneratePlainContent *bool  `json:"generate_plain_content"`
		TestData             string `json:"test_data"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload", "")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required", "name")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var tpl Template
	err := t.repo.Get(r.Context(), kindTemplate, tplID, &tpl)
	if errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "template not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load template", "")
		return
	}

	active := 1
	if body.Active != nil {
		if *body.Active != 0 && *body.Active != 1 {
			writeError(w, http.StatusBadRequest, "active must be 0 or 1", "active")
			return
		}
		active = *body.Active
	}

	genPlain := true
	if body.GeneratePlainContent != nil {
		genPlain = *body.GeneratePlainContent
	}
	editor := strings.TrimSpace(body.Editor)
	if editor == "" {
		editor = "code"
	}

	now := sendgridTimestamp(time.Now().UTC())
	ver := TemplateVersion{
		ID:                   store.NewUUIDv7(),
		TemplateID:           tpl.ID,
		Active:               active,
		Name:                 body.Name,
		HTMLContent:          body.HTMLContent,
		PlainContent:         body.PlainContent,
		GeneratePlainContent: genPlain,
		Subject:              body.Subject,
		UpdatedAt:            now,
		Editor:               editor,
		TestData:             body.TestData,
	}

	if active == 1 {
		for i := range tpl.Versions {
			tpl.Versions[i].Active = 0
		}
	}
	tpl.Versions = append(tpl.Versions, ver)
	tpl.UpdatedAt = now

	if err := t.repo.Put(r.Context(), kindTemplate, tpl.ID, tpl); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save template version", "")
		return
	}

	saasutil.WriteJSON(w, http.StatusCreated, ver)
}

func (t *Twin) handleGetTemplateVersion(w http.ResponseWriter, r *http.Request, tplID, verID string) {
	var tpl Template
	err := t.repo.Get(r.Context(), kindTemplate, tplID, &tpl)
	if errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "template not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load template", "")
		return
	}
	for _, v := range tpl.Versions {
		if v.ID == verID {
			saasutil.WriteJSON(w, http.StatusOK, v)
			return
		}
	}
	writeNotFound(w, "template version not found")
}

func (t *Twin) handleUpdateTemplateVersion(w http.ResponseWriter, r *http.Request, tplID, verID string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload", "")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var tpl Template
	err := t.repo.Get(r.Context(), kindTemplate, tplID, &tpl)
	if errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "template not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load template", "")
		return
	}

	idx := -1
	for i := range tpl.Versions {
		if tpl.Versions[i].ID == verID {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeNotFound(w, "template version not found")
		return
	}

	if v, ok := body["name"].(string); ok && strings.TrimSpace(v) != "" {
		tpl.Versions[idx].Name = strings.TrimSpace(v)
	}
	if v, ok := body["subject"].(string); ok {
		tpl.Versions[idx].Subject = v
	}
	if v, ok := body["html_content"].(string); ok {
		tpl.Versions[idx].HTMLContent = v
	}
	if v, ok := body["plain_content"].(string); ok {
		tpl.Versions[idx].PlainContent = v
	}
	if v, ok := body["test_data"].(string); ok {
		tpl.Versions[idx].TestData = v
	}
	if v, ok := body["editor"].(string); ok && strings.TrimSpace(v) != "" {
		tpl.Versions[idx].Editor = strings.TrimSpace(v)
	}
	if v, ok := body["generate_plain_content"].(bool); ok {
		tpl.Versions[idx].GeneratePlainContent = v
	}
	if rawActive, ok := body["active"]; ok {
		if num, ok := rawActive.(float64); ok {
			act := int(num)
			if act == 1 {
				for i := range tpl.Versions {
					tpl.Versions[i].Active = 0
				}
			}
			tpl.Versions[idx].Active = act
		}
	}

	now := sendgridTimestamp(time.Now().UTC())
	tpl.Versions[idx].UpdatedAt = now
	tpl.UpdatedAt = now

	if err := t.repo.Put(r.Context(), kindTemplate, tpl.ID, tpl); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update template version", "")
		return
	}

	saasutil.WriteJSON(w, http.StatusOK, tpl.Versions[idx])
}

func (t *Twin) handleDeleteTemplateVersion(w http.ResponseWriter, r *http.Request, tplID, verID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var tpl Template
	err := t.repo.Get(r.Context(), kindTemplate, tplID, &tpl)
	if errors.Is(err, store.ErrNotFound) {
		writeNotFound(w, "template not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load template", "")
		return
	}

	idx := -1
	for i := range tpl.Versions {
		if tpl.Versions[i].ID == verID {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeNotFound(w, "template version not found")
		return
	}

	tpl.Versions = append(tpl.Versions[:idx], tpl.Versions[idx+1:]...)
	tpl.UpdatedAt = sendgridTimestamp(time.Now().UTC())
	if err := t.repo.Put(r.Context(), kindTemplate, tpl.ID, tpl); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete template version", "")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- 4. Suppression Lists (Bounces & Blocks) ---

func (t *Twin) handleListSuppressions(w http.ResponseWriter, r *http.Request, kind string) {
	recs, err := t.repo.List(r.Context(), kind)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list suppressions", "")
		return
	}

	q := r.URL.Query()
	emailFilter := normalizeEmail(q.Get("email"))
	startTime, _ := strconv.ParseInt(strings.TrimSpace(q.Get("start_time")), 10, 64)
	endTime, _ := strconv.ParseInt(strings.TrimSpace(q.Get("end_time")), 10, 64)
	limit := saasutil.IntQuery(r, "limit", 500, 1000)
	offset := saasutil.IntQuery(r, "offset", 0, 100000)

	items := make([]SuppressionRecord, 0, len(recs))
	for _, rec := range recs {
		var item SuppressionRecord
		if err := json.Unmarshal(rec.Payload, &item); err != nil {
			continue
		}
		if emailFilter != "" && !strings.Contains(strings.ToLower(item.Email), emailFilter) {
			continue
		}
		if startTime > 0 && item.Created < startTime {
			continue
		}
		if endTime > 0 && item.Created > endTime {
			continue
		}
		items = append(items, item)
	}

	page, _ := saasutil.PaginateSlice(items, offset, limit)
	saasutil.WriteJSON(w, http.StatusOK, page)
}

func (t *Twin) handleGetSuppression(w http.ResponseWriter, r *http.Request, kind, email string) {
	norm := normalizeEmail(email)
	var item SuppressionRecord
	err := t.repo.Get(r.Context(), kind, norm, &item)
	if errors.Is(err, store.ErrNotFound) {
		saasutil.WriteJSON(w, http.StatusOK, []SuppressionRecord{})
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load suppression record", "")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, []SuppressionRecord{item})
}

func (t *Twin) handleCreateSuppressions(w http.ResponseWriter, r *http.Request, kind string) {
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil || len(strings.TrimSpace(string(bodyBytes))) == 0 {
		writeError(w, http.StatusBadRequest, "invalid JSON payload", "")
		return
	}

	defaultReason := "550 5.1.1 Recipient address rejected"
	defaultStatus := "5.1.1"
	if kind == kindBlock {
		defaultReason = "554 5.7.1 Message blocked by receiving server"
		defaultStatus = "5.7.1"
	}

	nowUnix := time.Now().UTC().Unix()
	var toCreate []SuppressionRecord
	returnSingle := false

	trimmed := strings.TrimSpace(string(bodyBytes))
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal(bodyBytes, &toCreate); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON array payload", "")
			return
		}
	} else {
		var obj struct {
			Email   string   `json:"email"`
			Emails  []string `json:"emails"`
			Reason  string   `json:"reason"`
			Status  string   `json:"status"`
			Created int64    `json:"created"`
		}
		if err := json.Unmarshal(bodyBytes, &obj); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON payload", "")
			return
		}
		if len(obj.Emails) > 0 {
			for _, em := range obj.Emails {
				toCreate = append(toCreate, SuppressionRecord{
					Created: obj.Created,
					Email:   em,
					Reason:  obj.Reason,
					Status:  obj.Status,
				})
			}
		} else {
			returnSingle = true
			toCreate = append(toCreate, SuppressionRecord{
				Created: obj.Created,
				Email:   obj.Email,
				Reason:  obj.Reason,
				Status:  obj.Status,
			})
		}
	}

	if len(toCreate) == 0 {
		writeError(w, http.StatusBadRequest, "email is required", "email")
		return
	}

	for i := range toCreate {
		toCreate[i].Email = normalizeEmail(toCreate[i].Email)
		if !isValidEmail(toCreate[i].Email) {
			writeError(w, http.StatusBadRequest, "a valid email address is required", "email")
			return
		}
		if toCreate[i].Created == 0 {
			toCreate[i].Created = nowUnix
		}
		if strings.TrimSpace(toCreate[i].Reason) == "" {
			toCreate[i].Reason = defaultReason
		}
		if strings.TrimSpace(toCreate[i].Status) == "" {
			toCreate[i].Status = defaultStatus
		}
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	for _, item := range toCreate {
		if err := t.repo.Put(r.Context(), kind, item.Email, item); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to save suppression record", "")
			return
		}
	}

	if returnSingle {
		saasutil.WriteJSON(w, http.StatusCreated, toCreate[0])
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, toCreate)
}

func (t *Twin) handleDeleteSuppression(w http.ResponseWriter, r *http.Request, kind, email string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	norm := normalizeEmail(email)
	deleted, err := t.repo.Delete(r.Context(), kind, norm)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete suppression record", "")
		return
	}
	if !deleted {
		writeNotFound(w, "email not found on suppression list")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleBulkDeleteSuppressions(w http.ResponseWriter, r *http.Request, kind string) {
	var body struct {
		DeleteAll bool     `json:"delete_all"`
		Emails    []string `json:"emails"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload", "")
		return
	}
	if !body.DeleteAll && len(body.Emails) == 0 {
		writeError(w, http.StatusBadRequest, "either delete_all or emails must be provided", "emails")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if body.DeleteAll {
		recs, err := t.repo.List(ctx, kind)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to list suppressions", "")
			return
		}
		for _, rec := range recs {
			_, _ = t.repo.Delete(ctx, kind, rec.Key)
		}
	} else {
		for _, email := range body.Emails {
			_, _ = t.repo.Delete(ctx, kind, normalizeEmail(email))
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- 5. API Keys (/v3/api_keys) ---

func (t *Twin) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	creds, err := t.auth.ListEffective(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list api keys", "")
		return
	}

	limit := saasutil.IntQuery(r, "limit", 500, 1000)
	result := make([]APIKeySummary, 0, len(creds))
	for _, c := range creds {
		if c.Revoked || c.IsExpired() {
			continue
		}
		name := apiKeyDisplayName(c)
		result = append(result, APIKeySummary{
			APIKeyID: c.ID,
			Name:     name,
		})
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].APIKeyID < result[j].APIKeyID
	})
	if limit > 0 && len(result) > limit {
		result = result[:limit]
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"result": result,
	})
}

func (t *Twin) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload", "")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required", "name")
		return
	}

	scopes := body.Scopes
	if len(scopes) == 0 {
		scopes = append([]string(nil), defaultScopes...)
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	keyID := saasutil.RandomID("", 11)
	secret := saasutil.RandomID("", 22)
	fullKey := "SG." + keyID + "." + secret

	cred := saasutil.Credential{
		ID:     keyID,
		Kind:   saasutil.AuthKindAPIKey,
		Token:  fullKey,
		Owner:  "simverse-sendgrid",
		Scopes: scopes,
		Metadata: map[string]string{
			"name": body.Name,
		},
	}
	if err := t.auth.Put(r.Context(), cred); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create api key", "")
		return
	}

	saasutil.WriteJSON(w, http.StatusCreated, APIKeyCreated{
		APIKey:   fullKey,
		APIKeyID: keyID,
		Name:     body.Name,
		Scopes:   scopes,
	})
}

func (t *Twin) handleGetAPIKey(w http.ResponseWriter, r *http.Request, keyID string) {
	cred, ok := t.findActiveAPIKey(r.Context(), keyID)
	if !ok {
		writeNotFound(w, "api key not found")
		return
	}

	scopes := cred.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	saasutil.WriteJSON(w, http.StatusOK, APIKeyDetail{
		APIKeyID: cred.ID,
		Name:     apiKeyDisplayName(cred),
		Scopes:   scopes,
	})
}

func (t *Twin) handleUpdateAPIKey(w http.ResponseWriter, r *http.Request, keyID string) {
	var body struct {
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload", "")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required", "name")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	cred, ok := t.findActiveAPIKey(r.Context(), keyID)
	if !ok {
		writeNotFound(w, "api key not found")
		return
	}

	if cred.Metadata == nil {
		cred.Metadata = map[string]string{}
	}
	cred.Metadata["name"] = body.Name
	if body.Scopes != nil {
		cred.Scopes = body.Scopes
	}

	if err := t.auth.Put(r.Context(), cred); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update api key", "")
		return
	}

	scopes := cred.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	saasutil.WriteJSON(w, http.StatusOK, APIKeyDetail{
		APIKeyID: cred.ID,
		Name:     body.Name,
		Scopes:   scopes,
	})
}

func (t *Twin) handleDeleteAPIKey(w http.ResponseWriter, r *http.Request, keyID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	cred, ok := t.findActiveAPIKey(r.Context(), keyID)
	if !ok {
		writeNotFound(w, "api key not found")
		return
	}

	cred.Revoked = true
	cred.RevokedAt = store.NowUTC()
	if err := t.auth.Put(r.Context(), cred); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to revoke api key", "")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) findActiveAPIKey(ctx context.Context, keyID string) (saasutil.Credential, bool) {
	creds, err := t.auth.ListEffective(ctx)
	if err != nil {
		return saasutil.Credential{}, false
	}
	for _, c := range creds {
		if c.ID == keyID {
			if c.Revoked || c.IsExpired() {
				return saasutil.Credential{}, false
			}
			return c, true
		}
	}
	return saasutil.Credential{}, false
}

func apiKeyDisplayName(c saasutil.Credential) string {
	if c.Metadata != nil && strings.TrimSpace(c.Metadata["name"]) != "" {
		return c.Metadata["name"]
	}
	if c.Owner != "" {
		return c.Owner
	}
	return c.ID
}

// --- 6. Event Webhook Settings (/v3/user/webhooks/event/settings) ---

func (t *Twin) handleGetEventWebhookSettings(w http.ResponseWriter, r *http.Request) {
	settings := t.loadWebhookSettings(r.Context())
	saasutil.WriteJSON(w, http.StatusOK, settings)
}

func (t *Twin) handleUpdateEventWebhookSettings(w http.ResponseWriter, r *http.Request) {
	var patch map[string]any
	if err := saasutil.DecodeJSON(r, &patch); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload", "")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	settings := t.loadWebhookSettings(r.Context())

	if v, ok := patch["enabled"].(bool); ok {
		settings.Enabled = v
	}
	if v, ok := patch["url"].(string); ok {
		settings.URL = strings.TrimSpace(v)
	}
	if v, ok := patch["friendly_name"].(string); ok {
		settings.FriendlyName = strings.TrimSpace(v)
	}
	if v, ok := patch["group_resubscribe"].(bool); ok {
		settings.GroupResubscribe = v
	}
	if v, ok := patch["delivered"].(bool); ok {
		settings.Delivered = v
	}
	if v, ok := patch["group_unsubscribe"].(bool); ok {
		settings.GroupUnsubscribe = v
	}
	if v, ok := patch["spam_report"].(bool); ok {
		settings.SpamReport = v
	}
	if v, ok := patch["bounce"].(bool); ok {
		settings.Bounce = v
	}
	if v, ok := patch["deferred"].(bool); ok {
		settings.Deferred = v
	}
	if v, ok := patch["unsubscribe"].(bool); ok {
		settings.Unsubscribe = v
	}
	if v, ok := patch["processed"].(bool); ok {
		settings.Processed = v
	}
	if v, ok := patch["open"].(bool); ok {
		settings.Open = v
	}
	if v, ok := patch["click"].(bool); ok {
		settings.Click = v
	}
	if v, ok := patch["dropped"].(bool); ok {
		settings.Dropped = v
	}
	if v, ok := patch["signed"].(bool); ok {
		settings.Signed = v
	}
	if v, ok := patch["signing_secret"].(string); ok && strings.TrimSpace(v) != "" {
		settings.SigningSecret = strings.TrimSpace(v)
	}
	if raw, exists := patch["oauth_client_id"]; exists {
		if raw == nil {
			settings.OAuthClientID = nil
		} else if s, ok := raw.(string); ok {
			settings.OAuthClientID = &s
		}
	}
	if raw, exists := patch["oauth_token_url"]; exists {
		if raw == nil {
			settings.OAuthTokenURL = nil
		} else if s, ok := raw.(string); ok {
			settings.OAuthTokenURL = &s
		}
	}

	if settings.Enabled && settings.URL == "" {
		writeError(w, http.StatusBadRequest, "url is required when enabled is true", "url")
		return
	}

	settings.UpdatedDate = store.NowUTC()
	if err := t.repo.Put(r.Context(), kindWebhookSettings, "default", settings); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save webhook settings", "")
		return
	}

	saasutil.WriteJSON(w, http.StatusOK, settings)
}

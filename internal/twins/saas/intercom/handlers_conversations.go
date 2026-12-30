package intercom

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func (t *Twin) routeConversations(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, segs []string) {
	switch len(segs) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListConversations(w, r)
		case http.MethodPost:
			t.handleCreateConversation(w, r, cred)
		default:
			t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		}
		return

	case 1:
		if segs[0] == "search" {
			if r.Method == http.MethodPost {
				t.handleSearchConversations(w, r)
				return
			}
			t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
			return
		}
		id := segs[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetConversation(w, r, id)
		case http.MethodPut:
			t.handleUpdateConversation(w, r, id)
		default:
			t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		}
		return

	case 2:
		id, sub := segs[0], segs[1]
		if sub == "reply" || sub == "parts" {
			if r.Method == http.MethodPost {
				t.handleReplyConversation(w, r, cred, id)
				return
			}
			t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
			return
		}
	}

	t.writeError(w, r, http.StatusNotFound, "not_found", "Resource Not Found")
}

func (t *Twin) listConversations(ctx context.Context) ([]ConversationRecord, error) {
	recs, err := t.repo.List(ctx, kindConversation)
	if err != nil {
		return nil, err
	}
	out := make([]ConversationRecord, 0, len(recs))
	for _, rec := range recs {
		var c ConversationRecord
		if err := json.Unmarshal(rec.Payload, &c); err == nil {
			out = append(out, c)
		}
	}
	return out, nil
}

func (t *Twin) formatConversation(ctx context.Context, c ConversationRecord) map[string]any {
	contacts := make([]map[string]any, 0, len(c.ContactIDs))
	for _, cid := range c.ContactIDs {
		entry := map[string]any{
			"type": "contact",
			"id":   cid,
		}
		var ct ContactRecord
		if err := t.repo.Get(ctx, kindContact, cid, &ct); err == nil && ct.ExternalID != "" {
			entry["external_id"] = ct.ExternalID
		}
		contacts = append(contacts, entry)
	}
	tags := make([]Tag, 0, len(c.TagIDs))
	for _, tid := range c.TagIDs {
		var tg Tag
		if err := t.repo.Get(ctx, kindTag, tid, &tg); err == nil {
			tags = append(tags, tg)
		}
	}
	parts := c.Parts
	if parts == nil {
		parts = []ConversationPart{}
	}
	attrs := c.CustomAttributes
	if attrs == nil {
		attrs = map[string]any{}
	}

	var adminAssignee any
	if c.AdminAssigneeID != "" {
		adminAssignee = c.AdminAssigneeID
	}
	var teamAssignee any
	if c.TeamAssigneeID != "" {
		teamAssignee = c.TeamAssigneeID
	}

	return map[string]any{
		"type":              "conversation",
		"id":                c.ID,
		"conversation_id":   c.ID,
		"title":             c.Title,
		"created_at":        c.CreatedAt,
		"updated_at":        c.UpdatedAt,
		"waiting_since":     c.WaitingSince,
		"snoozed_until":     c.SnoozedUntil,
		"open":              c.Open,
		"state":             c.State,
		"read":              c.Read,
		"priority":          c.Priority,
		"admin_assignee_id": adminAssignee,
		"team_assignee_id":  teamAssignee,
		"source":            c.Source,
		"contacts": map[string]any{
			"type":     "contact.list",
			"contacts": contacts,
		},
		"tags": map[string]any{
			"type": "tag.list",
			"tags": tags,
		},
		"custom_attributes": attrs,
		"conversation_parts": map[string]any{
			"type":               "conversation_part.list",
			"conversation_parts": parts,
			"total_count":        len(parts),
		},
	}
}

func (t *Twin) handleListConversations(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	convs, err := t.listConversations(ctx)
	if err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to list conversations")
		return
	}
	stateFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("state")))
	filtered := make([]ConversationRecord, 0, len(convs))
	for _, c := range convs {
		if stateFilter != "" && !strings.EqualFold(c.State, stateFilter) {
			continue
		}
		filtered = append(filtered, c)
	}

	offset, page, perPage := parseListPagination(r)
	paged, hasMore := saasutil.PaginateSlice(filtered, offset, perPage)
	items := make([]map[string]any, 0, len(paged))
	for _, c := range paged {
		items = append(items, t.formatConversation(ctx, c))
	}
	nextCursor := ""
	if hasMore {
		nextCursor = strconv.Itoa(offset + len(paged))
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"type":          "conversation.list",
		"conversations": items,
		"total_count":   len(filtered),
		"pages":         buildPages(page, perPage, len(filtered), hasMore, nextCursor),
	})
}

func (t *Twin) handleCreateConversation(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var req struct {
		From *struct {
			Type       string     `json:"type"`
			ID         flexString `json:"id"`
			Email      string     `json:"email"`
			UserID     flexString `json:"user_id"`
			ExternalID flexString `json:"external_id"`
		} `json:"from"`
		Body             string         `json:"body"`
		Subject          string         `json:"subject"`
		Title            string         `json:"title"`
		CustomAttributes map[string]any `json:"custom_attributes"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		t.writeError(w, r, http.StatusBadRequest, "bad_request", "Invalid JSON request body")
		return
	}
	if strings.TrimSpace(req.Body) == "" {
		t.writeError(w, r, http.StatusBadRequest, "parameter_not_found", "body is required")
		return
	}
	if req.From == nil {
		t.writeError(w, r, http.StatusBadRequest, "parameter_not_found", "from is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var author AuthorRef
	var contactIDs []string
	deliveredAs := "customer_initiated"

	fromType := strings.ToLower(strings.TrimSpace(req.From.Type))
	if fromType == "admin" {
		deliveredAs = "admin_initiated"
		adm := t.resolveAdminForCredential(ctx, cred)
		if req.From.ID.String() != "" {
			for _, a := range t.listAdmins(ctx) {
				if a.ID == req.From.ID.String() {
					adm = a
					break
				}
			}
		}
		author = AuthorRef{Type: "admin", ID: adm.ID, Name: adm.Name, Email: adm.Email}
	} else {
		ct, found := t.resolveContact(ctx, req.From.ID.String(), req.From.Email, firstNonEmpty(req.From.ExternalID.String(), req.From.UserID.String()))
		if !found {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Contact Not Found")
			return
		}
		authorType := ct.Role
		if authorType == "" {
			authorType = "user"
		}
		author = AuthorRef{Type: authorType, ID: ct.ID, Name: ct.Name, Email: ct.Email}
		contactIDs = []string{ct.ID}
	}

	now := time.Now().Unix()
	waiting := now
	rec := ConversationRecord{
		ID:           t.nextNumericID("1"),
		Title:        strings.TrimSpace(req.Title),
		CreatedAt:    now,
		UpdatedAt:    now,
		WaitingSince: &waiting,
		Open:         true,
		State:        "open",
		Read:         false,
		Priority:     "not_priority",
		Source: ConversationSource{
			Type:        "conversation",
			ID:          saasutil.RandomID("src_", 6),
			DeliveredAs: deliveredAs,
			Subject:     strings.TrimSpace(req.Subject),
			Body:        req.Body,
			Author:      author,
		},
		ContactIDs:       contactIDs,
		TagIDs:           []string{},
		CustomAttributes: cloneMap(req.CustomAttributes),
		Parts:            []ConversationPart{},
	}

	if err := t.repo.Put(ctx, kindConversation, rec.ID, rec); err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to create conversation")
		return
	}

	formatted := t.formatConversation(ctx, rec)
	t.dispatchWebhook(ctx, "conversation.user.created", formatted)
	saasutil.WriteJSON(w, http.StatusOK, formatted)
}

func (t *Twin) handleGetConversation(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	var rec ConversationRecord
	if err := t.repo.Get(ctx, kindConversation, id, &rec); err != nil {
		if isNotFound(err) {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Conversation Not Found")
			return
		}
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to load conversation")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.formatConversation(ctx, rec))
}

func (t *Twin) handleUpdateConversation(w http.ResponseWriter, r *http.Request, id string) {
	var patch map[string]any
	if err := saasutil.DecodeJSON(r, &patch); err != nil {
		t.writeError(w, r, http.StatusBadRequest, "bad_request", "Invalid JSON request body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var rec ConversationRecord
	if err := t.repo.Get(ctx, kindConversation, id, &rec); err != nil {
		if isNotFound(err) {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Conversation Not Found")
			return
		}
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to load conversation")
		return
	}

	if v, ok := patch["read"].(bool); ok {
		rec.Read = v
	}
	if v, ok := patch["title"]; ok {
		rec.Title = strings.TrimSpace(stringifyValue(v))
	}
	if v, ok := patch["priority"]; ok {
		p := strings.TrimSpace(stringifyValue(v))
		if p != "priority" && p != "not_priority" {
			t.writeError(w, r, http.StatusUnprocessableEntity, "parameter_invalid", "priority must be 'priority' or 'not_priority'")
			return
		}
		rec.Priority = p
	}
	if v, ok := patch["state"]; ok {
		st := strings.ToLower(strings.TrimSpace(stringifyValue(v)))
		if st != "open" && st != "closed" && st != "snoozed" {
			t.writeError(w, r, http.StatusUnprocessableEntity, "parameter_invalid", "state must be 'open', 'closed', or 'snoozed'")
			return
		}
		rec.State = st
		rec.Open = st == "open"
		if st != "snoozed" {
			rec.SnoozedUntil = nil
		}
	}
	if v, ok := patch["admin_assignee_id"]; ok {
		if v == nil || stringifyValue(v) == "0" {
			rec.AdminAssigneeID = ""
		} else {
			rec.AdminAssigneeID = strings.TrimSpace(stringifyValue(v))
		}
	}
	if v, ok := patch["team_assignee_id"]; ok {
		if v == nil || stringifyValue(v) == "0" {
			rec.TeamAssigneeID = ""
		} else {
			rec.TeamAssigneeID = strings.TrimSpace(stringifyValue(v))
		}
	}
	if ca, ok := patch["custom_attributes"].(map[string]any); ok {
		rec.CustomAttributes = mergeMaps(rec.CustomAttributes, ca)
	}
	rec.UpdatedAt = time.Now().Unix()

	if err := t.repo.Put(ctx, kindConversation, rec.ID, rec); err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to update conversation")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.formatConversation(ctx, rec))
}

func (t *Twin) handleReplyConversation(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, id string) {
	var req struct {
		MessageType    string     `json:"message_type"`
		Type           string     `json:"type"`
		AdminID        flexString `json:"admin_id"`
		IntercomUserID flexString `json:"intercom_user_id"`
		UserID         flexString `json:"user_id"`
		Email          string     `json:"email"`
		AssigneeID     flexString `json:"assignee_id"`
		AssigneeType   string     `json:"assignee_type"`
		Body           string     `json:"body"`
		SnoozedUntil   int64      `json:"snoozed_until"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		t.writeError(w, r, http.StatusBadRequest, "bad_request", "Invalid JSON request body")
		return
	}

	msgType := strings.ToLower(strings.TrimSpace(req.MessageType))
	if msgType == "" {
		msgType = "comment"
	}

	// Normalize aliases to canonical Intercom part_type values.
	switch msgType {
	case "reply":
		msgType = "comment"
	case "assign":
		msgType = "assignment"
	case "snooze":
		msgType = "snoozed"
	case "comment", "note", "assignment", "close", "open", "snoozed":
	default:
		t.writeError(w, r, http.StatusBadRequest, "parameter_invalid", "Unsupported message_type: "+req.MessageType)
		return
	}

	if (msgType == "comment" || msgType == "note") && strings.TrimSpace(req.Body) == "" {
		t.writeError(w, r, http.StatusBadRequest, "parameter_not_found", "body is required for "+msgType)
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var rec ConversationRecord
	if err := t.repo.Get(ctx, kindConversation, id, &rec); err != nil {
		if isNotFound(err) {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Conversation Not Found")
			return
		}
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to load conversation")
		return
	}

	actorType := strings.ToLower(strings.TrimSpace(req.Type))
	if actorType == "" {
		actorType = "admin"
	}

	var author AuthorRef
	if actorType == "user" || actorType == "lead" || actorType == "contact" {
		ct, found := t.resolveContact(ctx, req.IntercomUserID.String(), req.Email, req.UserID.String())
		if found {
			author = AuthorRef{Type: ct.Role, ID: ct.ID, Name: ct.Name, Email: ct.Email}
			if !containsString(rec.ContactIDs, ct.ID) {
				rec.ContactIDs = append(rec.ContactIDs, ct.ID)
			}
		} else if len(rec.ContactIDs) > 0 {
			var first ContactRecord
			if err := t.repo.Get(ctx, kindContact, rec.ContactIDs[0], &first); err == nil {
				author = AuthorRef{Type: first.Role, ID: first.ID, Name: first.Name, Email: first.Email}
			} else {
				author = AuthorRef{Type: "user", ID: rec.ContactIDs[0]}
			}
		} else {
			author = AuthorRef{Type: "user", ID: firstNonEmpty(req.IntercomUserID.String(), req.UserID.String()), Email: req.Email}
		}
	} else {
		adm := t.resolveAdminForCredential(ctx, cred)
		if req.AdminID.String() != "" {
			for _, a := range t.listAdmins(ctx) {
				if a.ID == req.AdminID.String() {
					adm = a
					break
				}
			}
		}
		author = AuthorRef{Type: "admin", ID: adm.ID, Name: adm.Name, Email: adm.Email}
	}

	now := time.Now().Unix()
	part := ConversationPart{
		Type:       "conversation_part",
		ID:         t.nextNumericID("part_"),
		PartType:   msgType,
		Body:       req.Body,
		CreatedAt:  now,
		UpdatedAt:  now,
		NotifiedAt: now,
		Author:     author,
	}

	var topic string
	switch msgType {
	case "comment":
		if author.Type == "admin" {
			rec.WaitingSince = nil
			topic = "conversation.admin.replied"
		} else {
			// Customer reply reopens closed/snoozed conversation.
			rec.State = "open"
			rec.Open = true
			rec.SnoozedUntil = nil
			waiting := now
			rec.WaitingSince = &waiting
			topic = "conversation.user.replied"
		}
	case "note":
		topic = "conversation.admin.noted"
	case "assignment":
		assigneeID := req.AssigneeID.String()
		assigneeType := strings.ToLower(strings.TrimSpace(req.AssigneeType))
		if assigneeType == "" {
			assigneeType = "admin"
		}
		if assigneeID == "" || assigneeID == "0" {
			if assigneeType == "team" {
				rec.TeamAssigneeID = ""
			} else {
				rec.AdminAssigneeID = ""
			}
		} else {
			if assigneeType == "team" {
				rec.TeamAssigneeID = assigneeID
			} else {
				rec.AdminAssigneeID = assigneeID
			}
			part.AssignedTo = &AssigneeRef{Type: assigneeType, ID: assigneeID}
		}
		topic = "conversation.admin.assigned"
	case "close":
		rec.State = "closed"
		rec.Open = false
		rec.SnoozedUntil = nil
		rec.WaitingSince = nil
		topic = "conversation.admin.closed"
	case "open":
		rec.State = "open"
		rec.Open = true
		rec.SnoozedUntil = nil
		topic = "conversation.admin.opened"
	case "snoozed":
		rec.State = "snoozed"
		rec.Open = false
		until := req.SnoozedUntil
		if until <= 0 {
			until = now + 3600
		}
		rec.SnoozedUntil = &until
		topic = "conversation.admin.snoozed"
	}

	rec.Parts = append(rec.Parts, part)
	rec.UpdatedAt = now

	if err := t.repo.Put(ctx, kindConversation, rec.ID, rec); err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to save conversation reply")
		return
	}

	formatted := t.formatConversation(ctx, rec)
	t.dispatchWebhook(ctx, topic, formatted)
	saasutil.WriteJSON(w, http.StatusOK, formatted)
}

func (t *Twin) handleSearchConversations(w http.ResponseWriter, r *http.Request) {
	var req SearchRequest
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		t.writeError(w, r, http.StatusBadRequest, "bad_request", "Invalid JSON search payload")
		return
	}
	if err := validateSearchQuery(req.Query); err != nil {
		t.writeError(w, r, http.StatusBadRequest, "parameter_invalid", err.Error())
		return
	}

	ctx := r.Context()
	convs, err := t.listConversations(ctx)
	if err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to list conversations")
		return
	}

	matched := make([]ConversationRecord, 0)
	for _, c := range convs {
		c := c
		ok := evalSearchQuery(req.Query, func(field string) (any, bool) {
			return resolveConversationField(c, field)
		})
		if ok {
			matched = append(matched, c)
		}
	}

	offset, page, perPage := parseSearchPagination(req.Pagination)
	paged, hasMore := saasutil.PaginateSlice(matched, offset, perPage)
	items := make([]map[string]any, 0, len(paged))
	for _, c := range paged {
		items = append(items, t.formatConversation(ctx, c))
	}
	nextCursor := ""
	if hasMore {
		nextCursor = strconv.Itoa(offset + len(paged))
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"type":          "conversation.list",
		"conversations": items,
		"total_count":   len(matched),
		"pages":         buildPages(page, perPage, len(matched), hasMore, nextCursor),
	})
}

func resolveConversationField(c ConversationRecord, field string) (any, bool) {
	if strings.HasPrefix(field, "custom_attributes.") {
		key := strings.TrimPrefix(field, "custom_attributes.")
		if c.CustomAttributes == nil {
			return nil, false
		}
		v, ok := c.CustomAttributes[key]
		return v, ok
	}
	switch field {
	case "id":
		return c.ID, true
	case "state":
		return c.State, true
	case "open":
		return c.Open, true
	case "read":
		return c.Read, true
	case "priority":
		return c.Priority, true
	case "title":
		return c.Title, c.Title != ""
	case "admin_assignee_id":
		return c.AdminAssigneeID, c.AdminAssigneeID != ""
	case "team_assignee_id":
		return c.TeamAssigneeID, c.TeamAssigneeID != ""
	case "created_at":
		return c.CreatedAt, true
	case "updated_at":
		return c.UpdatedAt, true
	case "snoozed_until":
		if c.SnoozedUntil == nil {
			return nil, false
		}
		return *c.SnoozedUntil, true
	case "source.body":
		return c.Source.Body, c.Source.Body != ""
	case "source.subject":
		return c.Source.Subject, c.Source.Subject != ""
	case "source.author.id":
		return c.Source.Author.ID, c.Source.Author.ID != ""
	case "source.author.email":
		return c.Source.Author.Email, c.Source.Author.Email != ""
	case "source.author.type":
		return c.Source.Author.Type, c.Source.Author.Type != ""
	case "contact_ids", "contacts":
		return c.ContactIDs, true
	case "tag_ids", "tags":
		return c.TagIDs, true
	default:
		if c.CustomAttributes != nil {
			if v, ok := c.CustomAttributes[field]; ok {
				return v, true
			}
		}
		return nil, false
	}
}

func (t *Twin) resolveContact(ctx context.Context, id, email, externalID string) (ContactRecord, bool) {
	id = strings.TrimSpace(id)
	email = strings.TrimSpace(email)
	externalID = strings.TrimSpace(externalID)

	if id != "" {
		var c ContactRecord
		if err := t.repo.Get(ctx, kindContact, id, &c); err == nil {
			return c, true
		}
	}
	contacts, err := t.listContacts(ctx)
	if err != nil {
		return ContactRecord{}, false
	}
	for _, c := range contacts {
		if externalID != "" && c.ExternalID == externalID {
			return c, true
		}
		if email != "" && strings.EqualFold(c.Email, email) {
			return c, true
		}
	}
	return ContactRecord{}, false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

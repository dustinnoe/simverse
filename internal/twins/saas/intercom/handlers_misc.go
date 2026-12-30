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

// ---------- Workspace / Admins ----------

func (t *Twin) handleGetMe(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	ctx := r.Context()
	adm := t.resolveAdminForCredential(ctx, cred)
	app := t.getWorkspaceApp(ctx)
	avatar := Avatar{Type: "avatar"}
	if adm.Avatar != nil {
		avatar = *adm.Avatar
	}
	saasutil.WriteJSON(w, http.StatusOK, MeResponse{
		Type:          "admin",
		ID:            adm.ID,
		Email:         adm.Email,
		Name:          adm.Name,
		EmailVerified: true,
		App:           app,
		Avatar:        avatar,
		HasInboxSeat:  adm.HasInboxSeat,
	})
}

func (t *Twin) routeAdmins(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodGet {
		t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		return
	}
	ctx := r.Context()
	admins := t.listAdmins(ctx)
	switch len(segs) {
	case 0:
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"type":   "admin.list",
			"admins": admins,
		})
		return
	case 1:
		for _, a := range admins {
			if a.ID == segs[0] {
				saasutil.WriteJSON(w, http.StatusOK, a)
				return
			}
		}
		t.writeError(w, r, http.StatusNotFound, "not_found", "Admin Not Found")
		return
	}
	t.writeError(w, r, http.StatusNotFound, "not_found", "Resource Not Found")
}

// ---------- Tags ----------

func (t *Twin) routeTags(w http.ResponseWriter, r *http.Request, segs []string) {
	switch len(segs) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListTags(w, r)
		case http.MethodPost:
			t.handleCreateOrUpdateTag(w, r)
		default:
			t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		}
		return
	case 1:
		id := segs[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetTag(w, r, id)
		case http.MethodDelete:
			t.handleDeleteTag(w, r, id)
		default:
			t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		}
		return
	}
	t.writeError(w, r, http.StatusNotFound, "not_found", "Resource Not Found")
}

func (t *Twin) listTags(ctx context.Context) ([]Tag, error) {
	recs, err := t.repo.List(ctx, kindTag)
	if err != nil {
		return nil, err
	}
	out := make([]Tag, 0, len(recs))
	for _, rec := range recs {
		var tg Tag
		if err := json.Unmarshal(rec.Payload, &tg); err == nil {
			out = append(out, tg)
		}
	}
	return out, nil
}

func (t *Twin) handleListTags(w http.ResponseWriter, r *http.Request) {
	tags, err := t.listTags(r.Context())
	if err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to list tags")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"type": "list",
		"data": tags,
	})
}

func (t *Twin) handleCreateOrUpdateTag(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		t.writeError(w, r, http.StatusBadRequest, "bad_request", "Invalid JSON request body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		t.writeError(w, r, http.StatusBadRequest, "parameter_not_found", "name is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if id := strings.TrimSpace(req.ID); id != "" {
		var existing Tag
		if err := t.repo.Get(ctx, kindTag, id, &existing); err != nil {
			if isNotFound(err) {
				t.writeError(w, r, http.StatusNotFound, "not_found", "Tag Not Found")
				return
			}
			t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to load tag")
			return
		}
		existing.Name = name
		if err := t.repo.Put(ctx, kindTag, existing.ID, existing); err != nil {
			t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to update tag")
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, existing)
		return
	}

	// Intercom POST /tags is idempotent by tag name.
	existingTags, err := t.listTags(ctx)
	if err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to list tags")
		return
	}
	for _, tg := range existingTags {
		if strings.EqualFold(tg.Name, name) {
			saasutil.WriteJSON(w, http.StatusOK, tg)
			return
		}
	}

	tg := Tag{
		Type: "tag",
		ID:   t.nextNumericID("tag_"),
		Name: name,
	}
	if err := t.repo.Put(ctx, kindTag, tg.ID, tg); err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to create tag")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, tg)
}

func (t *Twin) handleGetTag(w http.ResponseWriter, r *http.Request, id string) {
	var tg Tag
	if err := t.repo.Get(r.Context(), kindTag, id, &tg); err != nil {
		if isNotFound(err) {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Tag Not Found")
			return
		}
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to load tag")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, tg)
}

func (t *Twin) handleDeleteTag(w http.ResponseWriter, r *http.Request, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	deleted, err := t.repo.Delete(ctx, kindTag, id)
	if err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to delete tag")
		return
	}
	if !deleted {
		t.writeError(w, r, http.StatusNotFound, "not_found", "Tag Not Found")
		return
	}

	// Clean up references from contacts and conversations.
	if contacts, err := t.listContacts(ctx); err == nil {
		for _, ct := range contacts {
			if containsString(ct.TagIDs, id) {
				ct.TagIDs = removeString(ct.TagIDs, id)
				_ = t.repo.Put(ctx, kindContact, ct.ID, ct)
			}
		}
	}
	if convs, err := t.listConversations(ctx); err == nil {
		for _, cv := range convs {
			if containsString(cv.TagIDs, id) {
				cv.TagIDs = removeString(cv.TagIDs, id)
				_ = t.repo.Put(ctx, kindConversation, cv.ID, cv)
			}
		}
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"id":      id,
		"object":  "tag",
		"deleted": true,
	})
}

// ---------- Data Events ----------

func (t *Twin) routeEvents(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) != 0 {
		t.writeError(w, r, http.StatusNotFound, "not_found", "Resource Not Found")
		return
	}
	switch r.Method {
	case http.MethodPost:
		t.handleCreateEvent(w, r)
	case http.MethodGet:
		t.handleListEvents(w, r)
	default:
		t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
	}
}

func (t *Twin) handleCreateEvent(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EventName      string         `json:"event_name"`
		CreatedAt      int64          `json:"created_at"`
		UserID         string         `json:"user_id"`
		IntercomUserID string         `json:"intercom_user_id"`
		Email          string         `json:"email"`
		Metadata       map[string]any `json:"metadata"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		t.writeError(w, r, http.StatusBadRequest, "bad_request", "Invalid JSON request body")
		return
	}
	if strings.TrimSpace(req.EventName) == "" {
		t.writeError(w, r, http.StatusBadRequest, "parameter_not_found", "event_name is required")
		return
	}
	userID := strings.TrimSpace(req.UserID)
	intercomUserID := strings.TrimSpace(req.IntercomUserID)
	email := strings.TrimSpace(req.Email)
	if userID == "" && intercomUserID == "" && email == "" {
		t.writeError(w, r, http.StatusBadRequest, "parameter_not_found", "user_id, intercom_user_id, or email is required")
		return
	}

	createdAt := req.CreatedAt
	if createdAt == 0 {
		createdAt = time.Now().Unix()
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	// Enrich identifiers if a matching contact exists.
	if ct, found := t.resolveContact(ctx, intercomUserID, email, userID); found {
		if intercomUserID == "" {
			intercomUserID = ct.ID
		}
		if email == "" {
			email = ct.Email
		}
		if userID == "" {
			userID = ct.ExternalID
		}
	}

	ev := EventRecord{
		Type:           "event",
		ID:             saasutil.RandomID("evt_", 8),
		EventName:      strings.TrimSpace(req.EventName),
		CreatedAt:      createdAt,
		UserID:         userID,
		IntercomUserID: intercomUserID,
		Email:          email,
		Metadata:       cloneMap(req.Metadata),
	}
	if err := t.repo.Put(ctx, kindEvent, ev.ID, ev); err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to store event")
		return
	}

	t.dispatchWebhook(ctx, "event.created", ev)
	w.WriteHeader(http.StatusAccepted)
}

func (t *Twin) handleListEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	evType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if evType != "" && evType != "user" {
		t.writeError(w, r, http.StatusBadRequest, "parameter_invalid", "type must be 'user'")
		return
	}
	email := strings.TrimSpace(q.Get("email"))
	userID := strings.TrimSpace(q.Get("user_id"))
	intercomUserID := strings.TrimSpace(q.Get("intercom_user_id"))

	ctx := r.Context()
	recs, err := t.repo.List(ctx, kindEvent)
	if err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to list events")
		return
	}

	// Resolve associated contact identifiers so queries by email match events submitted by user_id and vice versa.
	var matchedContact *ContactRecord
	if email != "" || userID != "" || intercomUserID != "" {
		if ct, found := t.resolveContact(ctx, intercomUserID, email, userID); found {
			matchedContact = &ct
		}
	}

	events := make([]EventRecord, 0)
	for _, rec := range recs {
		var ev EventRecord
		if err := json.Unmarshal(rec.Payload, &ev); err != nil {
			continue
		}
		if email != "" || userID != "" || intercomUserID != "" {
			match := false
			if email != "" && strings.EqualFold(ev.Email, email) {
				match = true
			}
			if userID != "" && ev.UserID == userID {
				match = true
			}
			if intercomUserID != "" && ev.IntercomUserID == intercomUserID {
				match = true
			}
			if !match && matchedContact != nil {
				if (matchedContact.ID != "" && ev.IntercomUserID == matchedContact.ID) ||
					(matchedContact.Email != "" && strings.EqualFold(ev.Email, matchedContact.Email)) ||
					(matchedContact.ExternalID != "" && ev.UserID == matchedContact.ExternalID) {
					match = true
				}
			}
			if !match {
				continue
			}
		}
		events = append(events, ev)
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"type":   "event.list",
		"events": events,
	})
}

// ---------- Tickets ----------

func (t *Twin) routeTickets(w http.ResponseWriter, r *http.Request, segs []string) {
	switch len(segs) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListTickets(w, r)
		case http.MethodPost:
			t.handleCreateTicket(w, r)
		default:
			t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		}
		return
	case 1:
		id := segs[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetTicket(w, r, id)
		case http.MethodPut:
			t.handleUpdateTicket(w, r, id)
		default:
			t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		}
		return
	}
	t.writeError(w, r, http.StatusNotFound, "not_found", "Resource Not Found")
}

func buildTicketState(raw string) TicketStateRef {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "in_progress", "in progress":
		return TicketStateRef{
			Type:          "ticket_state",
			ID:            "2",
			Category:      "in_progress",
			InternalLabel: "In Progress",
			ExternalLabel: "In Progress",
		}
	case "waiting_on_customer", "waiting on customer":
		return TicketStateRef{
			Type:          "ticket_state",
			ID:            "3",
			Category:      "waiting_on_customer",
			InternalLabel: "Waiting on customer",
			ExternalLabel: "Waiting on you",
		}
	case "resolved", "closed":
		return TicketStateRef{
			Type:          "ticket_state",
			ID:            "4",
			Category:      "resolved",
			InternalLabel: "Resolved",
			ExternalLabel: "Resolved",
		}
	default:
		return TicketStateRef{
			Type:          "ticket_state",
			ID:            "1",
			Category:      "submitted",
			InternalLabel: "Submitted",
			ExternalLabel: "Submitted",
		}
	}
}

func ticketStateByID(id string) (TicketStateRef, bool) {
	switch strings.TrimSpace(id) {
	case "1":
		return buildTicketState("submitted"), true
	case "2":
		return buildTicketState("in_progress"), true
	case "3":
		return buildTicketState("waiting_on_customer"), true
	case "4":
		return buildTicketState("resolved"), true
	default:
		return TicketStateRef{}, false
	}
}

func isValidTicketState(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "submitted", "in_progress", "in progress", "waiting_on_customer", "waiting on customer", "resolved", "closed":
		return true
	default:
		return false
	}
}

func (t *Twin) formatTicket(ctx context.Context, tk TicketRecord) map[string]any {
	contacts := make([]map[string]any, 0, len(tk.ContactIDs))
	for _, cid := range tk.ContactIDs {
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
	attrs := tk.TicketAttributes
	if attrs == nil {
		attrs = map[string]any{}
	}
	var adminAssignee any
	if tk.AdminAssigneeID != "" {
		adminAssignee = tk.AdminAssigneeID
	}
	var teamAssignee any
	if tk.TeamAssigneeID != "" {
		teamAssignee = tk.TeamAssigneeID
	}
	out := map[string]any{
		"type":              "ticket",
		"id":                tk.ID,
		"ticket_id":         tk.TicketID,
		"category":          tk.Category,
		"ticket_type":       tk.TicketType,
		"ticket_attributes": attrs,
		"ticket_state":      tk.TicketState,
		"open":              tk.Open,
		"is_shared":         tk.IsShared,
		"admin_assignee_id": adminAssignee,
		"team_assignee_id":  teamAssignee,
		"contacts": map[string]any{
			"type":     "contact.list",
			"contacts": contacts,
		},
		"created_at": tk.CreatedAt,
		"updated_at": tk.UpdatedAt,
	}
	if tk.CompanyID != "" {
		out["company_id"] = tk.CompanyID
	}
	if tk.SnoozedUntil != nil {
		out["snoozed_until"] = *tk.SnoozedUntil
	}
	return out
}

func (t *Twin) listTickets(ctx context.Context) ([]TicketRecord, error) {
	recs, err := t.repo.List(ctx, kindTicket)
	if err != nil {
		return nil, err
	}
	out := make([]TicketRecord, 0, len(recs))
	for _, rec := range recs {
		var tk TicketRecord
		if err := json.Unmarshal(rec.Payload, &tk); err == nil {
			out = append(out, tk)
		}
	}
	return out, nil
}

func (t *Twin) handleListTickets(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tickets, err := t.listTickets(ctx)
	if err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to list tickets")
		return
	}

	stateFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("state")))
	filtered := make([]TicketRecord, 0, len(tickets))
	for _, tk := range tickets {
		if stateFilter != "" && !strings.EqualFold(tk.TicketState.Category, stateFilter) {
			continue
		}
		filtered = append(filtered, tk)
	}

	offset, page, perPage := parseListPagination(r)
	paged, hasMore := saasutil.PaginateSlice(filtered, offset, perPage)
	items := make([]map[string]any, 0, len(paged))
	for _, tk := range paged {
		items = append(items, t.formatTicket(ctx, tk))
	}
	nextCursor := ""
	if hasMore {
		nextCursor = strconv.Itoa(offset + len(paged))
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"type":        "ticket.list",
		"tickets":     items,
		"total_count": len(filtered),
		"pages":       buildPages(page, perPage, len(filtered), hasMore, nextCursor),
	})
}

func (t *Twin) handleCreateTicket(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TicketTypeID     flexString `json:"ticket_type_id"`
		TicketTypeName   string     `json:"ticket_type_name"`
		Category         string     `json:"category"`
		Contacts         []struct {
			ID         flexString `json:"id"`
			Email      string     `json:"email"`
			ExternalID flexString `json:"external_id"`
		} `json:"contacts"`
		TicketAttributes map[string]any `json:"ticket_attributes"`
		CompanyID        flexString     `json:"company_id"`
		AdminAssigneeID  flexString     `json:"admin_assignee_id"`
		TeamAssigneeID   flexString     `json:"team_assignee_id"`
		IsShared         bool           `json:"is_shared"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		t.writeError(w, r, http.StatusBadRequest, "bad_request", "Invalid JSON request body")
		return
	}
	if req.TicketTypeID.String() == "" && len(req.TicketAttributes) == 0 {
		t.writeError(w, r, http.StatusBadRequest, "parameter_not_found", "ticket_type_id or ticket_attributes is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	contactIDs := make([]string, 0, len(req.Contacts))
	for _, cRef := range req.Contacts {
		ct, found := t.resolveContact(ctx, cRef.ID.String(), cRef.Email, cRef.ExternalID.String())
		if !found {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Contact Not Found")
			return
		}
		contactIDs = append(contactIDs, ct.ID)
	}

	ttID := req.TicketTypeID.String()
	if ttID == "" {
		ttID = "1"
	}
	ttName := strings.TrimSpace(req.TicketTypeName)
	if ttName == "" {
		ttName = "Support Ticket"
	}
	cat := strings.TrimSpace(req.Category)
	if cat == "" {
		cat = "Customer"
	}

	now := time.Now().Unix()
	id := t.nextNumericID("tkt_")
	rec := TicketRecord{
		ID:               id,
		TicketID:         id,
		Category:         cat,
		TicketType:       TicketTypeRef{Type: "ticket_type", ID: ttID, Name: ttName},
		TicketAttributes: cloneMap(req.TicketAttributes),
		TicketState:      buildTicketState("submitted"),
		Open:             true,
		IsShared:         req.IsShared,
		AdminAssigneeID:  req.AdminAssigneeID.String(),
		TeamAssigneeID:   req.TeamAssigneeID.String(),
		CompanyID:        req.CompanyID.String(),
		ContactIDs:       uniqueStrings(contactIDs),
		CreatedAt:        now,
		UpdatedAt:        now,
	}

	if err := t.repo.Put(ctx, kindTicket, rec.ID, rec); err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to create ticket")
		return
	}

	formatted := t.formatTicket(ctx, rec)
	t.dispatchWebhook(ctx, "ticket.created", formatted)
	saasutil.WriteJSON(w, http.StatusOK, formatted)
}

func (t *Twin) handleGetTicket(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	var tk TicketRecord
	if err := t.repo.Get(ctx, kindTicket, id, &tk); err != nil {
		if isNotFound(err) {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Ticket Not Found")
			return
		}
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to load ticket")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.formatTicket(ctx, tk))
}

func (t *Twin) handleUpdateTicket(w http.ResponseWriter, r *http.Request, id string) {
	var patch map[string]any
	if err := saasutil.DecodeJSON(r, &patch); err != nil {
		t.writeError(w, r, http.StatusBadRequest, "bad_request", "Invalid JSON request body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var tk TicketRecord
	if err := t.repo.Get(ctx, kindTicket, id, &tk); err != nil {
		if isNotFound(err) {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Ticket Not Found")
			return
		}
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to load ticket")
		return
	}

	stateChanged := false
	if v, ok := patch["state"]; ok {
		raw := stringifyValue(v)
		if !isValidTicketState(raw) {
			t.writeError(w, r, http.StatusUnprocessableEntity, "parameter_invalid", "Invalid ticket state: "+raw)
			return
		}
		tk.TicketState = buildTicketState(raw)
		tk.Open = tk.TicketState.Category != "resolved"
		stateChanged = true
	}
	if v, ok := patch["ticket_state_id"]; ok {
		st, valid := ticketStateByID(stringifyValue(v))
		if !valid {
			t.writeError(w, r, http.StatusUnprocessableEntity, "parameter_invalid", "Invalid ticket_state_id")
			return
		}
		tk.TicketState = st
		tk.Open = st.Category != "resolved"
		stateChanged = true
	}
	if v, ok := patch["open"].(bool); ok {
		tk.Open = v
		if !stateChanged {
			if !v {
				tk.TicketState = buildTicketState("resolved")
			} else if tk.TicketState.Category == "resolved" {
				tk.TicketState = buildTicketState("in_progress")
			}
			stateChanged = true
		}
	}
	if v, ok := patch["is_shared"].(bool); ok {
		tk.IsShared = v
	}
	if v, ok := patch["admin_assignee_id"]; ok {
		if v == nil || stringifyValue(v) == "0" {
			tk.AdminAssigneeID = ""
		} else {
			tk.AdminAssigneeID = strings.TrimSpace(stringifyValue(v))
		}
	}
	if v, ok := patch["team_assignee_id"]; ok {
		if v == nil || stringifyValue(v) == "0" {
			tk.TeamAssigneeID = ""
		} else {
			tk.TeamAssigneeID = strings.TrimSpace(stringifyValue(v))
		}
	}
	if v, ok := patch["snoozed_until"]; ok {
		if v == nil {
			tk.SnoozedUntil = nil
		} else if f, ok := toFloat64(v); ok {
			u := int64(f)
			tk.SnoozedUntil = &u
		}
	}
	if attrs, ok := patch["ticket_attributes"].(map[string]any); ok {
		tk.TicketAttributes = mergeMaps(tk.TicketAttributes, attrs)
	}
	tk.UpdatedAt = time.Now().Unix()

	if err := t.repo.Put(ctx, kindTicket, tk.ID, tk); err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to update ticket")
		return
	}

	formatted := t.formatTicket(ctx, tk)
	if stateChanged {
		t.dispatchWebhook(ctx, "ticket.state.updated", formatted)
	} else {
		t.dispatchWebhook(ctx, "ticket.updated", formatted)
	}
	saasutil.WriteJSON(w, http.StatusOK, formatted)
}

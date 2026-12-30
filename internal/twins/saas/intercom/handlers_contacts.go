package intercom

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func (t *Twin) routeContacts(w http.ResponseWriter, r *http.Request, segs []string) {
	switch len(segs) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListContacts(w, r)
		case http.MethodPost:
			t.handleCreateContact(w, r)
		default:
			t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		}
		return

	case 1:
		if segs[0] == "search" {
			if r.Method == http.MethodPost {
				t.handleSearchContacts(w, r)
				return
			}
			t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
			return
		}
		id := segs[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetContact(w, r, id)
		case http.MethodPut:
			t.handleUpdateContact(w, r, id)
		case http.MethodDelete:
			t.handleDeleteContact(w, r, id)
		default:
			t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		}
		return

	case 2:
		contactID, sub := segs[0], segs[1]
		switch sub {
		case "tags":
			switch r.Method {
			case http.MethodGet:
				t.handleListContactTags(w, r, contactID)
			case http.MethodPost:
				t.handleAttachContactTag(w, r, contactID)
			default:
				t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
			}
			return
		case "companies":
			switch r.Method {
			case http.MethodGet:
				t.handleListContactCompanies(w, r, contactID)
			case http.MethodPost:
				t.handleAttachContactCompany(w, r, contactID)
			default:
				t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
			}
			return
		}

	case 3:
		contactID, sub, targetID := segs[0], segs[1], segs[2]
		switch sub {
		case "tags":
			if r.Method == http.MethodDelete {
				t.handleDetachContactTag(w, r, contactID, targetID)
				return
			}
			t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
			return
		case "companies":
			if r.Method == http.MethodDelete {
				t.handleDetachContactCompany(w, r, contactID, targetID)
				return
			}
			t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
			return
		}
	}

	t.writeError(w, r, http.StatusNotFound, "not_found", "Resource Not Found")
}

func (t *Twin) formatContact(rec ContactRecord) map[string]any {
	tagData := make([]map[string]any, 0, len(rec.TagIDs))
	for _, tid := range rec.TagIDs {
		tagData = append(tagData, map[string]any{
			"id":   tid,
			"type": "tag",
			"url":  "/tags/" + tid,
		})
	}
	compData := make([]map[string]any, 0, len(rec.CompanyIDs))
	for _, cid := range rec.CompanyIDs {
		compData = append(compData, map[string]any{
			"id":   cid,
			"type": "company",
			"url":  "/companies/" + cid,
		})
	}
	attrs := rec.CustomAttributes
	if attrs == nil {
		attrs = map[string]any{}
	}
	var owner any
	if rec.OwnerID != "" {
		owner = rec.OwnerID
	}
	var signedUp any
	if rec.SignedUpAt > 0 {
		signedUp = rec.SignedUpAt
	}
	var lastSeen any
	if rec.LastSeenAt > 0 {
		lastSeen = rec.LastSeenAt
	}
	return map[string]any{
		"type":                     "contact",
		"id":                       rec.ID,
		"workspace_id":             rec.WorkspaceID,
		"external_id":              rec.ExternalID,
		"role":                     rec.Role,
		"email":                    rec.Email,
		"phone":                    rec.Phone,
		"name":                     rec.Name,
		"avatar":                   rec.Avatar,
		"owner_id":                 owner,
		"created_at":               rec.CreatedAt,
		"updated_at":               rec.UpdatedAt,
		"signed_up_at":             signedUp,
		"last_seen_at":             lastSeen,
		"unsubscribed_from_emails": rec.UnsubscribedFromEmails,
		"custom_attributes":        attrs,
		"tags": map[string]any{
			"type":        "list",
			"data":        tagData,
			"url":         "/contacts/" + rec.ID + "/tags",
			"total_count": len(tagData),
			"has_more":    false,
		},
		"companies": map[string]any{
			"type":        "list",
			"data":        compData,
			"url":         "/contacts/" + rec.ID + "/companies",
			"total_count": len(compData),
			"has_more":    false,
		},
	}
}

func (t *Twin) listContacts(ctx context.Context) ([]ContactRecord, error) {
	recs, err := t.repo.List(ctx, kindContact)
	if err != nil {
		return nil, err
	}
	out := make([]ContactRecord, 0, len(recs))
	for _, rec := range recs {
		var c ContactRecord
		if err := json.Unmarshal(rec.Payload, &c); err == nil {
			out = append(out, c)
		}
	}
	return out, nil
}

func (t *Twin) handleListContacts(w http.ResponseWriter, r *http.Request) {
	contacts, err := t.listContacts(r.Context())
	if err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to list contacts")
		return
	}
	emailFilter := strings.TrimSpace(r.URL.Query().Get("email"))
	roleFilter := strings.TrimSpace(r.URL.Query().Get("role"))
	filtered := make([]ContactRecord, 0, len(contacts))
	for _, c := range contacts {
		if emailFilter != "" && !strings.EqualFold(c.Email, emailFilter) {
			continue
		}
		if roleFilter != "" && !strings.EqualFold(c.Role, roleFilter) {
			continue
		}
		filtered = append(filtered, c)
	}

	offset, page, perPage := parseListPagination(r)
	paged, hasMore := saasutil.PaginateSlice(filtered, offset, perPage)
	data := make([]map[string]any, 0, len(paged))
	for _, c := range paged {
		data = append(data, t.formatContact(c))
	}
	nextCursor := ""
	if hasMore {
		nextCursor = strconv.Itoa(offset + len(paged))
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"type":        "list",
		"data":        data,
		"total_count": len(filtered),
		"pages":       buildPages(page, perPage, len(filtered), hasMore, nextCursor),
	})
}

func (t *Twin) handleCreateContact(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Role                   string         `json:"role"`
		ExternalID             string         `json:"external_id"`
		Email                  string         `json:"email"`
		Phone                  string         `json:"phone"`
		Name                   string         `json:"name"`
		Avatar                 string         `json:"avatar"`
		OwnerID                string         `json:"owner_id"`
		SignedUpAt             int64          `json:"signed_up_at"`
		LastSeenAt             int64          `json:"last_seen_at"`
		UnsubscribedFromEmails bool           `json:"unsubscribed_from_emails"`
		CustomAttributes       map[string]any `json:"custom_attributes"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		t.writeError(w, r, http.StatusBadRequest, "bad_request", "Invalid JSON request body")
		return
	}

	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role == "" {
		if strings.TrimSpace(req.ExternalID) != "" {
			role = "user"
		} else {
			role = "lead"
		}
	}
	if role != "user" && role != "lead" {
		t.writeError(w, r, http.StatusUnprocessableEntity, "parameter_invalid", "role must be either 'user' or 'lead'")
		return
	}
	email := strings.TrimSpace(req.Email)
	extID := strings.TrimSpace(req.ExternalID)
	if role == "user" && email == "" && extID == "" {
		t.writeError(w, r, http.StatusUnprocessableEntity, "parameter_not_found", "email or external_id is required when role is user")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	existing, err := t.listContacts(ctx)
	if err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to read contacts")
		return
	}
	for _, c := range existing {
		if extID != "" && c.ExternalID == extID {
			t.writeError(w, r, http.StatusConflict, "unique_user_constraint", fmt.Sprintf("A contact matching external_id %q already exists with id=%s", extID, c.ID))
			return
		}
		if role == "user" && email != "" && c.Role == "user" && strings.EqualFold(c.Email, email) {
			t.writeError(w, r, http.StatusConflict, "unique_user_constraint", fmt.Sprintf("A contact matching email %q already exists with id=%s", email, c.ID))
			return
		}
	}

	now := time.Now().Unix()
	app := t.getWorkspaceApp(ctx)
	rec := ContactRecord{
		ID:                     saasutil.RandomID("", 12),
		WorkspaceID:            app.IDCode,
		ExternalID:             extID,
		Role:                   role,
		Email:                  email,
		Phone:                  strings.TrimSpace(req.Phone),
		Name:                   strings.TrimSpace(req.Name),
		Avatar:                 strings.TrimSpace(req.Avatar),
		OwnerID:                strings.TrimSpace(req.OwnerID),
		CreatedAt:              now,
		UpdatedAt:              now,
		SignedUpAt:             req.SignedUpAt,
		LastSeenAt:             req.LastSeenAt,
		UnsubscribedFromEmails: req.UnsubscribedFromEmails,
		CustomAttributes:       cloneMap(req.CustomAttributes),
		TagIDs:                 []string{},
		CompanyIDs:             []string{},
	}
	if err := t.repo.Put(ctx, kindContact, rec.ID, rec); err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to create contact")
		return
	}

	formatted := t.formatContact(rec)
	t.dispatchWebhook(ctx, "contact."+rec.Role+".created", formatted)
	saasutil.WriteJSON(w, http.StatusOK, formatted)
}

func (t *Twin) handleGetContact(w http.ResponseWriter, r *http.Request, id string) {
	var rec ContactRecord
	if err := t.repo.Get(r.Context(), kindContact, id, &rec); err != nil {
		if isNotFound(err) {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Contact Not Found")
			return
		}
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to load contact")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.formatContact(rec))
}

func (t *Twin) handleUpdateContact(w http.ResponseWriter, r *http.Request, id string) {
	var patch map[string]any
	if err := saasutil.DecodeJSON(r, &patch); err != nil {
		t.writeError(w, r, http.StatusBadRequest, "bad_request", "Invalid JSON request body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var rec ContactRecord
	if err := t.repo.Get(ctx, kindContact, id, &rec); err != nil {
		if isNotFound(err) {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Contact Not Found")
			return
		}
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to load contact")
		return
	}

	if v, ok := patch["role"]; ok {
		role := strings.ToLower(strings.TrimSpace(stringifyValue(v)))
		if role != "user" && role != "lead" {
			t.writeError(w, r, http.StatusUnprocessableEntity, "parameter_invalid", "role must be either 'user' or 'lead'")
			return
		}
		rec.Role = role
	}
	if v, ok := patch["external_id"]; ok {
		rec.ExternalID = strings.TrimSpace(stringifyValue(v))
	}
	if v, ok := patch["email"]; ok {
		rec.Email = strings.TrimSpace(stringifyValue(v))
	}
	if v, ok := patch["phone"]; ok {
		rec.Phone = strings.TrimSpace(stringifyValue(v))
	}
	if v, ok := patch["name"]; ok {
		rec.Name = strings.TrimSpace(stringifyValue(v))
	}
	if v, ok := patch["avatar"]; ok {
		rec.Avatar = strings.TrimSpace(stringifyValue(v))
	}
	if v, ok := patch["owner_id"]; ok {
		if v == nil {
			rec.OwnerID = ""
		} else {
			rec.OwnerID = strings.TrimSpace(stringifyValue(v))
		}
	}
	if v, ok := patch["signed_up_at"]; ok {
		if f, ok := toFloat64(v); ok {
			rec.SignedUpAt = int64(f)
		}
	}
	if v, ok := patch["last_seen_at"]; ok {
		if f, ok := toFloat64(v); ok {
			rec.LastSeenAt = int64(f)
		}
	}
	if v, ok := patch["unsubscribed_from_emails"].(bool); ok {
		rec.UnsubscribedFromEmails = v
	}
	if ca, ok := patch["custom_attributes"].(map[string]any); ok {
		rec.CustomAttributes = mergeMaps(rec.CustomAttributes, ca)
	}
	rec.UpdatedAt = time.Now().Unix()

	if err := t.repo.Put(ctx, kindContact, rec.ID, rec); err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to update contact")
		return
	}
	formatted := t.formatContact(rec)
	t.dispatchWebhook(ctx, "contact."+rec.Role+".updated", formatted)
	saasutil.WriteJSON(w, http.StatusOK, formatted)
}

func (t *Twin) handleDeleteContact(w http.ResponseWriter, r *http.Request, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	deleted, err := t.repo.Delete(ctx, kindContact, id)
	if err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to delete contact")
		return
	}
	if !deleted {
		t.writeError(w, r, http.StatusNotFound, "not_found", "Contact Not Found")
		return
	}
	resp := map[string]any{
		"id":      id,
		"object":  "contact",
		"deleted": true,
	}
	t.dispatchWebhook(ctx, "contact.deleted", resp)
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) handleSearchContacts(w http.ResponseWriter, r *http.Request) {
	var req SearchRequest
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		t.writeError(w, r, http.StatusBadRequest, "bad_request", "Invalid JSON search payload")
		return
	}
	if err := validateSearchQuery(req.Query); err != nil {
		t.writeError(w, r, http.StatusBadRequest, "parameter_invalid", err.Error())
		return
	}

	contacts, err := t.listContacts(r.Context())
	if err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to list contacts")
		return
	}

	matched := make([]ContactRecord, 0)
	for _, c := range contacts {
		c := c
		ok := evalSearchQuery(req.Query, func(field string) (any, bool) {
			return resolveContactField(c, field)
		})
		if ok {
			matched = append(matched, c)
		}
	}

	offset, page, perPage := parseSearchPagination(req.Pagination)
	paged, hasMore := saasutil.PaginateSlice(matched, offset, perPage)
	data := make([]map[string]any, 0, len(paged))
	for _, c := range paged {
		data = append(data, t.formatContact(c))
	}
	nextCursor := ""
	if hasMore {
		nextCursor = strconv.Itoa(offset + len(paged))
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"type":        "list",
		"data":        data,
		"total_count": len(matched),
		"pages":       buildPages(page, perPage, len(matched), hasMore, nextCursor),
	})
}

func resolveContactField(c ContactRecord, field string) (any, bool) {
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
	case "workspace_id":
		return c.WorkspaceID, true
	case "external_id":
		return c.ExternalID, c.ExternalID != ""
	case "role":
		return c.Role, true
	case "email":
		return c.Email, c.Email != ""
	case "phone":
		return c.Phone, c.Phone != ""
	case "name":
		return c.Name, c.Name != ""
	case "owner_id":
		return c.OwnerID, c.OwnerID != ""
	case "created_at":
		return c.CreatedAt, true
	case "updated_at":
		return c.UpdatedAt, true
	case "signed_up_at":
		return c.SignedUpAt, c.SignedUpAt > 0
	case "last_seen_at":
		return c.LastSeenAt, c.LastSeenAt > 0
	case "unsubscribed_from_emails":
		return c.UnsubscribedFromEmails, true
	case "tag_id", "tags", "tag_ids":
		return c.TagIDs, true
	case "company_id", "companies", "company_ids":
		return c.CompanyIDs, true
	default:
		if c.CustomAttributes != nil {
			if v, ok := c.CustomAttributes[field]; ok {
				return v, true
			}
		}
		return nil, false
	}
}

func (t *Twin) handleListContactTags(w http.ResponseWriter, r *http.Request, contactID string) {
	ctx := r.Context()
	var contact ContactRecord
	if err := t.repo.Get(ctx, kindContact, contactID, &contact); err != nil {
		if isNotFound(err) {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Contact Not Found")
			return
		}
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to load contact")
		return
	}
	tags := make([]Tag, 0, len(contact.TagIDs))
	for _, tid := range contact.TagIDs {
		var tg Tag
		if err := t.repo.Get(ctx, kindTag, tid, &tg); err == nil {
			tags = append(tags, tg)
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"type": "list",
		"data": tags,
	})
}

func (t *Twin) handleAttachContactTag(w http.ResponseWriter, r *http.Request, contactID string) {
	var req struct {
		ID string `json:"id"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil || strings.TrimSpace(req.ID) == "" {
		t.writeError(w, r, http.StatusBadRequest, "parameter_not_found", "tag id is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var contact ContactRecord
	if err := t.repo.Get(ctx, kindContact, contactID, &contact); err != nil {
		if isNotFound(err) {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Contact Not Found")
			return
		}
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to load contact")
		return
	}

	var tag Tag
	if err := t.repo.Get(ctx, kindTag, strings.TrimSpace(req.ID), &tag); err != nil {
		if isNotFound(err) {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Tag Not Found")
			return
		}
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to load tag")
		return
	}

	if !containsString(contact.TagIDs, tag.ID) {
		contact.TagIDs = append(contact.TagIDs, tag.ID)
		contact.UpdatedAt = time.Now().Unix()
		if err := t.repo.Put(ctx, kindContact, contact.ID, contact); err != nil {
			t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to attach tag")
			return
		}
	}

	t.dispatchWebhook(ctx, "contact."+contact.Role+".tag.created", map[string]any{
		"type":    "contact_tag",
		"contact": t.formatContact(contact),
		"tag":     tag,
	})
	saasutil.WriteJSON(w, http.StatusOK, tag)
}

func (t *Twin) handleDetachContactTag(w http.ResponseWriter, r *http.Request, contactID, tagID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var contact ContactRecord
	if err := t.repo.Get(ctx, kindContact, contactID, &contact); err != nil {
		if isNotFound(err) {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Contact Not Found")
			return
		}
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to load contact")
		return
	}

	var tag Tag
	if err := t.repo.Get(ctx, kindTag, tagID, &tag); err != nil {
		if isNotFound(err) {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Tag Not Found")
			return
		}
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to load tag")
		return
	}

	contact.TagIDs = removeString(contact.TagIDs, tagID)
	contact.UpdatedAt = time.Now().Unix()
	if err := t.repo.Put(ctx, kindContact, contact.ID, contact); err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to detach tag")
		return
	}

	t.dispatchWebhook(ctx, "contact."+contact.Role+".tag.deleted", map[string]any{
		"type":    "contact_tag",
		"contact": t.formatContact(contact),
		"tag":     tag,
	})
	saasutil.WriteJSON(w, http.StatusOK, tag)
}

func (t *Twin) handleListContactCompanies(w http.ResponseWriter, r *http.Request, contactID string) {
	ctx := r.Context()
	var contact ContactRecord
	if err := t.repo.Get(ctx, kindContact, contactID, &contact); err != nil {
		if isNotFound(err) {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Contact Not Found")
			return
		}
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to load contact")
		return
	}
	allContacts, _ := t.listContacts(ctx)
	out := make([]map[string]any, 0, len(contact.CompanyIDs))
	for _, cid := range contact.CompanyIDs {
		var comp CompanyRecord
		if err := t.repo.Get(ctx, kindCompany, cid, &comp); err == nil {
			out = append(out, t.formatCompany(ctx, comp, allContacts))
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"type":        "list",
		"data":        out,
		"total_count": len(out),
	})
}

func (t *Twin) handleAttachContactCompany(w http.ResponseWriter, r *http.Request, contactID string) {
	var req struct {
		ID        string `json:"id"`
		CompanyID string `json:"company_id"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		t.writeError(w, r, http.StatusBadRequest, "bad_request", "Invalid JSON request body")
		return
	}
	lookup := strings.TrimSpace(req.ID)
	if lookup == "" {
		lookup = strings.TrimSpace(req.CompanyID)
	}
	if lookup == "" {
		t.writeError(w, r, http.StatusBadRequest, "parameter_not_found", "company id is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var contact ContactRecord
	if err := t.repo.Get(ctx, kindContact, contactID, &contact); err != nil {
		if isNotFound(err) {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Contact Not Found")
			return
		}
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to load contact")
		return
	}

	comp, found := t.findCompanyByIDOrCompanyID(ctx, lookup)
	if !found {
		t.writeError(w, r, http.StatusNotFound, "not_found", "Company Not Found")
		return
	}

	if !containsString(contact.CompanyIDs, comp.ID) {
		contact.CompanyIDs = append(contact.CompanyIDs, comp.ID)
		contact.UpdatedAt = time.Now().Unix()
		if err := t.repo.Put(ctx, kindContact, contact.ID, contact); err != nil {
			t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to attach company")
			return
		}
	}

	allContacts, _ := t.listContacts(ctx)
	saasutil.WriteJSON(w, http.StatusOK, t.formatCompany(ctx, comp, allContacts))
}

func (t *Twin) handleDetachContactCompany(w http.ResponseWriter, r *http.Request, contactID, companyID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var contact ContactRecord
	if err := t.repo.Get(ctx, kindContact, contactID, &contact); err != nil {
		if isNotFound(err) {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Contact Not Found")
			return
		}
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to load contact")
		return
	}

	comp, found := t.findCompanyByIDOrCompanyID(ctx, companyID)
	if !found {
		t.writeError(w, r, http.StatusNotFound, "not_found", "Company Not Found")
		return
	}

	contact.CompanyIDs = removeString(contact.CompanyIDs, comp.ID)
	contact.UpdatedAt = time.Now().Unix()
	if err := t.repo.Put(ctx, kindContact, contact.ID, contact); err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to detach company")
		return
	}

	allContacts, _ := t.listContacts(ctx)
	saasutil.WriteJSON(w, http.StatusOK, t.formatCompany(ctx, comp, allContacts))
}

// ---------- Companies ----------

func (t *Twin) routeCompanies(w http.ResponseWriter, r *http.Request, segs []string) {
	switch len(segs) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListOrLookupCompanies(w, r)
		case http.MethodPost:
			t.handleUpsertCompany(w, r)
		default:
			t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		}
		return

	case 1:
		id := segs[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetCompany(w, r, id)
		case http.MethodPut:
			t.handleUpdateCompany(w, r, id)
		case http.MethodDelete:
			t.handleDeleteCompany(w, r, id)
		default:
			t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		}
		return

	case 2:
		if segs[1] == "contacts" {
			if r.Method == http.MethodGet {
				t.handleListCompanyContacts(w, r, segs[0])
				return
			}
			t.writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
			return
		}
	}

	t.writeError(w, r, http.StatusNotFound, "not_found", "Resource Not Found")
}

func parseCompanyPlan(v any) *CompanyPlan {
	if v == nil {
		return nil
	}
	switch x := v.(type) {
	case string:
		name := strings.TrimSpace(x)
		if name == "" {
			return nil
		}
		return &CompanyPlan{Type: "plan", Name: name}
	case map[string]any:
		name := saasutil.StringParam(x, "name")
		id := saasutil.StringParam(x, "id")
		if name == "" && id == "" {
			return nil
		}
		return &CompanyPlan{Type: "plan", ID: id, Name: name}
	default:
		return nil
	}
}

func (t *Twin) listCompanies(ctx context.Context) ([]CompanyRecord, error) {
	recs, err := t.repo.List(ctx, kindCompany)
	if err != nil {
		return nil, err
	}
	out := make([]CompanyRecord, 0, len(recs))
	for _, rec := range recs {
		var c CompanyRecord
		if err := json.Unmarshal(rec.Payload, &c); err == nil {
			out = append(out, c)
		}
	}
	return out, nil
}

func (t *Twin) findCompanyByIDOrCompanyID(ctx context.Context, idOrCompID string) (CompanyRecord, bool) {
	var comp CompanyRecord
	if err := t.repo.Get(ctx, kindCompany, idOrCompID, &comp); err == nil {
		return comp, true
	}
	companies, err := t.listCompanies(ctx)
	if err != nil {
		return CompanyRecord{}, false
	}
	for _, c := range companies {
		if c.CompanyID == idOrCompID {
			return c, true
		}
	}
	return CompanyRecord{}, false
}

func (t *Twin) formatCompany(ctx context.Context, c CompanyRecord, contacts []ContactRecord) map[string]any {
	userCount := 0
	for _, ct := range contacts {
		if containsString(ct.CompanyIDs, c.ID) {
			userCount++
		}
	}
	tags := make([]Tag, 0, len(c.TagIDs))
	for _, tid := range c.TagIDs {
		var tg Tag
		if err := t.repo.Get(ctx, kindTag, tid, &tg); err == nil {
			tags = append(tags, tg)
		}
	}
	attrs := c.CustomAttributes
	if attrs == nil {
		attrs = map[string]any{}
	}
	out := map[string]any{
		"type":              "company",
		"id":                c.ID,
		"company_id":        c.CompanyID,
		"app_id":            c.AppID,
		"name":              c.Name,
		"created_at":        c.CreatedAt,
		"updated_at":        c.UpdatedAt,
		"monthly_spend":     c.MonthlySpend,
		"session_count":     c.SessionCount,
		"user_count":        userCount,
		"size":              c.Size,
		"website":           c.Website,
		"industry":          c.Industry,
		"custom_attributes": attrs,
		"tags": map[string]any{
			"type": "tag.list",
			"tags": tags,
		},
	}
	if c.RemoteCreatedAt > 0 {
		out["remote_created_at"] = c.RemoteCreatedAt
	}
	if c.Plan != nil {
		out["plan"] = c.Plan
	}
	return out
}

func (t *Twin) handleListOrLookupCompanies(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	companies, err := t.listCompanies(ctx)
	if err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to list companies")
		return
	}
	contacts, _ := t.listContacts(ctx)

	// Per Intercom API v2 docs: GET /companies?company_id=... or ?name=... returns a single company.
	if qCompID := strings.TrimSpace(r.URL.Query().Get("company_id")); qCompID != "" {
		for _, c := range companies {
			if c.CompanyID == qCompID {
				saasutil.WriteJSON(w, http.StatusOK, t.formatCompany(ctx, c, contacts))
				return
			}
		}
		t.writeError(w, r, http.StatusNotFound, "not_found", "Company Not Found")
		return
	}
	if qName := strings.TrimSpace(r.URL.Query().Get("name")); qName != "" {
		for _, c := range companies {
			if strings.EqualFold(c.Name, qName) {
				saasutil.WriteJSON(w, http.StatusOK, t.formatCompany(ctx, c, contacts))
				return
			}
		}
		t.writeError(w, r, http.StatusNotFound, "not_found", "Company Not Found")
		return
	}

	offset, page, perPage := parseListPagination(r)
	paged, hasMore := saasutil.PaginateSlice(companies, offset, perPage)
	data := make([]map[string]any, 0, len(paged))
	for _, c := range paged {
		data = append(data, t.formatCompany(ctx, c, contacts))
	}
	nextCursor := ""
	if hasMore {
		nextCursor = strconv.Itoa(offset + len(paged))
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"type":        "list",
		"data":        data,
		"total_count": len(companies),
		"pages":       buildPages(page, perPage, len(companies), hasMore, nextCursor),
	})
}

func (t *Twin) handleUpsertCompany(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		t.writeError(w, r, http.StatusBadRequest, "bad_request", "Invalid JSON request body")
		return
	}

	compID := saasutil.StringParam(body, "company_id")
	name := saasutil.StringParam(body, "name")
	if compID == "" && name == "" {
		t.writeError(w, r, http.StatusBadRequest, "parameter_not_found", "company_id or name is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	now := time.Now().Unix()

	// Intercom POST /companies upserts by company_id when company_id already exists.
	var existing *CompanyRecord
	if compID != "" {
		companies, err := t.listCompanies(ctx)
		if err != nil {
			t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to read companies")
			return
		}
		for i := range companies {
			if companies[i].CompanyID == compID {
				existing = &companies[i]
				break
			}
		}
	}

	var rec CompanyRecord
	isUpdate := false
	if existing != nil {
		rec = *existing
		isUpdate = true
	} else {
		app := t.getWorkspaceApp(ctx)
		id := saasutil.RandomID("", 12)
		if compID == "" {
			compID = id
		}
		rec = CompanyRecord{
			ID:               id,
			CompanyID:        compID,
			AppID:            app.IDCode,
			CreatedAt:        now,
			CustomAttributes: map[string]any{},
			TagIDs:           []string{},
		}
	}

	applyCompanyPatch(&rec, body)
	rec.UpdatedAt = now

	if err := t.repo.Put(ctx, kindCompany, rec.ID, rec); err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to save company")
		return
	}

	contacts, _ := t.listContacts(ctx)
	formatted := t.formatCompany(ctx, rec, contacts)
	if isUpdate {
		t.dispatchWebhook(ctx, "company.updated", formatted)
	} else {
		t.dispatchWebhook(ctx, "company.created", formatted)
	}
	saasutil.WriteJSON(w, http.StatusOK, formatted)
}

func applyCompanyPatch(rec *CompanyRecord, body map[string]any) {
	if v, ok := body["name"]; ok {
		rec.Name = strings.TrimSpace(stringifyValue(v))
	}
	if v, ok := body["company_id"]; ok {
		if s := strings.TrimSpace(stringifyValue(v)); s != "" {
			rec.CompanyID = s
		}
	}
	if v, ok := body["website"]; ok {
		rec.Website = strings.TrimSpace(stringifyValue(v))
	}
	if v, ok := body["industry"]; ok {
		rec.Industry = strings.TrimSpace(stringifyValue(v))
	}
	if v, ok := body["monthly_spend"]; ok {
		if f, ok := toFloat64(v); ok {
			rec.MonthlySpend = int64(f)
		}
	}
	if v, ok := body["session_count"]; ok {
		if f, ok := toFloat64(v); ok {
			rec.SessionCount = int64(f)
		}
	}
	if v, ok := body["size"]; ok {
		if f, ok := toFloat64(v); ok {
			rec.Size = int(f)
		}
	}
	if v, ok := body["remote_created_at"]; ok {
		if f, ok := toFloat64(v); ok {
			rec.RemoteCreatedAt = int64(f)
		}
	}
	if v, ok := body["plan"]; ok {
		rec.Plan = parseCompanyPlan(v)
	}
	if ca, ok := body["custom_attributes"].(map[string]any); ok {
		rec.CustomAttributes = mergeMaps(rec.CustomAttributes, ca)
	}
}

func (t *Twin) handleGetCompany(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	var comp CompanyRecord
	if err := t.repo.Get(ctx, kindCompany, id, &comp); err != nil {
		if isNotFound(err) {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Company Not Found")
			return
		}
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to load company")
		return
	}
	contacts, _ := t.listContacts(ctx)
	saasutil.WriteJSON(w, http.StatusOK, t.formatCompany(ctx, comp, contacts))
}

func (t *Twin) handleUpdateCompany(w http.ResponseWriter, r *http.Request, id string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		t.writeError(w, r, http.StatusBadRequest, "bad_request", "Invalid JSON request body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var comp CompanyRecord
	if err := t.repo.Get(ctx, kindCompany, id, &comp); err != nil {
		if isNotFound(err) {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Company Not Found")
			return
		}
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to load company")
		return
	}

	applyCompanyPatch(&comp, body)
	comp.UpdatedAt = time.Now().Unix()
	if err := t.repo.Put(ctx, kindCompany, comp.ID, comp); err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to update company")
		return
	}

	contacts, _ := t.listContacts(ctx)
	formatted := t.formatCompany(ctx, comp, contacts)
	t.dispatchWebhook(ctx, "company.updated", formatted)
	saasutil.WriteJSON(w, http.StatusOK, formatted)
}

func (t *Twin) handleDeleteCompany(w http.ResponseWriter, r *http.Request, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	deleted, err := t.repo.Delete(ctx, kindCompany, id)
	if err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to delete company")
		return
	}
	if !deleted {
		t.writeError(w, r, http.StatusNotFound, "not_found", "Company Not Found")
		return
	}

	// Clean up references from contacts.
	if contacts, err := t.listContacts(ctx); err == nil {
		for _, ct := range contacts {
			if containsString(ct.CompanyIDs, id) {
				ct.CompanyIDs = removeString(ct.CompanyIDs, id)
				_ = t.repo.Put(ctx, kindContact, ct.ID, ct)
			}
		}
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"id":      id,
		"object":  "company",
		"deleted": true,
	})
}

func (t *Twin) handleListCompanyContacts(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	var comp CompanyRecord
	if err := t.repo.Get(ctx, kindCompany, id, &comp); err != nil {
		if isNotFound(err) {
			t.writeError(w, r, http.StatusNotFound, "not_found", "Company Not Found")
			return
		}
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to load company")
		return
	}

	allContacts, err := t.listContacts(ctx)
	if err != nil {
		t.writeError(w, r, http.StatusInternalServerError, "server_error", "Failed to list contacts")
		return
	}
	matched := make([]ContactRecord, 0)
	for _, ct := range allContacts {
		if containsString(ct.CompanyIDs, comp.ID) {
			matched = append(matched, ct)
		}
	}

	offset, page, perPage := parseListPagination(r)
	paged, hasMore := saasutil.PaginateSlice(matched, offset, perPage)
	data := make([]map[string]any, 0, len(paged))
	for _, c := range paged {
		data = append(data, t.formatContact(c))
	}
	nextCursor := ""
	if hasMore {
		nextCursor = strconv.Itoa(offset + len(paged))
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"type":        "list",
		"data":        data,
		"total_count": len(matched),
		"pages":       buildPages(page, perPage, len(matched), hasMore, nextCursor),
	})
}

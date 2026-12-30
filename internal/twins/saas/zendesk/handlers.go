package zendesk

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// routeAPIv2 dispatches authenticated /api/v2/* routes.
func (t *Twin) routeAPIv2(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, subPath string) {
	switch {
	// Users
	case subPath == "/users/me.json":
		t.handleUsersMe(w, r, cred)
		return
	case subPath == "/users.json":
		t.handleUsersCollection(w, r)
		return
	case strings.HasPrefix(subPath, "/users/") && strings.HasSuffix(subPath, ".json"):
		idStr := strings.TrimSuffix(strings.TrimPrefix(subPath, "/users/"), ".json")
		if !strings.Contains(idStr, "/") {
			t.handleUserItem(w, r, idStr)
			return
		}

	// Organizations
	case subPath == "/organizations.json":
		t.handleOrganizationsCollection(w, r)
		return
	case strings.HasPrefix(subPath, "/organizations/") && strings.HasSuffix(subPath, ".json"):
		idStr := strings.TrimSuffix(strings.TrimPrefix(subPath, "/organizations/"), ".json")
		if !strings.Contains(idStr, "/") {
			t.handleOrganizationItem(w, r, idStr)
			return
		}

	// Tickets & Comments
	case subPath == "/tickets.json":
		t.handleTicketsCollection(w, r, cred)
		return
	case strings.HasPrefix(subPath, "/tickets/") && strings.HasSuffix(subPath, "/comments.json"):
		idStr := strings.TrimSuffix(strings.TrimPrefix(subPath, "/tickets/"), "/comments.json")
		if !strings.Contains(idStr, "/") {
			t.handleTicketComments(w, r, idStr)
			return
		}
	case strings.HasPrefix(subPath, "/tickets/") && strings.HasSuffix(subPath, ".json"):
		idStr := strings.TrimSuffix(strings.TrimPrefix(subPath, "/tickets/"), ".json")
		if !strings.Contains(idStr, "/") {
			t.handleTicketItem(w, r, cred, idStr)
			return
		}

	// Search
	case subPath == "/search.json":
		t.handleSearch(w, r)
		return

	// Webhooks (official Zendesk Webhooks API does not use .json, tolerate optional .json)
	case subPath == "/webhooks" || subPath == "/webhooks.json":
		t.handleWebhooksCollection(w, r, cred)
		return
	case strings.HasPrefix(subPath, "/webhooks/"):
		rest := strings.TrimPrefix(subPath, "/webhooks/")
		if strings.HasSuffix(rest, "/signing_secret") {
			id := strings.TrimSuffix(rest, "/signing_secret")
			if id != "" && !strings.Contains(id, "/") {
				t.handleWebhookSigningSecret(w, r, id)
				return
			}
		}
		id := strings.TrimSuffix(rest, ".json")
		if id != "" && !strings.Contains(id, "/") {
			t.handleWebhookItem(w, r, cred, id)
			return
		}
	}

	writeNotFound(w)
}

func paginateList[T any](r *http.Request, items []T) ([]T, int) {
	total := len(items)
	perPage := saasutil.IntQuery(r, "per_page", 100, 100)
	if perPage <= 0 {
		perPage = 100
	}
	page := saasutil.IntQuery(r, "page", 1, 100000)
	if page <= 0 {
		page = 1
	}
	offset := (page - 1) * perPage
	paged, _ := saasutil.PaginateSlice(items, offset, perPage)
	return paged, total
}

// ---------- Users ----------

func (t *Twin) handleUsersMe(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	if r.Method != http.MethodGet {
		writeBadRequest(w, "method not allowed")
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	u := t.resolveActorLocked(r.Context(), cred)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (t *Twin) handleUsersCollection(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		defer t.mu.Unlock()
		t.ensureAdminUserLocked(r.Context(), store.NowUTC())
		users, err := t.listUsersLocked(r.Context())
		if err != nil {
			writeBadRequest(w, err.Error())
			return
		}

		q := r.URL.Query()
		roleFilter := strings.ToLower(strings.TrimSpace(q.Get("role")))
		rolesFilter := q["role[]"]
		extFilter := strings.TrimSpace(q.Get("external_id"))
		emailFilter := strings.TrimSpace(q.Get("email"))

		filtered := make([]User, 0, len(users))
		for _, u := range users {
			if roleFilter != "" && !strings.EqualFold(u.Role, roleFilter) {
				continue
			}
			if len(rolesFilter) > 0 {
				matched := false
				for _, rf := range rolesFilter {
					if strings.EqualFold(u.Role, strings.TrimSpace(rf)) {
						matched = true
						break
					}
				}
				if !matched {
					continue
				}
			}
			if extFilter != "" && u.ExternalID != extFilter {
				continue
			}
			if emailFilter != "" && !strings.EqualFold(u.Email, emailFilter) {
				continue
			}
			filtered = append(filtered, u)
		}

		paged, total := paginateList(r, filtered)
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"users":         paged,
			"count":         total,
			"next_page":     nil,
			"previous_page": nil,
		})

	case http.MethodPost:
		var req struct {
			User *struct {
				Name           string         `json:"name"`
				Email          string         `json:"email"`
				Role           string         `json:"role"`
				OrganizationID *int64         `json:"organization_id"`
				Phone          string         `json:"phone"`
				Verified       *bool          `json:"verified"`
				Suspended      *bool          `json:"suspended"`
				Active         *bool          `json:"active"`
				ExternalID     string         `json:"external_id"`
				Tags           []string       `json:"tags"`
				Notes          string         `json:"notes"`
				Details        string         `json:"details"`
				TimeZone       string         `json:"time_zone"`
				Locale         string         `json:"locale"`
				UserFields     map[string]any `json:"user_fields"`
			} `json:"user"`
		}
		if err := saasutil.DecodeJSON(r, &req); err != nil || req.User == nil {
			writeBadRequest(w, "invalid user payload")
			return
		}
		in := req.User
		name := strings.TrimSpace(in.Name)
		if name == "" {
			writeValidationError(w, "name", "BlankValue", "Name: cannot be blank")
			return
		}
		role := strings.ToLower(strings.TrimSpace(in.Role))
		if role == "" {
			role = "end-user"
		}
		if !isValidUserRole(role) {
			writeValidationError(w, "role", "InvalidValue", "Role: must be end-user, agent, or admin")
			return
		}
		email := strings.TrimSpace(in.Email)

		t.mu.Lock()
		defer t.mu.Unlock()
		ctx := r.Context()

		if email != "" {
			existing, _ := t.listUsersLocked(ctx)
			for _, ex := range existing {
				if strings.EqualFold(ex.Email, email) {
					writeValidationError(w, "email", "DuplicateValue", fmt.Sprintf("Email: %s is already being used by another user", email))
					return
				}
			}
		}

		counters := t.loadCountersLocked(ctx)
		id := counters.NextUserID
		counters.NextUserID++
		now := store.NowUTC()

		verified := true
		if in.Verified != nil {
			verified = *in.Verified
		}
		active := true
		if in.Active != nil {
			active = *in.Active
		}
		suspended := false
		if in.Suspended != nil {
			suspended = *in.Suspended
		}
		tz := strings.TrimSpace(in.TimeZone)
		if tz == "" {
			tz = "UTC"
		}
		loc := strings.TrimSpace(in.Locale)
		if loc == "" {
			loc = "en-US"
		}

		u := User{
			ID:             id,
			URL:            t.userURL(id),
			Name:           name,
			Email:          email,
			CreatedAt:      now,
			UpdatedAt:      now,
			TimeZone:       tz,
			Locale:         loc,
			Phone:          strings.TrimSpace(in.Phone),
			OrganizationID: in.OrganizationID,
			Role:           role,
			Verified:       verified,
			Active:         active,
			Suspended:      suspended,
			ExternalID:     strings.TrimSpace(in.ExternalID),
			Tags:           normalizeTags(in.Tags),
			Notes:          in.Notes,
			Details:        in.Details,
			UserFields:     in.UserFields,
		}

		if err := t.repo.Put(ctx, kindUser, strconv.FormatInt(u.ID, 10), u); err != nil {
			writeBadRequest(w, err.Error())
			return
		}
		_ = t.saveCountersLocked(ctx, counters)

		t.dispatchWebhookLocked(ctx, "zen:event-type:user.created", fmt.Sprintf("zen:user:%d", u.ID), u, map[string]any{"user": u}, nil)
		saasutil.WriteJSON(w, http.StatusCreated, map[string]any{"user": u})

	default:
		writeBadRequest(w, "method not allowed")
	}
}

func (t *Twin) handleUserItem(w http.ResponseWriter, r *http.Request, idStr string) {
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeNotFound(w)
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()
	if id == DefaultAdminUserID {
		t.ensureAdminUserLocked(ctx, store.NowUTC())
	}

	u, err := t.getUserLocked(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		writeNotFound(w)
		return
	}
	if err != nil {
		writeBadRequest(w, err.Error())
		return
	}

	switch r.Method {
	case http.MethodGet:
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"user": u})

	case http.MethodPut:
		var req struct {
			User *struct {
				Name           *string        `json:"name"`
				Email          *string        `json:"email"`
				Role           *string        `json:"role"`
				OrganizationID *int64         `json:"organization_id"`
				Phone          *string        `json:"phone"`
				Verified       *bool          `json:"verified"`
				Active         *bool          `json:"active"`
				Suspended      *bool          `json:"suspended"`
				ExternalID     *string        `json:"external_id"`
				Tags           []string       `json:"tags"`
				Notes          *string        `json:"notes"`
				Details        *string        `json:"details"`
				TimeZone       *string        `json:"time_zone"`
				Locale         *string        `json:"locale"`
				UserFields     map[string]any `json:"user_fields"`
			} `json:"user"`
		}
		if err := saasutil.DecodeJSON(r, &req); err != nil || req.User == nil {
			writeBadRequest(w, "invalid user payload")
			return
		}
		in := req.User
		if in.Name != nil {
			n := strings.TrimSpace(*in.Name)
			if n == "" {
				writeValidationError(w, "name", "BlankValue", "Name: cannot be blank")
				return
			}
			u.Name = n
		}
		if in.Email != nil {
			em := strings.TrimSpace(*in.Email)
			if em != "" && !strings.EqualFold(em, u.Email) {
				existing, _ := t.listUsersLocked(ctx)
				for _, ex := range existing {
					if ex.ID != u.ID && strings.EqualFold(ex.Email, em) {
						writeValidationError(w, "email", "DuplicateValue", fmt.Sprintf("Email: %s is already being used by another user", em))
						return
					}
				}
			}
			u.Email = em
		}
		if in.Role != nil {
			role := strings.ToLower(strings.TrimSpace(*in.Role))
			if !isValidUserRole(role) {
				writeValidationError(w, "role", "InvalidValue", "Role: must be end-user, agent, or admin")
				return
			}
			u.Role = role
		}
		if in.OrganizationID != nil {
			orgID := *in.OrganizationID
			u.OrganizationID = &orgID
		}
		if in.Phone != nil {
			u.Phone = strings.TrimSpace(*in.Phone)
		}
		if in.Verified != nil {
			u.Verified = *in.Verified
		}
		if in.Active != nil {
			u.Active = *in.Active
		}
		if in.Suspended != nil {
			u.Suspended = *in.Suspended
		}
		if in.ExternalID != nil {
			u.ExternalID = strings.TrimSpace(*in.ExternalID)
		}
		if in.Tags != nil {
			u.Tags = normalizeTags(in.Tags)
		}
		if in.Notes != nil {
			u.Notes = *in.Notes
		}
		if in.Details != nil {
			u.Details = *in.Details
		}
		if in.TimeZone != nil {
			u.TimeZone = strings.TrimSpace(*in.TimeZone)
		}
		if in.Locale != nil {
			u.Locale = strings.TrimSpace(*in.Locale)
		}
		if in.UserFields != nil {
			u.UserFields = in.UserFields
		}
		u.UpdatedAt = store.NowUTC()

		if err := t.repo.Put(ctx, kindUser, strconv.FormatInt(u.ID, 10), u); err != nil {
			writeBadRequest(w, err.Error())
			return
		}
		t.dispatchWebhookLocked(ctx, "zen:event-type:user.updated", fmt.Sprintf("zen:user:%d", u.ID), u, map[string]any{"user": u}, nil)
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"user": u})

	case http.MethodDelete:
		_, _ = t.repo.Delete(ctx, kindUser, strconv.FormatInt(u.ID, 10))
		u.Active = false
		u.UpdatedAt = store.NowUTC()
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"user": u})

	default:
		writeBadRequest(w, "method not allowed")
	}
}

// ---------- Organizations ----------

func (t *Twin) handleOrganizationsCollection(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		defer t.mu.Unlock()
		orgs, err := t.listOrganizationsLocked(r.Context())
		if err != nil {
			writeBadRequest(w, err.Error())
			return
		}
		extFilter := strings.TrimSpace(r.URL.Query().Get("external_id"))
		nameFilter := strings.TrimSpace(r.URL.Query().Get("name"))
		filtered := make([]Organization, 0, len(orgs))
		for _, o := range orgs {
			if extFilter != "" && o.ExternalID != extFilter {
				continue
			}
			if nameFilter != "" && !strings.EqualFold(o.Name, nameFilter) {
				continue
			}
			filtered = append(filtered, o)
		}
		paged, total := paginateList(r, filtered)
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"organizations": paged,
			"count":         total,
			"next_page":     nil,
			"previous_page": nil,
		})

	case http.MethodPost:
		var req struct {
			Organization *struct {
				Name               string         `json:"name"`
				ExternalID         string         `json:"external_id"`
				DomainNames        []string       `json:"domain_names"`
				Details            string         `json:"details"`
				Notes              string         `json:"notes"`
				GroupID            *int64         `json:"group_id"`
				SharedTickets      bool           `json:"shared_tickets"`
				SharedComments     bool           `json:"shared_comments"`
				Tags               []string       `json:"tags"`
				OrganizationFields map[string]any `json:"organization_fields"`
			} `json:"organization"`
		}
		if err := saasutil.DecodeJSON(r, &req); err != nil || req.Organization == nil {
			writeBadRequest(w, "invalid organization payload")
			return
		}
		in := req.Organization
		name := strings.TrimSpace(in.Name)
		if name == "" {
			writeValidationError(w, "name", "BlankValue", "Name: cannot be blank")
			return
		}

		t.mu.Lock()
		defer t.mu.Unlock()
		ctx := r.Context()

		existing, _ := t.listOrganizationsLocked(ctx)
		for _, ex := range existing {
			if strings.EqualFold(ex.Name, name) {
				writeValidationError(w, "name", "DuplicateValue", fmt.Sprintf("Name: %s has already been taken", name))
				return
			}
		}

		counters := t.loadCountersLocked(ctx)
		id := counters.NextOrgID
		counters.NextOrgID++
		now := store.NowUTC()

		org := Organization{
			ID:                 id,
			URL:                t.orgURL(id),
			ExternalID:         strings.TrimSpace(in.ExternalID),
			Name:               name,
			CreatedAt:          now,
			UpdatedAt:          now,
			DomainNames:        normalizeStringSlice(in.DomainNames),
			Details:            in.Details,
			Notes:              in.Notes,
			GroupID:            in.GroupID,
			SharedTickets:      in.SharedTickets,
			SharedComments:     in.SharedComments,
			Tags:               normalizeTags(in.Tags),
			OrganizationFields: in.OrganizationFields,
		}

		if err := t.repo.Put(ctx, kindOrganization, strconv.FormatInt(org.ID, 10), org); err != nil {
			writeBadRequest(w, err.Error())
			return
		}
		_ = t.saveCountersLocked(ctx, counters)

		t.dispatchWebhookLocked(ctx, "zen:event-type:organization.created", fmt.Sprintf("zen:organization:%d", org.ID), org, map[string]any{"organization": org}, nil)
		saasutil.WriteJSON(w, http.StatusCreated, map[string]any{"organization": org})

	default:
		writeBadRequest(w, "method not allowed")
	}
}

func (t *Twin) handleOrganizationItem(w http.ResponseWriter, r *http.Request, idStr string) {
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeNotFound(w)
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	org, err := t.getOrganizationLocked(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		writeNotFound(w)
		return
	}
	if err != nil {
		writeBadRequest(w, err.Error())
		return
	}

	switch r.Method {
	case http.MethodGet:
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"organization": org})

	case http.MethodPut:
		var req struct {
			Organization *struct {
				Name               *string        `json:"name"`
				ExternalID         *string        `json:"external_id"`
				DomainNames        []string       `json:"domain_names"`
				Details            *string        `json:"details"`
				Notes              *string        `json:"notes"`
				GroupID            *int64         `json:"group_id"`
				SharedTickets      *bool          `json:"shared_tickets"`
				SharedComments     *bool          `json:"shared_comments"`
				Tags               []string       `json:"tags"`
				OrganizationFields map[string]any `json:"organization_fields"`
			} `json:"organization"`
		}
		if err := saasutil.DecodeJSON(r, &req); err != nil || req.Organization == nil {
			writeBadRequest(w, "invalid organization payload")
			return
		}
		in := req.Organization
		if in.Name != nil {
			n := strings.TrimSpace(*in.Name)
			if n == "" {
				writeValidationError(w, "name", "BlankValue", "Name: cannot be blank")
				return
			}
			if !strings.EqualFold(n, org.Name) {
				existing, _ := t.listOrganizationsLocked(ctx)
				for _, ex := range existing {
					if ex.ID != org.ID && strings.EqualFold(ex.Name, n) {
						writeValidationError(w, "name", "DuplicateValue", fmt.Sprintf("Name: %s has already been taken", n))
						return
					}
				}
			}
			org.Name = n
		}
		if in.ExternalID != nil {
			org.ExternalID = strings.TrimSpace(*in.ExternalID)
		}
		if in.DomainNames != nil {
			org.DomainNames = normalizeStringSlice(in.DomainNames)
		}
		if in.Details != nil {
			org.Details = *in.Details
		}
		if in.Notes != nil {
			org.Notes = *in.Notes
		}
		if in.GroupID != nil {
			gid := *in.GroupID
			org.GroupID = &gid
		}
		if in.SharedTickets != nil {
			org.SharedTickets = *in.SharedTickets
		}
		if in.SharedComments != nil {
			org.SharedComments = *in.SharedComments
		}
		if in.Tags != nil {
			org.Tags = normalizeTags(in.Tags)
		}
		if in.OrganizationFields != nil {
			org.OrganizationFields = in.OrganizationFields
		}
		org.UpdatedAt = store.NowUTC()

		if err := t.repo.Put(ctx, kindOrganization, strconv.FormatInt(org.ID, 10), org); err != nil {
			writeBadRequest(w, err.Error())
			return
		}
		t.dispatchWebhookLocked(ctx, "zen:event-type:organization.updated", fmt.Sprintf("zen:organization:%d", org.ID), org, map[string]any{"organization": org}, nil)
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"organization": org})

	case http.MethodDelete:
		_, _ = t.repo.Delete(ctx, kindOrganization, strconv.FormatInt(org.ID, 10))
		w.WriteHeader(http.StatusNoContent)

	default:
		writeBadRequest(w, "method not allowed")
	}
}

// ---------- Tickets & Comments ----------

type commentInput struct {
	Body      string `json:"body"`
	HTMLBody  string `json:"html_body"`
	PlainBody string `json:"plain_body"`
	Public    *bool  `json:"public"`
	AuthorID  int64  `json:"author_id"`
}

func (t *Twin) handleTicketsCollection(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		defer t.mu.Unlock()
		tickets, err := t.listTicketsLocked(r.Context())
		if err != nil {
			writeBadRequest(w, err.Error())
			return
		}
		q := r.URL.Query()
		statusFilter := strings.ToLower(strings.TrimSpace(q.Get("status")))
		priorityFilter := strings.ToLower(strings.TrimSpace(q.Get("priority")))
		externalIDFilter := strings.TrimSpace(q.Get("external_id"))

		filtered := make([]Ticket, 0, len(tickets))
		for _, tk := range tickets {
			if statusFilter != "" && !strings.EqualFold(tk.Status, statusFilter) {
				continue
			}
			if priorityFilter != "" && !strings.EqualFold(tk.Priority, priorityFilter) {
				continue
			}
			if externalIDFilter != "" && tk.ExternalID != externalIDFilter {
				continue
			}
			filtered = append(filtered, tk)
		}

		paged, total := paginateList(r, filtered)
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"tickets":       paged,
			"count":         total,
			"next_page":     nil,
			"previous_page": nil,
		})

	case http.MethodPost:
		var req struct {
			Ticket *struct {
				Subject        string        `json:"subject"`
				Description    string        `json:"description"`
				Status         string        `json:"status"`
				Priority       string        `json:"priority"`
				Type           string        `json:"type"`
				ExternalID     string        `json:"external_id"`
				Recipient      string        `json:"recipient"`
				RequesterID    int64         `json:"requester_id"`
				SubmitterID    int64         `json:"submitter_id"`
				AssigneeID     *int64        `json:"assignee_id"`
				OrganizationID *int64        `json:"organization_id"`
				GroupID        *int64        `json:"group_id"`
				Tags           []string      `json:"tags"`
				CustomFields   []CustomField `json:"custom_fields"`
				Comment        *commentInput `json:"comment"`
				Requester      *struct {
					Name  string `json:"name"`
					Email string `json:"email"`
				} `json:"requester"`
			} `json:"ticket"`
		}
		if err := saasutil.DecodeJSON(r, &req); err != nil || req.Ticket == nil {
			writeBadRequest(w, "invalid ticket payload")
			return
		}
		in := req.Ticket

		status := strings.ToLower(strings.TrimSpace(in.Status))
		if status == "" {
			status = "new"
		}
		if !isValidTicketStatus(status) {
			writeValidationError(w, "status", "InvalidValue", "Status: must be one of new, open, pending, hold, solved, closed")
			return
		}
		priority := strings.ToLower(strings.TrimSpace(in.Priority))
		if !isValidTicketPriority(priority) {
			writeValidationError(w, "priority", "InvalidValue", "Priority: must be one of low, normal, high, urgent")
			return
		}
		tkType := strings.ToLower(strings.TrimSpace(in.Type))
		if !isValidTicketType(tkType) {
			writeValidationError(w, "type", "InvalidValue", "Type: must be one of problem, incident, question, task")
			return
		}

		commentBody := ""
		if in.Comment != nil {
			commentBody = strings.TrimSpace(in.Comment.Body)
			if commentBody == "" {
				commentBody = strings.TrimSpace(in.Comment.HTMLBody)
			}
		}
		desc := strings.TrimSpace(in.Description)
		if desc == "" {
			desc = commentBody
		}
		subject := strings.TrimSpace(in.Subject)
		if subject == "" && desc == "" {
			writeValidationError(w, "description", "BlankValue", "Description: cannot be blank")
			return
		}

		t.mu.Lock()
		defer t.mu.Unlock()
		ctx := r.Context()
		now := store.NowUTC()
		counters := t.loadCountersLocked(ctx)
		actor := t.resolveActorLocked(ctx, cred)

		requesterID := in.RequesterID
		orgID := in.OrganizationID
		if requesterID == 0 && in.Requester != nil && strings.TrimSpace(in.Requester.Email) != "" {
			requesterID = t.findOrCreateRequesterLocked(ctx, &counters, in.Requester.Name, in.Requester.Email, now)
		}
		if requesterID == 0 {
			requesterID = actor.ID
		}
		if orgID == nil {
			if reqUser, err := t.getUserLocked(ctx, requesterID); err == nil && reqUser.OrganizationID != nil {
				oid := *reqUser.OrganizationID
				orgID = &oid
			}
		}
		submitterID := in.SubmitterID
		if submitterID == 0 {
			submitterID = actor.ID
		}

		id := counters.NextTicketID
		counters.NextTicketID++

		customFields := in.CustomFields
		if customFields == nil {
			customFields = []CustomField{}
		}

		tk := Ticket{
			ID:             id,
			URL:            t.ticketURL(id),
			ExternalID:     strings.TrimSpace(in.ExternalID),
			Type:           tkType,
			Subject:        subject,
			RawSubject:     subject,
			Description:    desc,
			Priority:       priority,
			Status:         status,
			Recipient:      strings.TrimSpace(in.Recipient),
			RequesterID:    requesterID,
			SubmitterID:    submitterID,
			AssigneeID:     in.AssigneeID,
			OrganizationID: orgID,
			GroupID:        in.GroupID,
			Tags:           normalizeTags(in.Tags),
			CustomFields:   customFields,
			CreatedAt:      now,
			UpdatedAt:      now,
		}

		if err := t.repo.Put(ctx, kindTicket, strconv.FormatInt(tk.ID, 10), tk); err != nil {
			writeBadRequest(w, err.Error())
			return
		}

		var createdComment *TicketComment
		if in.Comment != nil && commentBody != "" {
			c := t.appendCommentLocked(ctx, &counters, tk.ID, actor.ID, *in.Comment, now)
			createdComment = &c
		} else if desc != "" {
			pub := true
			c := t.appendCommentLocked(ctx, &counters, tk.ID, requesterID, commentInput{
				Body:     desc,
				Public:   &pub,
				AuthorID: requesterID,
			}, now)
			createdComment = &c
		}

		_ = t.saveCountersLocked(ctx, counters)

		extra := map[string]any{"ticket": tk}
		if createdComment != nil {
			extra["comment"] = createdComment
		}
		t.dispatchWebhookLocked(ctx, "zen:event-type:ticket.created", fmt.Sprintf("zen:ticket:%d", tk.ID), tk, extra, nil)

		saasutil.WriteJSON(w, http.StatusCreated, map[string]any{
			"ticket": tk,
		})

	default:
		writeBadRequest(w, "method not allowed")
	}
}

func (t *Twin) handleTicketItem(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, idStr string) {
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeNotFound(w)
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	tk, err := t.getTicketLocked(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		writeNotFound(w)
		return
	}
	if err != nil {
		writeBadRequest(w, err.Error())
		return
	}

	switch r.Method {
	case http.MethodGet:
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"ticket": tk})

	case http.MethodPut:
		var req struct {
			Ticket *struct {
				Subject        *string       `json:"subject"`
				Status         *string       `json:"status"`
				Priority       *string       `json:"priority"`
				Type           *string       `json:"type"`
				ExternalID     *string       `json:"external_id"`
				Recipient      *string       `json:"recipient"`
				RequesterID    *int64        `json:"requester_id"`
				AssigneeID     *int64        `json:"assignee_id"`
				OrganizationID *int64        `json:"organization_id"`
				GroupID        *int64        `json:"group_id"`
				Tags           []string      `json:"tags"`
				AdditionalTags []string      `json:"additional_tags"`
				RemoveTags     []string      `json:"remove_tags"`
				CustomFields   []CustomField `json:"custom_fields"`
				Comment        *commentInput `json:"comment"`
			} `json:"ticket"`
		}
		if err := saasutil.DecodeJSON(r, &req); err != nil || req.Ticket == nil {
			writeBadRequest(w, "invalid ticket payload")
			return
		}
		in := req.Ticket
		prevStatus := tk.Status

		if in.Status != nil {
			st := strings.ToLower(strings.TrimSpace(*in.Status))
			if !isValidTicketStatus(st) {
				writeValidationError(w, "status", "InvalidValue", "Status: must be one of new, open, pending, hold, solved, closed")
				return
			}
			tk.Status = st
		}
		if in.Priority != nil {
			pr := strings.ToLower(strings.TrimSpace(*in.Priority))
			if !isValidTicketPriority(pr) {
				writeValidationError(w, "priority", "InvalidValue", "Priority: must be one of low, normal, high, urgent")
				return
			}
			tk.Priority = pr
		}
		if in.Type != nil {
			tp := strings.ToLower(strings.TrimSpace(*in.Type))
			if !isValidTicketType(tp) {
				writeValidationError(w, "type", "InvalidValue", "Type: must be one of problem, incident, question, task")
				return
			}
			tk.Type = tp
		}
		if in.Subject != nil {
			s := strings.TrimSpace(*in.Subject)
			tk.Subject = s
			tk.RawSubject = s
		}
		if in.ExternalID != nil {
			tk.ExternalID = strings.TrimSpace(*in.ExternalID)
		}
		if in.Recipient != nil {
			tk.Recipient = strings.TrimSpace(*in.Recipient)
		}
		if in.RequesterID != nil {
			tk.RequesterID = *in.RequesterID
		}
		if in.AssigneeID != nil {
			aid := *in.AssigneeID
			tk.AssigneeID = &aid
		}
		if in.OrganizationID != nil {
			oid := *in.OrganizationID
			tk.OrganizationID = &oid
		}
		if in.GroupID != nil {
			gid := *in.GroupID
			tk.GroupID = &gid
		}
		if in.Tags != nil {
			tk.Tags = normalizeTags(in.Tags)
		}
		if len(in.AdditionalTags) > 0 {
			tk.Tags = normalizeTags(append(tk.Tags, in.AdditionalTags...))
		}
		if len(in.RemoveTags) > 0 {
			toRemove := make(map[string]bool, len(in.RemoveTags))
			for _, rt := range in.RemoveTags {
				toRemove[strings.ToLower(strings.TrimSpace(rt))] = true
			}
			kept := make([]string, 0, len(tk.Tags))
			for _, existing := range tk.Tags {
				if !toRemove[existing] {
					kept = append(kept, existing)
				}
			}
			tk.Tags = kept
		}
		if in.CustomFields != nil {
			// Merge by custom field ID, preserving existing fields not mentioned.
			byID := make(map[int64]int, len(tk.CustomFields))
			for idx, cf := range tk.CustomFields {
				byID[cf.ID] = idx
			}
			for _, cf := range in.CustomFields {
				if idx, exists := byID[cf.ID]; exists {
					tk.CustomFields[idx].Value = cf.Value
				} else {
					byID[cf.ID] = len(tk.CustomFields)
					tk.CustomFields = append(tk.CustomFields, cf)
				}
			}
		}

		now := store.NowUTC()
		tk.UpdatedAt = now
		counters := t.loadCountersLocked(ctx)
		actor := t.resolveActorLocked(ctx, cred)

		var addedComment *TicketComment
		if in.Comment != nil && (strings.TrimSpace(in.Comment.Body) != "" || strings.TrimSpace(in.Comment.HTMLBody) != "") {
			c := t.appendCommentLocked(ctx, &counters, tk.ID, actor.ID, *in.Comment, now)
			addedComment = &c
		}

		if err := t.repo.Put(ctx, kindTicket, strconv.FormatInt(tk.ID, 10), tk); err != nil {
			writeBadRequest(w, err.Error())
			return
		}
		_ = t.saveCountersLocked(ctx, counters)

		subject := fmt.Sprintf("zen:ticket:%d", tk.ID)
		extra := map[string]any{"ticket": tk}
		if addedComment != nil {
			extra["comment"] = addedComment
		}
		notified := t.dispatchWebhookLocked(ctx, "zen:event-type:ticket.updated", subject, tk, extra, nil)
		if addedComment != nil {
			notified = t.dispatchWebhookLocked(ctx, "zen:event-type:ticket.comment_added", subject, tk, map[string]any{
				"ticket": tk,
				"event": map[string]any{
					"comment": addedComment,
				},
			}, notified)
		}
		if tk.Status != prevStatus {
			t.dispatchWebhookLocked(ctx, "zen:event-type:ticket.status_changed", subject, tk, map[string]any{
				"ticket": tk,
				"event": map[string]any{
					"previous": prevStatus,
					"current":  tk.Status,
				},
			}, notified)
		}

		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"ticket": tk,
		})

	case http.MethodDelete:
		_, _ = t.repo.Delete(ctx, kindTicket, strconv.FormatInt(tk.ID, 10))
		t.deleteTicketCommentsLocked(ctx, tk.ID)
		t.dispatchWebhookLocked(ctx, "zen:event-type:ticket.deleted", fmt.Sprintf("zen:ticket:%d", tk.ID), tk, map[string]any{"ticket": tk}, nil)
		w.WriteHeader(http.StatusNoContent)

	default:
		writeBadRequest(w, "method not allowed")
	}
}

func (t *Twin) handleTicketComments(w http.ResponseWriter, r *http.Request, idStr string) {
	if r.Method != http.MethodGet {
		writeBadRequest(w, "method not allowed")
		return
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeNotFound(w)
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	if _, err := t.getTicketLocked(ctx, id); errors.Is(err, store.ErrNotFound) {
		writeNotFound(w)
		return
	}

	comments, err := t.listTicketCommentsLocked(ctx, id)
	if err != nil {
		writeBadRequest(w, err.Error())
		return
	}
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("sort_order")), "desc") {
		slices.Reverse(comments)
	}

	paged, total := paginateList(r, comments)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"comments":      paged,
		"count":         total,
		"next_page":     nil,
		"previous_page": nil,
	})
}

func (t *Twin) appendCommentLocked(ctx context.Context, counters *Counters, ticketID, defaultAuthorID int64, in commentInput, now string) TicketComment {
	cid := counters.NextCommentID
	counters.NextCommentID++

	authorID := in.AuthorID
	if authorID == 0 {
		authorID = defaultAuthorID
	}
	pub := true
	if in.Public != nil {
		pub = *in.Public
	}
	body := in.Body
	if body == "" {
		body = in.HTMLBody
	}
	plain := in.PlainBody
	if plain == "" {
		plain = body
	}
	htmlBody := in.HTMLBody
	if htmlBody == "" {
		htmlBody = "<p>" + body + "</p>"
	}

	cmt := TicketComment{
		ID:        cid,
		TicketID:  ticketID,
		Type:      "Comment",
		AuthorID:  authorID,
		Body:      body,
		HTMLBody:  htmlBody,
		PlainBody: plain,
		Public:    pub,
		CreatedAt: now,
		Via:       &Via{Channel: "api"},
	}
	_ = t.repo.Put(ctx, kindComment, commentKey(ticketID, cmt.ID), persistedComment{
		TicketID: ticketID,
		Comment:  cmt,
	})
	return cmt
}

func (t *Twin) findOrCreateRequesterLocked(ctx context.Context, counters *Counters, name, email, now string) int64 {
	email = strings.TrimSpace(email)
	users, _ := t.listUsersLocked(ctx)
	for _, u := range users {
		if strings.EqualFold(u.Email, email) {
			return u.ID
		}
	}
	id := counters.NextUserID
	counters.NextUserID++
	name = strings.TrimSpace(name)
	if name == "" {
		name = email
	}
	u := User{
		ID:        id,
		URL:       t.userURL(id),
		Name:      name,
		Email:     email,
		CreatedAt: now,
		UpdatedAt: now,
		TimeZone:  "UTC",
		Locale:    "en-US",
		Role:      "end-user",
		Verified:  true,
		Active:    true,
		Tags:      []string{},
	}
	_ = t.repo.Put(ctx, kindUser, strconv.FormatInt(u.ID, 10), u)
	return id
}

// ---------- Webhooks ----------

func (t *Twin) handleWebhooksCollection(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		defer t.mu.Unlock()
		hooks, err := t.listWebhooksLocked(r.Context())
		if err != nil {
			writeBadRequest(w, err.Error())
			return
		}
		q := r.URL.Query()
		statusFilter := strings.ToLower(strings.TrimSpace(q.Get("filter[status]")))
		nameContains := strings.ToLower(strings.TrimSpace(q.Get("filter[name_contains]")))

		filtered := make([]Webhook, 0, len(hooks))
		for _, wh := range hooks {
			if statusFilter != "" && !strings.EqualFold(wh.Status, statusFilter) {
				continue
			}
			if nameContains != "" && !strings.Contains(strings.ToLower(wh.Name), nameContains) {
				continue
			}
			filtered = append(filtered, wh)
		}

		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"webhooks": filtered,
			"count":    len(filtered),
			"links": map[string]any{
				"prev": nil,
				"next": nil,
			},
			"meta": map[string]any{
				"has_more": false,
			},
		})

	case http.MethodPost:
		var req struct {
			Webhook *struct {
				Name          string            `json:"name"`
				Description   string            `json:"description"`
				Endpoint      string            `json:"endpoint"`
				URL           string            `json:"url"`
				HTTPMethod    string            `json:"http_method"`
				RequestFormat string            `json:"request_format"`
				Status        string            `json:"status"`
				Subscriptions []string          `json:"subscriptions"`
				SigningSecret string            `json:"signing_secret"`
				Secret        string            `json:"secret"`
				CustomHeaders map[string]string `json:"custom_headers"`
			} `json:"webhook"`
		}
		if err := saasutil.DecodeJSON(r, &req); err != nil || req.Webhook == nil {
			writeBadRequest(w, "invalid webhook payload")
			return
		}
		in := req.Webhook
		name := strings.TrimSpace(in.Name)
		if name == "" {
			writeValidationError(w, "name", "BlankValue", "Name: cannot be blank")
			return
		}
		endpoint := strings.TrimSpace(in.Endpoint)
		if endpoint == "" {
			endpoint = strings.TrimSpace(in.URL)
		}
		if endpoint == "" {
			writeValidationError(w, "endpoint", "BlankValue", "Endpoint: cannot be blank")
			return
		}
		method := strings.ToUpper(strings.TrimSpace(in.HTTPMethod))
		if method == "" {
			method = http.MethodPost
		}
		if !validWebhookMethods[method] {
			writeValidationError(w, "http_method", "InvalidValue", "HTTPMethod: invalid HTTP method")
			return
		}
		format := strings.ToLower(strings.TrimSpace(in.RequestFormat))
		if format == "" {
			format = "json"
		}
		if !validWebhookFormats[format] {
			writeValidationError(w, "request_format", "InvalidValue", "RequestFormat: must be json, xml, or form_encoded")
			return
		}
		status := strings.ToLower(strings.TrimSpace(in.Status))
		if status == "" {
			status = "active"
		}
		if !validWebhookStatuses[status] {
			writeValidationError(w, "status", "InvalidValue", "Status: must be active or inactive")
			return
		}

		secret := strings.TrimSpace(in.SigningSecret)
		if secret == "" {
			secret = strings.TrimSpace(in.Secret)
		}
		if secret == "" {
			secret = saasutil.RandomID("whsec_", 16)
		}
		subs := normalizeStringSlice(in.Subscriptions)
		if len(subs) == 0 {
			subs = []string{"conditional_ticket_events"}
		}

		t.mu.Lock()
		defer t.mu.Unlock()
		ctx := r.Context()
		actor := t.resolveActorLocked(ctx, cred)
		now := store.NowUTC()

		wh := Webhook{
			ID:            store.NewUUIDv7(),
			Name:          name,
			Description:   in.Description,
			Endpoint:      endpoint,
			HTTPMethod:    method,
			RequestFormat: format,
			Status:        status,
			Subscriptions: subs,
			SigningSecret: secret,
			CustomHeaders: in.CustomHeaders,
			CreatedAt:     now,
			CreatedBy:     strconv.FormatInt(actor.ID, 10),
			UpdatedAt:     now,
			UpdatedBy:     strconv.FormatInt(actor.ID, 10),
		}

		if err := t.repo.Put(ctx, kindWebhook, wh.ID, wh); err != nil {
			writeBadRequest(w, err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusCreated, map[string]any{"webhook": wh})

	default:
		writeBadRequest(w, "method not allowed")
	}
}

func (t *Twin) handleWebhookItem(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	wh, err := t.getWebhookLocked(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		writeNotFound(w)
		return
	}
	if err != nil {
		writeBadRequest(w, err.Error())
		return
	}

	switch r.Method {
	case http.MethodGet:
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"webhook": wh})

	case http.MethodPut, http.MethodPatch:
		var req struct {
			Webhook *struct {
				Name          *string           `json:"name"`
				Description   *string           `json:"description"`
				Endpoint      *string           `json:"endpoint"`
				URL           *string           `json:"url"`
				HTTPMethod    *string           `json:"http_method"`
				RequestFormat *string           `json:"request_format"`
				Status        *string           `json:"status"`
				Subscriptions []string          `json:"subscriptions"`
				SigningSecret *string           `json:"signing_secret"`
				Secret        *string           `json:"secret"`
				CustomHeaders map[string]string `json:"custom_headers"`
			} `json:"webhook"`
		}
		if err := saasutil.DecodeJSON(r, &req); err != nil || req.Webhook == nil {
			writeBadRequest(w, "invalid webhook payload")
			return
		}
		in := req.Webhook
		if in.Name != nil {
			n := strings.TrimSpace(*in.Name)
			if n == "" {
				writeValidationError(w, "name", "BlankValue", "Name: cannot be blank")
				return
			}
			wh.Name = n
		}
		if in.Description != nil {
			wh.Description = *in.Description
		}
		if in.Endpoint != nil {
			ep := strings.TrimSpace(*in.Endpoint)
			if ep == "" {
				writeValidationError(w, "endpoint", "BlankValue", "Endpoint: cannot be blank")
				return
			}
			wh.Endpoint = ep
		} else if in.URL != nil {
			ep := strings.TrimSpace(*in.URL)
			if ep != "" {
				wh.Endpoint = ep
			}
		}
		if in.HTTPMethod != nil {
			m := strings.ToUpper(strings.TrimSpace(*in.HTTPMethod))
			if !validWebhookMethods[m] {
				writeValidationError(w, "http_method", "InvalidValue", "HTTPMethod: invalid HTTP method")
				return
			}
			wh.HTTPMethod = m
		}
		if in.RequestFormat != nil {
			f := strings.ToLower(strings.TrimSpace(*in.RequestFormat))
			if !validWebhookFormats[f] {
				writeValidationError(w, "request_format", "InvalidValue", "RequestFormat: must be json, xml, or form_encoded")
				return
			}
			wh.RequestFormat = f
		}
		if in.Status != nil {
			s := strings.ToLower(strings.TrimSpace(*in.Status))
			if !validWebhookStatuses[s] {
				writeValidationError(w, "status", "InvalidValue", "Status: must be active or inactive")
				return
			}
			wh.Status = s
		}
		if in.Subscriptions != nil {
			wh.Subscriptions = normalizeStringSlice(in.Subscriptions)
		}
		if in.SigningSecret != nil && strings.TrimSpace(*in.SigningSecret) != "" {
			wh.SigningSecret = strings.TrimSpace(*in.SigningSecret)
		} else if in.Secret != nil && strings.TrimSpace(*in.Secret) != "" {
			wh.SigningSecret = strings.TrimSpace(*in.Secret)
		}
		if in.CustomHeaders != nil {
			wh.CustomHeaders = in.CustomHeaders
		}

		actor := t.resolveActorLocked(ctx, cred)
		wh.UpdatedAt = store.NowUTC()
		wh.UpdatedBy = strconv.FormatInt(actor.ID, 10)

		if err := t.repo.Put(ctx, kindWebhook, wh.ID, wh); err != nil {
			writeBadRequest(w, err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"webhook": wh})

	case http.MethodDelete:
		_, _ = t.repo.Delete(ctx, kindWebhook, wh.ID)
		w.WriteHeader(http.StatusNoContent)

	default:
		writeBadRequest(w, "method not allowed")
	}
}

func (t *Twin) handleWebhookSigningSecret(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		writeBadRequest(w, "method not allowed")
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	wh, err := t.getWebhookLocked(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeNotFound(w)
		return
	}
	if err != nil {
		writeBadRequest(w, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"signing_secret": map[string]any{
			"algorithm": "SHA256",
			"secret":    wh.SigningSecret,
		},
	})
}

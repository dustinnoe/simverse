package zendesk

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

type searchFilter struct {
	key     string // empty for free-text term
	op      string // ":", "<", "<=", ">", ">="
	value   string
	negated bool
}

// handleSearch implements GET /api/v2/search.json?query=...
// Supports type:ticket|user|organization, status:..., priority:..., tags:...,
// role:..., email:..., name:..., subject:..., suspended:..., assignee:..., requester:...,
// organization:..., comparison operators (<, <=, >, >=), negation (-), and free-text terms.
func (t *Twin) handleSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeBadRequest(w, "method not allowed")
		return
	}

	rawQuery := strings.TrimSpace(r.URL.Query().Get("query"))
	filters := parseSearchQuery(rawQuery)

	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	if rawQuery == "" {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"results":       []any{},
			"facets":        nil,
			"next_page":     nil,
			"previous_page": nil,
			"count":         0,
		})
		return
	}

	// Determine allowed result types from type:... filters.
	allowedTypes := map[string]bool{
		"ticket":       true,
		"user":         true,
		"organization": true,
	}
	hasPositiveType := false
	positiveTypes := make(map[string]bool)
	for _, f := range filters {
		if f.key == "type" {
			v := strings.ToLower(f.value)
			if f.negated {
				delete(allowedTypes, v)
			} else {
				hasPositiveType = true
				positiveTypes[v] = true
			}
		}
	}
	if hasPositiveType {
		for k := range allowedTypes {
			if !positiveTypes[k] {
				delete(allowedTypes, k)
			}
		}
	}

	t.ensureAdminUserLocked(ctx, store.NowUTC())
	users, _ := t.listUsersLocked(ctx)
	orgs, _ := t.listOrganizationsLocked(ctx)
	tickets, _ := t.listTicketsLocked(ctx)
	commentsByTicket := t.listAllCommentsByTicketLocked(ctx)

	usersByID := make(map[int64]User, len(users))
	for _, u := range users {
		usersByID[u.ID] = u
	}
	orgsByID := make(map[int64]Organization, len(orgs))
	for _, o := range orgs {
		orgsByID[o.ID] = o
	}

	type searchItem struct {
		resultType string
		createdAt  string
		updatedAt  string
		priority   int
		status     int
		payload    map[string]any
	}

	var matched []searchItem

	if allowedTypes["ticket"] {
		for _, tk := range tickets {
			if matchesTicketSearch(tk, commentsByTicket[tk.ID], usersByID, orgsByID, filters) {
				matched = append(matched, searchItem{
					resultType: "ticket",
					createdAt:  tk.CreatedAt,
					updatedAt:  tk.UpdatedAt,
					priority:   validTicketPriorities[tk.Priority],
					status:     validTicketStatuses[tk.Status],
					payload:    structToSearchResult(tk, "ticket"),
				})
			}
		}
	}

	if allowedTypes["user"] {
		for _, u := range users {
			if matchesUserSearch(u, orgsByID, filters) {
				matched = append(matched, searchItem{
					resultType: "user",
					createdAt:  u.CreatedAt,
					updatedAt:  u.UpdatedAt,
					payload:    structToSearchResult(u, "user"),
				})
			}
		}
	}

	if allowedTypes["organization"] {
		for _, org := range orgs {
			if matchesOrgSearch(org, filters) {
				matched = append(matched, searchItem{
					resultType: "organization",
					createdAt:  org.CreatedAt,
					updatedAt:  org.UpdatedAt,
					payload:    structToSearchResult(org, "organization"),
				})
			}
		}
	}

	sortBy := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sort_by")))
	sortDesc := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("sort_order")), "desc")
	if sortBy != "" {
		sort.SliceStable(matched, func(i, j int) bool {
			var less bool
			switch sortBy {
			case "created_at":
				less = matched[i].createdAt < matched[j].createdAt
			case "updated_at":
				less = matched[i].updatedAt < matched[j].updatedAt
			case "priority":
				less = matched[i].priority < matched[j].priority
			case "status":
				less = matched[i].status < matched[j].status
			default:
				less = matched[i].updatedAt < matched[j].updatedAt
			}
			if sortDesc {
				return !less
			}
			return less
		})
	}

	results := make([]map[string]any, 0, len(matched))
	for _, m := range matched {
		results = append(results, m.payload)
	}

	paged, total := paginateList(r, results)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"results":       paged,
		"facets":        nil,
		"next_page":     nil,
		"previous_page": nil,
		"count":         total,
	})
}

func structToSearchResult(v any, resultType string) map[string]any {
	b, _ := json.Marshal(v)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if m == nil {
		m = make(map[string]any)
	}
	m["result_type"] = resultType
	return m
}

// tokenizeQuery splits a Zendesk search query while preserving quoted strings (e.g., subject:"login failure").
func tokenizeQuery(q string) []string {
	var tokens []string
	var cur strings.Builder
	inQuotes := false

	for i := 0; i < len(q); i++ {
		ch := q[i]
		switch {
		case ch == '"':
			inQuotes = !inQuotes
		case (ch == ' ' || ch == '\t' || ch == '\n') && !inQuotes:
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(ch)
		}
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func parseSearchQuery(q string) []searchFilter {
	rawTokens := tokenizeQuery(q)
	filters := make([]searchFilter, 0, len(rawTokens))
	for _, tok := range rawTokens {
		if tok == "" {
			continue
		}
		negated := false
		if strings.HasPrefix(tok, "-") && len(tok) > 1 {
			negated = true
			tok = tok[1:]
		}
		if f, ok := splitQualifier(tok, negated); ok {
			filters = append(filters, f)
		} else {
			filters = append(filters, searchFilter{
				value:   strings.ToLower(tok),
				negated: negated,
			})
		}
	}
	return filters
}

func splitQualifier(tok string, negated bool) (searchFilter, bool) {
	// Check operators in order of longest match first.
	for _, op := range []string{"<=", ">=", ":", "<", ">"} {
		idx := strings.Index(tok, op)
		if idx <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(tok[:idx]))
		val := strings.TrimSpace(tok[idx+len(op):])
		if isKnownSearchKey(key) {
			return searchFilter{
				key:     key,
				op:      op,
				value:   val,
				negated: negated,
			}, true
		}
	}
	return searchFilter{}, false
}

func isKnownSearchKey(k string) bool {
	switch k {
	case "type", "status", "priority", "tags", "tag", "subject", "description",
		"requester", "assignee", "submitter", "organization", "external_id",
		"role", "email", "name", "suspended", "ticket_type", "phone":
		return true
	default:
		return false
	}
}

func compareRank(actual, target int, op string) bool {
	switch op {
	case ":":
		return actual == target
	case "<":
		return actual < target
	case "<=":
		return actual <= target
	case ">":
		return actual > target
	case ">=":
		return actual >= target
	default:
		return actual == target
	}
}

func hasTag(tags []string, want string) bool {
	want = strings.ToLower(strings.TrimSpace(want))
	for _, tg := range tags {
		if strings.EqualFold(tg, want) {
			return true
		}
	}
	return false
}

func matchesTicketSearch(tk Ticket, comments []TicketComment, users map[int64]User, orgs map[int64]Organization, filters []searchFilter) bool {
	var textParts []string
	textParts = append(textParts, tk.Subject, tk.Description, tk.Status, tk.Priority, tk.Type, tk.ExternalID, strings.Join(tk.Tags, " "))
	for _, c := range comments {
		textParts = append(textParts, c.Body)
	}
	fullText := strings.ToLower(strings.Join(textParts, " "))

	for _, f := range filters {
		if f.key == "type" {
			continue
		}
		var ok bool
		valLower := strings.ToLower(f.value)
		switch f.key {
		case "":
			ok = strings.Contains(fullText, valLower)
		case "status":
			actual := validTicketStatuses[tk.Status]
			target := validTicketStatuses[valLower]
			ok = target > 0 && compareRank(actual, target, f.op)
		case "priority":
			if valLower == "none" {
				ok = tk.Priority == ""
			} else {
				actual := validTicketPriorities[tk.Priority]
				target := validTicketPriorities[valLower]
				ok = actual > 0 && target > 0 && compareRank(actual, target, f.op)
			}
		case "tags", "tag":
			if valLower == "none" {
				ok = len(tk.Tags) == 0
			} else {
				ok = hasTag(tk.Tags, valLower)
			}
		case "ticket_type":
			ok = strings.EqualFold(tk.Type, valLower)
		case "subject":
			ok = strings.Contains(strings.ToLower(tk.Subject), valLower)
		case "description":
			ok = strings.Contains(strings.ToLower(tk.Description), valLower)
		case "external_id":
			ok = strings.EqualFold(tk.ExternalID, f.value)
		case "assignee":
			if valLower == "none" {
				ok = tk.AssigneeID == nil
			} else if tk.AssigneeID != nil {
				if strconv.FormatInt(*tk.AssigneeID, 10) == f.value {
					ok = true
				} else if u, exists := users[*tk.AssigneeID]; exists {
					ok = strings.EqualFold(u.Email, f.value) || strings.Contains(strings.ToLower(u.Name), valLower)
				}
			}
		case "requester":
			if strconv.FormatInt(tk.RequesterID, 10) == f.value {
				ok = true
			} else if u, exists := users[tk.RequesterID]; exists {
				ok = strings.EqualFold(u.Email, f.value) || strings.Contains(strings.ToLower(u.Name), valLower)
			}
		case "submitter":
			if strconv.FormatInt(tk.SubmitterID, 10) == f.value {
				ok = true
			} else if u, exists := users[tk.SubmitterID]; exists {
				ok = strings.EqualFold(u.Email, f.value) || strings.Contains(strings.ToLower(u.Name), valLower)
			}
		case "organization":
			if valLower == "none" {
				ok = tk.OrganizationID == nil
			} else if tk.OrganizationID != nil {
				if strconv.FormatInt(*tk.OrganizationID, 10) == f.value {
					ok = true
				} else if o, exists := orgs[*tk.OrganizationID]; exists {
					ok = strings.Contains(strings.ToLower(o.Name), valLower)
				}
			}
		default:
			// User/org-only qualifiers do not match tickets.
			ok = false
		}

		if f.negated {
			ok = !ok
		}
		if !ok {
			return false
		}
	}
	return true
}

func matchesUserSearch(u User, orgs map[int64]Organization, filters []searchFilter) bool {
	fullText := strings.ToLower(strings.Join([]string{
		u.Name, u.Email, u.Role, u.Phone, u.Notes, u.Details, u.ExternalID, strings.Join(u.Tags, " "),
	}, " "))

	for _, f := range filters {
		if f.key == "type" {
			continue
		}
		var ok bool
		valLower := strings.ToLower(f.value)
		switch f.key {
		case "":
			ok = strings.Contains(fullText, valLower)
		case "role":
			ok = strings.EqualFold(u.Role, valLower)
		case "email":
			ok = strings.Contains(strings.ToLower(u.Email), valLower)
		case "name":
			ok = strings.Contains(strings.ToLower(u.Name), valLower)
		case "phone":
			ok = strings.Contains(strings.ToLower(u.Phone), valLower)
		case "suspended":
			ok = strconv.FormatBool(u.Suspended) == valLower
		case "tags", "tag":
			if valLower == "none" {
				ok = len(u.Tags) == 0
			} else {
				ok = hasTag(u.Tags, valLower)
			}
		case "external_id":
			ok = strings.EqualFold(u.ExternalID, f.value)
		case "organization":
			if valLower == "none" {
				ok = u.OrganizationID == nil
			} else if u.OrganizationID != nil {
				if strconv.FormatInt(*u.OrganizationID, 10) == f.value {
					ok = true
				} else if o, exists := orgs[*u.OrganizationID]; exists {
					ok = strings.Contains(strings.ToLower(o.Name), valLower)
				}
			}
		default:
			ok = false
		}

		if f.negated {
			ok = !ok
		}
		if !ok {
			return false
		}
	}
	return true
}

func matchesOrgSearch(o Organization, filters []searchFilter) bool {
	fullText := strings.ToLower(strings.Join([]string{
		o.Name, o.Details, o.Notes, o.ExternalID,
		strings.Join(o.DomainNames, " "), strings.Join(o.Tags, " "),
	}, " "))

	for _, f := range filters {
		if f.key == "type" {
			continue
		}
		var ok bool
		valLower := strings.ToLower(f.value)
		switch f.key {
		case "":
			ok = strings.Contains(fullText, valLower)
		case "name":
			ok = strings.Contains(strings.ToLower(o.Name), valLower)
		case "tags", "tag":
			if valLower == "none" {
				ok = len(o.Tags) == 0
			} else {
				ok = hasTag(o.Tags, valLower)
			}
		case "external_id":
			ok = strings.EqualFold(o.ExternalID, f.value)
		default:
			ok = false
		}

		if f.negated {
			ok = !ok
		}
		if !ok {
			return false
		}
	}
	return true
}

package jira

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/dustinnoe/simverse/internal/store"
)

// Project represents a simulated Jira project.
type Project struct {
	ID         string `json:"id" yaml:"id"`
	Key        string `json:"key" yaml:"key"`
	Name       string `json:"name" yaml:"name"`
	Lead       string `json:"lead,omitempty" yaml:"lead,omitempty"`
	NextNumber int    `json:"next_number" yaml:"next_number"`
	CreatedAt  string `json:"created_at" yaml:"created_at"`
}

// Comment represents a Jira issue comment.
type Comment struct {
	ID        string `json:"id" yaml:"id"`
	Author    string `json:"author" yaml:"author"`
	Body      string `json:"body" yaml:"body"`
	CreatedAt string `json:"created_at" yaml:"created_at"`
}

// Issue represents a simulated Jira issue.
type Issue struct {
	ID          string    `json:"id" yaml:"id"`
	Key         string    `json:"key" yaml:"key"`
	ProjectKey  string    `json:"project_key" yaml:"project_key"`
	Summary     string    `json:"summary" yaml:"summary"`
	Description string    `json:"description,omitempty" yaml:"description,omitempty"`
	IssueType   string    `json:"issue_type" yaml:"issue_type"`
	Status      string    `json:"status" yaml:"status"`
	Priority    string    `json:"priority" yaml:"priority"`
	Assignee    string    `json:"assignee,omitempty" yaml:"assignee,omitempty"`
	Labels      []string  `json:"labels,omitempty" yaml:"labels,omitempty"`
	Comments    []Comment `json:"comments,omitempty" yaml:"comments,omitempty"`
	CreatedAt   string    `json:"created_at" yaml:"created_at"`
	UpdatedAt   string    `json:"updated_at" yaml:"updated_at"`
}

// Transition describes an available workflow transition.
type Transition struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	To   string `json:"to"`
}

var defaultTransitions = []Transition{
	{ID: "11", Name: "To Do", To: "To Do"},
	{ID: "21", Name: "In Progress", To: "In Progress"},
	{ID: "31", Name: "In Review", To: "In Review"},
	{ID: "41", Name: "Done", To: "Done"},
	{ID: "51", Name: "Escalated", To: "Escalated"},
	{ID: "61", Name: "Closed", To: "Closed"},
}

// Twin implements the Jira SaaS twin (jira.<tld>).
type Twin struct {
	tld  string
	repo *store.RecordRepository
	mu   sync.Mutex
}

// New creates a Jira SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	return &Twin{
		tld:  tld,
		repo: st.NewRepository("jira"),
	}
}

func (t *Twin) Name() string { return "jira" }

func (t *Twin) Hostnames() []string {
	return []string{"jira." + t.tld}
}

func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	var seed struct {
		Projects []Project `json:"projects"`
		Issues   []Issue   `json:"issues"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode jira seed: %w", err)
	}

	now := store.NowUTC()
	for _, p := range seed.Projects {
		p.Key = strings.ToUpper(strings.TrimSpace(p.Key))
		if p.Key == "" {
			continue
		}
		if p.ID == "" {
			p.ID = store.NewUUIDv7()
		}
		if p.NextNumber < 1 {
			p.NextNumber = 1
		}
		if p.CreatedAt == "" {
			p.CreatedAt = now
		}
		if err := t.repo.Put(ctx, "project", p.Key, p); err != nil {
			return err
		}
	}

	for _, iss := range seed.Issues {
		if iss.ID == "" {
			iss.ID = store.NewUUIDv7()
		}
		if iss.ProjectKey == "" && strings.Contains(iss.Key, "-") {
			iss.ProjectKey = strings.SplitN(iss.Key, "-", 2)[0]
		}
		iss.ProjectKey = strings.ToUpper(strings.TrimSpace(iss.ProjectKey))
		if iss.ProjectKey == "" {
			iss.ProjectKey = "SEC"
		}
		if iss.Key == "" {
			num := t.bumpProjectNumberLocked(ctx, iss.ProjectKey)
			iss.Key = fmt.Sprintf("%s-%d", iss.ProjectKey, num)
		} else {
			iss.Key = strings.ToUpper(iss.Key)
			t.bumpProjectCounterFromKeyLocked(ctx, iss.ProjectKey, iss.Key)
		}
		if iss.Status == "" {
			iss.Status = "To Do"
		}
		if iss.Priority == "" {
			iss.Priority = "Medium"
		}
		if iss.IssueType == "" {
			iss.IssueType = "Task"
		}
		if iss.CreatedAt == "" {
			iss.CreatedAt = now
		}
		if iss.UpdatedAt == "" {
			iss.UpdatedAt = now
		}
		if err := t.repo.Put(ctx, "issue", iss.Key, iss); err != nil {
			return err
		}
	}
	return nil
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	path = strings.TrimPrefix(path, "/rest/api/3")
	path = strings.TrimPrefix(path, "/rest/api/2")
	path = strings.TrimSuffix(path, "/")

	if path == "" || path == "/serverInfo" {
		writeJSON(w, http.StatusOK, map[string]any{
			"service": "simverse-jira",
			"version": "9.12.0-simverse",
			"status":  "ok",
		})
		return
	}

	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	switch {
	case parts[0] == "project":
		t.handleProjects(w, r, parts[1:])
	case parts[0] == "issue":
		t.handleIssues(w, r, parts[1:])
	case parts[0] == "search":
		t.handleSearch(w, r)
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{
			"errorMessages": []string{"Endpoint not found: " + r.URL.Path},
		})
	}
}

func (t *Twin) handleProjects(w http.ResponseWriter, r *http.Request, rest []string) {
	ctx := r.Context()
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			recs, err := t.repo.List(ctx, "project")
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"errorMessages": []string{err.Error()}})
				return
			}
			out := make([]Project, 0, len(recs))
			for _, rec := range recs {
				var p Project
				if err := json.Unmarshal(rec.Payload, &p); err == nil {
					out = append(out, p)
				}
			}
			writeJSON(w, http.StatusOK, out)
		case http.MethodPost:
			var req struct {
				Key  string `json:"key"`
				Name string `json:"name"`
				Lead string `json:"lead"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"errorMessages": []string{"invalid JSON"}})
				return
			}
			req.Key = strings.ToUpper(strings.TrimSpace(req.Key))
			if req.Key == "" || strings.TrimSpace(req.Name) == "" {
				writeJSON(w, http.StatusBadRequest, map[string]any{"errorMessages": []string{"key and name are required"}})
				return
			}
			p := Project{
				ID:         store.NewUUIDv7(),
				Key:        req.Key,
				Name:       req.Name,
				Lead:       req.Lead,
				NextNumber: 1,
				CreatedAt:  store.NowUTC(),
			}
			t.mu.Lock()
			err := t.repo.Put(ctx, "project", p.Key, p)
			t.mu.Unlock()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"errorMessages": []string{err.Error()}})
				return
			}
			writeJSON(w, http.StatusCreated, p)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"errorMessages": []string{"Method not allowed"}})
		}
		return
	}

	key := strings.ToUpper(rest[0])
	if r.Method == http.MethodGet {
		var p Project
		if err := t.repo.Get(ctx, "project", key, &p); errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"errorMessages": []string{"Project not found"}})
			return
		}
		writeJSON(w, http.StatusOK, p)
		return
	}
	writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"errorMessages": []string{"Method not allowed"}})
}

func (t *Twin) handleIssues(w http.ResponseWriter, r *http.Request, rest []string) {
	ctx := r.Context()
	if len(rest) == 0 {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"errorMessages": []string{"use POST /rest/api/3/issue"}})
			return
		}
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"errorMessages": []string{"invalid JSON"}})
			return
		}
		fields := payload
		if f, ok := payload["fields"].(map[string]any); ok {
			fields = f
		}
		projKey := extractProjectKey(fields)
		if projKey == "" {
			projKey = "SEC"
		}
		summary := asString(fields["summary"])
		if summary == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"errorMessages": []string{"summary is required"}})
			return
		}

		t.mu.Lock()
		num := t.bumpProjectNumberLocked(ctx, projKey)
		now := store.NowUTC()
		iss := Issue{
			ID:          store.NewUUIDv7(),
			Key:         fmt.Sprintf("%s-%d", projKey, num),
			ProjectKey:  projKey,
			Summary:     summary,
			Description: asString(fields["description"]),
			IssueType:   defaultIfEmpty(extractNamedField(fields["issuetype"]), "Task"),
			Status:      defaultIfEmpty(extractNamedField(fields["status"]), "To Do"),
			Priority:    defaultIfEmpty(extractNamedField(fields["priority"]), "Medium"),
			Assignee:    extractNamedField(fields["assignee"]),
			Labels:      asStringSlice(fields["labels"]),
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		err := t.repo.Put(ctx, "issue", iss.Key, iss)
		t.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"errorMessages": []string{err.Error()}})
			return
		}
		writeJSON(w, http.StatusCreated, formatJiraIssue(iss))
		return
	}

	issueKey := strings.ToUpper(rest[0])
	if len(rest) == 2 && rest[1] == "transitions" {
		t.handleTransitions(w, r, issueKey)
		return
	}
	if len(rest) == 2 && rest[1] == "comment" {
		t.handleComments(w, r, issueKey)
		return
	}

	switch r.Method {
	case http.MethodGet:
		var iss Issue
		if err := t.repo.Get(ctx, "issue", issueKey, &iss); errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"errorMessages": []string{"Issue Does Not Exist"}})
			return
		}
		writeJSON(w, http.StatusOK, formatJiraIssue(iss))
	case http.MethodPut:
		t.mu.Lock()
		var iss Issue
		if err := t.repo.Get(ctx, "issue", issueKey, &iss); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]any{"errorMessages": []string{"Issue Does Not Exist"}})
			return
		}
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{"errorMessages": []string{"invalid JSON"}})
			return
		}
		fields := payload
		if f, ok := payload["fields"].(map[string]any); ok {
			fields = f
		}
		if v := asString(fields["summary"]); v != "" {
			iss.Summary = v
		}
		if v, ok := fields["description"]; ok {
			iss.Description = asString(v)
		}
		if v := extractNamedField(fields["priority"]); v != "" {
			iss.Priority = v
		}
		if v := extractNamedField(fields["assignee"]); v != "" {
			iss.Assignee = v
		}
		if _, ok := fields["labels"]; ok {
			iss.Labels = asStringSlice(fields["labels"])
		}
		iss.UpdatedAt = store.NowUTC()
		_ = t.repo.Put(ctx, "issue", iss.Key, iss)
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, formatJiraIssue(iss))
	case http.MethodDelete:
		deleted, _ := t.repo.Delete(ctx, "issue", issueKey)
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]any{"errorMessages": []string{"Issue Does Not Exist"}})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"errorMessages": []string{"Method not allowed"}})
	}
}

func (t *Twin) handleTransitions(w http.ResponseWriter, r *http.Request, issueKey string) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	var iss Issue
	if err := t.repo.Get(ctx, "issue", issueKey, &iss); errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]any{"errorMessages": []string{"Issue Does Not Exist"}})
		return
	}

	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"transitions": defaultTransitions})
	case http.MethodPost:
		var req struct {
			Transition struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"transition"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"errorMessages": []string{"invalid JSON"}})
			return
		}
		var target *Transition
		for i := range defaultTransitions {
			tr := &defaultTransitions[i]
			if (req.Transition.ID != "" && tr.ID == req.Transition.ID) ||
				(req.Transition.Name != "" && strings.EqualFold(tr.Name, req.Transition.Name)) {
				target = tr
				break
			}
		}
		if target == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"errorMessages": []string{"unknown transition"}})
			return
		}
		iss.Status = target.To
		iss.UpdatedAt = store.NowUTC()
		_ = t.repo.Put(ctx, "issue", iss.Key, iss)
		w.WriteHeader(http.StatusNoContent)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"errorMessages": []string{"Method not allowed"}})
	}
}

func (t *Twin) handleComments(w http.ResponseWriter, r *http.Request, issueKey string) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	var iss Issue
	if err := t.repo.Get(ctx, "issue", issueKey, &iss); errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]any{"errorMessages": []string{"Issue Does Not Exist"}})
		return
	}
	switch r.Method {
	case http.MethodGet:
		if iss.Comments == nil {
			iss.Comments = []Comment{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"total": len(iss.Comments), "comments": iss.Comments})
	case http.MethodPost:
		var req struct {
			Body   string `json:"body"`
			Author string `json:"author"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"errorMessages": []string{"invalid JSON"}})
			return
		}
		if req.Author == "" {
			req.Author = "simverse-automation"
		}
		c := Comment{
			ID:        store.NewUUIDv7(),
			Author:    req.Author,
			Body:      req.Body,
			CreatedAt: store.NowUTC(),
		}
		iss.Comments = append(iss.Comments, c)
		iss.UpdatedAt = store.NowUTC()
		_ = t.repo.Put(ctx, "issue", iss.Key, iss)
		writeJSON(w, http.StatusCreated, c)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"errorMessages": []string{"Method not allowed"}})
	}
}

func (t *Twin) handleSearch(w http.ResponseWriter, r *http.Request) {
	jql := r.URL.Query().Get("jql")
	if r.Method == http.MethodPost {
		var req struct {
			JQL string `json:"jql"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err == nil && req.JQL != "" {
			jql = req.JQL
		}
	}

	recs, err := t.repo.List(r.Context(), "issue")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"errorMessages": []string{err.Error()}})
		return
	}

	matched := make([]map[string]any, 0)
	issues := make([]Issue, 0, len(recs))
	for _, rec := range recs {
		var iss Issue
		if err := json.Unmarshal(rec.Payload, &iss); err == nil {
			if matchesJQL(iss, jql) {
				issues = append(issues, iss)
			}
		}
	}
	sort.Slice(issues, func(i, j int) bool { return issues[i].Key < issues[j].Key })
	for _, iss := range issues {
		matched = append(matched, formatJiraIssue(iss))
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"total":  len(matched),
		"issues": matched,
	})
}

// matchesJQL evaluates basic JQL expressions (AND / OR with =, !=, ~).
func matchesJQL(iss Issue, jql string) bool {
	jql = strings.TrimSpace(jql)
	if jql == "" {
		return true
	}
	// Strip ORDER BY clause if present.
	if idx := strings.Index(strings.ToUpper(jql), " ORDER BY "); idx >= 0 {
		jql = strings.TrimSpace(jql[:idx])
	}

	orGroups := splitKeyword(jql, " OR ")
	for _, group := range orGroups {
		andClauses := splitKeyword(group, " AND ")
		allMatch := true
		for _, clause := range andClauses {
			if !evalJQLClause(iss, strings.TrimSpace(clause)) {
				allMatch = false
				break
			}
		}
		if allMatch {
			return true
		}
	}
	return false
}

func evalJQLClause(iss Issue, clause string) bool {
	clause = strings.Trim(clause, "() ")
	if clause == "" {
		return true
	}

	var op string
	var parts []string
	switch {
	case strings.Contains(clause, "!="):
		op = "!="
		parts = strings.SplitN(clause, "!=", 2)
	case strings.Contains(clause, "~"):
		op = "~"
		parts = strings.SplitN(clause, "~", 2)
	case strings.Contains(clause, "="):
		op = "="
		parts = strings.SplitN(clause, "=", 2)
	default:
		return true
	}

	field := strings.ToLower(strings.TrimSpace(parts[0]))
	val := strings.Trim(strings.TrimSpace(parts[1]), `"'`)

	compare := func(actual string) bool {
		switch op {
		case "=":
			return strings.EqualFold(actual, val)
		case "!=":
			return !strings.EqualFold(actual, val)
		case "~":
			return strings.Contains(strings.ToLower(actual), strings.ToLower(val))
		}
		return false
	}

	switch field {
	case "project":
		return compare(iss.ProjectKey)
	case "key":
		return compare(iss.Key)
	case "status":
		return compare(iss.Status)
	case "priority":
		return compare(iss.Priority)
	case "assignee":
		return compare(iss.Assignee)
	case "issuetype", "type":
		return compare(iss.IssueType)
	case "summary":
		return compare(iss.Summary)
	case "text":
		return compare(iss.Summary + " " + iss.Description)
	case "labels", "label":
		for _, lbl := range iss.Labels {
			if strings.EqualFold(lbl, val) {
				return op != "!="
			}
		}
		return op == "!="
	default:
		return true
	}
}

func splitKeyword(s, kw string) []string {
	upper := strings.ToUpper(s)
	var out []string
	start := 0
	for {
		idx := strings.Index(upper[start:], kw)
		if idx < 0 {
			out = append(out, s[start:])
			break
		}
		out = append(out, s[start:start+idx])
		start += idx + len(kw)
	}
	return out
}

func formatJiraIssue(iss Issue) map[string]any {
	return map[string]any{
		"id":  iss.ID,
		"key": iss.Key,
		"fields": map[string]any{
			"project":     map[string]any{"key": iss.ProjectKey},
			"summary":     iss.Summary,
			"description": iss.Description,
			"issuetype":   map[string]any{"name": iss.IssueType},
			"status":      map[string]any{"name": iss.Status},
			"priority":    map[string]any{"name": iss.Priority},
			"assignee":    map[string]any{"name": iss.Assignee},
			"labels":      iss.Labels,
			"comments":    iss.Comments,
			"created":     iss.CreatedAt,
			"updated":     iss.UpdatedAt,
		},
	}
}

func (t *Twin) bumpProjectNumberLocked(ctx context.Context, projectKey string) int {
	var p Project
	if err := t.repo.Get(ctx, "project", projectKey, &p); err != nil {
		p = Project{
			ID:         store.NewUUIDv7(),
			Key:        projectKey,
			Name:       projectKey + " Project",
			NextNumber: 2,
			CreatedAt:  store.NowUTC(),
		}
		_ = t.repo.Put(ctx, "project", projectKey, p)
		return 1
	}
	if p.NextNumber < 1 {
		p.NextNumber = 1
	}
	num := p.NextNumber
	p.NextNumber++
	_ = t.repo.Put(ctx, "project", projectKey, p)
	return num
}

func (t *Twin) bumpProjectCounterFromKeyLocked(ctx context.Context, projectKey, key string) {
	parts := strings.SplitN(key, "-", 2)
	if len(parts) != 2 {
		return
	}
	var n int
	if _, err := fmt.Sscanf(parts[1], "%d", &n); err != nil {
		return
	}
	var p Project
	if err := t.repo.Get(ctx, "project", projectKey, &p); err == nil {
		if p.NextNumber <= n {
			p.NextNumber = n + 1
			_ = t.repo.Put(ctx, "project", projectKey, p)
		}
	}
}

func extractProjectKey(fields map[string]any) string {
	switch v := fields["project"].(type) {
	case string:
		return strings.ToUpper(strings.TrimSpace(v))
	case map[string]any:
		return strings.ToUpper(strings.TrimSpace(asString(v["key"])))
	}
	return strings.ToUpper(strings.TrimSpace(asString(fields["project_key"])))
}

func extractNamedField(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		if s := asString(x["name"]); s != "" {
			return s
		}
		return asString(x["displayName"])
	}
	return ""
}

func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func asStringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func defaultIfEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

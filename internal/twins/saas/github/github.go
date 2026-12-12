package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
)

// Repository represents a simulated GitHub repository.
type Repository struct {
	ID            string   `json:"id" yaml:"id"`
	Owner         string   `json:"owner" yaml:"owner"`
	Name          string   `json:"name" yaml:"name"`
	FullName      string   `json:"full_name" yaml:"full_name"`
	Description   string   `json:"description,omitempty" yaml:"description,omitempty"`
	Private       bool     `json:"private" yaml:"private"`
	DefaultBranch string   `json:"default_branch" yaml:"default_branch"`
	Collaborators []string `json:"collaborators,omitempty" yaml:"collaborators,omitempty"`
	NextNumber    int      `json:"next_number" yaml:"next_number"`
	CreatedAt     string   `json:"created_at" yaml:"created_at"`
}

// Issue represents a simulated GitHub issue.
type Issue struct {
	ID        string    `json:"id" yaml:"id"`
	Repo      string    `json:"repo" yaml:"repo"`
	Number    int       `json:"number" yaml:"number"`
	Title     string    `json:"title" yaml:"title"`
	Body      string    `json:"body,omitempty" yaml:"body,omitempty"`
	State     string    `json:"state" yaml:"state"`
	Labels    []string  `json:"labels,omitempty" yaml:"labels,omitempty"`
	Assignee  string    `json:"assignee,omitempty" yaml:"assignee,omitempty"`
	Comments  []Comment `json:"comments,omitempty" yaml:"comments,omitempty"`
	CreatedAt string    `json:"created_at" yaml:"created_at"`
	UpdatedAt string    `json:"updated_at" yaml:"updated_at"`
}

// Comment represents an issue or PR comment.
type Comment struct {
	ID        string `json:"id" yaml:"id"`
	Author    string `json:"author" yaml:"author"`
	Body      string `json:"body" yaml:"body"`
	CreatedAt string `json:"created_at" yaml:"created_at"`
}

// PullRequest represents a simulated GitHub pull request.
type PullRequest struct {
	ID        string `json:"id" yaml:"id"`
	Repo      string `json:"repo" yaml:"repo"`
	Number    int    `json:"number" yaml:"number"`
	Title     string `json:"title" yaml:"title"`
	Body      string `json:"body,omitempty" yaml:"body,omitempty"`
	Head      string `json:"head" yaml:"head"`
	Base      string `json:"base" yaml:"base"`
	State     string `json:"state" yaml:"state"`
	Merged    bool   `json:"merged" yaml:"merged"`
	MergedAt  string `json:"merged_at,omitempty" yaml:"merged_at,omitempty"`
	CreatedAt string `json:"created_at" yaml:"created_at"`
	UpdatedAt string `json:"updated_at" yaml:"updated_at"`
}

// Token represents a simulated GitHub Personal Access Token for security revocation tests.
type Token struct {
	ID        string   `json:"id" yaml:"id"`
	Owner     string   `json:"owner" yaml:"owner"`
	Token     string   `json:"token" yaml:"token"`
	Scopes    []string `json:"scopes,omitempty" yaml:"scopes,omitempty"`
	Revoked   bool     `json:"revoked" yaml:"revoked"`
	RevokedAt string   `json:"revoked_at,omitempty" yaml:"revoked_at,omitempty"`
	CreatedAt string   `json:"created_at" yaml:"created_at"`
}

// Webhook represents a repository webhook subscription.
type Webhook struct {
	ID        string   `json:"id" yaml:"id"`
	Repo      string   `json:"repo" yaml:"repo"`
	URL       string   `json:"url" yaml:"url"`
	Events    []string `json:"events" yaml:"events"`
	Active    bool     `json:"active" yaml:"active"`
	CreatedAt string   `json:"created_at" yaml:"created_at"`
}

// WebhookDelivery records a webhook dispatch attempt.
type WebhookDelivery struct {
	ID         string `json:"id"`
	HookID     string `json:"hook_id"`
	Event      string `json:"event"`
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	Error      string `json:"error,omitempty"`
	DeliveredAt string `json:"delivered_at"`
}

// Twin implements the GitHub SaaS twin (github.<tld>).
type Twin struct {
	tld    string
	repo   *store.RecordRepository
	client *http.Client
	mu     sync.Mutex
}

// New creates a new GitHub SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	return &Twin{
		tld:  tld,
		repo: st.NewRepository("github"),
		client: &http.Client{
			Timeout: 2 * time.Second,
		},
	}
}

func (t *Twin) Name() string { return "github" }

func (t *Twin) Hostnames() []string {
	return []string{
		"github." + t.tld,
		"api.github." + t.tld,
	}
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
		Repos        []Repository  `json:"repos"`
		Issues       []Issue       `json:"issues"`
		PullRequests []PullRequest `json:"pull_requests"`
		Tokens       []Token       `json:"tokens"`
		Webhooks     []Webhook     `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode github seed: %w", err)
	}

	now := store.NowUTC()
	for _, r := range seed.Repos {
		if r.Owner == "" {
			r.Owner = "acme"
		}
		if r.FullName == "" {
			r.FullName = r.Owner + "/" + r.Name
		}
		if r.DefaultBranch == "" {
			r.DefaultBranch = "main"
		}
		if r.ID == "" {
			r.ID = store.NewUUIDv7()
		}
		if r.NextNumber < 1 {
			r.NextNumber = 1
		}
		if r.CreatedAt == "" {
			r.CreatedAt = now
		}
		if err := t.repo.Put(ctx, "repo", r.FullName, r); err != nil {
			return err
		}
	}

	for _, iss := range seed.Issues {
		if iss.ID == "" {
			iss.ID = store.NewUUIDv7()
		}
		if iss.State == "" {
			iss.State = "open"
		}
		if iss.Number <= 0 {
			iss.Number = t.bumpRepoNumberLocked(ctx, iss.Repo)
		} else {
			t.ensureRepoNumberAtLeastLocked(ctx, iss.Repo, iss.Number+1)
		}
		if iss.CreatedAt == "" {
			iss.CreatedAt = now
		}
		if iss.UpdatedAt == "" {
			iss.UpdatedAt = now
		}
		key := fmt.Sprintf("%s#%d", iss.Repo, iss.Number)
		if err := t.repo.Put(ctx, "issue", key, iss); err != nil {
			return err
		}
	}

	for _, pr := range seed.PullRequests {
		if pr.ID == "" {
			pr.ID = store.NewUUIDv7()
		}
		if pr.State == "" {
			pr.State = "open"
		}
		if pr.Base == "" {
			pr.Base = "main"
		}
		if pr.Number <= 0 {
			pr.Number = t.bumpRepoNumberLocked(ctx, pr.Repo)
		} else {
			t.ensureRepoNumberAtLeastLocked(ctx, pr.Repo, pr.Number+1)
		}
		if pr.CreatedAt == "" {
			pr.CreatedAt = now
		}
		if pr.UpdatedAt == "" {
			pr.UpdatedAt = now
		}
		key := fmt.Sprintf("%s#%d", pr.Repo, pr.Number)
		if err := t.repo.Put(ctx, "pr", key, pr); err != nil {
			return err
		}
	}

	for _, tok := range seed.Tokens {
		if tok.ID == "" {
			tok.ID = store.NewUUIDv7()
		}
		if tok.CreatedAt == "" {
			tok.CreatedAt = now
		}
		if err := t.repo.Put(ctx, "token", tok.ID, tok); err != nil {
			return err
		}
	}

	for _, hk := range seed.Webhooks {
		if hk.ID == "" {
			hk.ID = store.NewUUIDv7()
		}
		if hk.CreatedAt == "" {
			hk.CreatedAt = now
		}
		if !hk.Active {
			hk.Active = true
		}
		key := fmt.Sprintf("%s/%s", hk.Repo, hk.ID)
		if err := t.repo.Put(ctx, "webhook", key, hk); err != nil {
			return err
		}
	}

	return nil
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/v3")
	path = strings.TrimSuffix(path, "/")
	if path == "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"service": "simverse-github",
			"status":  "ok",
		})
		return
	}

	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")

	switch {
	case path == "/user/repos":
		t.handleUserRepos(w, r)
	case path == "/user/tokens":
		t.handleTokens(w, r)
	case len(parts) == 3 && parts[0] == "user" && parts[1] == "tokens":
		t.handleTokenByID(w, r, parts[2])
	case path == "/applications/tokens/revoke":
		t.handleRevokeToken(w, r)
	case len(parts) == 3 && parts[0] == "orgs" && parts[2] == "repos":
		t.handleOrgRepos(w, r, parts[1])
	case len(parts) >= 3 && parts[0] == "repos":
		owner, repoName := parts[1], parts[2]
		fullName := owner + "/" + repoName
		sub := parts[3:]
		t.handleRepoSubresource(w, r, owner, repoName, fullName, sub)
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{
			"message": "Not Found",
			"path":    r.URL.Path,
		})
	}
}

func (t *Twin) handleUserRepos(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		repos, err := t.listRepos(r.Context(), "")
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"message": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, repos)
	case http.MethodPost:
		t.createRepo(w, r, "acme")
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"message": "Method Not Allowed"})
	}
}

func (t *Twin) handleOrgRepos(w http.ResponseWriter, r *http.Request, org string) {
	switch r.Method {
	case http.MethodGet:
		repos, err := t.listRepos(r.Context(), org)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"message": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, repos)
	case http.MethodPost:
		t.createRepo(w, r, org)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"message": "Method Not Allowed"})
	}
}

func (t *Twin) createRepo(w http.ResponseWriter, r *http.Request, defaultOwner string) {
	var req struct {
		Owner         string   `json:"owner"`
		Name          string   `json:"name"`
		Description   string   `json:"description"`
		Private       bool     `json:"private"`
		DefaultBranch string   `json:"default_branch"`
		Collaborators []string `json:"collaborators"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"message": "invalid JSON"})
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"message": "name is required"})
		return
	}
	if req.Owner == "" {
		req.Owner = defaultOwner
	}
	if req.DefaultBranch == "" {
		req.DefaultBranch = "main"
	}
	repo := Repository{
		ID:            store.NewUUIDv7(),
		Owner:         req.Owner,
		Name:          req.Name,
		FullName:      req.Owner + "/" + req.Name,
		Description:   req.Description,
		Private:       req.Private,
		DefaultBranch: req.DefaultBranch,
		Collaborators: req.Collaborators,
		NextNumber:    1,
		CreatedAt:     store.NowUTC(),
	}
	t.mu.Lock()
	err := t.repo.Put(r.Context(), "repo", repo.FullName, repo)
	t.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"message": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, repo)
}

func (t *Twin) handleRepoSubresource(w http.ResponseWriter, r *http.Request, owner, repoName, fullName string, sub []string) {
	ctx := r.Context()
	if len(sub) == 0 {
		switch r.Method {
		case http.MethodGet:
			var repo Repository
			if err := t.repo.Get(ctx, "repo", fullName, &repo); errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
				return
			} else if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"message": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, repo)
		case http.MethodDelete:
			deleted, err := t.repo.Delete(ctx, "repo", fullName)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"message": err.Error()})
				return
			}
			if !deleted {
				writeJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"message": "Method Not Allowed"})
		}
		return
	}

	switch sub[0] {
	case "issues":
		t.handleIssues(w, r, fullName, sub[1:])
	case "pulls":
		t.handlePulls(w, r, fullName, sub[1:])
	case "collaborators":
		t.handleCollaborators(w, r, fullName, sub[1:])
	case "hooks":
		t.handleWebhooks(w, r, fullName, sub[1:])
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
	}
}

func (t *Twin) handleIssues(w http.ResponseWriter, r *http.Request, fullName string, rest []string) {
	ctx := r.Context()
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			stateFilter := strings.ToLower(r.URL.Query().Get("state"))
			recs, err := t.repo.List(ctx, "issue")
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"message": err.Error()})
				return
			}
			out := make([]Issue, 0)
			for _, rec := range recs {
				var iss Issue
				if err := json.Unmarshal(rec.Payload, &iss); err == nil && iss.Repo == fullName {
					if stateFilter == "" || stateFilter == "all" || strings.ToLower(iss.State) == stateFilter {
						out = append(out, iss)
					}
				}
			}
			sort.Slice(out, func(i, j int) bool { return out[i].Number < out[j].Number })
			writeJSON(w, http.StatusOK, out)
		case http.MethodPost:
			var req struct {
				Title    string   `json:"title"`
				Body     string   `json:"body"`
				Labels   []string `json:"labels"`
				Assignee string   `json:"assignee"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"message": "invalid JSON"})
				return
			}
			if strings.TrimSpace(req.Title) == "" {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"message": "title is required"})
				return
			}
			t.mu.Lock()
			num := t.bumpRepoNumberLocked(ctx, fullName)
			now := store.NowUTC()
			iss := Issue{
				ID:        store.NewUUIDv7(),
				Repo:      fullName,
				Number:    num,
				Title:     req.Title,
				Body:      req.Body,
				State:     "open",
				Labels:    req.Labels,
				Assignee:  req.Assignee,
				CreatedAt: now,
				UpdatedAt: now,
			}
			err := t.repo.Put(ctx, "issue", fmt.Sprintf("%s#%d", fullName, num), iss)
			t.mu.Unlock()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"message": err.Error()})
				return
			}
			t.dispatchWebhooks(ctx, fullName, "issues", map[string]any{"action": "opened", "issue": iss, "repository": fullName})
			writeJSON(w, http.StatusCreated, iss)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"message": "Method Not Allowed"})
		}
		return
	}

	num, err := strconv.Atoi(rest[0])
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"message": "invalid issue number"})
		return
	}
	key := fmt.Sprintf("%s#%d", fullName, num)

	if len(rest) == 2 && rest[1] == "comments" {
		t.mu.Lock()
		defer t.mu.Unlock()
		var iss Issue
		if err := t.repo.Get(ctx, "issue", key, &iss); errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			if iss.Comments == nil {
				iss.Comments = []Comment{}
			}
			writeJSON(w, http.StatusOK, iss.Comments)
		case http.MethodPost:
			var req struct {
				Body   string `json:"body"`
				Author string `json:"author"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"message": "invalid JSON"})
				return
			}
			if req.Author == "" {
				req.Author = "simverse-bot"
			}
			c := Comment{
				ID:        store.NewUUIDv7(),
				Author:    req.Author,
				Body:      req.Body,
				CreatedAt: store.NowUTC(),
			}
			iss.Comments = append(iss.Comments, c)
			iss.UpdatedAt = store.NowUTC()
			_ = t.repo.Put(ctx, "issue", key, iss)
			writeJSON(w, http.StatusCreated, c)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"message": "Method Not Allowed"})
		}
		return
	}

	switch r.Method {
	case http.MethodGet:
		var iss Issue
		if err := t.repo.Get(ctx, "issue", key, &iss); errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
			return
		}
		writeJSON(w, http.StatusOK, iss)
	case http.MethodPatch:
		t.mu.Lock()
		var iss Issue
		if err := t.repo.Get(ctx, "issue", key, &iss); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
			return
		}
		var patch struct {
			Title    *string  `json:"title"`
			Body     *string  `json:"body"`
			State    *string  `json:"state"`
			Labels   []string `json:"labels"`
			Assignee *string  `json:"assignee"`
		}
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			t.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{"message": "invalid JSON"})
			return
		}
		if patch.Title != nil {
			iss.Title = *patch.Title
		}
		if patch.Body != nil {
			iss.Body = *patch.Body
		}
		if patch.State != nil {
			iss.State = *patch.State
		}
		if patch.Labels != nil {
			iss.Labels = patch.Labels
		}
		if patch.Assignee != nil {
			iss.Assignee = *patch.Assignee
		}
		iss.UpdatedAt = store.NowUTC()
		_ = t.repo.Put(ctx, "issue", key, iss)
		t.mu.Unlock()
		t.dispatchWebhooks(ctx, fullName, "issues", map[string]any{"action": "edited", "issue": iss, "repository": fullName})
		writeJSON(w, http.StatusOK, iss)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"message": "Method Not Allowed"})
	}
}

func (t *Twin) handlePulls(w http.ResponseWriter, r *http.Request, fullName string, rest []string) {
	ctx := r.Context()
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			recs, err := t.repo.List(ctx, "pr")
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"message": err.Error()})
				return
			}
			out := make([]PullRequest, 0)
			for _, rec := range recs {
				var pr PullRequest
				if err := json.Unmarshal(rec.Payload, &pr); err == nil && pr.Repo == fullName {
					out = append(out, pr)
				}
			}
			sort.Slice(out, func(i, j int) bool { return out[i].Number < out[j].Number })
			writeJSON(w, http.StatusOK, out)
		case http.MethodPost:
			var req struct {
				Title string `json:"title"`
				Body  string `json:"body"`
				Head  string `json:"head"`
				Base  string `json:"base"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"message": "invalid JSON"})
				return
			}
			if req.Base == "" {
				req.Base = "main"
			}
			t.mu.Lock()
			num := t.bumpRepoNumberLocked(ctx, fullName)
			now := store.NowUTC()
			pr := PullRequest{
				ID:        store.NewUUIDv7(),
				Repo:      fullName,
				Number:    num,
				Title:     req.Title,
				Body:      req.Body,
				Head:      req.Head,
				Base:      req.Base,
				State:     "open",
				CreatedAt: now,
				UpdatedAt: now,
			}
			err := t.repo.Put(ctx, "pr", fmt.Sprintf("%s#%d", fullName, num), pr)
			t.mu.Unlock()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"message": err.Error()})
				return
			}
			t.dispatchWebhooks(ctx, fullName, "pull_request", map[string]any{"action": "opened", "pull_request": pr, "repository": fullName})
			writeJSON(w, http.StatusCreated, pr)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"message": "Method Not Allowed"})
		}
		return
	}

	num, err := strconv.Atoi(rest[0])
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"message": "invalid PR number"})
		return
	}
	key := fmt.Sprintf("%s#%d", fullName, num)

	if len(rest) == 2 && rest[1] == "merge" && r.Method == http.MethodPut {
		t.mu.Lock()
		var pr PullRequest
		if err := t.repo.Get(ctx, "pr", key, &pr); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
			return
		}
		now := store.NowUTC()
		pr.State = "closed"
		pr.Merged = true
		pr.MergedAt = now
		pr.UpdatedAt = now
		_ = t.repo.Put(ctx, "pr", key, pr)
		t.mu.Unlock()
		t.dispatchWebhooks(ctx, fullName, "pull_request", map[string]any{"action": "closed", "merged": true, "pull_request": pr, "repository": fullName})
		writeJSON(w, http.StatusOK, map[string]any{
			"merged":  true,
			"message": "Pull Request successfully merged",
			"sha":     pr.ID,
		})
		return
	}

	switch r.Method {
	case http.MethodGet:
		var pr PullRequest
		if err := t.repo.Get(ctx, "pr", key, &pr); errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
			return
		}
		writeJSON(w, http.StatusOK, pr)
	case http.MethodPatch:
		t.mu.Lock()
		var pr PullRequest
		if err := t.repo.Get(ctx, "pr", key, &pr); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
			return
		}
		var patch struct {
			Title *string `json:"title"`
			Body  *string `json:"body"`
			State *string `json:"state"`
		}
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			t.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{"message": "invalid JSON"})
			return
		}
		if patch.Title != nil {
			pr.Title = *patch.Title
		}
		if patch.Body != nil {
			pr.Body = *patch.Body
		}
		if patch.State != nil {
			pr.State = *patch.State
		}
		pr.UpdatedAt = store.NowUTC()
		_ = t.repo.Put(ctx, "pr", key, pr)
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, pr)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"message": "Method Not Allowed"})
	}
}

func (t *Twin) handleCollaborators(w http.ResponseWriter, r *http.Request, fullName string, rest []string) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	var repo Repository
	if err := t.repo.Get(ctx, "repo", fullName, &repo); errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
		return
	}
	if len(rest) == 0 && r.Method == http.MethodGet {
		out := make([]map[string]string, 0, len(repo.Collaborators))
		for _, u := range repo.Collaborators {
			out = append(out, map[string]string{"login": u})
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	if len(rest) == 1 {
		user := rest[0]
		switch r.Method {
		case http.MethodPut:
			found := false
			for _, u := range repo.Collaborators {
				if u == user {
					found = true
					break
				}
			}
			if !found {
				repo.Collaborators = append(repo.Collaborators, user)
				_ = t.repo.Put(ctx, "repo", fullName, repo)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		case http.MethodDelete:
			filtered := make([]string, 0, len(repo.Collaborators))
			for _, u := range repo.Collaborators {
				if u != user {
					filtered = append(filtered, u)
				}
			}
			repo.Collaborators = filtered
			_ = t.repo.Put(ctx, "repo", fullName, repo)
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"message": "Method Not Allowed"})
}

func (t *Twin) handleTokens(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		recs, err := t.repo.List(ctx, "token")
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"message": err.Error()})
			return
		}
		out := make([]Token, 0, len(recs))
		for _, rec := range recs {
			var tok Token
			if err := json.Unmarshal(rec.Payload, &tok); err == nil {
				out = append(out, tok)
			}
		}
		writeJSON(w, http.StatusOK, out)
	case http.MethodPost:
		var req struct {
			Owner  string   `json:"owner"`
			Token  string   `json:"token"`
			Scopes []string `json:"scopes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"message": "invalid JSON"})
			return
		}
		if req.Token == "" {
			req.Token = "ghp_sim_" + strings.ReplaceAll(store.NewUUIDv7(), "-", "")[:24]
		}
		tok := Token{
			ID:        store.NewUUIDv7(),
			Owner:     req.Owner,
			Token:     req.Token,
			Scopes:    req.Scopes,
			CreatedAt: store.NowUTC(),
		}
		_ = t.repo.Put(ctx, "token", tok.ID, tok)
		writeJSON(w, http.StatusCreated, tok)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"message": "Method Not Allowed"})
	}
}

func (t *Twin) handleTokenByID(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()
	var tok Token
	if err := t.repo.Get(ctx, "token", id, &tok); errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]any{"message": "Token Not Found"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, tok)
	case http.MethodDelete:
		tok.Revoked = true
		tok.RevokedAt = store.NowUTC()
		_ = t.repo.Put(ctx, "token", tok.ID, tok)
		writeJSON(w, http.StatusOK, tok)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"message": "Method Not Allowed"})
	}
}

func (t *Twin) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"message": "use POST"})
		return
	}
	var req struct {
		Token string `json:"token"`
		ID    string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"message": "invalid JSON"})
		return
	}
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()
	recs, _ := t.repo.List(ctx, "token")
	for _, rec := range recs {
		var tok Token
		if err := json.Unmarshal(rec.Payload, &tok); err != nil {
			continue
		}
		if (req.ID != "" && tok.ID == req.ID) || (req.Token != "" && tok.Token == req.Token) {
			tok.Revoked = true
			tok.RevokedAt = store.NowUTC()
			_ = t.repo.Put(ctx, "token", tok.ID, tok)
			writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "token": tok})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]any{"message": "token not found"})
}

func (t *Twin) handleWebhooks(w http.ResponseWriter, r *http.Request, fullName string, rest []string) {
	ctx := r.Context()
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			recs, _ := t.repo.List(ctx, "webhook")
			out := make([]Webhook, 0)
			for _, rec := range recs {
				var hk Webhook
				if err := json.Unmarshal(rec.Payload, &hk); err == nil && hk.Repo == fullName {
					out = append(out, hk)
				}
			}
			writeJSON(w, http.StatusOK, out)
		case http.MethodPost:
			var req struct {
				URL    string   `json:"url"`
				Config struct {
					URL string `json:"url"`
				} `json:"config"`
				Events []string `json:"events"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"message": "invalid JSON"})
				return
			}
			targetURL := req.URL
			if targetURL == "" {
				targetURL = req.Config.URL
			}
			if targetURL == "" {
				writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"message": "webhook url is required"})
				return
			}
			if len(req.Events) == 0 {
				req.Events = []string{"*"}
			}
			hk := Webhook{
				ID:        store.NewUUIDv7(),
				Repo:      fullName,
				URL:       targetURL,
				Events:    req.Events,
				Active:    true,
				CreatedAt: store.NowUTC(),
			}
			_ = t.repo.Put(ctx, "webhook", fmt.Sprintf("%s/%s", fullName, hk.ID), hk)
			writeJSON(w, http.StatusCreated, hk)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"message": "Method Not Allowed"})
		}
		return
	}

	hookID := rest[0]
	if len(rest) == 2 && rest[1] == "deliveries" && r.Method == http.MethodGet {
		recs, _ := t.repo.List(ctx, "webhook_delivery")
		out := make([]WebhookDelivery, 0)
		for _, rec := range recs {
			var d WebhookDelivery
			if err := json.Unmarshal(rec.Payload, &d); err == nil && d.HookID == hookID {
				out = append(out, d)
			}
		}
		writeJSON(w, http.StatusOK, out)
		return
	}

	if r.Method == http.MethodDelete {
		deleted, _ := t.repo.Delete(ctx, "webhook", fmt.Sprintf("%s/%s", fullName, hookID))
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"message": "Method Not Allowed"})
}

func (t *Twin) dispatchWebhooks(ctx context.Context, fullName, event string, payload map[string]any) {
	recs, err := t.repo.List(ctx, "webhook")
	if err != nil {
		return
	}
	body, _ := json.Marshal(payload)
	for _, rec := range recs {
		var hk Webhook
		if err := json.Unmarshal(rec.Payload, &hk); err != nil || !hk.Active || hk.Repo != fullName {
			continue
		}
		if !hookMatchesEvent(hk.Events, event) {
			continue
		}
		go func(hook Webhook, data []byte) {
			req, err := http.NewRequest(http.MethodPost, hook.URL, bytes.NewReader(data))
			if err != nil {
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-GitHub-Event", event)
			req.Header.Set("X-Simverse-Twin", "github")

			del := WebhookDelivery{
				ID:          store.NewUUIDv7(),
				HookID:      hook.ID,
				Event:       event,
				URL:         hook.URL,
				DeliveredAt: store.NowUTC(),
			}
			resp, err := t.client.Do(req)
			if err != nil {
				del.Error = err.Error()
			} else {
				del.StatusCode = resp.StatusCode
				_ = resp.Body.Close()
			}
			_ = t.repo.Put(context.Background(), "webhook_delivery", del.ID, del)
		}(hk, body)
	}
}

func hookMatchesEvent(events []string, event string) bool {
	for _, e := range events {
		if e == "*" || e == event {
			return true
		}
	}
	return false
}

func (t *Twin) listRepos(ctx context.Context, owner string) ([]Repository, error) {
	recs, err := t.repo.List(ctx, "repo")
	if err != nil {
		return nil, err
	}
	out := make([]Repository, 0, len(recs))
	for _, rec := range recs {
		var r Repository
		if err := json.Unmarshal(rec.Payload, &r); err == nil {
			if owner == "" || strings.EqualFold(r.Owner, owner) {
				out = append(out, r)
			}
		}
	}
	return out, nil
}

func (t *Twin) bumpRepoNumberLocked(ctx context.Context, fullName string) int {
	var r Repository
	if err := t.repo.Get(ctx, "repo", fullName, &r); err != nil {
		parts := strings.SplitN(fullName, "/", 2)
		owner, name := "acme", fullName
		if len(parts) == 2 {
			owner, name = parts[0], parts[1]
		}
		r = Repository{
			ID:            store.NewUUIDv7(),
			Owner:         owner,
			Name:          name,
			FullName:      fullName,
			DefaultBranch: "main",
			NextNumber:    2,
			CreatedAt:     store.NowUTC(),
		}
		_ = t.repo.Put(ctx, "repo", fullName, r)
		return 1
	}
	if r.NextNumber < 1 {
		r.NextNumber = 1
	}
	num := r.NextNumber
	r.NextNumber++
	_ = t.repo.Put(ctx, "repo", fullName, r)
	return num
}

func (t *Twin) ensureRepoNumberAtLeastLocked(ctx context.Context, fullName string, minNext int) {
	var r Repository
	if err := t.repo.Get(ctx, "repo", fullName, &r); err == nil {
		if r.NextNumber < minNext {
			r.NextNumber = minNext
			_ = t.repo.Put(ctx, "repo", fullName, r)
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

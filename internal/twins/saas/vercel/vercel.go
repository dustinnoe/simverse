package vercel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time check that Twin implements core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

// Twin implements the Vercel REST API SaaS twin (vercel.<tld>, api.vercel.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

func defaultCredentials() []saasutil.Credential {
	return []saasutil.Credential{
		{
			ID:     "default-vercel-access-token",
			Kind:   saasutil.AuthKindBearer,
			Token:  DefaultAccessToken,
			Owner:  defaultUserFullName,
			Email:  defaultUserEmail,
			Scopes: []string{"user", "projects", "deployments", "domains", "webhooks"},
		},
		{
			ID:           "default-vercel-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        "Simverse Vercel Integration",
			Email:        defaultUserEmail,
			Scopes:       []string{"user", "projects", "deployments", "domains", "webhooks"},
		},
	}
}

// New creates a new Vercel SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	if strings.TrimSpace(tld) == "" {
		tld = "simverse"
	}
	repo := st.NewRepository("vercel")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin identifier.
func (t *Twin) Name() string { return "vercel" }

// Hostnames returns the virtual hostnames routed to this twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"vercel." + t.tld,
		"api.vercel." + t.tld,
	}
}

// Handler returns the HTTP handler serving the Vercel REST API.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset clears all persisted Vercel domain records and seeded credentials.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// AuthStore exposes the twin's persistent credential store for inspection and revocation.
func (t *Twin) AuthStore() *saasutil.AuthStore {
	return t.auth
}

// WebhookDeliveries returns all recorded outbound webhook delivery attempts.
func (t *Twin) WebhookDeliveries(ctx context.Context) ([]saasutil.WebhookDelivery, error) {
	return t.webhooks.ListDeliveries(ctx)
}

// Seed populates credentials, user, teams, projects, environment variables, domains,
// deployments, and webhooks from scenario YAML/JSON data.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed vercel auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedEnv struct {
		ID        string   `json:"id"`
		ProjectID string   `json:"projectId"`
		Project   string   `json:"project"`
		TeamID    string   `json:"teamId"`
		TeamSlug  string   `json:"teamSlug"`
		Key       string   `json:"key"`
		Value     string   `json:"value"`
		Type      string   `json:"type"`
		Target    []string `json:"target"`
		GitBranch string   `json:"gitBranch"`
		Comment   string   `json:"comment"`
		CreatedAt int64    `json:"createdAt"`
		UpdatedAt int64    `json:"updatedAt"`
	}
	type seedDomain struct {
		Name               string  `json:"name"`
		ApexName           string  `json:"apexName"`
		ProjectID          string  `json:"projectId"`
		Project            string  `json:"project"`
		TeamID             string  `json:"teamId"`
		TeamSlug           string  `json:"teamSlug"`
		Redirect           *string `json:"redirect"`
		RedirectStatusCode *int    `json:"redirectStatusCode"`
		GitBranch          *string `json:"gitBranch"`
		Verified           *bool   `json:"verified"`
		CreatedAt          int64   `json:"createdAt"`
		UpdatedAt          int64   `json:"updatedAt"`
	}
	type seedProject struct {
		Project
		TeamSlug string       `json:"teamSlug"`
		Env      []seedEnv    `json:"env"`
		Domains  []seedDomain `json:"domains"`
	}
	type seedDeployment struct {
		Deployment
		Project  string `json:"project"`
		TeamSlug string `json:"teamSlug"`
	}
	type seedWebhook struct {
		Webhook
		TeamSlug string `json:"teamSlug"`
	}

	var seed struct {
		User                 *User            `json:"user"`
		Teams                []Team           `json:"teams"`
		Projects             []seedProject    `json:"projects"`
		Envs                 []seedEnv        `json:"envs"`
		EnvironmentVariables []seedEnv        `json:"environment_variables"`
		Domains              []seedDomain     `json:"domains"`
		Deployments          []seedDeployment `json:"deployments"`
		Webhooks             []seedWebhook    `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode vercel seed: %w", err)
	}

	now := nowMilli()

	// User
	user := t.loadUserLocked(ctx)
	if seed.User != nil {
		if seed.User.ID != "" {
			user.ID = seed.User.ID
		}
		if seed.User.UID != "" {
			user.UID = seed.User.UID
		} else {
			user.UID = user.ID
		}
		if seed.User.Email != "" {
			user.Email = seed.User.Email
		}
		if seed.User.Name != "" {
			user.Name = seed.User.Name
		}
		if seed.User.Username != "" {
			user.Username = seed.User.Username
		}
		if seed.User.Avatar != nil {
			user.Avatar = seed.User.Avatar
		}
		if seed.User.DefaultTeamID != nil {
			user.DefaultTeamID = seed.User.DefaultTeamID
		}
		if seed.User.CreatedAt > 0 {
			user.CreatedAt = seed.User.CreatedAt
		}
		if err := t.repo.Put(ctx, kindUser, "default", user); err != nil {
			return err
		}
	}

	// Teams
	teamBySlug := make(map[string]Team)
	teamByID := make(map[string]Team)
	for _, tm := range seed.Teams {
		if tm.ID == "" {
			tm.ID = saasutil.RandomID("team_", 8)
		}
		if tm.Slug == "" {
			tm.Slug = slugify(tm.Name)
		}
		if tm.Name == "" {
			tm.Name = tm.Slug
		}
		if tm.CreatorID == "" {
			tm.CreatorID = user.ID
		}
		if tm.CreatedAt == 0 {
			tm.CreatedAt = now
		}
		if tm.UpdatedAt == 0 {
			tm.UpdatedAt = tm.CreatedAt
		}
		if err := t.repo.Put(ctx, kindTeam, tm.ID, tm); err != nil {
			return err
		}
		teamByID[tm.ID] = tm
		teamBySlug[strings.ToLower(tm.Slug)] = tm
	}

	resolveSeedTeam := func(teamID, teamSlug string) (string, string) {
		teamID = strings.TrimSpace(teamID)
		teamSlug = strings.TrimSpace(teamSlug)
		if teamID != "" {
			if tm, ok := teamByID[teamID]; ok {
				return tm.ID, tm.Slug
			}
			return teamID, teamSlug
		}
		if teamSlug != "" {
			if tm, ok := teamBySlug[strings.ToLower(teamSlug)]; ok {
				return tm.ID, tm.Slug
			}
			return "team_" + slugify(teamSlug), teamSlug
		}
		return "", ""
	}

	// Projects
	projectsByKey := make(map[string]Project)
	for _, sp := range seed.Projects {
		p := sp.Project
		if p.ID == "" {
			p.ID = saasutil.RandomID("prj_", 12)
		}
		if p.Name == "" {
			p.Name = "project-" + p.ID[len(p.ID)-6:]
		}
		p.TeamID, p.TeamSlug = resolveSeedTeam(p.TeamID, sp.TeamSlug)
		if p.AccountID == "" {
			if p.TeamID != "" {
				p.AccountID = p.TeamID
			} else {
				p.AccountID = user.ID
			}
		}
		if p.NodeVersion == "" {
			p.NodeVersion = "20.x"
		}
		if p.CreatedAt == 0 {
			p.CreatedAt = now
		}
		if p.UpdatedAt == 0 {
			p.UpdatedAt = p.CreatedAt
		}
		if err := t.repo.Put(ctx, kindProject, p.ID, p); err != nil {
			return err
		}
		projectsByKey[p.ID] = p
		projectsByKey[strings.ToLower(p.Name)] = p

		for _, se := range sp.Env {
			ev := normalizeSeedEnv(se.ID, p.ID, p.TeamID, p.TeamSlug, se.Key, se.Value, se.Type, se.Target, se.GitBranch, se.Comment, se.CreatedAt, se.UpdatedAt, now)
			if err := t.repo.Put(ctx, kindEnvVar, ev.ID, ev); err != nil {
				return err
			}
		}
		for _, sd := range sp.Domains {
			dom := normalizeSeedDomain(sd.Name, sd.ApexName, p.ID, p.TeamID, p.TeamSlug, sd.Redirect, sd.RedirectStatusCode, sd.GitBranch, sd.Verified, sd.CreatedAt, sd.UpdatedAt, now)
			if dom.Name == "" {
				continue
			}
			if err := t.repo.Put(ctx, kindDomain, domainRecordKey(p.ID, dom.Name), dom); err != nil {
				return err
			}
		}
	}

	// Standalone envs
	allEnvs := append(seed.Envs, seed.EnvironmentVariables...)
	for _, se := range allEnvs {
		pid := strings.TrimSpace(se.ProjectID)
		tid, tslug := resolveSeedTeam(se.TeamID, se.TeamSlug)
		if pid == "" && se.Project != "" {
			if p, ok := projectsByKey[se.Project]; ok {
				pid = p.ID
				tid, tslug = p.TeamID, p.TeamSlug
			} else if p, ok := projectsByKey[strings.ToLower(se.Project)]; ok {
				pid = p.ID
				tid, tslug = p.TeamID, p.TeamSlug
			}
		} else if p, ok := projectsByKey[pid]; ok {
			tid, tslug = p.TeamID, p.TeamSlug
		}
		ev := normalizeSeedEnv(se.ID, pid, tid, tslug, se.Key, se.Value, se.Type, se.Target, se.GitBranch, se.Comment, se.CreatedAt, se.UpdatedAt, now)
		if err := t.repo.Put(ctx, kindEnvVar, ev.ID, ev); err != nil {
			return err
		}
	}

	// Standalone domains
	for _, sd := range seed.Domains {
		pid := strings.TrimSpace(sd.ProjectID)
		tid, tslug := resolveSeedTeam(sd.TeamID, sd.TeamSlug)
		if pid == "" && sd.Project != "" {
			if p, ok := projectsByKey[sd.Project]; ok {
				pid = p.ID
				tid, tslug = p.TeamID, p.TeamSlug
			} else if p, ok := projectsByKey[strings.ToLower(sd.Project)]; ok {
				pid = p.ID
				tid, tslug = p.TeamID, p.TeamSlug
			}
		} else if p, ok := projectsByKey[pid]; ok {
			tid, tslug = p.TeamID, p.TeamSlug
		}
		dom := normalizeSeedDomain(sd.Name, sd.ApexName, pid, tid, tslug, sd.Redirect, sd.RedirectStatusCode, sd.GitBranch, sd.Verified, sd.CreatedAt, sd.UpdatedAt, now)
		if dom.Name == "" {
			continue
		}
		if err := t.repo.Put(ctx, kindDomain, domainRecordKey(pid, dom.Name), dom); err != nil {
			return err
		}
	}

	// Deployments
	for _, sd := range seed.Deployments {
		d := sd.Deployment
		if d.ID == "" && d.UID != "" {
			d.ID = d.UID
		}
		if d.ID == "" {
			d.ID = saasutil.RandomID("dpl_", 12)
		}
		d.UID = d.ID
		d.TeamID, d.TeamSlug = resolveSeedTeam(d.TeamID, sd.TeamSlug)
		if d.ProjectID == "" && sd.Project != "" {
			if p, ok := projectsByKey[sd.Project]; ok {
				d.ProjectID = p.ID
				if d.Name == "" {
					d.Name = p.Name
				}
				if d.TeamID == "" {
					d.TeamID, d.TeamSlug = p.TeamID, p.TeamSlug
				}
			} else if p, ok := projectsByKey[strings.ToLower(sd.Project)]; ok {
				d.ProjectID = p.ID
				if d.Name == "" {
					d.Name = p.Name
				}
				if d.TeamID == "" {
					d.TeamID, d.TeamSlug = p.TeamID, p.TeamSlug
				}
			}
		} else if p, ok := projectsByKey[d.ProjectID]; ok {
			if d.Name == "" {
				d.Name = p.Name
			}
			if d.TeamID == "" {
				d.TeamID, d.TeamSlug = p.TeamID, p.TeamSlug
			}
		}
		if d.Name == "" {
			d.Name = "simverse-app"
		}
		if d.AccountID == "" {
			if d.TeamID != "" {
				d.AccountID = d.TeamID
			} else {
				d.AccountID = user.ID
			}
		}
		if d.ReadyState == "" {
			if d.State != "" {
				d.ReadyState = strings.ToUpper(d.State)
			} else {
				d.ReadyState = "READY"
			}
		} else {
			d.ReadyState = strings.ToUpper(d.ReadyState)
		}
		d.State = d.ReadyState
		d.Status = d.ReadyState
		if d.Type == "" {
			d.Type = "LAMBDAS"
		}
		if d.Target == "" {
			d.Target = "production"
		}
		if len(d.Regions) == 0 {
			d.Regions = []string{defaultRegion}
		}
		if d.URL == "" {
			suffix := d.ID
			if len(suffix) > 8 {
				suffix = suffix[len(suffix)-8:]
			}
			d.URL = fmt.Sprintf("%s-%s.vercel.%s", slugify(d.Name), suffix, t.tld)
		}
		if d.InspectorURL == "" {
			d.InspectorURL = fmt.Sprintf("https://vercel.%s/%s/%s/%s", t.tld, user.Username, slugify(d.Name), d.ID)
		}
		if d.Creator.UID == "" {
			d.Creator = DeploymentCreator{
				UID:      user.ID,
				Email:    user.Email,
				Username: user.Username,
			}
		}
		if d.CreatedAt == 0 {
			if d.Created > 0 {
				d.CreatedAt = d.Created
			} else {
				d.CreatedAt = now
			}
		}
		d.Created = d.CreatedAt
		if d.ReadyState == "READY" && d.Ready == 0 {
			d.Ready = d.CreatedAt
		}
		if err := t.repo.Put(ctx, kindDeployment, d.ID, d); err != nil {
			return err
		}
	}

	// Webhooks
	for _, sw := range seed.Webhooks {
		w := sw.Webhook
		if w.ID == "" {
			w.ID = saasutil.RandomID("hook_", 10)
		}
		w.TeamID, w.TeamSlug = resolveSeedTeam(w.TeamID, sw.TeamSlug)
		if w.OwnerID == "" {
			if w.TeamID != "" {
				w.OwnerID = w.TeamID
			} else {
				w.OwnerID = user.ID
			}
		}
		if w.Secret == "" {
			w.Secret = saasutil.RandomID("whsec_", 16)
		}
		if w.CreatedAt == 0 {
			w.CreatedAt = now
		}
		if w.UpdatedAt == 0 {
			w.UpdatedAt = w.CreatedAt
		}
		if err := t.repo.Put(ctx, kindWebhook, w.ID, w); err != nil {
			return err
		}
	}

	return nil
}

func normalizeSeedEnv(id, projectID, teamID, teamSlug, key, value, envType string, target []string, gitBranch, comment string, createdAt, updatedAt, now int64) EnvVar {
	if id == "" {
		id = saasutil.RandomID("env_", 10)
	}
	if envType == "" {
		envType = "encrypted"
	}
	if len(target) == 0 {
		target = []string{"production", "preview", "development"}
	}
	if createdAt == 0 {
		createdAt = now
	}
	if updatedAt == 0 {
		updatedAt = createdAt
	}
	return EnvVar{
		ID:        id,
		ProjectID: projectID,
		TeamID:    teamID,
		TeamSlug:  teamSlug,
		Key:       key,
		Value:     value,
		Type:      envType,
		Target:    target,
		GitBranch: gitBranch,
		Comment:   comment,
		CreatedAt: createdAt,
		UpdatedAt: updatedAt,
	}
}

func normalizeSeedDomain(name, apex, projectID, teamID, teamSlug string, redirect *string, redirectStatus *int, gitBranch *string, verified *bool, createdAt, updatedAt, now int64) ProjectDomain {
	name = strings.ToLower(strings.TrimSpace(name))
	if apex == "" {
		apex = apexDomain(name)
	}
	ver := true
	if verified != nil {
		ver = *verified
	}
	if createdAt == 0 {
		createdAt = now
	}
	if updatedAt == 0 {
		updatedAt = createdAt
	}
	return ProjectDomain{
		Name:               name,
		ApexName:           apex,
		ProjectID:          projectID,
		TeamID:             teamID,
		TeamSlug:           teamSlug,
		Redirect:           redirect,
		RedirectStatusCode: redirectStatus,
		GitBranch:          gitBranch,
		Verified:           ver,
		CreatedAt:          createdAt,
		UpdatedAt:          updatedAt,
	}
}

// --- Error & Auth Helpers ---

func writeVercelError(w http.ResponseWriter, status int, code, message string) {
	saasutil.WriteJSON(w, status, ErrorResponse{
		Error: ErrorDetail{
			Code:    code,
			Message: message,
		},
	})
}

func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="vercel"`)
	writeVercelError(w, http.StatusUnauthorized, "forbidden", "Not authorized")
}

func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, bool) {
	tok, ok := saasutil.ExtractBearer(r)
	if !ok {
		return saasutil.Credential{}, false
	}
	return t.auth.ValidateToken(r.Context(), tok, saasutil.AuthKindBearer, saasutil.AuthKindOAuthAccess)
}

// --- Scope & Store Helpers ---

type teamScope struct {
	explicit bool
	teamID   string
	slug     string
}

func (t *Twin) resolveScopeLocked(ctx context.Context, r *http.Request) teamScope {
	q := r.URL.Query()
	teamID := strings.TrimSpace(q.Get("teamId"))
	slug := strings.TrimSpace(q.Get("slug"))
	if teamID == "" && slug == "" {
		return teamScope{}
	}
	sc := teamScope{explicit: true, teamID: teamID, slug: slug}
	teams := t.listTeamsLocked(ctx)
	if teamID != "" {
		for _, tm := range teams {
			if tm.ID == teamID {
				sc.slug = tm.Slug
				return sc
			}
		}
		return sc
	}
	for _, tm := range teams {
		if strings.EqualFold(tm.Slug, slug) {
			sc.teamID = tm.ID
			sc.slug = tm.Slug
			return sc
		}
	}
	sc.teamID = "team_" + slugify(slug)
	return sc
}

func (sc teamScope) matches(itemTeamID, itemTeamSlug string) bool {
	if !sc.explicit {
		return itemTeamID == ""
	}
	if sc.teamID != "" && itemTeamID == sc.teamID {
		return true
	}
	if sc.slug != "" && (strings.EqualFold(itemTeamSlug, sc.slug) || strings.EqualFold(itemTeamID, sc.slug)) {
		return true
	}
	return false
}

func (t *Twin) loadUserLocked(ctx context.Context) User {
	var u User
	if err := t.repo.Get(ctx, kindUser, "default", &u); err == nil && u.ID != "" {
		return u
	}
	return User{
		ID:        defaultUserID,
		UID:       defaultUserID,
		Email:     defaultUserEmail,
		Name:      defaultUserFullName,
		Username:  defaultUsername,
		CreatedAt: 1700000000000,
	}
}

func (t *Twin) listTeamsLocked(ctx context.Context) []Team {
	recs, err := t.repo.List(ctx, kindTeam)
	if err != nil {
		return nil
	}
	out := make([]Team, 0, len(recs))
	for _, rec := range recs {
		var tm Team
		if err := json.Unmarshal(rec.Payload, &tm); err == nil {
			out = append(out, tm)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

func (t *Twin) listProjectsLocked(ctx context.Context) []Project {
	recs, err := t.repo.List(ctx, kindProject)
	if err != nil {
		return nil
	}
	out := make([]Project, 0, len(recs))
	for _, rec := range recs {
		var p Project
		if err := json.Unmarshal(rec.Payload, &p); err == nil {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].UpdatedAt != out[j].UpdatedAt {
			return out[i].UpdatedAt > out[j].UpdatedAt
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (t *Twin) findProjectLocked(ctx context.Context, idOrName string, sc teamScope) (Project, bool) {
	idOrName = strings.TrimSpace(idOrName)
	projects := t.listProjectsLocked(ctx)
	// First pass: exact scope match (personal if !sc.explicit, or specified team if sc.explicit)
	for _, p := range projects {
		if (p.ID == idOrName || strings.EqualFold(p.Name, idOrName)) && sc.matches(p.TeamID, p.TeamSlug) {
			return p, true
		}
	}
	// If no explicit team scope was passed, allow direct ID lookup fallback across scopes
	if !sc.explicit {
		for _, p := range projects {
			if p.ID == idOrName {
				return p, true
			}
		}
	}
	return Project{}, false
}

func (t *Twin) listEnvsLocked(ctx context.Context, projectID string) []EnvVar {
	recs, err := t.repo.List(ctx, kindEnvVar)
	if err != nil {
		return nil
	}
	out := make([]EnvVar, 0, len(recs))
	for _, rec := range recs {
		var ev EnvVar
		if err := json.Unmarshal(rec.Payload, &ev); err == nil {
			if projectID == "" || ev.ProjectID == projectID {
				out = append(out, ev)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (t *Twin) listDomainsLocked(ctx context.Context, projectID string) []ProjectDomain {
	recs, err := t.repo.List(ctx, kindDomain)
	if err != nil {
		return nil
	}
	out := make([]ProjectDomain, 0, len(recs))
	for _, rec := range recs {
		var d ProjectDomain
		if err := json.Unmarshal(rec.Payload, &d); err == nil {
			if projectID == "" || d.ProjectID == projectID {
				out = append(out, d)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func (t *Twin) listDeploymentsLocked(ctx context.Context) []Deployment {
	recs, err := t.repo.List(ctx, kindDeployment)
	if err != nil {
		return nil
	}
	out := make([]Deployment, 0, len(recs))
	for _, rec := range recs {
		var d Deployment
		if err := json.Unmarshal(rec.Payload, &d); err == nil {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt > out[j].CreatedAt
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (t *Twin) findDeploymentLocked(ctx context.Context, idOrURL string, sc teamScope) (Deployment, bool) {
	idOrURL = strings.TrimSpace(idOrURL)
	deps := t.listDeploymentsLocked(ctx)
	for _, d := range deps {
		if (d.ID == idOrURL || d.UID == idOrURL || strings.EqualFold(d.URL, idOrURL)) && sc.matches(d.TeamID, d.TeamSlug) {
			return d, true
		}
	}
	if !sc.explicit {
		for _, d := range deps {
			if d.ID == idOrURL || d.UID == idOrURL || strings.EqualFold(d.URL, idOrURL) {
				return d, true
			}
		}
	}
	return Deployment{}, false
}

func (t *Twin) listWebhooksLocked(ctx context.Context) []Webhook {
	recs, err := t.repo.List(ctx, kindWebhook)
	if err != nil {
		return nil
	}
	out := make([]Webhook, 0, len(recs))
	for _, rec := range recs {
		var wh Webhook
		if err := json.Unmarshal(rec.Payload, &wh); err == nil {
			out = append(out, wh)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// --- Outbound Webhooks ---

func (t *Twin) dispatchWebhookLocked(ctx context.Context, eventType, teamID, teamSlug, projectID string, payload map[string]any) {
	hooks := t.listWebhooksLocked(ctx)
	if len(hooks) == 0 {
		return
	}
	env := WebhookEventEnvelope{
		ID:        store.NewUUIDv7(),
		Type:      eventType,
		CreatedAt: nowMilli(),
		Region:    defaultRegion,
		Payload:   payload,
	}
	body, err := json.Marshal(env)
	if err != nil {
		return
	}

	for _, wh := range hooks {
		// Scope check
		if teamID == "" {
			if wh.TeamID != "" {
				continue
			}
		} else {
			if wh.TeamID != teamID && (teamSlug == "" || !strings.EqualFold(wh.TeamSlug, teamSlug)) {
				continue
			}
		}
		// Event subscription check
		if !containsString(wh.Events, eventType) && !containsString(wh.Events, "*") {
			continue
		}
		// Project filter check
		if len(wh.ProjectIDs) > 0 && (projectID == "" || !containsString(wh.ProjectIDs, projectID)) {
			continue
		}

		headers := map[string]string{
			"x-vercel-signature": saasutil.HMACSHA1Hex(wh.Secret, body),
		}
		t.webhooks.DispatchAsync(wh.ID, eventType, wh.URL, body, headers)
	}
}

// --- HTTP Router ---

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "" {
		path = "/"
	}

	// Unauthenticated health endpoints
	if r.Method == http.MethodGet && (path == "/" || path == "/health") {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"service": "vercel",
		})
		return
	}

	// OAuth 2.0 integration token exchange endpoint
	if path == "/v2/oauth/access_token" {
		t.handleOAuthToken(w, r)
		return
	}

	// All REST API endpoints require Bearer token authentication
	cred, ok := t.authenticate(r)
	if !ok {
		writeUnauthorized(w)
		return
	}

	// Route dispatch
	switch {
	case path == "/v2/user":
		t.handleUser(w, r, cred)
	case path == "/v2/teams":
		t.handleTeams(w, r)
	case strings.HasPrefix(path, "/v2/teams/"):
		teamID := strings.TrimPrefix(path, "/v2/teams/")
		t.handleTeamByID(w, r, teamID)
	case path == "/v9/projects" || path == "/v10/projects":
		t.handleProjects(w, r, cred)
	case strings.HasPrefix(path, "/v9/projects/") || strings.HasPrefix(path, "/v10/projects/"):
		rest := strings.TrimPrefix(path, "/v9/projects/")
		if rest == path {
			rest = strings.TrimPrefix(path, "/v10/projects/")
		}
		t.routeProjectSubpath(w, r, rest, cred)
	case path == "/v6/deployments" || path == "/v13/deployments":
		t.handleDeployments(w, r, cred)
	case strings.HasPrefix(path, "/v13/deployments/") || strings.HasPrefix(path, "/v12/deployments/") || strings.HasPrefix(path, "/v6/deployments/"):
		var rest string
		switch {
		case strings.HasPrefix(path, "/v13/deployments/"):
			rest = strings.TrimPrefix(path, "/v13/deployments/")
		case strings.HasPrefix(path, "/v12/deployments/"):
			rest = strings.TrimPrefix(path, "/v12/deployments/")
		default:
			rest = strings.TrimPrefix(path, "/v6/deployments/")
		}
		t.routeDeploymentSubpath(w, r, rest)
	case path == "/v1/webhooks":
		t.handleWebhooks(w, r)
	case strings.HasPrefix(path, "/v1/webhooks/"):
		hookID := strings.TrimPrefix(path, "/v1/webhooks/")
		t.handleWebhookByID(w, r, hookID)
	default:
		writeVercelError(w, http.StatusNotFound, "not_found", "The requested endpoint does not exist")
	}
}

func (t *Twin) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	user := t.loadUserLocked(r.Context())
	t.mu.Unlock()

	t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
		TokenPrefix:   "vcp_sim_",
		RefreshPrefix: "vcr_sim_",
		DefaultScope:  "user projects deployments domains webhooks",
		ExpiresIn:     3600,
		ExtraFields: func(req map[string]any, access, refresh string) map[string]any {
			return map[string]any{
				"user_id":         user.ID,
				"team_id":         user.DefaultTeamID,
				"installation_id": "icfg_simverse_default",
			}
		},
	})
}

// --- User & Teams Handlers ---

func (t *Twin) handleUser(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	if r.Method != http.MethodGet {
		writeVercelError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	user := t.loadUserLocked(r.Context())
	if cred.Email != "" && user.Email == defaultUserEmail && cred.Email != defaultUserEmail {
		user.Email = cred.Email
	}
	if cred.Owner != "" && user.Name == defaultUserFullName && cred.Owner != defaultUserFullName {
		user.Name = cred.Owner
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"user": user})
}

func (t *Twin) handleTeams(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeVercelError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	teams := t.listTeamsLocked(r.Context())
	if teams == nil {
		teams = []Team{}
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"teams": teams,
		"pagination": Pagination{
			Count: len(teams),
		},
	})
}

func (t *Twin) handleTeamByID(w http.ResponseWriter, r *http.Request, teamID string) {
	if r.Method != http.MethodGet {
		writeVercelError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	for _, tm := range t.listTeamsLocked(r.Context()) {
		if tm.ID == teamID || strings.EqualFold(tm.Slug, teamID) {
			saasutil.WriteJSON(w, http.StatusOK, tm)
			return
		}
	}
	writeVercelError(w, http.StatusNotFound, "not_found", "Team not found")
}

// --- Projects Handlers ---

func (t *Twin) handleProjects(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	switch r.Method {
	case http.MethodGet:
		t.listProjects(w, r)
	case http.MethodPost:
		t.createProject(w, r, cred)
	default:
		writeVercelError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
	}
}

func (t *Twin) listProjects(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	sc := t.resolveScopeLocked(ctx, r)
	search := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("search")))
	limit := saasutil.IntQuery(r, "limit", 20, 100)
	fromMs, _ := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("from")), 10, 64)

	all := t.listProjectsLocked(ctx)
	filtered := make([]Project, 0, len(all))
	for _, p := range all {
		if !sc.matches(p.TeamID, p.TeamSlug) {
			continue
		}
		if search != "" && !strings.Contains(strings.ToLower(p.Name), search) {
			continue
		}
		if fromMs > 0 && p.UpdatedAt >= fromMs {
			continue
		}
		filtered = append(filtered, p)
	}

	page, hasMore := saasutil.PaginateSlice(filtered, 0, limit)
	var nextCursor *int64
	if hasMore && len(page) > 0 {
		last := page[len(page)-1].UpdatedAt
		nextCursor = &last
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"projects": page,
		"pagination": Pagination{
			Count: len(page),
			Next:  nextCursor,
		},
	})
}

func (t *Twin) createProject(w http.ResponseWriter, r *http.Request, _ saasutil.Credential) {
	var req struct {
		Name                     string         `json:"name"`
		Framework                *string        `json:"framework"`
		BuildCommand             *string        `json:"buildCommand"`
		DevCommand               *string        `json:"devCommand"`
		InstallCommand           *string        `json:"installCommand"`
		OutputDirectory          *string        `json:"outputDirectory"`
		RootDirectory            *string        `json:"rootDirectory"`
		NodeVersion              string         `json:"nodeVersion"`
		PublicSource             *bool          `json:"publicSource"`
		ServerlessFunctionRegion string         `json:"serverlessFunctionRegion"`
		GitRepository            *GitRepository `json:"gitRepository"`
		EnvironmentVariables     []struct {
			Key       string   `json:"key"`
			Value     string   `json:"value"`
			Type      string   `json:"type"`
			Target    []string `json:"target"`
			GitBranch string   `json:"gitBranch"`
			Comment   string   `json:"comment"`
		} `json:"environmentVariables"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeVercelError(w, http.StatusBadRequest, "bad_request", "Invalid JSON request body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeVercelError(w, http.StatusBadRequest, "bad_request", "Project name is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	sc := t.resolveScopeLocked(ctx, r)
	for _, existing := range t.listProjectsLocked(ctx) {
		if sc.matches(existing.TeamID, existing.TeamSlug) && strings.EqualFold(existing.Name, req.Name) {
			writeVercelError(w, http.StatusConflict, "conflict", fmt.Sprintf("Project %q already exists", req.Name))
			return
		}
	}

	user := t.loadUserLocked(ctx)
	now := nowMilli()
	accountID := user.ID
	if sc.teamID != "" {
		accountID = sc.teamID
	}
	nodeVer := strings.TrimSpace(req.NodeVersion)
	if nodeVer == "" {
		nodeVer = "20.x"
	}

	proj := Project{
		ID:                       saasutil.RandomID("prj_", 12),
		Name:                     req.Name,
		AccountID:                accountID,
		TeamID:                   sc.teamID,
		TeamSlug:                 sc.slug,
		Framework:                req.Framework,
		BuildCommand:             req.BuildCommand,
		DevCommand:               req.DevCommand,
		InstallCommand:           req.InstallCommand,
		OutputDirectory:          req.OutputDirectory,
		RootDirectory:            req.RootDirectory,
		NodeVersion:              nodeVer,
		PublicSource:             req.PublicSource,
		ServerlessFunctionRegion: req.ServerlessFunctionRegion,
		GitRepository:            req.GitRepository,
		CreatedAt:                now,
		UpdatedAt:                now,
	}
	if err := t.repo.Put(ctx, kindProject, proj.ID, proj); err != nil {
		writeVercelError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}

	for _, evReq := range req.EnvironmentVariables {
		if strings.TrimSpace(evReq.Key) == "" {
			continue
		}
		ev := normalizeSeedEnv("", proj.ID, proj.TeamID, proj.TeamSlug, evReq.Key, evReq.Value, evReq.Type, evReq.Target, evReq.GitBranch, evReq.Comment, now, now, now)
		_ = t.repo.Put(ctx, kindEnvVar, ev.ID, ev)
	}

	t.dispatchWebhookLocked(ctx, "project.created", proj.TeamID, proj.TeamSlug, proj.ID, map[string]any{
		"user":    map[string]any{"id": user.ID},
		"team":    teamPayload(proj.TeamID),
		"project": map[string]any{"id": proj.ID, "name": proj.Name},
	})

	saasutil.WriteJSON(w, http.StatusOK, proj)
}

func (t *Twin) routeProjectSubpath(w http.ResponseWriter, r *http.Request, rest string, _ saasutil.Credential) {
	parts := strings.Split(rest, "/")
	idOrName, err := url.PathUnescape(parts[0])
	if err != nil || strings.TrimSpace(idOrName) == "" {
		writeVercelError(w, http.StatusBadRequest, "bad_request", "Invalid project identifier")
		return
	}

	switch len(parts) {
	case 1:
		t.handleProjectByID(w, r, idOrName)
	case 2:
		switch parts[1] {
		case "env":
			t.handleProjectEnvs(w, r, idOrName)
		case "domains":
			t.handleProjectDomains(w, r, idOrName)
		default:
			writeVercelError(w, http.StatusNotFound, "not_found", "Endpoint not found")
		}
	case 3:
		subID, err := url.PathUnescape(parts[2])
		if err != nil {
			writeVercelError(w, http.StatusBadRequest, "bad_request", "Invalid resource identifier")
			return
		}
		switch parts[1] {
		case "env":
			t.handleProjectEnvByID(w, r, idOrName, subID)
		case "domains":
			t.handleProjectDomainByName(w, r, idOrName, subID)
		default:
			writeVercelError(w, http.StatusNotFound, "not_found", "Endpoint not found")
		}
	case 4:
		if parts[1] == "domains" && parts[3] == "verify" {
			domName, err := url.PathUnescape(parts[2])
			if err != nil {
				writeVercelError(w, http.StatusBadRequest, "bad_request", "Invalid domain name")
				return
			}
			t.handleVerifyProjectDomain(w, r, idOrName, domName)
			return
		}
		writeVercelError(w, http.StatusNotFound, "not_found", "Endpoint not found")
	default:
		writeVercelError(w, http.StatusNotFound, "not_found", "Endpoint not found")
	}
}

func (t *Twin) handleProjectByID(w http.ResponseWriter, r *http.Request, idOrName string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	sc := t.resolveScopeLocked(ctx, r)
	proj, ok := t.findProjectLocked(ctx, idOrName, sc)
	if !ok {
		writeVercelError(w, http.StatusNotFound, "not_found", "Project not found")
		return
	}

	switch r.Method {
	case http.MethodGet:
		saasutil.WriteJSON(w, http.StatusOK, proj)
	case http.MethodPatch:
		var patch map[string]any
		if err := saasutil.DecodeJSON(r, &patch); err != nil {
			writeVercelError(w, http.StatusBadRequest, "bad_request", "Invalid JSON request body")
			return
		}
		if rawName, exists := patch["name"]; exists {
			newName := strings.TrimSpace(fmt.Sprint(rawName))
			if newName == "" {
				writeVercelError(w, http.StatusBadRequest, "bad_request", "Project name cannot be empty")
				return
			}
			if !strings.EqualFold(newName, proj.Name) {
				for _, other := range t.listProjectsLocked(ctx) {
					if other.ID != proj.ID && other.TeamID == proj.TeamID && strings.EqualFold(other.Name, newName) {
						writeVercelError(w, http.StatusConflict, "conflict", fmt.Sprintf("Project %q already exists", newName))
						return
					}
				}
				proj.Name = newName
			}
		}
		applyNullableString(patch, "framework", &proj.Framework)
		applyNullableString(patch, "buildCommand", &proj.BuildCommand)
		applyNullableString(patch, "devCommand", &proj.DevCommand)
		applyNullableString(patch, "installCommand", &proj.InstallCommand)
		applyNullableString(patch, "outputDirectory", &proj.OutputDirectory)
		applyNullableString(patch, "rootDirectory", &proj.RootDirectory)
		if v, exists := patch["nodeVersion"]; exists && v != nil {
			if s := strings.TrimSpace(fmt.Sprint(v)); s != "" {
				proj.NodeVersion = s
			}
		}
		if v, exists := patch["serverlessFunctionRegion"]; exists && v != nil {
			proj.ServerlessFunctionRegion = strings.TrimSpace(fmt.Sprint(v))
		}
		if v, exists := patch["publicSource"]; exists {
			if v == nil {
				proj.PublicSource = nil
			} else if b, ok := v.(bool); ok {
				proj.PublicSource = &b
			}
		}
		proj.UpdatedAt = nowMilli()
		if err := t.repo.Put(ctx, kindProject, proj.ID, proj); err != nil {
			writeVercelError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, proj)
	case http.MethodDelete:
		// Cascade delete project env vars and domains
		for _, ev := range t.listEnvsLocked(ctx, proj.ID) {
			_, _ = t.repo.Delete(ctx, kindEnvVar, ev.ID)
		}
		for _, dom := range t.listDomainsLocked(ctx, proj.ID) {
			_, _ = t.repo.Delete(ctx, kindDomain, domainRecordKey(proj.ID, dom.Name))
		}
		if _, err := t.repo.Delete(ctx, kindProject, proj.ID); err != nil {
			writeVercelError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
		user := t.loadUserLocked(ctx)
		t.dispatchWebhookLocked(ctx, "project.removed", proj.TeamID, proj.TeamSlug, proj.ID, map[string]any{
			"user":    map[string]any{"id": user.ID},
			"team":    teamPayload(proj.TeamID),
			"project": map[string]any{"id": proj.ID, "name": proj.Name},
		})
		w.WriteHeader(http.StatusNoContent)
	default:
		writeVercelError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
	}
}

func applyNullableString(m map[string]any, key string, dst **string) {
	v, exists := m[key]
	if !exists {
		return
	}
	if v == nil {
		*dst = nil
		return
	}
	s := fmt.Sprint(v)
	*dst = &s
}

// --- Environment Variables Handlers ---

func (t *Twin) handleProjectEnvs(w http.ResponseWriter, r *http.Request, idOrName string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	sc := t.resolveScopeLocked(ctx, r)
	proj, ok := t.findProjectLocked(ctx, idOrName, sc)
	if !ok {
		writeVercelError(w, http.StatusNotFound, "not_found", "Project not found")
		return
	}

	switch r.Method {
	case http.MethodGet:
		targetFilter := strings.TrimSpace(r.URL.Query().Get("target"))
		branchFilter := strings.TrimSpace(r.URL.Query().Get("gitBranch"))
		all := t.listEnvsLocked(ctx, proj.ID)
		envs := make([]EnvVar, 0, len(all))
		for _, ev := range all {
			if targetFilter != "" && !containsString(ev.Target, targetFilter) {
				continue
			}
			if branchFilter != "" && ev.GitBranch != branchFilter {
				continue
			}
			envs = append(envs, ev)
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"envs": envs})

	case http.MethodPost:
		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil || len(strings.TrimSpace(string(body))) == 0 {
			writeVercelError(w, http.StatusBadRequest, "bad_request", "Invalid JSON request body")
			return
		}
		trimmed := strings.TrimSpace(string(body))
		isBatch := strings.HasPrefix(trimmed, "[")

		type envInput struct {
			Key       string   `json:"key"`
			Value     string   `json:"value"`
			Type      string   `json:"type"`
			Target    []string `json:"target"`
			GitBranch string   `json:"gitBranch"`
			Comment   string   `json:"comment"`
		}

		var inputs []envInput
		if isBatch {
			if err := json.Unmarshal(body, &inputs); err != nil {
				writeVercelError(w, http.StatusBadRequest, "bad_request", "Invalid JSON array for environment variables")
				return
			}
		} else {
			var single envInput
			if err := json.Unmarshal(body, &single); err != nil {
				writeVercelError(w, http.StatusBadRequest, "bad_request", "Invalid JSON object for environment variable")
				return
			}
			inputs = []envInput{single}
		}

		upsert := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("upsert")), "true")
		existing := t.listEnvsLocked(ctx, proj.ID)
		now := nowMilli()

		created := make([]EnvVar, 0, len(inputs))
		failed := make([]map[string]any, 0)

		for _, in := range inputs {
			in.Key = strings.TrimSpace(in.Key)
			if in.Key == "" {
				if !isBatch {
					writeVercelError(w, http.StatusBadRequest, "bad_request", "Environment variable key is required")
					return
				}
				failed = append(failed, map[string]any{"error": ErrorDetail{Code: "bad_request", Message: "key is required"}})
				continue
			}
			if in.Type == "" {
				in.Type = "encrypted"
			}
			if !validEnvType(in.Type) {
				if !isBatch {
					writeVercelError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("Invalid environment variable type %q", in.Type))
					return
				}
				failed = append(failed, map[string]any{"error": ErrorDetail{Code: "bad_request", Message: "invalid type"}, "key": in.Key})
				continue
			}
			if len(in.Target) == 0 {
				if !isBatch {
					writeVercelError(w, http.StatusBadRequest, "bad_request", "At least one target (production, preview, development) is required")
					return
				}
				failed = append(failed, map[string]any{"error": ErrorDetail{Code: "bad_request", Message: "target is required"}, "key": in.Key})
				continue
			}
			badTarget := ""
			for _, tg := range in.Target {
				if !validEnvTarget(tg) {
					badTarget = tg
					break
				}
			}
			if badTarget != "" {
				if !isBatch {
					writeVercelError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("Invalid target %q", badTarget))
					return
				}
				failed = append(failed, map[string]any{"error": ErrorDetail{Code: "bad_request", Message: "invalid target"}, "key": in.Key})
				continue
			}

			// Check duplicate key+target+gitBranch
			var conflictIdx = -1
			for i, ex := range existing {
				if ex.Key == in.Key && ex.GitBranch == in.GitBranch && slicesOverlap(ex.Target, in.Target) {
					conflictIdx = i
					break
				}
			}
			if conflictIdx >= 0 {
				if !upsert {
					if !isBatch {
						writeVercelError(w, http.StatusConflict, "ENV_ALREADY_EXISTS", fmt.Sprintf("Environment variable %q already exists for target", in.Key))
						return
					}
					failed = append(failed, map[string]any{"error": ErrorDetail{Code: "ENV_ALREADY_EXISTS", Message: "already exists"}, "key": in.Key})
					continue
				}
				ev := existing[conflictIdx]
				ev.Value = in.Value
				ev.Type = in.Type
				ev.Target = in.Target
				ev.Comment = in.Comment
				ev.UpdatedAt = now
				if err := t.repo.Put(ctx, kindEnvVar, ev.ID, ev); err != nil {
					writeVercelError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
					return
				}
				existing[conflictIdx] = ev
				created = append(created, ev)
				continue
			}

			ev := EnvVar{
				ID:        saasutil.RandomID("env_", 10),
				ProjectID: proj.ID,
				TeamID:    proj.TeamID,
				TeamSlug:  proj.TeamSlug,
				Key:       in.Key,
				Value:     in.Value,
				Type:      in.Type,
				Target:    in.Target,
				GitBranch: in.GitBranch,
				Comment:   in.Comment,
				CreatedAt: now,
				UpdatedAt: now,
			}
			if err := t.repo.Put(ctx, kindEnvVar, ev.ID, ev); err != nil {
				writeVercelError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
				return
			}
			existing = append(existing, ev)
			created = append(created, ev)
		}

		if isBatch {
			saasutil.WriteJSON(w, http.StatusCreated, map[string]any{
				"created": created,
				"failed":  failed,
			})
			return
		}
		saasutil.WriteJSON(w, http.StatusCreated, created[0])

	default:
		writeVercelError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
	}
}

func (t *Twin) handleProjectEnvByID(w http.ResponseWriter, r *http.Request, idOrName, envID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	sc := t.resolveScopeLocked(ctx, r)
	proj, ok := t.findProjectLocked(ctx, idOrName, sc)
	if !ok {
		writeVercelError(w, http.StatusNotFound, "not_found", "Project not found")
		return
	}

	var ev EnvVar
	if err := t.repo.Get(ctx, kindEnvVar, envID, &ev); err != nil || ev.ProjectID != proj.ID {
		writeVercelError(w, http.StatusNotFound, "not_found", "Environment variable not found")
		return
	}

	switch r.Method {
	case http.MethodGet:
		saasutil.WriteJSON(w, http.StatusOK, ev)
	case http.MethodPatch:
		var req struct {
			Key       *string  `json:"key"`
			Value     *string  `json:"value"`
			Type      *string  `json:"type"`
			Target    []string `json:"target"`
			GitBranch *string  `json:"gitBranch"`
			Comment   *string  `json:"comment"`
		}
		if err := saasutil.DecodeJSON(r, &req); err != nil {
			writeVercelError(w, http.StatusBadRequest, "bad_request", "Invalid JSON request body")
			return
		}
		if req.Key != nil {
			k := strings.TrimSpace(*req.Key)
			if k == "" {
				writeVercelError(w, http.StatusBadRequest, "bad_request", "Environment variable key cannot be empty")
				return
			}
			ev.Key = k
		}
		if req.Value != nil {
			ev.Value = *req.Value
		}
		if req.Type != nil {
			if !validEnvType(*req.Type) {
				writeVercelError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("Invalid environment variable type %q", *req.Type))
				return
			}
			ev.Type = *req.Type
		}
		if len(req.Target) > 0 {
			for _, tg := range req.Target {
				if !validEnvTarget(tg) {
					writeVercelError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("Invalid target %q", tg))
					return
				}
			}
			ev.Target = req.Target
		}
		if req.GitBranch != nil {
			ev.GitBranch = *req.GitBranch
		}
		if req.Comment != nil {
			ev.Comment = *req.Comment
		}
		ev.UpdatedAt = nowMilli()
		if err := t.repo.Put(ctx, kindEnvVar, ev.ID, ev); err != nil {
			writeVercelError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, ev)
	case http.MethodDelete:
		if _, err := t.repo.Delete(ctx, kindEnvVar, ev.ID); err != nil {
			writeVercelError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, ev)
	default:
		writeVercelError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
	}
}

// --- Project Domains Handlers ---

func (t *Twin) handleProjectDomains(w http.ResponseWriter, r *http.Request, idOrName string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	sc := t.resolveScopeLocked(ctx, r)
	proj, ok := t.findProjectLocked(ctx, idOrName, sc)
	if !ok {
		writeVercelError(w, http.StatusNotFound, "not_found", "Project not found")
		return
	}

	switch r.Method {
	case http.MethodGet:
		verifiedParam := strings.TrimSpace(r.URL.Query().Get("verified"))
		limit := saasutil.IntQuery(r, "limit", 20, 100)
		all := t.listDomainsLocked(ctx, proj.ID)
		filtered := make([]ProjectDomain, 0, len(all))
		for _, d := range all {
			if verifiedParam == "true" && !d.Verified {
				continue
			}
			if verifiedParam == "false" && d.Verified {
				continue
			}
			filtered = append(filtered, d)
		}
		page, hasMore := saasutil.PaginateSlice(filtered, 0, limit)
		var nextCursor *int64
		if hasMore && len(page) > 0 {
			last := page[len(page)-1].CreatedAt
			nextCursor = &last
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"domains": page,
			"pagination": Pagination{
				Count: len(page),
				Next:  nextCursor,
			},
		})
	case http.MethodPost:
		var req struct {
			Name               string  `json:"name"`
			Redirect           *string `json:"redirect"`
			RedirectStatusCode *int    `json:"redirectStatusCode"`
			GitBranch          *string `json:"gitBranch"`
			Verified           *bool   `json:"verified"`
		}
		if err := saasutil.DecodeJSON(r, &req); err != nil {
			writeVercelError(w, http.StatusBadRequest, "bad_request", "Invalid JSON request body")
			return
		}
		name := strings.ToLower(strings.TrimSpace(req.Name))
		if name == "" || !strings.Contains(name, ".") || strings.ContainsAny(name, " /\\") {
			writeVercelError(w, http.StatusBadRequest, "bad_request", "A valid domain name is required")
			return
		}
		key := domainRecordKey(proj.ID, name)
		var existing ProjectDomain
		if err := t.repo.Get(ctx, kindDomain, key, &existing); err == nil && existing.Name != "" {
			writeVercelError(w, http.StatusConflict, "domain_already_in_use", fmt.Sprintf("Domain %q is already assigned to this project", name))
			return
		}

		now := nowMilli()
		verified := true
		if req.Verified != nil {
			verified = *req.Verified
		}
		dom := ProjectDomain{
			Name:               name,
			ApexName:           apexDomain(name),
			ProjectID:          proj.ID,
			TeamID:             proj.TeamID,
			TeamSlug:           proj.TeamSlug,
			Redirect:           req.Redirect,
			RedirectStatusCode: req.RedirectStatusCode,
			GitBranch:          req.GitBranch,
			Verified:           verified,
			CreatedAt:          now,
			UpdatedAt:          now,
		}
		if err := t.repo.Put(ctx, kindDomain, key, dom); err != nil {
			writeVercelError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, dom)
	default:
		writeVercelError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
	}
}

func (t *Twin) handleProjectDomainByName(w http.ResponseWriter, r *http.Request, idOrName, domainName string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	sc := t.resolveScopeLocked(ctx, r)
	proj, ok := t.findProjectLocked(ctx, idOrName, sc)
	if !ok {
		writeVercelError(w, http.StatusNotFound, "not_found", "Project not found")
		return
	}

	key := domainRecordKey(proj.ID, domainName)
	var dom ProjectDomain
	if err := t.repo.Get(ctx, kindDomain, key, &dom); err != nil {
		writeVercelError(w, http.StatusNotFound, "not_found", "Domain not found")
		return
	}

	switch r.Method {
	case http.MethodGet:
		saasutil.WriteJSON(w, http.StatusOK, dom)
	case http.MethodPatch:
		var patch map[string]any
		if err := saasutil.DecodeJSON(r, &patch); err != nil {
			writeVercelError(w, http.StatusBadRequest, "bad_request", "Invalid JSON request body")
			return
		}
		applyNullableString(patch, "redirect", &dom.Redirect)
		applyNullableString(patch, "gitBranch", &dom.GitBranch)
		if v, exists := patch["redirectStatusCode"]; exists {
			if v == nil {
				dom.RedirectStatusCode = nil
			} else if f, ok := v.(float64); ok {
				code := int(f)
				dom.RedirectStatusCode = &code
			}
		}
		dom.UpdatedAt = nowMilli()
		if err := t.repo.Put(ctx, kindDomain, key, dom); err != nil {
			writeVercelError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, dom)
	case http.MethodDelete:
		if _, err := t.repo.Delete(ctx, kindDomain, key); err != nil {
			writeVercelError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{})
	default:
		writeVercelError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
	}
}

func (t *Twin) handleVerifyProjectDomain(w http.ResponseWriter, r *http.Request, idOrName, domainName string) {
	if r.Method != http.MethodPost {
		writeVercelError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	sc := t.resolveScopeLocked(ctx, r)
	proj, ok := t.findProjectLocked(ctx, idOrName, sc)
	if !ok {
		writeVercelError(w, http.StatusNotFound, "not_found", "Project not found")
		return
	}
	key := domainRecordKey(proj.ID, domainName)
	var dom ProjectDomain
	if err := t.repo.Get(ctx, kindDomain, key, &dom); err != nil {
		writeVercelError(w, http.StatusNotFound, "not_found", "Domain not found")
		return
	}
	dom.Verified = true
	dom.UpdatedAt = nowMilli()
	if err := t.repo.Put(ctx, kindDomain, key, dom); err != nil {
		writeVercelError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, dom)
}

// --- Deployments Handlers ---

func (t *Twin) handleDeployments(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	switch r.Method {
	case http.MethodGet:
		t.listDeployments(w, r)
	case http.MethodPost:
		t.createDeployment(w, r, cred)
	default:
		writeVercelError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
	}
}

func (t *Twin) listDeployments(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	q := r.URL.Query()
	sc := t.resolveScopeLocked(ctx, r)
	projectFilter := strings.TrimSpace(q.Get("projectId"))
	appFilter := strings.TrimSpace(q.Get("app"))
	targetFilter := strings.TrimSpace(q.Get("target"))
	stateFilterRaw := strings.TrimSpace(q.Get("state"))
	limit := saasutil.IntQuery(r, "limit", 20, 100)

	var stateSet map[string]bool
	if stateFilterRaw != "" {
		stateSet = make(map[string]bool)
		for _, part := range strings.Split(stateFilterRaw, ",") {
			p := strings.ToUpper(strings.TrimSpace(part))
			if p != "" {
				stateSet[p] = true
			}
		}
	}

	all := t.listDeploymentsLocked(ctx)
	filtered := make([]Deployment, 0, len(all))
	for _, d := range all {
		if !sc.matches(d.TeamID, d.TeamSlug) {
			continue
		}
		if projectFilter != "" && d.ProjectID != projectFilter && !strings.EqualFold(d.Name, projectFilter) {
			continue
		}
		if appFilter != "" && !strings.EqualFold(d.Name, appFilter) {
			continue
		}
		if targetFilter != "" && !strings.EqualFold(d.Target, targetFilter) {
			continue
		}
		if len(stateSet) > 0 && !stateSet[strings.ToUpper(d.ReadyState)] {
			continue
		}
		filtered = append(filtered, d)
	}

	page, hasMore := saasutil.PaginateSlice(filtered, 0, limit)
	var nextCursor *int64
	if hasMore && len(page) > 0 {
		last := page[len(page)-1].CreatedAt
		nextCursor = &last
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"deployments": page,
		"pagination": Pagination{
			Count: len(page),
			Next:  nextCursor,
		},
	})
}

func (t *Twin) createDeployment(w http.ResponseWriter, r *http.Request, _ saasutil.Credential) {
	var req struct {
		Name       string            `json:"name"`
		Project    string            `json:"project"`
		Target     string            `json:"target"`
		ReadyState string            `json:"readyState"`
		State      string            `json:"state"`
		Regions    []string          `json:"regions"`
		Alias      []string          `json:"alias"`
		Meta       map[string]string `json:"meta"`
		GitSource  map[string]any    `json:"gitSource"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeVercelError(w, http.StatusBadRequest, "bad_request", "Invalid JSON request body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	sc := t.resolveScopeLocked(ctx, r)
	user := t.loadUserLocked(ctx)

	var proj Project
	var hasProj bool
	lookupKey := strings.TrimSpace(req.Project)
	if lookupKey == "" {
		lookupKey = strings.TrimSpace(req.Name)
	}
	if lookupKey != "" {
		proj, hasProj = t.findProjectLocked(ctx, lookupKey, sc)
	}

	name := strings.TrimSpace(req.Name)
	if name == "" && hasProj {
		name = proj.Name
	}
	if name == "" && strings.TrimSpace(req.Project) != "" {
		name = strings.TrimSpace(req.Project)
	}
	if name == "" {
		writeVercelError(w, http.StatusBadRequest, "bad_request", "Deployment name or project is required")
		return
	}

	readyState := strings.ToUpper(strings.TrimSpace(req.ReadyState))
	if readyState == "" {
		readyState = strings.ToUpper(strings.TrimSpace(req.State))
	}
	if readyState == "" {
		readyState = "READY"
	}
	switch readyState {
	case "QUEUED", "BUILDING", "INITIALIZING", "READY", "ERROR", "CANCELED":
	default:
		writeVercelError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("Invalid readyState %q", readyState))
		return
	}

	target := strings.TrimSpace(req.Target)
	if target == "" {
		target = "preview"
	}
	regions := req.Regions
	if len(regions) == 0 {
		regions = []string{defaultRegion}
	}

	id := saasutil.RandomID("dpl_", 12)
	shortSuffix := id[len(id)-8:]
	depURL := fmt.Sprintf("%s-%s.vercel.%s", slugify(name), shortSuffix, t.tld)
	now := nowMilli()

	teamID := sc.teamID
	teamSlug := sc.slug
	projectID := ""
	if hasProj {
		projectID = proj.ID
		if teamID == "" {
			teamID = proj.TeamID
			teamSlug = proj.TeamSlug
		}
	}
	accountID := user.ID
	if teamID != "" {
		accountID = teamID
	}

	dep := Deployment{
		ID:           id,
		UID:          id,
		Name:         name,
		ProjectID:    projectID,
		AccountID:    accountID,
		TeamID:       teamID,
		TeamSlug:     teamSlug,
		URL:          depURL,
		InspectorURL: fmt.Sprintf("https://vercel.%s/%s/%s/%s", t.tld, user.Username, slugify(name), id),
		Target:       target,
		ReadyState:   readyState,
		State:        readyState,
		Status:       readyState,
		Type:         "LAMBDAS",
		Regions:      regions,
		Alias:        req.Alias,
		Meta:         req.Meta,
		GitSource:    req.GitSource,
		Creator: DeploymentCreator{
			UID:      user.ID,
			Email:    user.Email,
			Username: user.Username,
		},
		Created:    now,
		CreatedAt:  now,
		BuildingAt: now,
	}
	if readyState == "READY" {
		dep.Ready = now
	}

	if err := t.repo.Put(ctx, kindDeployment, dep.ID, dep); err != nil {
		writeVercelError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}

	// Fire Vercel deployment webhooks
	payload := deploymentWebhookPayload(user, dep)
	t.dispatchWebhookLocked(ctx, "deployment.created", dep.TeamID, dep.TeamSlug, dep.ProjectID, payload)
	switch dep.ReadyState {
	case "READY":
		t.dispatchWebhookLocked(ctx, "deployment.succeeded", dep.TeamID, dep.TeamSlug, dep.ProjectID, payload)
	case "ERROR":
		t.dispatchWebhookLocked(ctx, "deployment.error", dep.TeamID, dep.TeamSlug, dep.ProjectID, payload)
	}

	saasutil.WriteJSON(w, http.StatusOK, dep)
}

func (t *Twin) routeDeploymentSubpath(w http.ResponseWriter, r *http.Request, rest string) {
	parts := strings.Split(rest, "/")
	idOrURL, err := url.PathUnescape(parts[0])
	if err != nil || strings.TrimSpace(idOrURL) == "" {
		writeVercelError(w, http.StatusBadRequest, "bad_request", "Invalid deployment identifier")
		return
	}

	switch len(parts) {
	case 1:
		t.handleDeploymentByID(w, r, idOrURL)
	case 2:
		if parts[1] == "cancel" {
			t.handleCancelDeployment(w, r, idOrURL)
			return
		}
		writeVercelError(w, http.StatusNotFound, "not_found", "Endpoint not found")
	default:
		writeVercelError(w, http.StatusNotFound, "not_found", "Endpoint not found")
	}
}

func (t *Twin) handleDeploymentByID(w http.ResponseWriter, r *http.Request, idOrURL string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	sc := t.resolveScopeLocked(ctx, r)
	dep, ok := t.findDeploymentLocked(ctx, idOrURL, sc)
	if !ok {
		writeVercelError(w, http.StatusNotFound, "not_found", "Deployment not found")
		return
	}

	switch r.Method {
	case http.MethodGet:
		saasutil.WriteJSON(w, http.StatusOK, dep)
	case http.MethodDelete:
		if _, err := t.repo.Delete(ctx, kindDeployment, dep.ID); err != nil {
			writeVercelError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"uid":   dep.UID,
			"state": "DELETED",
		})
	default:
		writeVercelError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
	}
}

func (t *Twin) handleCancelDeployment(w http.ResponseWriter, r *http.Request, idOrURL string) {
	if r.Method != http.MethodPatch {
		writeVercelError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	sc := t.resolveScopeLocked(ctx, r)
	dep, ok := t.findDeploymentLocked(ctx, idOrURL, sc)
	if !ok {
		writeVercelError(w, http.StatusNotFound, "not_found", "Deployment not found")
		return
	}

	dep.ReadyState = "CANCELED"
	dep.State = "CANCELED"
	dep.Status = "CANCELED"
	dep.CanceledAt = nowMilli()

	if err := t.repo.Put(ctx, kindDeployment, dep.ID, dep); err != nil {
		writeVercelError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}

	user := t.loadUserLocked(ctx)
	t.dispatchWebhookLocked(ctx, "deployment.canceled", dep.TeamID, dep.TeamSlug, dep.ProjectID, deploymentWebhookPayload(user, dep))

	saasutil.WriteJSON(w, http.StatusOK, dep)
}

func deploymentWebhookPayload(user User, dep Deployment) map[string]any {
	meta := dep.Meta
	if meta == nil {
		meta = map[string]string{}
	}
	p := map[string]any{
		"user": map[string]any{"id": user.ID},
		"team": teamPayload(dep.TeamID),
		"deployment": map[string]any{
			"id":           dep.ID,
			"name":         dep.Name,
			"url":          dep.URL,
			"inspectorUrl": dep.InspectorURL,
			"meta":         meta,
		},
		"target": dep.Target,
		"links": map[string]any{
			"deployment": dep.InspectorURL,
		},
	}
	if dep.ProjectID != "" {
		p["project"] = map[string]any{"id": dep.ProjectID}
	}
	return p
}

func teamPayload(teamID string) any {
	if teamID == "" {
		return nil
	}
	return map[string]any{"id": teamID}
}

// --- Webhooks Handlers ---

func (t *Twin) handleWebhooks(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		t.listWebhooks(w, r)
	case http.MethodPost:
		t.createWebhook(w, r)
	default:
		writeVercelError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
	}
}

func (t *Twin) listWebhooks(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	sc := t.resolveScopeLocked(ctx, r)
	projectID := strings.TrimSpace(r.URL.Query().Get("projectId"))

	all := t.listWebhooksLocked(ctx)
	out := make([]Webhook, 0, len(all))
	for _, wh := range all {
		if !sc.matches(wh.TeamID, wh.TeamSlug) {
			continue
		}
		if projectID != "" && len(wh.ProjectIDs) > 0 && !containsString(wh.ProjectIDs, projectID) {
			continue
		}
		out = append(out, wh)
	}
	saasutil.WriteJSON(w, http.StatusOK, out)
}

func (t *Twin) createWebhook(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL        string   `json:"url"`
		Events     []string `json:"events"`
		ProjectIDs []string `json:"projectIds"`
		Secret     string   `json:"secret"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeVercelError(w, http.StatusBadRequest, "bad_request", "Invalid JSON request body")
		return
	}
	req.URL = strings.TrimSpace(req.URL)
	parsed, err := url.Parse(req.URL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		writeVercelError(w, http.StatusBadRequest, "bad_request", "A valid http or https webhook URL is required")
		return
	}
	if len(req.Events) == 0 {
		writeVercelError(w, http.StatusBadRequest, "bad_request", "At least one webhook event is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	sc := t.resolveScopeLocked(ctx, r)
	user := t.loadUserLocked(ctx)

	ownerID := user.ID
	if sc.teamID != "" {
		ownerID = sc.teamID
	}
	secret := strings.TrimSpace(req.Secret)
	if secret == "" {
		secret = saasutil.RandomID("whsec_", 16)
	}
	now := nowMilli()

	wh := Webhook{
		ID:         saasutil.RandomID("hook_", 10),
		URL:        req.URL,
		Events:     req.Events,
		ProjectIDs: req.ProjectIDs,
		OwnerID:    ownerID,
		TeamID:     sc.teamID,
		TeamSlug:   sc.slug,
		Secret:     secret,
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if err := t.repo.Put(ctx, kindWebhook, wh.ID, wh); err != nil {
		writeVercelError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, wh)
}

func (t *Twin) handleWebhookByID(w http.ResponseWriter, r *http.Request, hookID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	sc := t.resolveScopeLocked(ctx, r)

	var wh Webhook
	if err := t.repo.Get(ctx, kindWebhook, hookID, &wh); err != nil {
		writeVercelError(w, http.StatusNotFound, "not_found", "Webhook not found")
		return
	}
	if sc.explicit && !sc.matches(wh.TeamID, wh.TeamSlug) {
		writeVercelError(w, http.StatusNotFound, "not_found", "Webhook not found")
		return
	}

	switch r.Method {
	case http.MethodGet:
		saasutil.WriteJSON(w, http.StatusOK, wh)
	case http.MethodDelete:
		if _, err := t.repo.Delete(ctx, kindWebhook, wh.ID); err != nil {
			writeVercelError(w, http.StatusInternalServerError, "internal_server_error", err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeVercelError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
	}
}

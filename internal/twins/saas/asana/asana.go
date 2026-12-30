package asana

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time verification that Twin satisfies core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

const (
	// DefaultPAT is the built-in Asana Personal Access Token accepted by the twin.
	DefaultPAT = "2/simverse_asana_pat_token"
	// DefaultOAuthClientID is the built-in OAuth 2.0 client_id.
	DefaultOAuthClientID = "simverse-asana-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 client_secret.
	DefaultOAuthClientSecret = "simverse-asana-secret"

	// DefaultWorkspaceGID is the default Asana workspace GID.
	DefaultWorkspaceGID = "1200000000000001"
	// DefaultWorkspaceName is the default Asana workspace name.
	DefaultWorkspaceName = "Simverse Workspace"
	// DefaultUserGID is the default authenticated Asana user GID.
	DefaultUserGID = "1200000000000010"
	// DefaultUserName is the default authenticated Asana user display name.
	DefaultUserName = "Simverse User"
	// DefaultUserEmail is the default authenticated Asana user email.
	DefaultUserEmail = "simverse@example.com"
)

// Twin implements the Asana REST API v1.0 SaaS twin (asana.<tld>, app.asana.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	client   *http.Client
	mu       sync.Mutex
	seq      int64
}

func defaultCredentials() []saasutil.Credential {
	return []saasutil.Credential{
		{
			ID:    "default-asana-pat",
			Kind:  saasutil.AuthKindBearer,
			Token: DefaultPAT,
			Owner: DefaultUserGID,
			Email: DefaultUserEmail,
			Metadata: map[string]string{
				"user_gid":      DefaultUserGID,
				"user_name":     DefaultUserName,
				"workspace_gid": DefaultWorkspaceGID,
			},
		},
		{
			ID:           "default-asana-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        DefaultUserGID,
			Email:        DefaultUserEmail,
			Metadata: map[string]string{
				"user_gid":      DefaultUserGID,
				"user_name":     DefaultUserName,
				"workspace_gid": DefaultWorkspaceGID,
			},
		},
	}
}

func defaultWorkspaces() []Workspace {
	return []Workspace{
		{
			GID:            DefaultWorkspaceGID,
			ResourceType:   "workspace",
			Name:           DefaultWorkspaceName,
			IsOrganization: true,
			EmailDomains:   []string{"example.com"},
		},
	}
}

func defaultUsers() []User {
	ws := defaultWorkspaces()[0].compact()
	return []User{
		{
			GID:          DefaultUserGID,
			ResourceType: "user",
			Name:         DefaultUserName,
			Email:        DefaultUserEmail,
			Workspaces:   []CompactRef{ws},
		},
	}
}

// New creates a new Asana SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("asana")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
		client:   &http.Client{Timeout: 2 * time.Second},
	}
}

// Name returns the canonical Simverse twin name.
func (t *Twin) Name() string { return "asana" }

// Hostnames returns the virtual hostnames routed to the Asana twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"asana." + t.tld,
		"app.asana." + t.tld,
	}
}

// Handler returns the HTTP handler for the Asana twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset wipes all persisted Asana records and resets internal sequence state.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seq = 0
	return t.repo.ClearTwin(ctx)
}

// Seed populates initial Asana credentials, workspaces, users, projects, sections, tasks, stories, and webhooks.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed asana auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedStory struct {
		GID       string `json:"gid"`
		Task      any    `json:"task"`
		Target    any    `json:"target"`
		Text      string `json:"text"`
		HTMLText  string `json:"html_text"`
		IsPinned  bool   `json:"is_pinned"`
		CreatedBy any    `json:"created_by"`
		CreatedAt string `json:"created_at"`
	}
	type seedTask struct {
		GID             string           `json:"gid"`
		Name            string           `json:"name"`
		Notes           string           `json:"notes"`
		HTMLNotes       string           `json:"html_notes"`
		ResourceSubtype string           `json:"resource_subtype"`
		Completed       bool             `json:"completed"`
		CompletedAt     *string          `json:"completed_at"`
		DueOn           *string          `json:"due_on"`
		DueAt           *string          `json:"due_at"`
		StartOn         *string          `json:"start_on"`
		Workspace       any              `json:"workspace"`
		Assignee        any              `json:"assignee"`
		Projects        []any            `json:"projects"`
		Section         any              `json:"section"`
		Memberships     []map[string]any `json:"memberships"`
		Parent          any              `json:"parent"`
		CustomFields    any              `json:"custom_fields"`
		Dependencies    []any            `json:"dependencies"`
		Stories         []seedStory      `json:"stories"`
		CreatedAt       string           `json:"created_at"`
		ModifiedAt      string           `json:"modified_at"`
	}
	type seedSection struct {
		GID       string `json:"gid"`
		Name      string `json:"name"`
		Project   any    `json:"project"`
		CreatedAt string `json:"created_at"`
	}
	type seedProject struct {
		GID        string        `json:"gid"`
		Name       string        `json:"name"`
		Notes      string        `json:"notes"`
		Archived   bool          `json:"archived"`
		Public     *bool         `json:"public"`
		Color      *string       `json:"color"`
		DueOn      *string       `json:"due_on"`
		Workspace  any           `json:"workspace"`
		Owner      any           `json:"owner"`
		Sections   []seedSection `json:"sections"`
		Tasks      []seedTask    `json:"tasks"`
		CreatedAt  string        `json:"created_at"`
		ModifiedAt string        `json:"modified_at"`
	}
	type seedUser struct {
		GID        string `json:"gid"`
		Name       string `json:"name"`
		Email      string `json:"email"`
		Workspaces []any  `json:"workspaces"`
	}
	type seedWebhook struct {
		GID      string          `json:"gid"`
		Resource any             `json:"resource"`
		Target   string          `json:"target"`
		Secret   string          `json:"secret"`
		Active   *bool           `json:"active"`
		Filters  []WebhookFilter `json:"filters"`
	}

	var seed struct {
		Workspaces []Workspace   `json:"workspaces"`
		Users      []seedUser    `json:"users"`
		Projects   []seedProject `json:"projects"`
		Sections   []seedSection `json:"sections"`
		Tasks      []seedTask    `json:"tasks"`
		Stories    []seedStory   `json:"stories"`
		Webhooks   []seedWebhook `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode asana seed: %w", err)
	}

	now := store.NowUTC()

	// 1. Workspaces
	for _, ws := range seed.Workspaces {
		ws.ResourceType = "workspace"
		if ws.GID == "" {
			ws.GID = newGID()
		}
		if err := t.repo.Put(ctx, "workspace", ws.GID, ws); err != nil {
			return err
		}
	}

	// 2. Users
	for _, su := range seed.Users {
		u := User{
			GID:          su.GID,
			ResourceType: "user",
			Name:         su.Name,
			Email:        su.Email,
			Workspaces:   []CompactRef{},
		}
		if u.GID == "" {
			u.GID = newGID()
		}
		for _, wv := range su.Workspaces {
			wgid := extractGID(wv)
			if wgid == "" {
				continue
			}
			if ws, ok := t.getWorkspaceLocked(ctx, wgid); ok {
				u.Workspaces = append(u.Workspaces, ws.compact())
			} else {
				u.Workspaces = append(u.Workspaces, CompactRef{GID: wgid, ResourceType: "workspace"})
			}
		}
		if len(u.Workspaces) == 0 {
			u.Workspaces = []CompactRef{t.primaryWorkspaceLocked(ctx).compact()}
		}
		if err := t.repo.Put(ctx, "user", u.GID, u); err != nil {
			return err
		}
	}

	putSection := func(project Project, ss seedSection) (Section, error) {
		gid := ss.GID
		if gid == "" {
			gid = newGID()
		}
		ct := ss.CreatedAt
		if ct == "" {
			ct = now
		}
		t.seq++
		sec := Section{
			GID:          gid,
			ResourceType: "section",
			Name:         ss.Name,
			Project:      project.compact(),
			CreatedAt:    ct,
			Order:        t.seq,
		}
		if err := t.repo.Put(ctx, "section", sec.GID, storedSection{Section: sec, Order: t.seq}); err != nil {
			return Section{}, err
		}
		return sec, nil
	}

	var deferredTasks []struct {
		task       seedTask
		defaultPrj string
	}

	// 3. Projects
	for _, sp := range seed.Projects {
		gid := sp.GID
		if gid == "" {
			gid = newGID()
		}
		wsGID := extractGID(sp.Workspace)
		ws := t.primaryWorkspaceLocked(ctx)
		if wsGID != "" {
			if found, ok := t.getWorkspaceLocked(ctx, wsGID); ok {
				ws = found
			} else {
				ws = Workspace{GID: wsGID, ResourceType: "workspace", Name: wsGID}
			}
		}
		var ownerRef *CompactRef
		if ownerGID := extractGID(sp.Owner); ownerGID != "" {
			if u, ok := t.getUserLocked(ctx, ownerGID); ok {
				c := u.compact()
				ownerRef = &c
			} else {
				ownerRef = &CompactRef{GID: ownerGID, ResourceType: "user"}
			}
		}
		pub := true
		if sp.Public != nil {
			pub = *sp.Public
		}
		ct := sp.CreatedAt
		if ct == "" {
			ct = now
		}
		mt := sp.ModifiedAt
		if mt == "" {
			mt = ct
		}
		prj := Project{
			GID:          gid,
			ResourceType: "project",
			Name:         sp.Name,
			Notes:        sp.Notes,
			Archived:     sp.Archived,
			Public:       pub,
			Color:        sp.Color,
			DueOn:        sp.DueOn,
			Workspace:    ws.compact(),
			Owner:        ownerRef,
			CreatedAt:    ct,
			ModifiedAt:   mt,
			PermalinkURL: fmt.Sprintf("https://app.asana.%s/0/%s/list", t.tld, gid),
		}
		if err := t.repo.Put(ctx, "project", prj.GID, prj); err != nil {
			return err
		}
		for _, ss := range sp.Sections {
			if _, err := putSection(prj, ss); err != nil {
				return err
			}
		}
		for _, st := range sp.Tasks {
			deferredTasks = append(deferredTasks, struct {
				task       seedTask
				defaultPrj string
			}{task: st, defaultPrj: prj.GID})
		}
	}

	// 4. Top-level sections
	for _, ss := range seed.Sections {
		prjGID := extractGID(ss.Project)
		if prjGID == "" {
			continue
		}
		var prj Project
		if err := t.repo.Get(ctx, "project", prjGID, &prj); err != nil {
			continue
		}
		if _, err := putSection(prj, ss); err != nil {
			return err
		}
	}

	for _, st := range seed.Tasks {
		deferredTasks = append(deferredTasks, struct {
			task       seedTask
			defaultPrj string
		}{task: st})
	}

	// 5. Tasks
	for _, item := range deferredTasks {
		st := item.task
		gid := st.GID
		if gid == "" {
			gid = newGID()
		}
		prjGIDs := extractGIDSlice(st.Projects)
		if item.defaultPrj != "" && !containsString(prjGIDs, item.defaultPrj) {
			prjGIDs = append([]string{item.defaultPrj}, prjGIDs...)
		}

		ws := t.primaryWorkspaceLocked(ctx)
		wsGID := extractGID(st.Workspace)
		if wsGID != "" {
			if found, ok := t.getWorkspaceLocked(ctx, wsGID); ok {
				ws = found
			} else {
				ws = Workspace{GID: wsGID, ResourceType: "workspace", Name: wsGID}
			}
		} else if len(prjGIDs) > 0 {
			var p Project
			if err := t.repo.Get(ctx, "project", prjGIDs[0], &p); err == nil && p.Workspace.GID != "" {
				ws = Workspace{GID: p.Workspace.GID, ResourceType: "workspace", Name: p.Workspace.Name}
			}
		}

		projects := make([]CompactRef, 0, len(prjGIDs))
		memberships := make([]Membership, 0)
		for _, pgid := range prjGIDs {
			var p Project
			if err := t.repo.Get(ctx, "project", pgid, &p); err == nil {
				projects = append(projects, p.compact())
				memberships = append(memberships, Membership{Project: p.compact(), Section: nil})
			} else {
				ref := CompactRef{GID: pgid, ResourceType: "project"}
				projects = append(projects, ref)
				memberships = append(memberships, Membership{Project: ref, Section: nil})
			}
		}

		if secGID := extractGID(st.Section); secGID != "" {
			var ssec storedSection
			if err := t.repo.Get(ctx, "section", secGID, &ssec); err == nil {
				secRef := ssec.Section.compact()
				t.applyMembership(&projects, &memberships, ssec.Section.Project, &secRef)
			}
		}

		for _, m := range st.Memberships {
			pgid := extractGID(m["project"])
			sgid := extractGID(m["section"])
			if pgid == "" && sgid != "" {
				var ssec storedSection
				if err := t.repo.Get(ctx, "section", sgid, &ssec); err == nil {
					pgid = ssec.Section.Project.GID
				}
			}
			if pgid == "" {
				continue
			}
			prjRef := CompactRef{GID: pgid, ResourceType: "project"}
			var p Project
			if err := t.repo.Get(ctx, "project", pgid, &p); err == nil {
				prjRef = p.compact()
			}
			var secRef *CompactRef
			if sgid != "" {
				var ssec storedSection
				if err := t.repo.Get(ctx, "section", sgid, &ssec); err == nil {
					c := ssec.Section.compact()
					secRef = &c
				} else {
					secRef = &CompactRef{GID: sgid, ResourceType: "section"}
				}
			}
			t.applyMembership(&projects, &memberships, prjRef, secRef)
		}

		var assigneeRef *CompactRef
		if agid := extractGID(st.Assignee); agid != "" {
			if u, ok := t.getUserLocked(ctx, agid); ok {
				c := u.compact()
				assigneeRef = &c
			} else {
				assigneeRef = &CompactRef{GID: agid, ResourceType: "user"}
			}
		}

		var parentRef *CompactRef
		if parentGID := extractGID(st.Parent); parentGID != "" {
			var pt storedTask
			if err := t.repo.Get(ctx, "task", parentGID, &pt); err == nil {
				c := pt.Task.compact()
				parentRef = &c
			} else {
				parentRef = &CompactRef{GID: parentGID, ResourceType: "task", ResourceSubtype: "default_task"}
			}
		}

		subtype := st.ResourceSubtype
		if subtype == "" {
			subtype = "default_task"
		}
		ct := st.CreatedAt
		if ct == "" {
			ct = now
		}
		mt := st.ModifiedAt
		if mt == "" {
			mt = ct
		}
		completedAt := st.CompletedAt
		if st.Completed && completedAt == nil {
			completedAt = strPtr(ct)
		}
		customFields := mergeCustomFields(nil, st.CustomFields)
		deps := extractGIDSlice(st.Dependencies)

		t.seq++
		task := Task{
			GID:             gid,
			ResourceType:    "task",
			ResourceSubtype: subtype,
			Name:            st.Name,
			Notes:           st.Notes,
			HTMLNotes:       st.HTMLNotes,
			Completed:       st.Completed,
			CompletedAt:     completedAt,
			DueOn:           st.DueOn,
			DueAt:           st.DueAt,
			StartOn:         st.StartOn,
			Assignee:        assigneeRef,
			Workspace:       ws.compact(),
			Projects:        projects,
			Memberships:     memberships,
			Parent:          parentRef,
			CustomFields:    customFields,
			CreatedAt:       ct,
			ModifiedAt:      mt,
			PermalinkURL:    fmt.Sprintf("https://app.asana.%s/0/0/%s", t.tld, gid),
		}
		if err := t.repo.Put(ctx, "task", task.GID, storedTask{
			Task:         task,
			Dependencies: deps,
			Order:        t.seq,
		}); err != nil {
			return err
		}

		for _, sst := range st.Stories {
			if err := t.putSeedStoryLocked(ctx, task, sst.GID, sst.Text, sst.HTMLText, sst.IsPinned, extractGID(sst.CreatedBy), sst.CreatedAt, now); err != nil {
				return err
			}
		}
	}

	// 6. Top-level stories
	for _, sst := range seed.Stories {
		taskGID := extractGID(sst.Task)
		if taskGID == "" {
			taskGID = extractGID(sst.Target)
		}
		if taskGID == "" {
			continue
		}
		var tk storedTask
		if err := t.repo.Get(ctx, "task", taskGID, &tk); err != nil {
			continue
		}
		if err := t.putSeedStoryLocked(ctx, tk.Task, sst.GID, sst.Text, sst.HTMLText, sst.IsPinned, extractGID(sst.CreatedBy), sst.CreatedAt, now); err != nil {
			return err
		}
	}

	// 7. Webhooks (seeded directly without live HTTP handshake)
	for _, swh := range seed.Webhooks {
		resGID := extractGID(swh.Resource)
		if resGID == "" || strings.TrimSpace(swh.Target) == "" {
			continue
		}
		gid := swh.GID
		if gid == "" {
			gid = newGID()
		}
		resRef, wsGID, ok := t.resolveResourceLocked(ctx, resGID)
		if !ok {
			resRef = CompactRef{GID: resGID, ResourceType: "project"}
			wsGID = t.primaryWorkspaceLocked(ctx).GID
		}
		secret := swh.Secret
		if secret == "" {
			secret = saasutil.RandomID("", 32)
		}
		active := true
		if swh.Active != nil {
			active = *swh.Active
		}
		filters := swh.Filters
		if filters == nil {
			filters = []WebhookFilter{}
		}
		wh := storedWebhook{
			WorkspaceGID: wsGID,
			Secret:       secret,
			Webhook: Webhook{
				GID:          gid,
				ResourceType: "webhook",
				Resource:     resRef,
				Target:       strings.TrimSpace(swh.Target),
				Active:       active,
				CreatedAt:    now,
				Filters:      filters,
			},
		}
		if err := t.repo.Put(ctx, "webhook", gid, wh); err != nil {
			return err
		}
	}

	return nil
}

func (t *Twin) putSeedStoryLocked(ctx context.Context, task Task, gid, text, htmlText string, isPinned bool, createdByGID, createdAt, fallbackNow string) error {
	if gid == "" {
		gid = newGID()
	}
	if createdAt == "" {
		createdAt = fallbackNow
	}
	var authorRef *CompactRef
	if createdByGID != "" {
		if u, ok := t.getUserLocked(ctx, createdByGID); ok {
			c := u.compact()
			authorRef = &c
		} else {
			authorRef = &CompactRef{GID: createdByGID, ResourceType: "user"}
		}
	} else {
		c := defaultUsers()[0].compact()
		authorRef = &c
	}
	t.seq++
	story := Story{
		GID:             gid,
		ResourceType:    "story",
		ResourceSubtype: "comment_added",
		Type:            "comment",
		Text:            text,
		HTMLText:        htmlText,
		IsPinned:        isPinned,
		CreatedAt:       createdAt,
		CreatedBy:       authorRef,
		Target:          task.compact(),
	}
	return t.repo.Put(ctx, "story", story.GID, storedStory{
		TaskGID: task.GID,
		Order:   t.seq,
		Story:   story,
	})
}

// -----------------------------------------------------------------------------
// HTTP Routing & Error / Envelope Helpers
// -----------------------------------------------------------------------------

func writeAsanaError(w http.ResponseWriter, status int, message string) {
	saasutil.WriteJSON(w, status, map[string]any{
		"errors": []map[string]any{
			{
				"message": message,
			},
		},
	})
}

func writeAsanaData(w http.ResponseWriter, status int, data any) {
	saasutil.WriteJSON(w, status, map[string]any{
		"data": data,
	})
}

func writeAsanaList[T any](w http.ResponseWriter, r *http.Request, tld string, items []T) {
	if items == nil {
		items = []T{}
	}
	limitRaw := strings.TrimSpace(r.URL.Query().Get("limit"))
	offsetRaw := strings.TrimSpace(r.URL.Query().Get("offset"))

	if limitRaw == "" && offsetRaw == "" {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"data": items,
		})
		return
	}

	limit := saasutil.IntQuery(r, "limit", 50, 100)
	if limit <= 0 {
		limit = 50
	}
	offset := decodePageOffset(offsetRaw)
	page, hasMore := saasutil.PaginateSlice(items, offset, limit)

	var nextPage any
	if hasMore {
		nextOffset := encodePageOffset(offset + len(page))
		q := r.URL.Query()
		q.Set("offset", nextOffset)
		q.Set("limit", strconv.Itoa(limit))
		nextPath := r.URL.Path + "?" + q.Encode()
		nextPage = map[string]any{
			"offset": nextOffset,
			"path":   nextPath,
			"uri":    "https://app.asana." + tld + nextPath,
		}
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"data":      page,
		"next_page": nextPage,
	})
}

func encodePageOffset(offset int) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(offset)))
}

func decodePageOffset(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
		return n
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(string(b))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// parseAsanaBody parses either an Asana JSON {"data": {...}} envelope, flat JSON object,
// or application/x-www-form-urlencoded body into a field map.
func parseAsanaBody(r *http.Request) (map[string]any, error) {
	raw, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		return nil, err
	}
	if inner, ok := raw["data"].(map[string]any); ok {
		return inner, nil
	}
	return raw, nil
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "" {
		if r.Method == http.MethodGet {
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{
				"service":     "simverse-asana",
				"status":      "ok",
				"api_version": "1.0",
			})
			return
		}
		writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// OAuth 2.0 endpoints (outside /api/1.0)
	switch path {
	case "/-/oauth_token":
		t.handleOAuthToken(w, r)
		return
	case "/-/oauth_revoke":
		t.handleOAuthRevoke(w, r)
		return
	}

	if !strings.HasPrefix(path, "/api/1.0/") && path != "/api/1.0" {
		writeAsanaError(w, http.StatusNotFound, "Not Found")
		return
	}

	// Enforce Bearer authentication on all /api/1.0/* endpoints.
	cred, ok := t.authenticate(r)
	if !ok {
		writeAsanaError(w, http.StatusUnauthorized, "Not Authorized")
		return
	}

	trimmed := strings.TrimPrefix(path, "/api/1.0/")
	if trimmed == "" || trimmed == "/api/1.0" {
		writeAsanaError(w, http.StatusNotFound, "Not Found")
		return
	}
	parts := strings.Split(trimmed, "/")
	for i := range parts {
		if unesc, err := url.PathUnescape(parts[i]); err == nil {
			parts[i] = unesc
		}
	}

	switch parts[0] {
	case "users":
		t.routeUsers(w, r, parts[1:], cred)
	case "workspaces":
		t.routeWorkspaces(w, r, parts[1:], cred)
	case "projects":
		t.routeProjects(w, r, parts[1:], cred)
	case "sections":
		t.routeSections(w, r, parts[1:], cred)
	case "tasks":
		t.routeTasks(w, r, parts[1:], cred)
	case "webhooks":
		t.routeWebhooks(w, r, parts[1:])
	default:
		writeAsanaError(w, http.StatusNotFound, "Unknown endpoint")
	}
}

func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, bool) {
	tok, ok := saasutil.ExtractBearer(r)
	if !ok {
		return saasutil.Credential{}, false
	}
	return t.auth.ValidateToken(
		r.Context(),
		tok,
		saasutil.AuthKindBearer,
		saasutil.AuthKindOAuthAccess,
		saasutil.AuthKindAPIKey,
		saasutil.AuthKindToken,
	)
}

// -----------------------------------------------------------------------------
// OAuth 2.0: POST /-/oauth_token, POST /-/oauth_revoke
// -----------------------------------------------------------------------------

func (t *Twin) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
		TokenPrefix:   "2/sim_at_",
		RefreshPrefix: "2/sim_rt_",
		ExpiresIn:     3600,
		AllowedGrants: []string{"authorization_code", "refresh_token", "client_credentials"},
		ExtraFields: func(_ map[string]any, _, _ string) map[string]any {
			return map[string]any{
				"data": map[string]any{
					"gid":   DefaultUserGID,
					"name":  DefaultUserName,
					"email": DefaultUserEmail,
				},
			}
		},
	})
}

func (t *Twin) handleOAuthRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "malformed request body",
		})
		return
	}
	tok := saasutil.StringParam(params, "token")
	if tok == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "token is required",
		})
		return
	}
	t.mu.Lock()
	_, _ = t.auth.RevokeByToken(r.Context(), tok)
	t.mu.Unlock()
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{})
}

// -----------------------------------------------------------------------------
// Users & Workspaces
// -----------------------------------------------------------------------------

func (t *Twin) routeUsers(w http.ResponseWriter, r *http.Request, rest []string, cred saasutil.Credential) {
	if r.Method != http.MethodGet {
		writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	if len(rest) == 0 {
		users, err := t.listEffectiveUsersLocked(ctx)
		if err != nil {
			writeAsanaError(w, http.StatusInternalServerError, err.Error())
			return
		}
		wsFilter := strings.TrimSpace(r.URL.Query().Get("workspace"))
		if wsFilter != "" {
			if _, ok := t.getWorkspaceLocked(ctx, wsFilter); !ok {
				writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("workspace: Unknown object: %s", wsFilter))
				return
			}
			filtered := make([]User, 0, len(users))
			for _, u := range users {
				for _, uw := range u.Workspaces {
					if uw.GID == wsFilter {
						filtered = append(filtered, u)
						break
					}
				}
			}
			users = filtered
		}
		writeAsanaList(w, r, t.tld, users)
		return
	}

	if len(rest) == 1 {
		target := rest[0]
		if target == "me" {
			u := t.userForCredentialLocked(ctx, cred)
			writeAsanaData(w, http.StatusOK, u)
			return
		}
		u, ok := t.getUserLocked(ctx, target)
		if !ok {
			writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("user: Unknown object: %s", target))
			return
		}
		writeAsanaData(w, http.StatusOK, u)
		return
	}

	writeAsanaError(w, http.StatusNotFound, "Not Found")
}

func (t *Twin) routeWorkspaces(w http.ResponseWriter, r *http.Request, rest []string, cred saasutil.Credential) {
	if r.Method != http.MethodGet {
		writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	ctx := r.Context()

	switch {
	case len(rest) == 0:
		t.mu.Lock()
		wsList, err := t.listEffectiveWorkspacesLocked(ctx)
		t.mu.Unlock()
		if err != nil {
			writeAsanaError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeAsanaList(w, r, t.tld, wsList)

	case len(rest) == 1:
		t.mu.Lock()
		ws, ok := t.getWorkspaceLocked(ctx, rest[0])
		t.mu.Unlock()
		if !ok {
			writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("workspace: Unknown object: %s", rest[0]))
			return
		}
		writeAsanaData(w, http.StatusOK, ws)

	case len(rest) == 2 && rest[1] == "projects":
		wsGID := rest[0]
		t.mu.Lock()
		if _, ok := t.getWorkspaceLocked(ctx, wsGID); !ok {
			t.mu.Unlock()
			writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("workspace: Unknown object: %s", wsGID))
			return
		}
		projects, err := t.listProjectsLocked(ctx, wsGID, r.URL.Query().Get("archived"))
		t.mu.Unlock()
		if err != nil {
			writeAsanaError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeAsanaList(w, r, t.tld, projects)

	case len(rest) == 3 && rest[1] == "tasks" && rest[2] == "search":
		t.handleSearchTasks(w, r, rest[0], cred)

	default:
		writeAsanaError(w, http.StatusNotFound, "Not Found")
	}
}

func (t *Twin) handleSearchTasks(w http.ResponseWriter, r *http.Request, wsGID string, cred saasutil.Credential) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, ok := t.getWorkspaceLocked(ctx, wsGID); !ok {
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("workspace: Unknown object: %s", wsGID))
		return
	}

	allTasks, err := t.listStoredTasksLocked(ctx)
	if err != nil {
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	byGID := make(map[string]storedTask, len(allTasks))
	subtaskCounts := make(map[string]int)
	for _, st := range allTasks {
		byGID[st.Task.GID] = st
		if st.Task.Parent != nil && st.Task.Parent.GID != "" {
			subtaskCounts[st.Task.Parent.GID]++
		}
	}

	q := r.URL.Query()
	textFilter := strings.ToLower(strings.TrimSpace(q.Get("text")))
	completedFilter := strings.TrimSpace(q.Get("completed"))
	isSubtaskFilter := strings.TrimSpace(q.Get("is_subtask"))
	isBlockedFilter := strings.TrimSpace(q.Get("is_blocked"))
	dueOnExact := strings.TrimSpace(q.Get("due_on"))
	dueOnBefore := strings.TrimSpace(q.Get("due_on.before"))
	dueOnAfter := strings.TrimSpace(q.Get("due_on.after"))

	me := t.userForCredentialLocked(ctx, cred)
	assigneeAny := parseCSVParam(q.Get("assignee.any"))
	for i, a := range assigneeAny {
		if a == "me" {
			assigneeAny[i] = me.GID
		}
	}
	projectsAny := parseCSVParam(q.Get("projects.any"))
	projectsAll := parseCSVParam(q.Get("projects.all"))
	sectionsAny := parseCSVParam(q.Get("sections.any"))

	// Collect custom_fields.{gid}.value / custom_fields.{gid}.is_set filters.
	cfValueFilters := map[string]string{}
	cfIsSetFilters := map[string]string{}
	for k, vals := range q {
		if len(vals) == 0 || !strings.HasPrefix(k, "custom_fields.") {
			continue
		}
		parts := strings.Split(k, ".")
		if len(parts) == 3 {
			switch parts[2] {
			case "value":
				cfValueFilters[parts[1]] = vals[0]
			case "is_set":
				cfIsSetFilters[parts[1]] = vals[0]
			}
		}
	}

	matched := make([]Task, 0)
	for _, st := range allTasks {
		tk := st.Task
		tk.NumSubtasks = subtaskCounts[tk.GID]
		if tk.Workspace.GID != wsGID {
			continue
		}
		if textFilter != "" {
			if !strings.Contains(strings.ToLower(tk.Name), textFilter) &&
				!strings.Contains(strings.ToLower(tk.Notes), textFilter) {
				continue
			}
		}
		if completedFilter == "true" && !tk.Completed {
			continue
		}
		if completedFilter == "false" && tk.Completed {
			continue
		}
		if isSubtaskFilter == "true" && tk.Parent == nil {
			continue
		}
		if isSubtaskFilter == "false" && tk.Parent != nil {
			continue
		}
		if isBlockedFilter == "true" || isBlockedFilter == "false" {
			blocked := false
			for _, depGID := range st.Dependencies {
				if dep, ok := byGID[depGID]; ok && !dep.Task.Completed {
					blocked = true
					break
				}
			}
			if isBlockedFilter == "true" && !blocked {
				continue
			}
			if isBlockedFilter == "false" && blocked {
				continue
			}
		}
		if len(assigneeAny) > 0 {
			if tk.Assignee == nil || !containsString(assigneeAny, tk.Assignee.GID) {
				continue
			}
		}
		if len(projectsAny) > 0 {
			found := false
			for _, p := range tk.Projects {
				if containsString(projectsAny, p.GID) {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		if len(projectsAll) > 0 {
			allFound := true
			for _, reqP := range projectsAll {
				has := false
				for _, p := range tk.Projects {
					if p.GID == reqP {
						has = true
						break
					}
				}
				if !has {
					allFound = false
					break
				}
			}
			if !allFound {
				continue
			}
		}
		if len(sectionsAny) > 0 {
			found := false
			for _, m := range tk.Memberships {
				if m.Section != nil && containsString(sectionsAny, m.Section.GID) {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		if dueOnExact != "" {
			if tk.DueOn == nil || *tk.DueOn != dueOnExact {
				continue
			}
		}
		if dueOnBefore != "" {
			if tk.DueOn == nil || *tk.DueOn > dueOnBefore {
				continue
			}
		}
		if dueOnAfter != "" {
			if tk.DueOn == nil || *tk.DueOn < dueOnAfter {
				continue
			}
		}

		// Custom field filters
		cfOK := true
		for cfGID, wantVal := range cfValueFilters {
			got := findCustomFieldDisplay(tk.CustomFields, cfGID)
			if !strings.EqualFold(got, wantVal) {
				cfOK = false
				break
			}
		}
		if !cfOK {
			continue
		}
		for cfGID, wantSet := range cfIsSetFilters {
			has := findCustomFieldDisplay(tk.CustomFields, cfGID) != ""
			if wantSet == "true" && !has {
				cfOK = false
				break
			}
			if wantSet == "false" && has {
				cfOK = false
				break
			}
		}
		if !cfOK {
			continue
		}

		matched = append(matched, tk)
	}

	sortBy := strings.TrimSpace(q.Get("sort_by"))
	sortAsc := strings.EqualFold(strings.TrimSpace(q.Get("sort_ascending")), "true")
	if sortBy != "" {
		sort.SliceStable(matched, func(i, j int) bool {
			a, b := sortKeyForTask(matched[i], sortBy), sortKeyForTask(matched[j], sortBy)
			if sortAsc {
				return a < b
			}
			return a > b
		})
	}

	writeAsanaList(w, r, t.tld, matched)
}

func sortKeyForTask(tk Task, sortBy string) string {
	switch sortBy {
	case "due_date":
		if tk.DueOn != nil {
			return *tk.DueOn
		}
		return ""
	case "created_at":
		return tk.CreatedAt
	case "completed_at":
		if tk.CompletedAt != nil {
			return *tk.CompletedAt
		}
		return ""
	case "modified_at":
		return tk.ModifiedAt
	default:
		return tk.ModifiedAt
	}
}

func findCustomFieldDisplay(fields []CustomField, gid string) string {
	for _, cf := range fields {
		if cf.GID == gid && cf.DisplayValue != nil {
			return *cf.DisplayValue
		}
	}
	return ""
}

// -----------------------------------------------------------------------------
// Projects & Sections
// -----------------------------------------------------------------------------

func (t *Twin) routeProjects(w http.ResponseWriter, r *http.Request, rest []string, cred saasutil.Credential) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListProjects(w, r)
		case http.MethodPost:
			t.handleCreateProject(w, r, cred)
		default:
			writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
	case 1:
		gid := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetProject(w, r, gid)
		case http.MethodPut:
			t.handleUpdateProject(w, r, gid, cred)
		case http.MethodDelete:
			t.handleDeleteProject(w, r, gid, cred)
		default:
			writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
	case 2:
		gid := rest[0]
		switch rest[1] {
		case "sections":
			switch r.Method {
			case http.MethodGet:
				t.handleListProjectSections(w, r, gid)
			case http.MethodPost:
				t.handleCreateProjectSection(w, r, gid, cred)
			default:
				writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
			}
		case "tasks":
			if r.Method != http.MethodGet {
				writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
				return
			}
			t.handleListProjectTasks(w, r, gid)
		default:
			writeAsanaError(w, http.StatusNotFound, "Not Found")
		}
	default:
		writeAsanaError(w, http.StatusNotFound, "Not Found")
	}
}

func (t *Twin) handleListProjects(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wsFilter := strings.TrimSpace(r.URL.Query().Get("workspace"))
	archivedFilter := strings.TrimSpace(r.URL.Query().Get("archived"))

	t.mu.Lock()
	if wsFilter != "" {
		if _, ok := t.getWorkspaceLocked(ctx, wsFilter); !ok {
			t.mu.Unlock()
			writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("workspace: Unknown object: %s", wsFilter))
			return
		}
	}
	projects, err := t.listProjectsLocked(ctx, wsFilter, archivedFilter)
	t.mu.Unlock()
	if err != nil {
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeAsanaList(w, r, t.tld, projects)
}

func (t *Twin) handleCreateProject(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	body, err := parseAsanaBody(r)
	if err != nil {
		writeAsanaError(w, http.StatusBadRequest, "Could not parse request data, invalid JSON")
		return
	}
	name := saasutil.StringParam(body, "name")
	if name == "" {
		writeAsanaError(w, http.StatusBadRequest, "name: Missing input")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	ws := t.primaryWorkspaceLocked(ctx)
	if wsGID := extractGID(body["workspace"]); wsGID != "" {
		found, ok := t.getWorkspaceLocked(ctx, wsGID)
		if !ok {
			t.mu.Unlock()
			writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("workspace: Unknown object: %s", wsGID))
			return
		}
		ws = found
	}

	actor := t.userForCredentialLocked(ctx, cred)
	ownerRef := actor.compact()
	ownerPtr := &ownerRef
	if rawOwner, exists := body["owner"]; exists {
		if rawOwner == nil {
			ownerPtr = nil
		} else if ogid := extractGID(rawOwner); ogid != "" {
			if ogid == "me" {
				c := actor.compact()
				ownerPtr = &c
			} else if u, ok := t.getUserLocked(ctx, ogid); ok {
				c := u.compact()
				ownerPtr = &c
			} else {
				t.mu.Unlock()
				writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("owner: Unknown object: %s", ogid))
				return
			}
		}
	}

	pub := true
	if v, ok := body["public"].(bool); ok {
		pub = v
	}
	archived := false
	if v, ok := body["archived"].(bool); ok {
		archived = v
	}
	color, _ := trimStrPtr(body["color"])
	dueOn, _ := trimStrPtr(body["due_on"])
	notes := saasutil.StringParam(body, "notes")
	now := store.NowUTC()
	gid := newGID()

	prj := Project{
		GID:          gid,
		ResourceType: "project",
		Name:         name,
		Notes:        notes,
		Archived:     archived,
		Public:       pub,
		Color:        color,
		DueOn:        dueOn,
		Workspace:    ws.compact(),
		Owner:        ownerPtr,
		CreatedAt:    now,
		ModifiedAt:   now,
		PermalinkURL: fmt.Sprintf("https://app.asana.%s/0/%s/list", t.tld, gid),
	}
	if err := t.repo.Put(ctx, "project", prj.GID, prj); err != nil {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	parentRef := ws.compact()
	t.dispatchEventLocked(ctx, actor.compact(), "added", prj.compact(), &parentRef, []string{ws.GID, prj.GID}, nil)
	t.mu.Unlock()

	writeAsanaData(w, http.StatusCreated, prj)
}

func (t *Twin) handleGetProject(w http.ResponseWriter, r *http.Request, gid string) {
	t.mu.Lock()
	var prj Project
	err := t.repo.Get(r.Context(), "project", gid, &prj)
	t.mu.Unlock()
	if errors.Is(err, store.ErrNotFound) {
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("project: Unknown object: %s", gid))
		return
	}
	if err != nil {
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeAsanaData(w, http.StatusOK, prj)
}

func (t *Twin) handleUpdateProject(w http.ResponseWriter, r *http.Request, gid string, cred saasutil.Credential) {
	body, err := parseAsanaBody(r)
	if err != nil {
		writeAsanaError(w, http.StatusBadRequest, "Could not parse request data, invalid JSON")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	var prj Project
	if err := t.repo.Get(ctx, "project", gid, &prj); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("project: Unknown object: %s", gid))
		return
	} else if err != nil {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	actor := t.userForCredentialLocked(ctx, cred)
	if v, ok := body["name"]; ok {
		name := strings.TrimSpace(fmt.Sprint(v))
		if name == "" {
			t.mu.Unlock()
			writeAsanaError(w, http.StatusBadRequest, "name: Value cannot be empty")
			return
		}
		prj.Name = name
	}
	if v, ok := body["notes"]; ok {
		if v == nil {
			prj.Notes = ""
		} else {
			prj.Notes = fmt.Sprint(v)
		}
	}
	if v, ok := body["archived"].(bool); ok {
		prj.Archived = v
	}
	if v, ok := body["public"].(bool); ok {
		prj.Public = v
	}
	if v, ok := body["color"]; ok {
		prj.Color, _ = trimStrPtr(v)
	}
	if v, ok := body["due_on"]; ok {
		prj.DueOn, _ = trimStrPtr(v)
	}
	if v, ok := body["owner"]; ok {
		if v == nil {
			prj.Owner = nil
		} else if ogid := extractGID(v); ogid != "" {
			if ogid == "me" {
				c := actor.compact()
				prj.Owner = &c
			} else if u, ok := t.getUserLocked(ctx, ogid); ok {
				c := u.compact()
				prj.Owner = &c
			} else {
				t.mu.Unlock()
				writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("owner: Unknown object: %s", ogid))
				return
			}
		}
	}
	prj.ModifiedAt = store.NowUTC()

	if err := t.repo.Put(ctx, "project", prj.GID, prj); err != nil {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	parentRef := prj.Workspace
	t.dispatchEventLocked(ctx, actor.compact(), "changed", prj.compact(), &parentRef, []string{prj.Workspace.GID, prj.GID}, nil)
	t.mu.Unlock()

	writeAsanaData(w, http.StatusOK, prj)
}

func (t *Twin) handleDeleteProject(w http.ResponseWriter, r *http.Request, gid string, cred saasutil.Credential) {
	ctx := r.Context()
	t.mu.Lock()
	var prj Project
	if err := t.repo.Get(ctx, "project", gid, &prj); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("project: Unknown object: %s", gid))
		return
	} else if err != nil {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	_, _ = t.repo.Delete(ctx, "project", gid)

	// Remove sections belonging to this project.
	if secs, err := t.listSectionsForProjectLocked(ctx, gid); err == nil {
		for _, s := range secs {
			_, _ = t.repo.Delete(ctx, "section", s.GID)
		}
	}
	// Remove project from task projects and memberships.
	if tasks, err := t.listStoredTasksLocked(ctx); err == nil {
		for _, st := range tasks {
			changed := false
			newProjects := make([]CompactRef, 0, len(st.Task.Projects))
			for _, p := range st.Task.Projects {
				if p.GID == gid {
					changed = true
					continue
				}
				newProjects = append(newProjects, p)
			}
			newMemberships := make([]Membership, 0, len(st.Task.Memberships))
			for _, m := range st.Task.Memberships {
				if m.Project.GID == gid {
					changed = true
					continue
				}
				newMemberships = append(newMemberships, m)
			}
			if changed {
				st.Task.Projects = newProjects
				st.Task.Memberships = newMemberships
				_ = t.repo.Put(ctx, "task", st.Task.GID, st)
			}
		}
	}

	actor := t.userForCredentialLocked(ctx, cred)
	parentRef := prj.Workspace
	t.dispatchEventLocked(ctx, actor.compact(), "deleted", prj.compact(), &parentRef, []string{prj.Workspace.GID, prj.GID}, nil)
	t.mu.Unlock()

	writeAsanaData(w, http.StatusOK, map[string]any{})
}

func (t *Twin) handleListProjectSections(w http.ResponseWriter, r *http.Request, projectGID string) {
	ctx := r.Context()
	t.mu.Lock()
	var prj Project
	if err := t.repo.Get(ctx, "project", projectGID, &prj); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("project: Unknown object: %s", projectGID))
		return
	}
	secs, err := t.listSectionsForProjectLocked(ctx, projectGID)
	t.mu.Unlock()
	if err != nil {
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeAsanaList(w, r, t.tld, secs)
}

func (t *Twin) handleCreateProjectSection(w http.ResponseWriter, r *http.Request, projectGID string, cred saasutil.Credential) {
	body, err := parseAsanaBody(r)
	if err != nil {
		writeAsanaError(w, http.StatusBadRequest, "Could not parse request data, invalid JSON")
		return
	}
	name := saasutil.StringParam(body, "name")
	if name == "" {
		writeAsanaError(w, http.StatusBadRequest, "name: Missing input")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	var prj Project
	if err := t.repo.Get(ctx, "project", projectGID, &prj); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("project: Unknown object: %s", projectGID))
		return
	} else if err != nil {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	t.seq++
	sec := Section{
		GID:          newGID(),
		ResourceType: "section",
		Name:         name,
		Project:      prj.compact(),
		CreatedAt:    store.NowUTC(),
		Order:        t.seq,
	}
	if err := t.repo.Put(ctx, "section", sec.GID, storedSection{Section: sec, Order: t.seq}); err != nil {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	actor := t.userForCredentialLocked(ctx, cred)
	parentRef := prj.compact()
	t.dispatchEventLocked(ctx, actor.compact(), "added", sec.compact(), &parentRef, []string{prj.Workspace.GID, prj.GID, sec.GID}, nil)
	t.mu.Unlock()

	writeAsanaData(w, http.StatusCreated, sec)
}

func (t *Twin) handleListProjectTasks(w http.ResponseWriter, r *http.Request, projectGID string) {
	ctx := r.Context()
	t.mu.Lock()
	var prj Project
	if err := t.repo.Get(ctx, "project", projectGID, &prj); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("project: Unknown object: %s", projectGID))
		return
	}
	tasks, err := t.filterTasksLocked(ctx, "", projectGID, "", "", r.URL.Query().Get("completed"), r.URL.Query().Get("completed_since"))
	t.mu.Unlock()
	if err != nil {
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeAsanaList(w, r, t.tld, tasks)
}

func (t *Twin) routeSections(w http.ResponseWriter, r *http.Request, rest []string, cred saasutil.Credential) {
	switch {
	case len(rest) == 1:
		secGID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.mu.Lock()
			var ssec storedSection
			err := t.repo.Get(r.Context(), "section", secGID, &ssec)
			t.mu.Unlock()
			if errors.Is(err, store.ErrNotFound) {
				writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("section: Unknown object: %s", secGID))
				return
			}
			if err != nil {
				writeAsanaError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeAsanaData(w, http.StatusOK, ssec.Section)
		case http.MethodPut:
			body, err := parseAsanaBody(r)
			if err != nil {
				writeAsanaError(w, http.StatusBadRequest, "Could not parse request data, invalid JSON")
				return
			}
			name := saasutil.StringParam(body, "name")
			if name == "" {
				writeAsanaError(w, http.StatusBadRequest, "name: Missing input")
				return
			}
			t.mu.Lock()
			var ssec storedSection
			if err := t.repo.Get(r.Context(), "section", secGID, &ssec); errors.Is(err, store.ErrNotFound) {
				t.mu.Unlock()
				writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("section: Unknown object: %s", secGID))
				return
			}
			ssec.Section.Name = name
			_ = t.repo.Put(r.Context(), "section", secGID, ssec)
			t.mu.Unlock()
			writeAsanaData(w, http.StatusOK, ssec.Section)
		case http.MethodDelete:
			t.mu.Lock()
			deleted, err := t.repo.Delete(r.Context(), "section", secGID)
			t.mu.Unlock()
			if err != nil {
				writeAsanaError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if !deleted {
				writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("section: Unknown object: %s", secGID))
				return
			}
			writeAsanaData(w, http.StatusOK, map[string]any{})
		default:
			writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}

	case len(rest) == 2 && rest[1] == "tasks":
		if r.Method != http.MethodGet {
			writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		secGID := rest[0]
		ctx := r.Context()
		t.mu.Lock()
		var ssec storedSection
		if err := t.repo.Get(ctx, "section", secGID, &ssec); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("section: Unknown object: %s", secGID))
			return
		}
		tasks, err := t.filterTasksLocked(ctx, "", "", secGID, "", r.URL.Query().Get("completed"), r.URL.Query().Get("completed_since"))
		t.mu.Unlock()
		if err != nil {
			writeAsanaError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeAsanaList(w, r, t.tld, tasks)

	case len(rest) == 2 && rest[1] == "addTask":
		if r.Method != http.MethodPost {
			writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		t.handleSectionAddTask(w, r, rest[0], cred)

	default:
		writeAsanaError(w, http.StatusNotFound, "Not Found")
	}
}

func (t *Twin) handleSectionAddTask(w http.ResponseWriter, r *http.Request, secGID string, cred saasutil.Credential) {
	body, err := parseAsanaBody(r)
	if err != nil {
		writeAsanaError(w, http.StatusBadRequest, "Could not parse request data, invalid JSON")
		return
	}
	taskGID := extractGID(body["task"])
	if taskGID == "" {
		writeAsanaError(w, http.StatusBadRequest, "task: Missing input")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	var ssec storedSection
	if err := t.repo.Get(ctx, "section", secGID, &ssec); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("section: Unknown object: %s", secGID))
		return
	}
	var st storedTask
	if err := t.repo.Get(ctx, "task", taskGID, &st); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("task: Unknown object: %s", taskGID))
		return
	}

	secRef := ssec.Section.compact()
	t.applyMembership(&st.Task.Projects, &st.Task.Memberships, ssec.Section.Project, &secRef)
	st.Task.ModifiedAt = store.NowUTC()
	if err := t.repo.Put(ctx, "task", st.Task.GID, st); err != nil {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	actor := t.userForCredentialLocked(ctx, cred)
	scopes := t.taskEventScopes(st.Task)
	scopes = append(scopes, secGID)
	t.dispatchEventLocked(ctx, actor.compact(), "added", st.Task.compact(), &secRef, scopes, nil)
	t.mu.Unlock()

	writeAsanaData(w, http.StatusOK, map[string]any{})
}

// -----------------------------------------------------------------------------
// Tasks, Subtasks, Dependencies, Stories, Project Membership
// -----------------------------------------------------------------------------

func (t *Twin) routeTasks(w http.ResponseWriter, r *http.Request, rest []string, cred saasutil.Credential) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListTasks(w, r, cred)
		case http.MethodPost:
			t.handleCreateTask(w, r, cred, nil)
		default:
			writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
	case 1:
		gid := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetTask(w, r, gid)
		case http.MethodPut:
			t.handleUpdateTask(w, r, gid, cred)
		case http.MethodDelete:
			t.handleDeleteTask(w, r, gid, cred)
		default:
			writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
	case 2:
		gid := rest[0]
		switch rest[1] {
		case "subtasks":
			switch r.Method {
			case http.MethodGet:
				t.handleListSubtasks(w, r, gid)
			case http.MethodPost:
				t.handleCreateSubtask(w, r, gid, cred)
			default:
				writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
			}
		case "dependencies":
			switch r.Method {
			case http.MethodGet:
				t.handleListDependencies(w, r, gid)
			case http.MethodPost:
				t.handleAddDependencies(w, r, gid, cred, true)
			default:
				writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
			}
		case "addDependencies":
			if r.Method != http.MethodPost {
				writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
				return
			}
			t.handleAddDependencies(w, r, gid, cred, false)
		case "removeDependencies":
			if r.Method != http.MethodPost {
				writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
				return
			}
			t.handleRemoveDependencies(w, r, gid, cred)
		case "dependents":
			if r.Method != http.MethodGet {
				writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
				return
			}
			t.handleListDependents(w, r, gid)
		case "stories":
			switch r.Method {
			case http.MethodGet:
				t.handleListStories(w, r, gid)
			case http.MethodPost:
				t.handleCreateStory(w, r, gid, cred)
			default:
				writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
			}
		case "addProject":
			if r.Method != http.MethodPost {
				writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
				return
			}
			t.handleTaskAddProject(w, r, gid, cred)
		case "removeProject":
			if r.Method != http.MethodPost {
				writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
				return
			}
			t.handleTaskRemoveProject(w, r, gid, cred)
		default:
			writeAsanaError(w, http.StatusNotFound, "Not Found")
		}
	default:
		writeAsanaError(w, http.StatusNotFound, "Not Found")
	}
}

func (t *Twin) handleListTasks(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	ctx := r.Context()
	q := r.URL.Query()
	wsGID := strings.TrimSpace(q.Get("workspace"))
	prjGID := strings.TrimSpace(q.Get("project"))
	secGID := strings.TrimSpace(q.Get("section"))
	assignee := strings.TrimSpace(q.Get("assignee"))

	t.mu.Lock()
	if assignee == "me" {
		assignee = t.userForCredentialLocked(ctx, cred).GID
	}
	if wsGID != "" {
		if _, ok := t.getWorkspaceLocked(ctx, wsGID); !ok {
			t.mu.Unlock()
			writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("workspace: Unknown object: %s", wsGID))
			return
		}
	}
	if prjGID != "" {
		var p Project
		if err := t.repo.Get(ctx, "project", prjGID, &p); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("project: Unknown object: %s", prjGID))
			return
		}
	}
	if secGID != "" {
		var s storedSection
		if err := t.repo.Get(ctx, "section", secGID, &s); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("section: Unknown object: %s", secGID))
			return
		}
	}
	tasks, err := t.filterTasksLocked(ctx, wsGID, prjGID, secGID, assignee, q.Get("completed"), q.Get("completed_since"))
	t.mu.Unlock()
	if err != nil {
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeAsanaList(w, r, t.tld, tasks)
}

func (t *Twin) handleCreateSubtask(w http.ResponseWriter, r *http.Request, parentGID string, cred saasutil.Credential) {
	t.mu.Lock()
	var parent storedTask
	err := t.repo.Get(r.Context(), "task", parentGID, &parent)
	t.mu.Unlock()
	if errors.Is(err, store.ErrNotFound) {
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("task: Unknown object: %s", parentGID))
		return
	}
	if err != nil {
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	t.handleCreateTask(w, r, cred, &parent.Task)
}

func (t *Twin) handleCreateTask(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, forcedParent *Task) {
	body, err := parseAsanaBody(r)
	if err != nil {
		writeAsanaError(w, http.StatusBadRequest, "Could not parse request data, invalid JSON")
		return
	}
	name := saasutil.StringParam(body, "name")
	if name == "" {
		writeAsanaError(w, http.StatusBadRequest, "name: Missing input")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	actor := t.userForCredentialLocked(ctx, cred)

	var parentRef *CompactRef
	var inheritedWS CompactRef
	if forcedParent != nil {
		c := forcedParent.compact()
		parentRef = &c
		inheritedWS = forcedParent.Workspace
	} else if parentGID := extractGID(body["parent"]); parentGID != "" {
		var pt storedTask
		if err := t.repo.Get(ctx, "task", parentGID, &pt); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("parent: Unknown object: %s", parentGID))
			return
		}
		c := pt.Task.compact()
		parentRef = &c
		inheritedWS = pt.Task.Workspace
	}

	prjGIDs := extractGIDSlice(body["projects"])
	projects := make([]CompactRef, 0, len(prjGIDs))
	memberships := make([]Membership, 0, len(prjGIDs))
	var prjWS CompactRef
	for _, pgid := range prjGIDs {
		var p Project
		if err := t.repo.Get(ctx, "project", pgid, &p); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("projects: Unknown object: %s", pgid))
			return
		}
		projects = append(projects, p.compact())
		memberships = append(memberships, Membership{Project: p.compact(), Section: nil})
		if prjWS.GID == "" {
			prjWS = p.Workspace
		}
	}

	if rawMemberships, ok := body["memberships"].([]any); ok {
		for _, item := range rawMemberships {
			mm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			pgid := extractGID(mm["project"])
			sgid := extractGID(mm["section"])
			if pgid == "" && sgid != "" {
				var ssec storedSection
				if err := t.repo.Get(ctx, "section", sgid, &ssec); err == nil {
					pgid = ssec.Section.Project.GID
				}
			}
			if pgid == "" {
				continue
			}
			var p Project
			if err := t.repo.Get(ctx, "project", pgid, &p); errors.Is(err, store.ErrNotFound) {
				t.mu.Unlock()
				writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("project: Unknown object: %s", pgid))
				return
			}
			var secRef *CompactRef
			if sgid != "" {
				var ssec storedSection
				if err := t.repo.Get(ctx, "section", sgid, &ssec); errors.Is(err, store.ErrNotFound) {
					t.mu.Unlock()
					writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("section: Unknown object: %s", sgid))
					return
				}
				c := ssec.Section.compact()
				secRef = &c
			}
			t.applyMembership(&projects, &memberships, p.compact(), secRef)
			if prjWS.GID == "" {
				prjWS = p.Workspace
			}
		}
	}

	// Resolve workspace: explicit > project's workspace > parent's workspace > default workspace.
	var wsRef CompactRef
	if wsGID := extractGID(body["workspace"]); wsGID != "" {
		found, ok := t.getWorkspaceLocked(ctx, wsGID)
		if !ok {
			t.mu.Unlock()
			writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("workspace: Unknown object: %s", wsGID))
			return
		}
		wsRef = found.compact()
	} else if prjWS.GID != "" {
		wsRef = prjWS
	} else if inheritedWS.GID != "" {
		wsRef = inheritedWS
	} else {
		wsRef = t.primaryWorkspaceLocked(ctx).compact()
	}

	var assigneeRef *CompactRef
	if rawAssignee, exists := body["assignee"]; exists && rawAssignee != nil {
		agid := extractGID(rawAssignee)
		if agid != "" {
			if agid == "me" {
				c := actor.compact()
				assigneeRef = &c
			} else if u, ok := t.getUserLocked(ctx, agid); ok {
				c := u.compact()
				assigneeRef = &c
			} else {
				t.mu.Unlock()
				writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("assignee: Unknown object: %s", agid))
				return
			}
		}
	}

	completed := false
	if v, ok := body["completed"].(bool); ok {
		completed = v
	}
	now := store.NowUTC()
	var completedAt *string
	if completed {
		completedAt = strPtr(now)
	}
	dueOn, _ := trimStrPtr(body["due_on"])
	dueAt, _ := trimStrPtr(body["due_at"])
	startOn, _ := trimStrPtr(body["start_on"])
	notes := saasutil.StringParam(body, "notes")
	htmlNotes := saasutil.StringParam(body, "html_notes")
	subtype := saasutil.StringParam(body, "resource_subtype")
	if subtype == "" {
		subtype = "default_task"
	}
	customFields := mergeCustomFields(nil, body["custom_fields"])

	gid := newGID()
	t.seq++
	task := Task{
		GID:             gid,
		ResourceType:    "task",
		ResourceSubtype: subtype,
		Name:            name,
		Notes:           notes,
		HTMLNotes:       htmlNotes,
		Completed:       completed,
		CompletedAt:     completedAt,
		DueOn:           dueOn,
		DueAt:           dueAt,
		StartOn:         startOn,
		Assignee:        assigneeRef,
		Workspace:       wsRef,
		Projects:        projects,
		Memberships:     memberships,
		Parent:          parentRef,
		CustomFields:    customFields,
		CreatedAt:       now,
		ModifiedAt:      now,
		PermalinkURL:    fmt.Sprintf("https://app.asana.%s/0/0/%s", t.tld, gid),
	}

	if err := t.repo.Put(ctx, "task", task.GID, storedTask{Task: task, Order: t.seq}); err != nil {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var eventParent *CompactRef
	if parentRef != nil {
		eventParent = parentRef
	} else if len(projects) > 0 {
		p := projects[0]
		eventParent = &p
	} else {
		eventParent = &wsRef
	}
	t.dispatchEventLocked(ctx, actor.compact(), "added", task.compact(), eventParent, t.taskEventScopes(task), nil)
	t.mu.Unlock()

	writeAsanaData(w, http.StatusCreated, task)
}

func (t *Twin) handleGetTask(w http.ResponseWriter, r *http.Request, gid string) {
	ctx := r.Context()
	t.mu.Lock()
	var st storedTask
	err := t.repo.Get(ctx, "task", gid, &st)
	if errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("task: Unknown object: %s", gid))
		return
	}
	if err != nil {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	st.Task.NumSubtasks = t.countSubtasksLocked(ctx, gid)
	t.mu.Unlock()

	writeAsanaData(w, http.StatusOK, st.Task)
}

func (t *Twin) handleUpdateTask(w http.ResponseWriter, r *http.Request, gid string, cred saasutil.Credential) {
	body, err := parseAsanaBody(r)
	if err != nil {
		writeAsanaError(w, http.StatusBadRequest, "Could not parse request data, invalid JSON")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	var st storedTask
	if err := t.repo.Get(ctx, "task", gid, &st); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("task: Unknown object: %s", gid))
		return
	} else if err != nil {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	actor := t.userForCredentialLocked(ctx, cred)
	changedField := ""

	if v, ok := body["name"]; ok {
		name := strings.TrimSpace(fmt.Sprint(v))
		if name == "" {
			t.mu.Unlock()
			writeAsanaError(w, http.StatusBadRequest, "name: Value cannot be empty")
			return
		}
		st.Task.Name = name
		changedField = "name"
	}
	if v, ok := body["notes"]; ok {
		if v == nil {
			st.Task.Notes = ""
		} else {
			st.Task.Notes = fmt.Sprint(v)
		}
		if changedField == "" {
			changedField = "notes"
		}
	}
	if v, ok := body["html_notes"]; ok {
		if v == nil {
			st.Task.HTMLNotes = ""
		} else {
			st.Task.HTMLNotes = fmt.Sprint(v)
		}
	}
	if v, ok := body["resource_subtype"]; ok && v != nil {
		sub := strings.TrimSpace(fmt.Sprint(v))
		if sub != "" {
			st.Task.ResourceSubtype = sub
		}
	}
	if v, ok := body["completed"].(bool); ok {
		if v && !st.Task.Completed {
			st.Task.CompletedAt = strPtr(store.NowUTC())
		} else if !v {
			st.Task.CompletedAt = nil
		}
		st.Task.Completed = v
		changedField = "completed"
	}
	if v, ok := body["due_on"]; ok {
		st.Task.DueOn, _ = trimStrPtr(v)
		if changedField == "" {
			changedField = "due_on"
		}
	}
	if v, ok := body["due_at"]; ok {
		st.Task.DueAt, _ = trimStrPtr(v)
	}
	if v, ok := body["start_on"]; ok {
		st.Task.StartOn, _ = trimStrPtr(v)
	}
	if v, ok := body["assignee"]; ok {
		if v == nil || strings.TrimSpace(fmt.Sprint(v)) == "" {
			st.Task.Assignee = nil
		} else {
			agid := extractGID(v)
			if agid == "me" {
				c := actor.compact()
				st.Task.Assignee = &c
			} else if u, found := t.getUserLocked(ctx, agid); found {
				c := u.compact()
				st.Task.Assignee = &c
			} else {
				t.mu.Unlock()
				writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("assignee: Unknown object: %s", agid))
				return
			}
		}
		if changedField == "" {
			changedField = "assignee"
		}
	}
	if v, ok := body["custom_fields"]; ok {
		st.Task.CustomFields = mergeCustomFields(st.Task.CustomFields, v)
		if changedField == "" {
			changedField = "custom_fields"
		}
	}
	st.Task.ModifiedAt = store.NowUTC()

	if err := t.repo.Put(ctx, "task", st.Task.GID, st); err != nil {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	st.Task.NumSubtasks = t.countSubtasksLocked(ctx, gid)

	var change map[string]any
	if changedField != "" {
		change = map[string]any{"field": changedField, "action": "changed"}
	}
	t.dispatchEventLocked(ctx, actor.compact(), "changed", st.Task.compact(), nil, t.taskEventScopes(st.Task), change)
	t.mu.Unlock()

	writeAsanaData(w, http.StatusOK, st.Task)
}

func (t *Twin) handleDeleteTask(w http.ResponseWriter, r *http.Request, gid string, cred saasutil.Credential) {
	ctx := r.Context()
	t.mu.Lock()
	var st storedTask
	if err := t.repo.Get(ctx, "task", gid, &st); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("task: Unknown object: %s", gid))
		return
	} else if err != nil {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	_, _ = t.repo.Delete(ctx, "task", gid)

	// Clean up references in other tasks' dependencies and stories on this task.
	if allTasks, err := t.listStoredTasksLocked(ctx); err == nil {
		for _, other := range allTasks {
			if containsString(other.Dependencies, gid) {
				other.Dependencies = removeString(other.Dependencies, gid)
				_ = t.repo.Put(ctx, "task", other.Task.GID, other)
			}
		}
	}
	if storyRecs, err := t.repo.List(ctx, "story"); err == nil {
		for _, rec := range storyRecs {
			var s storedStory
			if err := json.Unmarshal(rec.Payload, &s); err == nil && s.TaskGID == gid {
				_, _ = t.repo.Delete(ctx, "story", s.Story.GID)
			}
		}
	}

	actor := t.userForCredentialLocked(ctx, cred)
	t.dispatchEventLocked(ctx, actor.compact(), "deleted", st.Task.compact(), nil, t.taskEventScopes(st.Task), nil)
	t.mu.Unlock()

	writeAsanaData(w, http.StatusOK, map[string]any{})
}

func (t *Twin) handleListSubtasks(w http.ResponseWriter, r *http.Request, parentGID string) {
	ctx := r.Context()
	t.mu.Lock()
	var parent storedTask
	if err := t.repo.Get(ctx, "task", parentGID, &parent); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("task: Unknown object: %s", parentGID))
		return
	}
	allTasks, err := t.listStoredTasksLocked(ctx)
	t.mu.Unlock()
	if err != nil {
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	subtasks := make([]Task, 0)
	for _, st := range allTasks {
		if st.Task.Parent != nil && st.Task.Parent.GID == parentGID {
			subtasks = append(subtasks, st.Task)
		}
	}
	writeAsanaList(w, r, t.tld, subtasks)
}

func (t *Twin) handleListDependencies(w http.ResponseWriter, r *http.Request, taskGID string) {
	ctx := r.Context()
	t.mu.Lock()
	var st storedTask
	if err := t.repo.Get(ctx, "task", taskGID, &st); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("task: Unknown object: %s", taskGID))
		return
	}
	deps := make([]Task, 0, len(st.Dependencies))
	for _, dgid := range st.Dependencies {
		var dep storedTask
		if err := t.repo.Get(ctx, "task", dgid, &dep); err == nil {
			deps = append(deps, dep.Task)
		}
	}
	t.mu.Unlock()

	writeAsanaList(w, r, t.tld, deps)
}

func (t *Twin) handleAddDependencies(w http.ResponseWriter, r *http.Request, taskGID string, cred saasutil.Credential, returnList bool) {
	body, err := parseAsanaBody(r)
	if err != nil {
		writeAsanaError(w, http.StatusBadRequest, "Could not parse request data, invalid JSON")
		return
	}
	depGIDs := extractGIDSlice(body["dependencies"])
	if len(depGIDs) == 0 {
		if single := extractGID(body["dependency"]); single != "" {
			depGIDs = []string{single}
		}
	}
	if len(depGIDs) == 0 {
		writeAsanaError(w, http.StatusBadRequest, "dependencies: Missing input")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	var st storedTask
	if err := t.repo.Get(ctx, "task", taskGID, &st); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("task: Unknown object: %s", taskGID))
		return
	}

	for _, dgid := range depGIDs {
		if dgid == taskGID {
			t.mu.Unlock()
			writeAsanaError(w, http.StatusBadRequest, "dependencies: A task cannot depend on itself")
			return
		}
		var dep storedTask
		if err := t.repo.Get(ctx, "task", dgid, &dep); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("dependencies: Unknown object: %s", dgid))
			return
		}
		if !containsString(st.Dependencies, dgid) {
			st.Dependencies = append(st.Dependencies, dgid)
		}
	}

	st.Task.ModifiedAt = store.NowUTC()
	if err := t.repo.Put(ctx, "task", st.Task.GID, st); err != nil {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	actor := t.userForCredentialLocked(ctx, cred)
	t.dispatchEventLocked(ctx, actor.compact(), "changed", st.Task.compact(), nil, t.taskEventScopes(st.Task), map[string]any{
		"field":  "dependencies",
		"action": "added",
	})

	var resolved []Task
	if returnList {
		resolved = make([]Task, 0, len(st.Dependencies))
		for _, dgid := range st.Dependencies {
			var dep storedTask
			if err := t.repo.Get(ctx, "task", dgid, &dep); err == nil {
				resolved = append(resolved, dep.Task)
			}
		}
	}
	t.mu.Unlock()

	if returnList {
		writeAsanaData(w, http.StatusOK, resolved)
		return
	}
	writeAsanaData(w, http.StatusOK, map[string]any{})
}

func (t *Twin) handleRemoveDependencies(w http.ResponseWriter, r *http.Request, taskGID string, cred saasutil.Credential) {
	body, err := parseAsanaBody(r)
	if err != nil {
		writeAsanaError(w, http.StatusBadRequest, "Could not parse request data, invalid JSON")
		return
	}
	depGIDs := extractGIDSlice(body["dependencies"])
	if len(depGIDs) == 0 {
		writeAsanaError(w, http.StatusBadRequest, "dependencies: Missing input")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	var st storedTask
	if err := t.repo.Get(ctx, "task", taskGID, &st); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("task: Unknown object: %s", taskGID))
		return
	}
	for _, dgid := range depGIDs {
		st.Dependencies = removeString(st.Dependencies, dgid)
	}
	st.Task.ModifiedAt = store.NowUTC()
	_ = t.repo.Put(ctx, "task", st.Task.GID, st)
	actor := t.userForCredentialLocked(ctx, cred)
	t.dispatchEventLocked(ctx, actor.compact(), "changed", st.Task.compact(), nil, t.taskEventScopes(st.Task), map[string]any{
		"field":  "dependencies",
		"action": "removed",
	})
	t.mu.Unlock()

	writeAsanaData(w, http.StatusOK, map[string]any{})
}

func (t *Twin) handleListDependents(w http.ResponseWriter, r *http.Request, taskGID string) {
	ctx := r.Context()
	t.mu.Lock()
	var target storedTask
	if err := t.repo.Get(ctx, "task", taskGID, &target); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("task: Unknown object: %s", taskGID))
		return
	}
	allTasks, err := t.listStoredTasksLocked(ctx)
	t.mu.Unlock()
	if err != nil {
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	dependents := make([]Task, 0)
	for _, st := range allTasks {
		if containsString(st.Dependencies, taskGID) {
			dependents = append(dependents, st.Task)
		}
	}
	writeAsanaList(w, r, t.tld, dependents)
}

func (t *Twin) handleListStories(w http.ResponseWriter, r *http.Request, taskGID string) {
	ctx := r.Context()
	t.mu.Lock()
	var st storedTask
	if err := t.repo.Get(ctx, "task", taskGID, &st); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("task: Unknown object: %s", taskGID))
		return
	}
	recs, err := t.repo.List(ctx, "story")
	t.mu.Unlock()
	if err != nil {
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var rawStories []storedStory
	for _, rec := range recs {
		var s storedStory
		if err := json.Unmarshal(rec.Payload, &s); err == nil && s.TaskGID == taskGID {
			rawStories = append(rawStories, s)
		}
	}
	sort.Slice(rawStories, func(i, j int) bool { return rawStories[i].Order < rawStories[j].Order })
	stories := make([]Story, 0, len(rawStories))
	for _, s := range rawStories {
		stories = append(stories, s.Story)
	}
	writeAsanaList(w, r, t.tld, stories)
}

func (t *Twin) handleCreateStory(w http.ResponseWriter, r *http.Request, taskGID string, cred saasutil.Credential) {
	body, err := parseAsanaBody(r)
	if err != nil {
		writeAsanaError(w, http.StatusBadRequest, "Could not parse request data, invalid JSON")
		return
	}
	text := saasutil.StringParam(body, "text")
	htmlText := saasutil.StringParam(body, "html_text")
	if text == "" && htmlText == "" {
		writeAsanaError(w, http.StatusBadRequest, "text: Missing input")
		return
	}
	isPinned, _ := body["is_pinned"].(bool)

	ctx := r.Context()
	t.mu.Lock()
	var st storedTask
	if err := t.repo.Get(ctx, "task", taskGID, &st); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("task: Unknown object: %s", taskGID))
		return
	}

	actor := t.userForCredentialLocked(ctx, cred)
	authorRef := actor.compact()
	t.seq++
	story := Story{
		GID:             newGID(),
		ResourceType:    "story",
		ResourceSubtype: "comment_added",
		Type:            "comment",
		Text:            text,
		HTMLText:        htmlText,
		IsPinned:        isPinned,
		CreatedAt:       store.NowUTC(),
		CreatedBy:       &authorRef,
		Target:          st.Task.compact(),
	}
	if err := t.repo.Put(ctx, "story", story.GID, storedStory{
		TaskGID: taskGID,
		Order:   t.seq,
		Story:   story,
	}); err != nil {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	parentRef := st.Task.compact()
	storyRef := CompactRef{GID: story.GID, ResourceType: "story", ResourceSubtype: "comment_added"}
	t.dispatchEventLocked(ctx, actor.compact(), "added", storyRef, &parentRef, t.taskEventScopes(st.Task), nil)
	t.mu.Unlock()

	writeAsanaData(w, http.StatusCreated, story)
}

func (t *Twin) handleTaskAddProject(w http.ResponseWriter, r *http.Request, taskGID string, cred saasutil.Credential) {
	body, err := parseAsanaBody(r)
	if err != nil {
		writeAsanaError(w, http.StatusBadRequest, "Could not parse request data, invalid JSON")
		return
	}
	prjGID := extractGID(body["project"])
	if prjGID == "" {
		writeAsanaError(w, http.StatusBadRequest, "project: Missing input")
		return
	}
	secGID := extractGID(body["section"])

	ctx := r.Context()
	t.mu.Lock()
	var st storedTask
	if err := t.repo.Get(ctx, "task", taskGID, &st); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("task: Unknown object: %s", taskGID))
		return
	}
	var prj Project
	if err := t.repo.Get(ctx, "project", prjGID, &prj); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("project: Unknown object: %s", prjGID))
		return
	}

	var secRef *CompactRef
	if secGID != "" {
		var ssec storedSection
		if err := t.repo.Get(ctx, "section", secGID, &ssec); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("section: Unknown object: %s", secGID))
			return
		}
		if ssec.Section.Project.GID != prjGID {
			t.mu.Unlock()
			writeAsanaError(w, http.StatusBadRequest, "section: Section does not belong to the specified project")
			return
		}
		c := ssec.Section.compact()
		secRef = &c
	}

	t.applyMembership(&st.Task.Projects, &st.Task.Memberships, prj.compact(), secRef)
	st.Task.ModifiedAt = store.NowUTC()
	if err := t.repo.Put(ctx, "task", st.Task.GID, st); err != nil {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	actor := t.userForCredentialLocked(ctx, cred)
	prjRef := prj.compact()
	t.dispatchEventLocked(ctx, actor.compact(), "added", st.Task.compact(), &prjRef, t.taskEventScopes(st.Task), nil)
	t.mu.Unlock()

	writeAsanaData(w, http.StatusOK, map[string]any{})
}

func (t *Twin) handleTaskRemoveProject(w http.ResponseWriter, r *http.Request, taskGID string, cred saasutil.Credential) {
	body, err := parseAsanaBody(r)
	if err != nil {
		writeAsanaError(w, http.StatusBadRequest, "Could not parse request data, invalid JSON")
		return
	}
	prjGID := extractGID(body["project"])
	if prjGID == "" {
		writeAsanaError(w, http.StatusBadRequest, "project: Missing input")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	var st storedTask
	if err := t.repo.Get(ctx, "task", taskGID, &st); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("task: Unknown object: %s", taskGID))
		return
	}
	var prj Project
	if err := t.repo.Get(ctx, "project", prjGID, &prj); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("project: Unknown object: %s", prjGID))
		return
	}

	scopesBefore := t.taskEventScopes(st.Task)

	newProjects := make([]CompactRef, 0, len(st.Task.Projects))
	for _, p := range st.Task.Projects {
		if p.GID != prjGID {
			newProjects = append(newProjects, p)
		}
	}
	newMemberships := make([]Membership, 0, len(st.Task.Memberships))
	for _, m := range st.Task.Memberships {
		if m.Project.GID != prjGID {
			newMemberships = append(newMemberships, m)
		}
	}
	st.Task.Projects = newProjects
	st.Task.Memberships = newMemberships
	st.Task.ModifiedAt = store.NowUTC()

	if err := t.repo.Put(ctx, "task", st.Task.GID, st); err != nil {
		t.mu.Unlock()
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	actor := t.userForCredentialLocked(ctx, cred)
	prjRef := prj.compact()
	t.dispatchEventLocked(ctx, actor.compact(), "removed", st.Task.compact(), &prjRef, scopesBefore, nil)
	t.mu.Unlock()

	writeAsanaData(w, http.StatusOK, map[string]any{})
}

// -----------------------------------------------------------------------------
// Webhooks: GET/POST /api/1.0/webhooks, GET/DELETE /api/1.0/webhooks/{gid}
// -----------------------------------------------------------------------------

func (t *Twin) routeWebhooks(w http.ResponseWriter, r *http.Request, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListWebhooks(w, r)
		case http.MethodPost:
			t.handleCreateWebhook(w, r)
		default:
			writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
	case 1:
		gid := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetWebhook(w, r, gid)
		case http.MethodDelete:
			t.handleDeleteWebhook(w, r, gid)
		default:
			writeAsanaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
	default:
		writeAsanaError(w, http.StatusNotFound, "Not Found")
	}
}

func (t *Twin) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wsFilter := strings.TrimSpace(r.URL.Query().Get("workspace"))
	resFilter := strings.TrimSpace(r.URL.Query().Get("resource"))

	t.mu.Lock()
	recs, err := t.repo.List(ctx, "webhook")
	t.mu.Unlock()
	if err != nil {
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	out := make([]Webhook, 0, len(recs))
	for _, rec := range recs {
		var swh storedWebhook
		if err := json.Unmarshal(rec.Payload, &swh); err != nil {
			continue
		}
		if wsFilter != "" && swh.WorkspaceGID != wsFilter {
			continue
		}
		if resFilter != "" && swh.Webhook.Resource.GID != resFilter {
			continue
		}
		out = append(out, swh.Webhook)
	}
	writeAsanaList(w, r, t.tld, out)
}

func (t *Twin) handleGetWebhook(w http.ResponseWriter, r *http.Request, gid string) {
	t.mu.Lock()
	var swh storedWebhook
	err := t.repo.Get(r.Context(), "webhook", gid, &swh)
	t.mu.Unlock()
	if errors.Is(err, store.ErrNotFound) {
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("webhook: Unknown object: %s", gid))
		return
	}
	if err != nil {
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeAsanaData(w, http.StatusOK, swh.Webhook)
}

func (t *Twin) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	body, err := parseAsanaBody(r)
	if err != nil {
		writeAsanaError(w, http.StatusBadRequest, "Could not parse request data, invalid JSON")
		return
	}
	resGID := extractGID(body["resource"])
	target := saasutil.StringParam(body, "target")
	if resGID == "" {
		writeAsanaError(w, http.StatusBadRequest, "resource: Missing input")
		return
	}
	if target == "" {
		writeAsanaError(w, http.StatusBadRequest, "target: Missing input")
		return
	}

	var filters []WebhookFilter
	if rawFilters, ok := body["filters"]; ok && rawFilters != nil {
		b, _ := json.Marshal(rawFilters)
		_ = json.Unmarshal(b, &filters)
	}
	if filters == nil {
		filters = []WebhookFilter{}
	}

	ctx := r.Context()
	t.mu.Lock()
	resRef, wsGID, ok := t.resolveResourceLocked(ctx, resGID)
	t.mu.Unlock()
	if !ok {
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("resource: Unknown object: %s", resGID))
		return
	}

	// Perform Asana's documented webhook handshake outside the mutex.
	secret := saasutil.RandomID("", 32)
	if err := t.performWebhookHandshake(ctx, target, secret); err != nil {
		writeAsanaError(w, http.StatusBadRequest, "The remote server which is intended to receive the webhook did not respond with the handshake secret.")
		return
	}

	now := store.NowUTC()
	wh := storedWebhook{
		WorkspaceGID: wsGID,
		Secret:       secret,
		Webhook: Webhook{
			GID:          newGID(),
			ResourceType: "webhook",
			Resource:     resRef,
			Target:       target,
			Active:       true,
			CreatedAt:    now,
			Filters:      filters,
		},
	}

	t.mu.Lock()
	err = t.repo.Put(ctx, "webhook", wh.Webhook.GID, wh)
	t.mu.Unlock()
	if err != nil {
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	saasutil.WriteJSON(w, http.StatusCreated, map[string]any{
		"data":          wh.Webhook,
		"X-Hook-Secret": secret,
	})
}

func (t *Twin) performWebhookHandshake(ctx context.Context, target, secret string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader([]byte("{}")))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Hook-Secret", secret)

	resp, err := t.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("handshake HTTP %d", resp.StatusCode)
	}
	echoed := strings.TrimSpace(resp.Header.Get("X-Hook-Secret"))
	if echoed != secret {
		return fmt.Errorf("handshake secret mismatch")
	}
	return nil
}

func (t *Twin) handleDeleteWebhook(w http.ResponseWriter, r *http.Request, gid string) {
	t.mu.Lock()
	deleted, err := t.repo.Delete(r.Context(), "webhook", gid)
	t.mu.Unlock()
	if err != nil {
		writeAsanaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeAsanaError(w, http.StatusNotFound, fmt.Sprintf("webhook: Unknown object: %s", gid))
		return
	}
	writeAsanaData(w, http.StatusOK, map[string]any{})
}

func (t *Twin) dispatchEventLocked(ctx context.Context, actor CompactRef, action string, resource CompactRef, parent *CompactRef, scopeGIDs []string, change map[string]any) {
	recs, err := t.repo.List(ctx, "webhook")
	if err != nil || len(recs) == 0 {
		return
	}
	scopeSet := make(map[string]bool, len(scopeGIDs))
	for _, g := range scopeGIDs {
		if g != "" {
			scopeSet[g] = true
		}
	}

	ev := WebhookEvent{
		User:      &actor,
		CreatedAt: store.NowUTC(),
		Action:    action,
		Resource:  resource,
		Parent:    parent,
		Change:    change,
	}
	payload, err := json.Marshal(map[string]any{
		"events": []WebhookEvent{ev},
	})
	if err != nil {
		return
	}

	eventName := resource.ResourceType + "." + action
	for _, rec := range recs {
		var swh storedWebhook
		if err := json.Unmarshal(rec.Payload, &swh); err != nil {
			continue
		}
		if !swh.Webhook.Active || swh.Webhook.Target == "" {
			continue
		}
		if !scopeSet[swh.Webhook.Resource.GID] {
			continue
		}
		if !webhookMatchesFilters(swh.Webhook.Filters, ev) {
			continue
		}
		sig := saasutil.HMACSHA256Hex(swh.Secret, payload)
		t.webhooks.DispatchAsync(swh.Webhook.GID, eventName, swh.Webhook.Target, payload, map[string]string{
			"X-Hook-Signature": sig,
		})
	}
}

func webhookMatchesFilters(filters []WebhookFilter, ev WebhookEvent) bool {
	if len(filters) == 0 {
		return true
	}
	for _, f := range filters {
		if f.ResourceType != "" && !strings.EqualFold(f.ResourceType, ev.Resource.ResourceType) {
			continue
		}
		if f.ResourceSubtype != "" && !strings.EqualFold(f.ResourceSubtype, ev.Resource.ResourceSubtype) {
			continue
		}
		if f.Action != "" && !strings.EqualFold(f.Action, ev.Action) {
			continue
		}
		return true
	}
	return false
}

// -----------------------------------------------------------------------------
// Internal Persistence & Lookup Helpers (called while holding t.mu)
// -----------------------------------------------------------------------------

func (t *Twin) listEffectiveWorkspacesLocked(ctx context.Context) ([]Workspace, error) {
	recs, err := t.repo.List(ctx, "workspace")
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(recs))
	out := make([]Workspace, 0, len(recs)+1)
	for _, rec := range recs {
		var ws Workspace
		if err := json.Unmarshal(rec.Payload, &ws); err == nil {
			seen[ws.GID] = true
			out = append(out, ws)
		}
	}
	for _, def := range defaultWorkspaces() {
		if !seen[def.GID] {
			out = append(out, def)
		}
	}
	return out, nil
}

func (t *Twin) getWorkspaceLocked(ctx context.Context, gid string) (Workspace, bool) {
	var ws Workspace
	if err := t.repo.Get(ctx, "workspace", gid, &ws); err == nil {
		return ws, true
	}
	for _, def := range defaultWorkspaces() {
		if def.GID == gid {
			return def, true
		}
	}
	return Workspace{}, false
}

func (t *Twin) primaryWorkspaceLocked(ctx context.Context) Workspace {
	if list, err := t.listEffectiveWorkspacesLocked(ctx); err == nil && len(list) > 0 {
		return list[0]
	}
	return defaultWorkspaces()[0]
}

func (t *Twin) listEffectiveUsersLocked(ctx context.Context) ([]User, error) {
	recs, err := t.repo.List(ctx, "user")
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(recs))
	out := make([]User, 0, len(recs)+1)
	for _, rec := range recs {
		var u User
		if err := json.Unmarshal(rec.Payload, &u); err == nil {
			seen[u.GID] = true
			out = append(out, u)
		}
	}
	wsList, _ := t.listEffectiveWorkspacesLocked(ctx)
	wsRefs := make([]CompactRef, 0, len(wsList))
	for _, ws := range wsList {
		wsRefs = append(wsRefs, ws.compact())
	}
	for _, def := range defaultUsers() {
		if !seen[def.GID] {
			if len(wsRefs) > 0 {
				def.Workspaces = wsRefs
			}
			out = append(out, def)
		}
	}
	return out, nil
}

func (t *Twin) getUserLocked(ctx context.Context, gidOrEmail string) (User, bool) {
	users, err := t.listEffectiveUsersLocked(ctx)
	if err != nil {
		return User{}, false
	}
	for _, u := range users {
		if u.GID == gidOrEmail || (u.Email != "" && strings.EqualFold(u.Email, gidOrEmail)) {
			return u, true
		}
	}
	return User{}, false
}

func (t *Twin) userForCredentialLocked(ctx context.Context, cred saasutil.Credential) User {
	if cred.Metadata != nil && cred.Metadata["user_gid"] != "" {
		if u, ok := t.getUserLocked(ctx, cred.Metadata["user_gid"]); ok {
			return u
		}
	}
	if cred.Owner != "" {
		if u, ok := t.getUserLocked(ctx, cred.Owner); ok {
			return u
		}
	}
	if cred.Email != "" {
		if u, ok := t.getUserLocked(ctx, cred.Email); ok {
			return u
		}
	}
	// If the credential specifies a custom owner/email that isn't a seeded user record,
	// return a synthesized Asana User carrying its identity while attaching effective workspaces.
	if cred.Owner != "" && cred.Owner != "simverse-user" && cred.Owner != DefaultUserGID {
		wsList, _ := t.listEffectiveWorkspacesLocked(ctx)
		wsRefs := make([]CompactRef, 0, len(wsList))
		for _, ws := range wsList {
			wsRefs = append(wsRefs, ws.compact())
		}
		name := cred.Owner
		if cred.Metadata != nil && cred.Metadata["user_name"] != "" {
			name = cred.Metadata["user_name"]
		}
		return User{
			GID:          cred.Owner,
			ResourceType: "user",
			Name:         name,
			Email:        cred.Email,
			Workspaces:   wsRefs,
		}
	}
	if u, ok := t.getUserLocked(ctx, DefaultUserGID); ok {
		return u
	}
	return defaultUsers()[0]
}

func (t *Twin) listProjectsLocked(ctx context.Context, wsFilter, archivedFilter string) ([]Project, error) {
	recs, err := t.repo.List(ctx, "project")
	if err != nil {
		return nil, err
	}
	out := make([]Project, 0, len(recs))
	for _, rec := range recs {
		var p Project
		if err := json.Unmarshal(rec.Payload, &p); err != nil {
			continue
		}
		if wsFilter != "" && p.Workspace.GID != wsFilter {
			continue
		}
		if archivedFilter == "true" && !p.Archived {
			continue
		}
		if archivedFilter == "false" && p.Archived {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

func (t *Twin) listSectionsForProjectLocked(ctx context.Context, projectGID string) ([]Section, error) {
	recs, err := t.repo.List(ctx, "section")
	if err != nil {
		return nil, err
	}
	raw := make([]storedSection, 0)
	for _, rec := range recs {
		var s storedSection
		if err := json.Unmarshal(rec.Payload, &s); err == nil && s.Section.Project.GID == projectGID {
			raw = append(raw, s)
		}
	}
	sort.Slice(raw, func(i, j int) bool { return raw[i].Order < raw[j].Order })
	out := make([]Section, 0, len(raw))
	for _, s := range raw {
		out = append(out, s.Section)
	}
	return out, nil
}

func (t *Twin) listStoredTasksLocked(ctx context.Context) ([]storedTask, error) {
	recs, err := t.repo.List(ctx, "task")
	if err != nil {
		return nil, err
	}
	out := make([]storedTask, 0, len(recs))
	for _, rec := range recs {
		var st storedTask
		if err := json.Unmarshal(rec.Payload, &st); err == nil {
			if st.Task.Projects == nil {
				st.Task.Projects = []CompactRef{}
			}
			if st.Task.Memberships == nil {
				st.Task.Memberships = []Membership{}
			}
			if st.Task.CustomFields == nil {
				st.Task.CustomFields = []CustomField{}
			}
			out = append(out, st)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Order < out[j].Order })
	return out, nil
}

func (t *Twin) countSubtasksLocked(ctx context.Context, parentGID string) int {
	all, err := t.listStoredTasksLocked(ctx)
	if err != nil {
		return 0
	}
	n := 0
	for _, st := range all {
		if st.Task.Parent != nil && st.Task.Parent.GID == parentGID {
			n++
		}
	}
	return n
}

func (t *Twin) filterTasksLocked(ctx context.Context, wsGID, prjGID, secGID, assigneeGID, completedFilter, completedSince string) ([]Task, error) {
	all, err := t.listStoredTasksLocked(ctx)
	if err != nil {
		return nil, err
	}
	subCounts := make(map[string]int)
	for _, st := range all {
		if st.Task.Parent != nil && st.Task.Parent.GID != "" {
			subCounts[st.Task.Parent.GID]++
		}
	}

	var sinceTime time.Time
	hasSince := false
	completedSince = strings.TrimSpace(completedSince)
	if completedSince == "now" {
		sinceTime = time.Now().UTC()
		hasSince = true
	} else if completedSince != "" {
		if parsed, err := time.Parse(time.RFC3339, completedSince); err == nil {
			sinceTime = parsed
			hasSince = true
		}
	}

	out := make([]Task, 0)
	for _, st := range all {
		tk := st.Task
		tk.NumSubtasks = subCounts[tk.GID]
		if wsGID != "" && tk.Workspace.GID != wsGID {
			continue
		}
		if prjGID != "" {
			inPrj := false
			for _, p := range tk.Projects {
				if p.GID == prjGID {
					inPrj = true
					break
				}
			}
			if !inPrj {
				continue
			}
		}
		if secGID != "" {
			inSec := false
			for _, m := range tk.Memberships {
				if m.Section != nil && m.Section.GID == secGID {
					inSec = true
					break
				}
			}
			if !inSec {
				continue
			}
		}
		if assigneeGID != "" {
			if tk.Assignee == nil || tk.Assignee.GID != assigneeGID {
				continue
			}
		}
		if completedFilter == "true" && !tk.Completed {
			continue
		}
		if completedFilter == "false" && tk.Completed {
			continue
		}
		if hasSince && tk.Completed {
			if tk.CompletedAt == nil {
				continue
			}
			if ct, err := time.Parse(time.RFC3339, *tk.CompletedAt); err == nil && ct.Before(sinceTime) {
				continue
			}
		}
		out = append(out, tk)
	}
	return out, nil
}

func (t *Twin) applyMembership(projects *[]CompactRef, memberships *[]Membership, prj CompactRef, sec *CompactRef) {
	foundPrj := false
	for _, p := range *projects {
		if p.GID == prj.GID {
			foundPrj = true
			break
		}
	}
	if !foundPrj {
		*projects = append(*projects, prj)
	}

	foundMem := false
	for i := range *memberships {
		if (*memberships)[i].Project.GID == prj.GID {
			(*memberships)[i].Section = sec
			foundMem = true
			break
		}
	}
	if !foundMem {
		*memberships = append(*memberships, Membership{Project: prj, Section: sec})
	}
}

func (t *Twin) resolveResourceLocked(ctx context.Context, gid string) (CompactRef, string, bool) {
	if ws, ok := t.getWorkspaceLocked(ctx, gid); ok {
		return ws.compact(), ws.GID, true
	}
	var prj Project
	if err := t.repo.Get(ctx, "project", gid, &prj); err == nil {
		return prj.compact(), prj.Workspace.GID, true
	}
	var ssec storedSection
	if err := t.repo.Get(ctx, "section", gid, &ssec); err == nil {
		wsGID := t.primaryWorkspaceLocked(ctx).GID
		var p Project
		if err := t.repo.Get(ctx, "project", ssec.Section.Project.GID, &p); err == nil {
			wsGID = p.Workspace.GID
		}
		return ssec.Section.compact(), wsGID, true
	}
	var st storedTask
	if err := t.repo.Get(ctx, "task", gid, &st); err == nil {
		return st.Task.compact(), st.Task.Workspace.GID, true
	}
	return CompactRef{}, "", false
}

func (t *Twin) taskEventScopes(tk Task) []string {
	scopes := make([]string, 0, 3+len(tk.Projects)+len(tk.Memberships))
	scopes = append(scopes, tk.GID)
	if tk.Workspace.GID != "" {
		scopes = append(scopes, tk.Workspace.GID)
	}
	if tk.Parent != nil && tk.Parent.GID != "" {
		scopes = append(scopes, tk.Parent.GID)
	}
	for _, p := range tk.Projects {
		scopes = append(scopes, p.GID)
	}
	for _, m := range tk.Memberships {
		if m.Section != nil && m.Section.GID != "" {
			scopes = append(scopes, m.Section.GID)
		}
	}
	return scopes
}

func parseCSVParam(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func removeString(list []string, target string) []string {
	out := make([]string, 0, len(list))
	for _, item := range list {
		if item != target {
			out = append(out, item)
		}
	}
	return out
}

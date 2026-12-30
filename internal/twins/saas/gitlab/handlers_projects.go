package gitlab

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastDash := false
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '.':
			b.WriteRune(r)
			lastDash = false
		case r == '-' || r == ' ':
			if !lastDash && b.Len() > 0 {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "project"
	}
	return out
}

func (t *Twin) buildProject(id int, name, path, namespace, pathWithNS, desc, visibility, defaultBranch string, topics []string, archived bool, ownerID int, now string) Project {
	name = strings.TrimSpace(name)
	path = strings.TrimSpace(path)
	namespace = strings.TrimSpace(namespace)
	pathWithNS = strings.Trim(strings.TrimSpace(pathWithNS), "/")

	if pathWithNS != "" {
		idx := strings.LastIndex(pathWithNS, "/")
		if idx > 0 {
			if namespace == "" {
				namespace = pathWithNS[:idx]
			}
			if path == "" {
				path = pathWithNS[idx+1:]
			}
		} else if path == "" {
			path = pathWithNS
		}
	}
	if name == "" {
		name = path
	}
	if path == "" {
		path = slugify(name)
	}
	if namespace == "" {
		namespace = DefaultUsername
	}
	if pathWithNS == "" {
		pathWithNS = namespace + "/" + path
	}
	if visibility == "" {
		visibility = "private"
	}
	if defaultBranch == "" {
		defaultBranch = "main"
	}
	if topics == nil {
		topics = []string{}
	}

	nsKind := "group"
	if strings.EqualFold(namespace, DefaultUsername) {
		nsKind = "user"
	}
	nsName := namespace
	if idx := strings.LastIndex(namespace, "/"); idx >= 0 {
		nsName = namespace[idx+1:]
	}

	webURL := t.baseURL() + "/" + pathWithNS
	return Project{
		ID:                id,
		Name:              name,
		Path:              path,
		PathWithNamespace: pathWithNS,
		Namespace: ProjectNamespace{
			ID:       1,
			Name:     nsName,
			Path:     nsName,
			Kind:     nsKind,
			FullPath: namespace,
		},
		Description:     desc,
		Visibility:      visibility,
		DefaultBranch:   defaultBranch,
		Topics:          topics,
		Archived:        archived,
		WebURL:          webURL,
		HTTPURLToRepo:   webURL + ".git",
		SSHURLToRepo:    fmt.Sprintf("git@gitlab.%s:%s.git", t.tld, pathWithNS),
		OwnerID:         ownerID,
		CreatedAt:       now,
		LastActivityAt:  now,
		NextIssueIID:    1,
		NextMRIID:       1,
		NextPipelineIID: 1,
	}
}

func (t *Twin) getProjectByID(ctx context.Context, id int) (Project, error) {
	var p Project
	if err := t.repo.Get(ctx, kindProject, strconv.Itoa(id), &p); err != nil {
		return Project{}, err
	}
	return p, nil
}

func (t *Twin) listProjects(ctx context.Context) ([]Project, error) {
	recs, err := t.repo.List(ctx, kindProject)
	if err != nil {
		return nil, err
	}
	out := make([]Project, 0, len(recs))
	for _, rec := range recs {
		var p Project
		if err := json.Unmarshal(rec.Payload, &p); err == nil {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// resolveProject locates a project by either numeric ID or URL-decoded namespace/project path.
func (t *Twin) resolveProject(ctx context.Context, idOrPath string) (Project, error) {
	idOrPath = strings.Trim(strings.TrimSpace(idOrPath), "/")
	if id, err := strconv.Atoi(idOrPath); err == nil && id > 0 {
		return t.getProjectByID(ctx, id)
	}
	projects, err := t.listProjects(ctx)
	if err != nil {
		return Project{}, err
	}
	for _, p := range projects {
		if strings.EqualFold(p.PathWithNamespace, idOrPath) {
			return p, nil
		}
	}
	return Project{}, store.ErrNotFound
}

func (t *Twin) routeProjects(w http.ResponseWriter, r *http.Request, authCtx authContext, segs []string) {
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListProjects(w, r, authCtx)
		case http.MethodPost:
			t.handleCreateProject(w, r, authCtx)
		default:
			writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
		}
		return
	}

	projectRef := segs[0]
	if len(segs) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.handleGetProject(w, r, projectRef)
		case http.MethodPut:
			t.handleUpdateProject(w, r, projectRef)
		case http.MethodDelete:
			t.handleDeleteProject(w, r, projectRef)
		default:
			writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
		}
		return
	}

	sub := segs[1]
	rest := segs[2:]
	switch sub {
	case "issues":
		t.routeIssues(w, r, authCtx, projectRef, rest)
	case "merge_requests":
		t.routeMergeRequests(w, r, authCtx, projectRef, rest)
	case "pipeline", "pipelines":
		t.routePipelines(w, r, authCtx, projectRef, rest)
	case "hooks":
		t.routeHooks(w, r, authCtx, projectRef, rest)
	default:
		writeGitLabError(w, http.StatusNotFound, "404 Not Found")
	}
}

func (t *Twin) handleListProjects(w http.ResponseWriter, r *http.Request, authCtx authContext) {
	t.mu.Lock()
	projects, err := t.listProjects(r.Context())
	t.mu.Unlock()
	if err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}

	q := r.URL.Query()
	search := strings.ToLower(strings.TrimSpace(q.Get("search")))
	visibility := strings.ToLower(strings.TrimSpace(q.Get("visibility")))
	topic := strings.ToLower(strings.TrimSpace(q.Get("topic")))
	archived, hasArchived := parseBoolQuery(r, "archived")
	owned, hasOwned := parseBoolQuery(r, "owned")

	out := make([]projectPublic, 0, len(projects))
	for _, p := range projects {
		if search != "" &&
			!strings.Contains(strings.ToLower(p.Name), search) &&
			!strings.Contains(strings.ToLower(p.Path), search) &&
			!strings.Contains(strings.ToLower(p.PathWithNamespace), search) &&
			!strings.Contains(strings.ToLower(p.Description), search) {
			continue
		}
		if visibility != "" && !strings.EqualFold(p.Visibility, visibility) {
			continue
		}
		if hasArchived && p.Archived != archived {
			continue
		}
		if hasOwned && owned && p.OwnerID != authCtx.User.ID {
			continue
		}
		if topic != "" {
			matched := false
			for _, tp := range p.Topics {
				if strings.EqualFold(tp, topic) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		out = append(out, p.Public())
	}
	writePaginatedJSON(w, r, out)
}

func (t *Twin) handleCreateProject(w http.ResponseWriter, r *http.Request, authCtx authContext) {
	var body struct {
		Name              string          `json:"name"`
		Path              string          `json:"path"`
		Namespace         string          `json:"namespace"`
		PathWithNamespace string          `json:"path_with_namespace"`
		Description       string          `json:"description"`
		Visibility        string          `json:"visibility"`
		DefaultBranch     string          `json:"default_branch"`
		Topics            FlexibleStrings `json:"topics"`
		TagList           FlexibleStrings `json:"tag_list"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGitLabError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if strings.TrimSpace(body.Name) == "" && strings.TrimSpace(body.Path) == "" && strings.TrimSpace(body.PathWithNamespace) == "" {
		writeGitLabError(w, http.StatusBadRequest, "name or path is required")
		return
	}

	ns := strings.TrimSpace(body.Namespace)
	if ns == "" && body.PathWithNamespace == "" {
		ns = authCtx.User.Username
	}
	topics := []string(body.Topics)
	if len(topics) == 0 && len(body.TagList) > 0 {
		topics = []string(body.TagList)
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	now := store.NowUTC()
	candidate := t.buildProject(0, body.Name, body.Path, ns, body.PathWithNamespace, body.Description, body.Visibility, body.DefaultBranch, topics, false, authCtx.User.ID, now)

	existing, _ := t.listProjects(ctx)
	for _, p := range existing {
		if strings.EqualFold(p.PathWithNamespace, candidate.PathWithNamespace) {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"message": map[string]any{"path": []string{"has already been taken"}},
			})
			return
		}
	}

	candidate.ID = t.allocProjectID(ctx)
	if err := t.repo.Put(ctx, kindProject, strconv.Itoa(candidate.ID), candidate); err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, candidate.Public())
}

func (t *Twin) handleGetProject(w http.ResponseWriter, r *http.Request, projectRef string) {
	t.mu.Lock()
	p, err := t.resolveProject(r.Context(), projectRef)
	t.mu.Unlock()
	if err != nil {
		if isNotFound(err) {
			writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
			return
		}
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, p.Public())
}

func (t *Twin) handleUpdateProject(w http.ResponseWriter, r *http.Request, projectRef string) {
	var body struct {
		Name          *string          `json:"name"`
		Path          *string          `json:"path"`
		Description   *string          `json:"description"`
		Visibility    *string          `json:"visibility"`
		DefaultBranch *string          `json:"default_branch"`
		Topics        *FlexibleStrings `json:"topics"`
		Archived      *bool            `json:"archived"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGitLabError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	p, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		if isNotFound(err) {
			writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
			return
		}
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if body.Name != nil {
		p.Name = strings.TrimSpace(*body.Name)
	}
	if body.Path != nil {
		newPath := strings.TrimSpace(*body.Path)
		if newPath != "" {
			p.Path = newPath
			p.PathWithNamespace = p.Namespace.FullPath + "/" + newPath
			p.WebURL = t.baseURL() + "/" + p.PathWithNamespace
			p.HTTPURLToRepo = p.WebURL + ".git"
			p.SSHURLToRepo = fmt.Sprintf("git@gitlab.%s:%s.git", t.tld, p.PathWithNamespace)
		}
	}
	if body.Description != nil {
		p.Description = *body.Description
	}
	if body.Visibility != nil && strings.TrimSpace(*body.Visibility) != "" {
		p.Visibility = strings.TrimSpace(*body.Visibility)
	}
	if body.DefaultBranch != nil && strings.TrimSpace(*body.DefaultBranch) != "" {
		p.DefaultBranch = strings.TrimSpace(*body.DefaultBranch)
	}
	if body.Topics != nil {
		p.Topics = []string(*body.Topics)
	}
	if body.Archived != nil {
		p.Archived = *body.Archived
	}
	p.LastActivityAt = store.NowUTC()

	if err := t.repo.Put(ctx, kindProject, strconv.Itoa(p.ID), p); err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, p.Public())
}

func (t *Twin) handleDeleteProject(w http.ResponseWriter, r *http.Request, projectRef string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	p, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		if isNotFound(err) {
			writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
			return
		}
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Clean up project and dependent records.
	_, _ = t.repo.Delete(ctx, kindProject, strconv.Itoa(p.ID))
	if issues, err := t.listIssues(ctx, p.ID); err == nil {
		for _, iss := range issues {
			_, _ = t.repo.Delete(ctx, kindIssue, strconv.Itoa(iss.ID))
		}
	}
	if mrs, err := t.listMRs(ctx, p.ID); err == nil {
		for _, mr := range mrs {
			_, _ = t.repo.Delete(ctx, kindMR, strconv.Itoa(mr.ID))
		}
	}
	if pls, err := t.listPipelines(ctx, p.ID); err == nil {
		for _, pl := range pls {
			_, _ = t.repo.Delete(ctx, kindPipeline, strconv.Itoa(pl.ID))
		}
	}
	if hooks, err := t.listHooks(ctx, p.ID); err == nil {
		for _, hk := range hooks {
			_, _ = t.repo.Delete(ctx, kindHook, strconv.Itoa(hk.ID))
		}
	}

	saasutil.WriteJSON(w, http.StatusAccepted, map[string]any{"message": "202 Accepted"})
}

// --- Issues & Issue Notes ---

func (t *Twin) listIssues(ctx context.Context, projectID int) ([]Issue, error) {
	recs, err := t.repo.List(ctx, kindIssue)
	if err != nil {
		return nil, err
	}
	out := make([]Issue, 0)
	for _, rec := range recs {
		var iss Issue
		if err := json.Unmarshal(rec.Payload, &iss); err == nil && iss.ProjectID == projectID {
			out = append(out, iss)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IID < out[j].IID })
	return out, nil
}

func (t *Twin) findIssueByIID(ctx context.Context, projectID, iid int) (Issue, error) {
	issues, err := t.listIssues(ctx, projectID)
	if err != nil {
		return Issue{}, err
	}
	for _, iss := range issues {
		if iss.IID == iid {
			return iss, nil
		}
	}
	return Issue{}, store.ErrNotFound
}

func (t *Twin) listNotes(ctx context.Context, projectID int, noteableType string, noteableIID int) ([]Note, error) {
	recs, err := t.repo.List(ctx, kindNote)
	if err != nil {
		return nil, err
	}
	out := make([]Note, 0)
	for _, rec := range recs {
		var n Note
		if err := json.Unmarshal(rec.Payload, &n); err == nil {
			if n.ProjectID == projectID && strings.EqualFold(n.NoteableType, noteableType) && n.NoteableIID == noteableIID {
				out = append(out, n)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) routeIssues(w http.ResponseWriter, r *http.Request, authCtx authContext, projectRef string, segs []string) {
	switch len(segs) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListIssues(w, r, projectRef)
		case http.MethodPost:
			t.handleCreateIssue(w, r, authCtx, projectRef)
		default:
			writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
		}
	case 1:
		iid, err := strconv.Atoi(segs[0])
		if err != nil {
			writeGitLabError(w, http.StatusBadRequest, "issue_iid is invalid")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleGetIssue(w, r, projectRef, iid)
		case http.MethodPut:
			t.handleUpdateIssue(w, r, authCtx, projectRef, iid)
		case http.MethodDelete:
			t.handleDeleteIssue(w, r, projectRef, iid)
		default:
			writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
		}
	case 2:
		if segs[1] != "notes" {
			writeGitLabError(w, http.StatusNotFound, "404 Not Found")
			return
		}
		iid, err := strconv.Atoi(segs[0])
		if err != nil {
			writeGitLabError(w, http.StatusBadRequest, "issue_iid is invalid")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleListIssueNotes(w, r, projectRef, iid)
		case http.MethodPost:
			t.handleCreateIssueNote(w, r, authCtx, projectRef, iid)
		default:
			writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
		}
	default:
		writeGitLabError(w, http.StatusNotFound, "404 Not Found")
	}
}

func (t *Twin) handleListIssues(w http.ResponseWriter, r *http.Request, projectRef string) {
	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	issues, err := t.listIssues(ctx, proj.ID)
	t.mu.Unlock()
	if err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}

	q := r.URL.Query()
	state := strings.ToLower(strings.TrimSpace(q.Get("state")))
	search := strings.ToLower(strings.TrimSpace(q.Get("search")))
	labelsRaw := strings.TrimSpace(q.Get("labels"))
	var requiredLabels []string
	if labelsRaw != "" {
		for _, l := range strings.Split(labelsRaw, ",") {
			l = strings.TrimSpace(l)
			if l != "" {
				requiredLabels = append(requiredLabels, l)
			}
		}
	}
	assigneeID, _ := strconv.Atoi(strings.TrimSpace(q.Get("assignee_id")))
	assigneeUser := strings.TrimSpace(q.Get("assignee_username"))
	authorID, _ := strconv.Atoi(strings.TrimSpace(q.Get("author_id")))
	authorUser := strings.TrimSpace(q.Get("author_username"))
	conf, hasConf := parseBoolQuery(r, "confidential")

	filtered := make([]Issue, 0, len(issues))
	for _, iss := range issues {
		if state != "" && state != "all" && !strings.EqualFold(iss.State, state) {
			continue
		}
		if search != "" &&
			!strings.Contains(strings.ToLower(iss.Title), search) &&
			!strings.Contains(strings.ToLower(iss.Description), search) {
			continue
		}
		if !hasAllLabels(iss.Labels, requiredLabels) {
			continue
		}
		if assigneeID > 0 && !hasUserID(iss.Assignees, assigneeID) {
			continue
		}
		if assigneeUser != "" && !hasUsername(iss.Assignees, assigneeUser) {
			continue
		}
		if authorID > 0 && iss.Author.ID != authorID {
			continue
		}
		if authorUser != "" && !strings.EqualFold(iss.Author.Username, authorUser) {
			continue
		}
		if hasConf && iss.Confidential != conf {
			continue
		}
		filtered = append(filtered, iss)
	}
	writePaginatedJSON(w, r, filtered)
}

func (t *Twin) handleCreateIssue(w http.ResponseWriter, r *http.Request, authCtx authContext, projectRef string) {
	var body struct {
		Title        string          `json:"title"`
		Description  string          `json:"description"`
		Labels       FlexibleStrings `json:"labels"`
		AssigneeID   int             `json:"assignee_id"`
		AssigneeIDs  []int           `json:"assignee_ids"`
		Confidential bool            `json:"confidential"`
		DueDate      string          `json:"due_date"`
		Weight       *int            `json:"weight"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGitLabError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	body.Title = strings.TrimSpace(body.Title)
	if body.Title == "" {
		writeGitLabError(w, http.StatusBadRequest, "title is required")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}

	id := t.allocIssueID(ctx)
	if proj.NextIssueIID < 1 {
		proj.NextIssueIID = 1
	}
	iid := proj.NextIssueIID
	proj.NextIssueIID++
	now := store.NowUTC()
	proj.LastActivityAt = now
	_ = t.repo.Put(ctx, kindProject, strconv.Itoa(proj.ID), proj)

	assigneeIDs := body.AssigneeIDs
	if len(assigneeIDs) == 0 && body.AssigneeID > 0 {
		assigneeIDs = []int{body.AssigneeID}
	}
	assignees := t.resolveUsersBasic(ctx, assigneeIDs)
	var firstAssignee *UserBasic
	if len(assignees) > 0 {
		cp := assignees[0]
		firstAssignee = &cp
	}
	labels := []string(body.Labels)
	if labels == nil {
		labels = []string{}
	}
	var dueDate *string
	if s := strings.TrimSpace(body.DueDate); s != "" {
		dueDate = &s
	}

	iss := Issue{
		ID:           id,
		IID:          iid,
		ProjectID:    proj.ID,
		Title:        body.Title,
		Description:  body.Description,
		State:        "opened",
		Labels:       labels,
		Author:       authCtx.User.Basic(),
		Assignees:    assignees,
		Assignee:     firstAssignee,
		Confidential: body.Confidential,
		DueDate:      dueDate,
		Weight:       body.Weight,
		WebURL:       fmt.Sprintf("%s/-/issues/%d", proj.WebURL, iid),
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := t.repo.Put(ctx, kindIssue, strconv.Itoa(iss.ID), iss); err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	hooks, _ := t.listHooks(ctx, proj.ID)
	t.mu.Unlock()

	t.dispatchIssueWebhook(hooks, proj, authCtx.User.Basic(), iss, "open")
	saasutil.WriteJSON(w, http.StatusCreated, iss)
}

func (t *Twin) handleGetIssue(w http.ResponseWriter, r *http.Request, projectRef string, iid int) {
	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	iss, err := t.findIssueByIID(ctx, proj.ID, iid)
	t.mu.Unlock()
	if err != nil {
		writeGitLabError(w, http.StatusNotFound, "404 Issue Not Found")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, iss)
}

func (t *Twin) handleUpdateIssue(w http.ResponseWriter, r *http.Request, authCtx authContext, projectRef string, iid int) {
	var body struct {
		Title        *string          `json:"title"`
		Description  *string          `json:"description"`
		Labels       *FlexibleStrings `json:"labels"`
		AddLabels    *FlexibleStrings `json:"add_labels"`
		RemoveLabels *FlexibleStrings `json:"remove_labels"`
		AssigneeID   *int             `json:"assignee_id"`
		AssigneeIDs  *[]int           `json:"assignee_ids"`
		Confidential *bool            `json:"confidential"`
		DueDate      *string          `json:"due_date"`
		Weight       *int             `json:"weight"`
		StateEvent   *string          `json:"state_event"`
		State        *string          `json:"state"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGitLabError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	iss, err := t.findIssueByIID(ctx, proj.ID, iid)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Issue Not Found")
		return
	}

	now := store.NowUTC()
	action := "update"
	if body.Title != nil {
		iss.Title = strings.TrimSpace(*body.Title)
	}
	if body.Description != nil {
		iss.Description = *body.Description
	}
	if body.Labels != nil {
		iss.Labels = []string(*body.Labels)
		if iss.Labels == nil {
			iss.Labels = []string{}
		}
	}
	if body.AddLabels != nil {
		iss.Labels = addLabels(iss.Labels, []string(*body.AddLabels))
	}
	if body.RemoveLabels != nil {
		iss.Labels = removeLabels(iss.Labels, []string(*body.RemoveLabels))
	}
	if body.AssigneeIDs != nil {
		iss.Assignees = t.resolveUsersBasic(ctx, *body.AssigneeIDs)
		if len(iss.Assignees) > 0 {
			cp := iss.Assignees[0]
			iss.Assignee = &cp
		} else {
			iss.Assignee = nil
		}
	} else if body.AssigneeID != nil {
		if *body.AssigneeID <= 0 {
			iss.Assignees = []UserBasic{}
			iss.Assignee = nil
		} else {
			iss.Assignees = t.resolveUsersBasic(ctx, []int{*body.AssigneeID})
			if len(iss.Assignees) > 0 {
				cp := iss.Assignees[0]
				iss.Assignee = &cp
			}
		}
	}
	if body.Confidential != nil {
		iss.Confidential = *body.Confidential
	}
	if body.DueDate != nil {
		s := strings.TrimSpace(*body.DueDate)
		if s == "" {
			iss.DueDate = nil
		} else {
			iss.DueDate = &s
		}
	}
	if body.Weight != nil {
		iss.Weight = body.Weight
	}
	if body.StateEvent != nil {
		switch strings.ToLower(strings.TrimSpace(*body.StateEvent)) {
		case "close":
			iss.State = "closed"
			ts := now
			iss.ClosedAt = &ts
			action = "close"
		case "reopen":
			iss.State = "opened"
			iss.ClosedAt = nil
			action = "reopen"
		}
	} else if body.State != nil {
		switch strings.ToLower(strings.TrimSpace(*body.State)) {
		case "closed":
			iss.State = "closed"
			ts := now
			iss.ClosedAt = &ts
			action = "close"
		case "opened":
			iss.State = "opened"
			iss.ClosedAt = nil
			action = "reopen"
		}
	}
	iss.UpdatedAt = now
	if err := t.repo.Put(ctx, kindIssue, strconv.Itoa(iss.ID), iss); err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	hooks, _ := t.listHooks(ctx, proj.ID)
	t.mu.Unlock()

	t.dispatchIssueWebhook(hooks, proj, authCtx.User.Basic(), iss, action)
	saasutil.WriteJSON(w, http.StatusOK, iss)
}

func (t *Twin) handleDeleteIssue(w http.ResponseWriter, r *http.Request, projectRef string, iid int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	iss, err := t.findIssueByIID(ctx, proj.ID, iid)
	if err != nil {
		writeGitLabError(w, http.StatusNotFound, "404 Issue Not Found")
		return
	}
	_, _ = t.repo.Delete(ctx, kindIssue, strconv.Itoa(iss.ID))
	if notes, err := t.listNotes(ctx, proj.ID, "Issue", iid); err == nil {
		for _, n := range notes {
			_, _ = t.repo.Delete(ctx, kindNote, strconv.Itoa(n.ID))
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleListIssueNotes(w http.ResponseWriter, r *http.Request, projectRef string, iid int) {
	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	if _, err := t.findIssueByIID(ctx, proj.ID, iid); err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Issue Not Found")
		return
	}
	notes, err := t.listNotes(ctx, proj.ID, "Issue", iid)
	t.mu.Unlock()
	if err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writePaginatedJSON(w, r, notes)
}

func (t *Twin) handleCreateIssueNote(w http.ResponseWriter, r *http.Request, authCtx authContext, projectRef string, iid int) {
	var body struct {
		Body         string `json:"body"`
		Confidential bool   `json:"confidential"`
		Internal     bool   `json:"internal"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGitLabError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	body.Body = strings.TrimSpace(body.Body)
	if body.Body == "" {
		writeGitLabError(w, http.StatusBadRequest, "body is required")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	iss, err := t.findIssueByIID(ctx, proj.ID, iid)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Issue Not Found")
		return
	}

	now := store.NowUTC()
	note := Note{
		ID:           t.allocNoteID(ctx),
		Body:         body.Body,
		Author:       authCtx.User.Basic(),
		CreatedAt:    now,
		UpdatedAt:    now,
		NoteableID:   iss.ID,
		NoteableIID:  iss.IID,
		NoteableType: "Issue",
		ProjectID:    proj.ID,
		Confidential: body.Confidential,
		Internal:     body.Internal,
	}
	if err := t.repo.Put(ctx, kindNote, strconv.Itoa(note.ID), note); err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	hooks, _ := t.listHooks(ctx, proj.ID)
	t.mu.Unlock()

	t.dispatchNoteWebhook(hooks, proj, authCtx.User.Basic(), note, iss, nil)
	saasutil.WriteJSON(w, http.StatusCreated, note)
}

// --- Merge Requests & MR Notes ---

func (t *Twin) listMRs(ctx context.Context, projectID int) ([]MergeRequest, error) {
	recs, err := t.repo.List(ctx, kindMR)
	if err != nil {
		return nil, err
	}
	out := make([]MergeRequest, 0)
	for _, rec := range recs {
		var mr MergeRequest
		if err := json.Unmarshal(rec.Payload, &mr); err == nil && mr.ProjectID == projectID {
			out = append(out, mr)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IID < out[j].IID })
	return out, nil
}

func (t *Twin) findMRByIID(ctx context.Context, projectID, iid int) (MergeRequest, error) {
	mrs, err := t.listMRs(ctx, projectID)
	if err != nil {
		return MergeRequest{}, err
	}
	for _, mr := range mrs {
		if mr.IID == iid {
			return mr, nil
		}
	}
	return MergeRequest{}, store.ErrNotFound
}

func (t *Twin) routeMergeRequests(w http.ResponseWriter, r *http.Request, authCtx authContext, projectRef string, segs []string) {
	switch len(segs) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListMRs(w, r, projectRef)
		case http.MethodPost:
			t.handleCreateMR(w, r, authCtx, projectRef)
		default:
			writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
		}
	case 1:
		iid, err := strconv.Atoi(segs[0])
		if err != nil {
			writeGitLabError(w, http.StatusBadRequest, "merge_request_iid is invalid")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleGetMR(w, r, projectRef, iid)
		case http.MethodPut:
			t.handleUpdateMR(w, r, authCtx, projectRef, iid)
		case http.MethodDelete:
			t.handleDeleteMR(w, r, projectRef, iid)
		default:
			writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
		}
	case 2:
		iid, err := strconv.Atoi(segs[0])
		if err != nil {
			writeGitLabError(w, http.StatusBadRequest, "merge_request_iid is invalid")
			return
		}
		switch segs[1] {
		case "approve":
			if r.Method != http.MethodPost {
				writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
				return
			}
			t.handleApproveMR(w, r, authCtx, projectRef, iid)
		case "merge":
			if r.Method != http.MethodPut {
				writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
				return
			}
			t.handleMergeMR(w, r, authCtx, projectRef, iid)
		case "notes":
			switch r.Method {
			case http.MethodGet:
				t.handleListMRNotes(w, r, projectRef, iid)
			case http.MethodPost:
				t.handleCreateMRNote(w, r, authCtx, projectRef, iid)
			default:
				writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
			}
		default:
			writeGitLabError(w, http.StatusNotFound, "404 Not Found")
		}
	default:
		writeGitLabError(w, http.StatusNotFound, "404 Not Found")
	}
}

func (t *Twin) handleListMRs(w http.ResponseWriter, r *http.Request, projectRef string) {
	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	mrs, err := t.listMRs(ctx, proj.ID)
	t.mu.Unlock()
	if err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}

	q := r.URL.Query()
	state := strings.ToLower(strings.TrimSpace(q.Get("state")))
	sourceBranch := strings.TrimSpace(q.Get("source_branch"))
	targetBranch := strings.TrimSpace(q.Get("target_branch"))
	search := strings.ToLower(strings.TrimSpace(q.Get("search")))
	labelsRaw := strings.TrimSpace(q.Get("labels"))
	var requiredLabels []string
	if labelsRaw != "" {
		for _, l := range strings.Split(labelsRaw, ",") {
			l = strings.TrimSpace(l)
			if l != "" {
				requiredLabels = append(requiredLabels, l)
			}
		}
	}
	authorID, _ := strconv.Atoi(strings.TrimSpace(q.Get("author_id")))
	authorUser := strings.TrimSpace(q.Get("author_username"))
	assigneeID, _ := strconv.Atoi(strings.TrimSpace(q.Get("assignee_id")))
	assigneeUser := strings.TrimSpace(q.Get("assignee_username"))

	filtered := make([]MergeRequest, 0, len(mrs))
	for _, mr := range mrs {
		if state != "" && state != "all" && !strings.EqualFold(mr.State, state) {
			continue
		}
		if sourceBranch != "" && mr.SourceBranch != sourceBranch {
			continue
		}
		if targetBranch != "" && mr.TargetBranch != targetBranch {
			continue
		}
		if search != "" &&
			!strings.Contains(strings.ToLower(mr.Title), search) &&
			!strings.Contains(strings.ToLower(mr.Description), search) {
			continue
		}
		if !hasAllLabels(mr.Labels, requiredLabels) {
			continue
		}
		if authorID > 0 && mr.Author.ID != authorID {
			continue
		}
		if authorUser != "" && !strings.EqualFold(mr.Author.Username, authorUser) {
			continue
		}
		if assigneeID > 0 && !hasUserID(mr.Assignees, assigneeID) {
			continue
		}
		if assigneeUser != "" && !hasUsername(mr.Assignees, assigneeUser) {
			continue
		}
		filtered = append(filtered, mr)
	}
	writePaginatedJSON(w, r, filtered)
}

func (t *Twin) handleCreateMR(w http.ResponseWriter, r *http.Request, authCtx authContext, projectRef string) {
	var body struct {
		SourceBranch       string          `json:"source_branch"`
		TargetBranch       string          `json:"target_branch"`
		Title              string          `json:"title"`
		Description        string          `json:"description"`
		Labels             FlexibleStrings `json:"labels"`
		AssigneeID         int             `json:"assignee_id"`
		AssigneeIDs        []int           `json:"assignee_ids"`
		ReviewerIDs        []int           `json:"reviewer_ids"`
		Squash             bool            `json:"squash"`
		RemoveSourceBranch bool            `json:"remove_source_branch"`
		Draft              bool            `json:"draft"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGitLabError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	body.SourceBranch = strings.TrimSpace(body.SourceBranch)
	body.TargetBranch = strings.TrimSpace(body.TargetBranch)
	body.Title = strings.TrimSpace(body.Title)
	if body.SourceBranch == "" || body.TargetBranch == "" || body.Title == "" {
		writeGitLabError(w, http.StatusBadRequest, "source_branch, target_branch, and title are required")
		return
	}
	if body.SourceBranch == body.TargetBranch {
		writeGitLabError(w, http.StatusUnprocessableEntity, "source_branch and target_branch must differ")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}

	id := t.allocMRID(ctx)
	if proj.NextMRIID < 1 {
		proj.NextMRIID = 1
	}
	iid := proj.NextMRIID
	proj.NextMRIID++
	now := store.NowUTC()
	proj.LastActivityAt = now
	_ = t.repo.Put(ctx, kindProject, strconv.Itoa(proj.ID), proj)

	assigneeIDs := body.AssigneeIDs
	if len(assigneeIDs) == 0 && body.AssigneeID > 0 {
		assigneeIDs = []int{body.AssigneeID}
	}
	assignees := t.resolveUsersBasic(ctx, assigneeIDs)
	var firstAssignee *UserBasic
	if len(assignees) > 0 {
		cp := assignees[0]
		firstAssignee = &cp
	}
	reviewers := t.resolveUsersBasic(ctx, body.ReviewerIDs)
	labels := []string(body.Labels)
	if labels == nil {
		labels = []string{}
	}
	draft := body.Draft || isDraftTitle(body.Title)
	detailedStatus := "mergeable"
	if draft {
		detailedStatus = "draft_status"
	}

	mr := MergeRequest{
		ID:                       id,
		IID:                      iid,
		ProjectID:                proj.ID,
		Title:                    body.Title,
		Description:              body.Description,
		State:                    "opened",
		SourceBranch:             body.SourceBranch,
		TargetBranch:             body.TargetBranch,
		Author:                   authCtx.User.Basic(),
		Assignee:                 firstAssignee,
		Assignees:                assignees,
		Reviewers:                reviewers,
		Labels:                   labels,
		Draft:                    draft,
		WorkInProgress:           draft,
		MergeStatus:              "can_be_merged",
		DetailedMergeStatus:      detailedStatus,
		SHA:                      saasutil.RandomID("", 20),
		Squash:                   body.Squash,
		ShouldRemoveSourceBranch: body.RemoveSourceBranch,
		Approved:                 false,
		ApprovedBy:               []MRApproval{},
		WebURL:                   fmt.Sprintf("%s/-/merge_requests/%d", proj.WebURL, iid),
		CreatedAt:                now,
		UpdatedAt:                now,
	}
	if err := t.repo.Put(ctx, kindMR, strconv.Itoa(mr.ID), mr); err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	hooks, _ := t.listHooks(ctx, proj.ID)
	t.mu.Unlock()

	t.dispatchMRWebhook(hooks, proj, authCtx.User.Basic(), mr, "open")
	saasutil.WriteJSON(w, http.StatusCreated, mr)
}

func (t *Twin) handleGetMR(w http.ResponseWriter, r *http.Request, projectRef string, iid int) {
	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	mr, err := t.findMRByIID(ctx, proj.ID, iid)
	t.mu.Unlock()
	if err != nil {
		writeGitLabError(w, http.StatusNotFound, "404 Merge Request Not Found")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, mr)
}

func (t *Twin) handleUpdateMR(w http.ResponseWriter, r *http.Request, authCtx authContext, projectRef string, iid int) {
	var body struct {
		Title              *string          `json:"title"`
		Description        *string          `json:"description"`
		TargetBranch       *string          `json:"target_branch"`
		Labels             *FlexibleStrings `json:"labels"`
		AddLabels          *FlexibleStrings `json:"add_labels"`
		RemoveLabels       *FlexibleStrings `json:"remove_labels"`
		AssigneeID         *int             `json:"assignee_id"`
		AssigneeIDs        *[]int           `json:"assignee_ids"`
		ReviewerIDs        *[]int           `json:"reviewer_ids"`
		Squash             *bool            `json:"squash"`
		RemoveSourceBranch *bool            `json:"remove_source_branch"`
		StateEvent         *string          `json:"state_event"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGitLabError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	mr, err := t.findMRByIID(ctx, proj.ID, iid)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Merge Request Not Found")
		return
	}

	now := store.NowUTC()
	action := "update"
	if body.Title != nil {
		mr.Title = strings.TrimSpace(*body.Title)
		mr.Draft = isDraftTitle(mr.Title)
		mr.WorkInProgress = mr.Draft
		if mr.State == "opened" {
			if mr.Draft {
				mr.DetailedMergeStatus = "draft_status"
			} else {
				mr.DetailedMergeStatus = "mergeable"
			}
		}
	}
	if body.Description != nil {
		mr.Description = *body.Description
	}
	if body.TargetBranch != nil && strings.TrimSpace(*body.TargetBranch) != "" {
		mr.TargetBranch = strings.TrimSpace(*body.TargetBranch)
	}
	if body.Labels != nil {
		mr.Labels = []string(*body.Labels)
		if mr.Labels == nil {
			mr.Labels = []string{}
		}
	}
	if body.AddLabels != nil {
		mr.Labels = addLabels(mr.Labels, []string(*body.AddLabels))
	}
	if body.RemoveLabels != nil {
		mr.Labels = removeLabels(mr.Labels, []string(*body.RemoveLabels))
	}
	if body.AssigneeIDs != nil {
		mr.Assignees = t.resolveUsersBasic(ctx, *body.AssigneeIDs)
		if len(mr.Assignees) > 0 {
			cp := mr.Assignees[0]
			mr.Assignee = &cp
		} else {
			mr.Assignee = nil
		}
	} else if body.AssigneeID != nil {
		if *body.AssigneeID <= 0 {
			mr.Assignees = []UserBasic{}
			mr.Assignee = nil
		} else {
			mr.Assignees = t.resolveUsersBasic(ctx, []int{*body.AssigneeID})
			if len(mr.Assignees) > 0 {
				cp := mr.Assignees[0]
				mr.Assignee = &cp
			}
		}
	}
	if body.ReviewerIDs != nil {
		mr.Reviewers = t.resolveUsersBasic(ctx, *body.ReviewerIDs)
	}
	if body.Squash != nil {
		mr.Squash = *body.Squash
	}
	if body.RemoveSourceBranch != nil {
		mr.ShouldRemoveSourceBranch = *body.RemoveSourceBranch
	}
	if body.StateEvent != nil {
		switch strings.ToLower(strings.TrimSpace(*body.StateEvent)) {
		case "close":
			if mr.State != "merged" {
				mr.State = "closed"
				ts := now
				u := authCtx.User.Basic()
				mr.ClosedAt = &ts
				mr.ClosedBy = &u
				mr.DetailedMergeStatus = "not_open"
				action = "close"
			}
		case "reopen":
			if mr.State == "closed" {
				mr.State = "opened"
				mr.ClosedAt = nil
				mr.ClosedBy = nil
				mr.DetailedMergeStatus = "mergeable"
				action = "reopen"
			}
		}
	}
	mr.UpdatedAt = now
	if err := t.repo.Put(ctx, kindMR, strconv.Itoa(mr.ID), mr); err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	hooks, _ := t.listHooks(ctx, proj.ID)
	t.mu.Unlock()

	t.dispatchMRWebhook(hooks, proj, authCtx.User.Basic(), mr, action)
	saasutil.WriteJSON(w, http.StatusOK, mr)
}

func (t *Twin) handleDeleteMR(w http.ResponseWriter, r *http.Request, projectRef string, iid int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	mr, err := t.findMRByIID(ctx, proj.ID, iid)
	if err != nil {
		writeGitLabError(w, http.StatusNotFound, "404 Merge Request Not Found")
		return
	}
	_, _ = t.repo.Delete(ctx, kindMR, strconv.Itoa(mr.ID))
	if notes, err := t.listNotes(ctx, proj.ID, "MergeRequest", iid); err == nil {
		for _, n := range notes {
			_, _ = t.repo.Delete(ctx, kindNote, strconv.Itoa(n.ID))
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleApproveMR(w http.ResponseWriter, r *http.Request, authCtx authContext, projectRef string, iid int) {
	var body struct {
		SHA string `json:"sha"`
	}
	_ = saasutil.DecodeJSON(r, &body)

	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	mr, err := t.findMRByIID(ctx, proj.ID, iid)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Merge Request Not Found")
		return
	}
	if body.SHA != "" && body.SHA != mr.SHA {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusConflict, "SHA does not match HEAD of source branch")
		return
	}

	already := false
	for _, a := range mr.ApprovedBy {
		if a.User.ID == authCtx.User.ID {
			already = true
			break
		}
	}
	if !already {
		mr.ApprovedBy = append(mr.ApprovedBy, MRApproval{User: authCtx.User.Basic()})
	}
	mr.Approved = len(mr.ApprovedBy) > 0
	mr.UpdatedAt = store.NowUTC()

	if err := t.repo.Put(ctx, kindMR, strconv.Itoa(mr.ID), mr); err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	hooks, _ := t.listHooks(ctx, proj.ID)
	t.mu.Unlock()

	t.dispatchMRWebhook(hooks, proj, authCtx.User.Basic(), mr, "approved")
	saasutil.WriteJSON(w, http.StatusCreated, map[string]any{
		"id":                 mr.ID,
		"iid":                mr.IID,
		"project_id":         mr.ProjectID,
		"title":              mr.Title,
		"description":        mr.Description,
		"state":              mr.State,
		"approved":           mr.Approved,
		"approvals_required": 1,
		"approvals_left":     0,
		"approved_by":        mr.ApprovedBy,
		"created_at":         mr.CreatedAt,
		"updated_at":         mr.UpdatedAt,
	})
}

func (t *Twin) handleMergeMR(w http.ResponseWriter, r *http.Request, authCtx authContext, projectRef string, iid int) {
	var body struct {
		MergeCommitMessage       string `json:"merge_commit_message"`
		Squash                   *bool  `json:"squash"`
		ShouldRemoveSourceBranch *bool  `json:"should_remove_source_branch"`
		SHA                      string `json:"sha"`
	}
	_ = saasutil.DecodeJSON(r, &body)

	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	mr, err := t.findMRByIID(ctx, proj.ID, iid)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Merge Request Not Found")
		return
	}
	if mr.State != "opened" {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusUnprocessableEntity, "Merge request cannot be merged in current state")
		return
	}
	if mr.Draft {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusUnprocessableEntity, "Draft merge request cannot be merged")
		return
	}
	if body.SHA != "" && body.SHA != mr.SHA {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusConflict, "SHA does not match HEAD of source branch")
		return
	}

	now := store.NowUTC()
	merger := authCtx.User.Basic()
	commitSHA := saasutil.RandomID("", 20)
	mr.State = "merged"
	mr.MergedBy = &merger
	mr.MergedAt = &now
	mr.MergeCommitSHA = &commitSHA
	mr.DetailedMergeStatus = "not_open"
	if body.Squash != nil {
		mr.Squash = *body.Squash
	}
	if body.ShouldRemoveSourceBranch != nil {
		mr.ShouldRemoveSourceBranch = *body.ShouldRemoveSourceBranch
	}
	mr.UpdatedAt = now

	if err := t.repo.Put(ctx, kindMR, strconv.Itoa(mr.ID), mr); err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	hooks, _ := t.listHooks(ctx, proj.ID)
	t.mu.Unlock()

	t.dispatchMRWebhook(hooks, proj, merger, mr, "merge")
	saasutil.WriteJSON(w, http.StatusOK, mr)
}

func (t *Twin) handleListMRNotes(w http.ResponseWriter, r *http.Request, projectRef string, iid int) {
	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	if _, err := t.findMRByIID(ctx, proj.ID, iid); err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Merge Request Not Found")
		return
	}
	notes, err := t.listNotes(ctx, proj.ID, "MergeRequest", iid)
	t.mu.Unlock()
	if err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writePaginatedJSON(w, r, notes)
}

func (t *Twin) handleCreateMRNote(w http.ResponseWriter, r *http.Request, authCtx authContext, projectRef string, iid int) {
	var body struct {
		Body     string `json:"body"`
		Internal bool   `json:"internal"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGitLabError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	body.Body = strings.TrimSpace(body.Body)
	if body.Body == "" {
		writeGitLabError(w, http.StatusBadRequest, "body is required")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	mr, err := t.findMRByIID(ctx, proj.ID, iid)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Merge Request Not Found")
		return
	}

	now := store.NowUTC()
	note := Note{
		ID:           t.allocNoteID(ctx),
		Body:         body.Body,
		Author:       authCtx.User.Basic(),
		CreatedAt:    now,
		UpdatedAt:    now,
		NoteableID:   mr.ID,
		NoteableIID:  mr.IID,
		NoteableType: "MergeRequest",
		ProjectID:    proj.ID,
		Internal:     body.Internal,
	}
	if err := t.repo.Put(ctx, kindNote, strconv.Itoa(note.ID), note); err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	hooks, _ := t.listHooks(ctx, proj.ID)
	t.mu.Unlock()

	t.dispatchNoteWebhook(hooks, proj, authCtx.User.Basic(), note, nil, &mr)
	saasutil.WriteJSON(w, http.StatusCreated, note)
}

// --- Label & user slice helpers ---

func hasAllLabels(have, want []string) bool {
	if len(want) == 0 {
		return true
	}
	for _, w := range want {
		found := false
		for _, h := range have {
			if strings.EqualFold(h, w) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func addLabels(existing, toAdd []string) []string {
	out := append([]string(nil), existing...)
	for _, l := range toAdd {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		dup := false
		for _, e := range out {
			if strings.EqualFold(e, l) {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, l)
		}
	}
	return out
}

func removeLabels(existing, toRemove []string) []string {
	out := make([]string, 0, len(existing))
	for _, e := range existing {
		drop := false
		for _, r := range toRemove {
			if strings.EqualFold(e, strings.TrimSpace(r)) {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, e)
		}
	}
	return out
}

func hasUserID(users []UserBasic, id int) bool {
	for _, u := range users {
		if u.ID == id {
			return true
		}
	}
	return false
}

func hasUsername(users []UserBasic, username string) bool {
	for _, u := range users {
		if strings.EqualFold(u.Username, username) {
			return true
		}
	}
	return false
}

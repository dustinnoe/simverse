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

// --- Pipelines & Jobs ---

func makeJob(id int, proj Project, pl Pipeline, name, stage, status, ref string, allowFailure bool, user *UserBasic, now string) Job {
	var started *string
	var finished *string
	var dur *float64
	if status != "created" && status != "pending" {
		s := now
		started = &s
	}
	if isTerminalPipelineStatus(status) {
		f := now
		finished = &f
		d := 12.4
		dur = &d
	}
	return Job{
		ID:           id,
		PipelineID:   pl.ID,
		ProjectID:    proj.ID,
		Name:         name,
		Stage:        stage,
		Status:       status,
		Ref:          ref,
		AllowFailure: allowFailure,
		User:         user,
		Pipeline: JobPipelineRef{
			ID:        pl.ID,
			IID:       pl.IID,
			ProjectID: pl.ProjectID,
			SHA:       pl.SHA,
			Ref:       pl.Ref,
			Status:    pl.Status,
			Source:    pl.Source,
			WebURL:    pl.WebURL,
		},
		WebURL:     fmt.Sprintf("%s/-/jobs/%d", proj.WebURL, id),
		CreatedAt:  now,
		StartedAt:  started,
		FinishedAt: finished,
		Duration:   dur,
	}
}

func (t *Twin) getPipeline(ctx context.Context, id int) (Pipeline, error) {
	var pl Pipeline
	if err := t.repo.Get(ctx, kindPipeline, strconv.Itoa(id), &pl); err != nil {
		return Pipeline{}, err
	}
	return pl, nil
}

func (t *Twin) listPipelines(ctx context.Context, projectID int) ([]Pipeline, error) {
	recs, err := t.repo.List(ctx, kindPipeline)
	if err != nil {
		return nil, err
	}
	out := make([]Pipeline, 0)
	for _, rec := range recs {
		var pl Pipeline
		if err := json.Unmarshal(rec.Payload, &pl); err == nil && pl.ProjectID == projectID {
			out = append(out, pl)
		}
	}
	// GitLab returns pipelines newest first (ID DESC).
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}

func (t *Twin) listPipelineJobs(ctx context.Context, projectID, pipelineID int) ([]Job, error) {
	recs, err := t.repo.List(ctx, kindJob)
	if err != nil {
		return nil, err
	}
	out := make([]Job, 0)
	for _, rec := range recs {
		var j Job
		if err := json.Unmarshal(rec.Payload, &j); err == nil && j.ProjectID == projectID && j.PipelineID == pipelineID {
			out = append(out, j)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) routePipelines(w http.ResponseWriter, r *http.Request, authCtx authContext, projectRef string, segs []string) {
	switch len(segs) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListPipelines(w, r, projectRef)
		case http.MethodPost:
			t.handleCreatePipeline(w, r, authCtx, projectRef)
		default:
			writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
		}
	case 1:
		if segs[0] == "latest" && r.Method == http.MethodGet {
			t.handleGetLatestPipeline(w, r, projectRef)
			return
		}
		plID, err := strconv.Atoi(segs[0])
		if err != nil {
			writeGitLabError(w, http.StatusBadRequest, "pipeline_id is invalid")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleGetPipeline(w, r, projectRef, plID)
		case http.MethodDelete:
			t.handleDeletePipeline(w, r, projectRef, plID)
		default:
			writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
		}
	case 2:
		plID, err := strconv.Atoi(segs[0])
		if err != nil {
			writeGitLabError(w, http.StatusBadRequest, "pipeline_id is invalid")
			return
		}
		switch segs[1] {
		case "cancel":
			if r.Method != http.MethodPost {
				writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
				return
			}
			t.handleCancelPipeline(w, r, authCtx, projectRef, plID)
		case "retry":
			if r.Method != http.MethodPost {
				writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
				return
			}
			t.handleRetryPipeline(w, r, authCtx, projectRef, plID)
		case "jobs":
			if r.Method != http.MethodGet {
				writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
				return
			}
			t.handleListPipelineJobs(w, r, projectRef, plID)
		default:
			writeGitLabError(w, http.StatusNotFound, "404 Not Found")
		}
	default:
		writeGitLabError(w, http.StatusNotFound, "404 Not Found")
	}
}

func (t *Twin) handleListPipelines(w http.ResponseWriter, r *http.Request, projectRef string) {
	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	pls, err := t.listPipelines(ctx, proj.ID)
	t.mu.Unlock()
	if err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}

	q := r.URL.Query()
	status := strings.ToLower(strings.TrimSpace(q.Get("status")))
	ref := strings.TrimSpace(q.Get("ref"))
	sha := strings.TrimSpace(q.Get("sha"))
	source := strings.ToLower(strings.TrimSpace(q.Get("source")))

	filtered := make([]Pipeline, 0, len(pls))
	for _, pl := range pls {
		if status != "" && !strings.EqualFold(pl.Status, status) {
			continue
		}
		if ref != "" && pl.Ref != ref {
			continue
		}
		if sha != "" && !strings.EqualFold(pl.SHA, sha) {
			continue
		}
		if source != "" && !strings.EqualFold(pl.Source, source) {
			continue
		}
		filtered = append(filtered, pl)
	}
	writePaginatedJSON(w, r, filtered)
}

func (t *Twin) handleGetLatestPipeline(w http.ResponseWriter, r *http.Request, projectRef string) {
	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	pls, err := t.listPipelines(ctx, proj.ID)
	t.mu.Unlock()
	if err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ref := strings.TrimSpace(r.URL.Query().Get("ref"))
	for _, pl := range pls {
		if ref == "" || pl.Ref == ref {
			saasutil.WriteJSON(w, http.StatusOK, pl)
			return
		}
	}
	writeGitLabError(w, http.StatusNotFound, "404 Pipeline Not Found")
}

func (t *Twin) handleCreatePipeline(w http.ResponseWriter, r *http.Request, authCtx authContext, projectRef string) {
	var body struct {
		Ref       string             `json:"ref"`
		SHA       string             `json:"sha"`
		Status    string             `json:"status"`
		Variables []PipelineVariable `json:"variables"`
	}
	_ = saasutil.DecodeJSON(r, &body)

	ref := strings.TrimSpace(body.Ref)
	if ref == "" {
		ref = strings.TrimSpace(r.URL.Query().Get("ref"))
	}
	if ref == "" {
		writeGitLabError(w, http.StatusBadRequest, "ref is required")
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

	id := t.allocPipelineID(ctx)
	if proj.NextPipelineIID < 1 {
		proj.NextPipelineIID = 1
	}
	iid := proj.NextPipelineIID
	proj.NextPipelineIID++
	now := store.NowUTC()
	proj.LastActivityAt = now
	_ = t.repo.Put(ctx, kindProject, strconv.Itoa(proj.ID), proj)

	sha := strings.TrimSpace(body.SHA)
	if sha == "" {
		sha = saasutil.RandomID("", 20)
	}
	status := strings.TrimSpace(body.Status)
	if status == "" {
		status = "running"
	}
	user := authCtx.User.Basic()
	started := now
	var finished *string
	if isTerminalPipelineStatus(status) {
		f := now
		finished = &f
	}

	pl := Pipeline{
		ID:         id,
		IID:        iid,
		ProjectID:  proj.ID,
		SHA:        sha,
		Ref:        ref,
		Status:     status,
		Source:     "api",
		Variables:  body.Variables,
		User:       &user,
		WebURL:     fmt.Sprintf("%s/-/pipelines/%d", proj.WebURL, id),
		CreatedAt:  now,
		UpdatedAt:  now,
		StartedAt:  &started,
		FinishedAt: finished,
	}
	if err := t.repo.Put(ctx, kindPipeline, strconv.Itoa(pl.ID), pl); err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Provision realistic CI/CD jobs for the pipeline so /pipelines/{id}/jobs is immediately populated.
	defaultJobs := []struct {
		name   string
		stage  string
		status string
	}{
		{"build", "build", "success"},
		{"test", "test", status},
		{"deploy", "deploy", "created"},
	}
	if isTerminalPipelineStatus(status) {
		defaultJobs[0].status = status
		defaultJobs[1].status = status
		defaultJobs[2].status = status
	}
	for _, dj := range defaultJobs {
		jid := t.allocJobID(ctx)
		job := makeJob(jid, proj, pl, dj.name, dj.stage, dj.status, pl.Ref, false, &user, now)
		_ = t.repo.Put(ctx, kindJob, strconv.Itoa(job.ID), job)
	}

	hooks, _ := t.listHooks(ctx, proj.ID)
	t.mu.Unlock()

	t.dispatchPipelineWebhook(hooks, proj, user, pl)
	saasutil.WriteJSON(w, http.StatusCreated, pl)
}

func (t *Twin) handleGetPipeline(w http.ResponseWriter, r *http.Request, projectRef string, plID int) {
	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	pl, err := t.getPipeline(ctx, plID)
	t.mu.Unlock()
	if err != nil || pl.ProjectID != proj.ID {
		writeGitLabError(w, http.StatusNotFound, "404 Pipeline Not Found")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, pl)
}

func (t *Twin) handleDeletePipeline(w http.ResponseWriter, r *http.Request, projectRef string, plID int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	pl, err := t.getPipeline(ctx, plID)
	if err != nil || pl.ProjectID != proj.ID {
		writeGitLabError(w, http.StatusNotFound, "404 Pipeline Not Found")
		return
	}
	_, _ = t.repo.Delete(ctx, kindPipeline, strconv.Itoa(pl.ID))
	if jobs, err := t.listPipelineJobs(ctx, proj.ID, pl.ID); err == nil {
		for _, j := range jobs {
			_, _ = t.repo.Delete(ctx, kindJob, strconv.Itoa(j.ID))
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleCancelPipeline(w http.ResponseWriter, r *http.Request, authCtx authContext, projectRef string, plID int) {
	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	pl, err := t.getPipeline(ctx, plID)
	if err != nil || pl.ProjectID != proj.ID {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Pipeline Not Found")
		return
	}

	now := store.NowUTC()
	pl.Status = "canceled"
	pl.UpdatedAt = now
	pl.FinishedAt = &now
	if err := t.repo.Put(ctx, kindPipeline, strconv.Itoa(pl.ID), pl); err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if jobs, err := t.listPipelineJobs(ctx, proj.ID, pl.ID); err == nil {
		for _, j := range jobs {
			j.Pipeline.Status = pl.Status
			if !isTerminalPipelineStatus(j.Status) {
				j.Status = "canceled"
				f := now
				j.FinishedAt = &f
			}
			_ = t.repo.Put(ctx, kindJob, strconv.Itoa(j.ID), j)
		}
	}

	hooks, _ := t.listHooks(ctx, proj.ID)
	t.mu.Unlock()

	t.dispatchPipelineWebhook(hooks, proj, authCtx.User.Basic(), pl)
	saasutil.WriteJSON(w, http.StatusOK, pl)
}

func (t *Twin) handleRetryPipeline(w http.ResponseWriter, r *http.Request, authCtx authContext, projectRef string, plID int) {
	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	pl, err := t.getPipeline(ctx, plID)
	if err != nil || pl.ProjectID != proj.ID {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Pipeline Not Found")
		return
	}

	now := store.NowUTC()
	pl.Status = "running"
	pl.UpdatedAt = now
	pl.FinishedAt = nil
	if err := t.repo.Put(ctx, kindPipeline, strconv.Itoa(pl.ID), pl); err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if jobs, err := t.listPipelineJobs(ctx, proj.ID, pl.ID); err == nil {
		for _, j := range jobs {
			j.Pipeline.Status = pl.Status
			if j.Status == "failed" || j.Status == "canceled" {
				j.Status = "running"
				s := now
				j.StartedAt = &s
				j.FinishedAt = nil
			}
			_ = t.repo.Put(ctx, kindJob, strconv.Itoa(j.ID), j)
		}
	}

	hooks, _ := t.listHooks(ctx, proj.ID)
	t.mu.Unlock()

	t.dispatchPipelineWebhook(hooks, proj, authCtx.User.Basic(), pl)
	saasutil.WriteJSON(w, http.StatusCreated, pl)
}

func (t *Twin) handleListPipelineJobs(w http.ResponseWriter, r *http.Request, projectRef string, plID int) {
	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	pl, err := t.getPipeline(ctx, plID)
	if err != nil || pl.ProjectID != proj.ID {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Pipeline Not Found")
		return
	}
	jobs, err := t.listPipelineJobs(ctx, proj.ID, pl.ID)
	t.mu.Unlock()
	if err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}

	q := r.URL.Query()
	scopes := append([]string{}, q["scope[]"]...)
	if s := strings.TrimSpace(q.Get("scope")); s != "" {
		scopes = append(scopes, s)
	}
	if len(scopes) == 0 {
		writePaginatedJSON(w, r, jobs)
		return
	}
	filtered := make([]Job, 0, len(jobs))
	for _, j := range jobs {
		for _, sc := range scopes {
			if strings.EqualFold(j.Status, strings.TrimSpace(sc)) {
				filtered = append(filtered, j)
				break
			}
		}
	}
	writePaginatedJSON(w, r, filtered)
}

// --- Project Webhooks ---

func (t *Twin) listHooks(ctx context.Context, projectID int) ([]ProjectHook, error) {
	recs, err := t.repo.List(ctx, kindHook)
	if err != nil {
		return nil, err
	}
	out := make([]ProjectHook, 0)
	for _, rec := range recs {
		var h ProjectHook
		if err := json.Unmarshal(rec.Payload, &h); err == nil && h.ProjectID == projectID {
			out = append(out, h)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) getHook(ctx context.Context, id int) (ProjectHook, error) {
	var h ProjectHook
	if err := t.repo.Get(ctx, kindHook, strconv.Itoa(id), &h); err != nil {
		return ProjectHook{}, err
	}
	return h, nil
}

func (t *Twin) routeHooks(w http.ResponseWriter, r *http.Request, _ authContext, projectRef string, segs []string) {
	switch len(segs) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListHooks(w, r, projectRef)
		case http.MethodPost:
			t.handleCreateHook(w, r, projectRef)
		default:
			writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
		}
	case 1:
		hookID, err := strconv.Atoi(segs[0])
		if err != nil {
			writeGitLabError(w, http.StatusBadRequest, "hook_id is invalid")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleGetHook(w, r, projectRef, hookID)
		case http.MethodPut:
			t.handleUpdateHook(w, r, projectRef, hookID)
		case http.MethodDelete:
			t.handleDeleteHook(w, r, projectRef, hookID)
		default:
			writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
		}
	default:
		writeGitLabError(w, http.StatusNotFound, "404 Not Found")
	}
}

func (t *Twin) handleListHooks(w http.ResponseWriter, r *http.Request, projectRef string) {
	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	hooks, err := t.listHooks(ctx, proj.ID)
	t.mu.Unlock()
	if err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]ProjectHook, 0, len(hooks))
	for _, h := range hooks {
		out = append(out, h.PublicView())
	}
	writePaginatedJSON(w, r, out)
}

func (t *Twin) handleCreateHook(w http.ResponseWriter, r *http.Request, projectRef string) {
	var body struct {
		URL                      string `json:"url"`
		Name                     string `json:"name"`
		Description              string `json:"description"`
		Token                    string `json:"token"`
		PushEvents               *bool  `json:"push_events"`
		IssuesEvents             bool   `json:"issues_events"`
		ConfidentialIssuesEvents bool   `json:"confidential_issues_events"`
		MergeRequestsEvents      bool   `json:"merge_requests_events"`
		TagPushEvents            bool   `json:"tag_push_events"`
		NoteEvents               bool   `json:"note_events"`
		JobEvents                bool   `json:"job_events"`
		PipelineEvents           bool   `json:"pipeline_events"`
		EnableSSLVerification    *bool  `json:"enable_ssl_verification"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGitLabError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	body.URL = strings.TrimSpace(body.URL)
	if body.URL == "" {
		writeGitLabError(w, http.StatusBadRequest, "url is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}

	pushEvents := true
	if body.PushEvents != nil {
		pushEvents = *body.PushEvents
	}
	sslVerify := true
	if body.EnableSSLVerification != nil {
		sslVerify = *body.EnableSSLVerification
	}

	hook := ProjectHook{
		ID:                       t.allocHookID(ctx),
		ProjectID:                proj.ID,
		URL:                      body.URL,
		Name:                     body.Name,
		Description:              body.Description,
		PushEvents:               pushEvents,
		IssuesEvents:             body.IssuesEvents,
		ConfidentialIssuesEvents: body.ConfidentialIssuesEvents,
		MergeRequestsEvents:      body.MergeRequestsEvents,
		TagPushEvents:            body.TagPushEvents,
		NoteEvents:               body.NoteEvents,
		JobEvents:                body.JobEvents,
		PipelineEvents:           body.PipelineEvents,
		EnableSSLVerification:    sslVerify,
		Token:                    body.Token,
		CreatedAt:                store.NowUTC(),
	}
	if err := t.repo.Put(ctx, kindHook, strconv.Itoa(hook.ID), hook); err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, hook.PublicView())
}

func (t *Twin) handleGetHook(w http.ResponseWriter, r *http.Request, projectRef string, hookID int) {
	t.mu.Lock()
	ctx := r.Context()
	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		t.mu.Unlock()
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	hook, err := t.getHook(ctx, hookID)
	t.mu.Unlock()
	if err != nil || hook.ProjectID != proj.ID {
		writeGitLabError(w, http.StatusNotFound, "404 Hook Not Found")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, hook.PublicView())
}

func (t *Twin) handleUpdateHook(w http.ResponseWriter, r *http.Request, projectRef string, hookID int) {
	var body struct {
		URL                      *string `json:"url"`
		Name                     *string `json:"name"`
		Description              *string `json:"description"`
		Token                    *string `json:"token"`
		PushEvents               *bool   `json:"push_events"`
		IssuesEvents             *bool   `json:"issues_events"`
		ConfidentialIssuesEvents *bool   `json:"confidential_issues_events"`
		MergeRequestsEvents      *bool   `json:"merge_requests_events"`
		TagPushEvents            *bool   `json:"tag_push_events"`
		NoteEvents               *bool   `json:"note_events"`
		JobEvents                *bool   `json:"job_events"`
		PipelineEvents           *bool   `json:"pipeline_events"`
		EnableSSLVerification    *bool   `json:"enable_ssl_verification"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGitLabError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	hook, err := t.getHook(ctx, hookID)
	if err != nil || hook.ProjectID != proj.ID {
		writeGitLabError(w, http.StatusNotFound, "404 Hook Not Found")
		return
	}

	if body.URL != nil && strings.TrimSpace(*body.URL) != "" {
		hook.URL = strings.TrimSpace(*body.URL)
	}
	if body.Name != nil {
		hook.Name = *body.Name
	}
	if body.Description != nil {
		hook.Description = *body.Description
	}
	if body.Token != nil {
		hook.Token = *body.Token
	}
	if body.PushEvents != nil {
		hook.PushEvents = *body.PushEvents
	}
	if body.IssuesEvents != nil {
		hook.IssuesEvents = *body.IssuesEvents
	}
	if body.ConfidentialIssuesEvents != nil {
		hook.ConfidentialIssuesEvents = *body.ConfidentialIssuesEvents
	}
	if body.MergeRequestsEvents != nil {
		hook.MergeRequestsEvents = *body.MergeRequestsEvents
	}
	if body.TagPushEvents != nil {
		hook.TagPushEvents = *body.TagPushEvents
	}
	if body.NoteEvents != nil {
		hook.NoteEvents = *body.NoteEvents
	}
	if body.JobEvents != nil {
		hook.JobEvents = *body.JobEvents
	}
	if body.PipelineEvents != nil {
		hook.PipelineEvents = *body.PipelineEvents
	}
	if body.EnableSSLVerification != nil {
		hook.EnableSSLVerification = *body.EnableSSLVerification
	}

	if err := t.repo.Put(ctx, kindHook, strconv.Itoa(hook.ID), hook); err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, hook.PublicView())
}

func (t *Twin) handleDeleteHook(w http.ResponseWriter, r *http.Request, projectRef string, hookID int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	proj, err := t.resolveProject(ctx, projectRef)
	if err != nil {
		writeGitLabError(w, http.StatusNotFound, "404 Project Not Found")
		return
	}
	hook, err := t.getHook(ctx, hookID)
	if err != nil || hook.ProjectID != proj.ID {
		writeGitLabError(w, http.StatusNotFound, "404 Hook Not Found")
		return
	}
	_, _ = t.repo.Delete(ctx, kindHook, strconv.Itoa(hook.ID))
	w.WriteHeader(http.StatusNoContent)
}

// --- Outbound Webhook Dispatch Helpers ---

func webhookProjectSummary(p Project) map[string]any {
	return map[string]any{
		"id":                  p.ID,
		"name":                p.Name,
		"path_with_namespace": p.PathWithNamespace,
		"default_branch":      p.DefaultBranch,
		"web_url":             p.WebURL,
		"git_http_url":        p.HTTPURLToRepo,
		"git_ssh_url":         p.SSHURLToRepo,
	}
}

func (t *Twin) sendWebhook(hook ProjectHook, eventHeader string, payload map[string]any) {
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	headers := map[string]string{
		"X-Gitlab-Event":      eventHeader,
		"X-Gitlab-Event-UUID": store.NewUUIDv7(),
		"X-Gitlab-Instance":   t.baseURL(),
	}
	if hook.Token != "" {
		headers["X-Gitlab-Token"] = hook.Token
	}
	t.webhooks.DispatchAsync(strconv.Itoa(hook.ID), eventHeader, hook.URL, b, headers)
}

func (t *Twin) dispatchIssueWebhook(hooks []ProjectHook, proj Project, actor UserBasic, iss Issue, action string) {
	eventHeader := "Issue Hook"
	if iss.Confidential {
		eventHeader = "Confidential Issue Hook"
	}
	payload := map[string]any{
		"object_kind": "issue",
		"event_type":  "issue",
		"user":        actor,
		"project":     webhookProjectSummary(proj),
		"object_attributes": map[string]any{
			"id":           iss.ID,
			"iid":          iss.IID,
			"project_id":   iss.ProjectID,
			"title":        iss.Title,
			"description":  iss.Description,
			"state":        iss.State,
			"confidential": iss.Confidential,
			"url":          iss.WebURL,
			"action":       action,
			"created_at":   iss.CreatedAt,
			"updated_at":   iss.UpdatedAt,
		},
	}
	for _, h := range hooks {
		if iss.Confidential {
			if h.ConfidentialIssuesEvents || h.IssuesEvents {
				t.sendWebhook(h, eventHeader, payload)
			}
		} else if h.IssuesEvents {
			t.sendWebhook(h, eventHeader, payload)
		}
	}
}

func (t *Twin) dispatchMRWebhook(hooks []ProjectHook, proj Project, actor UserBasic, mr MergeRequest, action string) {
	payload := map[string]any{
		"object_kind": "merge_request",
		"event_type":  "merge_request",
		"user":        actor,
		"project":     webhookProjectSummary(proj),
		"object_attributes": map[string]any{
			"id":            mr.ID,
			"iid":           mr.IID,
			"project_id":    mr.ProjectID,
			"title":         mr.Title,
			"description":   mr.Description,
			"state":         mr.State,
			"source_branch": mr.SourceBranch,
			"target_branch": mr.TargetBranch,
			"approved":      mr.Approved,
			"url":           mr.WebURL,
			"action":        action,
			"created_at":    mr.CreatedAt,
			"updated_at":    mr.UpdatedAt,
		},
	}
	for _, h := range hooks {
		if h.MergeRequestsEvents {
			t.sendWebhook(h, "Merge Request Hook", payload)
		}
	}
}

func (t *Twin) dispatchNoteWebhook(hooks []ProjectHook, proj Project, actor UserBasic, note Note, iss any, mr any) {
	payload := map[string]any{
		"object_kind": "note",
		"event_type":  "note",
		"user":        actor,
		"project":     webhookProjectSummary(proj),
		"object_attributes": map[string]any{
			"id":            note.ID,
			"note":          note.Body,
			"noteable_type": note.NoteableType,
			"noteable_id":   note.NoteableID,
			"project_id":    note.ProjectID,
			"created_at":    note.CreatedAt,
			"updated_at":    note.UpdatedAt,
		},
	}
	if iss != nil {
		payload["issue"] = iss
	}
	if mr != nil {
		payload["merge_request"] = mr
	}
	for _, h := range hooks {
		if h.NoteEvents {
			t.sendWebhook(h, "Note Hook", payload)
		}
	}
}

func (t *Twin) dispatchPipelineWebhook(hooks []ProjectHook, proj Project, actor UserBasic, pl Pipeline) {
	payload := map[string]any{
		"object_kind": "pipeline",
		"event_type":  "pipeline",
		"user":        actor,
		"project":     webhookProjectSummary(proj),
		"object_attributes": map[string]any{
			"id":         pl.ID,
			"iid":        pl.IID,
			"ref":        pl.Ref,
			"sha":        pl.SHA,
			"status":     pl.Status,
			"source":     pl.Source,
			"created_at": pl.CreatedAt,
			"finished_at": pl.FinishedAt,
		},
	}
	for _, h := range hooks {
		if h.PipelineEvents {
			t.sendWebhook(h, "Pipeline Hook", payload)
		}
	}
}

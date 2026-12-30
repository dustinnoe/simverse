package clickup

import (
	"context"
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

// Twin implements the ClickUp REST API v2 SaaS twin (clickup.<tld>, api.clickup.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
	seq      int64
}

func defaultCredentials() []saasutil.Credential {
	return []saasutil.Credential{
		{
			ID:       "default-clickup-personal-token",
			Kind:     saasutil.AuthKindAPIKey,
			Token:    DefaultPersonalToken,
			Owner:    DefaultUsername,
			Email:    DefaultUserEmail,
			TenantID: DefaultTeamID,
			Metadata: map[string]string{
				"user_id": strconv.Itoa(DefaultUserID),
			},
		},
		{
			ID:           "default-clickup-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        DefaultUsername,
			Email:        DefaultUserEmail,
			TenantID:     DefaultTeamID,
			Metadata: map[string]string{
				"user_id": strconv.Itoa(DefaultUserID),
			},
		},
	}
}

// New creates a new ClickUp SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("clickup")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin name.
func (t *Twin) Name() string { return "clickup" }

// Hostnames returns the virtual hostnames routed to the ClickUp twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"clickup." + t.tld,
		"api.clickup." + t.tld,
	}
}

// Handler returns the HTTP handler for the ClickUp twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset wipes all persisted ClickUp twin records and resets internal state.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seq = 0
	return t.repo.ClearTwin(ctx)
}

// Seed populates initial ClickUp credentials, users, workspaces (teams), spaces,
// folders, lists, tasks, comments, checklists, and webhooks.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindAPIKey); err != nil {
		return fmt.Errorf("seed clickup auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedChecklistItem struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Assignee any    `json:"assignee"`
		Resolved bool   `json:"resolved"`
	}
	type seedChecklist struct {
		ID     string              `json:"id"`
		TaskID string              `json:"task_id"`
		Name   string              `json:"name"`
		Items  []seedChecklistItem `json:"items"`
	}
	type seedComment struct {
		ID          string `json:"id"`
		TaskID      string `json:"task_id"`
		CommentText string `json:"comment_text"`
		Text        string `json:"text"`
		UserID      int    `json:"user_id"`
		Assignee    any    `json:"assignee"`
		Resolved    bool   `json:"resolved"`
		Date        string `json:"date"`
	}
	type seedTask struct {
		ID           string          `json:"id"`
		CustomID     *string         `json:"custom_id"`
		ListID       string          `json:"list_id"`
		Name         string          `json:"name"`
		Description  string          `json:"description"`
		Status       string          `json:"status"`
		Priority     any             `json:"priority"`
		Assignees    []any           `json:"assignees"`
		Tags         []any           `json:"tags"`
		DueDate      any             `json:"due_date"`
		StartDate    any             `json:"start_date"`
		TimeEstimate any             `json:"time_estimate"`
		CustomFields []CustomField   `json:"custom_fields"`
		Archived     bool            `json:"archived"`
		Parent       *string         `json:"parent"`
		Comments     []seedComment   `json:"comments"`
		Checklists   []seedChecklist `json:"checklists"`
	}
	type seedList struct {
		ID               string     `json:"id"`
		FolderID         string     `json:"folder_id"`
		SpaceID          string     `json:"space_id"`
		Name             string     `json:"name"`
		Content          string     `json:"content"`
		Archived         bool       `json:"archived"`
		OverrideStatuses bool       `json:"override_statuses"`
		Statuses         []Status   `json:"statuses"`
		Tasks            []seedTask `json:"tasks"`
	}
	type seedFolder struct {
		ID               string     `json:"id"`
		SpaceID          string     `json:"space_id"`
		Name             string     `json:"name"`
		Hidden           bool       `json:"hidden"`
		Archived         bool       `json:"archived"`
		OverrideStatuses bool       `json:"override_statuses"`
		Statuses         []Status   `json:"statuses"`
		Lists            []seedList `json:"lists"`
	}
	type seedSpace struct {
		ID                string         `json:"id"`
		TeamID            string         `json:"team_id"`
		Name              string         `json:"name"`
		Color             *string        `json:"color"`
		Private           bool           `json:"private"`
		MultipleAssignees *bool          `json:"multiple_assignees"`
		Statuses          []Status       `json:"statuses"`
		Features          map[string]any `json:"features"`
		Archived          bool           `json:"archived"`
		Folders           []seedFolder   `json:"folders"`
		Lists             []seedList     `json:"lists"`
	}
	type seedTeam struct {
		ID      string       `json:"id"`
		Name    string       `json:"name"`
		Color   string       `json:"color"`
		Avatar  *string      `json:"avatar"`
		Members []TeamMember `json:"members"`
		Spaces  []seedSpace  `json:"spaces"`
	}
	type seedWebhook struct {
		ID       string   `json:"id"`
		TeamID   string   `json:"team_id"`
		Endpoint string   `json:"endpoint"`
		URL      string   `json:"url"`
		Events   []string `json:"events"`
		Secret   string   `json:"secret"`
		SpaceID  *string  `json:"space_id"`
		FolderID *string  `json:"folder_id"`
		ListID   *string  `json:"list_id"`
		TaskID   *string  `json:"task_id"`
		Status   string   `json:"status"`
	}

	var seed struct {
		Users      []User          `json:"users"`
		Teams      []seedTeam      `json:"teams"`
		Spaces     []seedSpace     `json:"spaces"`
		Folders    []seedFolder    `json:"folders"`
		Lists      []seedList      `json:"lists"`
		Tasks      []seedTask      `json:"tasks"`
		Comments   []seedComment   `json:"comments"`
		Checklists []seedChecklist `json:"checklists"`
		Webhooks   []seedWebhook   `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode clickup seed: %w", err)
	}

	now := nowMillisStr()

	// 1. Users
	for i, u := range seed.Users {
		if u.ID == 0 {
			u.ID = DefaultUserID + i + 1
		}
		if u.Color == "" {
			u.Color = "#7b68ee"
		}
		if u.Initials == "" {
			u.Initials = makeInitials(u.Username)
		}
		if u.Timezone == "" {
			u.Timezone = "UTC"
		}
		if err := t.repo.Put(ctx, "user", strconv.Itoa(u.ID), u); err != nil {
			return err
		}
	}

	// Helpers for nested seeding
	seedCommentFn := func(taskID string, sc seedComment) error {
		text := strings.TrimSpace(sc.CommentText)
		if text == "" {
			text = strings.TrimSpace(sc.Text)
		}
		cid := sc.ID
		if cid == "" {
			cid = t.nextNumericID("c")
		}
		author := defaultUser()
		if sc.UserID > 0 {
			author = t.resolveUserLocked(ctx, sc.UserID)
		}
		var assignee *User
		if aid, ok := intFromAny(sc.Assignee); ok && aid > 0 {
			u := t.resolveUserLocked(ctx, aid)
			assignee = &u
		}
		dt := sc.Date
		if dt == "" {
			dt = now
		}
		c := Comment{
			ID:          cid,
			TaskID:      taskID,
			Comment:     []CommentBlock{{Text: text}},
			CommentText: text,
			User:        author,
			Resolved:    sc.Resolved,
			Assignee:    assignee,
			Reactions:   []any{},
			Date:        dt,
		}
		return t.repo.Put(ctx, "comment", commentKey(taskID, c.ID), c)
	}

	seedChecklistFn := func(taskID string, scl seedChecklist, orderIdx int) error {
		clid := scl.ID
		if clid == "" {
			clid = store.NewUUIDv7()
		}
		items := make([]ChecklistItem, 0, len(scl.Items))
		for idx, it := range scl.Items {
			iid := it.ID
			if iid == "" {
				iid = store.NewUUIDv7()
			}
			var assignee *User
			if aid, ok := intFromAny(it.Assignee); ok && aid > 0 {
				u := t.resolveUserLocked(ctx, aid)
				assignee = &u
			}
			items = append(items, ChecklistItem{
				ID:          iid,
				Name:        it.Name,
				OrderIndex:  idx,
				Assignee:    assignee,
				Resolved:    it.Resolved,
				DateCreated: now,
				Children:    []ChecklistItem{},
			})
		}
		cl := Checklist{
			ID:          clid,
			TaskID:      taskID,
			Name:        scl.Name,
			DateCreated: now,
			OrderIndex:  orderIdx,
			Creator:     DefaultUserID,
			Items:       items,
		}
		recomputeChecklistCounts(&cl)
		return t.repo.Put(ctx, "checklist", cl.ID, cl)
	}

	seedTaskFn := func(list List, st seedTask) error {
		taskID := st.ID
		if taskID == "" {
			taskID = saasutil.RandomID("86a", 4)
		}
		statuses := t.statusesForListLocked(ctx, list)
		resolvedStatus := resolveStatus(st.Status, statuses)
		var prio *TaskPriority
		if st.Priority != nil {
			p, ok, err := priorityFromAny(st.Priority)
			if err != nil || !ok {
				return fmt.Errorf("seed task %q priority: %w", st.Name, err)
			}
			prio = p
		}
		duePtr, err := epochMillisPtrFromAny(st.DueDate)
		if err != nil {
			return fmt.Errorf("seed task %q due_date: %w", st.Name, err)
		}
		startPtr, err := epochMillisPtrFromAny(st.StartDate)
		if err != nil {
			return fmt.Errorf("seed task %q start_date: %w", st.Name, err)
		}
		var timeEst *int64
		if st.TimeEstimate != nil {
			if te, ok := int64PtrFromAny(st.TimeEstimate); ok {
				timeEst = te
			}
		}
		assignees := make([]User, 0, len(st.Assignees))
		for _, a := range st.Assignees {
			if uid, ok := intFromAny(a); ok && uid > 0 {
				assignees = append(assignees, t.resolveUserLocked(ctx, uid))
			}
		}
		tags := parseTagsAny(st.Tags, DefaultUserID)
		cfs := st.CustomFields
		if cfs == nil {
			cfs = []CustomField{}
		}
		var dateClosed *string
		var dateDone *string
		if isClosedStatus(resolvedStatus) {
			closed := now
			dateClosed = &closed
			dateDone = &closed
		}
		t.seq++
		task := Task{
			ID:           taskID,
			CustomID:     st.CustomID,
			Name:         st.Name,
			TextContent:  st.Description,
			Description:  st.Description,
			Status:       resolvedStatus,
			OrderIndex:   fmt.Sprintf("%d.0000000", t.seq),
			DateCreated:  now,
			DateUpdated:  now,
			DateClosed:   dateClosed,
			DateDone:     dateDone,
			Archived:     st.Archived,
			Creator:      defaultUser(),
			Assignees:    assignees,
			Watchers:     []User{},
			Checklists:   []Checklist{},
			Tags:         tags,
			Parent:       st.Parent,
			Priority:     prio,
			DueDate:      duePtr,
			StartDate:    startPtr,
			TimeEstimate: timeEst,
			CustomFields: cfs,
			TeamID:       list.TeamID,
			URL:          fmt.Sprintf("https://clickup.%s/t/%s", t.tld, taskID),
			List:         ListRef{ID: list.ID, Name: list.Name, Access: true},
			Project:      list.Folder,
			Folder:       list.Folder,
			Space:        SpaceRef{ID: list.SpaceID},
		}
		if err := t.repo.Put(ctx, "task", task.ID, task); err != nil {
			return err
		}
		for _, sc := range st.Comments {
			if err := seedCommentFn(task.ID, sc); err != nil {
				return err
			}
		}
		for idx, scl := range st.Checklists {
			if err := seedChecklistFn(task.ID, scl, idx); err != nil {
				return err
			}
		}
		return nil
	}

	seedListFn := func(space Space, folder *Folder, sl seedList) (List, error) {
		lid := sl.ID
		if lid == "" {
			lid = t.nextNumericID("901")
		}
		statuses := sl.Statuses
		if len(statuses) == 0 {
			statuses = space.Statuses
		}
		folderRef := FolderRef{ID: "", Name: "hidden", Hidden: true, Access: true}
		folderID := ""
		if folder != nil {
			folderID = folder.ID
			folderRef = FolderRef{ID: folder.ID, Name: folder.Name, Hidden: folder.Hidden, Access: true}
		}
		t.seq++
		lst := List{
			ID:               lid,
			TeamID:           space.TeamID,
			SpaceID:          space.ID,
			FolderID:         folderID,
			Name:             sl.Name,
			OrderIndex:       int(t.seq),
			Content:          sl.Content,
			Folder:           folderRef,
			Space:            SpaceRef{ID: space.ID, Name: space.Name, Access: true},
			Archived:         sl.Archived,
			OverrideStatuses: sl.OverrideStatuses,
			Statuses:         statuses,
			PermissionLevel:  "create",
		}
		if err := t.repo.Put(ctx, "list", lst.ID, lst); err != nil {
			return List{}, err
		}
		for _, st := range sl.Tasks {
			if err := seedTaskFn(lst, st); err != nil {
				return List{}, err
			}
		}
		return lst, nil
	}

	seedFolderFn := func(space Space, sf seedFolder) (Folder, error) {
		fid := sf.ID
		if fid == "" {
			fid = t.nextNumericID("902")
		}
		statuses := sf.Statuses
		if len(statuses) == 0 {
			statuses = space.Statuses
		}
		t.seq++
		f := Folder{
			ID:               fid,
			TeamID:           space.TeamID,
			SpaceID:          space.ID,
			Name:             sf.Name,
			OrderIndex:       int(t.seq),
			OverrideStatuses: sf.OverrideStatuses,
			Hidden:           sf.Hidden,
			Space:            SpaceRef{ID: space.ID, Name: space.Name, Access: true},
			TaskCount:        "0",
			Archived:         sf.Archived,
			Statuses:         statuses,
			Lists:            []List{},
			PermissionLevel:  "create",
		}
		if err := t.repo.Put(ctx, "folder", f.ID, f); err != nil {
			return Folder{}, err
		}
		for _, sl := range sf.Lists {
			if _, err := seedListFn(space, &f, sl); err != nil {
				return Folder{}, err
			}
		}
		return f, nil
	}

	seedSpaceFn := func(teamID string, ss seedSpace) (Space, error) {
		sid := ss.ID
		if sid == "" {
			sid = t.nextNumericID("903")
		}
		statuses := ss.Statuses
		if len(statuses) == 0 {
			statuses = defaultStatuses()
		}
		features := ss.Features
		if features == nil {
			features = defaultSpaceFeatures()
		}
		multi := true
		if ss.MultipleAssignees != nil {
			multi = *ss.MultipleAssignees
		}
		sp := Space{
			ID:                sid,
			TeamID:            teamID,
			Name:              ss.Name,
			Color:             ss.Color,
			Private:           ss.Private,
			AdminCanManage:    true,
			Statuses:          statuses,
			MultipleAssignees: multi,
			Features:          features,
			Archived:          ss.Archived,
		}
		if err := t.repo.Put(ctx, "space", sp.ID, sp); err != nil {
			return Space{}, err
		}
		for _, sf := range ss.Folders {
			if _, err := seedFolderFn(sp, sf); err != nil {
				return Space{}, err
			}
		}
		for _, sl := range ss.Lists {
			if _, err := seedListFn(sp, nil, sl); err != nil {
				return Space{}, err
			}
		}
		return sp, nil
	}

	// 2. Teams
	for _, st := range seed.Teams {
		tid := st.ID
		if tid == "" {
			tid = t.nextNumericID("900")
		}
		color := st.Color
		if color == "" {
			color = "#7b68ee"
		}
		members := st.Members
		if len(members) == 0 {
			members = []TeamMember{{User: defaultUser()}}
		}
		tm := Team{
			ID:      tid,
			Name:    st.Name,
			Color:   color,
			Avatar:  st.Avatar,
			Members: members,
		}
		if err := t.repo.Put(ctx, "team", tm.ID, tm); err != nil {
			return err
		}
		for _, ss := range st.Spaces {
			if _, err := seedSpaceFn(tm.ID, ss); err != nil {
				return err
			}
		}
	}

	// 3. Top-level Spaces
	for _, ss := range seed.Spaces {
		teamID := ss.TeamID
		if teamID == "" {
			teamID = DefaultTeamID
		}
		if _, err := seedSpaceFn(teamID, ss); err != nil {
			return err
		}
	}

	// 4. Top-level Folders
	for _, sf := range seed.Folders {
		if sf.SpaceID == "" {
			continue
		}
		var sp Space
		if err := t.repo.Get(ctx, "space", sf.SpaceID, &sp); err != nil {
			continue
		}
		if _, err := seedFolderFn(sp, sf); err != nil {
			return err
		}
	}

	// 5. Top-level Lists
	for _, sl := range seed.Lists {
		if sl.FolderID != "" {
			var f Folder
			if err := t.repo.Get(ctx, "folder", sl.FolderID, &f); err != nil {
				continue
			}
			var sp Space
			if err := t.repo.Get(ctx, "space", f.SpaceID, &sp); err != nil {
				continue
			}
			if _, err := seedListFn(sp, &f, sl); err != nil {
				return err
			}
		} else if sl.SpaceID != "" {
			var sp Space
			if err := t.repo.Get(ctx, "space", sl.SpaceID, &sp); err != nil {
				continue
			}
			if _, err := seedListFn(sp, nil, sl); err != nil {
				return err
			}
		}
	}

	// 6. Top-level Tasks
	for _, st := range seed.Tasks {
		if st.ListID == "" {
			continue
		}
		var lst List
		if err := t.repo.Get(ctx, "list", st.ListID, &lst); err != nil {
			continue
		}
		if err := seedTaskFn(lst, st); err != nil {
			return err
		}
	}

	// 7. Top-level Comments
	for _, sc := range seed.Comments {
		if sc.TaskID == "" {
			continue
		}
		if err := seedCommentFn(sc.TaskID, sc); err != nil {
			return err
		}
	}

	// 8. Top-level Checklists
	for idx, scl := range seed.Checklists {
		if scl.TaskID == "" {
			continue
		}
		if err := seedChecklistFn(scl.TaskID, scl, idx); err != nil {
			return err
		}
	}

	// 9. Webhooks
	for _, sw := range seed.Webhooks {
		endpoint := strings.TrimSpace(sw.Endpoint)
		if endpoint == "" {
			endpoint = strings.TrimSpace(sw.URL)
		}
		if endpoint == "" {
			continue
		}
		wid := sw.ID
		if wid == "" {
			wid = store.NewUUIDv7()
		}
		teamID := sw.TeamID
		if teamID == "" {
			teamID = DefaultTeamID
		}
		events := sw.Events
		if len(events) == 0 {
			events = []string{"*"}
		}
		secret := sw.Secret
		if secret == "" {
			secret = saasutil.RandomID("", 32)
		}
		status := strings.TrimSpace(sw.Status)
		if status == "" {
			status = "active"
		}
		wh := Webhook{
			ID:       wid,
			UserID:   DefaultUserID,
			TeamID:   teamID,
			Endpoint: endpoint,
			Events:   events,
			TaskID:   sw.TaskID,
			ListID:   sw.ListID,
			FolderID: sw.FolderID,
			SpaceID:  sw.SpaceID,
			Health:   WebhookHealth{Status: status, FailCount: 0},
			Secret:   secret,
		}
		if err := t.repo.Put(ctx, "webhook", wh.ID, wh); err != nil {
			return err
		}
	}

	return nil
}

// --- Error & Auth Helpers ---

func writeClickUpError(w http.ResponseWriter, status int, msg, ecode string) {
	saasutil.WriteJSON(w, status, map[string]any{
		"err":   msg,
		"ECODE": ecode,
	})
}

// authenticate validates ClickUp's two documented auth mechanisms:
//  1. Personal API Token: Authorization: <pk_...> (raw token without Bearer)
//  2. OAuth 2.0 Bearer Token: Authorization: Bearer <oauth_token>
//
// Returns (cred, missingHeader, valid).
func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, bool, bool) {
	rawHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if rawHeader == "" {
		return saasutil.Credential{}, true, false
	}

	scheme, val := saasutil.ParseAuthHeader(r)
	if scheme == "" {
		// Raw personal API token (no scheme prefix).
		cred, ok := t.auth.ValidateToken(
			r.Context(),
			val,
			saasutil.AuthKindAPIKey,
			saasutil.AuthKindToken,
			saasutil.AuthKindPrivateToken,
		)
		return cred, false, ok
	}

	if strings.EqualFold(scheme, "Bearer") {
		if val == "" {
			return saasutil.Credential{}, false, false
		}
		cred, ok := t.auth.ValidateToken(
			r.Context(),
			val,
			saasutil.AuthKindOAuthAccess,
			saasutil.AuthKindBearer,
		)
		return cred, false, ok
	}

	// Unsupported scheme (e.g., Basic, Token, Digest).
	return saasutil.Credential{}, false, false
}

// --- HTTP Routing ---

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "" {
		if r.Method == http.MethodGet {
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{
				"service":     "simverse-clickup",
				"status":      "ok",
				"api_version": "v2",
			})
			return
		}
		writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
		return
	}

	// Unauthenticated OAuth2 token endpoint (authenticates via client_id + client_secret).
	if path == "/api/v2/oauth/token" {
		t.handleOAuthToken(w, r)
		return
	}

	if !strings.HasPrefix(path, "/api/v2/") {
		writeClickUpError(w, http.StatusNotFound, "Route not found", "APP_001")
		return
	}

	// Enforce ClickUp authentication on all /api/v2/* routes.
	cred, missing, ok := t.authenticate(r)
	if missing {
		writeClickUpError(w, http.StatusUnauthorized, "Authorization header required", "OAUTH_017")
		return
	}
	if !ok {
		writeClickUpError(w, http.StatusUnauthorized, "Token invalid", "OAUTH_025")
		return
	}

	parts := splitSegments(strings.TrimPrefix(path, "/api/v2/"))
	if len(parts) == 0 {
		writeClickUpError(w, http.StatusNotFound, "Route not found", "APP_001")
		return
	}

	switch parts[0] {
	case "user":
		t.routeUser(w, r, parts[1:], cred)
	case "team":
		t.routeTeam(w, r, parts[1:], cred)
	case "space":
		t.routeSpace(w, r, parts[1:], cred)
	case "folder":
		t.routeFolder(w, r, parts[1:], cred)
	case "list":
		t.routeList(w, r, parts[1:], cred)
	case "task":
		t.routeTask(w, r, parts[1:], cred)
	case "comment":
		t.routeComment(w, r, parts[1:], cred)
	case "checklist":
		t.routeChecklist(w, r, parts[1:], cred)
	case "webhook":
		t.routeWebhook(w, r, parts[1:])
	default:
		writeClickUpError(w, http.StatusNotFound, "Route not found", "APP_001")
	}
}

func splitSegments(raw string) []string {
	raw = strings.Trim(raw, "/")
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, "/")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		if u, err := url.PathUnescape(p); err == nil {
			out = append(out, u)
		} else {
			out = append(out, p)
		}
	}
	return out
}

// --- OAuth 2.0 Token Endpoint (POST /api/v2/oauth/token) ---

func (t *Twin) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
		return
	}

	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeClickUpError(w, http.StatusBadRequest, "Malformed request body", "INPUT_001")
		return
	}
	// Merge query params as ClickUp natively passes client_id, client_secret, code in query or JSON.
	for k, vals := range r.URL.Query() {
		if _, exists := params[k]; !exists && len(vals) > 0 {
			params[k] = vals[0]
		}
	}

	clientID := saasutil.StringParam(params, "client_id")
	clientSecret := saasutil.StringParam(params, "client_secret")
	if basicUser, basicPass, ok := saasutil.ExtractBasic(r); ok {
		if clientID == "" {
			clientID = basicUser
		}
		if clientSecret == "" {
			clientSecret = basicPass
		}
	}

	grantType := saasutil.StringParam(params, "grant_type")
	code := saasutil.StringParam(params, "code")
	refreshTokIn := saasutil.StringParam(params, "refresh_token")

	// ClickUp's native OAuth2 exchange omits grant_type and sends client_id + client_secret + code.
	if grantType == "" {
		switch {
		case code != "":
			grantType = "authorization_code"
		case refreshTokIn != "":
			grantType = "refresh_token"
		default:
			writeClickUpError(w, http.StatusBadRequest, "Code is required", "OAUTH_001")
			return
		}
	}

	ctx := r.Context()
	var owner, email, tenantID string
	var meta map[string]string

	switch grantType {
	case "authorization_code", "client_credentials":
		if clientID == "" || clientSecret == "" {
			writeClickUpError(w, http.StatusUnauthorized, "Client secret not valid", "OAUTH_014")
			return
		}
		if grantType == "authorization_code" && code == "" {
			writeClickUpError(w, http.StatusBadRequest, "Code is required", "OAUTH_001")
			return
		}
		creds, err := t.auth.ListEffective(ctx)
		if err != nil {
			writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
			return
		}
		var matched *saasutil.Credential
		for i := range creds {
			c := &creds[i]
			if c.Kind == saasutil.AuthKindOAuthClient && c.ClientID == clientID && c.ClientSecret == clientSecret {
				matched = c
				break
			}
		}
		if matched == nil || matched.Revoked || matched.IsExpired() {
			writeClickUpError(w, http.StatusUnauthorized, "Client secret not valid", "OAUTH_014")
			return
		}
		owner = matched.Owner
		email = matched.Email
		tenantID = matched.TenantID
		meta = matched.Metadata

	case "refresh_token":
		cred, ok := t.auth.ValidateToken(ctx, refreshTokIn, saasutil.AuthKindOAuthRefresh)
		if !ok {
			writeClickUpError(w, http.StatusUnauthorized, "Token invalid", "OAUTH_025")
			return
		}
		owner = cred.Owner
		email = cred.Email
		tenantID = cred.TenantID
		meta = cred.Metadata

	default:
		writeClickUpError(w, http.StatusBadRequest, "Unsupported grant_type: "+grantType, "OAUTH_004")
		return
	}

	if owner == "" {
		owner = DefaultUsername
	}
	if email == "" {
		email = DefaultUserEmail
	}
	if tenantID == "" {
		tenantID = DefaultTeamID
	}

	expiresIn := 3600
	accessTok := saasutil.RandomID("cu_at_", 16)
	refreshTok := saasutil.RandomID("cu_rt_", 16)
	expAt := time.Now().UTC().Add(time.Duration(expiresIn) * time.Second).Format(time.RFC3339)

	t.mu.Lock()
	_ = t.auth.Put(ctx, saasutil.Credential{
		ID:        store.NewUUIDv7(),
		Kind:      saasutil.AuthKindOAuthAccess,
		Token:     accessTok,
		Owner:     owner,
		Email:     email,
		TenantID:  tenantID,
		ExpiresAt: expAt,
		Metadata:  meta,
	})
	_ = t.auth.Put(ctx, saasutil.Credential{
		ID:       store.NewUUIDv7(),
		Kind:     saasutil.AuthKindOAuthRefresh,
		Token:    refreshTok,
		Owner:    owner,
		Email:    email,
		TenantID: tenantID,
		Metadata: meta,
	})
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"access_token":  accessTok,
		"token_type":    "Bearer",
		"expires_in":    expiresIn,
		"refresh_token": refreshTok,
	})
}

// --- User & Team (Workspace) Handlers ---

func (t *Twin) routeUser(w http.ResponseWriter, r *http.Request, rest []string, cred saasutil.Credential) {
	if len(rest) != 0 {
		writeClickUpError(w, http.StatusNotFound, "Route not found", "APP_001")
		return
	}
	if r.Method != http.MethodGet {
		writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
		return
	}
	t.mu.Lock()
	u := t.userFromCredentialLocked(r.Context(), cred)
	t.mu.Unlock()
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (t *Twin) routeTeam(w http.ResponseWriter, r *http.Request, rest []string, cred saasutil.Credential) {
	switch len(rest) {
	case 0:
		if r.Method != http.MethodGet {
			writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
			return
		}
		t.handleListTeams(w, r)
	case 2:
		teamID := rest[0]
		switch rest[1] {
		case "space":
			switch r.Method {
			case http.MethodGet:
				t.handleListSpaces(w, r, teamID)
			case http.MethodPost:
				t.handleCreateSpace(w, r, teamID, cred)
			default:
				writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
			}
		case "task":
			if r.Method != http.MethodGet {
				writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
				return
			}
			t.handleListTeamTasks(w, r, teamID)
		case "webhook":
			switch r.Method {
			case http.MethodGet:
				t.handleListWebhooks(w, r, teamID)
			case http.MethodPost:
				t.handleCreateWebhook(w, r, teamID, cred)
			default:
				writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
			}
		default:
			writeClickUpError(w, http.StatusNotFound, "Route not found", "APP_001")
		}
	default:
		writeClickUpError(w, http.StatusNotFound, "Route not found", "APP_001")
	}
}

func (t *Twin) handleListTeams(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	teams, err := t.listEffectiveTeamsLocked(r.Context())
	t.mu.Unlock()
	if err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"teams": teams})
}

// --- Space Handlers ---

func (t *Twin) routeSpace(w http.ResponseWriter, r *http.Request, rest []string, cred saasutil.Credential) {
	switch len(rest) {
	case 1:
		spaceID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetSpace(w, r, spaceID)
		case http.MethodPut:
			t.handleUpdateSpace(w, r, spaceID)
		case http.MethodDelete:
			t.handleDeleteSpace(w, r, spaceID)
		default:
			writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
		}
	case 2:
		spaceID := rest[0]
		switch rest[1] {
		case "folder":
			switch r.Method {
			case http.MethodGet:
				t.handleListFolders(w, r, spaceID)
			case http.MethodPost:
				t.handleCreateFolder(w, r, spaceID)
			default:
				writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
			}
		case "list":
			switch r.Method {
			case http.MethodGet:
				t.handleListFolderlessLists(w, r, spaceID)
			case http.MethodPost:
				t.handleCreateFolderlessList(w, r, spaceID)
			default:
				writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
			}
		default:
			writeClickUpError(w, http.StatusNotFound, "Route not found", "APP_001")
		}
	default:
		writeClickUpError(w, http.StatusNotFound, "Route not found", "APP_001")
	}
}

func (t *Twin) handleListSpaces(w http.ResponseWriter, r *http.Request, teamID string) {
	wantArchived := parseBoolQuery(r, "archived", false)
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, ok, err := t.getTeamLocked(r.Context(), teamID); err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	} else if !ok {
		writeClickUpError(w, http.StatusNotFound, "Team not found", "TEAM_001")
		return
	}

	spaces, err := t.listSpacesLocked(r.Context(), teamID, wantArchived)
	if err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"spaces": spaces})
}

func (t *Twin) handleCreateSpace(w http.ResponseWriter, r *http.Request, teamID string, _ saasutil.Credential) {
	var req struct {
		Name              string         `json:"name"`
		Color             *string        `json:"color"`
		Private           bool           `json:"private"`
		MultipleAssignees *bool          `json:"multiple_assignees"`
		Features          map[string]any `json:"features"`
		Statuses          []Status       `json:"statuses"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeClickUpError(w, http.StatusBadRequest, "Invalid JSON body", "INPUT_001")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeClickUpError(w, http.StatusBadRequest, "Space name required", "PROJ_002")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	if _, ok, err := t.getTeamLocked(ctx, teamID); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	} else if !ok {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "Team not found", "TEAM_001")
		return
	}

	multi := true
	if req.MultipleAssignees != nil {
		multi = *req.MultipleAssignees
	}
	statuses := req.Statuses
	if len(statuses) == 0 {
		statuses = defaultStatuses()
	}
	features := req.Features
	if features == nil {
		features = defaultSpaceFeatures()
	}

	sp := Space{
		ID:                t.nextNumericID("903"),
		TeamID:            teamID,
		Name:              req.Name,
		Color:             req.Color,
		Private:           req.Private,
		AdminCanManage:    true,
		Statuses:          statuses,
		MultipleAssignees: multi,
		Features:          features,
		Archived:          false,
	}
	if err := t.repo.Put(ctx, "space", sp.ID, sp); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	t.dispatchEventLocked(ctx, teamID, "spaceCreated", map[string]any{
		"space_id": sp.ID,
	})
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, sp)
}

func (t *Twin) handleGetSpace(w http.ResponseWriter, r *http.Request, spaceID string) {
	t.mu.Lock()
	var sp Space
	err := t.repo.Get(r.Context(), "space", spaceID, &sp)
	t.mu.Unlock()
	if errors.Is(err, store.ErrNotFound) {
		writeClickUpError(w, http.StatusNotFound, "Space not found", "PROJ_001")
		return
	}
	if err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, sp)
}

func (t *Twin) handleUpdateSpace(w http.ResponseWriter, r *http.Request, spaceID string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeClickUpError(w, http.StatusBadRequest, "Invalid JSON body", "INPUT_001")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var sp Space
	if err := t.repo.Get(ctx, "space", spaceID, &sp); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "Space not found", "PROJ_001")
		return
	} else if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	if v, ok := body["name"].(string); ok {
		v = strings.TrimSpace(v)
		if v == "" {
			t.mu.Unlock()
			writeClickUpError(w, http.StatusBadRequest, "Space name cannot be empty", "PROJ_002")
			return
		}
		sp.Name = v
	}
	if v, exists := body["color"]; exists {
		if v == nil {
			sp.Color = nil
		} else if s, ok := v.(string); ok {
			sp.Color = &s
		}
	}
	if v, ok := body["private"].(bool); ok {
		sp.Private = v
	}
	if v, ok := body["admin_can_manage"].(bool); ok {
		sp.AdminCanManage = v
	}
	if v, ok := body["multiple_assignees"].(bool); ok {
		sp.MultipleAssignees = v
	}
	if v, ok := body["archived"].(bool); ok {
		sp.Archived = v
	}
	if v, ok := body["features"].(map[string]any); ok {
		sp.Features = v
	}
	if rawSt, exists := body["statuses"]; exists {
		b, _ := json.Marshal(rawSt)
		var statuses []Status
		if json.Unmarshal(b, &statuses) == nil && len(statuses) > 0 {
			sp.Statuses = statuses
		}
	}

	if err := t.repo.Put(ctx, "space", sp.ID, sp); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	t.dispatchEventLocked(ctx, sp.TeamID, "spaceUpdated", map[string]any{
		"space_id": sp.ID,
	})
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, sp)
}

func (t *Twin) handleDeleteSpace(w http.ResponseWriter, r *http.Request, spaceID string) {
	t.mu.Lock()
	ctx := r.Context()
	var sp Space
	if err := t.repo.Get(ctx, "space", spaceID, &sp); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "Space not found", "PROJ_001")
		return
	} else if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	if _, err := t.repo.Delete(ctx, "space", spaceID); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	t.dispatchEventLocked(ctx, sp.TeamID, "spaceDeleted", map[string]any{
		"space_id": spaceID,
	})
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{})
}

// --- Folder Handlers ---

func (t *Twin) routeFolder(w http.ResponseWriter, r *http.Request, rest []string, _ saasutil.Credential) {
	switch len(rest) {
	case 1:
		folderID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetFolder(w, r, folderID)
		case http.MethodPut:
			t.handleUpdateFolder(w, r, folderID)
		case http.MethodDelete:
			t.handleDeleteFolder(w, r, folderID)
		default:
			writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
		}
	case 2:
		if rest[1] != "list" {
			writeClickUpError(w, http.StatusNotFound, "Route not found", "APP_001")
			return
		}
		folderID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleListFolderLists(w, r, folderID)
		case http.MethodPost:
			t.handleCreateFolderList(w, r, folderID)
		default:
			writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
		}
	default:
		writeClickUpError(w, http.StatusNotFound, "Route not found", "APP_001")
	}
}

func (t *Twin) handleListFolders(w http.ResponseWriter, r *http.Request, spaceID string) {
	wantArchived := parseBoolQuery(r, "archived", false)
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var sp Space
	if err := t.repo.Get(ctx, "space", spaceID, &sp); errors.Is(err, store.ErrNotFound) {
		writeClickUpError(w, http.StatusNotFound, "Space not found", "PROJ_001")
		return
	} else if err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	recs, err := t.repo.List(ctx, "folder")
	if err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	folders := make([]Folder, 0)
	for _, rec := range recs {
		var f Folder
		if err := json.Unmarshal(rec.Payload, &f); err != nil {
			continue
		}
		if f.SpaceID != spaceID || f.Archived != wantArchived {
			continue
		}
		t.hydrateFolderLocked(ctx, &f)
		folders = append(folders, f)
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"folders": folders})
}

func (t *Twin) handleCreateFolder(w http.ResponseWriter, r *http.Request, spaceID string) {
	var req struct {
		Name string `json:"name"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeClickUpError(w, http.StatusBadRequest, "Invalid JSON body", "INPUT_001")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeClickUpError(w, http.StatusBadRequest, "Folder name required", "CAT_002")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var sp Space
	if err := t.repo.Get(ctx, "space", spaceID, &sp); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "Space not found", "PROJ_001")
		return
	} else if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	t.seq++
	f := Folder{
		ID:               t.nextNumericID("902"),
		TeamID:           sp.TeamID,
		SpaceID:          sp.ID,
		Name:             req.Name,
		OrderIndex:       int(t.seq),
		OverrideStatuses: false,
		Hidden:           false,
		Space:            SpaceRef{ID: sp.ID, Name: sp.Name, Access: true},
		TaskCount:        "0",
		Archived:         false,
		Statuses:         sp.Statuses,
		Lists:            []List{},
		PermissionLevel:  "create",
	}
	if err := t.repo.Put(ctx, "folder", f.ID, f); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	t.dispatchEventLocked(ctx, sp.TeamID, "folderCreated", map[string]any{
		"space_id":  sp.ID,
		"folder_id": f.ID,
	})
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, f)
}

func (t *Twin) handleGetFolder(w http.ResponseWriter, r *http.Request, folderID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var f Folder
	if err := t.repo.Get(ctx, "folder", folderID, &f); errors.Is(err, store.ErrNotFound) {
		writeClickUpError(w, http.StatusNotFound, "Folder not found", "CAT_001")
		return
	} else if err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	t.hydrateFolderLocked(ctx, &f)
	saasutil.WriteJSON(w, http.StatusOK, f)
}

func (t *Twin) handleUpdateFolder(w http.ResponseWriter, r *http.Request, folderID string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeClickUpError(w, http.StatusBadRequest, "Invalid JSON body", "INPUT_001")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var f Folder
	if err := t.repo.Get(ctx, "folder", folderID, &f); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "Folder not found", "CAT_001")
		return
	} else if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	if v, ok := body["name"].(string); ok {
		v = strings.TrimSpace(v)
		if v == "" {
			t.mu.Unlock()
			writeClickUpError(w, http.StatusBadRequest, "Folder name cannot be empty", "CAT_002")
			return
		}
		f.Name = v
	}
	if v, ok := body["archived"].(bool); ok {
		f.Archived = v
	}
	if v, ok := body["hidden"].(bool); ok {
		f.Hidden = v
	}
	if v, ok := body["override_statuses"].(bool); ok {
		f.OverrideStatuses = v
	}

	if err := t.repo.Put(ctx, "folder", f.ID, f); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	t.hydrateFolderLocked(ctx, &f)
	t.dispatchEventLocked(ctx, f.TeamID, "folderUpdated", map[string]any{
		"space_id":  f.SpaceID,
		"folder_id": f.ID,
	})
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, f)
}

func (t *Twin) handleDeleteFolder(w http.ResponseWriter, r *http.Request, folderID string) {
	t.mu.Lock()
	ctx := r.Context()
	var f Folder
	if err := t.repo.Get(ctx, "folder", folderID, &f); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "Folder not found", "CAT_001")
		return
	} else if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	if _, err := t.repo.Delete(ctx, "folder", folderID); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	t.dispatchEventLocked(ctx, f.TeamID, "folderDeleted", map[string]any{
		"space_id":  f.SpaceID,
		"folder_id": folderID,
	})
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{})
}

// --- List Handlers ---

func (t *Twin) routeList(w http.ResponseWriter, r *http.Request, rest []string, cred saasutil.Credential) {
	switch len(rest) {
	case 1:
		listID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetList(w, r, listID)
		case http.MethodPut:
			t.handleUpdateList(w, r, listID)
		case http.MethodDelete:
			t.handleDeleteList(w, r, listID)
		default:
			writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
		}
	case 2:
		if rest[1] != "task" {
			writeClickUpError(w, http.StatusNotFound, "Route not found", "APP_001")
			return
		}
		listID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleListTasks(w, r, listID)
		case http.MethodPost:
			t.handleCreateTask(w, r, listID, cred)
		default:
			writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
		}
	default:
		writeClickUpError(w, http.StatusNotFound, "Route not found", "APP_001")
	}
}

func (t *Twin) handleListFolderLists(w http.ResponseWriter, r *http.Request, folderID string) {
	wantArchived := parseBoolQuery(r, "archived", false)
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var f Folder
	if err := t.repo.Get(ctx, "folder", folderID, &f); errors.Is(err, store.ErrNotFound) {
		writeClickUpError(w, http.StatusNotFound, "Folder not found", "CAT_001")
		return
	} else if err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	lists, err := t.listListsLocked(ctx, "", folderID, wantArchived, false)
	if err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"lists": lists})
}

func (t *Twin) handleListFolderlessLists(w http.ResponseWriter, r *http.Request, spaceID string) {
	wantArchived := parseBoolQuery(r, "archived", false)
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var sp Space
	if err := t.repo.Get(ctx, "space", spaceID, &sp); errors.Is(err, store.ErrNotFound) {
		writeClickUpError(w, http.StatusNotFound, "Space not found", "PROJ_001")
		return
	} else if err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	lists, err := t.listListsLocked(ctx, spaceID, "", wantArchived, true)
	if err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"lists": lists})
}

func (t *Twin) handleCreateFolderList(w http.ResponseWriter, r *http.Request, folderID string) {
	t.createList(w, r, "", folderID)
}

func (t *Twin) handleCreateFolderlessList(w http.ResponseWriter, r *http.Request, spaceID string) {
	t.createList(w, r, spaceID, "")
}

func (t *Twin) createList(w http.ResponseWriter, r *http.Request, spaceID, folderID string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeClickUpError(w, http.StatusBadRequest, "Invalid JSON body", "INPUT_001")
		return
	}
	name := saasutil.StringParam(body, "name")
	if name == "" {
		writeClickUpError(w, http.StatusBadRequest, "List name required", "SUBCAT_002")
		return
	}

	t.mu.Lock()
	ctx := r.Context()

	var sp Space
	folderRef := FolderRef{ID: "", Name: "hidden", Hidden: true, Access: true}
	if folderID != "" {
		var f Folder
		if err := t.repo.Get(ctx, "folder", folderID, &f); errors.Is(err, store.ErrNotFound) {
			t.mu.Unlock()
			writeClickUpError(w, http.StatusNotFound, "Folder not found", "CAT_001")
			return
		} else if err != nil {
			t.mu.Unlock()
			writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
			return
		}
		spaceID = f.SpaceID
		folderRef = FolderRef{ID: f.ID, Name: f.Name, Hidden: f.Hidden, Access: true}
	}
	if err := t.repo.Get(ctx, "space", spaceID, &sp); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "Space not found", "PROJ_001")
		return
	} else if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	duePtr, err := epochMillisPtrFromAny(body["due_date"])
	if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusBadRequest, err.Error(), "INPUT_001")
		return
	}
	dueDT, _ := body["due_date_time"].(bool)

	var listPrio *ListPriority
	if rawPrio, ok := body["priority"]; ok && rawPrio != nil {
		if p, valid, err := priorityFromAny(rawPrio); err == nil && valid && p != nil {
			listPrio = &ListPriority{Priority: p.Priority, Color: p.Color}
		}
	}
	var assignee *User
	if aid, ok := intFromAny(body["assignee"]); ok && aid > 0 {
		u := t.resolveUserLocked(ctx, aid)
		assignee = &u
	}
	var listSt *ListStatus
	if stName := saasutil.StringParam(body, "status"); stName != "" {
		listSt = &ListStatus{Status: stName, Color: "#4194f6"}
	}

	t.seq++
	lst := List{
		ID:              t.nextNumericID("901"),
		TeamID:          sp.TeamID,
		SpaceID:         sp.ID,
		FolderID:        folderID,
		Name:            name,
		OrderIndex:      int(t.seq),
		Content:         saasutil.StringParam(body, "content"),
		Status:          listSt,
		Priority:        listPrio,
		Assignee:        assignee,
		TaskCount:       0,
		DueDate:         duePtr,
		DueDateTime:     dueDT,
		Folder:          folderRef,
		Space:           SpaceRef{ID: sp.ID, Name: sp.Name, Access: true},
		Archived:        false,
		Statuses:        sp.Statuses,
		PermissionLevel: "create",
	}

	if err := t.repo.Put(ctx, "list", lst.ID, lst); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	t.dispatchEventLocked(ctx, sp.TeamID, "listCreated", map[string]any{
		"space_id":  sp.ID,
		"folder_id": folderID,
		"list_id":   lst.ID,
	})
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, lst)
}

func (t *Twin) handleGetList(w http.ResponseWriter, r *http.Request, listID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var lst List
	if err := t.repo.Get(ctx, "list", listID, &lst); errors.Is(err, store.ErrNotFound) {
		writeClickUpError(w, http.StatusNotFound, "List not found", "SUBCAT_001")
		return
	} else if err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	lst.TaskCount = t.countTasksInListLocked(ctx, lst.ID)
	saasutil.WriteJSON(w, http.StatusOK, lst)
}

func (t *Twin) handleUpdateList(w http.ResponseWriter, r *http.Request, listID string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeClickUpError(w, http.StatusBadRequest, "Invalid JSON body", "INPUT_001")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var lst List
	if err := t.repo.Get(ctx, "list", listID, &lst); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "List not found", "SUBCAT_001")
		return
	} else if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	if v, ok := body["name"].(string); ok {
		v = strings.TrimSpace(v)
		if v == "" {
			t.mu.Unlock()
			writeClickUpError(w, http.StatusBadRequest, "List name cannot be empty", "SUBCAT_002")
			return
		}
		lst.Name = v
	}
	if v, ok := body["content"].(string); ok {
		lst.Content = v
	}
	if rawDue, exists := body["due_date"]; exists {
		duePtr, err := epochMillisPtrFromAny(rawDue)
		if err != nil {
			t.mu.Unlock()
			writeClickUpError(w, http.StatusBadRequest, err.Error(), "INPUT_001")
			return
		}
		lst.DueDate = duePtr
	}
	if v, ok := body["due_date_time"].(bool); ok {
		lst.DueDateTime = v
	}
	if rawPrio, exists := body["priority"]; exists {
		if rawPrio == nil {
			lst.Priority = nil
		} else if p, valid, err := priorityFromAny(rawPrio); err == nil && valid && p != nil {
			lst.Priority = &ListPriority{Priority: p.Priority, Color: p.Color}
		}
	}
	if rawAssignee, exists := body["assignee"]; exists {
		if rawAssignee == nil {
			lst.Assignee = nil
		} else if aid, ok := intFromAny(rawAssignee); ok && aid > 0 {
			u := t.resolveUserLocked(ctx, aid)
			lst.Assignee = &u
		}
	}
	if unset, ok := body["unset_status"].(bool); ok && unset {
		lst.Status = nil
	} else if stName, ok := body["status"].(string); ok && strings.TrimSpace(stName) != "" {
		lst.Status = &ListStatus{Status: strings.TrimSpace(stName), Color: "#4194f6"}
	}
	if v, ok := body["archived"].(bool); ok {
		lst.Archived = v
	}

	if err := t.repo.Put(ctx, "list", lst.ID, lst); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	lst.TaskCount = t.countTasksInListLocked(ctx, lst.ID)
	t.dispatchEventLocked(ctx, lst.TeamID, "listUpdated", map[string]any{
		"space_id":  lst.SpaceID,
		"folder_id": lst.FolderID,
		"list_id":   lst.ID,
	})
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, lst)
}

func (t *Twin) handleDeleteList(w http.ResponseWriter, r *http.Request, listID string) {
	t.mu.Lock()
	ctx := r.Context()
	var lst List
	if err := t.repo.Get(ctx, "list", listID, &lst); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "List not found", "SUBCAT_001")
		return
	} else if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	if _, err := t.repo.Delete(ctx, "list", listID); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	t.dispatchEventLocked(ctx, lst.TeamID, "listDeleted", map[string]any{
		"space_id":  lst.SpaceID,
		"folder_id": lst.FolderID,
		"list_id":   listID,
	})
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{})
}

// --- Task Handlers ---

func (t *Twin) routeTask(w http.ResponseWriter, r *http.Request, rest []string, cred saasutil.Credential) {
	switch len(rest) {
	case 1:
		taskID := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetTask(w, r, taskID)
		case http.MethodPut:
			t.handleUpdateTask(w, r, taskID, cred)
		case http.MethodDelete:
			t.handleDeleteTask(w, r, taskID)
		default:
			writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
		}
	case 2:
		taskID := rest[0]
		switch rest[1] {
		case "comment":
			switch r.Method {
			case http.MethodGet:
				t.handleListTaskComments(w, r, taskID)
			case http.MethodPost:
				t.handleCreateTaskComment(w, r, taskID, cred)
			default:
				writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
			}
		case "checklist":
			if r.Method != http.MethodPost {
				writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
				return
			}
			t.handleCreateChecklist(w, r, taskID, cred)
		default:
			writeClickUpError(w, http.StatusNotFound, "Route not found", "APP_001")
		}
	case 3:
		if rest[1] == "field" && r.Method == http.MethodPost {
			t.handleSetCustomFieldValue(w, r, rest[0], rest[2])
			return
		}
		writeClickUpError(w, http.StatusNotFound, "Route not found", "APP_001")
	default:
		writeClickUpError(w, http.StatusNotFound, "Route not found", "APP_001")
	}
}

func (t *Twin) handleListTasks(w http.ResponseWriter, r *http.Request, listID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var lst List
	if err := t.repo.Get(ctx, "list", listID, &lst); errors.Is(err, store.ErrNotFound) {
		writeClickUpError(w, http.StatusNotFound, "List not found", "SUBCAT_001")
		return
	} else if err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	tasks, lastPage, err := t.queryTasksLocked(ctx, r, lst.TeamID, listID)
	if err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"tasks":     tasks,
		"last_page": lastPage,
	})
}

func (t *Twin) handleListTeamTasks(w http.ResponseWriter, r *http.Request, teamID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, ok, err := t.getTeamLocked(ctx, teamID); err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	} else if !ok {
		writeClickUpError(w, http.StatusNotFound, "Team not found", "TEAM_001")
		return
	}

	tasks, lastPage, err := t.queryTasksLocked(ctx, r, teamID, "")
	if err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"tasks":     tasks,
		"last_page": lastPage,
	})
}

func (t *Twin) queryTasksLocked(ctx context.Context, r *http.Request, teamID, fixedListID string) ([]Task, bool, error) {
	recs, err := t.repo.List(ctx, "task")
	if err != nil {
		return nil, true, err
	}

	q := r.URL.Query()
	wantArchived := parseBoolQuery(r, "archived", false)
	includeClosed := parseBoolQuery(r, "include_closed", false)
	includeSubtasks := parseBoolQuery(r, "subtasks", false)
	statuses := collectQueryValues(q, "statuses[]", "statuses")
	assignees := collectQueryValues(q, "assignees[]", "assignees")
	tags := collectQueryValues(q, "tags[]", "tags")
	spaceIDs := collectQueryValues(q, "space_ids[]", "space_ids")
	folderIDs := collectQueryValues(q, "project_ids[]", "project_ids", "folder_ids[]", "folder_ids")
	listIDs := collectQueryValues(q, "list_ids[]", "list_ids")

	statusSet := toLowerSet(statuses)
	assigneeSet := toLowerSet(assignees)
	tagSet := toLowerSet(tags)
	spaceSet := toSet(spaceIDs)
	folderSet := toSet(folderIDs)
	listSet := toSet(listIDs)

	filtered := make([]Task, 0)
	for _, rec := range recs {
		var tk Task
		if err := json.Unmarshal(rec.Payload, &tk); err != nil {
			continue
		}
		if teamID != "" && tk.TeamID != teamID {
			continue
		}
		if fixedListID != "" && tk.List.ID != fixedListID {
			continue
		}
		if tk.Archived != wantArchived {
			continue
		}
		if !includeSubtasks && tk.Parent != nil && *tk.Parent != "" {
			continue
		}
		if len(spaceSet) > 0 && !spaceSet[tk.Space.ID] {
			continue
		}
		if len(folderSet) > 0 && !folderSet[tk.Folder.ID] {
			continue
		}
		if len(listSet) > 0 && !listSet[tk.List.ID] {
			continue
		}
		if len(statusSet) > 0 {
			if !statusSet[strings.ToLower(tk.Status.Status)] {
				continue
			}
		} else if !includeClosed && isClosedStatus(tk.Status) {
			continue
		}
		if len(assigneeSet) > 0 {
			matched := false
			for _, a := range tk.Assignees {
				if assigneeSet[strconv.Itoa(a.ID)] {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if len(tagSet) > 0 {
			matched := false
			for _, tg := range tk.Tags {
				if tagSet[strings.ToLower(tg.Name)] {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		t.hydrateTaskLocked(ctx, &tk)
		filtered = append(filtered, tk)
	}

	orderBy := strings.ToLower(strings.TrimSpace(q.Get("order_by")))
	reverse := parseBoolQuery(r, "reverse", false)
	if orderBy != "" {
		sort.SliceStable(filtered, func(i, j int) bool {
			var less bool
			switch orderBy {
			case "id":
				less = filtered[i].ID < filtered[j].ID
			case "created":
				less = filtered[i].DateCreated < filtered[j].DateCreated
			case "updated":
				less = filtered[i].DateUpdated < filtered[j].DateUpdated
			case "due_date":
				di, dj := "", ""
				if filtered[i].DueDate != nil {
					di = *filtered[i].DueDate
				}
				if filtered[j].DueDate != nil {
					dj = *filtered[j].DueDate
				}
				less = di < dj
			default:
				less = filtered[i].OrderIndex < filtered[j].OrderIndex
			}
			if reverse {
				return !less
			}
			return less
		})
	}

	page := saasutil.IntQuery(r, "page", 0, 10000)
	limit := saasutil.IntQuery(r, "limit", defaultTaskPageSize, defaultTaskPageSize)
	if limit <= 0 {
		limit = defaultTaskPageSize
	}
	slice, hasMore := saasutil.PaginateSlice(filtered, page*limit, limit)
	return slice, !hasMore, nil
}

func (t *Twin) handleCreateTask(w http.ResponseWriter, r *http.Request, listID string, cred saasutil.Credential) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeClickUpError(w, http.StatusBadRequest, "Invalid JSON body", "INPUT_001")
		return
	}
	name := saasutil.StringParam(body, "name")
	if name == "" {
		writeClickUpError(w, http.StatusBadRequest, "Task name invalid", "ITEM_001")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var lst List
	if err := t.repo.Get(ctx, "list", listID, &lst); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "List not found", "SUBCAT_001")
		return
	} else if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	desc := saasutil.StringParam(body, "description")
	if desc == "" {
		desc = saasutil.StringParam(body, "markdown_description")
	}

	statuses := t.statusesForListLocked(ctx, lst)
	st := resolveStatus(saasutil.StringParam(body, "status"), statuses)

	var prio *TaskPriority
	if rawPrio, exists := body["priority"]; exists && rawPrio != nil {
		p, ok, err := priorityFromAny(rawPrio)
		if err != nil || !ok {
			t.mu.Unlock()
			writeClickUpError(w, http.StatusBadRequest, "Invalid priority", "INPUT_001")
			return
		}
		prio = p
	}

	duePtr, err := epochMillisPtrFromAny(body["due_date"])
	if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusBadRequest, err.Error(), "INPUT_001")
		return
	}
	dueDT, _ := body["due_date_time"].(bool)

	startPtr, err := epochMillisPtrFromAny(body["start_date"])
	if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusBadRequest, err.Error(), "INPUT_001")
		return
	}
	startDT, _ := body["start_date_time"].(bool)

	var timeEst *int64
	if rawTE, exists := body["time_estimate"]; exists {
		te, ok := int64PtrFromAny(rawTE)
		if !ok {
			t.mu.Unlock()
			writeClickUpError(w, http.StatusBadRequest, "Invalid time_estimate", "INPUT_001")
			return
		}
		timeEst = te
	}

	creator := t.userFromCredentialLocked(ctx, cred)
	assignees := make([]User, 0)
	if rawAssignees, ok := body["assignees"].([]any); ok {
		seen := make(map[int]bool, len(rawAssignees))
		for _, a := range rawAssignees {
			if uid, ok := intFromAny(a); ok && uid > 0 && !seen[uid] {
				seen[uid] = true
				assignees = append(assignees, t.resolveUserLocked(ctx, uid))
			}
		}
	}

	tags := parseTagsAny(body["tags"], creator.ID)
	customFields := parseCustomFieldsAny(body["custom_fields"])

	var parentPtr *string
	if p := saasutil.StringParam(body, "parent"); p != "" {
		parentPtr = &p
	}

	now := nowMillisStr()
	var dateClosed, dateDone *string
	if isClosedStatus(st) {
		closed := now
		dateClosed = &closed
		dateDone = &closed
	}

	t.seq++
	taskID := saasutil.RandomID("86a", 4)
	tk := Task{
		ID:            taskID,
		CustomID:      nil,
		Name:          name,
		TextContent:   desc,
		Description:   desc,
		Status:        st,
		OrderIndex:    fmt.Sprintf("%d.0000000", t.seq),
		DateCreated:   now,
		DateUpdated:   now,
		DateClosed:    dateClosed,
		DateDone:      dateDone,
		Archived:      false,
		Creator:       creator,
		Assignees:     assignees,
		Watchers:      []User{},
		Checklists:    []Checklist{},
		Tags:          tags,
		Parent:        parentPtr,
		Priority:      prio,
		DueDate:       duePtr,
		DueDateTime:   dueDT,
		StartDate:     startPtr,
		StartDateTime: startDT,
		TimeEstimate:  timeEst,
		CustomFields:  customFields,
		TeamID:        lst.TeamID,
		URL:           fmt.Sprintf("https://clickup.%s/t/%s", t.tld, taskID),
		List:          ListRef{ID: lst.ID, Name: lst.Name, Access: true},
		Project:       lst.Folder,
		Folder:        lst.Folder,
		Space:         SpaceRef{ID: lst.SpaceID},
	}

	if err := t.repo.Put(ctx, "task", tk.ID, tk); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	t.dispatchEventLocked(ctx, tk.TeamID, "taskCreated", map[string]any{
		"task_id":   tk.ID,
		"list_id":   tk.List.ID,
		"folder_id": tk.Folder.ID,
		"space_id":  tk.Space.ID,
		"history_items": []map[string]any{
			{
				"id":    store.NewUUIDv7(),
				"type":  1,
				"date":  now,
				"field": "task",
				"user":  creator,
			},
		},
	})
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, tk)
}

func (t *Twin) handleGetTask(w http.ResponseWriter, r *http.Request, taskID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var tk Task
	if err := t.repo.Get(ctx, "task", taskID, &tk); errors.Is(err, store.ErrNotFound) {
		writeClickUpError(w, http.StatusNotFound, "Task not found", "ITEM_013")
		return
	} else if err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	t.hydrateTaskLocked(ctx, &tk)
	saasutil.WriteJSON(w, http.StatusOK, tk)
}

func (t *Twin) handleUpdateTask(w http.ResponseWriter, r *http.Request, taskID string, cred saasutil.Credential) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeClickUpError(w, http.StatusBadRequest, "Invalid JSON body", "INPUT_001")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var tk Task
	if err := t.repo.Get(ctx, "task", taskID, &tk); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "Task not found", "ITEM_013")
		return
	} else if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	actor := t.userFromCredentialLocked(ctx, cred)
	now := nowMillisStr()
	extraEvents := make([]string, 0, 4)

	if v, ok := body["name"].(string); ok {
		v = strings.TrimSpace(v)
		if v == "" {
			t.mu.Unlock()
			writeClickUpError(w, http.StatusBadRequest, "Task name cannot be empty", "ITEM_001")
			return
		}
		tk.Name = v
	}
	if v, ok := body["description"].(string); ok {
		tk.Description = v
		tk.TextContent = v
	}
	if v, ok := body["markdown_description"].(string); ok {
		tk.Description = v
		tk.TextContent = v
	}
	if v, ok := body["status"].(string); ok && strings.TrimSpace(v) != "" {
		var lst List
		var available []Status
		if err := t.repo.Get(ctx, "list", tk.List.ID, &lst); err == nil {
			available = t.statusesForListLocked(ctx, lst)
		}
		newSt := resolveStatus(v, available)
		if !strings.EqualFold(newSt.Status, tk.Status.Status) {
			extraEvents = append(extraEvents, "taskStatusUpdated")
		}
		tk.Status = newSt
		if isClosedStatus(newSt) {
			closed := now
			tk.DateClosed = &closed
			tk.DateDone = &closed
		} else {
			tk.DateClosed = nil
			tk.DateDone = nil
		}
	}
	if rawPrio, exists := body["priority"]; exists {
		p, ok, err := priorityFromAny(rawPrio)
		if err != nil || !ok {
			t.mu.Unlock()
			writeClickUpError(w, http.StatusBadRequest, "Invalid priority", "INPUT_001")
			return
		}
		tk.Priority = p
		extraEvents = append(extraEvents, "taskPriorityUpdated")
	}
	if rawDue, exists := body["due_date"]; exists {
		duePtr, err := epochMillisPtrFromAny(rawDue)
		if err != nil {
			t.mu.Unlock()
			writeClickUpError(w, http.StatusBadRequest, err.Error(), "INPUT_001")
			return
		}
		tk.DueDate = duePtr
		extraEvents = append(extraEvents, "taskDueDateUpdated")
	}
	if v, ok := body["due_date_time"].(bool); ok {
		tk.DueDateTime = v
	}
	if rawStart, exists := body["start_date"]; exists {
		startPtr, err := epochMillisPtrFromAny(rawStart)
		if err != nil {
			t.mu.Unlock()
			writeClickUpError(w, http.StatusBadRequest, err.Error(), "INPUT_001")
			return
		}
		tk.StartDate = startPtr
	}
	if v, ok := body["start_date_time"].(bool); ok {
		tk.StartDateTime = v
	}
	if rawTE, exists := body["time_estimate"]; exists {
		te, ok := int64PtrFromAny(rawTE)
		if !ok {
			t.mu.Unlock()
			writeClickUpError(w, http.StatusBadRequest, "Invalid time_estimate", "INPUT_001")
			return
		}
		tk.TimeEstimate = te
	}
	if rawAssignees, exists := body["assignees"]; exists && rawAssignees != nil {
		switch av := rawAssignees.(type) {
		case map[string]any:
			// Official ClickUp PUT format: {"add": [1002], "rem": [1001]}
			remSet := make(map[int]bool)
			if remList, ok := av["rem"].([]any); ok {
				for _, r := range remList {
					if uid, ok := intFromAny(r); ok {
						remSet[uid] = true
					}
				}
			}
			kept := make([]User, 0, len(tk.Assignees))
			seen := make(map[int]bool)
			for _, existing := range tk.Assignees {
				if !remSet[existing.ID] && !seen[existing.ID] {
					seen[existing.ID] = true
					kept = append(kept, existing)
				}
			}
			if addList, ok := av["add"].([]any); ok {
				for _, a := range addList {
					if uid, ok := intFromAny(a); ok && uid > 0 && !seen[uid] {
						seen[uid] = true
						kept = append(kept, t.resolveUserLocked(ctx, uid))
					}
				}
			}
			tk.Assignees = kept
			extraEvents = append(extraEvents, "taskAssigneeUpdated")
		case []any:
			// Convenience direct array replacement
			next := make([]User, 0, len(av))
			seen := make(map[int]bool)
			for _, a := range av {
				if uid, ok := intFromAny(a); ok && uid > 0 && !seen[uid] {
					seen[uid] = true
					next = append(next, t.resolveUserLocked(ctx, uid))
				}
			}
			tk.Assignees = next
			extraEvents = append(extraEvents, "taskAssigneeUpdated")
		}
	}
	if rawTags, exists := body["tags"]; exists {
		tk.Tags = parseTagsAny(rawTags, actor.ID)
		extraEvents = append(extraEvents, "taskTagUpdated")
	}
	if rawCF, exists := body["custom_fields"]; exists {
		incoming := parseCustomFieldsAny(rawCF)
		tk.CustomFields = mergeCustomFields(tk.CustomFields, incoming)
	}
	if v, ok := body["archived"].(bool); ok {
		tk.Archived = v
	}
	if rawParent, exists := body["parent"]; exists {
		if rawParent == nil {
			tk.Parent = nil
		} else if ps, ok := rawParent.(string); ok {
			ps = strings.TrimSpace(ps)
			if ps == "" {
				tk.Parent = nil
			} else {
				tk.Parent = &ps
			}
		}
	}

	tk.DateUpdated = now
	if err := t.repo.Put(ctx, "task", tk.ID, tk); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	t.hydrateTaskLocked(ctx, &tk)

	eventPayload := map[string]any{
		"task_id":   tk.ID,
		"list_id":   tk.List.ID,
		"folder_id": tk.Folder.ID,
		"space_id":  tk.Space.ID,
		"history_items": []map[string]any{
			{
				"id":    store.NewUUIDv7(),
				"type":  1,
				"date":  now,
				"field": "task",
				"user":  actor,
			},
		},
	}
	t.dispatchEventLocked(ctx, tk.TeamID, "taskUpdated", eventPayload)
	for _, ev := range extraEvents {
		t.dispatchEventLocked(ctx, tk.TeamID, ev, eventPayload)
	}
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, tk)
}

func (t *Twin) handleSetCustomFieldValue(w http.ResponseWriter, r *http.Request, taskID, fieldID string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeClickUpError(w, http.StatusBadRequest, "Invalid JSON body", "INPUT_001")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var tk Task
	if err := t.repo.Get(ctx, "task", taskID, &tk); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "Task not found", "ITEM_013")
		return
	} else if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	tk.CustomFields = mergeCustomFields(tk.CustomFields, []CustomField{
		{ID: fieldID, Value: body["value"]},
	})
	tk.DateUpdated = nowMillisStr()
	if err := t.repo.Put(ctx, "task", tk.ID, tk); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	t.dispatchEventLocked(ctx, tk.TeamID, "taskUpdated", map[string]any{
		"task_id":   tk.ID,
		"list_id":   tk.List.ID,
		"folder_id": tk.Folder.ID,
		"space_id":  tk.Space.ID,
	})
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{})
}

func (t *Twin) handleDeleteTask(w http.ResponseWriter, r *http.Request, taskID string) {
	t.mu.Lock()
	ctx := r.Context()
	var tk Task
	if err := t.repo.Get(ctx, "task", taskID, &tk); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "Task not found", "ITEM_013")
		return
	} else if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	if _, err := t.repo.Delete(ctx, "task", taskID); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	// Clean up associated comments and checklists.
	if recs, err := t.repo.List(ctx, "comment"); err == nil {
		prefix := taskID + "/"
		for _, rec := range recs {
			if strings.HasPrefix(rec.Key, prefix) {
				_, _ = t.repo.Delete(ctx, "comment", rec.Key)
			}
		}
	}
	if recs, err := t.repo.List(ctx, "checklist"); err == nil {
		for _, rec := range recs {
			var cl Checklist
			if json.Unmarshal(rec.Payload, &cl) == nil && cl.TaskID == taskID {
				_, _ = t.repo.Delete(ctx, "checklist", cl.ID)
			}
		}
	}

	t.dispatchEventLocked(ctx, tk.TeamID, "taskDeleted", map[string]any{
		"task_id":   tk.ID,
		"list_id":   tk.List.ID,
		"folder_id": tk.Folder.ID,
		"space_id":  tk.Space.ID,
	})
	t.mu.Unlock()

	w.WriteHeader(http.StatusNoContent)
}

// --- Comment Handlers ---

func (t *Twin) routeComment(w http.ResponseWriter, r *http.Request, rest []string, _ saasutil.Credential) {
	if len(rest) != 1 {
		writeClickUpError(w, http.StatusNotFound, "Route not found", "APP_001")
		return
	}
	commentID := rest[0]
	switch r.Method {
	case http.MethodPut:
		t.handleUpdateComment(w, r, commentID)
	case http.MethodDelete:
		t.handleDeleteComment(w, r, commentID)
	default:
		writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
	}
}

func (t *Twin) handleListTaskComments(w http.ResponseWriter, r *http.Request, taskID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var tk Task
	if err := t.repo.Get(ctx, "task", taskID, &tk); errors.Is(err, store.ErrNotFound) {
		writeClickUpError(w, http.StatusNotFound, "Task not found", "ITEM_013")
		return
	} else if err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	recs, err := t.repo.List(ctx, "comment")
	if err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	prefix := taskID + "/"
	comments := make([]Comment, 0)
	for _, rec := range recs {
		if !strings.HasPrefix(rec.Key, prefix) {
			continue
		}
		var c Comment
		if err := json.Unmarshal(rec.Payload, &c); err == nil {
			comments = append(comments, c)
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"comments": comments})
}

func (t *Twin) handleCreateTaskComment(w http.ResponseWriter, r *http.Request, taskID string, cred saasutil.Credential) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeClickUpError(w, http.StatusBadRequest, "Invalid JSON body", "INPUT_001")
		return
	}
	text := saasutil.StringParam(body, "comment_text")
	if text == "" {
		writeClickUpError(w, http.StatusBadRequest, "Comment text is required", "COMMENT_001")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var tk Task
	if err := t.repo.Get(ctx, "task", taskID, &tk); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "Task not found", "ITEM_013")
		return
	} else if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	author := t.userFromCredentialLocked(ctx, cred)
	var assignee *User
	var assignedBy *User
	if aid, ok := intFromAny(body["assignee"]); ok && aid > 0 {
		u := t.resolveUserLocked(ctx, aid)
		assignee = &u
		assignedBy = &author
	}

	nowInt := nowMillisInt()
	nowStr := strconv.FormatInt(nowInt, 10)
	cid := t.nextNumericID("c")
	histID := store.NewUUIDv7()

	c := Comment{
		ID:          cid,
		TaskID:      taskID,
		Comment:     []CommentBlock{{Text: text}},
		CommentText: text,
		User:        author,
		Resolved:    false,
		Assignee:    assignee,
		AssignedBy:  assignedBy,
		Reactions:   []any{},
		Date:        nowStr,
	}
	if err := t.repo.Put(ctx, "comment", commentKey(taskID, cid), c); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	t.dispatchEventLocked(ctx, tk.TeamID, "taskCommentPosted", map[string]any{
		"task_id":   tk.ID,
		"list_id":   tk.List.ID,
		"folder_id": tk.Folder.ID,
		"space_id":  tk.Space.ID,
		"history_items": []map[string]any{
			{
				"id":      histID,
				"type":    1,
				"date":    nowStr,
				"field":   "comment",
				"user":    author,
				"comment": c,
			},
		},
	})
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"id":      cid,
		"hist_id": histID,
		"date":    nowInt,
	})
}

func (t *Twin) handleUpdateComment(w http.ResponseWriter, r *http.Request, commentID string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeClickUpError(w, http.StatusBadRequest, "Invalid JSON body", "INPUT_001")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	recs, err := t.repo.List(ctx, "comment")
	if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	for _, rec := range recs {
		var c Comment
		if json.Unmarshal(rec.Payload, &c) != nil || c.ID != commentID {
			continue
		}
		if txt, ok := body["comment_text"].(string); ok {
			txt = strings.TrimSpace(txt)
			if txt == "" {
				t.mu.Unlock()
				writeClickUpError(w, http.StatusBadRequest, "Comment text cannot be empty", "COMMENT_001")
				return
			}
			c.CommentText = txt
			c.Comment = []CommentBlock{{Text: txt}}
		}
		if v, ok := body["resolved"].(bool); ok {
			c.Resolved = v
		}
		if err := t.repo.Put(ctx, "comment", rec.Key, c); err != nil {
			t.mu.Unlock()
			writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
			return
		}
		var tk Task
		if t.repo.Get(ctx, "task", c.TaskID, &tk) == nil {
			t.dispatchEventLocked(ctx, tk.TeamID, "taskCommentUpdated", map[string]any{
				"task_id":   tk.ID,
				"list_id":   tk.List.ID,
				"folder_id": tk.Folder.ID,
				"space_id":  tk.Space.ID,
			})
		}
		t.mu.Unlock()
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{})
		return
	}
	t.mu.Unlock()
	writeClickUpError(w, http.StatusNotFound, "Comment not found", "COMMENT_002")
}

func (t *Twin) handleDeleteComment(w http.ResponseWriter, r *http.Request, commentID string) {
	t.mu.Lock()
	ctx := r.Context()
	recs, err := t.repo.List(ctx, "comment")
	if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	for _, rec := range recs {
		var c Comment
		if json.Unmarshal(rec.Payload, &c) == nil && c.ID == commentID {
			_, _ = t.repo.Delete(ctx, "comment", rec.Key)
			t.mu.Unlock()
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{})
			return
		}
	}
	t.mu.Unlock()
	writeClickUpError(w, http.StatusNotFound, "Comment not found", "COMMENT_002")
}

// --- Checklist Handlers ---

func (t *Twin) routeChecklist(w http.ResponseWriter, r *http.Request, rest []string, _ saasutil.Credential) {
	switch len(rest) {
	case 1:
		checklistID := rest[0]
		switch r.Method {
		case http.MethodPut:
			t.handleUpdateChecklist(w, r, checklistID)
		case http.MethodDelete:
			t.handleDeleteChecklist(w, r, checklistID)
		default:
			writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
		}
	case 2:
		if rest[1] != "checklist_item" {
			writeClickUpError(w, http.StatusNotFound, "Route not found", "APP_001")
			return
		}
		if r.Method != http.MethodPost {
			writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
			return
		}
		t.handleCreateChecklistItem(w, r, rest[0])
	case 3:
		if rest[1] != "checklist_item" {
			writeClickUpError(w, http.StatusNotFound, "Route not found", "APP_001")
			return
		}
		switch r.Method {
		case http.MethodPut:
			t.handleUpdateChecklistItem(w, r, rest[0], rest[2])
		case http.MethodDelete:
			t.handleDeleteChecklistItem(w, r, rest[0], rest[2])
		default:
			writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
		}
	default:
		writeClickUpError(w, http.StatusNotFound, "Route not found", "APP_001")
	}
}

func (t *Twin) handleCreateChecklist(w http.ResponseWriter, r *http.Request, taskID string, cred saasutil.Credential) {
	var req struct {
		Name string `json:"name"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeClickUpError(w, http.StatusBadRequest, "Invalid JSON body", "INPUT_001")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeClickUpError(w, http.StatusBadRequest, "Checklist name required", "CHKLST_003")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var tk Task
	if err := t.repo.Get(ctx, "task", taskID, &tk); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "Task not found", "ITEM_013")
		return
	} else if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	existing := t.listChecklistsForTaskLocked(ctx, taskID)
	actor := t.userFromCredentialLocked(ctx, cred)
	cl := Checklist{
		ID:          store.NewUUIDv7(),
		TaskID:      taskID,
		Name:        req.Name,
		DateCreated: nowMillisStr(),
		OrderIndex:  len(existing),
		Creator:     actor.ID,
		Resolved:    0,
		Unresolved:  0,
		Items:       []ChecklistItem{},
	}
	if err := t.repo.Put(ctx, "checklist", cl.ID, cl); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"checklist": cl})
}

func (t *Twin) handleUpdateChecklist(w http.ResponseWriter, r *http.Request, checklistID string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeClickUpError(w, http.StatusBadRequest, "Invalid JSON body", "INPUT_001")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var cl Checklist
	if err := t.repo.Get(ctx, "checklist", checklistID, &cl); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "Checklist not found", "CHKLST_001")
		return
	} else if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	if v, ok := body["name"].(string); ok && strings.TrimSpace(v) != "" {
		cl.Name = strings.TrimSpace(v)
	}
	if pos, ok := intFromAny(body["position"]); ok && pos >= 0 {
		cl.OrderIndex = pos
	}
	recomputeChecklistCounts(&cl)
	if err := t.repo.Put(ctx, "checklist", cl.ID, cl); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"checklist": cl})
}

func (t *Twin) handleDeleteChecklist(w http.ResponseWriter, r *http.Request, checklistID string) {
	t.mu.Lock()
	deleted, err := t.repo.Delete(r.Context(), "checklist", checklistID)
	t.mu.Unlock()
	if err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	if !deleted {
		writeClickUpError(w, http.StatusNotFound, "Checklist not found", "CHKLST_001")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{})
}

func (t *Twin) handleCreateChecklistItem(w http.ResponseWriter, r *http.Request, checklistID string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeClickUpError(w, http.StatusBadRequest, "Invalid JSON body", "INPUT_001")
		return
	}
	name := saasutil.StringParam(body, "name")
	if name == "" {
		writeClickUpError(w, http.StatusBadRequest, "Checklist item name required", "CHKLST_004")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var cl Checklist
	if err := t.repo.Get(ctx, "checklist", checklistID, &cl); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "Checklist not found", "CHKLST_001")
		return
	} else if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	var assignee *User
	if aid, ok := intFromAny(body["assignee"]); ok && aid > 0 {
		u := t.resolveUserLocked(ctx, aid)
		assignee = &u
	}
	resolved, _ := body["resolved"].(bool)

	item := ChecklistItem{
		ID:          store.NewUUIDv7(),
		Name:        name,
		OrderIndex:  len(cl.Items),
		Assignee:    assignee,
		Resolved:    resolved,
		DateCreated: nowMillisStr(),
		Children:    []ChecklistItem{},
	}
	cl.Items = append(cl.Items, item)
	recomputeChecklistCounts(&cl)

	if err := t.repo.Put(ctx, "checklist", cl.ID, cl); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"checklist": cl})
}

func (t *Twin) handleUpdateChecklistItem(w http.ResponseWriter, r *http.Request, checklistID, itemID string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeClickUpError(w, http.StatusBadRequest, "Invalid JSON body", "INPUT_001")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var cl Checklist
	if err := t.repo.Get(ctx, "checklist", checklistID, &cl); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "Checklist not found", "CHKLST_001")
		return
	} else if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	found := false
	for i := range cl.Items {
		if cl.Items[i].ID != itemID {
			continue
		}
		found = true
		if v, ok := body["name"].(string); ok {
			v = strings.TrimSpace(v)
			if v == "" {
				t.mu.Unlock()
				writeClickUpError(w, http.StatusBadRequest, "Checklist item name cannot be empty", "CHKLST_004")
				return
			}
			cl.Items[i].Name = v
		}
		if v, ok := body["resolved"].(bool); ok {
			cl.Items[i].Resolved = v
		}
		if rawAssignee, exists := body["assignee"]; exists {
			if rawAssignee == nil {
				cl.Items[i].Assignee = nil
			} else if aid, ok := intFromAny(rawAssignee); ok && aid > 0 {
				u := t.resolveUserLocked(ctx, aid)
				cl.Items[i].Assignee = &u
			}
		}
		if rawParent, exists := body["parent"]; exists {
			if rawParent == nil {
				cl.Items[i].Parent = nil
			} else if ps, ok := rawParent.(string); ok {
				if strings.TrimSpace(ps) == "" {
					cl.Items[i].Parent = nil
				} else {
					cl.Items[i].Parent = &ps
				}
			}
		}
		break
	}
	if !found {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "Checklist item not found", "CHKLST_002")
		return
	}

	recomputeChecklistCounts(&cl)
	if err := t.repo.Put(ctx, "checklist", cl.ID, cl); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"checklist": cl})
}

func (t *Twin) handleDeleteChecklistItem(w http.ResponseWriter, r *http.Request, checklistID, itemID string) {
	t.mu.Lock()
	ctx := r.Context()
	var cl Checklist
	if err := t.repo.Get(ctx, "checklist", checklistID, &cl); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "Checklist not found", "CHKLST_001")
		return
	} else if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	next := make([]ChecklistItem, 0, len(cl.Items))
	found := false
	for _, it := range cl.Items {
		if it.ID == itemID {
			found = true
			continue
		}
		next = append(next, it)
	}
	if !found {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "Checklist item not found", "CHKLST_002")
		return
	}

	cl.Items = next
	recomputeChecklistCounts(&cl)
	if err := t.repo.Put(ctx, "checklist", cl.ID, cl); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{})
}

// --- Webhook Handlers ---

func (t *Twin) routeWebhook(w http.ResponseWriter, r *http.Request, rest []string) {
	if len(rest) != 1 {
		writeClickUpError(w, http.StatusNotFound, "Route not found", "APP_001")
		return
	}
	webhookID := rest[0]
	switch r.Method {
	case http.MethodPut:
		t.handleUpdateWebhook(w, r, webhookID)
	case http.MethodDelete:
		t.handleDeleteWebhook(w, r, webhookID)
	default:
		writeClickUpError(w, http.StatusMethodNotAllowed, "Method not allowed", "APP_002")
	}
}

func (t *Twin) handleListWebhooks(w http.ResponseWriter, r *http.Request, teamID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, ok, err := t.getTeamLocked(ctx, teamID); err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	} else if !ok {
		writeClickUpError(w, http.StatusNotFound, "Team not found", "TEAM_001")
		return
	}

	recs, err := t.repo.List(ctx, "webhook")
	if err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	hooks := make([]Webhook, 0)
	for _, rec := range recs {
		var wh Webhook
		if err := json.Unmarshal(rec.Payload, &wh); err == nil && wh.TeamID == teamID {
			hooks = append(hooks, wh)
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"webhooks": hooks})
}

func (t *Twin) handleCreateWebhook(w http.ResponseWriter, r *http.Request, teamID string, cred saasutil.Credential) {
	var req struct {
		Endpoint string   `json:"endpoint"`
		Events   []string `json:"events"`
		SpaceID  *string  `json:"space_id"`
		FolderID *string  `json:"folder_id"`
		ListID   *string  `json:"list_id"`
		TaskID   *string  `json:"task_id"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeClickUpError(w, http.StatusBadRequest, "Invalid JSON body", "INPUT_001")
		return
	}
	req.Endpoint = strings.TrimSpace(req.Endpoint)
	if req.Endpoint == "" {
		writeClickUpError(w, http.StatusBadRequest, "Webhook endpoint is required", "WHK_002")
		return
	}
	if len(req.Events) == 0 {
		writeClickUpError(w, http.StatusBadRequest, "Webhook events are required", "WHK_003")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	if _, ok, err := t.getTeamLocked(ctx, teamID); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	} else if !ok {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "Team not found", "TEAM_001")
		return
	}

	actor := t.userFromCredentialLocked(ctx, cred)
	wh := Webhook{
		ID:       store.NewUUIDv7(),
		UserID:   actor.ID,
		TeamID:   teamID,
		Endpoint: req.Endpoint,
		ClientID: cred.ClientID,
		Events:   req.Events,
		TaskID:   req.TaskID,
		ListID:   req.ListID,
		FolderID: req.FolderID,
		SpaceID:  req.SpaceID,
		Health:   WebhookHealth{Status: "active", FailCount: 0},
		Secret:   saasutil.RandomID("", 32),
	}
	if err := t.repo.Put(ctx, "webhook", wh.ID, wh); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"id":      wh.ID,
		"webhook": wh,
	})
}

func (t *Twin) handleUpdateWebhook(w http.ResponseWriter, r *http.Request, webhookID string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeClickUpError(w, http.StatusBadRequest, "Invalid JSON body", "INPUT_001")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var wh Webhook
	if err := t.repo.Get(ctx, "webhook", webhookID, &wh); errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusNotFound, "Webhook not found", "WHK_001")
		return
	} else if err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}

	if v, ok := body["endpoint"].(string); ok {
		v = strings.TrimSpace(v)
		if v == "" {
			t.mu.Unlock()
			writeClickUpError(w, http.StatusBadRequest, "Webhook endpoint cannot be empty", "WHK_002")
			return
		}
		wh.Endpoint = v
	}
	if rawEvents, exists := body["events"]; exists {
		b, _ := json.Marshal(rawEvents)
		var evs []string
		if json.Unmarshal(b, &evs) == nil && len(evs) > 0 {
			wh.Events = evs
		}
	}
	if st, ok := body["status"].(string); ok && strings.TrimSpace(st) != "" {
		wh.Health.Status = strings.ToLower(strings.TrimSpace(st))
		if wh.Health.Status == "active" {
			wh.Health.FailCount = 0
		}
	}

	if err := t.repo.Put(ctx, "webhook", wh.ID, wh); err != nil {
		t.mu.Unlock()
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"id":      wh.ID,
		"webhook": wh,
	})
}

func (t *Twin) handleDeleteWebhook(w http.ResponseWriter, r *http.Request, webhookID string) {
	t.mu.Lock()
	deleted, err := t.repo.Delete(r.Context(), "webhook", webhookID)
	t.mu.Unlock()
	if err != nil {
		writeClickUpError(w, http.StatusInternalServerError, err.Error(), "APP_500")
		return
	}
	if !deleted {
		writeClickUpError(w, http.StatusNotFound, "Webhook not found", "WHK_001")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{})
}

// --- Outbound Webhook Dispatch ---

func (t *Twin) dispatchEventLocked(ctx context.Context, teamID, event string, details map[string]any) {
	recs, err := t.repo.List(ctx, "webhook")
	if err != nil || len(recs) == 0 {
		return
	}
	spaceID, _ := details["space_id"].(string)
	folderID, _ := details["folder_id"].(string)
	listID, _ := details["list_id"].(string)
	taskID, _ := details["task_id"].(string)

	for _, rec := range recs {
		var wh Webhook
		if err := json.Unmarshal(rec.Payload, &wh); err != nil {
			continue
		}
		if wh.TeamID != teamID {
			continue
		}
		if wh.Health.Status != "" && !strings.EqualFold(wh.Health.Status, "active") {
			continue
		}
		if !webhookMatchesEvent(wh.Events, event) {
			continue
		}
		if wh.SpaceID != nil && *wh.SpaceID != "" && *wh.SpaceID != spaceID {
			continue
		}
		if wh.FolderID != nil && *wh.FolderID != "" && *wh.FolderID != folderID {
			continue
		}
		if wh.ListID != nil && *wh.ListID != "" && *wh.ListID != listID {
			continue
		}
		if wh.TaskID != nil && *wh.TaskID != "" && *wh.TaskID != taskID {
			continue
		}

		payloadMap := map[string]any{
			"event":      event,
			"webhook_id": wh.ID,
		}
		for k, v := range details {
			if s, ok := v.(string); ok && s == "" {
				continue
			}
			payloadMap[k] = v
		}
		payloadBytes, err := json.Marshal(payloadMap)
		if err != nil {
			continue
		}
		sig := saasutil.HMACSHA256Hex(wh.Secret, payloadBytes)
		t.webhooks.DispatchAsync(wh.ID, event, wh.Endpoint, payloadBytes, map[string]string{
			"X-Signature": sig,
		})
	}
}

func webhookMatchesEvent(subscribed []string, event string) bool {
	for _, ev := range subscribed {
		if ev == "*" || strings.EqualFold(ev, event) {
			return true
		}
	}
	return false
}

// --- Internal Store Helpers (must be called with t.mu held) ---

func (t *Twin) nextNumericID(prefix string) string {
	t.seq++
	return fmt.Sprintf("%s%06d", prefix, t.seq)
}

func commentKey(taskID, commentID string) string {
	return taskID + "/" + commentID
}

func (t *Twin) listEffectiveTeamsLocked(ctx context.Context) ([]Team, error) {
	recs, err := t.repo.List(ctx, "team")
	if err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return []Team{defaultTeam()}, nil
	}
	out := make([]Team, 0, len(recs))
	for _, rec := range recs {
		var tm Team
		if err := json.Unmarshal(rec.Payload, &tm); err == nil {
			out = append(out, tm)
		}
	}
	return out, nil
}

func (t *Twin) getTeamLocked(ctx context.Context, teamID string) (Team, bool, error) {
	teams, err := t.listEffectiveTeamsLocked(ctx)
	if err != nil {
		return Team{}, false, err
	}
	for _, tm := range teams {
		if tm.ID == teamID {
			return tm, true, nil
		}
	}
	return Team{}, false, nil
}

func (t *Twin) resolveUserLocked(ctx context.Context, id int) User {
	var u User
	if err := t.repo.Get(ctx, "user", strconv.Itoa(id), &u); err == nil {
		return u
	}
	if id == DefaultUserID {
		return defaultUser()
	}
	name := fmt.Sprintf("User %d", id)
	return User{
		ID:       id,
		Username: name,
		Email:    fmt.Sprintf("user-%d@example.com", id),
		Color:    "#7b68ee",
		Initials: makeInitials(name),
		Timezone: "UTC",
	}
}

func (t *Twin) userFromCredentialLocked(ctx context.Context, cred saasutil.Credential) User {
	if cred.Metadata != nil && cred.Metadata["user_id"] != "" {
		if uid, err := strconv.Atoi(cred.Metadata["user_id"]); err == nil && uid > 0 {
			return t.resolveUserLocked(ctx, uid)
		}
	}
	if recs, err := t.repo.List(ctx, "user"); err == nil {
		for _, rec := range recs {
			var u User
			if json.Unmarshal(rec.Payload, &u) != nil {
				continue
			}
			if cred.Email != "" && strings.EqualFold(u.Email, cred.Email) {
				return u
			}
			if cred.Owner != "" && strings.EqualFold(u.Username, cred.Owner) {
				return u
			}
		}
	}
	u := defaultUser()
	if cred.Owner != "" && cred.Owner != "simverse-user" {
		u.Username = cred.Owner
		u.Initials = makeInitials(cred.Owner)
	}
	if cred.Email != "" {
		u.Email = cred.Email
	}
	return u
}

func (t *Twin) listSpacesLocked(ctx context.Context, teamID string, archived bool) ([]Space, error) {
	recs, err := t.repo.List(ctx, "space")
	if err != nil {
		return nil, err
	}
	out := make([]Space, 0)
	for _, rec := range recs {
		var sp Space
		if err := json.Unmarshal(rec.Payload, &sp); err == nil {
			if sp.TeamID == teamID && sp.Archived == archived {
				out = append(out, sp)
			}
		}
	}
	return out, nil
}

func (t *Twin) listListsLocked(ctx context.Context, spaceID, folderID string, archived, folderlessOnly bool) ([]List, error) {
	recs, err := t.repo.List(ctx, "list")
	if err != nil {
		return nil, err
	}
	out := make([]List, 0)
	for _, rec := range recs {
		var lst List
		if err := json.Unmarshal(rec.Payload, &lst); err != nil {
			continue
		}
		if lst.Archived != archived {
			continue
		}
		if folderID != "" && lst.FolderID != folderID {
			continue
		}
		if spaceID != "" && lst.SpaceID != spaceID {
			continue
		}
		if folderlessOnly && lst.FolderID != "" {
			continue
		}
		lst.TaskCount = t.countTasksInListLocked(ctx, lst.ID)
		out = append(out, lst)
	}
	return out, nil
}

func (t *Twin) hydrateFolderLocked(ctx context.Context, f *Folder) {
	lists, err := t.listListsLocked(ctx, "", f.ID, false, false)
	if err != nil {
		lists = []List{}
	}
	totalTasks := 0
	for _, lst := range lists {
		totalTasks += lst.TaskCount
	}
	f.Lists = lists
	f.TaskCount = strconv.Itoa(totalTasks)
}

func (t *Twin) countTasksInListLocked(ctx context.Context, listID string) int {
	recs, err := t.repo.List(ctx, "task")
	if err != nil {
		return 0
	}
	count := 0
	for _, rec := range recs {
		var tk Task
		if json.Unmarshal(rec.Payload, &tk) == nil && tk.List.ID == listID && !tk.Archived {
			count++
		}
	}
	return count
}

func (t *Twin) statusesForListLocked(ctx context.Context, lst List) []Status {
	if len(lst.Statuses) > 0 {
		return lst.Statuses
	}
	if lst.SpaceID != "" {
		var sp Space
		if err := t.repo.Get(ctx, "space", lst.SpaceID, &sp); err == nil && len(sp.Statuses) > 0 {
			return sp.Statuses
		}
	}
	return defaultStatuses()
}

func (t *Twin) listChecklistsForTaskLocked(ctx context.Context, taskID string) []Checklist {
	recs, err := t.repo.List(ctx, "checklist")
	if err != nil {
		return []Checklist{}
	}
	out := make([]Checklist, 0)
	for _, rec := range recs {
		var cl Checklist
		if json.Unmarshal(rec.Payload, &cl) == nil && cl.TaskID == taskID {
			recomputeChecklistCounts(&cl)
			out = append(out, cl)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].OrderIndex < out[j].OrderIndex
	})
	return out
}

func (t *Twin) hydrateTaskLocked(ctx context.Context, tk *Task) {
	tk.Checklists = t.listChecklistsForTaskLocked(ctx, tk.ID)
	if tk.Assignees == nil {
		tk.Assignees = []User{}
	}
	if tk.Watchers == nil {
		tk.Watchers = []User{}
	}
	if tk.Tags == nil {
		tk.Tags = []Tag{}
	}
	if tk.CustomFields == nil {
		tk.CustomFields = []CustomField{}
	}
}

func mergeCustomFields(existing, incoming []CustomField) []CustomField {
	if len(incoming) == 0 {
		if existing == nil {
			return []CustomField{}
		}
		return existing
	}
	out := append([]CustomField(nil), existing...)
	for _, inc := range incoming {
		updated := false
		for i := range out {
			if (inc.ID != "" && out[i].ID == inc.ID) || (inc.ID == "" && inc.Name != "" && strings.EqualFold(out[i].Name, inc.Name)) {
				out[i].Value = inc.Value
				if inc.Name != "" {
					out[i].Name = inc.Name
				}
				if inc.Type != "" {
					out[i].Type = inc.Type
				}
				updated = true
				break
			}
		}
		if !updated {
			out = append(out, inc)
		}
	}
	return out
}

func parseBoolQuery(r *http.Request, key string, def bool) bool {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return def
	}
	b, err := strconv.ParseBool(raw)
	if err != nil {
		return def
	}
	return b
}

func collectQueryValues(q url.Values, keys ...string) []string {
	var out []string
	for _, k := range keys {
		for _, v := range q[k] {
			for _, part := range strings.Split(v, ",") {
				part = strings.TrimSpace(part)
				if part != "" {
					out = append(out, part)
				}
			}
		}
	}
	return out
}

func toLowerSet(vals []string) map[string]bool {
	m := make(map[string]bool, len(vals))
	for _, v := range vals {
		m[strings.ToLower(v)] = true
	}
	return m
}

func toSet(vals []string) map[string]bool {
	m := make(map[string]bool, len(vals))
	for _, v := range vals {
		m[v] = true
	}
	return m
}

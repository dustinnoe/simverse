package box

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time check that Twin satisfies core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

// Twin implements the Box Content API v2.0 SaaS twin across
// box.<tld>, api.box.<tld>, and upload.box.<tld>.
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

func defaultCredentials(tld string) []saasutil.Credential {
	email := "user@acme." + tld
	return []saasutil.Credential{
		{
			ID:     "default-box-access-token",
			Kind:   saasutil.AuthKindBearer,
			Token:  DefaultBearerToken,
			Owner:  DefaultUserID,
			Email:  email,
			Scopes: strings.Fields(defaultOAuthScopes),
		},
		{
			ID:           "default-box-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        DefaultUserID,
			Email:        email,
			Scopes:       strings.Fields(defaultOAuthScopes),
		},
	}
}

// New creates a new Box SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	if strings.TrimSpace(tld) == "" {
		tld = "simverse"
	}
	repo := st.NewRepository("box")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials(tld)),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical twin identifier.
func (t *Twin) Name() string { return "box" }

// Hostnames returns all Box hostnames routed to this twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"box." + t.tld,
		"api.box." + t.tld,
		"upload.box." + t.tld,
	}
}

// Handler returns the HTTP handler serving Box OAuth 2.0 and Content API v2.0 endpoints.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset clears all persisted state for this twin. Default credentials, the default user,
// and root folder "0" remain immediately usable after reset.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// ListWebhookDeliveries returns all recorded outbound webhook deliveries for inspection and testing.
func (t *Twin) ListWebhookDeliveries(ctx context.Context) ([]saasutil.WebhookDelivery, error) {
	return t.webhooks.ListDeliveries(ctx)
}

// Seed populates credentials, users, folders, files, collaborations, tasks, task assignments, and webhooks.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	if data == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed box auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedUser struct {
		ID            string `json:"id"`
		Name          string `json:"name"`
		Login         string `json:"login"`
		Email         string `json:"email"`
		Status        string `json:"status"`
		Role          string `json:"role"`
		JobTitle      string `json:"job_title"`
		Phone         string `json:"phone"`
		Address       string `json:"address"`
		SpaceAmount   int64  `json:"space_amount"`
		MaxUploadSize int64  `json:"max_upload_size"`
	}
	type seedParentRef struct {
		ID string `json:"id"`
	}
	type seedSharedLink struct {
		Access      string                 `json:"access"`
		URL         string                 `json:"url"`
		UnsharedAt  *string                `json:"unshared_at"`
		Permissions *SharedLinkPermissions `json:"permissions"`
	}
	type seedFolder struct {
		ID          string          `json:"id"`
		Name        string          `json:"name"`
		ParentID    string          `json:"parent_id"`
		Parent      *seedParentRef  `json:"parent"`
		Description string          `json:"description"`
		Tags        []string        `json:"tags"`
		SharedLink  *seedSharedLink `json:"shared_link"`
	}
	type seedFile struct {
		ID            string          `json:"id"`
		Name          string          `json:"name"`
		ParentID      string          `json:"parent_id"`
		Parent        *seedParentRef  `json:"parent"`
		Description   string          `json:"description"`
		Content       string          `json:"content"`
		ContentBase64 string          `json:"content_base64"`
		ContentType   string          `json:"content_type"`
		Tags          []string        `json:"tags"`
		SharedLink    *seedSharedLink `json:"shared_link"`
	}
	type seedCollab struct {
		ID           string `json:"id"`
		Item         struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		} `json:"item"`
		ItemType     string `json:"item_type"`
		ItemID       string `json:"item_id"`
		AccessibleBy struct {
			Type  string `json:"type"`
			ID    string `json:"id"`
			Name  string `json:"name"`
			Login string `json:"login"`
		} `json:"accessible_by"`
		Login       string  `json:"login"`
		Role        string  `json:"role"`
		Status      string  `json:"status"`
		ExpiresAt   *string `json:"expires_at"`
		CanViewPath bool    `json:"can_view_path"`
	}
	type seedTaskAssignment struct {
		ID       string `json:"id"`
		TaskID   string `json:"task_id"`
		Task     *struct {
			ID string `json:"id"`
		} `json:"task"`
		AssignTo *struct {
			ID    string `json:"id"`
			Login string `json:"login"`
			Name  string `json:"name"`
		} `json:"assign_to"`
		UserID          string `json:"user_id"`
		Login           string `json:"login"`
		Message         string `json:"message"`
		ResolutionState string `json:"resolution_state"`
	}
	type seedTask struct {
		ID             string               `json:"id"`
		FileID         string               `json:"file_id"`
		Item           *struct {
			ID string `json:"id"`
		} `json:"item"`
		Action         string               `json:"action"`
		Message        string               `json:"message"`
		DueAt          *string              `json:"due_at"`
		CompletionRule string               `json:"completion_rule"`
		Assignments    []seedTaskAssignment `json:"assignments"`
	}
	type seedWebhook struct {
		ID           string         `json:"id"`
		Target       *WebhookTarget `json:"target"`
		TargetID     string         `json:"target_id"`
		TargetType   string         `json:"target_type"`
		Address      string         `json:"address"`
		URL          string         `json:"url"`
		Triggers     []string       `json:"triggers"`
		PrimaryKey   string         `json:"primary_key"`
		SecondaryKey string         `json:"secondary_key"`
		Secret       string         `json:"secret"`
	}

	var seed struct {
		WebhookPrimaryKey string               `json:"webhook_primary_key"`
		Users             []seedUser           `json:"users"`
		Folders           []seedFolder         `json:"folders"`
		Files             []seedFile           `json:"files"`
		Collaborations    []seedCollab         `json:"collaborations"`
		Tasks             []seedTask           `json:"tasks"`
		TaskAssignments   []seedTaskAssignment `json:"task_assignments"`
		Webhooks          []seedWebhook        `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode box seed: %w", err)
	}

	now := store.NowUTC()

	if pk := strings.TrimSpace(seed.WebhookPrimaryKey); pk != "" {
		meta := t.loadMetaLocked(ctx)
		meta.WebhookPrimaryKey = pk
		if err := t.saveMetaLocked(ctx, meta); err != nil {
			return err
		}
	}

	// 1. Users
	for _, su := range seed.Users {
		id := strings.TrimSpace(su.ID)
		if id == "" {
			id = t.nextIDLocked(ctx)
		}
		login := strings.TrimSpace(su.Login)
		if login == "" {
			login = strings.TrimSpace(su.Email)
		}
		if login == "" {
			login = fmt.Sprintf("user-%s@acme.%s", id, t.tld)
		}
		name := strings.TrimSpace(su.Name)
		if name == "" {
			name = login
		}
		status := strings.TrimSpace(su.Status)
		if status == "" {
			status = "active"
		}
		role := strings.TrimSpace(su.Role)
		if role == "" {
			role = "user"
		}
		spaceAmt := su.SpaceAmount
		if spaceAmt <= 0 {
			spaceAmt = defaultSpaceAmount
		}
		maxUpload := su.MaxUploadSize
		if maxUpload <= 0 {
			maxUpload = defaultMaxUploadSize
		}
		u := User{
			Type:          "user",
			ID:            id,
			Name:          name,
			Login:         login,
			CreatedAt:     now,
			ModifiedAt:    now,
			Language:      "en",
			Timezone:      "UTC",
			SpaceAmount:   spaceAmt,
			MaxUploadSize: maxUpload,
			Status:        status,
			Role:          role,
			JobTitle:      su.JobTitle,
			Phone:         su.Phone,
			Address:       su.Address,
		}
		if err := t.repo.Put(ctx, recordKindUser, u.ID, u); err != nil {
			return err
		}
	}

	actor := t.defaultUser().mini()

	// 2. Folders
	for _, sf := range seed.Folders {
		name := strings.TrimSpace(sf.Name)
		if name == "" {
			continue
		}
		id := strings.TrimSpace(sf.ID)
		if id == "" {
			id = t.nextIDLocked(ctx)
		}
		parentID := strings.TrimSpace(sf.ParentID)
		if parentID == "" && sf.Parent != nil {
			parentID = strings.TrimSpace(sf.Parent.ID)
		}
		if parentID == "" {
			parentID = RootFolderID
		}
		var sl *SharedLink
		if sf.SharedLink != nil {
			sl = t.buildSharedLink(sf.SharedLink.Access, sf.SharedLink.URL, sf.SharedLink.UnsharedAt, sf.SharedLink.Permissions, false, "")
		}
		rec := FolderRecord{
			ID:          id,
			Name:        name,
			ParentID:    parentID,
			Description: sf.Description,
			Sequence:    0,
			CreatedAt:   now,
			ModifiedAt:  now,
			CreatedBy:   actor,
			ModifiedBy:  actor,
			OwnedBy:     actor,
			SharedLink:  sl,
			Tags:        sf.Tags,
			SyncState:   "not_synced",
			ItemStatus:  "active",
		}
		if err := t.repo.Put(ctx, recordKindFolder, rec.ID, rec); err != nil {
			return err
		}
	}

	// 3. Files
	for _, sf := range seed.Files {
		name := strings.TrimSpace(sf.Name)
		if name == "" {
			continue
		}
		id := strings.TrimSpace(sf.ID)
		if id == "" {
			id = t.nextIDLocked(ctx)
		}
		parentID := strings.TrimSpace(sf.ParentID)
		if parentID == "" && sf.Parent != nil {
			parentID = strings.TrimSpace(sf.Parent.ID)
		}
		if parentID == "" {
			parentID = RootFolderID
		}
		var dataBytes []byte
		if sf.ContentBase64 != "" {
			decoded, err := base64.StdEncoding.DecodeString(sf.ContentBase64)
			if err != nil {
				return fmt.Errorf("seed box file %q content_base64: %w", name, err)
			}
			dataBytes = decoded
		} else {
			dataBytes = []byte(sf.Content)
		}
		ct := strings.TrimSpace(sf.ContentType)
		if ct == "" {
			ct = detectContentType(name, dataBytes)
		}
		var sl *SharedLink
		if sf.SharedLink != nil {
			sl = t.buildSharedLink(sf.SharedLink.Access, sf.SharedLink.URL, sf.SharedLink.UnsharedAt, sf.SharedLink.Permissions, true, id)
		}
		rec := FileRecord{
			ID:                id,
			Name:              name,
			ParentID:          parentID,
			Description:       sf.Description,
			Size:              int64(len(dataBytes)),
			SHA1:              computeSHA1(dataBytes),
			VersionID:         t.nextIDLocked(ctx),
			VersionNumber:     1,
			Sequence:          0,
			ContentType:       ct,
			CreatedAt:         now,
			ModifiedAt:        now,
			ContentCreatedAt:  now,
			ContentModifiedAt: now,
			CreatedBy:         actor,
			ModifiedBy:        actor,
			OwnedBy:           actor,
			SharedLink:        sl,
			Tags:              sf.Tags,
			ItemStatus:        "active",
		}
		if err := t.repo.Put(ctx, recordKindFile, rec.ID, rec); err != nil {
			return err
		}
		if err := t.repo.Put(ctx, recordKindBlob, rec.ID, fileBlob{ID: rec.ID, Data: dataBytes}); err != nil {
			return err
		}
	}

	// 4. Collaborations
	for _, sc := range seed.Collaborations {
		itemType := strings.TrimSpace(sc.Item.Type)
		if itemType == "" {
			itemType = strings.TrimSpace(sc.ItemType)
		}
		itemID := strings.TrimSpace(sc.Item.ID)
		if itemID == "" {
			itemID = strings.TrimSpace(sc.ItemID)
		}
		if itemType == "" || itemID == "" {
			continue
		}
		itemMini, ok := t.resolveItemMiniLocked(ctx, itemType, itemID)
		if !ok {
			itemMini = ItemMini{Type: itemType, ID: itemID}
		}
		role := strings.ToLower(strings.TrimSpace(sc.Role))
		if !validCollaborationRoles[role] {
			role = "editor"
		}
		status := strings.ToLower(strings.TrimSpace(sc.Status))
		if !validCollaborationStatuses[status] {
			status = "accepted"
		}
		login := strings.TrimSpace(sc.AccessibleBy.Login)
		if login == "" {
			login = strings.TrimSpace(sc.Login)
		}
		accType := strings.TrimSpace(sc.AccessibleBy.Type)
		if accType == "" {
			accType = "user"
		}
		acc, inviteEmail := t.resolveCollaboratorLocked(ctx, accType, strings.TrimSpace(sc.AccessibleBy.ID), strings.TrimSpace(sc.AccessibleBy.Name), login)
		id := strings.TrimSpace(sc.ID)
		if id == "" {
			id = t.nextIDLocked(ctx)
		}
		var ackAt *string
		if status == "accepted" {
			ackAt = strPtr(now)
		}
		collab := Collaboration{
			Type:           "collaboration",
			ID:             id,
			Item:           itemMini,
			AccessibleBy:   acc,
			InviteEmail:    inviteEmail,
			Role:           role,
			ExpiresAt:      sc.ExpiresAt,
			Status:         status,
			CreatedBy:      actor,
			CreatedAt:      now,
			ModifiedAt:     now,
			AcknowledgedAt: ackAt,
			CanViewPath:    sc.CanViewPath,
		}
		if err := t.repo.Put(ctx, recordKindCollaboration, collab.ID, collab); err != nil {
			return err
		}
	}

	// 5. Tasks (and inline assignments)
	putSeedAssignment := func(taskRec TaskRecord, sa seedTaskAssignment) error {
		id := strings.TrimSpace(sa.ID)
		if id == "" {
			id = t.nextIDLocked(ctx)
		}
		uid := strings.TrimSpace(sa.UserID)
		login := strings.TrimSpace(sa.Login)
		name := ""
		if sa.AssignTo != nil {
			if sa.AssignTo.ID != "" {
				uid = strings.TrimSpace(sa.AssignTo.ID)
			}
			if sa.AssignTo.Login != "" {
				login = strings.TrimSpace(sa.AssignTo.Login)
			}
			name = strings.TrimSpace(sa.AssignTo.Name)
		}
		assignee := t.resolveUserMiniLocked(ctx, uid, login, name)
		resState := strings.ToLower(strings.TrimSpace(sa.ResolutionState))
		if !validResolutionStates[resState] {
			resState = "incomplete"
		}
		var completedAt *string
		if isResolvedState(resState) {
			completedAt = strPtr(now)
		}
		ar := TaskAssignmentRecord{
			ID:              id,
			TaskID:          taskRec.ID,
			FileID:          taskRec.FileID,
			AssignedTo:      assignee,
			Message:         sa.Message,
			CompletedAt:     completedAt,
			AssignedAt:      now,
			ResolutionState: resState,
			AssignedBy:      actor,
		}
		if err := t.repo.Put(ctx, recordKindTaskAssignment, ar.ID, ar); err != nil {
			return err
		}
		return t.recomputeTaskCompletionLocked(ctx, taskRec.ID)
	}

	for _, st := range seed.Tasks {
		fileID := strings.TrimSpace(st.FileID)
		if fileID == "" && st.Item != nil {
			fileID = strings.TrimSpace(st.Item.ID)
		}
		if fileID == "" {
			continue
		}
		id := strings.TrimSpace(st.ID)
		if id == "" {
			id = t.nextIDLocked(ctx)
		}
		action := strings.ToLower(strings.TrimSpace(st.Action))
		if !validTaskActions[action] {
			action = "review"
		}
		rule := strings.ToLower(strings.TrimSpace(st.CompletionRule))
		if !validTaskCompletionRules[rule] {
			rule = "all_assignees"
		}
		tr := TaskRecord{
			ID:             id,
			FileID:         fileID,
			DueAt:          st.DueAt,
			Action:         action,
			Message:        st.Message,
			IsCompleted:    false,
			CreatedBy:      actor,
			CreatedAt:      now,
			CompletionRule: rule,
		}
		if err := t.repo.Put(ctx, recordKindTask, tr.ID, tr); err != nil {
			return err
		}
		for _, sa := range st.Assignments {
			if err := putSeedAssignment(tr, sa); err != nil {
				return err
			}
		}
	}

	// 6. Top-level task assignments
	for _, sa := range seed.TaskAssignments {
		taskID := strings.TrimSpace(sa.TaskID)
		if taskID == "" && sa.Task != nil {
			taskID = strings.TrimSpace(sa.Task.ID)
		}
		if taskID == "" {
			continue
		}
		var tr TaskRecord
		if err := t.repo.Get(ctx, recordKindTask, taskID, &tr); err != nil {
			continue
		}
		if err := putSeedAssignment(tr, sa); err != nil {
			return err
		}
	}

	// 7. Webhooks
	for _, swh := range seed.Webhooks {
		addr := strings.TrimSpace(swh.Address)
		if addr == "" {
			addr = strings.TrimSpace(swh.URL)
		}
		if addr == "" {
			continue
		}
		target := WebhookTarget{ID: RootFolderID, Type: "folder"}
		if swh.Target != nil {
			if strings.TrimSpace(swh.Target.ID) != "" {
				target.ID = strings.TrimSpace(swh.Target.ID)
			}
			if strings.TrimSpace(swh.Target.Type) != "" {
				target.Type = strings.TrimSpace(swh.Target.Type)
			}
		} else if strings.TrimSpace(swh.TargetID) != "" {
			target.ID = strings.TrimSpace(swh.TargetID)
			if strings.TrimSpace(swh.TargetType) != "" {
				target.Type = strings.TrimSpace(swh.TargetType)
			}
		}
		id := strings.TrimSpace(swh.ID)
		if id == "" {
			id = t.nextIDLocked(ctx)
		}
		triggers := swh.Triggers
		if len(triggers) == 0 {
			triggers = []string{"FILE.UPLOADED", "FILE.DELETED"}
		}
		pk := strings.TrimSpace(swh.PrimaryKey)
		if pk == "" {
			pk = strings.TrimSpace(swh.Secret)
		}
		if pk == "" {
			pk = t.effectiveWebhookPrimaryKeyLocked(ctx)
		}
		wr := WebhookRecord{
			Webhook: Webhook{
				ID:        id,
				Type:      "webhook",
				Target:    target,
				CreatedBy: actor,
				CreatedAt: now,
				Address:   addr,
				Triggers:  triggers,
			},
			PrimaryKey:   pk,
			SecondaryKey: strings.TrimSpace(swh.SecondaryKey),
		}
		if err := t.repo.Put(ctx, recordKindWebhook, wr.ID, wr); err != nil {
			return err
		}
	}

	return nil
}

// -----------------------------------------------------------------------------
// HTTP Router & Authentication
// -----------------------------------------------------------------------------

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	cleanPath := r.URL.Path
	if cleanPath != "/" {
		cleanPath = strings.TrimRight(cleanPath, "/")
	}

	// Unauthenticated root/health probes.
	if (cleanPath == "/" || cleanPath == "/health") && r.Method == http.MethodGet {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"status":      "ok",
			"service":     "box",
			"api_version": "2.0",
		})
		return
	}

	// OAuth 2.0 endpoints (outside /2.0).
	switch cleanPath {
	case "/oauth2/token":
		t.handleOAuth2Token(w, r)
		return
	case "/oauth2/revoke":
		t.handleOAuth2Revoke(w, r)
		return
	}

	// All Box Content API v2.0 endpoints live under /2.0/* and require Bearer authentication.
	if !strings.HasPrefix(cleanPath, "/2.0/") && cleanPath != "/2.0" {
		writeBoxError(w, http.StatusNotFound, "not_found", "The requested endpoint was not found.", nil)
		return
	}

	cred, ok := t.authenticate(r)
	if !ok {
		writeUnauthorized(w, "Unauthorized: invalid, expired, or missing Bearer access token")
		return
	}
	actor := t.resolveActor(r.Context(), cred)

	sub := strings.TrimPrefix(cleanPath, "/2.0")
	segs := splitPath(sub)
	if len(segs) == 0 {
		writeBoxError(w, http.StatusNotFound, "not_found", "The requested endpoint was not found.", nil)
		return
	}

	switch segs[0] {
	case "users":
		t.routeUsers(w, r, segs[1:], actor)
	case "folders":
		t.routeFolders(w, r, segs[1:], actor)
	case "files":
		t.routeFiles(w, r, segs[1:], actor)
	case "collaborations":
		t.routeCollaborations(w, r, segs[1:], actor)
	case "tasks":
		t.routeTasks(w, r, segs[1:], actor)
	case "task_assignments":
		t.routeTaskAssignments(w, r, segs[1:], actor)
	case "search":
		t.routeSearch(w, r, segs[1:])
	case "webhooks":
		t.routeWebhooks(w, r, segs[1:], actor)
	default:
		writeBoxError(w, http.StatusNotFound, "not_found", "The requested endpoint was not found.", nil)
	}
}

func splitPath(p string) []string {
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, bool) {
	tok, ok := saasutil.ExtractBearer(r)
	if !ok {
		return saasutil.Credential{}, false
	}
	cred, valid := t.auth.ValidateToken(r.Context(), tok, saasutil.AuthKindBearer, saasutil.AuthKindOAuthAccess)
	if !valid {
		return saasutil.Credential{}, false
	}
	return cred, true
}

func writeBoxError(w http.ResponseWriter, status int, code, message string, contextInfo map[string]any) {
	saasutil.WriteJSON(w, status, BoxError{
		Type:        "error",
		Status:      status,
		Code:        code,
		Message:     message,
		ContextInfo: contextInfo,
		RequestID:   saasutil.RandomID("req_", 8),
	})
}

func writeUnauthorized(w http.ResponseWriter, msg string) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="Service", error="invalid_token"`)
	writeBoxError(w, http.StatusUnauthorized, "unauthorized", msg, nil)
}

func writeMethodNotAllowed(w http.ResponseWriter, allowed ...string) {
	if len(allowed) > 0 {
		w.Header().Set("Allow", strings.Join(allowed, ", "))
	}
	writeBoxError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed", nil)
}

// -----------------------------------------------------------------------------
// OAuth 2.0 Endpoints
// -----------------------------------------------------------------------------

func (t *Twin) handleOAuth2Token(w http.ResponseWriter, r *http.Request) {
	t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
		TokenPrefix:   "box_at_",
		RefreshPrefix: "box_rt_",
		DefaultScope:  defaultOAuthScopes,
		ExpiresIn:     3600,
		AllowedGrants: []string{
			"authorization_code",
			"refresh_token",
			"client_credentials",
			"urn:ietf:params:oauth:grant-type:jwt-bearer",
		},
		ExtraFields: func(req map[string]any, access, refresh string) map[string]any {
			return map[string]any{
				"restricted_to":     []any{},
				"issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
			}
		},
	})
}

func (t *Twin) handleOAuth2Revoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "malformed revoke request body",
		})
		return
	}

	token := saasutil.StringParam(params, "token")
	if token == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "token parameter is required",
		})
		return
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

	ctx := r.Context()
	if clientID != "" || clientSecret != "" {
		creds, err := t.auth.ListEffective(ctx)
		if err != nil {
			writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to verify client credentials", nil)
			return
		}
		var validClient bool
		for _, c := range creds {
			if c.Kind == saasutil.AuthKindOAuthClient && !c.Revoked && !c.IsExpired() &&
				c.ClientID == clientID && (c.ClientSecret == "" || c.ClientSecret == clientSecret) {
				validClient = true
				break
			}
		}
		if !validClient {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"error":             "invalid_client",
				"error_description": "The client credentials are invalid",
			})
			return
		}
	}

	t.mu.Lock()
	_, err = t.auth.RevokeByToken(ctx, token)
	t.mu.Unlock()
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to revoke token", nil)
		return
	}

	// Box /oauth2/revoke returns HTTP 200 with an empty body on success (RFC 7009).
	w.WriteHeader(http.StatusOK)
}

// -----------------------------------------------------------------------------
// Users Endpoints (/2.0/users, /2.0/users/me, /2.0/users/{id})
// -----------------------------------------------------------------------------

func (t *Twin) defaultUser() User {
	return User{
		Type:          "user",
		ID:            DefaultUserID,
		Name:          DefaultUserName,
		Login:         "user@acme." + t.tld,
		CreatedAt:     "2025-01-01T00:00:00Z",
		ModifiedAt:    "2025-01-01T00:00:00Z",
		Language:      "en",
		Timezone:      "UTC",
		SpaceAmount:   defaultSpaceAmount,
		SpaceUsed:     0,
		MaxUploadSize: defaultMaxUploadSize,
		Status:        "active",
		Role:          "admin",
	}
}

func (t *Twin) listUsersLocked(ctx context.Context) ([]User, error) {
	recs, err := t.repo.List(ctx, recordKindUser)
	if err != nil {
		return nil, err
	}
	users := make([]User, 0, len(recs)+1)
	seenDefault := false
	for _, rec := range recs {
		var u User
		if err := json.Unmarshal(rec.Payload, &u); err == nil {
			if u.ID == DefaultUserID {
				seenDefault = true
			}
			users = append(users, u)
		}
	}
	if !seenDefault {
		users = append([]User{t.defaultUser()}, users...)
	}
	return users, nil
}

func (t *Twin) resolveActor(ctx context.Context, cred saasutil.Credential) User {
	t.mu.Lock()
	defer t.mu.Unlock()
	users, _ := t.listUsersLocked(ctx)
	for _, u := range users {
		if cred.Owner != "" && u.ID == cred.Owner {
			return t.hydrateUserSpaceLocked(ctx, u)
		}
	}
	for _, u := range users {
		if cred.Email != "" && strings.EqualFold(u.Login, cred.Email) {
			return t.hydrateUserSpaceLocked(ctx, u)
		}
	}
	if len(users) > 0 {
		return t.hydrateUserSpaceLocked(ctx, users[0])
	}
	return t.hydrateUserSpaceLocked(ctx, t.defaultUser())
}

func (t *Twin) hydrateUserSpaceLocked(ctx context.Context, u User) User {
	files, err := t.listFilesLocked(ctx)
	if err == nil {
		var total int64
		for _, f := range files {
			if f.OwnedBy.ID == u.ID || u.ID == DefaultUserID {
				total += f.Size
			}
		}
		u.SpaceUsed = total
	}
	return u
}

func (t *Twin) routeUsers(w http.ResponseWriter, r *http.Request, segs []string, actor User) {
	switch len(segs) {
	case 0:
		if r.Method != http.MethodGet {
			writeMethodNotAllowed(w, http.MethodGet)
			return
		}
		t.handleListUsers(w, r)
	case 1:
		if r.Method != http.MethodGet {
			writeMethodNotAllowed(w, http.MethodGet)
			return
		}
		if segs[0] == "me" {
			saasutil.WriteJSON(w, http.StatusOK, actor)
			return
		}
		t.handleGetUser(w, r, segs[0])
	default:
		writeBoxError(w, http.StatusNotFound, "not_found", "The requested endpoint was not found.", nil)
	}
}

func (t *Twin) handleListUsers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t.mu.Lock()
	users, err := t.listUsersLocked(ctx)
	if err != nil {
		t.mu.Unlock()
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to list users", nil)
		return
	}
	for i := range users {
		users[i] = t.hydrateUserSpaceLocked(ctx, users[i])
	}
	t.mu.Unlock()

	filterTerm := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("filter_term")))
	filtered := make([]User, 0, len(users))
	for _, u := range users {
		if filterTerm != "" {
			if !strings.Contains(strings.ToLower(u.Name), filterTerm) &&
				!strings.Contains(strings.ToLower(u.Login), filterTerm) {
				continue
			}
		}
		filtered = append(filtered, u)
	}

	limit := saasutil.IntQuery(r, "limit", 100, 1000)
	offset := saasutil.IntQuery(r, "offset", 0, 0)
	page, _ := saasutil.PaginateSlice(filtered, offset, limit)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"total_count": len(filtered),
		"entries":     page,
		"limit":       limit,
		"offset":      offset,
		"order": []OrderEntry{
			{By: "name", Direction: "ASC"},
		},
	})
}

func (t *Twin) handleGetUser(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	users, err := t.listUsersLocked(ctx)
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load user", nil)
		return
	}
	for _, u := range users {
		if u.ID == id {
			saasutil.WriteJSON(w, http.StatusOK, t.hydrateUserSpaceLocked(ctx, u))
			return
		}
	}
	writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("User %q not found", id), nil)
}

// -----------------------------------------------------------------------------
// Folders Endpoints (/2.0/folders, /2.0/folders/{id}, /2.0/folders/{id}/items)
// -----------------------------------------------------------------------------

func (t *Twin) routeFolders(w http.ResponseWriter, r *http.Request, segs []string, actor User) {
	switch len(segs) {
	case 0:
		if r.Method != http.MethodPost {
			writeMethodNotAllowed(w, http.MethodPost)
			return
		}
		t.handleCreateFolder(w, r, actor)
	case 1:
		id := segs[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetFolder(w, r, id)
		case http.MethodPut:
			t.handleUpdateFolder(w, r, id, actor)
		case http.MethodDelete:
			t.handleDeleteFolder(w, r, id, actor)
		default:
			writeMethodNotAllowed(w, http.MethodGet, http.MethodPut, http.MethodDelete)
		}
	case 2:
		id := segs[0]
		switch segs[1] {
		case "items":
			if r.Method != http.MethodGet {
				writeMethodNotAllowed(w, http.MethodGet)
				return
			}
			t.handleGetFolderItems(w, r, id)
		case "collaborations":
			if r.Method != http.MethodGet {
				writeMethodNotAllowed(w, http.MethodGet)
				return
			}
			t.handleListItemCollaborations(w, r, "folder", id)
		default:
			writeBoxError(w, http.StatusNotFound, "not_found", "The requested endpoint was not found.", nil)
		}
	default:
		writeBoxError(w, http.StatusNotFound, "not_found", "The requested endpoint was not found.", nil)
	}
}

func (t *Twin) rootFolderRecord() FolderRecord {
	u := t.defaultUser().mini()
	return FolderRecord{
		ID:         RootFolderID,
		Name:       "All Files",
		ParentID:   "",
		Sequence:   0,
		CreatedAt:  "2025-01-01T00:00:00Z",
		ModifiedAt: "2025-01-01T00:00:00Z",
		CreatedBy:  u,
		ModifiedBy: u,
		OwnedBy:    u,
		ItemStatus: "active",
	}
}

func (t *Twin) getFolderRecordLocked(ctx context.Context, id string) (FolderRecord, bool, error) {
	if id == RootFolderID {
		return t.rootFolderRecord(), true, nil
	}
	var rec FolderRecord
	err := t.repo.Get(ctx, recordKindFolder, id, &rec)
	if errors.Is(err, store.ErrNotFound) {
		return FolderRecord{}, false, nil
	}
	if err != nil {
		return FolderRecord{}, false, err
	}
	return rec, true, nil
}

func (t *Twin) listFoldersLocked(ctx context.Context) ([]FolderRecord, error) {
	recs, err := t.repo.List(ctx, recordKindFolder)
	if err != nil {
		return nil, err
	}
	out := make([]FolderRecord, 0, len(recs))
	for _, r := range recs {
		var f FolderRecord
		if err := json.Unmarshal(r.Payload, &f); err == nil {
			out = append(out, f)
		}
	}
	return out, nil
}

func (t *Twin) folderMini(rec FolderRecord) FolderMini {
	if rec.ID == RootFolderID {
		return FolderMini{
			Type:       "folder",
			ID:         RootFolderID,
			SequenceID: nil,
			ETag:       nil,
			Name:       rec.Name,
		}
	}
	seq := strconv.FormatInt(rec.Sequence, 10)
	return FolderMini{
		Type:       "folder",
		ID:         rec.ID,
		SequenceID: strPtr(seq),
		ETag:       strPtr(seq),
		Name:       rec.Name,
	}
}

func (t *Twin) folderItemMini(rec FolderRecord) ItemMini {
	fm := t.folderMini(rec)
	return ItemMini{
		Type:       "folder",
		ID:         fm.ID,
		SequenceID: fm.SequenceID,
		ETag:       fm.ETag,
		Name:       fm.Name,
		SharedLink: rec.SharedLink,
	}
}

func (t *Twin) buildPathCollectionLocked(ctx context.Context, parentID string) PathCollection {
	if parentID == "" {
		return PathCollection{TotalCount: 0, Entries: []FolderMini{}}
	}
	chain := make([]FolderMini, 0, 4)
	cur := parentID
	visited := make(map[string]bool)
	for cur != "" && !visited[cur] {
		visited[cur] = true
		f, ok, err := t.getFolderRecordLocked(ctx, cur)
		if err != nil || !ok {
			break
		}
		chain = append(chain, t.folderMini(f))
		cur = f.ParentID
	}
	// Reverse so root ("0") is first.
	for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
		chain[i], chain[j] = chain[j], chain[i]
	}
	return PathCollection{
		TotalCount: len(chain),
		Entries:    chain,
	}
}

func (t *Twin) ancestorFolderIDsLocked(ctx context.Context, startFolderID string) []string {
	ids := make([]string, 0, 4)
	cur := startFolderID
	visited := make(map[string]bool)
	for cur != "" && !visited[cur] {
		visited[cur] = true
		ids = append(ids, cur)
		f, ok, err := t.getFolderRecordLocked(ctx, cur)
		if err != nil || !ok {
			break
		}
		cur = f.ParentID
	}
	return ids
}

func (t *Twin) listDirectItemsLocked(ctx context.Context, folderID, sortBy, direction string) ([]ItemMini, int64, error) {
	folders, err := t.listFoldersLocked(ctx)
	if err != nil {
		return nil, 0, err
	}
	files, err := t.listFilesLocked(ctx)
	if err != nil {
		return nil, 0, err
	}

	type sortableItem struct {
		mini     ItemMini
		rank     int // 0 = folder, 1 = file
		size     int64
		modified string
	}
	combined := make([]sortableItem, 0)
	var totalSize int64

	for _, f := range folders {
		if f.ParentID == folderID {
			combined = append(combined, sortableItem{
				mini:     t.folderItemMini(f),
				rank:     0,
				size:     0,
				modified: f.ModifiedAt,
			})
		}
	}
	for _, f := range files {
		if f.ParentID == folderID {
			totalSize += f.Size
			combined = append(combined, sortableItem{
				mini:     t.fileItemMini(f),
				rank:     1,
				size:     f.Size,
				modified: f.ModifiedAt,
			})
		}
	}

	desc := strings.EqualFold(direction, "DESC")
	sort.Slice(combined, func(i, j int) bool {
		a, b := combined[i], combined[j]
		var less bool
		switch strings.ToLower(sortBy) {
		case "date":
			if a.modified != b.modified {
				less = a.modified < b.modified
			} else {
				less = strings.ToLower(a.mini.Name) < strings.ToLower(b.mini.Name)
			}
		case "size":
			if a.size != b.size {
				less = a.size < b.size
			} else {
				less = strings.ToLower(a.mini.Name) < strings.ToLower(b.mini.Name)
			}
		case "id":
			less = a.mini.ID < b.mini.ID
		default: // folders first, then name
			if a.rank != b.rank {
				return a.rank < b.rank
			}
			less = strings.ToLower(a.mini.Name) < strings.ToLower(b.mini.Name)
		}
		if desc {
			return !less
		}
		return less
	})

	entries := make([]ItemMini, len(combined))
	for i, c := range combined {
		entries[i] = c.mini
	}
	return entries, totalSize, nil
}

func (t *Twin) buildFolderResponseLocked(ctx context.Context, rec FolderRecord, includeItems bool, offset, limit int) (Folder, error) {
	var seqPtr, etagPtr *string
	if rec.ID != RootFolderID {
		s := strconv.FormatInt(rec.Sequence, 10)
		seqPtr = strPtr(s)
		etagPtr = strPtr(s)
	}
	var parentMini *FolderMini
	if rec.ParentID != "" {
		if pf, ok, err := t.getFolderRecordLocked(ctx, rec.ParentID); err == nil && ok {
			pm := t.folderMini(pf)
			parentMini = &pm
		}
	}

	items, directSize, err := t.listDirectItemsLocked(ctx, rec.ID, "name", "ASC")
	if err != nil {
		return Folder{}, err
	}

	var itemCol *ItemCollection
	if includeItems {
		if limit <= 0 {
			limit = 100
		}
		page, _ := saasutil.PaginateSlice(items, offset, limit)
		itemCol = &ItemCollection{
			TotalCount: len(items),
			Entries:    page,
			Offset:     offset,
			Limit:      limit,
			Order: []OrderEntry{
				{By: "type", Direction: "ASC"},
				{By: "name", Direction: "ASC"},
			},
		}
	}

	return Folder{
		Type:               "folder",
		ID:                 rec.ID,
		SequenceID:         seqPtr,
		ETag:               etagPtr,
		Name:               rec.Name,
		CreatedAt:          rec.CreatedAt,
		ModifiedAt:         rec.ModifiedAt,
		Description:        rec.Description,
		Size:               directSize,
		PathCollection:     t.buildPathCollectionLocked(ctx, rec.ParentID),
		CreatedBy:          rec.CreatedBy,
		ModifiedBy:         rec.ModifiedBy,
		OwnedBy:            rec.OwnedBy,
		SharedLink:         rec.SharedLink,
		Parent:             parentMini,
		ItemStatus:         rec.ItemStatus,
		Tags:               rec.Tags,
		SyncState:          rec.SyncState,
		CanNonOwnersInvite: rec.CanNonOwnersInv,
		ItemCollection:     itemCol,
	}, nil
}

func (t *Twin) checkNameConflictLocked(ctx context.Context, parentID, name, excludeType, excludeID string) (any, bool, error) {
	lowerName := strings.ToLower(strings.TrimSpace(name))
	folders, err := t.listFoldersLocked(ctx)
	if err != nil {
		return nil, false, err
	}
	for _, f := range folders {
		if f.ParentID == parentID && strings.ToLower(f.Name) == lowerName {
			if excludeType == "folder" && f.ID == excludeID {
				continue
			}
			return t.folderItemMini(f), true, nil
		}
	}
	files, err := t.listFilesLocked(ctx)
	if err != nil {
		return nil, false, err
	}
	for _, f := range files {
		if f.ParentID == parentID && strings.ToLower(f.Name) == lowerName {
			if excludeType == "file" && f.ID == excludeID {
				continue
			}
			return t.fileItemMini(f), true, nil
		}
	}
	return nil, false, nil
}

func (t *Twin) handleGetFolder(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	limit := saasutil.IntQuery(r, "limit", 100, 1000)
	offset := saasutil.IntQuery(r, "offset", 0, 0)

	t.mu.Lock()
	defer t.mu.Unlock()

	rec, ok, err := t.getFolderRecordLocked(ctx, id)
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load folder", nil)
		return
	}
	if !ok {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Folder %q not found", id), nil)
		return
	}
	resp, err := t.buildFolderResponseLocked(ctx, rec, true, offset, limit)
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to build folder response", nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) handleGetFolderItems(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	limit := saasutil.IntQuery(r, "limit", 100, 1000)
	offset := saasutil.IntQuery(r, "offset", 0, 0)
	sortBy := strings.TrimSpace(r.URL.Query().Get("sort"))
	direction := strings.TrimSpace(r.URL.Query().Get("direction"))
	if direction == "" {
		direction = "ASC"
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if _, ok, err := t.getFolderRecordLocked(ctx, id); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load folder", nil)
		return
	} else if !ok {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Folder %q not found", id), nil)
		return
	}

	items, _, err := t.listDirectItemsLocked(ctx, id, sortBy, direction)
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to list folder items", nil)
		return
	}
	page, _ := saasutil.PaginateSlice(items, offset, limit)

	orderBy := sortBy
	if orderBy == "" {
		orderBy = "name"
	}
	saasutil.WriteJSON(w, http.StatusOK, ItemCollection{
		TotalCount: len(items),
		Entries:    page,
		Offset:     offset,
		Limit:      limit,
		Order: []OrderEntry{
			{By: "type", Direction: "ASC"},
			{By: orderBy, Direction: strings.ToUpper(direction)},
		},
	})
}

func (t *Twin) handleCreateFolder(w http.ResponseWriter, r *http.Request, actor User) {
	var req struct {
		Name   string `json:"name"`
		Parent *struct {
			ID string `json:"id"`
		} `json:"parent"`
		SyncState string `json:"sync_state"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "Invalid JSON request body", nil)
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || strings.ContainsAny(name, `/\`) {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "Folder name is required and cannot contain slashes", nil)
		return
	}
	if req.Parent == nil || strings.TrimSpace(req.Parent.ID) == "" {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "parent.id is required", nil)
		return
	}
	parentID := strings.TrimSpace(req.Parent.ID)

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, ok, err := t.getFolderRecordLocked(ctx, parentID); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load parent folder", nil)
		return
	} else if !ok {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Parent folder %q not found", parentID), nil)
		return
	}

	if conflict, exists, err := t.checkNameConflictLocked(ctx, parentID, name, "", ""); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to check name conflict", nil)
		return
	} else if exists {
		writeBoxError(w, http.StatusConflict, "item_name_in_use", "Item with the same name already exists", map[string]any{
			"conflicts": []any{conflict},
		})
		return
	}

	now := store.NowUTC()
	syncState := strings.TrimSpace(req.SyncState)
	if syncState == "" {
		syncState = "not_synced"
	}
	rec := FolderRecord{
		ID:         t.nextIDLocked(ctx),
		Name:       name,
		ParentID:   parentID,
		Sequence:   0,
		CreatedAt:  now,
		ModifiedAt: now,
		CreatedBy:  actor.mini(),
		ModifiedBy: actor.mini(),
		OwnedBy:    actor.mini(),
		SyncState:  syncState,
		ItemStatus: "active",
	}
	if err := t.repo.Put(ctx, recordKindFolder, rec.ID, rec); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to create folder", nil)
		return
	}

	resp, err := t.buildFolderResponseLocked(ctx, rec, true, 0, 100)
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to build folder response", nil)
		return
	}
	t.dispatchWebhookLocked(ctx, "FOLDER.CREATED", "folder", rec.ID, rec.ParentID, actor.mini(), resp)
	saasutil.WriteJSON(w, http.StatusCreated, resp)
}

func (t *Twin) handleUpdateFolder(w http.ResponseWriter, r *http.Request, id string, actor User) {
	if id == RootFolderID {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "Root folder cannot be modified", nil)
		return
	}
	var raw map[string]json.RawMessage
	if err := saasutil.DecodeJSON(r, &raw); err != nil {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "Invalid JSON request body", nil)
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	rec, ok, err := t.getFolderRecordLocked(ctx, id)
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load folder", nil)
		return
	}
	if !ok {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Folder %q not found", id), nil)
		return
	}

	newName := rec.Name
	newParentID := rec.ParentID
	var renamed, moved bool
	var sharedLinkTrigger string

	if b, has := raw["name"]; has {
		var s string
		if err := json.Unmarshal(b, &s); err != nil || strings.TrimSpace(s) == "" || strings.ContainsAny(s, `/\`) {
			writeBoxError(w, http.StatusBadRequest, "bad_request", "Invalid folder name", nil)
			return
		}
		s = strings.TrimSpace(s)
		if s != rec.Name {
			newName = s
			renamed = true
		}
	}

	if b, has := raw["parent"]; has {
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(b, &p); err != nil || strings.TrimSpace(p.ID) == "" {
			writeBoxError(w, http.StatusBadRequest, "bad_request", "Invalid parent object", nil)
			return
		}
		targetParent := strings.TrimSpace(p.ID)
		if targetParent == id {
			writeBoxError(w, http.StatusBadRequest, "bad_request", "Folder cannot be moved into itself", nil)
			return
		}
		if _, pok, err := t.getFolderRecordLocked(ctx, targetParent); err != nil {
			writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load target parent folder", nil)
			return
		} else if !pok {
			writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Target parent folder %q not found", targetParent), nil)
			return
		}
		// Prevent moving into own descendant.
		for _, anc := range t.ancestorFolderIDsLocked(ctx, targetParent) {
			if anc == id {
				writeBoxError(w, http.StatusBadRequest, "bad_request", "Cannot move a folder into one of its descendants", nil)
				return
			}
		}
		if targetParent != rec.ParentID {
			newParentID = targetParent
			moved = true
		}
	}

	if renamed || moved {
		if conflict, exists, err := t.checkNameConflictLocked(ctx, newParentID, newName, "folder", id); err != nil {
			writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to check name conflict", nil)
			return
		} else if exists {
			writeBoxError(w, http.StatusConflict, "item_name_in_use", "Item with the same name already exists in target folder", map[string]any{
				"conflicts": []any{conflict},
			})
			return
		}
	}

	if b, has := raw["description"]; has {
		var s string
		if err := json.Unmarshal(b, &s); err == nil {
			rec.Description = s
		}
	}
	if b, has := raw["tags"]; has {
		var tags []string
		if err := json.Unmarshal(b, &tags); err == nil {
			rec.Tags = tags
		}
	}
	if b, has := raw["sync_state"]; has {
		var s string
		if err := json.Unmarshal(b, &s); err == nil {
			rec.SyncState = s
		}
	}
	if b, has := raw["can_non_owners_invite"]; has {
		var v bool
		if err := json.Unmarshal(b, &v); err == nil {
			rec.CanNonOwnersInv = v
		}
	}
	if b, has := raw["shared_link"]; has {
		hadLink := rec.SharedLink != nil
		sl, err := t.applySharedLinkUpdate(rec.SharedLink, b, false, rec.ID)
		if err != nil {
			writeBoxError(w, http.StatusBadRequest, "bad_request", err.Error(), nil)
			return
		}
		rec.SharedLink = sl
		switch {
		case !hadLink && sl != nil:
			sharedLinkTrigger = "SHARED_LINK.CREATED"
		case hadLink && sl != nil:
			sharedLinkTrigger = "SHARED_LINK.UPDATED"
		case hadLink && sl == nil:
			sharedLinkTrigger = "SHARED_LINK.DELETED"
		}
	}

	rec.Name = newName
	rec.ParentID = newParentID
	rec.Sequence++
	rec.ModifiedAt = store.NowUTC()
	rec.ModifiedBy = actor.mini()

	if err := t.repo.Put(ctx, recordKindFolder, rec.ID, rec); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to update folder", nil)
		return
	}

	resp, err := t.buildFolderResponseLocked(ctx, rec, true, 0, 100)
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to build folder response", nil)
		return
	}
	if renamed {
		t.dispatchWebhookLocked(ctx, "FOLDER.RENAMED", "folder", rec.ID, rec.ParentID, actor.mini(), resp)
	}
	if moved {
		t.dispatchWebhookLocked(ctx, "FOLDER.MOVED", "folder", rec.ID, rec.ParentID, actor.mini(), resp)
	}
	if sharedLinkTrigger != "" {
		t.dispatchWebhookLocked(ctx, sharedLinkTrigger, "folder", rec.ID, rec.ParentID, actor.mini(), resp)
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) handleDeleteFolder(w http.ResponseWriter, r *http.Request, id string, actor User) {
	if id == RootFolderID {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "Root folder cannot be deleted", nil)
		return
	}
	recursive := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("recursive")), "true")

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	rec, ok, err := t.getFolderRecordLocked(ctx, id)
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load folder", nil)
		return
	}
	if !ok {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Folder %q not found", id), nil)
		return
	}

	directItems, _, err := t.listDirectItemsLocked(ctx, id, "name", "ASC")
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to inspect folder contents", nil)
		return
	}
	if len(directItems) > 0 && !recursive {
		writeBoxError(w, http.StatusBadRequest, "folder_not_empty", "The folder you tried to delete is not empty. Pass recursive=true to delete it and all its contents.", nil)
		return
	}

	snapshot, _ := t.buildFolderResponseLocked(ctx, rec, false, 0, 0)
	if err := t.deleteFolderTreeLocked(ctx, id); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to delete folder", nil)
		return
	}

	t.dispatchWebhookLocked(ctx, "FOLDER.DELETED", "folder", rec.ID, rec.ParentID, actor.mini(), snapshot)
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) deleteFolderTreeLocked(ctx context.Context, folderID string) error {
	folders, err := t.listFoldersLocked(ctx)
	if err != nil {
		return err
	}
	for _, f := range folders {
		if f.ParentID == folderID {
			if err := t.deleteFolderTreeLocked(ctx, f.ID); err != nil {
				return err
			}
		}
	}
	files, err := t.listFilesLocked(ctx)
	if err != nil {
		return err
	}
	for _, f := range files {
		if f.ParentID == folderID {
			if err := t.deleteFileDataLocked(ctx, f.ID); err != nil {
				return err
			}
		}
	}
	t.deleteCollaborationsForItemLocked(ctx, "folder", folderID)
	_, err = t.repo.Delete(ctx, recordKindFolder, folderID)
	return err
}

// -----------------------------------------------------------------------------
// Files Endpoints (/2.0/files/content, /2.0/files/{id}, /2.0/files/{id}/content, /2.0/files/{id}/tasks)
// -----------------------------------------------------------------------------

func (t *Twin) routeFiles(w http.ResponseWriter, r *http.Request, segs []string, actor User) {
	switch len(segs) {
	case 1:
		if segs[0] == "content" {
			if r.Method != http.MethodPost {
				writeMethodNotAllowed(w, http.MethodPost)
				return
			}
			t.handleUploadFile(w, r, actor)
			return
		}
		id := segs[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetFile(w, r, id)
		case http.MethodPut:
			t.handleUpdateFile(w, r, id, actor)
		case http.MethodDelete:
			t.handleDeleteFile(w, r, id, actor)
		default:
			writeMethodNotAllowed(w, http.MethodGet, http.MethodPut, http.MethodDelete)
		}
	case 2:
		id := segs[0]
		switch segs[1] {
		case "content":
			switch r.Method {
			case http.MethodGet:
				t.handleDownloadFile(w, r, id, actor)
			case http.MethodPost:
				t.handleUploadFileVersion(w, r, id, actor)
			default:
				writeMethodNotAllowed(w, http.MethodGet, http.MethodPost)
			}
		case "tasks":
			if r.Method != http.MethodGet {
				writeMethodNotAllowed(w, http.MethodGet)
				return
			}
			t.handleListFileTasks(w, r, id)
		case "collaborations":
			if r.Method != http.MethodGet {
				writeMethodNotAllowed(w, http.MethodGet)
				return
			}
			t.handleListItemCollaborations(w, r, "file", id)
		default:
			writeBoxError(w, http.StatusNotFound, "not_found", "The requested endpoint was not found.", nil)
		}
	default:
		writeBoxError(w, http.StatusNotFound, "not_found", "The requested endpoint was not found.", nil)
	}
}

func (t *Twin) getFileRecordLocked(ctx context.Context, id string) (FileRecord, bool, error) {
	var rec FileRecord
	err := t.repo.Get(ctx, recordKindFile, id, &rec)
	if errors.Is(err, store.ErrNotFound) {
		return FileRecord{}, false, nil
	}
	if err != nil {
		return FileRecord{}, false, err
	}
	return rec, true, nil
}

func (t *Twin) listFilesLocked(ctx context.Context) ([]FileRecord, error) {
	recs, err := t.repo.List(ctx, recordKindFile)
	if err != nil {
		return nil, err
	}
	out := make([]FileRecord, 0, len(recs))
	for _, r := range recs {
		var f FileRecord
		if err := json.Unmarshal(r.Payload, &f); err == nil {
			out = append(out, f)
		}
	}
	return out, nil
}

func (t *Twin) fileItemMini(rec FileRecord) ItemMini {
	seq := strconv.FormatInt(rec.Sequence, 10)
	return ItemMini{
		Type:       "file",
		ID:         rec.ID,
		SequenceID: strPtr(seq),
		ETag:       strPtr(seq),
		Name:       rec.Name,
		SHA1:       rec.SHA1,
		FileVersion: &FileVersion{
			Type: "file_version",
			ID:   rec.VersionID,
			SHA1: rec.SHA1,
		},
		Size:       int64Ptr(rec.Size),
		SharedLink: rec.SharedLink,
	}
}

func (t *Twin) buildFileResponseLocked(ctx context.Context, rec FileRecord) File {
	seq := strconv.FormatInt(rec.Sequence, 10)
	var parentMini *FolderMini
	if pf, ok, err := t.getFolderRecordLocked(ctx, rec.ParentID); err == nil && ok {
		pm := t.folderMini(pf)
		parentMini = &pm
	}
	vn := rec.VersionNumber
	if vn <= 0 {
		vn = 1
	}
	return File{
		Type: "file",
		ID:   rec.ID,
		FileVersion: FileVersion{
			Type: "file_version",
			ID:   rec.VersionID,
			SHA1: rec.SHA1,
		},
		SequenceID:        strPtr(seq),
		ETag:              strPtr(seq),
		SHA1:              rec.SHA1,
		Name:              rec.Name,
		Description:       rec.Description,
		Size:              rec.Size,
		PathCollection:    t.buildPathCollectionLocked(ctx, rec.ParentID),
		CreatedAt:         rec.CreatedAt,
		ModifiedAt:        rec.ModifiedAt,
		ContentCreatedAt:  rec.ContentCreatedAt,
		ContentModifiedAt: rec.ContentModifiedAt,
		CreatedBy:         rec.CreatedBy,
		ModifiedBy:        rec.ModifiedBy,
		OwnedBy:           rec.OwnedBy,
		SharedLink:        rec.SharedLink,
		Parent:            parentMini,
		ItemStatus:        rec.ItemStatus,
		VersionNumber:     strconv.Itoa(vn),
		Tags:              rec.Tags,
		Lock:              rec.Lock,
	}
}

type parsedUpload struct {
	Name              string
	ParentID          string
	Content           []byte
	ContentType       string
	ContentCreatedAt  string
	ContentModifiedAt string
}

func parseUploadRequest(r *http.Request, requireParent bool) (parsedUpload, error) {
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			return parsedUpload{}, fmt.Errorf("invalid multipart/form-data payload: %w", err)
		}
		var attrs struct {
			Name   string `json:"name"`
			Parent *struct {
				ID string `json:"id"`
			} `json:"parent"`
			ContentCreatedAt  string `json:"content_created_at"`
			ContentModifiedAt string `json:"content_modified_at"`
		}
		if rawAttrs := strings.TrimSpace(r.FormValue("attributes")); rawAttrs != "" {
			if err := json.Unmarshal([]byte(rawAttrs), &attrs); err != nil {
				return parsedUpload{}, fmt.Errorf("invalid attributes JSON: %w", err)
			}
		}
		filePart, header, err := r.FormFile("file")
		if err != nil {
			return parsedUpload{}, fmt.Errorf("missing multipart file part: %w", err)
		}
		defer filePart.Close()
		data, err := io.ReadAll(io.LimitReader(filePart, 32<<20))
		if err != nil {
			return parsedUpload{}, fmt.Errorf("failed to read file content: %w", err)
		}
		name := strings.TrimSpace(attrs.Name)
		if name == "" && header != nil {
			name = strings.TrimSpace(header.Filename)
		}
		parentID := ""
		if attrs.Parent != nil {
			parentID = strings.TrimSpace(attrs.Parent.ID)
		}
		if requireParent && parentID == "" {
			return parsedUpload{}, errors.New("attributes.parent.id is required")
		}
		partCT := ""
		if header != nil {
			partCT = strings.TrimSpace(header.Header.Get("Content-Type"))
		}
		if partCT == "" || partCT == "application/octet-stream" {
			partCT = detectContentType(name, data)
		}
		return parsedUpload{
			Name:              name,
			ParentID:          parentID,
			Content:           data,
			ContentType:       partCT,
			ContentCreatedAt:  attrs.ContentCreatedAt,
			ContentModifiedAt: attrs.ContentModifiedAt,
		}, nil
	}

	// JSON upload fallback.
	var req struct {
		Name   string `json:"name"`
		Parent *struct {
			ID string `json:"id"`
		} `json:"parent"`
		ParentID          string `json:"parent_id"`
		Content           string `json:"content"`
		ContentBase64     string `json:"content_base64"`
		ContentType       string `json:"content_type"`
		ContentCreatedAt  string `json:"content_created_at"`
		ContentModifiedAt string `json:"content_modified_at"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		return parsedUpload{}, fmt.Errorf("invalid JSON upload payload: %w", err)
	}
	var data []byte
	if req.ContentBase64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(req.ContentBase64)
		if err != nil {
			return parsedUpload{}, fmt.Errorf("invalid content_base64: %w", err)
		}
		data = decoded
	} else {
		data = []byte(req.Content)
	}
	parentID := strings.TrimSpace(req.ParentID)
	if req.Parent != nil && strings.TrimSpace(req.Parent.ID) != "" {
		parentID = strings.TrimSpace(req.Parent.ID)
	}
	if requireParent && parentID == "" {
		parentID = RootFolderID
	}
	partCT := strings.TrimSpace(req.ContentType)
	if partCT == "" {
		partCT = detectContentType(req.Name, data)
	}
	return parsedUpload{
		Name:              strings.TrimSpace(req.Name),
		ParentID:          parentID,
		Content:           data,
		ContentType:       partCT,
		ContentCreatedAt:  req.ContentCreatedAt,
		ContentModifiedAt: req.ContentModifiedAt,
	}, nil
}

func (t *Twin) handleUploadFile(w http.ResponseWriter, r *http.Request, actor User) {
	up, err := parseUploadRequest(r, true)
	if err != nil {
		writeBoxError(w, http.StatusBadRequest, "bad_request", err.Error(), nil)
		return
	}
	if up.Name == "" || strings.ContainsAny(up.Name, `/\`) {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "File name is required and cannot contain slashes", nil)
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, ok, err := t.getFolderRecordLocked(ctx, up.ParentID); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load parent folder", nil)
		return
	} else if !ok {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Parent folder %q not found", up.ParentID), nil)
		return
	}

	if conflict, exists, err := t.checkNameConflictLocked(ctx, up.ParentID, up.Name, "", ""); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to check name conflict", nil)
		return
	} else if exists {
		writeBoxError(w, http.StatusConflict, "item_name_in_use", "Item with the same name already exists", map[string]any{
			"conflicts": conflict,
		})
		return
	}

	now := store.NowUTC()
	cca := up.ContentCreatedAt
	if cca == "" {
		cca = now
	}
	cma := up.ContentModifiedAt
	if cma == "" {
		cma = now
	}

	rec := FileRecord{
		ID:                t.nextIDLocked(ctx),
		Name:              up.Name,
		ParentID:          up.ParentID,
		Size:              int64(len(up.Content)),
		SHA1:              computeSHA1(up.Content),
		VersionID:         t.nextIDLocked(ctx),
		VersionNumber:     1,
		Sequence:          0,
		ContentType:       up.ContentType,
		CreatedAt:         now,
		ModifiedAt:        now,
		ContentCreatedAt:  cca,
		ContentModifiedAt: cma,
		CreatedBy:         actor.mini(),
		ModifiedBy:        actor.mini(),
		OwnedBy:           actor.mini(),
		ItemStatus:        "active",
	}
	if err := t.repo.Put(ctx, recordKindFile, rec.ID, rec); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to store file metadata", nil)
		return
	}
	if err := t.repo.Put(ctx, recordKindBlob, rec.ID, fileBlob{ID: rec.ID, Data: up.Content}); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to store file content", nil)
		return
	}

	fileResp := t.buildFileResponseLocked(ctx, rec)
	t.dispatchWebhookLocked(ctx, "FILE.UPLOADED", "file", rec.ID, rec.ParentID, actor.mini(), fileResp)
	saasutil.WriteJSON(w, http.StatusCreated, map[string]any{
		"total_count": 1,
		"entries":     []File{fileResp},
	})
}

func (t *Twin) handleUploadFileVersion(w http.ResponseWriter, r *http.Request, id string, actor User) {
	up, err := parseUploadRequest(r, false)
	if err != nil {
		writeBoxError(w, http.StatusBadRequest, "bad_request", err.Error(), nil)
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	rec, ok, err := t.getFileRecordLocked(ctx, id)
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load file", nil)
		return
	}
	if !ok {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("File %q not found", id), nil)
		return
	}

	now := store.NowUTC()
	if up.Name != "" && up.Name != rec.Name {
		if conflict, exists, err := t.checkNameConflictLocked(ctx, rec.ParentID, up.Name, "file", rec.ID); err != nil {
			writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to check conflict", nil)
			return
		} else if exists {
			writeBoxError(w, http.StatusConflict, "item_name_in_use", "Item with the same name already exists", map[string]any{
				"conflicts": conflict,
			})
			return
		}
		rec.Name = up.Name
	}
	rec.Size = int64(len(up.Content))
	rec.SHA1 = computeSHA1(up.Content)
	rec.VersionID = t.nextIDLocked(ctx)
	rec.VersionNumber++
	rec.Sequence++
	rec.ModifiedAt = now
	if up.ContentModifiedAt != "" {
		rec.ContentModifiedAt = up.ContentModifiedAt
	} else {
		rec.ContentModifiedAt = now
	}
	rec.ModifiedBy = actor.mini()
	if up.ContentType != "" {
		rec.ContentType = up.ContentType
	}

	if err := t.repo.Put(ctx, recordKindFile, rec.ID, rec); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to update file metadata", nil)
		return
	}
	if err := t.repo.Put(ctx, recordKindBlob, rec.ID, fileBlob{ID: rec.ID, Data: up.Content}); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to store file content", nil)
		return
	}

	fileResp := t.buildFileResponseLocked(ctx, rec)
	t.dispatchWebhookLocked(ctx, "FILE.UPLOADED", "file", rec.ID, rec.ParentID, actor.mini(), fileResp)
	saasutil.WriteJSON(w, http.StatusCreated, map[string]any{
		"total_count": 1,
		"entries":     []File{fileResp},
	})
}

func (t *Twin) handleGetFile(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	rec, ok, err := t.getFileRecordLocked(ctx, id)
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load file", nil)
		return
	}
	if !ok {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("File %q not found", id), nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.buildFileResponseLocked(ctx, rec))
}

func (t *Twin) handleUpdateFile(w http.ResponseWriter, r *http.Request, id string, actor User) {
	var raw map[string]json.RawMessage
	if err := saasutil.DecodeJSON(r, &raw); err != nil {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "Invalid JSON request body", nil)
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	rec, ok, err := t.getFileRecordLocked(ctx, id)
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load file", nil)
		return
	}
	if !ok {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("File %q not found", id), nil)
		return
	}

	newName := rec.Name
	newParentID := rec.ParentID
	var renamed, moved bool
	var sharedLinkTrigger string

	if b, has := raw["name"]; has {
		var s string
		if err := json.Unmarshal(b, &s); err != nil || strings.TrimSpace(s) == "" || strings.ContainsAny(s, `/\`) {
			writeBoxError(w, http.StatusBadRequest, "bad_request", "Invalid file name", nil)
			return
		}
		s = strings.TrimSpace(s)
		if s != rec.Name {
			newName = s
			renamed = true
		}
	}

	if b, has := raw["parent"]; has {
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(b, &p); err != nil || strings.TrimSpace(p.ID) == "" {
			writeBoxError(w, http.StatusBadRequest, "bad_request", "Invalid parent object", nil)
			return
		}
		targetParent := strings.TrimSpace(p.ID)
		if _, pok, err := t.getFolderRecordLocked(ctx, targetParent); err != nil {
			writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load parent folder", nil)
			return
		} else if !pok {
			writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Target parent folder %q not found", targetParent), nil)
			return
		}
		if targetParent != rec.ParentID {
			newParentID = targetParent
			moved = true
		}
	}

	if renamed || moved {
		if conflict, exists, err := t.checkNameConflictLocked(ctx, newParentID, newName, "file", id); err != nil {
			writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to check name conflict", nil)
			return
		} else if exists {
			writeBoxError(w, http.StatusConflict, "item_name_in_use", "Item with the same name already exists in target folder", map[string]any{
				"conflicts": conflict,
			})
			return
		}
	}

	if b, has := raw["description"]; has {
		var s string
		if err := json.Unmarshal(b, &s); err == nil {
			rec.Description = s
		}
	}
	if b, has := raw["tags"]; has {
		var tags []string
		if err := json.Unmarshal(b, &tags); err == nil {
			rec.Tags = tags
		}
	}
	if b, has := raw["lock"]; has {
		trimmed := strings.TrimSpace(string(b))
		if trimmed == "null" {
			rec.Lock = nil
		} else {
			var lk FileLock
			if err := json.Unmarshal(b, &lk); err == nil {
				if lk.Type == "" {
					lk.Type = "lock"
				}
				if lk.ID == "" {
					lk.ID = t.nextIDLocked(ctx)
				}
				if lk.Access == "" {
					lk.Access = "lock"
				}
				lk.CreatedBy = actor.mini()
				lk.CreatedAt = store.NowUTC()
				rec.Lock = &lk
			}
		}
	}
	if b, has := raw["shared_link"]; has {
		hadLink := rec.SharedLink != nil
		sl, err := t.applySharedLinkUpdate(rec.SharedLink, b, true, rec.ID)
		if err != nil {
			writeBoxError(w, http.StatusBadRequest, "bad_request", err.Error(), nil)
			return
		}
		rec.SharedLink = sl
		switch {
		case !hadLink && sl != nil:
			sharedLinkTrigger = "SHARED_LINK.CREATED"
		case hadLink && sl != nil:
			sharedLinkTrigger = "SHARED_LINK.UPDATED"
		case hadLink && sl == nil:
			sharedLinkTrigger = "SHARED_LINK.DELETED"
		}
	}

	rec.Name = newName
	rec.ParentID = newParentID
	rec.Sequence++
	rec.ModifiedAt = store.NowUTC()
	rec.ModifiedBy = actor.mini()

	if err := t.repo.Put(ctx, recordKindFile, rec.ID, rec); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to update file", nil)
		return
	}

	resp := t.buildFileResponseLocked(ctx, rec)
	if renamed {
		t.dispatchWebhookLocked(ctx, "FILE.RENAMED", "file", rec.ID, rec.ParentID, actor.mini(), resp)
	}
	if moved {
		t.dispatchWebhookLocked(ctx, "FILE.MOVED", "file", rec.ID, rec.ParentID, actor.mini(), resp)
	}
	if sharedLinkTrigger != "" {
		t.dispatchWebhookLocked(ctx, sharedLinkTrigger, "file", rec.ID, rec.ParentID, actor.mini(), resp)
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) handleDeleteFile(w http.ResponseWriter, r *http.Request, id string, actor User) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	rec, ok, err := t.getFileRecordLocked(ctx, id)
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load file", nil)
		return
	}
	if !ok {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("File %q not found", id), nil)
		return
	}

	snapshot := t.buildFileResponseLocked(ctx, rec)
	if err := t.deleteFileDataLocked(ctx, id); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to delete file", nil)
		return
	}

	t.dispatchWebhookLocked(ctx, "FILE.DELETED", "file", rec.ID, rec.ParentID, actor.mini(), snapshot)
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) deleteFileDataLocked(ctx context.Context, fileID string) error {
	t.deleteCollaborationsForItemLocked(ctx, "file", fileID)
	t.deleteTasksForFileLocked(ctx, fileID)
	_, _ = t.repo.Delete(ctx, recordKindBlob, fileID)
	_, err := t.repo.Delete(ctx, recordKindFile, fileID)
	return err
}

func (t *Twin) handleDownloadFile(w http.ResponseWriter, r *http.Request, id string, actor User) {
	ctx := r.Context()
	t.mu.Lock()
	rec, ok, err := t.getFileRecordLocked(ctx, id)
	if err != nil {
		t.mu.Unlock()
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load file", nil)
		return
	}
	if !ok {
		t.mu.Unlock()
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("File %q not found", id), nil)
		return
	}
	var blob fileBlob
	if err := t.repo.Get(ctx, recordKindBlob, id, &blob); err != nil && !errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load file bytes", nil)
		return
	}
	fileResp := t.buildFileResponseLocked(ctx, rec)
	t.dispatchWebhookLocked(ctx, "FILE.DOWNLOADED", "file", rec.ID, rec.ParentID, actor.mini(), fileResp)
	t.mu.Unlock()

	ct := rec.ContentType
	if ct == "" {
		ct = detectContentType(rec.Name, blob.Data)
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, strings.ReplaceAll(rec.Name, `"`, `\"`)))
	w.Header().Set("Content-Length", strconv.Itoa(len(blob.Data)))
	w.Header().Set("ETag", strconv.FormatInt(rec.Sequence, 10))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(blob.Data)
}

// -----------------------------------------------------------------------------
// Shared Link Helpers
// -----------------------------------------------------------------------------

func (t *Twin) buildSharedLink(access, existingURL string, unsharedAt *string, perms *SharedLinkPermissions, isFile bool, fileID string) *SharedLink {
	acc := strings.ToLower(strings.TrimSpace(access))
	if acc == "" {
		acc = "open"
	}
	linkURL := strings.TrimSpace(existingURL)
	if linkURL == "" {
		linkURL = fmt.Sprintf("https://box.%s/s/%s", t.tld, saasutil.RandomID("", 12))
	}
	p := &SharedLinkPermissions{
		CanDownload: true,
		CanPreview:  true,
		CanEdit:     false,
	}
	if perms != nil {
		p.CanDownload = perms.CanDownload
		p.CanPreview = perms.CanPreview
		p.CanEdit = perms.CanEdit
	}
	var dlURL *string
	if isFile && p.CanDownload {
		u := fmt.Sprintf("https://box.%s/shared/static/%s", t.tld, saasutil.RandomID("", 12))
		dlURL = &u
	}
	effPerm := "can_preview"
	if p.CanEdit {
		effPerm = "can_edit"
	} else if p.CanDownload {
		effPerm = "can_download"
	}
	return &SharedLink{
		URL:               linkURL,
		DownloadURL:       dlURL,
		EffectiveAccess:   acc,
		EffectivePerm:     effPerm,
		IsPasswordEnabled: false,
		UnsharedAt:        unsharedAt,
		Access:            acc,
		Permissions:       p,
	}
}

func (t *Twin) applySharedLinkUpdate(existing *SharedLink, raw json.RawMessage, isFile bool, itemID string) (*SharedLink, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "null" {
		return nil, nil
	}
	var req struct {
		Access      string                 `json:"access"`
		Password    *string                `json:"password"`
		UnsharedAt  *string                `json:"unshared_at"`
		VanityName  *string                `json:"vanity_name"`
		Permissions *SharedLinkPermissions `json:"permissions"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, errors.New("invalid shared_link object")
	}
	acc := strings.ToLower(strings.TrimSpace(req.Access))
	if acc != "" && !validSharedLinkAccess[acc] {
		return nil, fmt.Errorf("invalid shared_link.access %q (expected open, company, or collaborators)", req.Access)
	}
	existingURL := ""
	if existing != nil {
		existingURL = existing.URL
		if acc == "" {
			acc = existing.Access
		}
	}
	if acc == "" {
		acc = "open"
	}
	perms := req.Permissions
	if perms == nil && existing != nil {
		perms = existing.Permissions
	}
	unsharedAt := req.UnsharedAt
	if unsharedAt == nil && existing != nil {
		unsharedAt = existing.UnsharedAt
	}
	sl := t.buildSharedLink(acc, existingURL, unsharedAt, perms, isFile, itemID)
	if req.Password != nil && *req.Password != "" {
		sl.IsPasswordEnabled = true
	} else if existing != nil && req.Password == nil {
		sl.IsPasswordEnabled = existing.IsPasswordEnabled
	}
	if req.VanityName != nil && strings.TrimSpace(*req.VanityName) != "" {
		vn := strings.TrimSpace(*req.VanityName)
		vu := fmt.Sprintf("https://box.%s/v/%s", t.tld, vn)
		sl.VanityName = &vn
		sl.VanityURL = &vu
	}
	return sl, nil
}

// -----------------------------------------------------------------------------
// Collaborations Endpoints (/2.0/collaborations, /2.0/collaborations/{id})
// -----------------------------------------------------------------------------

func (t *Twin) routeCollaborations(w http.ResponseWriter, r *http.Request, segs []string, actor User) {
	switch len(segs) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListCollaborations(w, r)
		case http.MethodPost:
			t.handleCreateCollaboration(w, r, actor)
		default:
			writeMethodNotAllowed(w, http.MethodGet, http.MethodPost)
		}
	case 1:
		id := segs[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetCollaboration(w, r, id)
		case http.MethodPut:
			t.handleUpdateCollaboration(w, r, id, actor)
		case http.MethodDelete:
			t.handleDeleteCollaboration(w, r, id, actor)
		default:
			writeMethodNotAllowed(w, http.MethodGet, http.MethodPut, http.MethodDelete)
		}
	default:
		writeBoxError(w, http.StatusNotFound, "not_found", "The requested endpoint was not found.", nil)
	}
}

func (t *Twin) listCollaborationsLocked(ctx context.Context) ([]Collaboration, error) {
	recs, err := t.repo.List(ctx, recordKindCollaboration)
	if err != nil {
		return nil, err
	}
	out := make([]Collaboration, 0, len(recs))
	for _, r := range recs {
		var c Collaboration
		if err := json.Unmarshal(r.Payload, &c); err == nil {
			out = append(out, c)
		}
	}
	return out, nil
}

func (t *Twin) deleteCollaborationsForItemLocked(ctx context.Context, itemType, itemID string) {
	collabs, err := t.listCollaborationsLocked(ctx)
	if err != nil {
		return
	}
	for _, c := range collabs {
		if c.Item.Type == itemType && c.Item.ID == itemID {
			_, _ = t.repo.Delete(ctx, recordKindCollaboration, c.ID)
		}
	}
}

func (t *Twin) handleListCollaborations(w http.ResponseWriter, r *http.Request) {
	statusFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
	limit := saasutil.IntQuery(r, "limit", 100, 1000)
	offset := saasutil.IntQuery(r, "offset", 0, 0)

	ctx := r.Context()
	t.mu.Lock()
	collabs, err := t.listCollaborationsLocked(ctx)
	t.mu.Unlock()
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to list collaborations", nil)
		return
	}

	filtered := make([]Collaboration, 0, len(collabs))
	for _, c := range collabs {
		if statusFilter != "" && !strings.EqualFold(c.Status, statusFilter) {
			continue
		}
		filtered = append(filtered, c)
	}
	page, _ := saasutil.PaginateSlice(filtered, offset, limit)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"total_count": len(filtered),
		"entries":     page,
		"limit":       limit,
		"offset":      offset,
	})
}

func (t *Twin) handleListItemCollaborations(w http.ResponseWriter, r *http.Request, itemType, itemID string) {
	limit := saasutil.IntQuery(r, "limit", 100, 1000)
	offset := saasutil.IntQuery(r, "offset", 0, 0)

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, ok := t.resolveItemMiniLocked(ctx, itemType, itemID); !ok {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("%s %q not found", itemType, itemID), nil)
		return
	}
	collabs, err := t.listCollaborationsLocked(ctx)
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to list collaborations", nil)
		return
	}
	filtered := make([]Collaboration, 0)
	for _, c := range collabs {
		if c.Item.Type == itemType && c.Item.ID == itemID {
			filtered = append(filtered, c)
		}
	}
	page, _ := saasutil.PaginateSlice(filtered, offset, limit)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"total_count": len(filtered),
		"entries":     page,
		"limit":       limit,
		"offset":      offset,
	})
}

func (t *Twin) handleCreateCollaboration(w http.ResponseWriter, r *http.Request, actor User) {
	var req struct {
		Item *struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		} `json:"item"`
		AccessibleBy *struct {
			Type  string `json:"type"`
			ID    string `json:"id"`
			Name  string `json:"name"`
			Login string `json:"login"`
		} `json:"accessible_by"`
		Role        string  `json:"role"`
		Status      string  `json:"status"`
		ExpiresAt   *string `json:"expires_at"`
		CanViewPath bool    `json:"can_view_path"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "Invalid JSON request body", nil)
		return
	}
	if req.Item == nil || strings.TrimSpace(req.Item.ID) == "" || (req.Item.Type != "file" && req.Item.Type != "folder") {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "item with type ('file' or 'folder') and id is required", nil)
		return
	}
	if req.AccessibleBy == nil || (strings.TrimSpace(req.AccessibleBy.ID) == "" && strings.TrimSpace(req.AccessibleBy.Login) == "") {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "accessible_by with id or login is required", nil)
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if !validCollaborationRoles[role] {
		writeBoxError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("invalid collaboration role %q", req.Role), nil)
		return
	}
	status := strings.ToLower(strings.TrimSpace(req.Status))
	if status == "" {
		status = "accepted"
	} else if !validCollaborationStatuses[status] {
		writeBoxError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("invalid collaboration status %q", req.Status), nil)
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	itemMini, ok := t.resolveItemMiniLocked(ctx, req.Item.Type, strings.TrimSpace(req.Item.ID))
	if !ok {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("%s %q not found", req.Item.Type, req.Item.ID), nil)
		return
	}

	accType := strings.TrimSpace(req.AccessibleBy.Type)
	if accType == "" {
		accType = "user"
	}
	acc, inviteEmail := t.resolveCollaboratorLocked(ctx, accType, strings.TrimSpace(req.AccessibleBy.ID), strings.TrimSpace(req.AccessibleBy.Name), strings.TrimSpace(req.AccessibleBy.Login))

	now := store.NowUTC()
	var ackAt *string
	if status == "accepted" {
		ackAt = strPtr(now)
	}
	collab := Collaboration{
		Type:           "collaboration",
		ID:             t.nextIDLocked(ctx),
		Item:           itemMini,
		AccessibleBy:   acc,
		InviteEmail:    inviteEmail,
		Role:           role,
		ExpiresAt:      req.ExpiresAt,
		Status:         status,
		CreatedBy:      actor.mini(),
		CreatedAt:      now,
		ModifiedAt:     now,
		AcknowledgedAt: ackAt,
		CanViewPath:    req.CanViewPath,
	}
	if err := t.repo.Put(ctx, recordKindCollaboration, collab.ID, collab); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to create collaboration", nil)
		return
	}

	parentFolderID := t.itemParentFolderIDLocked(ctx, collab.Item.Type, collab.Item.ID)
	t.dispatchWebhookLocked(ctx, "COLLABORATION.CREATED", collab.Item.Type, collab.Item.ID, parentFolderID, actor.mini(), collab)
	saasutil.WriteJSON(w, http.StatusCreated, collab)
}

func (t *Twin) handleGetCollaboration(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	t.mu.Lock()
	var collab Collaboration
	err := t.repo.Get(ctx, recordKindCollaboration, id, &collab)
	t.mu.Unlock()
	if errors.Is(err, store.ErrNotFound) {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Collaboration %q not found", id), nil)
		return
	}
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load collaboration", nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, collab)
}

func (t *Twin) handleUpdateCollaboration(w http.ResponseWriter, r *http.Request, id string, actor User) {
	var req struct {
		Role        string  `json:"role"`
		Status      string  `json:"status"`
		ExpiresAt   *string `json:"expires_at"`
		CanViewPath *bool   `json:"can_view_path"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "Invalid JSON request body", nil)
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	var collab Collaboration
	err := t.repo.Get(ctx, recordKindCollaboration, id, &collab)
	if errors.Is(err, store.ErrNotFound) {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Collaboration %q not found", id), nil)
		return
	}
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load collaboration", nil)
		return
	}

	trigger := "COLLABORATION.UPDATED"
	if req.Role != "" {
		role := strings.ToLower(strings.TrimSpace(req.Role))
		if !validCollaborationRoles[role] {
			writeBoxError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("invalid collaboration role %q", req.Role), nil)
			return
		}
		collab.Role = role
	}
	if req.Status != "" {
		status := strings.ToLower(strings.TrimSpace(req.Status))
		if !validCollaborationStatuses[status] {
			writeBoxError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("invalid collaboration status %q", req.Status), nil)
			return
		}
		collab.Status = status
		now := store.NowUTC()
		if status == "accepted" {
			collab.AcknowledgedAt = strPtr(now)
			trigger = "COLLABORATION.ACCEPTED"
		} else if status == "rejected" {
			collab.AcknowledgedAt = strPtr(now)
			trigger = "COLLABORATION.REJECTED"
		}
	}
	if req.ExpiresAt != nil {
		collab.ExpiresAt = req.ExpiresAt
	}
	if req.CanViewPath != nil {
		collab.CanViewPath = *req.CanViewPath
	}
	collab.ModifiedAt = store.NowUTC()

	if err := t.repo.Put(ctx, recordKindCollaboration, collab.ID, collab); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to update collaboration", nil)
		return
	}

	parentFolderID := t.itemParentFolderIDLocked(ctx, collab.Item.Type, collab.Item.ID)
	t.dispatchWebhookLocked(ctx, trigger, collab.Item.Type, collab.Item.ID, parentFolderID, actor.mini(), collab)
	saasutil.WriteJSON(w, http.StatusOK, collab)
}

func (t *Twin) handleDeleteCollaboration(w http.ResponseWriter, r *http.Request, id string, actor User) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	var collab Collaboration
	err := t.repo.Get(ctx, recordKindCollaboration, id, &collab)
	if errors.Is(err, store.ErrNotFound) {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Collaboration %q not found", id), nil)
		return
	}
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load collaboration", nil)
		return
	}
	if _, err := t.repo.Delete(ctx, recordKindCollaboration, id); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to delete collaboration", nil)
		return
	}
	parentFolderID := t.itemParentFolderIDLocked(ctx, collab.Item.Type, collab.Item.ID)
	t.dispatchWebhookLocked(ctx, "COLLABORATION.REMOVED", collab.Item.Type, collab.Item.ID, parentFolderID, actor.mini(), collab)
	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Tasks & Task Assignments Endpoints
// -----------------------------------------------------------------------------

func (t *Twin) routeTasks(w http.ResponseWriter, r *http.Request, segs []string, actor User) {
	switch len(segs) {
	case 0:
		if r.Method != http.MethodPost {
			writeMethodNotAllowed(w, http.MethodPost)
			return
		}
		t.handleCreateTask(w, r, actor)
	case 1:
		id := segs[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetTask(w, r, id)
		case http.MethodPut:
			t.handleUpdateTask(w, r, id)
		case http.MethodDelete:
			t.handleDeleteTask(w, r, id)
		default:
			writeMethodNotAllowed(w, http.MethodGet, http.MethodPut, http.MethodDelete)
		}
	case 2:
		if segs[1] == "assignments" {
			if r.Method != http.MethodGet {
				writeMethodNotAllowed(w, http.MethodGet)
				return
			}
			t.handleListTaskAssignments(w, r, segs[0])
			return
		}
		writeBoxError(w, http.StatusNotFound, "not_found", "The requested endpoint was not found.", nil)
	default:
		writeBoxError(w, http.StatusNotFound, "not_found", "The requested endpoint was not found.", nil)
	}
}

func (t *Twin) routeTaskAssignments(w http.ResponseWriter, r *http.Request, segs []string, actor User) {
	switch len(segs) {
	case 0:
		if r.Method != http.MethodPost {
			writeMethodNotAllowed(w, http.MethodPost)
			return
		}
		t.handleCreateTaskAssignment(w, r, actor)
	case 1:
		id := segs[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetTaskAssignment(w, r, id)
		case http.MethodPut:
			t.handleUpdateTaskAssignment(w, r, id, actor)
		case http.MethodDelete:
			t.handleDeleteTaskAssignment(w, r, id)
		default:
			writeMethodNotAllowed(w, http.MethodGet, http.MethodPut, http.MethodDelete)
		}
	default:
		writeBoxError(w, http.StatusNotFound, "not_found", "The requested endpoint was not found.", nil)
	}
}

func (t *Twin) listTaskRecordsLocked(ctx context.Context) ([]TaskRecord, error) {
	recs, err := t.repo.List(ctx, recordKindTask)
	if err != nil {
		return nil, err
	}
	out := make([]TaskRecord, 0, len(recs))
	for _, r := range recs {
		var tr TaskRecord
		if err := json.Unmarshal(r.Payload, &tr); err == nil {
			out = append(out, tr)
		}
	}
	return out, nil
}

func (t *Twin) listTaskAssignmentRecordsLocked(ctx context.Context) ([]TaskAssignmentRecord, error) {
	recs, err := t.repo.List(ctx, recordKindTaskAssignment)
	if err != nil {
		return nil, err
	}
	out := make([]TaskAssignmentRecord, 0, len(recs))
	for _, r := range recs {
		var ar TaskAssignmentRecord
		if err := json.Unmarshal(r.Payload, &ar); err == nil {
			out = append(out, ar)
		}
	}
	return out, nil
}

func (t *Twin) buildTaskAssignmentLocked(ctx context.Context, ar TaskAssignmentRecord) TaskAssignment {
	itemMini, ok := t.resolveItemMiniLocked(ctx, "file", ar.FileID)
	if !ok {
		itemMini = ItemMini{Type: "file", ID: ar.FileID}
	}
	return TaskAssignment{
		Type:            "task_assignment",
		ID:              ar.ID,
		Item:            itemMini,
		AssignedTo:      ar.AssignedTo,
		Message:         ar.Message,
		CompletedAt:     ar.CompletedAt,
		AssignedAt:      ar.AssignedAt,
		RemindedAt:      ar.RemindedAt,
		ResolutionState: ar.ResolutionState,
		AssignedBy:      ar.AssignedBy,
	}
}

func (t *Twin) buildTaskResponseLocked(ctx context.Context, tr TaskRecord) Task {
	itemMini, ok := t.resolveItemMiniLocked(ctx, "file", tr.FileID)
	if !ok {
		itemMini = ItemMini{Type: "file", ID: tr.FileID}
	}
	allAssigns, _ := t.listTaskAssignmentRecordsLocked(ctx)
	entries := make([]TaskAssignment, 0)
	for _, ar := range allAssigns {
		if ar.TaskID == tr.ID {
			entries = append(entries, t.buildTaskAssignmentLocked(ctx, ar))
		}
	}
	return Task{
		Type:    "task",
		ID:      tr.ID,
		Item:    itemMini,
		DueAt:   tr.DueAt,
		Action:  tr.Action,
		Message: tr.Message,
		TaskAssignmentCollection: TaskAssignmentCollection{
			TotalCount: len(entries),
			Entries:    entries,
		},
		IsCompleted:    tr.IsCompleted,
		CreatedBy:      tr.CreatedBy,
		CreatedAt:      tr.CreatedAt,
		CompletionRule: tr.CompletionRule,
	}
}

func (t *Twin) recomputeTaskCompletionLocked(ctx context.Context, taskID string) error {
	var tr TaskRecord
	if err := t.repo.Get(ctx, recordKindTask, taskID, &tr); err != nil {
		return err
	}
	allAssigns, err := t.listTaskAssignmentRecordsLocked(ctx)
	if err != nil {
		return err
	}
	var count, resolved int
	for _, ar := range allAssigns {
		if ar.TaskID == taskID {
			count++
			if isResolvedState(ar.ResolutionState) {
				resolved++
			}
		}
	}
	if count == 0 {
		tr.IsCompleted = false
	} else if tr.CompletionRule == "any_assignee" {
		tr.IsCompleted = resolved > 0
	} else {
		tr.IsCompleted = resolved == count
	}
	return t.repo.Put(ctx, recordKindTask, tr.ID, tr)
}

func (t *Twin) deleteTasksForFileLocked(ctx context.Context, fileID string) {
	tasks, err := t.listTaskRecordsLocked(ctx)
	if err != nil {
		return
	}
	for _, tr := range tasks {
		if tr.FileID == fileID {
			t.deleteAssignmentsForTaskLocked(ctx, tr.ID)
			_, _ = t.repo.Delete(ctx, recordKindTask, tr.ID)
		}
	}
}

func (t *Twin) deleteAssignmentsForTaskLocked(ctx context.Context, taskID string) {
	assigns, err := t.listTaskAssignmentRecordsLocked(ctx)
	if err != nil {
		return
	}
	for _, ar := range assigns {
		if ar.TaskID == taskID {
			_, _ = t.repo.Delete(ctx, recordKindTaskAssignment, ar.ID)
		}
	}
}

func (t *Twin) handleCreateTask(w http.ResponseWriter, r *http.Request, actor User) {
	var req struct {
		Item *struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		} `json:"item"`
		Action         string  `json:"action"`
		Message        string  `json:"message"`
		DueAt          *string `json:"due_at"`
		CompletionRule string  `json:"completion_rule"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "Invalid JSON request body", nil)
		return
	}
	if req.Item == nil || strings.TrimSpace(req.Item.ID) == "" {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "item.id is required", nil)
		return
	}
	if req.Item.Type != "" && req.Item.Type != "file" {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "Tasks can only be created on files (item.type must be 'file')", nil)
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "review"
	} else if !validTaskActions[action] {
		writeBoxError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("invalid task action %q (expected review or complete)", req.Action), nil)
		return
	}
	rule := strings.ToLower(strings.TrimSpace(req.CompletionRule))
	if rule == "" {
		rule = "all_assignees"
	} else if !validTaskCompletionRules[rule] {
		writeBoxError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("invalid completion_rule %q (expected all_assignees or any_assignee)", req.CompletionRule), nil)
		return
	}

	fileID := strings.TrimSpace(req.Item.ID)
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, ok, err := t.getFileRecordLocked(ctx, fileID); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load file", nil)
		return
	} else if !ok {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("File %q not found", fileID), nil)
		return
	}

	tr := TaskRecord{
		ID:             t.nextIDLocked(ctx),
		FileID:         fileID,
		DueAt:          req.DueAt,
		Action:         action,
		Message:        req.Message,
		IsCompleted:    false,
		CreatedBy:      actor.mini(),
		CreatedAt:      store.NowUTC(),
		CompletionRule: rule,
	}
	if err := t.repo.Put(ctx, recordKindTask, tr.ID, tr); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to create task", nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, t.buildTaskResponseLocked(ctx, tr))
}

func (t *Twin) handleGetTask(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	var tr TaskRecord
	err := t.repo.Get(ctx, recordKindTask, id, &tr)
	if errors.Is(err, store.ErrNotFound) {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Task %q not found", id), nil)
		return
	}
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load task", nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.buildTaskResponseLocked(ctx, tr))
}

func (t *Twin) handleUpdateTask(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Action         string  `json:"action"`
		Message        *string `json:"message"`
		DueAt          *string `json:"due_at"`
		CompletionRule string  `json:"completion_rule"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "Invalid JSON request body", nil)
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	var tr TaskRecord
	err := t.repo.Get(ctx, recordKindTask, id, &tr)
	if errors.Is(err, store.ErrNotFound) {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Task %q not found", id), nil)
		return
	}
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load task", nil)
		return
	}
	if req.Action != "" {
		action := strings.ToLower(strings.TrimSpace(req.Action))
		if !validTaskActions[action] {
			writeBoxError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("invalid task action %q", req.Action), nil)
			return
		}
		tr.Action = action
	}
	if req.Message != nil {
		tr.Message = *req.Message
	}
	if req.DueAt != nil {
		tr.DueAt = req.DueAt
	}
	if req.CompletionRule != "" {
		rule := strings.ToLower(strings.TrimSpace(req.CompletionRule))
		if !validTaskCompletionRules[rule] {
			writeBoxError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("invalid completion_rule %q", req.CompletionRule), nil)
			return
		}
		tr.CompletionRule = rule
	}
	if err := t.repo.Put(ctx, recordKindTask, tr.ID, tr); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to update task", nil)
		return
	}
	_ = t.recomputeTaskCompletionLocked(ctx, tr.ID)
	_ = t.repo.Get(ctx, recordKindTask, tr.ID, &tr)
	saasutil.WriteJSON(w, http.StatusOK, t.buildTaskResponseLocked(ctx, tr))
}

func (t *Twin) handleDeleteTask(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	var tr TaskRecord
	err := t.repo.Get(ctx, recordKindTask, id, &tr)
	if errors.Is(err, store.ErrNotFound) {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Task %q not found", id), nil)
		return
	}
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load task", nil)
		return
	}
	t.deleteAssignmentsForTaskLocked(ctx, id)
	if _, err := t.repo.Delete(ctx, recordKindTask, id); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to delete task", nil)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleListFileTasks(w http.ResponseWriter, r *http.Request, fileID string) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, ok, err := t.getFileRecordLocked(ctx, fileID); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load file", nil)
		return
	} else if !ok {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("File %q not found", fileID), nil)
		return
	}

	allTasks, err := t.listTaskRecordsLocked(ctx)
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to list tasks", nil)
		return
	}
	entries := make([]Task, 0)
	for _, tr := range allTasks {
		if tr.FileID == fileID {
			entries = append(entries, t.buildTaskResponseLocked(ctx, tr))
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"total_count": len(entries),
		"entries":     entries,
	})
}

func (t *Twin) handleListTaskAssignments(w http.ResponseWriter, r *http.Request, taskID string) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	var tr TaskRecord
	if err := t.repo.Get(ctx, recordKindTask, taskID, &tr); errors.Is(err, store.ErrNotFound) {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Task %q not found", taskID), nil)
		return
	} else if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load task", nil)
		return
	}
	task := t.buildTaskResponseLocked(ctx, tr)
	saasutil.WriteJSON(w, http.StatusOK, task.TaskAssignmentCollection)
}

func (t *Twin) handleCreateTaskAssignment(w http.ResponseWriter, r *http.Request, actor User) {
	var req struct {
		Task *struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		} `json:"task"`
		AssignTo *struct {
			ID    string `json:"id"`
			Login string `json:"login"`
			Name  string `json:"name"`
		} `json:"assign_to"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "Invalid JSON request body", nil)
		return
	}
	if req.Task == nil || strings.TrimSpace(req.Task.ID) == "" {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "task.id is required", nil)
		return
	}
	if req.AssignTo == nil || (strings.TrimSpace(req.AssignTo.ID) == "" && strings.TrimSpace(req.AssignTo.Login) == "") {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "assign_to with id or login is required", nil)
		return
	}

	taskID := strings.TrimSpace(req.Task.ID)
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	var tr TaskRecord
	if err := t.repo.Get(ctx, recordKindTask, taskID, &tr); errors.Is(err, store.ErrNotFound) {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Task %q not found", taskID), nil)
		return
	} else if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load task", nil)
		return
	}

	assignee := t.resolveUserMiniLocked(ctx, strings.TrimSpace(req.AssignTo.ID), strings.TrimSpace(req.AssignTo.Login), strings.TrimSpace(req.AssignTo.Name))
	ar := TaskAssignmentRecord{
		ID:              t.nextIDLocked(ctx),
		TaskID:          tr.ID,
		FileID:          tr.FileID,
		AssignedTo:      assignee,
		Message:         "",
		AssignedAt:      store.NowUTC(),
		ResolutionState: "incomplete",
		AssignedBy:      actor.mini(),
	}
	if err := t.repo.Put(ctx, recordKindTaskAssignment, ar.ID, ar); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to create task assignment", nil)
		return
	}
	_ = t.recomputeTaskCompletionLocked(ctx, tr.ID)

	resp := t.buildTaskAssignmentLocked(ctx, ar)
	parentFolderID := t.itemParentFolderIDLocked(ctx, "file", tr.FileID)
	t.dispatchWebhookLocked(ctx, "TASK_ASSIGNMENT.CREATED", "file", tr.FileID, parentFolderID, actor.mini(), resp)
	saasutil.WriteJSON(w, http.StatusCreated, resp)
}

func (t *Twin) handleGetTaskAssignment(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	var ar TaskAssignmentRecord
	if err := t.repo.Get(ctx, recordKindTaskAssignment, id, &ar); errors.Is(err, store.ErrNotFound) {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Task assignment %q not found", id), nil)
		return
	} else if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load task assignment", nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.buildTaskAssignmentLocked(ctx, ar))
}

func (t *Twin) handleUpdateTaskAssignment(w http.ResponseWriter, r *http.Request, id string, actor User) {
	var req struct {
		Message         *string `json:"message"`
		ResolutionState string  `json:"resolution_state"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "Invalid JSON request body", nil)
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	var ar TaskAssignmentRecord
	if err := t.repo.Get(ctx, recordKindTaskAssignment, id, &ar); errors.Is(err, store.ErrNotFound) {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Task assignment %q not found", id), nil)
		return
	} else if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load task assignment", nil)
		return
	}

	if req.Message != nil {
		ar.Message = *req.Message
	}
	if req.ResolutionState != "" {
		state := strings.ToLower(strings.TrimSpace(req.ResolutionState))
		if !validResolutionStates[state] {
			writeBoxError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("invalid resolution_state %q (expected approved, rejected, completed, or incomplete)", req.ResolutionState), nil)
			return
		}
		ar.ResolutionState = state
		if isResolvedState(state) {
			ar.CompletedAt = strPtr(store.NowUTC())
		} else {
			ar.CompletedAt = nil
		}
	}

	if err := t.repo.Put(ctx, recordKindTaskAssignment, ar.ID, ar); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to update task assignment", nil)
		return
	}
	_ = t.recomputeTaskCompletionLocked(ctx, ar.TaskID)

	resp := t.buildTaskAssignmentLocked(ctx, ar)
	parentFolderID := t.itemParentFolderIDLocked(ctx, "file", ar.FileID)
	t.dispatchWebhookLocked(ctx, "TASK_ASSIGNMENT.UPDATED", "file", ar.FileID, parentFolderID, actor.mini(), resp)
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) handleDeleteTaskAssignment(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	var ar TaskAssignmentRecord
	if err := t.repo.Get(ctx, recordKindTaskAssignment, id, &ar); errors.Is(err, store.ErrNotFound) {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Task assignment %q not found", id), nil)
		return
	} else if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load task assignment", nil)
		return
	}
	if _, err := t.repo.Delete(ctx, recordKindTaskAssignment, id); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to delete task assignment", nil)
		return
	}
	_ = t.recomputeTaskCompletionLocked(ctx, ar.TaskID)
	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Search Endpoint (GET /2.0/search?query=...)
// -----------------------------------------------------------------------------

func (t *Twin) routeSearch(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) != 0 {
		writeBoxError(w, http.StatusNotFound, "not_found", "The requested endpoint was not found.", nil)
		return
	}
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}

	q := r.URL.Query()
	query := strings.ToLower(strings.TrimSpace(q.Get("query")))
	if query == "" {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "query parameter is required", nil)
		return
	}

	typeFilter := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if typeFilter != "" && typeFilter != "file" && typeFilter != "folder" {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "type must be 'file' or 'folder'", nil)
		return
	}

	ancestorFilter := parseCSVSet(q.Get("ancestor_folder_ids"))
	extFilter := parseCSVSet(q.Get("file_extensions"))
	contentTypes := parseCSVSet(q.Get("content_types"))
	limit := saasutil.IntQuery(r, "limit", 30, 200)
	offset := saasutil.IntQuery(r, "offset", 0, 0)

	matchIn := func(field string) bool {
		if len(contentTypes) == 0 {
			return true
		}
		return contentTypes[field]
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	results := make([]any, 0)

	if typeFilter == "" || typeFilter == "folder" {
		folders, err := t.listFoldersLocked(ctx)
		if err != nil {
			writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to search folders", nil)
			return
		}
		for _, f := range folders {
			if len(extFilter) > 0 {
				continue
			}
			if len(ancestorFilter) > 0 && !hasAnyAncestor(t.ancestorFolderIDsLocked(ctx, f.ParentID), ancestorFilter) {
				continue
			}
			matched := false
			if matchIn("name") && strings.Contains(strings.ToLower(f.Name), query) {
				matched = true
			}
			if !matched && matchIn("description") && strings.Contains(strings.ToLower(f.Description), query) {
				matched = true
			}
			if !matched && matchIn("tags") && tagsContain(f.Tags, query) {
				matched = true
			}
			if matched {
				resp, err := t.buildFolderResponseLocked(ctx, f, false, 0, 0)
				if err == nil {
					results = append(results, resp)
				}
			}
		}
	}

	if typeFilter == "" || typeFilter == "file" {
		files, err := t.listFilesLocked(ctx)
		if err != nil {
			writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to search files", nil)
			return
		}
		for _, f := range files {
			if len(extFilter) > 0 {
				ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(f.Name), "."))
				if !extFilter[ext] {
					continue
				}
			}
			if len(ancestorFilter) > 0 && !hasAnyAncestor(t.ancestorFolderIDsLocked(ctx, f.ParentID), ancestorFilter) {
				continue
			}
			matched := false
			if matchIn("name") && strings.Contains(strings.ToLower(f.Name), query) {
				matched = true
			}
			if !matched && matchIn("description") && strings.Contains(strings.ToLower(f.Description), query) {
				matched = true
			}
			if !matched && matchIn("tags") && tagsContain(f.Tags, query) {
				matched = true
			}
			if !matched && matchIn("file_content") {
				var blob fileBlob
				if err := t.repo.Get(ctx, recordKindBlob, f.ID, &blob); err == nil && utf8.Valid(blob.Data) {
					if strings.Contains(strings.ToLower(string(blob.Data)), query) {
						matched = true
					}
				}
			}
			if matched {
				results = append(results, t.buildFileResponseLocked(ctx, f))
			}
		}
	}

	page, _ := saasutil.PaginateSlice(results, offset, limit)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"total_count": len(results),
		"entries":     page,
		"limit":       limit,
		"offset":      offset,
	})
}

// -----------------------------------------------------------------------------
// Webhooks Endpoints (/2.0/webhooks, /2.0/webhooks/{id}) & Outbound Dispatch
// -----------------------------------------------------------------------------

func (t *Twin) routeWebhooks(w http.ResponseWriter, r *http.Request, segs []string, actor User) {
	switch len(segs) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListWebhooks(w, r)
		case http.MethodPost:
			t.handleCreateWebhook(w, r, actor)
		default:
			writeMethodNotAllowed(w, http.MethodGet, http.MethodPost)
		}
	case 1:
		id := segs[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetWebhook(w, r, id)
		case http.MethodPut:
			t.handleUpdateWebhook(w, r, id)
		case http.MethodDelete:
			t.handleDeleteWebhook(w, r, id)
		default:
			writeMethodNotAllowed(w, http.MethodGet, http.MethodPut, http.MethodDelete)
		}
	default:
		writeBoxError(w, http.StatusNotFound, "not_found", "The requested endpoint was not found.", nil)
	}
}

func (t *Twin) listWebhookRecordsLocked(ctx context.Context) ([]WebhookRecord, error) {
	recs, err := t.repo.List(ctx, recordKindWebhook)
	if err != nil {
		return nil, err
	}
	out := make([]WebhookRecord, 0, len(recs))
	for _, r := range recs {
		var wr WebhookRecord
		if err := json.Unmarshal(r.Payload, &wr); err == nil {
			out = append(out, wr)
		}
	}
	return out, nil
}

func (t *Twin) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	limit := saasutil.IntQuery(r, "limit", 100, 200)
	offset := saasutil.IntQuery(r, "offset", 0, 0)

	ctx := r.Context()
	t.mu.Lock()
	recs, err := t.listWebhookRecordsLocked(ctx)
	t.mu.Unlock()
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to list webhooks", nil)
		return
	}
	entries := make([]Webhook, len(recs))
	for i, r := range recs {
		entries[i] = r.Webhook
	}
	page, hasMore := saasutil.PaginateSlice(entries, offset, limit)
	var nextMarker *string
	if hasMore {
		m := strconv.Itoa(offset + len(page))
		nextMarker = &m
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"total_count": len(entries),
		"entries":     page,
		"limit":       limit,
		"next_marker": nextMarker,
	})
}

func (t *Twin) handleCreateWebhook(w http.ResponseWriter, r *http.Request, actor User) {
	var req struct {
		Target       *WebhookTarget `json:"target"`
		Address      string         `json:"address"`
		Triggers     []string       `json:"triggers"`
		PrimaryKey   string         `json:"primary_key"`
		SecondaryKey string         `json:"secondary_key"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "Invalid JSON request body", nil)
		return
	}
	if req.Target == nil || strings.TrimSpace(req.Target.ID) == "" || (req.Target.Type != "file" && req.Target.Type != "folder") {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "target with type ('file' or 'folder') and id is required", nil)
		return
	}
	addr := strings.TrimSpace(req.Address)
	if addr == "" || (!strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://")) {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "address must be a valid HTTP or HTTPS URL", nil)
		return
	}
	if len(req.Triggers) == 0 {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "triggers must be a non-empty list of Box webhook event names", nil)
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, ok := t.resolveItemMiniLocked(ctx, req.Target.Type, strings.TrimSpace(req.Target.ID)); !ok {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Webhook target %s %q not found", req.Target.Type, req.Target.ID), nil)
		return
	}

	pk := strings.TrimSpace(req.PrimaryKey)
	if pk == "" {
		pk = t.effectiveWebhookPrimaryKeyLocked(ctx)
	}

	wr := WebhookRecord{
		Webhook: Webhook{
			ID:        t.nextIDLocked(ctx),
			Type:      "webhook",
			Target:    WebhookTarget{ID: strings.TrimSpace(req.Target.ID), Type: req.Target.Type},
			CreatedBy: actor.mini(),
			CreatedAt: store.NowUTC(),
			Address:   addr,
			Triggers:  req.Triggers,
		},
		PrimaryKey:   pk,
		SecondaryKey: strings.TrimSpace(req.SecondaryKey),
	}
	if err := t.repo.Put(ctx, recordKindWebhook, wr.ID, wr); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to create webhook", nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, wr.Webhook)
}

func (t *Twin) handleGetWebhook(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	t.mu.Lock()
	var wr WebhookRecord
	err := t.repo.Get(ctx, recordKindWebhook, id, &wr)
	t.mu.Unlock()
	if errors.Is(err, store.ErrNotFound) {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Webhook %q not found", id), nil)
		return
	}
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load webhook", nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, wr.Webhook)
}

func (t *Twin) handleUpdateWebhook(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Target   *WebhookTarget `json:"target"`
		Address  string         `json:"address"`
		Triggers []string       `json:"triggers"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeBoxError(w, http.StatusBadRequest, "bad_request", "Invalid JSON request body", nil)
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	var wr WebhookRecord
	err := t.repo.Get(ctx, recordKindWebhook, id, &wr)
	if errors.Is(err, store.ErrNotFound) {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Webhook %q not found", id), nil)
		return
	}
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to load webhook", nil)
		return
	}

	if req.Target != nil {
		if strings.TrimSpace(req.Target.ID) == "" || (req.Target.Type != "file" && req.Target.Type != "folder") {
			writeBoxError(w, http.StatusBadRequest, "bad_request", "target must have valid type and id", nil)
			return
		}
		if _, ok := t.resolveItemMiniLocked(ctx, req.Target.Type, strings.TrimSpace(req.Target.ID)); !ok {
			writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Webhook target %s %q not found", req.Target.Type, req.Target.ID), nil)
			return
		}
		wr.Target = WebhookTarget{ID: strings.TrimSpace(req.Target.ID), Type: req.Target.Type}
	}
	if req.Address != "" {
		addr := strings.TrimSpace(req.Address)
		if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
			writeBoxError(w, http.StatusBadRequest, "bad_request", "address must be a valid HTTP or HTTPS URL", nil)
			return
		}
		wr.Address = addr
	}
	if req.Triggers != nil {
		if len(req.Triggers) == 0 {
			writeBoxError(w, http.StatusBadRequest, "bad_request", "triggers cannot be empty", nil)
			return
		}
		wr.Triggers = req.Triggers
	}

	if err := t.repo.Put(ctx, recordKindWebhook, wr.ID, wr); err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to update webhook", nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, wr.Webhook)
}

func (t *Twin) handleDeleteWebhook(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	t.mu.Lock()
	deleted, err := t.repo.Delete(ctx, recordKindWebhook, id)
	t.mu.Unlock()
	if err != nil {
		writeBoxError(w, http.StatusInternalServerError, "internal_server_error", "failed to delete webhook", nil)
		return
	}
	if !deleted {
		writeBoxError(w, http.StatusNotFound, "not_found", fmt.Sprintf("Webhook %q not found", id), nil)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) dispatchWebhookLocked(ctx context.Context, trigger, itemType, itemID, parentFolderID string, actor UserMini, source any) {
	hooks, err := t.listWebhookRecordsLocked(ctx)
	if err != nil || len(hooks) == 0 {
		return
	}

	// Build ancestor folder set for scope matching.
	ancestors := make(map[string]bool)
	if itemType == "folder" {
		ancestors[itemID] = true
	}
	for _, aid := range t.ancestorFolderIDsLocked(ctx, parentFolderID) {
		ancestors[aid] = true
	}

	for _, hook := range hooks {
		if !webhookMatchesTrigger(hook.Triggers, trigger) {
			continue
		}
		scopeMatch := false
		if hook.Target.Type == itemType && hook.Target.ID == itemID {
			scopeMatch = true
		} else if hook.Target.Type == "folder" && ancestors[hook.Target.ID] {
			scopeMatch = true
		}
		if !scopeMatch {
			continue
		}

		deliveryID := store.NewUUIDv7()
		timestamp := store.NowUTC()
		eventPayload := WebhookEventPayload{
			Type:      "webhook_event",
			ID:        deliveryID,
			CreatedAt: timestamp,
			Trigger:   trigger,
			Webhook: WebhookMini{
				ID:   hook.ID,
				Type: "webhook",
			},
			CreatedBy:      actor,
			Source:         source,
			AdditionalInfo: map[string]any{},
		}
		body, err := json.Marshal(eventPayload)
		if err != nil {
			continue
		}

		primaryKey := hook.PrimaryKey
		if primaryKey == "" {
			primaryKey = t.effectiveWebhookPrimaryKeyLocked(ctx)
		}
		// Box Webhook v2 signature: base64(HMAC-SHA256(key, body + box-delivery-timestamp)).
		sigInput := make([]byte, 0, len(body)+len(timestamp))
		sigInput = append(sigInput, body...)
		sigInput = append(sigInput, []byte(timestamp)...)

		headers := map[string]string{
			"box-delivery-id":         deliveryID,
			"box-delivery-timestamp":  timestamp,
			"box-signature-version":   "1",
			"box-signature-algorithm": "HmacSHA256",
			"box-signature-primary":   saasutil.HMACSHA256Base64(primaryKey, sigInput),
		}
		if hook.SecondaryKey != "" {
			headers["box-signature-secondary"] = saasutil.HMACSHA256Base64(hook.SecondaryKey, sigInput)
		}
		t.webhooks.DispatchAsync(hook.ID, trigger, hook.Address, body, headers)
	}
}

func webhookMatchesTrigger(triggers []string, trigger string) bool {
	for _, tr := range triggers {
		if tr == "*" || strings.EqualFold(tr, trigger) {
			return true
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// Internal Persistence & Lookup Helpers
// -----------------------------------------------------------------------------

func (t *Twin) loadMetaLocked(ctx context.Context) twinMeta {
	var m twinMeta
	if err := t.repo.Get(ctx, recordKindMeta, "state", &m); err == nil {
		return m
	}
	return twinMeta{NextID: 200000}
}

func (t *Twin) saveMetaLocked(ctx context.Context, m twinMeta) error {
	return t.repo.Put(ctx, recordKindMeta, "state", m)
}

func (t *Twin) nextIDLocked(ctx context.Context) string {
	m := t.loadMetaLocked(ctx)
	if m.NextID < 200000 {
		m.NextID = 200000
	}
	m.NextID++
	_ = t.saveMetaLocked(ctx, m)
	return strconv.FormatInt(m.NextID, 10)
}

func (t *Twin) effectiveWebhookPrimaryKeyLocked(ctx context.Context) string {
	m := t.loadMetaLocked(ctx)
	if m.WebhookPrimaryKey != "" {
		return m.WebhookPrimaryKey
	}
	return DefaultWebhookPrimaryKey
}

func (t *Twin) resolveItemMiniLocked(ctx context.Context, itemType, itemID string) (ItemMini, bool) {
	switch itemType {
	case "folder":
		if rec, ok, err := t.getFolderRecordLocked(ctx, itemID); err == nil && ok {
			return t.folderItemMini(rec), true
		}
	case "file":
		if rec, ok, err := t.getFileRecordLocked(ctx, itemID); err == nil && ok {
			return t.fileItemMini(rec), true
		}
	}
	return ItemMini{}, false
}

func (t *Twin) itemParentFolderIDLocked(ctx context.Context, itemType, itemID string) string {
	switch itemType {
	case "folder":
		if rec, ok, err := t.getFolderRecordLocked(ctx, itemID); err == nil && ok {
			return rec.ParentID
		}
	case "file":
		if rec, ok, err := t.getFileRecordLocked(ctx, itemID); err == nil && ok {
			return rec.ParentID
		}
	}
	return RootFolderID
}

func (t *Twin) resolveUserMiniLocked(ctx context.Context, id, login, name string) UserMini {
	users, _ := t.listUsersLocked(ctx)
	for _, u := range users {
		if id != "" && u.ID == id {
			return u.mini()
		}
		if login != "" && strings.EqualFold(u.Login, login) {
			return u.mini()
		}
	}
	if id == "" {
		id = t.nextIDLocked(ctx)
	}
	if name == "" {
		if login != "" {
			name = login
		} else {
			name = "User " + id
		}
	}
	return UserMini{
		Type:  "user",
		ID:    id,
		Name:  name,
		Login: login,
	}
}

func (t *Twin) resolveCollaboratorLocked(ctx context.Context, accType, id, name, login string) (*UserMini, *string) {
	if accType == "group" {
		if id == "" {
			id = t.nextIDLocked(ctx)
		}
		if name == "" {
			name = "Group " + id
		}
		return &UserMini{
			Type: "group",
			ID:   id,
			Name: name,
		}, nil
	}

	users, _ := t.listUsersLocked(ctx)
	for _, u := range users {
		if id != "" && u.ID == id {
			m := u.mini()
			return &m, nil
		}
		if login != "" && strings.EqualFold(u.Login, login) {
			m := u.mini()
			return &m, nil
		}
	}

	// External / invited collaborator not yet in user directory.
	if id == "" && login != "" {
		return nil, strPtr(login)
	}
	if name == "" {
		if login != "" {
			name = login
		} else {
			name = "User " + id
		}
	}
	return &UserMini{
		Type:  "user",
		ID:    id,
		Name:  name,
		Login: login,
	}, nil
}

func detectContentType(name string, data []byte) string {
	if ext := filepath.Ext(name); ext != "" {
		if ct := mime.TypeByExtension(ext); ct != "" {
			return ct
		}
	}
	if len(data) > 0 {
		return http.DetectContentType(data)
	}
	return "application/octet-stream"
}

func parseCSVSet(raw string) map[string]bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	out := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		p := strings.ToLower(strings.TrimSpace(part))
		if p != "" {
			out[p] = true
		}
	}
	return out
}

func hasAnyAncestor(ancestors []string, wanted map[string]bool) bool {
	for _, id := range ancestors {
		if wanted[strings.ToLower(id)] {
			return true
		}
	}
	return false
}

func tagsContain(tags []string, query string) bool {
	for _, tag := range tags {
		if strings.Contains(strings.ToLower(tag), query) {
			return true
		}
	}
	return false
}

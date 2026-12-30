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

func (t *Twin) getUser(ctx context.Context, id int) (User, error) {
	var u User
	if err := t.repo.Get(ctx, kindUser, strconv.Itoa(id), &u); err != nil {
		return User{}, err
	}
	return u, nil
}

func (t *Twin) listUsers(ctx context.Context) ([]User, error) {
	recs, err := t.repo.List(ctx, kindUser)
	if err != nil {
		return nil, err
	}
	out := make([]User, 0, len(recs))
	for _, rec := range recs {
		var u User
		if err := json.Unmarshal(rec.Payload, &u); err == nil {
			out = append(out, u)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) findUserByUsername(ctx context.Context, username string) (User, bool) {
	users, _ := t.listUsers(ctx)
	for _, u := range users {
		if strings.EqualFold(u.Username, username) {
			return u, true
		}
	}
	return User{}, false
}

func (t *Twin) resolveUsersBasic(ctx context.Context, ids []int) []UserBasic {
	out := make([]UserBasic, 0, len(ids))
	seen := make(map[int]bool, len(ids))
	for _, id := range ids {
		if id <= 0 || seen[id] {
			continue
		}
		if u, err := t.getUser(ctx, id); err == nil {
			out = append(out, u.Basic())
			seen[id] = true
		}
	}
	return out
}

func (t *Twin) handleCurrentUser(w http.ResponseWriter, r *http.Request, authCtx authContext) {
	if r.Method != http.MethodGet {
		writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, authCtx.User)
}

func (t *Twin) routeUsers(w http.ResponseWriter, r *http.Request, authCtx authContext, segs []string) {
	switch len(segs) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListUsers(w, r)
		case http.MethodPost:
			t.handleCreateUser(w, r)
		default:
			writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
		}
	case 1:
		id, err := strconv.Atoi(segs[0])
		if err != nil {
			writeGitLabError(w, http.StatusBadRequest, "id is invalid")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleGetUser(w, r, id)
		case http.MethodPut:
			t.handleUpdateUser(w, r, id)
		case http.MethodDelete:
			t.handleDeleteUser(w, r, id)
		default:
			writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
		}
	case 2:
		id, err := strconv.Atoi(segs[0])
		if err != nil {
			writeGitLabError(w, http.StatusBadRequest, "id is invalid")
			return
		}
		switch segs[1] {
		case "block":
			if r.Method != http.MethodPost {
				writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
				return
			}
			t.handleSetUserState(w, r, id, "blocked")
		case "unblock":
			if r.Method != http.MethodPost {
				writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
				return
			}
			t.handleSetUserState(w, r, id, "active")
		case "personal_access_tokens":
			switch r.Method {
			case http.MethodGet:
				t.handleListPATs(w, r, &id)
			case http.MethodPost:
				t.handleCreatePAT(w, r, authCtx, &id)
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

func (t *Twin) handleListUsers(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	users, err := t.listUsers(r.Context())
	t.mu.Unlock()
	if err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}

	q := r.URL.Query()
	usernameFilter := strings.TrimSpace(q.Get("username"))
	searchFilter := strings.ToLower(strings.TrimSpace(q.Get("search")))
	activeFilter, hasActive := parseBoolQuery(r, "active")
	blockedFilter, hasBlocked := parseBoolQuery(r, "blocked")
	adminsFilter, hasAdmins := parseBoolQuery(r, "admins")

	filtered := make([]User, 0, len(users))
	for _, u := range users {
		if usernameFilter != "" && !strings.EqualFold(u.Username, usernameFilter) {
			continue
		}
		if searchFilter != "" {
			if !strings.Contains(strings.ToLower(u.Username), searchFilter) &&
				!strings.Contains(strings.ToLower(u.Name), searchFilter) &&
				!strings.Contains(strings.ToLower(u.Email), searchFilter) {
				continue
			}
		}
		if hasActive && activeFilter && u.State != "active" {
			continue
		}
		if hasBlocked && blockedFilter && u.State != "blocked" {
			continue
		}
		if hasAdmins && u.IsAdmin != adminsFilter {
			continue
		}
		filtered = append(filtered, u)
	}
	writePaginatedJSON(w, r, filtered)
}

func (t *Twin) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username         string `json:"username"`
		Name             string `json:"name"`
		Email            string `json:"email"`
		Password         string `json:"password"`
		Admin            bool   `json:"admin"`
		IsAdmin          bool   `json:"is_admin"`
		Bio              string `json:"bio"`
		Organization     string `json:"organization"`
		CanCreateGroup   *bool  `json:"can_create_group"`
		CanCreateProject *bool  `json:"can_create_project"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGitLabError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	body.Username = strings.TrimSpace(body.Username)
	body.Name = strings.TrimSpace(body.Name)
	body.Email = strings.TrimSpace(body.Email)
	if body.Username == "" || body.Email == "" {
		writeGitLabError(w, http.StatusBadRequest, "username and email are required")
		return
	}
	if body.Name == "" {
		body.Name = body.Username
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	existing, _ := t.listUsers(ctx)
	for _, u := range existing {
		if strings.EqualFold(u.Username, body.Username) {
			writeGitLabError(w, http.StatusConflict, "Username has already been taken")
			return
		}
		if strings.EqualFold(u.Email, body.Email) {
			writeGitLabError(w, http.StatusConflict, "Email has already been taken")
			return
		}
	}

	canGroup := true
	if body.CanCreateGroup != nil {
		canGroup = *body.CanCreateGroup
	}
	canProj := true
	if body.CanCreateProject != nil {
		canProj = *body.CanCreateProject
	}

	id := t.allocUserID(ctx)
	u := User{
		ID:               id,
		Username:         body.Username,
		Name:             body.Name,
		Email:            body.Email,
		State:            "active",
		WebURL:           t.baseURL() + "/" + body.Username,
		IsAdmin:          body.Admin || body.IsAdmin,
		CanCreateGroup:   canGroup,
		CanCreateProject: canProj,
		Bio:              body.Bio,
		Organization:     body.Organization,
		CreatedAt:        store.NowUTC(),
	}
	if err := t.repo.Put(ctx, kindUser, strconv.Itoa(u.ID), u); err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, u)
}

func (t *Twin) handleGetUser(w http.ResponseWriter, r *http.Request, id int) {
	t.mu.Lock()
	u, err := t.getUser(r.Context(), id)
	t.mu.Unlock()
	if err != nil {
		if isNotFound(err) {
			writeGitLabError(w, http.StatusNotFound, "404 User Not Found")
			return
		}
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, u)
}

func (t *Twin) handleUpdateUser(w http.ResponseWriter, r *http.Request, id int) {
	var body struct {
		Username         *string `json:"username"`
		Name             *string `json:"name"`
		Email            *string `json:"email"`
		Admin            *bool   `json:"admin"`
		IsAdmin          *bool   `json:"is_admin"`
		Bio              *string `json:"bio"`
		Organization     *string `json:"organization"`
		CanCreateGroup   *bool   `json:"can_create_group"`
		CanCreateProject *bool   `json:"can_create_project"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGitLabError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	u, err := t.getUser(ctx, id)
	if err != nil {
		if isNotFound(err) {
			writeGitLabError(w, http.StatusNotFound, "404 User Not Found")
			return
		}
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}

	existing, _ := t.listUsers(ctx)
	if body.Username != nil {
		newUsername := strings.TrimSpace(*body.Username)
		if newUsername == "" {
			writeGitLabError(w, http.StatusBadRequest, "username cannot be empty")
			return
		}
		for _, other := range existing {
			if other.ID != u.ID && strings.EqualFold(other.Username, newUsername) {
				writeGitLabError(w, http.StatusConflict, "Username has already been taken")
				return
			}
		}
		u.Username = newUsername
		u.WebURL = t.baseURL() + "/" + newUsername
	}
	if body.Email != nil {
		newEmail := strings.TrimSpace(*body.Email)
		if newEmail == "" {
			writeGitLabError(w, http.StatusBadRequest, "email cannot be empty")
			return
		}
		for _, other := range existing {
			if other.ID != u.ID && strings.EqualFold(other.Email, newEmail) {
				writeGitLabError(w, http.StatusConflict, "Email has already been taken")
				return
			}
		}
		u.Email = newEmail
	}
	if body.Name != nil {
		u.Name = strings.TrimSpace(*body.Name)
	}
	if body.Admin != nil {
		u.IsAdmin = *body.Admin
	}
	if body.IsAdmin != nil {
		u.IsAdmin = *body.IsAdmin
	}
	if body.Bio != nil {
		u.Bio = *body.Bio
	}
	if body.Organization != nil {
		u.Organization = *body.Organization
	}
	if body.CanCreateGroup != nil {
		u.CanCreateGroup = *body.CanCreateGroup
	}
	if body.CanCreateProject != nil {
		u.CanCreateProject = *body.CanCreateProject
	}

	if err := t.repo.Put(ctx, kindUser, strconv.Itoa(u.ID), u); err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, u)
}

func (t *Twin) handleDeleteUser(w http.ResponseWriter, r *http.Request, id int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	deleted, err := t.repo.Delete(ctx, kindUser, strconv.Itoa(id))
	if err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeGitLabError(w, http.StatusNotFound, "404 User Not Found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleSetUserState(w http.ResponseWriter, r *http.Request, id int, state string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	u, err := t.getUser(ctx, id)
	if err != nil {
		if isNotFound(err) {
			writeGitLabError(w, http.StatusNotFound, "404 User Not Found")
			return
		}
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	u.State = state
	if err := t.repo.Put(ctx, kindUser, strconv.Itoa(u.ID), u); err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, true)
}

// --- Personal Access Tokens ---

func (t *Twin) listPATs(ctx context.Context) ([]PersonalAccessToken, error) {
	recs, err := t.repo.List(ctx, kindPAT)
	if err != nil {
		return nil, err
	}
	out := make([]PersonalAccessToken, 0, len(recs))
	for _, rec := range recs {
		var p PersonalAccessToken
		if err := json.Unmarshal(rec.Payload, &p); err == nil {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) getPAT(ctx context.Context, id int) (PersonalAccessToken, error) {
	var p PersonalAccessToken
	if err := t.repo.Get(ctx, kindPAT, strconv.Itoa(id), &p); err != nil {
		return PersonalAccessToken{}, err
	}
	return p, nil
}

func (t *Twin) routePATs(w http.ResponseWriter, r *http.Request, authCtx authContext, segs []string) {
	switch len(segs) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListPATs(w, r, nil)
		case http.MethodPost:
			t.handleCreatePAT(w, r, authCtx, nil)
		default:
			writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
		}
	case 1:
		if segs[0] == "self" {
			switch r.Method {
			case http.MethodGet:
				t.handleGetSelfPAT(w, r, authCtx)
			case http.MethodDelete:
				t.handleRevokeSelfPAT(w, r, authCtx)
			default:
				writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
			}
			return
		}
		id, err := strconv.Atoi(segs[0])
		if err != nil {
			writeGitLabError(w, http.StatusBadRequest, "id is invalid")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleGetPAT(w, r, id)
		case http.MethodDelete:
			t.handleRevokePAT(w, r, id)
		default:
			writeGitLabError(w, http.StatusMethodNotAllowed, "405 Method Not Allowed")
		}
	default:
		writeGitLabError(w, http.StatusNotFound, "404 Not Found")
	}
}

func (t *Twin) handleListPATs(w http.ResponseWriter, r *http.Request, forcedUserID *int) {
	t.mu.Lock()
	pats, err := t.listPATs(r.Context())
	t.mu.Unlock()
	if err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}

	q := r.URL.Query()
	var userFilter int
	if forcedUserID != nil {
		userFilter = *forcedUserID
	} else if rawUID := strings.TrimSpace(q.Get("user_id")); rawUID != "" {
		userFilter, _ = strconv.Atoi(rawUID)
	}
	revokedFilter, hasRevoked := parseBoolQuery(r, "revoked")
	stateFilter := strings.ToLower(strings.TrimSpace(q.Get("state")))
	searchFilter := strings.ToLower(strings.TrimSpace(q.Get("search")))

	out := make([]PersonalAccessToken, 0, len(pats))
	for _, p := range pats {
		if userFilter > 0 && p.UserID != userFilter {
			continue
		}
		if hasRevoked && p.Revoked != revokedFilter {
			continue
		}
		if stateFilter == "active" && !p.Active {
			continue
		}
		if stateFilter == "inactive" && p.Active {
			continue
		}
		if searchFilter != "" && !strings.Contains(strings.ToLower(p.Name), searchFilter) {
			continue
		}
		out = append(out, p.PublicView(false))
	}
	writePaginatedJSON(w, r, out)
}

func (t *Twin) handleCreatePAT(w http.ResponseWriter, r *http.Request, authCtx authContext, forcedUserID *int) {
	var body struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		Scopes      FlexibleStrings `json:"scopes"`
		ExpiresAt   string          `json:"expires_at"`
		UserID      int             `json:"user_id"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGitLabError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		writeGitLabError(w, http.StatusBadRequest, "name is required")
		return
	}
	scopes := []string(body.Scopes)
	if len(scopes) == 0 {
		scopes = []string{"api"}
	}

	userID := authCtx.User.ID
	if forcedUserID != nil && *forcedUserID > 0 {
		userID = *forcedUserID
	} else if body.UserID > 0 {
		userID = body.UserID
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	user, err := t.getUser(ctx, userID)
	if err != nil {
		if isNotFound(err) {
			writeGitLabError(w, http.StatusNotFound, "404 User Not Found")
			return
		}
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}

	id := t.allocPATID(ctx)
	tok := saasutil.RandomID("glpat-", 12)
	var expPtr *string
	var rfcExp string
	if s := strings.TrimSpace(body.ExpiresAt); s != "" {
		expPtr = &s
		rfcExp = normalizeExpiryRFC3339(s)
	}
	pat := PersonalAccessToken{
		ID:          id,
		Name:        body.Name,
		Description: body.Description,
		Revoked:     false,
		CreatedAt:   store.NowUTC(),
		Scopes:      scopes,
		UserID:      user.ID,
		Active:      true,
		ExpiresAt:   expPtr,
		Token:       tok,
	}
	if err := t.repo.Put(ctx, kindPAT, strconv.Itoa(pat.ID), pat); err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := t.auth.Put(ctx, saasutil.Credential{
		ID:        fmt.Sprintf("pat-%d", pat.ID),
		Kind:      saasutil.AuthKindPrivateToken,
		Token:     tok,
		Owner:     user.Username,
		Email:     user.Email,
		Scopes:    scopes,
		ExpiresAt: rfcExp,
		Metadata: map[string]string{
			"user_id": strconv.Itoa(user.ID),
			"pat_id":  strconv.Itoa(pat.ID),
		},
	}); err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, pat.PublicView(true))
}

func (t *Twin) handleGetPAT(w http.ResponseWriter, r *http.Request, id int) {
	t.mu.Lock()
	pat, err := t.getPAT(r.Context(), id)
	t.mu.Unlock()
	if err != nil {
		if isNotFound(err) {
			writeGitLabError(w, http.StatusNotFound, "404 Not Found")
			return
		}
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, pat.PublicView(false))
}

func (t *Twin) handleGetSelfPAT(w http.ResponseWriter, r *http.Request, authCtx authContext) {
	t.mu.Lock()
	pats, err := t.listPATs(r.Context())
	t.mu.Unlock()
	if err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, p := range pats {
		if p.Token == authCtx.Token {
			saasutil.WriteJSON(w, http.StatusOK, p.PublicView(false))
			return
		}
	}
	// If authenticated with a seeded AuthStore PAT/bearer token not backed by a PAT record,
	// return a synthesized PAT view (OAuth access tokens return 404 like real GitLab).
	if authCtx.Cred.Kind == saasutil.AuthKindOAuthAccess {
		writeGitLabError(w, http.StatusNotFound, "404 Not Found")
		return
	}
	scopes := authCtx.Cred.Scopes
	if len(scopes) == 0 {
		scopes = []string{"api"}
	}
	var expPtr *string
	if authCtx.Cred.ExpiresAt != "" {
		s := authCtx.Cred.ExpiresAt
		expPtr = &s
	}
	saasutil.WriteJSON(w, http.StatusOK, PersonalAccessToken{
		ID:        0,
		Name:      authCtx.Cred.ID,
		Revoked:   authCtx.Cred.Revoked,
		CreatedAt: authCtx.Cred.CreatedAt,
		Scopes:    scopes,
		UserID:    authCtx.User.ID,
		Active:    !authCtx.Cred.Revoked,
		ExpiresAt: expPtr,
	})
}

func (t *Twin) handleRevokeSelfPAT(w http.ResponseWriter, r *http.Request, authCtx authContext) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	pats, _ := t.listPATs(ctx)
	for _, p := range pats {
		if p.Token == authCtx.Token {
			p.Revoked = true
			p.Active = false
			_ = t.repo.Put(ctx, kindPAT, strconv.Itoa(p.ID), p)
			break
		}
	}
	_, _ = t.auth.RevokeByToken(ctx, authCtx.Token)
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleRevokePAT(w http.ResponseWriter, r *http.Request, id int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ctx := r.Context()

	pat, err := t.getPAT(ctx, id)
	if err != nil {
		if isNotFound(err) {
			writeGitLabError(w, http.StatusNotFound, "404 Not Found")
			return
		}
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}

	pat.Revoked = true
	pat.Active = false
	if err := t.repo.Put(ctx, kindPAT, strconv.Itoa(pat.ID), pat); err != nil {
		writeGitLabError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Immediately invalidate the PAT in AuthStore so future requests fail with 401.
	if pat.Token != "" {
		_, _ = t.auth.RevokeByToken(ctx, pat.Token)
	}
	w.WriteHeader(http.StatusNoContent)
}

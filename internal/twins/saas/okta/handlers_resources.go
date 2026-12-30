package okta

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// --- Groups (/api/v1/groups) ---

func (t *Twin) routeGroups(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, parts []string) {
	switch len(parts) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListGroups(w, r)
		case http.MethodPost:
			t.handleCreateGroup(w, r, cred)
		default:
			writeMethodNotAllowed(w)
		}
	case 1:
		groupID := parts[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetGroup(w, r, groupID)
		case http.MethodPut:
			t.handleUpdateGroup(w, r, cred, groupID)
		case http.MethodDelete:
			t.handleDeleteGroup(w, r, cred, groupID)
		default:
			writeMethodNotAllowed(w)
		}
	case 2:
		if parts[1] == "users" {
			if r.Method == http.MethodGet {
				t.handleListGroupUsers(w, r, parts[0])
			} else {
				writeMethodNotAllowed(w)
			}
		} else {
			writeNotFoundError(w, "Endpoint", r.URL.Path)
		}
	case 3:
		if parts[1] == "users" {
			switch r.Method {
			case http.MethodPut:
				t.handleAddGroupUser(w, r, cred, parts[0], parts[2])
			case http.MethodDelete:
				t.handleRemoveGroupUser(w, r, cred, parts[0], parts[2])
			default:
				writeMethodNotAllowed(w)
			}
		} else {
			writeNotFoundError(w, "Endpoint", r.URL.Path)
		}
	default:
		writeNotFoundError(w, "Endpoint", r.URL.Path)
	}
}

func (t *Twin) handleListGroups(w http.ResponseWriter, r *http.Request) {
	fExpr, sExpr, err := parseRequestFilter(r)
	if err != nil {
		writeValidationError(w, "filter", err.Error())
		return
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	limit := saasutil.IntQuery(r, "limit", 200, 200)
	after := strings.TrimSpace(r.URL.Query().Get("after"))

	t.mu.Lock()
	recs, err := t.repo.List(r.Context(), kindGroup)
	t.mu.Unlock()
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	out := make([]Group, 0, len(recs))
	for _, rec := range recs {
		var g Group
		if err := json.Unmarshal(rec.Payload, &g); err != nil {
			continue
		}
		if q != "" &&
			!strings.Contains(strings.ToLower(g.Profile.Name), q) &&
			!strings.Contains(strings.ToLower(g.Profile.Description), q) {
			continue
		}
		if !matchesFilter(fExpr, g) || !matchesFilter(sExpr, g) {
			continue
		}
		t.enrichGroupLinks(&g)
		out = append(out, g)
	}

	page, nextAfter := paginateWithAfter(out, after, limit, func(g Group) string { return g.ID })
	t.setPaginationLinks(w, r, nextAfter, limit)
	saasutil.WriteJSON(w, http.StatusOK, page)
}

func (t *Twin) handleCreateGroup(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var body struct {
		Profile GroupProfile `json:"profile"`
		Type    string       `json:"type"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeValidationError(w, "body", "Malformed JSON request body")
		return
	}
	body.Profile.Name = strings.TrimSpace(body.Profile.Name)
	if body.Profile.Name == "" {
		writeValidationError(w, "name", "name: The field cannot be left blank")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if recs, err := t.repo.List(r.Context(), kindGroup); err == nil {
		for _, rec := range recs {
			var existing Group
			if err := json.Unmarshal(rec.Payload, &existing); err == nil && strings.EqualFold(existing.Profile.Name, body.Profile.Name) {
				writeValidationError(w, "name", "name: An object with this field already exists in the current organization")
				return
			}
		}
	}

	now := store.NowUTC()
	g := Group{
		ID:                    newGroupID(),
		Created:               now,
		LastUpdated:           now,
		LastMembershipUpdated: now,
		ObjectClass:           []string{"okta:user_group"},
		Type:                  firstNonEmpty(strings.ToUpper(body.Type), "OKTA_GROUP"),
		Profile:               body.Profile,
	}
	if err := t.repo.Put(r.Context(), kindGroup, g.ID, g); err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	t.recordLogLocked(r.Context(), r, cred, "group.lifecycle.create", "Create Okta group", "INFO", "SUCCESS", "", []LogTarget{{
		ID:          g.ID,
		Type:        "UserGroup",
		DisplayName: g.Profile.Name,
	}})

	t.enrichGroupLinks(&g)
	saasutil.WriteJSON(w, http.StatusOK, g)
}

func (t *Twin) handleGetGroup(w http.ResponseWriter, r *http.Request, groupID string) {
	t.mu.Lock()
	var g Group
	err := t.repo.Get(r.Context(), kindGroup, groupID, &g)
	t.mu.Unlock()
	if err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "UserGroup", groupID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	t.enrichGroupLinks(&g)
	saasutil.WriteJSON(w, http.StatusOK, g)
}

func (t *Twin) handleUpdateGroup(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, groupID string) {
	var body struct {
		Profile GroupProfile `json:"profile"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeValidationError(w, "body", "Malformed JSON request body")
		return
	}
	body.Profile.Name = strings.TrimSpace(body.Profile.Name)
	if body.Profile.Name == "" {
		writeValidationError(w, "name", "name: The field cannot be left blank")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var g Group
	if err := t.repo.Get(r.Context(), kindGroup, groupID, &g); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "UserGroup", groupID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	g.Profile = body.Profile
	g.LastUpdated = store.NowUTC()
	if err := t.repo.Put(r.Context(), kindGroup, g.ID, g); err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	t.recordLogLocked(r.Context(), r, cred, "group.profile.update", "Update Okta group profile", "INFO", "SUCCESS", "", []LogTarget{{
		ID:          g.ID,
		Type:        "UserGroup",
		DisplayName: g.Profile.Name,
	}})

	t.enrichGroupLinks(&g)
	saasutil.WriteJSON(w, http.StatusOK, g)
}

func (t *Twin) handleDeleteGroup(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, groupID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var g Group
	if err := t.repo.Get(r.Context(), kindGroup, groupID, &g); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "UserGroup", groupID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	_, _ = t.repo.Delete(r.Context(), kindGroup, groupID)
	if recs, err := t.repo.List(r.Context(), kindGroupMember); err == nil {
		prefix := groupID + "/"
		for _, rec := range recs {
			if strings.HasPrefix(rec.Key, prefix) {
				_, _ = t.repo.Delete(r.Context(), kindGroupMember, rec.Key)
			}
		}
	}

	t.recordLogLocked(r.Context(), r, cred, "group.lifecycle.delete", "Delete Okta group", "INFO", "SUCCESS", "", []LogTarget{{
		ID:          g.ID,
		Type:        "UserGroup",
		DisplayName: g.Profile.Name,
	}})
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleListGroupUsers(w http.ResponseWriter, r *http.Request, groupID string) {
	limit := saasutil.IntQuery(r, "limit", 200, 200)
	after := strings.TrimSpace(r.URL.Query().Get("after"))

	t.mu.Lock()
	defer t.mu.Unlock()

	var g Group
	if err := t.repo.Get(r.Context(), kindGroup, groupID, &g); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "UserGroup", groupID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	recs, err := t.repo.List(r.Context(), kindGroupMember)
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	prefix := groupID + "/"
	users := make([]User, 0)
	for _, rec := range recs {
		if !strings.HasPrefix(rec.Key, prefix) {
			continue
		}
		var gm groupMembership
		if err := json.Unmarshal(rec.Payload, &gm); err != nil {
			continue
		}
		var u User
		if err := t.repo.Get(r.Context(), kindUser, gm.UserID, &u); err == nil {
			t.enrichUserLinks(&u)
			users = append(users, u)
		}
	}

	page, nextAfter := paginateWithAfter(users, after, limit, func(u User) string { return u.ID })
	t.setPaginationLinks(w, r, nextAfter, limit)
	saasutil.WriteJSON(w, http.StatusOK, page)
}

func (t *Twin) handleAddGroupUser(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, groupID, userRef string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var g Group
	if err := t.repo.Get(r.Context(), kindGroup, groupID, &g); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "UserGroup", groupID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	u, ok, err := t.findUserLocked(r.Context(), userRef)
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	if !ok {
		writeNotFoundError(w, "User", userRef)
		return
	}

	now := store.NowUTC()
	if err := t.repo.Put(r.Context(), kindGroupMember, groupMemberKey(g.ID, u.ID), groupMembership{
		GroupID: g.ID,
		UserID:  u.ID,
		AddedAt: now,
	}); err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	g.LastMembershipUpdated = now
	_ = t.repo.Put(r.Context(), kindGroup, g.ID, g)

	t.recordLogLocked(r.Context(), r, cred, "group.user_membership.add", "Add user to group membership", "INFO", "SUCCESS", "", []LogTarget{
		{ID: u.ID, Type: "User", AlternateID: userLogin(u), DisplayName: userDisplayName(u)},
		{ID: g.ID, Type: "UserGroup", DisplayName: g.Profile.Name},
	})
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleRemoveGroupUser(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, groupID, userRef string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var g Group
	if err := t.repo.Get(r.Context(), kindGroup, groupID, &g); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "UserGroup", groupID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	u, ok, err := t.findUserLocked(r.Context(), userRef)
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	if !ok {
		writeNotFoundError(w, "User", userRef)
		return
	}

	_, _ = t.repo.Delete(r.Context(), kindGroupMember, groupMemberKey(g.ID, u.ID))
	g.LastMembershipUpdated = store.NowUTC()
	_ = t.repo.Put(r.Context(), kindGroup, g.ID, g)

	t.recordLogLocked(r.Context(), r, cred, "group.user_membership.remove", "Remove user from group membership", "INFO", "SUCCESS", "", []LogTarget{
		{ID: u.ID, Type: "User", AlternateID: userLogin(u), DisplayName: userDisplayName(u)},
		{ID: g.ID, Type: "UserGroup", DisplayName: g.Profile.Name},
	})
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) removeUserFromAllGroupsLocked(ctx context.Context, userID string) {
	recs, err := t.repo.List(ctx, kindGroupMember)
	if err != nil {
		return
	}
	suffix := "/" + userID
	for _, rec := range recs {
		if strings.HasSuffix(rec.Key, suffix) {
			_, _ = t.repo.Delete(ctx, kindGroupMember, rec.Key)
		}
	}
}

// --- Applications (/api/v1/apps) ---

func (t *Twin) routeApps(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, parts []string) {
	switch len(parts) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListApps(w, r)
		case http.MethodPost:
			t.handleCreateApp(w, r, cred)
		default:
			writeMethodNotAllowed(w)
		}
	case 1:
		appID := parts[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetApp(w, r, appID)
		case http.MethodPut:
			t.handleUpdateApp(w, r, cred, appID)
		case http.MethodDelete:
			t.handleDeleteApp(w, r, cred, appID)
		default:
			writeMethodNotAllowed(w)
		}
	case 2:
		if parts[1] == "users" {
			switch r.Method {
			case http.MethodGet:
				t.handleListAppUsers(w, r, parts[0])
			case http.MethodPost:
				t.handleAssignAppUser(w, r, cred, parts[0])
			default:
				writeMethodNotAllowed(w)
			}
		} else {
			writeNotFoundError(w, "Endpoint", r.URL.Path)
		}
	case 3:
		appID := parts[0]
		switch parts[1] {
		case "lifecycle":
			if r.Method != http.MethodPost {
				writeMethodNotAllowed(w)
				return
			}
			t.handleAppLifecycle(w, r, cred, appID, parts[2])
		case "users":
			switch r.Method {
			case http.MethodGet:
				t.handleGetAppUser(w, r, appID, parts[2])
			case http.MethodDelete:
				t.handleDeleteAppUser(w, r, cred, appID, parts[2])
			default:
				writeMethodNotAllowed(w)
			}
		default:
			writeNotFoundError(w, "Endpoint", r.URL.Path)
		}
	default:
		writeNotFoundError(w, "Endpoint", r.URL.Path)
	}
}

func (t *Twin) handleListApps(w http.ResponseWriter, r *http.Request) {
	fExpr, sExpr, err := parseRequestFilter(r)
	if err != nil {
		writeValidationError(w, "filter", err.Error())
		return
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	limit := saasutil.IntQuery(r, "limit", 200, 200)
	after := strings.TrimSpace(r.URL.Query().Get("after"))

	t.mu.Lock()
	recs, err := t.repo.List(r.Context(), kindApp)
	t.mu.Unlock()
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	out := make([]Application, 0, len(recs))
	for _, rec := range recs {
		var a Application
		if err := json.Unmarshal(rec.Payload, &a); err != nil {
			continue
		}
		if q != "" &&
			!strings.Contains(strings.ToLower(a.Label), q) &&
			!strings.Contains(strings.ToLower(a.Name), q) {
			continue
		}
		if !matchesFilter(fExpr, a) || !matchesFilter(sExpr, a) {
			continue
		}
		t.enrichAppLinks(&a)
		out = append(out, a)
	}

	page, nextAfter := paginateWithAfter(out, after, limit, func(a Application) string { return a.ID })
	t.setPaginationLinks(w, r, nextAfter, limit)
	saasutil.WriteJSON(w, http.StatusOK, page)
}

func (t *Twin) handleCreateApp(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var body struct {
		Name        string         `json:"name"`
		Label       string         `json:"label"`
		SignOnMode  string         `json:"signOnMode"`
		Visibility  map[string]any `json:"visibility"`
		Credentials map[string]any `json:"credentials"`
		Settings    map[string]any `json:"settings"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeValidationError(w, "body", "Malformed JSON request body")
		return
	}
	body.Label = strings.TrimSpace(body.Label)
	if body.Label == "" {
		writeValidationError(w, "label", "label: The field cannot be left blank")
		return
	}

	signOn := firstNonEmpty(strings.ToUpper(body.SignOnMode), "OPENID_CONNECT")
	status := "ACTIVE"
	if strings.EqualFold(r.URL.Query().Get("activate"), "false") {
		status = "INACTIVE"
	}

	now := store.NowUTC()
	a := Application{
		ID:          newAppID(),
		Name:        firstNonEmpty(body.Name, defaultAppNameForSignOn(signOn)),
		Label:       body.Label,
		Status:      status,
		Created:     now,
		LastUpdated: now,
		SignOnMode:  signOn,
		Visibility:  body.Visibility,
		Credentials: body.Credentials,
		Settings:    body.Settings,
	}

	t.mu.Lock()
	err := t.repo.Put(r.Context(), kindApp, a.ID, a)
	if err == nil {
		t.recordLogLocked(r.Context(), r, cred, "application.lifecycle.create", "Add application", "INFO", "SUCCESS", "", []LogTarget{{
			ID:          a.ID,
			Type:        "AppInstance",
			AlternateID: a.Name,
			DisplayName: a.Label,
		}})
	}
	t.mu.Unlock()
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	t.enrichAppLinks(&a)
	saasutil.WriteJSON(w, http.StatusOK, a)
}

func (t *Twin) handleGetApp(w http.ResponseWriter, r *http.Request, appID string) {
	t.mu.Lock()
	var a Application
	err := t.repo.Get(r.Context(), kindApp, appID, &a)
	t.mu.Unlock()
	if err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "AppInstance", appID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	t.enrichAppLinks(&a)
	saasutil.WriteJSON(w, http.StatusOK, a)
}

func (t *Twin) handleUpdateApp(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, appID string) {
	var body struct {
		Name        string         `json:"name"`
		Label       string         `json:"label"`
		SignOnMode  string         `json:"signOnMode"`
		Visibility  map[string]any `json:"visibility"`
		Credentials map[string]any `json:"credentials"`
		Settings    map[string]any `json:"settings"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeValidationError(w, "body", "Malformed JSON request body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var a Application
	if err := t.repo.Get(r.Context(), kindApp, appID, &a); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "AppInstance", appID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	if strings.TrimSpace(body.Label) != "" {
		a.Label = strings.TrimSpace(body.Label)
	}
	if strings.TrimSpace(body.Name) != "" {
		a.Name = strings.TrimSpace(body.Name)
	}
	if strings.TrimSpace(body.SignOnMode) != "" {
		a.SignOnMode = strings.ToUpper(strings.TrimSpace(body.SignOnMode))
	}
	if body.Visibility != nil {
		a.Visibility = body.Visibility
	}
	if body.Credentials != nil {
		a.Credentials = body.Credentials
	}
	if body.Settings != nil {
		a.Settings = body.Settings
	}
	a.LastUpdated = store.NowUTC()

	if err := t.repo.Put(r.Context(), kindApp, a.ID, a); err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	t.recordLogLocked(r.Context(), r, cred, "application.lifecycle.update", "Update application settings", "INFO", "SUCCESS", "", []LogTarget{{
		ID:          a.ID,
		Type:        "AppInstance",
		AlternateID: a.Name,
		DisplayName: a.Label,
	}})

	t.enrichAppLinks(&a)
	saasutil.WriteJSON(w, http.StatusOK, a)
}

func (t *Twin) handleDeleteApp(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, appID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var a Application
	if err := t.repo.Get(r.Context(), kindApp, appID, &a); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "AppInstance", appID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	_, _ = t.repo.Delete(r.Context(), kindApp, appID)
	if recs, err := t.repo.List(r.Context(), kindAppUser); err == nil {
		prefix := appID + "/"
		for _, rec := range recs {
			if strings.HasPrefix(rec.Key, prefix) {
				_, _ = t.repo.Delete(r.Context(), kindAppUser, rec.Key)
			}
		}
	}

	t.recordLogLocked(r.Context(), r, cred, "application.lifecycle.delete", "Delete application", "INFO", "SUCCESS", "", []LogTarget{{
		ID:          a.ID,
		Type:        "AppInstance",
		AlternateID: a.Name,
		DisplayName: a.Label,
	}})
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleAppLifecycle(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, appID, action string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var a Application
	if err := t.repo.Get(r.Context(), kindApp, appID, &a); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "AppInstance", appID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	var eventType, msg string
	switch action {
	case "deactivate":
		a.Status = "INACTIVE"
		eventType = "application.lifecycle.deactivate"
		msg = "Deactivate application"
	case "activate":
		a.Status = "ACTIVE"
		eventType = "application.lifecycle.activate"
		msg = "Activate application"
	default:
		writeNotFoundError(w, "LifecycleAction", action)
		return
	}

	a.LastUpdated = store.NowUTC()
	if err := t.repo.Put(r.Context(), kindApp, a.ID, a); err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	t.recordLogLocked(r.Context(), r, cred, eventType, msg, "INFO", "SUCCESS", "", []LogTarget{{
		ID:          a.ID,
		Type:        "AppInstance",
		AlternateID: a.Name,
		DisplayName: a.Label,
	}})
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{})
}

func (t *Twin) handleListAppUsers(w http.ResponseWriter, r *http.Request, appID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var a Application
	if err := t.repo.Get(r.Context(), kindApp, appID, &a); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "AppInstance", appID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	recs, err := t.repo.List(r.Context(), kindAppUser)
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	prefix := appID + "/"
	out := make([]AppUser, 0)
	for _, rec := range recs {
		if !strings.HasPrefix(rec.Key, prefix) {
			continue
		}
		var sau storedAppUser
		if err := json.Unmarshal(rec.Payload, &sau); err == nil {
			t.enrichAppUserLinks(appID, &sau.AppUser)
			out = append(out, sau.AppUser)
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, out)
}

func (t *Twin) handleAssignAppUser(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, appID string) {
	var body struct {
		ID          string         `json:"id"`
		Scope       string         `json:"scope"`
		ExternalID  string         `json:"externalId"`
		Credentials map[string]any `json:"credentials"`
		Profile     map[string]any `json:"profile"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeValidationError(w, "body", "Malformed JSON request body")
		return
	}
	if strings.TrimSpace(body.ID) == "" {
		writeValidationError(w, "id", "id is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var a Application
	if err := t.repo.Get(r.Context(), kindApp, appID, &a); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "AppInstance", appID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	u, ok, err := t.findUserLocked(r.Context(), body.ID)
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	if !ok {
		writeNotFoundError(w, "User", body.ID)
		return
	}

	now := store.NowUTC()
	au := AppUser{
		ID:            u.ID,
		ExternalID:    body.ExternalID,
		Created:       now,
		LastUpdated:   now,
		Scope:         firstNonEmpty(strings.ToUpper(body.Scope), "USER"),
		Status:        "ACTIVE",
		StatusChanged: now,
		SyncState:     "DISABLED",
		Credentials:   body.Credentials,
		Profile:       body.Profile,
	}
	if au.Credentials == nil {
		au.Credentials = map[string]any{"userName": userLogin(u)}
	}

	if err := t.repo.Put(r.Context(), kindAppUser, appUserKey(a.ID, u.ID), storedAppUser{AppID: a.ID, AppUser: au}); err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	t.recordLogLocked(r.Context(), r, cred, "application.user_membership.add", "Add user to application membership", "INFO", "SUCCESS", "", []LogTarget{
		{ID: u.ID, Type: "User", AlternateID: userLogin(u), DisplayName: userDisplayName(u)},
		{ID: a.ID, Type: "AppInstance", AlternateID: a.Name, DisplayName: a.Label},
	})

	t.enrichAppUserLinks(a.ID, &au)
	saasutil.WriteJSON(w, http.StatusOK, au)
}

func (t *Twin) handleGetAppUser(w http.ResponseWriter, r *http.Request, appID, userRef string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var a Application
	if err := t.repo.Get(r.Context(), kindApp, appID, &a); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "AppInstance", appID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	uid := userRef
	if u, ok, _ := t.findUserLocked(r.Context(), userRef); ok {
		uid = u.ID
	}

	var sau storedAppUser
	if err := t.repo.Get(r.Context(), kindAppUser, appUserKey(appID, uid), &sau); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "AppUser", userRef)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	t.enrichAppUserLinks(appID, &sau.AppUser)
	saasutil.WriteJSON(w, http.StatusOK, sau.AppUser)
}

func (t *Twin) handleDeleteAppUser(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, appID, userRef string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var a Application
	if err := t.repo.Get(r.Context(), kindApp, appID, &a); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "AppInstance", appID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	uid := userRef
	var targetUser User
	var foundUser bool
	if u, ok, _ := t.findUserLocked(r.Context(), userRef); ok {
		uid = u.ID
		targetUser = u
		foundUser = true
	}

	deleted, err := t.repo.Delete(r.Context(), kindAppUser, appUserKey(appID, uid))
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	if !deleted {
		writeNotFoundError(w, "AppUser", userRef)
		return
	}

	uTarget := LogTarget{ID: uid, Type: "User"}
	if foundUser {
		uTarget.AlternateID = userLogin(targetUser)
		uTarget.DisplayName = userDisplayName(targetUser)
	}
	t.recordLogLocked(r.Context(), r, cred, "application.user_membership.remove", "Remove user from application membership", "INFO", "SUCCESS", "", []LogTarget{
		uTarget,
		{ID: a.ID, Type: "AppInstance", AlternateID: a.Name, DisplayName: a.Label},
	})
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) removeUserFromAllAppsLocked(ctx context.Context, userID string) {
	recs, err := t.repo.List(ctx, kindAppUser)
	if err != nil {
		return
	}
	suffix := "/" + userID
	for _, rec := range recs {
		if strings.HasSuffix(rec.Key, suffix) {
			_, _ = t.repo.Delete(ctx, kindAppUser, rec.Key)
		}
	}
}

// --- Network Zones (/api/v1/zones) ---

func (t *Twin) routeZones(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, parts []string) {
	switch len(parts) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListZones(w, r)
		case http.MethodPost:
			t.handleCreateZone(w, r, cred)
		default:
			writeMethodNotAllowed(w)
		}
	case 1:
		zoneID := parts[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetZone(w, r, zoneID)
		case http.MethodPut:
			t.handleUpdateZone(w, r, cred, zoneID)
		case http.MethodDelete:
			t.handleDeleteZone(w, r, cred, zoneID)
		default:
			writeMethodNotAllowed(w)
		}
	case 3:
		if parts[1] == "lifecycle" && r.Method == http.MethodPost {
			t.handleZoneLifecycle(w, r, cred, parts[0], parts[2])
		} else {
			writeNotFoundError(w, "Endpoint", r.URL.Path)
		}
	default:
		writeNotFoundError(w, "Endpoint", r.URL.Path)
	}
}

func (t *Twin) handleListZones(w http.ResponseWriter, r *http.Request) {
	fExpr, sExpr, err := parseRequestFilter(r)
	if err != nil {
		writeValidationError(w, "filter", err.Error())
		return
	}
	limit := saasutil.IntQuery(r, "limit", 200, 200)
	after := strings.TrimSpace(r.URL.Query().Get("after"))

	t.mu.Lock()
	recs, err := t.repo.List(r.Context(), kindZone)
	t.mu.Unlock()
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	out := make([]NetworkZone, 0, len(recs))
	for _, rec := range recs {
		var z NetworkZone
		if err := json.Unmarshal(rec.Payload, &z); err != nil {
			continue
		}
		if !matchesFilter(fExpr, z) || !matchesFilter(sExpr, z) {
			continue
		}
		t.enrichZoneLinks(&z)
		out = append(out, z)
	}

	page, nextAfter := paginateWithAfter(out, after, limit, func(z NetworkZone) string { return z.ID })
	t.setPaginationLinks(w, r, nextAfter, limit)
	saasutil.WriteJSON(w, http.StatusOK, page)
}

func (t *Twin) handleCreateZone(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var body NetworkZone
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeValidationError(w, "body", "Malformed JSON request body")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		writeValidationError(w, "name", "name: The field cannot be left blank")
		return
	}

	now := store.NowUTC()
	z := NetworkZone{
		ID:          newZoneID(),
		Type:        firstNonEmpty(strings.ToUpper(body.Type), "IP"),
		Name:        body.Name,
		Status:      firstNonEmpty(strings.ToUpper(body.Status), "ACTIVE"),
		Usage:       firstNonEmpty(strings.ToUpper(body.Usage), "POLICY"),
		System:      false,
		Created:     now,
		LastUpdated: now,
		Gateways:    body.Gateways,
		Proxies:     body.Proxies,
		Locations:   body.Locations,
		ASNs:        body.ASNs,
		ProxyType:   body.ProxyType,
	}

	t.mu.Lock()
	err := t.repo.Put(r.Context(), kindZone, z.ID, z)
	if err == nil {
		t.recordLogLocked(r.Context(), r, cred, "zone.create", "Create network zone", "INFO", "SUCCESS", "", []LogTarget{{
			ID:          z.ID,
			Type:        "NetworkZone",
			DisplayName: z.Name,
		}})
	}
	t.mu.Unlock()
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	t.enrichZoneLinks(&z)
	saasutil.WriteJSON(w, http.StatusOK, z)
}

func (t *Twin) handleGetZone(w http.ResponseWriter, r *http.Request, zoneID string) {
	t.mu.Lock()
	var z NetworkZone
	err := t.repo.Get(r.Context(), kindZone, zoneID, &z)
	t.mu.Unlock()
	if err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "NetworkZone", zoneID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	t.enrichZoneLinks(&z)
	saasutil.WriteJSON(w, http.StatusOK, z)
}

func (t *Twin) handleUpdateZone(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, zoneID string) {
	var body NetworkZone
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeValidationError(w, "body", "Malformed JSON request body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var z NetworkZone
	if err := t.repo.Get(r.Context(), kindZone, zoneID, &z); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "NetworkZone", zoneID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	if strings.TrimSpace(body.Name) != "" {
		z.Name = strings.TrimSpace(body.Name)
	}
	if strings.TrimSpace(body.Type) != "" {
		z.Type = strings.ToUpper(strings.TrimSpace(body.Type))
	}
	if strings.TrimSpace(body.Status) != "" {
		z.Status = strings.ToUpper(strings.TrimSpace(body.Status))
	}
	if strings.TrimSpace(body.Usage) != "" {
		z.Usage = strings.ToUpper(strings.TrimSpace(body.Usage))
	}
	if body.Gateways != nil {
		z.Gateways = body.Gateways
	}
	if body.Proxies != nil {
		z.Proxies = body.Proxies
	}
	if body.Locations != nil {
		z.Locations = body.Locations
	}
	if body.ASNs != nil {
		z.ASNs = body.ASNs
	}
	if body.ProxyType != "" {
		z.ProxyType = body.ProxyType
	}
	z.LastUpdated = store.NowUTC()

	if err := t.repo.Put(r.Context(), kindZone, z.ID, z); err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	t.recordLogLocked(r.Context(), r, cred, "zone.update", "Update network zone", "INFO", "SUCCESS", "", []LogTarget{{
		ID:          z.ID,
		Type:        "NetworkZone",
		DisplayName: z.Name,
	}})

	t.enrichZoneLinks(&z)
	saasutil.WriteJSON(w, http.StatusOK, z)
}

func (t *Twin) handleDeleteZone(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, zoneID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var z NetworkZone
	if err := t.repo.Get(r.Context(), kindZone, zoneID, &z); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "NetworkZone", zoneID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	_, _ = t.repo.Delete(r.Context(), kindZone, zoneID)
	t.recordLogLocked(r.Context(), r, cred, "zone.delete", "Delete network zone", "INFO", "SUCCESS", "", []LogTarget{{
		ID:          z.ID,
		Type:        "NetworkZone",
		DisplayName: z.Name,
	}})
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleZoneLifecycle(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, zoneID, action string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var z NetworkZone
	if err := t.repo.Get(r.Context(), kindZone, zoneID, &z); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "NetworkZone", zoneID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	var eventType, msg string
	switch action {
	case "activate":
		z.Status = "ACTIVE"
		eventType = "zone.activate"
		msg = "Activate network zone"
	case "deactivate":
		z.Status = "INACTIVE"
		eventType = "zone.deactivate"
		msg = "Deactivate network zone"
	default:
		writeNotFoundError(w, "LifecycleAction", action)
		return
	}
	z.LastUpdated = store.NowUTC()
	_ = t.repo.Put(r.Context(), kindZone, z.ID, z)
	t.recordLogLocked(r.Context(), r, cred, eventType, msg, "INFO", "SUCCESS", "", []LogTarget{{
		ID:          z.ID,
		Type:        "NetworkZone",
		DisplayName: z.Name,
	}})
	t.enrichZoneLinks(&z)
	saasutil.WriteJSON(w, http.StatusOK, z)
}

// --- System Log (/api/v1/logs) ---

func (t *Twin) routeLogs(w http.ResponseWriter, r *http.Request, _ saasutil.Credential, parts []string) {
	if len(parts) != 0 {
		writeNotFoundError(w, "Endpoint", r.URL.Path)
		return
	}
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}

	fExpr, _, err := parseRequestFilter(r)
	if err != nil {
		writeValidationError(w, "filter", err.Error())
		return
	}

	var sinceTime, untilTime time.Time
	var hasSince, hasUntil bool
	if rawSince := strings.TrimSpace(r.URL.Query().Get("since")); rawSince != "" {
		ts, err := time.Parse(time.RFC3339, rawSince)
		if err != nil {
			writeValidationError(w, "since", "since must be a valid RFC3339 timestamp")
			return
		}
		sinceTime = ts
		hasSince = true
	}
	if rawUntil := strings.TrimSpace(r.URL.Query().Get("until")); rawUntil != "" {
		ts, err := time.Parse(time.RFC3339, rawUntil)
		if err != nil {
			writeValidationError(w, "until", "until must be a valid RFC3339 timestamp")
			return
		}
		untilTime = ts
		hasUntil = true
	}

	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	sortOrder := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("sortOrder")))
	limit := saasutil.IntQuery(r, "limit", 100, 1000)
	after := strings.TrimSpace(r.URL.Query().Get("after"))

	t.mu.Lock()
	recs, err := t.repo.List(r.Context(), kindLog)
	t.mu.Unlock()
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	events := make([]LogEvent, 0, len(recs))
	for _, rec := range recs {
		var ev LogEvent
		if err := json.Unmarshal(rec.Payload, &ev); err != nil {
			continue
		}
		if hasSince || hasUntil {
			evTime, err := time.Parse(time.RFC3339, ev.Published)
			if err == nil {
				if hasSince && evTime.Before(sinceTime) {
					continue
				}
				if hasUntil && evTime.After(untilTime) {
					continue
				}
			}
		}
		if q != "" && !logMatchesQuery(ev, q) {
			continue
		}
		if !matchesFilter(fExpr, ev) {
			continue
		}
		events = append(events, ev)
	}

	if sortOrder == "DESCENDING" {
		sort.SliceStable(events, func(i, j int) bool {
			if events[i].Published != events[j].Published {
				return events[i].Published > events[j].Published
			}
			return events[i].UUID > events[j].UUID
		})
	} else {
		sort.SliceStable(events, func(i, j int) bool {
			if events[i].Published != events[j].Published {
				return events[i].Published < events[j].Published
			}
			return events[i].UUID < events[j].UUID
		})
	}

	page, nextAfter := paginateWithAfter(events, after, limit, func(ev LogEvent) string { return ev.UUID })
	t.setPaginationLinks(w, r, nextAfter, limit)
	saasutil.WriteJSON(w, http.StatusOK, page)
}

func logMatchesQuery(ev LogEvent, q string) bool {
	haystacks := []string{
		ev.UUID,
		ev.EventType,
		ev.DisplayMessage,
		ev.Severity,
		ev.Outcome.Result,
		ev.Outcome.Reason,
		ev.Actor.ID,
		ev.Actor.AlternateID,
		ev.Actor.DisplayName,
	}
	for _, tgt := range ev.Target {
		haystacks = append(haystacks, tgt.ID, tgt.Type, tgt.AlternateID, tgt.DisplayName)
	}
	for _, h := range haystacks {
		if strings.Contains(strings.ToLower(h), q) {
			return true
		}
	}
	return false
}

// --- Event Hooks (/api/v1/eventHooks) ---

func (t *Twin) routeEventHooks(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, parts []string) {
	switch len(parts) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListEventHooks(w, r)
		case http.MethodPost:
			t.handleCreateEventHook(w, r, cred)
		default:
			writeMethodNotAllowed(w)
		}
	case 1:
		hookID := parts[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetEventHook(w, r, hookID)
		case http.MethodPut:
			t.handleUpdateEventHook(w, r, cred, hookID)
		case http.MethodDelete:
			t.handleDeleteEventHook(w, r, cred, hookID)
		default:
			writeMethodNotAllowed(w)
		}
	case 3:
		if parts[1] == "lifecycle" && r.Method == http.MethodPost {
			t.handleEventHookLifecycle(w, r, cred, parts[0], parts[2])
		} else {
			writeNotFoundError(w, "Endpoint", r.URL.Path)
		}
	default:
		writeNotFoundError(w, "Endpoint", r.URL.Path)
	}
}

func (t *Twin) handleListEventHooks(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	recs, err := t.repo.List(r.Context(), kindEventHook)
	t.mu.Unlock()
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	out := make([]EventHook, 0, len(recs))
	for _, rec := range recs {
		var h EventHook
		if err := json.Unmarshal(rec.Payload, &h); err == nil {
			t.enrichHookLinks(&h)
			out = append(out, h)
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, out)
}

func (t *Twin) handleCreateEventHook(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var body EventHook
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeValidationError(w, "body", "Malformed JSON request body")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" {
		writeValidationError(w, "name", "name: The field cannot be left blank")
		return
	}
	if strings.TrimSpace(body.Channel.Config.URI) == "" {
		writeValidationError(w, "channel.config.uri", "channel.config.uri: The field cannot be left blank")
		return
	}
	if len(body.Events.Items) == 0 {
		writeValidationError(w, "events.items", "events.items: At least one event type is required")
		return
	}

	now := store.NowUTC()
	h := EventHook{
		ID:                 newHookID(),
		Status:             "ACTIVE",
		Name:               body.Name,
		VerificationStatus: "VERIFIED",
		Events: EventHookEvents{
			Type:  firstNonEmpty(body.Events.Type, "EVENT_TYPE"),
			Items: body.Events.Items,
		},
		Channel: EventHookChannel{
			Type:    firstNonEmpty(body.Channel.Type, "HTTP"),
			Version: firstNonEmpty(body.Channel.Version, "1.0.0"),
			Config:  body.Channel.Config,
		},
		Created:     now,
		LastUpdated: now,
		CreatedBy:   firstNonEmpty(cred.Owner, DefaultAdminID),
	}

	t.mu.Lock()
	err := t.repo.Put(r.Context(), kindEventHook, h.ID, h)
	if err == nil {
		t.recordLogLocked(r.Context(), r, cred, "event_hook.create", "Create event hook", "INFO", "SUCCESS", "", []LogTarget{{
			ID:          h.ID,
			Type:        "EventHook",
			DisplayName: h.Name,
		}})
	}
	t.mu.Unlock()
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	t.enrichHookLinks(&h)
	saasutil.WriteJSON(w, http.StatusOK, h)
}

func (t *Twin) handleGetEventHook(w http.ResponseWriter, r *http.Request, hookID string) {
	t.mu.Lock()
	var h EventHook
	err := t.repo.Get(r.Context(), kindEventHook, hookID, &h)
	t.mu.Unlock()
	if err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "EventHook", hookID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	t.enrichHookLinks(&h)
	saasutil.WriteJSON(w, http.StatusOK, h)
}

func (t *Twin) handleUpdateEventHook(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, hookID string) {
	var body EventHook
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeValidationError(w, "body", "Malformed JSON request body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var h EventHook
	if err := t.repo.Get(r.Context(), kindEventHook, hookID, &h); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "EventHook", hookID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	if strings.TrimSpace(body.Name) != "" {
		h.Name = strings.TrimSpace(body.Name)
	}
	if len(body.Events.Items) > 0 {
		h.Events.Items = body.Events.Items
	}
	if strings.TrimSpace(body.Channel.Config.URI) != "" {
		h.Channel.Config = body.Channel.Config
	}
	h.LastUpdated = store.NowUTC()

	if err := t.repo.Put(r.Context(), kindEventHook, h.ID, h); err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	t.recordLogLocked(r.Context(), r, cred, "event_hook.update", "Update event hook", "INFO", "SUCCESS", "", []LogTarget{{
		ID:          h.ID,
		Type:        "EventHook",
		DisplayName: h.Name,
	}})

	t.enrichHookLinks(&h)
	saasutil.WriteJSON(w, http.StatusOK, h)
}

func (t *Twin) handleDeleteEventHook(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, hookID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var h EventHook
	if err := t.repo.Get(r.Context(), kindEventHook, hookID, &h); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "EventHook", hookID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	_, _ = t.repo.Delete(r.Context(), kindEventHook, hookID)
	t.recordLogLocked(r.Context(), r, cred, "event_hook.delete", "Delete event hook", "INFO", "SUCCESS", "", []LogTarget{{
		ID:          h.ID,
		Type:        "EventHook",
		DisplayName: h.Name,
	}})
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleEventHookLifecycle(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, hookID, action string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var h EventHook
	if err := t.repo.Get(r.Context(), kindEventHook, hookID, &h); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "EventHook", hookID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	switch action {
	case "activate":
		h.Status = "ACTIVE"
	case "deactivate":
		h.Status = "INACTIVE"
	case "verify":
		h.VerificationStatus = "VERIFIED"
	default:
		writeNotFoundError(w, "LifecycleAction", action)
		return
	}
	h.LastUpdated = store.NowUTC()
	_ = t.repo.Put(r.Context(), kindEventHook, h.ID, h)
	t.enrichHookLinks(&h)
	saasutil.WriteJSON(w, http.StatusOK, h)
}

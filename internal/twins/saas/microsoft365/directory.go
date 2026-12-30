package microsoft365

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// User represents a Microsoft Entra ID / Graph user resource.
type User struct {
	ID                              string   `json:"id" yaml:"id"`
	DisplayName                     string   `json:"displayName" yaml:"displayName"`
	GivenName                       string   `json:"givenName,omitempty" yaml:"givenName,omitempty"`
	Surname                         string   `json:"surname,omitempty" yaml:"surname,omitempty"`
	UserPrincipalName               string   `json:"userPrincipalName" yaml:"userPrincipalName"`
	Mail                            string   `json:"mail,omitempty" yaml:"mail,omitempty"`
	MailNickname                    string   `json:"mailNickname,omitempty" yaml:"mailNickname,omitempty"`
	JobTitle                        string   `json:"jobTitle,omitempty" yaml:"jobTitle,omitempty"`
	Department                      string   `json:"department,omitempty" yaml:"department,omitempty"`
	OfficeLocation                  string   `json:"officeLocation,omitempty" yaml:"officeLocation,omitempty"`
	MobilePhone                     string   `json:"mobilePhone,omitempty" yaml:"mobilePhone,omitempty"`
	BusinessPhones                  []string `json:"businessPhones,omitempty" yaml:"businessPhones,omitempty"`
	UsageLocation                   string   `json:"usageLocation,omitempty" yaml:"usageLocation,omitempty"`
	AccountEnabled                  *bool    `json:"accountEnabled,omitempty" yaml:"accountEnabled,omitempty"`
	SignInSessionsValidFromDateTime string   `json:"signInSessionsValidFromDateTime,omitempty" yaml:"signInSessionsValidFromDateTime,omitempty"`
	CreatedDateTime                 string   `json:"createdDateTime,omitempty" yaml:"createdDateTime,omitempty"`
}

// Group represents a Microsoft Entra ID / Graph group resource.
type Group struct {
	ID              string   `json:"id" yaml:"id"`
	DisplayName     string   `json:"displayName" yaml:"displayName"`
	Description     string   `json:"description,omitempty" yaml:"description,omitempty"`
	Mail            string   `json:"mail,omitempty" yaml:"mail,omitempty"`
	MailNickname    string   `json:"mailNickname" yaml:"mailNickname"`
	MailEnabled     bool     `json:"mailEnabled" yaml:"mailEnabled"`
	SecurityEnabled bool     `json:"securityEnabled" yaml:"securityEnabled"`
	GroupTypes      []string `json:"groupTypes,omitempty" yaml:"groupTypes,omitempty"`
	Visibility      string   `json:"visibility,omitempty" yaml:"visibility,omitempty"`
	CreatedDateTime string   `json:"createdDateTime,omitempty" yaml:"createdDateTime,omitempty"`
	MemberIDs       []string `json:"memberIds,omitempty" yaml:"memberIds,omitempty"`
}

func (t *Twin) defaultProfileForCred(cred saasutil.Credential) User {
	id := cred.Owner
	if id == "" {
		id = DefaultUserID
	}
	email := cred.Email
	if email == "" {
		if strings.Contains(id, "@") {
			email = id
		} else {
			email = DefaultUserEmail
		}
	}
	enabled := true
	return User{
		ID:                id,
		DisplayName:       DefaultUserName,
		UserPrincipalName: email,
		Mail:              email,
		MailNickname:      strings.Split(email, "@")[0],
		JobTitle:          "Global Administrator",
		Department:        "IT",
		AccountEnabled:    &enabled,
	}
}

func (t *Twin) resolveCallerUserID(ctx context.Context, cred saasutil.Credential) string {
	if cred.Owner != "" {
		if u, ok := t.findUser(ctx, cred.Owner); ok {
			return u.ID
		}
		if cred.Email != "" {
			if u, ok := t.findUser(ctx, cred.Email); ok {
				return u.ID
			}
		}
		if cred.Owner != "simverse-user" {
			return cred.Owner
		}
	}
	if cred.Email != "" {
		if u, ok := t.findUser(ctx, cred.Email); ok {
			return u.ID
		}
	}
	return DefaultUserID
}

func (t *Twin) resolveUserID(ctx context.Context, idOrUPN string) (string, bool) {
	if u, ok := t.findUser(ctx, idOrUPN); ok {
		return u.ID, true
	}
	if idOrUPN == DefaultUserID || strings.EqualFold(idOrUPN, DefaultUserEmail) {
		return DefaultUserID, true
	}
	return "", false
}

func (t *Twin) findUser(ctx context.Context, idOrUPN string) (User, bool) {
	var direct User
	if err := t.repo.Get(ctx, kindUser, idOrUPN, &direct); err == nil {
		return direct, true
	}
	users, err := t.listUsers(ctx)
	if err != nil {
		return User{}, false
	}
	for _, u := range users {
		if strings.EqualFold(u.ID, idOrUPN) ||
			strings.EqualFold(u.UserPrincipalName, idOrUPN) ||
			(u.Mail != "" && strings.EqualFold(u.Mail, idOrUPN)) {
			return u, true
		}
	}
	return User{}, false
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
	return out, nil
}

func (t *Twin) listGroups(ctx context.Context) ([]Group, error) {
	recs, err := t.repo.List(ctx, kindGroup)
	if err != nil {
		return nil, err
	}
	out := make([]Group, 0, len(recs))
	for _, rec := range recs {
		var g Group
		if err := json.Unmarshal(rec.Payload, &g); err == nil {
			out = append(out, g)
		}
	}
	return out, nil
}

func (t *Twin) handleMe(w http.ResponseWriter, r *http.Request, apiVersion, userID string, cred saasutil.Credential) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		u, ok := t.findUser(ctx, userID)
		if !ok {
			u = t.defaultProfileForCred(cred)
		}
		writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, "users/$entity"), u)
	case http.MethodPatch:
		t.mu.Lock()
		defer t.mu.Unlock()
		u, ok := t.findUser(ctx, userID)
		if !ok {
			u = t.defaultProfileForCred(cred)
		}
		var patch map[string]any
		if err := saasutil.DecodeJSON(r, &patch); err != nil {
			writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Invalid JSON body.")
			return
		}
		applyUserPatch(&u, patch)
		if err := t.repo.Put(ctx, kindUser, u.ID, u); err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
	}
}

func (t *Twin) handleUsersCollection(w http.ResponseWriter, r *http.Request, apiVersion string) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		users, err := t.listUsers(ctx)
		if err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		writeODataCollection(w, r, t.odataContext(apiVersion, "users"), users)

	case http.MethodPost:
		t.mu.Lock()
		defer t.mu.Unlock()

		var req User
		if err := saasutil.DecodeJSON(r, &req); err != nil {
			writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Invalid JSON request body.")
			return
		}
		req.DisplayName = strings.TrimSpace(req.DisplayName)
		req.UserPrincipalName = strings.TrimSpace(req.UserPrincipalName)
		if req.DisplayName == "" || req.UserPrincipalName == "" {
			writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "displayName and userPrincipalName are required.")
			return
		}
		if _, exists := t.findUser(ctx, req.UserPrincipalName); exists {
			writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Another object with the same value for property userPrincipalName already exists.")
			return
		}
		if req.ID == "" {
			req.ID = store.NewUUIDv7()
		}
		if req.Mail == "" {
			req.Mail = req.UserPrincipalName
		}
		if req.MailNickname == "" {
			req.MailNickname = strings.Split(req.UserPrincipalName, "@")[0]
		}
		if req.AccountEnabled == nil {
			enabled := true
			req.AccountEnabled = &enabled
		}
		if req.CreatedDateTime == "" {
			req.CreatedDateTime = store.NowUTC()
		}
		if err := t.repo.Put(ctx, kindUser, req.ID, req); err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		t.notifySubscriptions(ctx, "users/"+req.ID, "created", "#Microsoft.Graph.User", req.ID)
		writeODataItem(w, r, http.StatusCreated, t.odataContext(apiVersion, "users/$entity"), req)

	default:
		writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
	}
}

func (t *Twin) handleUserItem(w http.ResponseWriter, r *http.Request, apiVersion, idOrUPN string) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		u, ok := t.findUser(ctx, idOrUPN)
		if !ok {
			writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", fmt.Sprintf("Resource '%s' does not exist.", idOrUPN))
			return
		}
		writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, "users/$entity"), u)

	case http.MethodPatch:
		t.mu.Lock()
		defer t.mu.Unlock()

		u, ok := t.findUser(ctx, idOrUPN)
		if !ok {
			writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", fmt.Sprintf("Resource '%s' does not exist.", idOrUPN))
			return
		}
		var patch map[string]any
		if err := saasutil.DecodeJSON(r, &patch); err != nil {
			writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Invalid JSON body.")
			return
		}
		applyUserPatch(&u, patch)
		if err := t.repo.Put(ctx, kindUser, u.ID, u); err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		t.notifySubscriptions(ctx, "users/"+u.ID, "updated", "#Microsoft.Graph.User", u.ID)
		w.WriteHeader(http.StatusNoContent)

	case http.MethodDelete:
		t.mu.Lock()
		defer t.mu.Unlock()

		u, ok := t.findUser(ctx, idOrUPN)
		if !ok {
			writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", fmt.Sprintf("Resource '%s' does not exist.", idOrUPN))
			return
		}
		if _, err := t.repo.Delete(ctx, kindUser, u.ID); err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		// Remove user from any groups.
		if groups, err := t.listGroups(ctx); err == nil {
			for _, g := range groups {
				filtered := make([]string, 0, len(g.MemberIDs))
				changed := false
				for _, mid := range g.MemberIDs {
					if mid == u.ID {
						changed = true
						continue
					}
					filtered = append(filtered, mid)
				}
				if changed {
					g.MemberIDs = filtered
					_ = t.repo.Put(ctx, kindGroup, g.ID, g)
				}
			}
		}
		t.notifySubscriptions(ctx, "users/"+u.ID, "deleted", "#Microsoft.Graph.User", u.ID)
		w.WriteHeader(http.StatusNoContent)

	default:
		writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
	}
}

func (t *Twin) handleRevokeSignInSessions(w http.ResponseWriter, r *http.Request, apiVersion, idOrUPN string) {
	if r.Method != http.MethodPost {
		writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	u, ok := t.findUser(ctx, idOrUPN)
	if !ok {
		if idOrUPN == DefaultUserID || strings.EqualFold(idOrUPN, DefaultUserEmail) {
			u = User{
				ID:                DefaultUserID,
				DisplayName:       DefaultUserName,
				UserPrincipalName: DefaultUserEmail,
				Mail:              DefaultUserEmail,
			}
		} else {
			writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", fmt.Sprintf("Resource '%s' does not exist.", idOrUPN))
			return
		}
	}

	now := store.NowUTC()
	u.SignInSessionsValidFromDateTime = now
	if err := t.repo.Put(ctx, kindUser, u.ID, u); err != nil {
		writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}

	// Revoke any active tokens in AuthStore owned by this user.
	if creds, err := t.auth.ListEffective(ctx); err == nil {
		for _, c := range creds {
			if c.Kind == saasutil.AuthKindOAuthClient {
				continue
			}
			ownerMatch := strings.EqualFold(c.Owner, u.ID) ||
				(u.UserPrincipalName != "" && strings.EqualFold(c.Owner, u.UserPrincipalName)) ||
				(u.Mail != "" && (strings.EqualFold(c.Owner, u.Mail) || strings.EqualFold(c.Email, u.Mail)))
			if ownerMatch && !c.Revoked {
				c.Revoked = true
				c.RevokedAt = now
				_ = t.auth.Put(ctx, c)
			}
		}
	}

	t.notifySubscriptions(ctx, "users/"+u.ID, "updated", "#Microsoft.Graph.User", u.ID)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"@odata.context": t.odataContext(apiVersion, "Edm.Boolean"),
		"value":          true,
	})
}

func applyUserPatch(u *User, patch map[string]any) {
	if v, ok := patch["displayName"].(string); ok {
		u.DisplayName = v
	}
	if v, ok := patch["givenName"].(string); ok {
		u.GivenName = v
	}
	if v, ok := patch["surname"].(string); ok {
		u.Surname = v
	}
	if v, ok := patch["userPrincipalName"].(string); ok && strings.TrimSpace(v) != "" {
		u.UserPrincipalName = strings.TrimSpace(v)
	}
	if v, ok := patch["mail"].(string); ok {
		u.Mail = v
	}
	if v, ok := patch["mailNickname"].(string); ok {
		u.MailNickname = v
	}
	if v, ok := patch["jobTitle"].(string); ok {
		u.JobTitle = v
	}
	if v, ok := patch["department"].(string); ok {
		u.Department = v
	}
	if v, ok := patch["officeLocation"].(string); ok {
		u.OfficeLocation = v
	}
	if v, ok := patch["mobilePhone"].(string); ok {
		u.MobilePhone = v
	}
	if v, ok := patch["usageLocation"].(string); ok {
		u.UsageLocation = v
	}
	if v, ok := patch["accountEnabled"].(bool); ok {
		u.AccountEnabled = &v
	}
	if rawPhones, ok := patch["businessPhones"].([]any); ok {
		phones := make([]string, 0, len(rawPhones))
		for _, p := range rawPhones {
			if s, ok := p.(string); ok {
				phones = append(phones, s)
			}
		}
		u.BusinessPhones = phones
	}
}

// --- Groups & Group Members ---

func (t *Twin) routeGroups(w http.ResponseWriter, r *http.Request, apiVersion string, parts []string) {
	ctx := r.Context()
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			groups, err := t.listGroups(ctx)
			if err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			writeODataCollection(w, r, t.odataContext(apiVersion, "groups"), groups)

		case http.MethodPost:
			t.mu.Lock()
			defer t.mu.Unlock()
			var req Group
			if err := saasutil.DecodeJSON(r, &req); err != nil {
				writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Invalid JSON body.")
				return
			}
			req.DisplayName = strings.TrimSpace(req.DisplayName)
			if req.DisplayName == "" {
				writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "displayName is required.")
				return
			}
			if req.ID == "" {
				req.ID = store.NewUUIDv7()
			}
			if req.MailNickname == "" {
				req.MailNickname = sanitizeNickname(req.DisplayName)
			}
			if req.Mail == "" && req.MailEnabled {
				req.Mail = req.MailNickname + "@simverse.onmicrosoft.com"
			}
			if req.CreatedDateTime == "" {
				req.CreatedDateTime = store.NowUTC()
			}
			if req.MemberIDs == nil {
				req.MemberIDs = []string{}
			}
			if err := t.repo.Put(ctx, kindGroup, req.ID, req); err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			t.notifySubscriptions(ctx, "groups/"+req.ID, "created", "#Microsoft.Graph.Group", req.ID)
			writeODataItem(w, r, http.StatusCreated, t.odataContext(apiVersion, "groups/$entity"), req)

		default:
			writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		}
		return
	}

	groupID := parts[0]
	if len(parts) == 1 {
		t.handleGroupItem(w, r, apiVersion, groupID)
		return
	}

	if parts[1] == "members" {
		t.handleGroupMembers(w, r, apiVersion, groupID, parts[2:])
		return
	}

	writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", "Unknown group subresource.")
}

func (t *Twin) handleGroupItem(w http.ResponseWriter, r *http.Request, apiVersion, groupID string) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		var g Group
		if err := t.repo.Get(ctx, kindGroup, groupID, &g); errors.Is(err, store.ErrNotFound) {
			writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", fmt.Sprintf("Group '%s' not found.", groupID))
			return
		} else if err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, "groups/$entity"), g)

	case http.MethodPatch:
		t.mu.Lock()
		defer t.mu.Unlock()
		var g Group
		if err := t.repo.Get(ctx, kindGroup, groupID, &g); errors.Is(err, store.ErrNotFound) {
			writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", fmt.Sprintf("Group '%s' not found.", groupID))
			return
		} else if err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		var patch map[string]any
		if err := saasutil.DecodeJSON(r, &patch); err != nil {
			writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Invalid JSON body.")
			return
		}
		if v, ok := patch["displayName"].(string); ok {
			g.DisplayName = v
		}
		if v, ok := patch["description"].(string); ok {
			g.Description = v
		}
		if v, ok := patch["visibility"].(string); ok {
			g.Visibility = v
		}
		if v, ok := patch["mailEnabled"].(bool); ok {
			g.MailEnabled = v
		}
		if v, ok := patch["securityEnabled"].(bool); ok {
			g.SecurityEnabled = v
		}
		if err := t.repo.Put(ctx, kindGroup, g.ID, g); err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		t.notifySubscriptions(ctx, "groups/"+g.ID, "updated", "#Microsoft.Graph.Group", g.ID)
		w.WriteHeader(http.StatusNoContent)

	case http.MethodDelete:
		t.mu.Lock()
		defer t.mu.Unlock()
		deleted, err := t.repo.Delete(ctx, kindGroup, groupID)
		if err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		if !deleted {
			writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", fmt.Sprintf("Group '%s' not found.", groupID))
			return
		}
		t.notifySubscriptions(ctx, "groups/"+groupID, "deleted", "#Microsoft.Graph.Group", groupID)
		w.WriteHeader(http.StatusNoContent)

	default:
		writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
	}
}

func (t *Twin) handleGroupMembers(w http.ResponseWriter, r *http.Request, apiVersion, groupID string, sub []string) {
	ctx := r.Context()

	// GET /groups/{id}/members (full member objects)
	if len(sub) == 0 && r.Method == http.MethodGet {
		var g Group
		if err := t.repo.Get(ctx, kindGroup, groupID, &g); errors.Is(err, store.ErrNotFound) {
			writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", fmt.Sprintf("Group '%s' not found.", groupID))
			return
		} else if err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		members := make([]User, 0, len(g.MemberIDs))
		for _, mid := range g.MemberIDs {
			if u, ok := t.findUser(ctx, mid); ok {
				members = append(members, u)
			}
		}
		writeODataCollection(w, r, t.odataContext(apiVersion, "directoryObjects"), members)
		return
	}

	// GET/POST/DELETE /groups/{id}/members/$ref
	if len(sub) == 1 && sub[0] == "$ref" {
		switch r.Method {
		case http.MethodGet:
			var g Group
			if err := t.repo.Get(ctx, kindGroup, groupID, &g); errors.Is(err, store.ErrNotFound) {
				writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", fmt.Sprintf("Group '%s' not found.", groupID))
				return
			} else if err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			refs := make([]map[string]any, 0, len(g.MemberIDs))
			for _, mid := range g.MemberIDs {
				refs = append(refs, map[string]any{
					"@odata.id": fmt.Sprintf("https://graph.%s/%s/directoryObjects/%s", t.tld, apiVersion, mid),
					"id":        mid,
				})
			}
			writeODataCollection(w, r, t.odataContext(apiVersion, "Collection($ref)"), refs)

		case http.MethodPost:
			t.mu.Lock()
			defer t.mu.Unlock()
			var g Group
			if err := t.repo.Get(ctx, kindGroup, groupID, &g); errors.Is(err, store.ErrNotFound) {
				writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", fmt.Sprintf("Group '%s' not found.", groupID))
				return
			} else if err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			var body map[string]any
			if err := saasutil.DecodeJSON(r, &body); err != nil {
				writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Invalid JSON body.")
				return
			}
			memberRef := extractMemberIDFromRef(body)
			if memberRef == "" {
				writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Property '@odata.id' is required.")
				return
			}
			u, ok := t.findUser(ctx, memberRef)
			if !ok {
				writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", fmt.Sprintf("Directory object '%s' not found.", memberRef))
				return
			}
			for _, existing := range g.MemberIDs {
				if existing == u.ID {
					writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "One or more added object references already exist for the following modified properties: 'members'.")
					return
				}
			}
			g.MemberIDs = append(g.MemberIDs, u.ID)
			if err := t.repo.Put(ctx, kindGroup, g.ID, g); err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			t.notifySubscriptions(ctx, "groups/"+g.ID, "updated", "#Microsoft.Graph.Group", g.ID)
			w.WriteHeader(http.StatusNoContent)

		case http.MethodDelete:
			// Convenience support for DELETE /groups/{id}/members/$ref?id=... or JSON body {"@odata.id":"..."}
			memberRef := strings.TrimSpace(r.URL.Query().Get("id"))
			if memberRef == "" && r.Body != nil {
				var body map[string]any
				if err := saasutil.DecodeJSON(r, &body); err == nil {
					memberRef = extractMemberIDFromRef(body)
				}
			}
			if memberRef == "" {
				writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Member identifier is required.")
				return
			}
			t.deleteGroupMember(w, r, groupID, memberRef)

		default:
			writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		}
		return
	}

	// DELETE /groups/{id}/members/{memberId}/$ref (official Microsoft Graph syntax)
	if len(sub) == 2 && sub[1] == "$ref" && r.Method == http.MethodDelete {
		t.deleteGroupMember(w, r, groupID, sub[0])
		return
	}

	writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", "Unknown group members endpoint.")
}

func (t *Twin) deleteGroupMember(w http.ResponseWriter, r *http.Request, groupID, memberRef string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var g Group
	if err := t.repo.Get(ctx, kindGroup, groupID, &g); errors.Is(err, store.ErrNotFound) {
		writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", fmt.Sprintf("Group '%s' not found.", groupID))
		return
	} else if err != nil {
		writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	targetID := memberRef
	if u, ok := t.findUser(ctx, memberRef); ok {
		targetID = u.ID
	}
	filtered := make([]string, 0, len(g.MemberIDs))
	removed := false
	for _, mid := range g.MemberIDs {
		if mid == targetID || mid == memberRef {
			removed = true
			continue
		}
		filtered = append(filtered, mid)
	}
	if !removed {
		writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", fmt.Sprintf("Member '%s' is not in group '%s'.", memberRef, groupID))
		return
	}
	g.MemberIDs = filtered
	if err := t.repo.Put(ctx, kindGroup, g.ID, g); err != nil {
		writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	t.notifySubscriptions(ctx, "groups/"+g.ID, "updated", "#Microsoft.Graph.Group", g.ID)
	w.WriteHeader(http.StatusNoContent)
}

func extractMemberIDFromRef(body map[string]any) string {
	if raw, ok := body["@odata.id"].(string); ok && strings.TrimSpace(raw) != "" {
		raw = strings.TrimRight(strings.TrimSpace(raw), "/")
		if idx := strings.LastIndex(raw, "/"); idx != -1 {
			return strings.TrimSpace(raw[idx+1:])
		}
		return raw
	}
	if raw, ok := body["id"].(string); ok {
		return strings.TrimSpace(raw)
	}
	return ""
}

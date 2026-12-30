package okta

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func (t *Twin) routeUsers(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, parts []string) {
	switch len(parts) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListUsers(w, r)
		case http.MethodPost:
			t.handleCreateUser(w, r, cred)
		default:
			writeMethodNotAllowed(w)
		}
	case 1:
		userRef := parts[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetUser(w, r, cred, userRef)
		case http.MethodPost:
			t.handleUpdateUser(w, r, cred, userRef, true)
		case http.MethodPut:
			t.handleUpdateUser(w, r, cred, userRef, false)
		case http.MethodDelete:
			t.handleDeleteUser(w, r, cred, userRef)
		default:
			writeMethodNotAllowed(w)
		}
	case 2:
		userRef := parts[0]
		switch parts[1] {
		case "sessions":
			if r.Method == http.MethodDelete {
				t.handleClearUserSessions(w, r, cred, userRef)
			} else {
				writeMethodNotAllowed(w)
			}
		case "factors":
			switch r.Method {
			case http.MethodGet:
				t.handleListUserFactors(w, r, cred, userRef)
			case http.MethodPost:
				t.handleEnrollFactor(w, r, cred, userRef)
			default:
				writeMethodNotAllowed(w)
			}
		case "groups":
			if r.Method == http.MethodGet {
				t.handleListUserGroups(w, r, cred, userRef)
			} else {
				writeMethodNotAllowed(w)
			}
		default:
			writeNotFoundError(w, "Endpoint", r.URL.Path)
		}
	case 3:
		userRef := parts[0]
		switch parts[1] {
		case "lifecycle":
			if r.Method != http.MethodPost {
				writeMethodNotAllowed(w)
				return
			}
			t.handleUserLifecycle(w, r, cred, userRef, parts[2])
		case "factors":
			factorID := parts[2]
			switch r.Method {
			case http.MethodGet:
				t.handleGetUserFactor(w, r, cred, userRef, factorID)
			case http.MethodDelete:
				t.handleDeleteUserFactor(w, r, cred, userRef, factorID)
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

// findUserLocked resolves a user by Okta ID, login (case-insensitive), or email (case-insensitive).
func (t *Twin) findUserLocked(ctx context.Context, ref string) (User, bool, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return User{}, false, nil
	}
	var direct User
	if err := t.repo.Get(ctx, kindUser, ref, &direct); err == nil {
		return direct, true, nil
	} else if !isNotFound(err) {
		return User{}, false, err
	}

	recs, err := t.repo.List(ctx, kindUser)
	if err != nil {
		return User{}, false, err
	}
	for _, rec := range recs {
		var u User
		if err := json.Unmarshal(rec.Payload, &u); err != nil {
			continue
		}
		if strings.EqualFold(u.ID, ref) ||
			strings.EqualFold(profileStr(u.Profile, "login"), ref) ||
			strings.EqualFold(profileStr(u.Profile, "email"), ref) {
			return u, true, nil
		}
	}
	return User{}, false, nil
}

func (t *Twin) resolveUserForRequestLocked(ctx context.Context, cred saasutil.Credential, ref string) (User, bool, error) {
	if strings.EqualFold(strings.TrimSpace(ref), "me") {
		for _, candidate := range []string{cred.Owner, cred.Email} {
			if candidate == "" {
				continue
			}
			if u, ok, err := t.findUserLocked(ctx, candidate); err != nil {
				return User{}, false, err
			} else if ok {
				return u, true, nil
			}
		}
		return User{}, false, nil
	}
	return t.findUserLocked(ctx, ref)
}

func (t *Twin) listAllUsersLocked(ctx context.Context) ([]User, error) {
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

func (t *Twin) handleListUsers(w http.ResponseWriter, r *http.Request) {
	fExpr, sExpr, err := parseRequestFilter(r)
	if err != nil {
		writeValidationError(w, "filter", err.Error())
		return
	}

	rawFilter := strings.ToLower(r.URL.Query().Get("filter") + " " + r.URL.Query().Get("search"))
	includeDeprovisioned := strings.Contains(rawFilter, "status") || strings.Contains(rawFilter, "deprovisioned")
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	limit := saasutil.IntQuery(r, "limit", 200, 200)
	after := strings.TrimSpace(r.URL.Query().Get("after"))

	t.mu.Lock()
	users, err := t.listAllUsersLocked(r.Context())
	t.mu.Unlock()
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	filtered := make([]User, 0, len(users))
	for _, u := range users {
		if !includeDeprovisioned && u.Status == "DEPROVISIONED" {
			continue
		}
		if q != "" && !userMatchesQuery(u, q) {
			continue
		}
		if !matchesFilter(fExpr, u) || !matchesFilter(sExpr, u) {
			continue
		}
		t.enrichUserLinks(&u)
		filtered = append(filtered, u)
	}

	page, nextAfter := paginateWithAfter(filtered, after, limit, func(u User) string { return u.ID })
	t.setPaginationLinks(w, r, nextAfter, limit)
	saasutil.WriteJSON(w, http.StatusOK, page)
}

func userMatchesQuery(u User, q string) bool {
	fields := []string{
		u.ID,
		profileStr(u.Profile, "firstName"),
		profileStr(u.Profile, "lastName"),
		profileStr(u.Profile, "email"),
		profileStr(u.Profile, "login"),
		profileStr(u.Profile, "displayName"),
	}
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	return false
}

func (t *Twin) handleCreateUser(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var body struct {
		Profile     map[string]any   `json:"profile"`
		Credentials *UserCredentials `json:"credentials"`
		Type        *UserTypeRef     `json:"type"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeValidationError(w, "body", "Malformed JSON request body")
		return
	}
	if body.Profile == nil {
		writeValidationError(w, "profile", "profile is required")
		return
	}

	login := profileStr(body.Profile, "login")
	email := profileStr(body.Profile, "email")
	if login == "" && email != "" {
		login = email
		body.Profile["login"] = login
	}
	if email == "" && login != "" {
		email = login
		body.Profile["email"] = email
	}
	if login == "" {
		writeValidationError(w, "login", "login: The field cannot be left blank")
		return
	}

	activate := true
	if rawAct := strings.TrimSpace(r.URL.Query().Get("activate")); rawAct != "" {
		activate = !strings.EqualFold(rawAct, "false")
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if _, exists, err := t.findUserLocked(r.Context(), login); err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	} else if exists {
		writeValidationError(w, "login", "login: An object with this field already exists in the current organization")
		return
	}

	now := store.NowUTC()
	status := "STAGED"
	var activated *string
	if activate {
		status = "ACTIVE"
		activated = strPtr(now)
	}

	var pwChanged *string
	var sanitizedCreds *UserCredentials
	if body.Credentials != nil {
		sanitizedCreds = &UserCredentials{
			Provider: body.Credentials.Provider,
		}
		if body.Credentials.Password != nil {
			pwChanged = strPtr(now)
			sanitizedCreds.Password = map[string]any{}
		}
		if body.Credentials.RecoveryQuestion != nil {
			sanitizedCreds.RecoveryQuestion = map[string]any{
				"question": body.Credentials.RecoveryQuestion["question"],
			}
		}
	}

	u := User{
		ID:              newUserID(),
		Status:          status,
		Created:         now,
		Activated:       activated,
		StatusChanged:   strPtr(now),
		LastUpdated:     now,
		PasswordChanged: pwChanged,
		Type:            body.Type,
		Profile:         body.Profile,
		Credentials:     sanitizedCreds,
	}

	if err := t.repo.Put(r.Context(), kindUser, u.ID, u); err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	if status == "ACTIVE" {
		sess := UserSession{ID: saasutil.RandomID("idx", 8), UserID: u.ID, CreatedAt: now}
		_ = t.repo.Put(r.Context(), kindSession, sessionKey(u.ID, sess.ID), sess)
	}

	target := []LogTarget{{
		ID:          u.ID,
		Type:        "User",
		AlternateID: userLogin(u),
		DisplayName: userDisplayName(u),
	}}
	t.recordLogLocked(r.Context(), r, cred, "user.lifecycle.create", "Create Okta user", "INFO", "SUCCESS", "", target)
	if activate {
		t.recordLogLocked(r.Context(), r, cred, "user.lifecycle.activate", "Activate Okta user", "INFO", "SUCCESS", "", target)
	}

	t.enrichUserLinks(&u)
	saasutil.WriteJSON(w, http.StatusOK, u)
}

func (t *Twin) handleGetUser(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, userRef string) {
	t.mu.Lock()
	u, ok, err := t.resolveUserForRequestLocked(r.Context(), cred, userRef)
	t.mu.Unlock()
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	if !ok {
		writeNotFoundError(w, "User", userRef)
		return
	}
	t.enrichUserLinks(&u)
	saasutil.WriteJSON(w, http.StatusOK, u)
}

func (t *Twin) handleUpdateUser(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, userRef string, partial bool) {
	var body struct {
		Profile     map[string]any   `json:"profile"`
		Credentials *UserCredentials `json:"credentials"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeValidationError(w, "body", "Malformed JSON request body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	u, ok, err := t.resolveUserForRequestLocked(r.Context(), cred, userRef)
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	if !ok {
		writeNotFoundError(w, "User", userRef)
		return
	}

	oldLogin := profileStr(u.Profile, "login")
	if body.Profile != nil {
		if partial {
			if u.Profile == nil {
				u.Profile = map[string]any{}
			}
			for k, v := range body.Profile {
				u.Profile[k] = v
			}
		} else {
			u.Profile = body.Profile
		}
	}

	newLogin := profileStr(u.Profile, "login")
	if newLogin == "" {
		newLogin = profileStr(u.Profile, "email")
		if newLogin != "" {
			u.Profile["login"] = newLogin
		}
	}
	if newLogin == "" {
		writeValidationError(w, "login", "login: The field cannot be left blank")
		return
	}
	if !strings.EqualFold(oldLogin, newLogin) {
		if other, exists, err := t.findUserLocked(r.Context(), newLogin); err == nil && exists && other.ID != u.ID {
			writeValidationError(w, "login", "login: An object with this field already exists in the current organization")
			return
		}
	}

	now := store.NowUTC()
	if body.Credentials != nil {
		if body.Credentials.Password != nil {
			u.PasswordChanged = strPtr(now)
		}
		u.Credentials = &UserCredentials{Provider: body.Credentials.Provider}
	}
	u.LastUpdated = now

	if err := t.repo.Put(r.Context(), kindUser, u.ID, u); err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	t.recordLogLocked(r.Context(), r, cred, "user.account.update_profile", "Update user profile", "INFO", "SUCCESS", "", []LogTarget{{
		ID:          u.ID,
		Type:        "User",
		AlternateID: userLogin(u),
		DisplayName: userDisplayName(u),
	}})

	t.enrichUserLinks(&u)
	saasutil.WriteJSON(w, http.StatusOK, u)
}

func (t *Twin) handleDeleteUser(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, userRef string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	u, ok, err := t.resolveUserForRequestLocked(r.Context(), cred, userRef)
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	if !ok {
		writeNotFoundError(w, "User", userRef)
		return
	}

	now := store.NowUTC()
	target := []LogTarget{{
		ID:          u.ID,
		Type:        "User",
		AlternateID: userLogin(u),
		DisplayName: userDisplayName(u),
	}}

	// Okta 2-step delete: first DELETE deactivates; second DELETE permanently removes the DEPROVISIONED user.
	if u.Status != "DEPROVISIONED" {
		u.Status = "DEPROVISIONED"
		u.StatusChanged = strPtr(now)
		u.LastUpdated = now
		if err := t.repo.Put(r.Context(), kindUser, u.ID, u); err != nil {
			writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
			return
		}
		t.clearSessionsLocked(r.Context(), u.ID)
		t.recordLogLocked(r.Context(), r, cred, "user.lifecycle.deactivate", "Deactivate Okta user", "INFO", "SUCCESS", "", target)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// Permanent deletion of a DEPROVISIONED user.
	_, _ = t.repo.Delete(r.Context(), kindUser, u.ID)
	t.clearSessionsLocked(r.Context(), u.ID)
	t.clearFactorsLocked(r.Context(), u.ID)
	t.removeUserFromAllGroupsLocked(r.Context(), u.ID)
	t.removeUserFromAllAppsLocked(r.Context(), u.ID)

	t.recordLogLocked(r.Context(), r, cred, "user.lifecycle.delete", "Delete Okta user", "INFO", "SUCCESS", "", target)
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleUserLifecycle(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, userRef, action string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	u, ok, err := t.resolveUserForRequestLocked(r.Context(), cred, userRef)
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	if !ok {
		writeNotFoundError(w, "User", userRef)
		return
	}

	now := store.NowUTC()
	target := []LogTarget{{
		ID:          u.ID,
		Type:        "User",
		AlternateID: userLogin(u),
		DisplayName: userDisplayName(u),
	}}

	switch action {
	case "activate":
		if u.Status == "ACTIVE" {
			writeOktaError(w, http.StatusBadRequest, "E0000038", "Activation failed because the user is already active.", nil)
			return
		}
		if u.Status == "SUSPENDED" {
			writeOktaError(w, http.StatusBadRequest, "E0000038", "Cannot activate a suspended user; use unsuspend instead.", nil)
			return
		}
		u.Status = "ACTIVE"
		u.Activated = strPtr(now)
		u.StatusChanged = strPtr(now)
		u.LastUpdated = now
		if err := t.repo.Put(r.Context(), kindUser, u.ID, u); err != nil {
			writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
			return
		}
		sess := UserSession{ID: saasutil.RandomID("idx", 8), UserID: u.ID, CreatedAt: now}
		_ = t.repo.Put(r.Context(), kindSession, sessionKey(u.ID, sess.ID), sess)
		t.recordLogLocked(r.Context(), r, cred, "user.lifecycle.activate", "Activate Okta user", "INFO", "SUCCESS", "", target)

		if strings.EqualFold(r.URL.Query().Get("sendEmail"), "false") {
			tok := saasutil.RandomID("act_", 12)
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{
				"activationUrl":   fmt.Sprintf("%s/welcome/%s", t.baseURL(), tok),
				"activationToken": tok,
			})
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{})

	case "suspend":
		if u.Status != "ACTIVE" {
			writeOktaError(w, http.StatusBadRequest, "E0000112", "Cannot suspend a user that is not active.", nil)
			return
		}
		u.Status = "SUSPENDED"
		u.StatusChanged = strPtr(now)
		u.LastUpdated = now
		if err := t.repo.Put(r.Context(), kindUser, u.ID, u); err != nil {
			writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
			return
		}
		t.clearSessionsLocked(r.Context(), u.ID)
		t.recordLogLocked(r.Context(), r, cred, "user.lifecycle.suspend", "Suspend Okta user", "INFO", "SUCCESS", "", target)
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{})

	case "unsuspend":
		if u.Status != "SUSPENDED" {
			writeOktaError(w, http.StatusBadRequest, "E0000112", "Cannot unsuspend a user that is not suspended.", nil)
			return
		}
		u.Status = "ACTIVE"
		u.StatusChanged = strPtr(now)
		u.LastUpdated = now
		if err := t.repo.Put(r.Context(), kindUser, u.ID, u); err != nil {
			writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
			return
		}
		t.recordLogLocked(r.Context(), r, cred, "user.lifecycle.unsuspend", "Unsuspend Okta user", "INFO", "SUCCESS", "", target)
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{})

	case "deactivate":
		if u.Status == "DEPROVISIONED" {
			writeOktaError(w, http.StatusBadRequest, "E0000038", "User is already deactivated.", nil)
			return
		}
		u.Status = "DEPROVISIONED"
		u.StatusChanged = strPtr(now)
		u.LastUpdated = now
		if err := t.repo.Put(r.Context(), kindUser, u.ID, u); err != nil {
			writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
			return
		}
		t.clearSessionsLocked(r.Context(), u.ID)
		t.recordLogLocked(r.Context(), r, cred, "user.lifecycle.deactivate", "Deactivate Okta user", "INFO", "SUCCESS", "", target)
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{})

	case "reset_factors":
		t.clearFactorsLocked(r.Context(), u.ID)
		t.recordLogLocked(r.Context(), r, cred, "user.mfa.factor.reset_all", "Reset all MFA factors for user", "INFO", "SUCCESS", "", target)
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{})

	default:
		writeNotFoundError(w, "LifecycleAction", action)
	}
}

func (t *Twin) handleClearUserSessions(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, userRef string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	u, ok, err := t.resolveUserForRequestLocked(r.Context(), cred, userRef)
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	if !ok {
		writeNotFoundError(w, "User", userRef)
		return
	}

	t.clearSessionsLocked(r.Context(), u.ID)

	// If oauthTokens=true, revoke OAuth tokens owned by this user as well.
	if strings.EqualFold(r.URL.Query().Get("oauthTokens"), "true") {
		if creds, err := t.auth.ListEffective(r.Context()); err == nil {
			login := userLogin(u)
			email := profileStr(u.Profile, "email")
			for _, c := range creds {
				if c.Kind != saasutil.AuthKindOAuthAccess && c.Kind != saasutil.AuthKindOAuthRefresh {
					continue
				}
				if strings.EqualFold(c.Owner, u.ID) ||
					(login != "" && strings.EqualFold(c.Owner, login)) ||
					(email != "" && strings.EqualFold(c.Email, email)) {
					_, _ = t.auth.RevokeByToken(r.Context(), c.Token)
				}
			}
		}
	}

	t.recordLogLocked(r.Context(), r, cred, "user.session.clear", "Clear user sessions", "INFO", "SUCCESS", "", []LogTarget{{
		ID:          u.ID,
		Type:        "User",
		AlternateID: userLogin(u),
		DisplayName: userDisplayName(u),
	}})

	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) clearSessionsLocked(ctx context.Context, userID string) int {
	recs, err := t.repo.List(ctx, kindSession)
	if err != nil {
		return 0
	}
	cleared := 0
	prefix := userID + "/"
	for _, rec := range recs {
		if strings.HasPrefix(rec.Key, prefix) {
			if deleted, _ := t.repo.Delete(ctx, kindSession, rec.Key); deleted {
				cleared++
			}
		}
	}
	return cleared
}

func (t *Twin) clearFactorsLocked(ctx context.Context, userID string) int {
	recs, err := t.repo.List(ctx, kindFactor)
	if err != nil {
		return 0
	}
	removed := 0
	prefix := userID + "/"
	for _, rec := range recs {
		if strings.HasPrefix(rec.Key, prefix) {
			if deleted, _ := t.repo.Delete(ctx, kindFactor, rec.Key); deleted {
				removed++
			}
		}
	}
	return removed
}

func (t *Twin) handleListUserFactors(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, userRef string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	u, ok, err := t.resolveUserForRequestLocked(r.Context(), cred, userRef)
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	if !ok {
		writeNotFoundError(w, "User", userRef)
		return
	}

	recs, err := t.repo.List(r.Context(), kindFactor)
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	prefix := u.ID + "/"
	out := make([]Factor, 0)
	for _, rec := range recs {
		if !strings.HasPrefix(rec.Key, prefix) {
			continue
		}
		var sf storedFactor
		if err := json.Unmarshal(rec.Payload, &sf); err == nil {
			t.enrichFactorLinks(u.ID, &sf.Factor)
			out = append(out, sf.Factor)
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, out)
}

func (t *Twin) handleEnrollFactor(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, userRef string) {
	var body struct {
		FactorType string         `json:"factorType"`
		Provider   string         `json:"provider"`
		VendorName string         `json:"vendorName"`
		Profile    map[string]any `json:"profile"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeValidationError(w, "body", "Malformed JSON request body")
		return
	}
	if strings.TrimSpace(body.FactorType) == "" {
		writeValidationError(w, "factorType", "factorType is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	u, ok, err := t.resolveUserForRequestLocked(r.Context(), cred, userRef)
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	if !ok {
		writeNotFoundError(w, "User", userRef)
		return
	}

	now := store.NowUTC()
	status := "ACTIVE"
	if strings.EqualFold(r.URL.Query().Get("activate"), "false") {
		status = "PENDING_ACTIVATION"
	}
	provider := firstNonEmpty(strings.ToUpper(body.Provider), "OKTA")
	f := Factor{
		ID:          newFactorID(body.FactorType),
		FactorType:  strings.TrimSpace(body.FactorType),
		Provider:    provider,
		VendorName:  firstNonEmpty(body.VendorName, provider),
		Status:      status,
		Created:     now,
		LastUpdated: now,
		Profile:     body.Profile,
	}

	if err := t.repo.Put(r.Context(), kindFactor, factorKey(u.ID, f.ID), storedFactor{UserID: u.ID, Factor: f}); err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	t.recordLogLocked(r.Context(), r, cred, "user.mfa.factor.activate", "Activate MFA factor for user", "INFO", "SUCCESS", "", []LogTarget{
		{ID: u.ID, Type: "User", AlternateID: userLogin(u), DisplayName: userDisplayName(u)},
		{ID: f.ID, Type: "Factor", DisplayName: f.FactorType},
	})

	t.enrichFactorLinks(u.ID, &f)
	saasutil.WriteJSON(w, http.StatusOK, f)
}

func (t *Twin) handleGetUserFactor(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, userRef, factorID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	u, ok, err := t.resolveUserForRequestLocked(r.Context(), cred, userRef)
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	if !ok {
		writeNotFoundError(w, "User", userRef)
		return
	}

	var sf storedFactor
	if err := t.repo.Get(r.Context(), kindFactor, factorKey(u.ID, factorID), &sf); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "Factor", factorID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	t.enrichFactorLinks(u.ID, &sf.Factor)
	saasutil.WriteJSON(w, http.StatusOK, sf.Factor)
}

func (t *Twin) handleDeleteUserFactor(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, userRef, factorID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	u, ok, err := t.resolveUserForRequestLocked(r.Context(), cred, userRef)
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	if !ok {
		writeNotFoundError(w, "User", userRef)
		return
	}

	var sf storedFactor
	if err := t.repo.Get(r.Context(), kindFactor, factorKey(u.ID, factorID), &sf); err != nil {
		if isNotFound(err) {
			writeNotFoundError(w, "Factor", factorID)
			return
		}
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}

	_, _ = t.repo.Delete(r.Context(), kindFactor, factorKey(u.ID, factorID))
	t.recordLogLocked(r.Context(), r, cred, "user.mfa.factor.deactivate", "Reset MFA factor for user", "INFO", "SUCCESS", "", []LogTarget{
		{ID: u.ID, Type: "User", AlternateID: userLogin(u), DisplayName: userDisplayName(u)},
		{ID: sf.Factor.ID, Type: "Factor", DisplayName: sf.Factor.FactorType},
	})
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleListUserGroups(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, userRef string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	u, ok, err := t.resolveUserForRequestLocked(r.Context(), cred, userRef)
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	if !ok {
		writeNotFoundError(w, "User", userRef)
		return
	}

	recs, err := t.repo.List(r.Context(), kindGroupMember)
	if err != nil {
		writeOktaError(w, http.StatusInternalServerError, "E0000009", "Internal Server Error", nil)
		return
	}
	out := make([]Group, 0)
	for _, rec := range recs {
		var gm groupMembership
		if err := json.Unmarshal(rec.Payload, &gm); err != nil || gm.UserID != u.ID {
			continue
		}
		var g Group
		if err := t.repo.Get(r.Context(), kindGroup, gm.GroupID, &g); err == nil {
			t.enrichGroupLinks(&g)
			out = append(out, g)
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, out)
}

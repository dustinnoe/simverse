package google_workspace

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

const (
	kindChatSpace    = "chat_space"
	kindChatMessage  = "chat_message"
	kindForm         = "forms_form"
	kindFormResponse = "forms_response"
	kindAdminUser    = "admin_user"
	kindAdminGroup   = "admin_group"
	kindAdminMember  = "admin_member"
)

// ==================== Google Chat ====================

// ChatSpace represents a Google Chat v1 space resource.
type ChatSpace struct {
	Name                string `json:"name"`
	Type                string `json:"type"`
	SpaceType           string `json:"spaceType"`
	DisplayName         string `json:"displayName,omitempty"`
	SingleUserBotDm     bool   `json:"singleUserBotDm,omitempty"`
	Threaded            bool   `json:"threaded,omitempty"`
	SpaceThreadingState string `json:"spaceThreadingState,omitempty"`
	CreateTime          string `json:"createTime,omitempty"`
}

// ChatUser represents a Google Chat message sender.
type ChatUser struct {
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	Type        string `json:"type"`
}

// ChatThread represents a Google Chat message thread reference.
type ChatThread struct {
	Name string `json:"name"`
}

// ChatSpaceRef represents a reference to the parent space.
type ChatSpaceRef struct {
	Name string `json:"name"`
}

// ChatMessage represents a message posted to a Google Chat space.
type ChatMessage struct {
	Name          string        `json:"name"`
	Sender        *ChatUser     `json:"sender,omitempty"`
	CreateTime    string        `json:"createTime"`
	Text          string        `json:"text"`
	FormattedText string        `json:"formattedText,omitempty"`
	Thread        *ChatThread   `json:"thread,omitempty"`
	Space         *ChatSpaceRef `json:"space,omitempty"`
	CardsV2       []any         `json:"cardsV2,omitempty"`
}

func (t *Twin) handleChat(w http.ResponseWriter, r *http.Request, path string) {
	allowAPIKey := r.Method == http.MethodGet || r.Method == http.MethodHead
	cred, ok := t.authenticate(w, r, allowAPIKey)
	if !ok {
		return
	}

	const prefix = "/v1/spaces"
	if !strings.HasPrefix(path, prefix) {
		writeGoogleError(w, http.StatusNotFound, "Chat endpoint not found.", "NOT_FOUND")
		return
	}
	sub := strings.TrimSuffix(strings.TrimPrefix(path, prefix), "/")
	if sub == "" {
		switch r.Method {
		case http.MethodGet:
			t.chatListSpaces(w, r)
		case http.MethodPost:
			t.chatCreateSpace(w, r)
		default:
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
		}
		return
	}

	rest := strings.TrimPrefix(sub, "/")
	parts := strings.Split(rest, "/")
	spaceID := unescapeSegment(parts[0])

	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.chatGetSpace(w, r, spaceID)
		case http.MethodDelete:
			t.chatDeleteSpace(w, r, spaceID)
		default:
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
		}
		return
	}

	if parts[1] == "messages" {
		if len(parts) == 2 {
			switch r.Method {
			case http.MethodGet:
				t.chatListMessages(w, r, spaceID)
			case http.MethodPost:
				t.chatCreateMessage(w, r, spaceID, cred)
			default:
				writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			}
			return
		}
		if len(parts) == 3 {
			msgID := unescapeSegment(parts[2])
			switch r.Method {
			case http.MethodGet:
				t.chatGetMessage(w, r, spaceID, msgID)
			case http.MethodDelete:
				t.chatDeleteMessage(w, r, spaceID, msgID)
			default:
				writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			}
			return
		}
	}

	writeGoogleError(w, http.StatusNotFound, "Chat endpoint not found.", "NOT_FOUND")
}

func (t *Twin) chatListSpaces(w http.ResponseWriter, r *http.Request) {
	recs, err := t.repo.List(r.Context(), kindChatSpace)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	spaces := make([]ChatSpace, 0, len(recs))
	for _, rec := range recs {
		var sp ChatSpace
		if err := json.Unmarshal(rec.Payload, &sp); err == nil {
			spaces = append(spaces, sp)
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"spaces": spaces})
}

func (t *Twin) chatCreateSpace(w http.ResponseWriter, r *http.Request) {
	var req ChatSpace
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}
	spaceID := strings.TrimPrefix(strings.TrimSpace(req.Name), "spaces/")
	if spaceID == "" {
		spaceID = saasutil.RandomID("AAAA", 6)
	}
	if req.SpaceType == "" {
		req.SpaceType = "SPACE"
	}
	if req.Type == "" {
		req.Type = "ROOM"
	}
	if req.SpaceThreadingState == "" {
		req.SpaceThreadingState = "THREADED_MESSAGES"
	}
	req.Name = "spaces/" + spaceID
	req.CreateTime = store.NowUTC()

	t.mu.Lock()
	err := t.repo.Put(r.Context(), kindChatSpace, spaceID, req)
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, req)
}

func (t *Twin) chatGetSpace(w http.ResponseWriter, r *http.Request, spaceID string) {
	var sp ChatSpace
	if err := t.repo.Get(r.Context(), kindChatSpace, spaceID, &sp); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Space not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, sp)
}

func (t *Twin) chatDeleteSpace(w http.ResponseWriter, r *http.Request, spaceID string) {
	t.mu.Lock()
	deleted, err := t.repo.Delete(r.Context(), kindChatSpace, spaceID)
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !deleted {
		writeGoogleError(w, http.StatusNotFound, "Space not found.", "NOT_FOUND")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) chatListMessages(w http.ResponseWriter, r *http.Request, spaceID string) {
	var sp ChatSpace
	if err := t.repo.Get(r.Context(), kindChatSpace, spaceID, &sp); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Space not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	recs, err := t.repo.List(r.Context(), kindChatMessage)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	prefix := spaceID + "/"
	msgs := make([]ChatMessage, 0)
	for _, rec := range recs {
		if !strings.HasPrefix(rec.Key, prefix) {
			continue
		}
		var m ChatMessage
		if err := json.Unmarshal(rec.Payload, &m); err == nil {
			msgs = append(msgs, m)
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"messages": msgs})
}

func (t *Twin) chatCreateMessage(w http.ResponseWriter, r *http.Request, spaceID string, cred saasutil.Credential) {
	var sp ChatSpace
	if err := t.repo.Get(r.Context(), kindChatSpace, spaceID, &sp); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Space not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	var req ChatMessage
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}
	msgID := saasutil.RandomID("cmsg_", 8)
	req.Name = fmt.Sprintf("spaces/%s/messages/%s", spaceID, msgID)
	req.CreateTime = store.NowUTC()
	req.FormattedText = req.Text
	req.Space = &ChatSpaceRef{Name: "spaces/" + spaceID}
	if req.Thread == nil || req.Thread.Name == "" {
		req.Thread = &ChatThread{Name: fmt.Sprintf("spaces/%s/threads/%s", spaceID, saasutil.RandomID("cthr_", 6))}
	}
	if req.Sender == nil {
		owner := cred.Email
		if owner == "" {
			owner = "admin@simverse.local"
		}
		req.Sender = &ChatUser{
			Name:        "users/" + owner,
			DisplayName: owner,
			Type:        "HUMAN",
		}
	}

	t.mu.Lock()
	err := t.repo.Put(r.Context(), kindChatMessage, spaceID+"/"+msgID, req)
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, req)
}

func (t *Twin) chatGetMessage(w http.ResponseWriter, r *http.Request, spaceID, msgID string) {
	var m ChatMessage
	if err := t.repo.Get(r.Context(), kindChatMessage, spaceID+"/"+msgID, &m); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Message not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, m)
}

func (t *Twin) chatDeleteMessage(w http.ResponseWriter, r *http.Request, spaceID, msgID string) {
	t.mu.Lock()
	deleted, err := t.repo.Delete(r.Context(), kindChatMessage, spaceID+"/"+msgID)
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !deleted {
		writeGoogleError(w, http.StatusNotFound, "Message not found.", "NOT_FOUND")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ==================== Google Forms ====================

// FormInfo holds title and description metadata for a Google Form.
type FormInfo struct {
	Title         string `json:"title"`
	DocumentTitle string `json:"documentTitle,omitempty"`
	Description   string `json:"description,omitempty"`
}

// FormItem represents a question or section item inside a Google Form.
type FormItem struct {
	ItemID       string         `json:"itemId"`
	Title        string         `json:"title"`
	Description  string         `json:"description,omitempty"`
	QuestionItem map[string]any `json:"questionItem,omitempty"`
}

// Form represents a Google Forms v1 form resource.
type Form struct {
	FormID       string     `json:"formId"`
	Info         FormInfo   `json:"info"`
	Items        []FormItem `json:"items,omitempty"`
	RevisionID   string     `json:"revisionId"`
	ResponderURI string     `json:"responderUri"`
}

// FormResponse represents a single submitted response to a Google Form.
type FormResponse struct {
	FormID            string         `json:"formId"`
	ResponseID        string         `json:"responseId"`
	CreateTime        string         `json:"createTime"`
	LastSubmittedTime string         `json:"lastSubmittedTime"`
	RespondentEmail   string         `json:"respondentEmail,omitempty"`
	Answers           map[string]any `json:"answers,omitempty"`
}

func (t *Twin) handleForms(w http.ResponseWriter, r *http.Request, path string) {
	allowAPIKey := r.Method == http.MethodGet || r.Method == http.MethodHead
	if _, ok := t.authenticate(w, r, allowAPIKey); !ok {
		return
	}

	const prefix = "/v1/forms"
	if !strings.HasPrefix(path, prefix) {
		writeGoogleError(w, http.StatusNotFound, "Forms endpoint not found.", "NOT_FOUND")
		return
	}
	sub := strings.TrimSuffix(strings.TrimPrefix(path, prefix), "/")
	if sub == "" {
		if r.Method != http.MethodPost {
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			return
		}
		t.formsCreate(w, r)
		return
	}

	rest := strings.TrimPrefix(sub, "/")
	parts := strings.Split(rest, "/")
	formID := unescapeSegment(parts[0])
	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			return
		}
		t.formsGet(w, r, formID)
		return
	}

	if parts[1] == "responses" {
		if len(parts) == 2 {
			switch r.Method {
			case http.MethodGet:
				t.formsListResponses(w, r, formID)
			case http.MethodPost:
				t.formsCreateResponse(w, r, formID)
			default:
				writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			}
			return
		}
		if len(parts) == 3 && r.Method == http.MethodGet {
			respID := unescapeSegment(parts[2])
			t.formsGetResponse(w, r, formID, respID)
			return
		}
	}

	writeGoogleError(w, http.StatusNotFound, "Forms endpoint not found.", "NOT_FOUND")
}

func (t *Twin) createFormLocked(ctx context.Context, form Form) (Form, error) {
	if form.FormID == "" {
		form.FormID = saasutil.RandomID("frm_", 8)
	}
	if strings.TrimSpace(form.Info.Title) == "" {
		form.Info.Title = "Untitled form"
	}
	if form.Info.DocumentTitle == "" {
		form.Info.DocumentTitle = form.Info.Title
	}
	for i := range form.Items {
		if form.Items[i].ItemID == "" {
			form.Items[i].ItemID = saasutil.RandomID("itm_", 6)
		}
	}
	if form.RevisionID == "" {
		form.RevisionID = "00000001"
	}
	form.ResponderURI = fmt.Sprintf("https://forms.googleapis.%s/forms/d/%s/viewform", t.tld, form.FormID)
	if err := t.repo.Put(ctx, kindForm, form.FormID, form); err != nil {
		return form, err
	}
	t.registerDriveFileLocked(ctx, form.FormID, form.Info.DocumentTitle, mimeForm, nil, nil)
	return form, nil
}

func (t *Twin) formsCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		FormID string     `json:"formId"`
		Title  string     `json:"title"`
		Info   FormInfo   `json:"info"`
		Items  []FormItem `json:"items"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}
	if req.Info.Title == "" && req.Title != "" {
		req.Info.Title = req.Title
	}

	t.mu.Lock()
	form, err := t.createFormLocked(r.Context(), Form{
		FormID: req.FormID,
		Info:   req.Info,
		Items:  req.Items,
	})
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, form)
}

func (t *Twin) formsGet(w http.ResponseWriter, r *http.Request, formID string) {
	var form Form
	if err := t.repo.Get(r.Context(), kindForm, formID, &form); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Form not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, form)
}

func (t *Twin) formsListResponses(w http.ResponseWriter, r *http.Request, formID string) {
	var form Form
	if err := t.repo.Get(r.Context(), kindForm, formID, &form); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Form not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	recs, err := t.repo.List(r.Context(), kindFormResponse)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	prefix := formID + "/"
	out := make([]FormResponse, 0)
	for _, rec := range recs {
		if !strings.HasPrefix(rec.Key, prefix) {
			continue
		}
		var fr FormResponse
		if err := json.Unmarshal(rec.Payload, &fr); err == nil {
			out = append(out, fr)
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"responses": out})
}

func (t *Twin) formsCreateResponse(w http.ResponseWriter, r *http.Request, formID string) {
	var form Form
	if err := t.repo.Get(r.Context(), kindForm, formID, &form); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Form not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	var req FormResponse
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}
	if req.ResponseID == "" {
		req.ResponseID = saasutil.RandomID("fresp_", 8)
	}
	now := store.NowUTC()
	req.FormID = formID
	req.CreateTime = now
	req.LastSubmittedTime = now
	if req.Answers == nil {
		req.Answers = map[string]any{}
	}

	t.mu.Lock()
	err := t.repo.Put(r.Context(), kindFormResponse, formID+"/"+req.ResponseID, req)
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, req)
}

func (t *Twin) formsGetResponse(w http.ResponseWriter, r *http.Request, formID, respID string) {
	var fr FormResponse
	if err := t.repo.Get(r.Context(), kindFormResponse, formID+"/"+respID, &fr); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Form response not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, fr)
}

// ==================== Admin Directory ====================

// AdminUserName represents a Workspace user's name fields.
type AdminUserName struct {
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
	FullName   string `json:"fullName,omitempty"`
}

// AdminUser represents a Google Workspace Admin SDK Directory user.
type AdminUser struct {
	Kind             string        `json:"kind"`
	ID               string        `json:"id"`
	PrimaryEmail     string        `json:"primaryEmail"`
	Name             AdminUserName `json:"name"`
	IsAdmin          bool          `json:"isAdmin"`
	IsDelegatedAdmin bool          `json:"isDelegatedAdmin,omitempty"`
	Suspended        bool          `json:"suspended"`
	SuspensionReason string        `json:"suspensionReason,omitempty"`
	OrgUnitPath      string        `json:"orgUnitPath"`
	CreationTime     string        `json:"creationTime,omitempty"`
	Aliases          []string      `json:"aliases,omitempty"`
}

// AdminGroup represents a Google Workspace Admin SDK Directory group.
type AdminGroup struct {
	Kind               string `json:"kind"`
	ID                 string `json:"id"`
	Email              string `json:"email"`
	Name               string `json:"name"`
	Description        string `json:"description,omitempty"`
	DirectMembersCount string `json:"directMembersCount"`
	AdminCreated       bool   `json:"adminCreated"`
}

// AdminMember represents a member of a Google Workspace group.
type AdminMember struct {
	Kind   string `json:"kind"`
	ID     string `json:"id"`
	Email  string `json:"email"`
	Role   string `json:"role"`
	Type   string `json:"type"`
	Status string `json:"status"`
}

func (t *Twin) handleAdmin(w http.ResponseWriter, r *http.Request, path string) {
	allowAPIKey := r.Method == http.MethodGet || r.Method == http.MethodHead
	if _, ok := t.authenticate(w, r, allowAPIKey); !ok {
		return
	}

	const prefix = "/admin/directory/v1"
	if !strings.HasPrefix(path, prefix) {
		writeGoogleError(w, http.StatusNotFound, "Admin Directory endpoint not found.", "NOT_FOUND")
		return
	}
	sub := strings.TrimSuffix(strings.TrimPrefix(path, prefix), "/")

	switch {
	case sub == "/users":
		switch r.Method {
		case http.MethodGet:
			t.adminListUsers(w, r)
		case http.MethodPost:
			t.adminCreateUser(w, r)
		default:
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
		}
	case strings.HasPrefix(sub, "/users/"):
		userKey := unescapeSegment(strings.TrimPrefix(sub, "/users/"))
		if strings.Contains(userKey, "/") {
			writeGoogleError(w, http.StatusNotFound, "Admin user endpoint not found.", "NOT_FOUND")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.adminGetUser(w, r, userKey)
		case http.MethodPut, http.MethodPatch:
			t.adminUpdateUser(w, r, userKey)
		case http.MethodDelete:
			t.adminDeleteUser(w, r, userKey)
		default:
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
		}

	case sub == "/groups":
		switch r.Method {
		case http.MethodGet:
			t.adminListGroups(w, r)
		case http.MethodPost:
			t.adminCreateGroup(w, r)
		default:
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
		}
	case strings.HasPrefix(sub, "/groups/"):
		rest := strings.TrimPrefix(sub, "/groups/")
		parts := strings.Split(rest, "/")
		groupKey := unescapeSegment(parts[0])
		if len(parts) == 1 {
			switch r.Method {
			case http.MethodGet:
				t.adminGetGroup(w, r, groupKey)
			case http.MethodDelete:
				t.adminDeleteGroup(w, r, groupKey)
			default:
				writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			}
			return
		}
		if parts[1] == "members" {
			if len(parts) == 2 {
				switch r.Method {
				case http.MethodGet:
					t.adminListMembers(w, r, groupKey)
				case http.MethodPost:
					t.adminAddMember(w, r, groupKey)
				default:
					writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
				}
				return
			}
			if len(parts) == 3 {
				memberKey := unescapeSegment(parts[2])
				switch r.Method {
				case http.MethodGet:
					t.adminGetMember(w, r, groupKey, memberKey)
				case http.MethodDelete:
					t.adminDeleteMember(w, r, groupKey, memberKey)
				default:
					writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
				}
				return
			}
		}
		writeGoogleError(w, http.StatusNotFound, "Admin group endpoint not found.", "NOT_FOUND")
	default:
		writeGoogleError(w, http.StatusNotFound, "Admin Directory endpoint not found.", "NOT_FOUND")
	}
}

func (t *Twin) loadAdminUsers(ctx context.Context) ([]AdminUser, error) {
	recs, err := t.repo.List(ctx, kindAdminUser)
	if err != nil {
		return nil, err
	}
	out := make([]AdminUser, 0, len(recs))
	for _, rec := range recs {
		var u AdminUser
		if err := json.Unmarshal(rec.Payload, &u); err == nil {
			out = append(out, u)
		}
	}
	return out, nil
}

func (t *Twin) findAdminUser(ctx context.Context, key string) (AdminUser, bool, error) {
	users, err := t.loadAdminUsers(ctx)
	if err != nil {
		return AdminUser{}, false, err
	}
	for _, u := range users {
		if u.ID == key || strings.EqualFold(u.PrimaryEmail, key) {
			return u, true, nil
		}
		for _, alias := range u.Aliases {
			if strings.EqualFold(alias, key) {
				return u, true, nil
			}
		}
	}
	return AdminUser{}, false, nil
}

func (t *Twin) adminListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := t.loadAdminUsers(r.Context())
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("query")))

	out := make([]AdminUser, 0, len(users))
	for _, u := range users {
		if domain != "" && !strings.HasSuffix(strings.ToLower(u.PrimaryEmail), "@"+domain) {
			continue
		}
		if query != "" {
			if query == "issuspended=true" {
				if !u.Suspended {
					continue
				}
			} else if query == "issuspended=false" {
				if u.Suspended {
					continue
				}
			} else if strings.HasPrefix(query, "email:") {
				want := strings.TrimPrefix(query, "email:")
				if !strings.Contains(strings.ToLower(u.PrimaryEmail), want) {
					continue
				}
			} else {
				if !strings.Contains(strings.ToLower(u.PrimaryEmail), query) &&
					!strings.Contains(strings.ToLower(u.Name.FullName), query) {
					continue
				}
			}
		}
		out = append(out, u)
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"kind":  "admin#directory#users",
		"users": out,
	})
}

func (t *Twin) adminCreateUser(w http.ResponseWriter, r *http.Request) {
	var u AdminUser
	if err := saasutil.DecodeJSON(r, &u); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}
	u.PrimaryEmail = strings.TrimSpace(u.PrimaryEmail)
	if u.PrimaryEmail == "" {
		writeGoogleError(w, http.StatusBadRequest, "primaryEmail is required.", "INVALID_ARGUMENT")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if _, exists, _ := t.findAdminUser(r.Context(), u.PrimaryEmail); exists {
		writeGoogleError(w, http.StatusConflict, "Entity already exists.", "ALREADY_EXISTS")
		return
	}
	if u.ID == "" {
		u.ID = saasutil.RandomID("usr_", 8)
	}
	u.Kind = "admin#directory#user"
	if u.OrgUnitPath == "" {
		u.OrgUnitPath = "/"
	}
	if u.Name.FullName == "" {
		u.Name.FullName = strings.TrimSpace(u.Name.GivenName + " " + u.Name.FamilyName)
	}
	u.CreationTime = store.NowUTC()

	if err := t.repo.Put(r.Context(), kindAdminUser, u.ID, u); err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, u)
}

func (t *Twin) adminGetUser(w http.ResponseWriter, r *http.Request, userKey string) {
	u, ok, err := t.findAdminUser(r.Context(), userKey)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !ok {
		writeGoogleError(w, http.StatusNotFound, "Resource Not Found: userKey", "NOT_FOUND")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, u)
}

func (t *Twin) adminUpdateUser(w http.ResponseWriter, r *http.Request, userKey string) {
	var patch map[string]json.RawMessage
	if err := saasutil.DecodeJSON(r, &patch); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	u, ok, err := t.findAdminUser(r.Context(), userKey)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !ok {
		writeGoogleError(w, http.StatusNotFound, "Resource Not Found: userKey", "NOT_FOUND")
		return
	}

	if v, exists := patch["primaryEmail"]; exists {
		_ = json.Unmarshal(v, &u.PrimaryEmail)
	}
	if v, exists := patch["name"]; exists {
		var namePatch AdminUserName
		if err := json.Unmarshal(v, &namePatch); err == nil {
			if namePatch.GivenName != "" {
				u.Name.GivenName = namePatch.GivenName
			}
			if namePatch.FamilyName != "" {
				u.Name.FamilyName = namePatch.FamilyName
			}
			if namePatch.FullName != "" {
				u.Name.FullName = namePatch.FullName
			} else {
				u.Name.FullName = strings.TrimSpace(u.Name.GivenName + " " + u.Name.FamilyName)
			}
		}
	}
	if v, exists := patch["isAdmin"]; exists {
		_ = json.Unmarshal(v, &u.IsAdmin)
	}
	if v, exists := patch["isDelegatedAdmin"]; exists {
		_ = json.Unmarshal(v, &u.IsDelegatedAdmin)
	}
	if v, exists := patch["orgUnitPath"]; exists {
		_ = json.Unmarshal(v, &u.OrgUnitPath)
	}
	if v, exists := patch["aliases"]; exists {
		_ = json.Unmarshal(v, &u.Aliases)
	}
	if v, exists := patch["suspended"]; exists {
		_ = json.Unmarshal(v, &u.Suspended)
		if !u.Suspended {
			u.SuspensionReason = ""
		} else if u.SuspensionReason == "" {
			u.SuspensionReason = "ADMIN"
		}
	}
	if v, exists := patch["suspensionReason"]; exists {
		_ = json.Unmarshal(v, &u.SuspensionReason)
	}

	if err := t.repo.Put(r.Context(), kindAdminUser, u.ID, u); err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, u)
}

func (t *Twin) adminDeleteUser(w http.ResponseWriter, r *http.Request, userKey string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	u, ok, err := t.findAdminUser(r.Context(), userKey)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !ok {
		writeGoogleError(w, http.StatusNotFound, "Resource Not Found: userKey", "NOT_FOUND")
		return
	}
	if _, err := t.repo.Delete(r.Context(), kindAdminUser, u.ID); err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) loadAdminGroups(ctx context.Context) ([]AdminGroup, error) {
	recs, err := t.repo.List(ctx, kindAdminGroup)
	if err != nil {
		return nil, err
	}
	out := make([]AdminGroup, 0, len(recs))
	for _, rec := range recs {
		var g AdminGroup
		if err := json.Unmarshal(rec.Payload, &g); err == nil {
			out = append(out, g)
		}
	}
	return out, nil
}

func (t *Twin) findAdminGroup(ctx context.Context, key string) (AdminGroup, bool, error) {
	groups, err := t.loadAdminGroups(ctx)
	if err != nil {
		return AdminGroup{}, false, err
	}
	for _, g := range groups {
		if g.ID == key || strings.EqualFold(g.Email, key) {
			return g, true, nil
		}
	}
	return AdminGroup{}, false, nil
}

func (t *Twin) loadGroupMembers(ctx context.Context, groupID string) ([]AdminMember, error) {
	recs, err := t.repo.List(ctx, kindAdminMember)
	if err != nil {
		return nil, err
	}
	prefix := groupID + "/"
	out := make([]AdminMember, 0)
	for _, rec := range recs {
		if !strings.HasPrefix(rec.Key, prefix) {
			continue
		}
		var m AdminMember
		if err := json.Unmarshal(rec.Payload, &m); err == nil {
			out = append(out, m)
		}
	}
	return out, nil
}

func (t *Twin) adminListGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := t.loadAdminGroups(r.Context())
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	userKey := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("userKey")))

	out := make([]AdminGroup, 0, len(groups))
	for _, g := range groups {
		if domain != "" && !strings.HasSuffix(strings.ToLower(g.Email), "@"+domain) {
			continue
		}
		members, _ := t.loadGroupMembers(r.Context(), g.ID)
		if userKey != "" {
			found := false
			for _, m := range members {
				if strings.EqualFold(m.Email, userKey) || m.ID == userKey {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		g.DirectMembersCount = strconv.Itoa(len(members))
		out = append(out, g)
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"kind":   "admin#directory#groups",
		"groups": out,
	})
}

func (t *Twin) adminCreateGroup(w http.ResponseWriter, r *http.Request) {
	var g AdminGroup
	if err := saasutil.DecodeJSON(r, &g); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}
	g.Email = strings.TrimSpace(g.Email)
	if g.Email == "" {
		writeGoogleError(w, http.StatusBadRequest, "Group email is required.", "INVALID_ARGUMENT")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if _, exists, _ := t.findAdminGroup(r.Context(), g.Email); exists {
		writeGoogleError(w, http.StatusConflict, "Entity already exists.", "ALREADY_EXISTS")
		return
	}
	if g.ID == "" {
		g.ID = saasutil.RandomID("grp_", 8)
	}
	if g.Name == "" {
		g.Name = g.Email
	}
	g.Kind = "admin#directory#group"
	g.DirectMembersCount = "0"
	g.AdminCreated = true

	if err := t.repo.Put(r.Context(), kindAdminGroup, g.ID, g); err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, g)
}

func (t *Twin) adminGetGroup(w http.ResponseWriter, r *http.Request, groupKey string) {
	g, ok, err := t.findAdminGroup(r.Context(), groupKey)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !ok {
		writeGoogleError(w, http.StatusNotFound, "Resource Not Found: groupKey", "NOT_FOUND")
		return
	}
	members, _ := t.loadGroupMembers(r.Context(), g.ID)
	g.DirectMembersCount = strconv.Itoa(len(members))
	saasutil.WriteJSON(w, http.StatusOK, g)
}

func (t *Twin) adminDeleteGroup(w http.ResponseWriter, r *http.Request, groupKey string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	g, ok, err := t.findAdminGroup(r.Context(), groupKey)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !ok {
		writeGoogleError(w, http.StatusNotFound, "Resource Not Found: groupKey", "NOT_FOUND")
		return
	}
	_, _ = t.repo.Delete(r.Context(), kindAdminGroup, g.ID)
	members, _ := t.loadGroupMembers(r.Context(), g.ID)
	for _, m := range members {
		_, _ = t.repo.Delete(r.Context(), kindAdminMember, g.ID+"/"+m.ID)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) adminListMembers(w http.ResponseWriter, r *http.Request, groupKey string) {
	g, ok, err := t.findAdminGroup(r.Context(), groupKey)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !ok {
		writeGoogleError(w, http.StatusNotFound, "Resource Not Found: groupKey", "NOT_FOUND")
		return
	}
	members, err := t.loadGroupMembers(r.Context(), g.ID)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"kind":    "admin#directory#members",
		"members": members,
	})
}

func (t *Twin) adminAddMember(w http.ResponseWriter, r *http.Request, groupKey string) {
	var m AdminMember
	if err := saasutil.DecodeJSON(r, &m); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}
	m.Email = strings.TrimSpace(m.Email)
	if m.Email == "" {
		writeGoogleError(w, http.StatusBadRequest, "Member email is required.", "INVALID_ARGUMENT")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	g, ok, err := t.findAdminGroup(r.Context(), groupKey)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !ok {
		writeGoogleError(w, http.StatusNotFound, "Resource Not Found: groupKey", "NOT_FOUND")
		return
	}
	existing, _ := t.loadGroupMembers(r.Context(), g.ID)
	for _, em := range existing {
		if strings.EqualFold(em.Email, m.Email) {
			writeGoogleError(w, http.StatusConflict, "Member already exists.", "ALREADY_EXISTS")
			return
		}
	}
	if m.ID == "" {
		m.ID = saasutil.RandomID("mem_", 8)
	}
	if m.Role == "" {
		m.Role = "MEMBER"
	}
	if m.Type == "" {
		m.Type = "USER"
	}
	if m.Status == "" {
		m.Status = "ACTIVE"
	}
	m.Kind = "admin#directory#member"

	if err := t.repo.Put(r.Context(), kindAdminMember, g.ID+"/"+m.ID, m); err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, m)
}

func (t *Twin) adminGetMember(w http.ResponseWriter, r *http.Request, groupKey, memberKey string) {
	g, ok, err := t.findAdminGroup(r.Context(), groupKey)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !ok {
		writeGoogleError(w, http.StatusNotFound, "Resource Not Found: groupKey", "NOT_FOUND")
		return
	}
	members, _ := t.loadGroupMembers(r.Context(), g.ID)
	for _, m := range members {
		if m.ID == memberKey || strings.EqualFold(m.Email, memberKey) {
			saasutil.WriteJSON(w, http.StatusOK, m)
			return
		}
	}
	writeGoogleError(w, http.StatusNotFound, "Resource Not Found: memberKey", "NOT_FOUND")
}

func (t *Twin) adminDeleteMember(w http.ResponseWriter, r *http.Request, groupKey, memberKey string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	g, ok, err := t.findAdminGroup(r.Context(), groupKey)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !ok {
		writeGoogleError(w, http.StatusNotFound, "Resource Not Found: groupKey", "NOT_FOUND")
		return
	}
	members, _ := t.loadGroupMembers(r.Context(), g.ID)
	for _, m := range members {
		if m.ID == memberKey || strings.EqualFold(m.Email, memberKey) {
			_, _ = t.repo.Delete(r.Context(), kindAdminMember, g.ID+"/"+m.ID)
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	writeGoogleError(w, http.StatusNotFound, "Resource Not Found: memberKey", "NOT_FOUND")
}

// ==================== Seeding ====================

func (t *Twin) seedChatFormsAdmin(ctx context.Context, data map[string]any) error {
	sources := []map[string]any{data}
	for _, nestedKey := range []string{"chat", "forms_api", "admin"} {
		if nested, ok := data[nestedKey].(map[string]any); ok {
			sources = append(sources, nested)
		}
	}
	for _, src := range sources {
		spaces, err := decodeSeedList[ChatSpace](src, "chat_spaces", "spaces")
		if err != nil {
			return fmt.Errorf("decode chat spaces: %w", err)
		}
		for _, sp := range spaces {
			id := strings.TrimPrefix(strings.TrimSpace(sp.Name), "spaces/")
			if id == "" {
				id = saasutil.RandomID("AAAA", 6)
			}
			sp.Name = "spaces/" + id
			if sp.SpaceType == "" {
				sp.SpaceType = "SPACE"
			}
			if sp.Type == "" {
				sp.Type = "ROOM"
			}
			if sp.CreateTime == "" {
				sp.CreateTime = store.NowUTC()
			}
			if err := t.repo.Put(ctx, kindChatSpace, id, sp); err != nil {
				return err
			}
		}

		chatMsgs, err := decodeSeedList[struct {
			Space string `json:"space"`
			Text  string `json:"text"`
		}](src, "chat_messages")
		if err != nil {
			return fmt.Errorf("decode chat messages: %w", err)
		}
		for _, cm := range chatMsgs {
			spaceID := strings.TrimPrefix(strings.TrimSpace(cm.Space), "spaces/")
			if spaceID == "" {
				continue
			}
			msgID := saasutil.RandomID("cmsg_", 8)
			msg := ChatMessage{
				Name:          fmt.Sprintf("spaces/%s/messages/%s", spaceID, msgID),
				CreateTime:    store.NowUTC(),
				Text:          cm.Text,
				FormattedText: cm.Text,
				Space:         &ChatSpaceRef{Name: "spaces/" + spaceID},
			}
			if err := t.repo.Put(ctx, kindChatMessage, spaceID+"/"+msgID, msg); err != nil {
				return err
			}
		}

		forms, err := decodeSeedList[Form](src, "forms")
		if err != nil {
			return fmt.Errorf("decode forms: %w", err)
		}
		for _, f := range forms {
			if _, err := t.createFormLocked(ctx, f); err != nil {
				return err
			}
		}

		formResps, err := decodeSeedList[FormResponse](src, "form_responses")
		if err != nil {
			return fmt.Errorf("decode form_responses: %w", err)
		}
		for _, fr := range formResps {
			if fr.FormID == "" {
				continue
			}
			if fr.ResponseID == "" {
				fr.ResponseID = saasutil.RandomID("fresp_", 8)
			}
			if fr.CreateTime == "" {
				fr.CreateTime = store.NowUTC()
				fr.LastSubmittedTime = fr.CreateTime
			}
			if err := t.repo.Put(ctx, kindFormResponse, fr.FormID+"/"+fr.ResponseID, fr); err != nil {
				return err
			}
		}

		users, err := decodeSeedList[AdminUser](src, "users", "admin_users")
		if err != nil {
			return fmt.Errorf("decode admin users: %w", err)
		}
		for _, u := range users {
			if u.PrimaryEmail == "" {
				continue
			}
			if u.ID == "" {
				u.ID = saasutil.RandomID("usr_", 8)
			}
			u.Kind = "admin#directory#user"
			if u.OrgUnitPath == "" {
				u.OrgUnitPath = "/"
			}
			if u.Name.FullName == "" {
				u.Name.FullName = strings.TrimSpace(u.Name.GivenName + " " + u.Name.FamilyName)
			}
			if u.CreationTime == "" {
				u.CreationTime = store.NowUTC()
			}
			if err := t.repo.Put(ctx, kindAdminUser, u.ID, u); err != nil {
				return err
			}
		}

		groups, err := decodeSeedList[struct {
			ID          string        `json:"id"`
			Email       string        `json:"email"`
			Name        string        `json:"name"`
			Description string        `json:"description"`
			Members     []AdminMember `json:"members"`
		}](src, "groups", "admin_groups")
		if err != nil {
			return fmt.Errorf("decode admin groups: %w", err)
		}
		for _, g := range groups {
			if g.Email == "" {
				continue
			}
			gid := g.ID
			if gid == "" {
				gid = saasutil.RandomID("grp_", 8)
			}
			grp := AdminGroup{
				Kind:               "admin#directory#group",
				ID:                 gid,
				Email:              g.Email,
				Name:               g.Name,
				Description:        g.Description,
				DirectMembersCount: strconv.Itoa(len(g.Members)),
				AdminCreated:       true,
			}
			if grp.Name == "" {
				grp.Name = grp.Email
			}
			if err := t.repo.Put(ctx, kindAdminGroup, gid, grp); err != nil {
				return err
			}
			for _, m := range g.Members {
				if m.Email == "" {
					continue
				}
				if m.ID == "" {
					m.ID = saasutil.RandomID("mem_", 8)
				}
				if m.Role == "" {
					m.Role = "MEMBER"
				}
				if m.Type == "" {
					m.Type = "USER"
				}
				if m.Status == "" {
					m.Status = "ACTIVE"
				}
				m.Kind = "admin#directory#member"
				if err := t.repo.Put(ctx, kindAdminMember, gid+"/"+m.ID, m); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

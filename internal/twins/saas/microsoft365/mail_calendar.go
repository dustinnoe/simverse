package microsoft365

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// EmailAddress represents a Graph emailAddress complex type.
type EmailAddress struct {
	Name    string `json:"name,omitempty" yaml:"name,omitempty"`
	Address string `json:"address" yaml:"address"`
}

// Recipient wraps an EmailAddress in Graph mail and calendar resources.
type Recipient struct {
	EmailAddress EmailAddress `json:"emailAddress" yaml:"emailAddress"`
}

// ItemBody represents a Graph itemBody complex type.
type ItemBody struct {
	ContentType string `json:"contentType" yaml:"contentType"`
	Content     string `json:"content" yaml:"content"`
}

// MailFolder represents an Outlook mailFolder resource.
type MailFolder struct {
	ID              string `json:"id" yaml:"id"`
	UserID          string `json:"userId,omitempty" yaml:"userId,omitempty"`
	DisplayName     string `json:"displayName" yaml:"displayName"`
	ParentFolderID  string `json:"parentFolderId,omitempty" yaml:"parentFolderId,omitempty"`
	WellKnownName   string `json:"wellKnownName,omitempty" yaml:"wellKnownName,omitempty"`
	TotalItemCount  int    `json:"totalItemCount" yaml:"totalItemCount"`
	UnreadItemCount int    `json:"unreadItemCount" yaml:"unreadItemCount"`
}

// MailMessage represents an Outlook message resource.
type MailMessage struct {
	ID                   string      `json:"id" yaml:"id"`
	UserID               string      `json:"userId,omitempty" yaml:"userId,omitempty"`
	Subject              string      `json:"subject" yaml:"subject"`
	BodyPreview          string      `json:"bodyPreview,omitempty" yaml:"bodyPreview,omitempty"`
	Body                 ItemBody    `json:"body" yaml:"body"`
	From                 *Recipient  `json:"from,omitempty" yaml:"from,omitempty"`
	Sender               *Recipient  `json:"sender,omitempty" yaml:"sender,omitempty"`
	ToRecipients         []Recipient `json:"toRecipients,omitempty" yaml:"toRecipients,omitempty"`
	CcRecipients         []Recipient `json:"ccRecipients,omitempty" yaml:"ccRecipients,omitempty"`
	BccRecipients        []Recipient `json:"bccRecipients,omitempty" yaml:"bccRecipients,omitempty"`
	ParentFolderID       string      `json:"parentFolderId,omitempty" yaml:"parentFolderId,omitempty"`
	IsRead               bool        `json:"isRead" yaml:"isRead"`
	IsDraft              bool        `json:"isDraft" yaml:"isDraft"`
	Importance           string      `json:"importance,omitempty" yaml:"importance,omitempty"`
	Categories           []string    `json:"categories,omitempty" yaml:"categories,omitempty"`
	ConversationID       string      `json:"conversationId,omitempty" yaml:"conversationId,omitempty"`
	ReceivedDateTime     string      `json:"receivedDateTime,omitempty" yaml:"receivedDateTime,omitempty"`
	SentDateTime         string      `json:"sentDateTime,omitempty" yaml:"sentDateTime,omitempty"`
	CreatedDateTime      string      `json:"createdDateTime,omitempty" yaml:"createdDateTime,omitempty"`
	LastModifiedDateTime string      `json:"lastModifiedDateTime,omitempty" yaml:"lastModifiedDateTime,omitempty"`
}

// DateTimeTimeZone represents a Graph dateTimeTimeZone complex type.
type DateTimeTimeZone struct {
	DateTime string `json:"dateTime" yaml:"dateTime"`
	TimeZone string `json:"timeZone" yaml:"timeZone"`
}

// Location represents an Outlook calendar event location.
type Location struct {
	DisplayName string `json:"displayName,omitempty" yaml:"displayName,omitempty"`
}

// ResponseStatus represents an organizer/attendee response to a calendar event.
type ResponseStatus struct {
	Response string `json:"response" yaml:"response"`
	Time     string `json:"time,omitempty" yaml:"time,omitempty"`
}

// Attendee represents a calendar event attendee.
type Attendee struct {
	Type         string          `json:"type,omitempty" yaml:"type,omitempty"`
	EmailAddress EmailAddress    `json:"emailAddress" yaml:"emailAddress"`
	Status       *ResponseStatus `json:"status,omitempty" yaml:"status,omitempty"`
}

// CalendarEvent represents an Outlook event resource.
type CalendarEvent struct {
	ID                   string           `json:"id" yaml:"id"`
	UserID               string           `json:"userId,omitempty" yaml:"userId,omitempty"`
	Subject              string           `json:"subject" yaml:"subject"`
	Body                 ItemBody         `json:"body,omitempty" yaml:"body,omitempty"`
	Start                DateTimeTimeZone `json:"start" yaml:"start"`
	End                  DateTimeTimeZone `json:"end" yaml:"end"`
	Location             Location         `json:"location,omitempty" yaml:"location,omitempty"`
	Attendees            []Attendee       `json:"attendees,omitempty" yaml:"attendees,omitempty"`
	Organizer            *Recipient       `json:"organizer,omitempty" yaml:"organizer,omitempty"`
	IsAllDay             bool             `json:"isAllDay" yaml:"isAllDay"`
	IsCancelled          bool             `json:"isCancelled" yaml:"isCancelled"`
	ShowAs               string           `json:"showAs,omitempty" yaml:"showAs,omitempty"`
	ResponseStatus       *ResponseStatus  `json:"responseStatus,omitempty" yaml:"responseStatus,omitempty"`
	CreatedDateTime      string           `json:"createdDateTime,omitempty" yaml:"createdDateTime,omitempty"`
	LastModifiedDateTime string           `json:"lastModifiedDateTime,omitempty" yaml:"lastModifiedDateTime,omitempty"`
}

// --- Mail Routing & Handlers ---

func (t *Twin) listUserMessages(ctx context.Context, userID string) ([]MailMessage, error) {
	recs, err := t.repo.List(ctx, kindMessage)
	if err != nil {
		return nil, err
	}
	out := make([]MailMessage, 0)
	for _, rec := range recs {
		var m MailMessage
		if err := json.Unmarshal(rec.Payload, &m); err == nil {
			if m.UserID == userID {
				out = append(out, m)
			}
		}
	}
	return out, nil
}

func (t *Twin) userRecipient(ctx context.Context, userID string) *Recipient {
	if u, ok := t.findUser(ctx, userID); ok {
		addr := u.Mail
		if addr == "" {
			addr = u.UserPrincipalName
		}
		return &Recipient{EmailAddress: EmailAddress{Name: u.DisplayName, Address: addr}}
	}
	return &Recipient{EmailAddress: EmailAddress{Name: DefaultUserName, Address: DefaultUserEmail}}
}

func (t *Twin) routeMessages(w http.ResponseWriter, r *http.Request, apiVersion, userID string, parts []string) {
	ctx := r.Context()
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			msgs, err := t.listUserMessages(ctx, userID)
			if err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			writeODataCollection(w, r, t.odataContext(apiVersion, fmt.Sprintf("users('%s')/messages", userID)), msgs)

		case http.MethodPost:
			t.mu.Lock()
			defer t.mu.Unlock()

			var req MailMessage
			if err := saasutil.DecodeJSON(r, &req); err != nil {
				writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Invalid JSON body.")
				return
			}
			now := store.NowUTC()
			if req.ID == "" {
				req.ID = store.NewUUIDv7()
			}
			req.UserID = userID
			if req.ParentFolderID == "" {
				req.ParentFolderID = "drafts"
				req.IsDraft = true
			}
			if req.Body.ContentType == "" {
				req.Body.ContentType = "text"
			}
			if req.BodyPreview == "" {
				req.BodyPreview = truncatePreview(req.Body.Content, 160)
			}
			if req.Importance == "" {
				req.Importance = "normal"
			}
			if req.From == nil {
				req.From = t.userRecipient(ctx, userID)
			}
			if req.Sender == nil {
				req.Sender = req.From
			}
			if req.ConversationID == "" {
				req.ConversationID = store.NewUUIDv7()
			}
			req.CreatedDateTime = now
			req.LastModifiedDateTime = now
			if req.ReceivedDateTime == "" {
				req.ReceivedDateTime = now
			}
			if err := t.repo.Put(ctx, kindMessage, req.ID, req); err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			t.notifySubscriptions(ctx, fmt.Sprintf("users/%s/messages/%s", userID, req.ID), "created", "#Microsoft.Graph.Message", req.ID)
			writeODataItem(w, r, http.StatusCreated, t.odataContext(apiVersion, fmt.Sprintf("users('%s')/messages/$entity", userID)), req)

		default:
			writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		}
		return
	}

	msgID := parts[0]
	if len(parts) == 1 {
		t.handleMessageItem(w, r, apiVersion, userID, msgID)
		return
	}

	switch parts[1] {
	case "reply":
		t.handleReplyMessage(w, r, userID, msgID)
	case "move":
		t.handleMoveMessage(w, r, apiVersion, userID, msgID)
	default:
		writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", fmt.Sprintf("Unknown message action '%s'.", parts[1]))
	}
}

func (t *Twin) handleMessageItem(w http.ResponseWriter, r *http.Request, apiVersion, userID, msgID string) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		var m MailMessage
		if err := t.repo.Get(ctx, kindMessage, msgID, &m); errors.Is(err, store.ErrNotFound) || m.UserID != userID {
			writeGraphError(w, http.StatusNotFound, "ErrorItemNotFound", fmt.Sprintf("Message '%s' was not found.", msgID))
			return
		} else if err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, fmt.Sprintf("users('%s')/messages/$entity", userID)), m)

	case http.MethodPatch:
		t.mu.Lock()
		defer t.mu.Unlock()
		var m MailMessage
		if err := t.repo.Get(ctx, kindMessage, msgID, &m); errors.Is(err, store.ErrNotFound) || m.UserID != userID {
			writeGraphError(w, http.StatusNotFound, "ErrorItemNotFound", fmt.Sprintf("Message '%s' was not found.", msgID))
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
		if v, ok := patch["subject"].(string); ok {
			m.Subject = v
		}
		if v, ok := patch["isRead"].(bool); ok {
			m.IsRead = v
		}
		if v, ok := patch["importance"].(string); ok {
			m.Importance = v
		}
		if rawBody, ok := patch["body"].(map[string]any); ok {
			if ct, ok := rawBody["contentType"].(string); ok {
				m.Body.ContentType = ct
			}
			if c, ok := rawBody["content"].(string); ok {
				m.Body.Content = c
				m.BodyPreview = truncatePreview(c, 160)
			}
		}
		if rawCats, ok := patch["categories"].([]any); ok {
			cats := make([]string, 0, len(rawCats))
			for _, c := range rawCats {
				if s, ok := c.(string); ok {
					cats = append(cats, s)
				}
			}
			m.Categories = cats
		}
		m.LastModifiedDateTime = store.NowUTC()
		if err := t.repo.Put(ctx, kindMessage, m.ID, m); err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		t.notifySubscriptions(ctx, fmt.Sprintf("users/%s/messages/%s", userID, m.ID), "updated", "#Microsoft.Graph.Message", m.ID)
		writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, fmt.Sprintf("users('%s')/messages/$entity", userID)), m)

	case http.MethodDelete:
		t.mu.Lock()
		defer t.mu.Unlock()
		var m MailMessage
		if err := t.repo.Get(ctx, kindMessage, msgID, &m); errors.Is(err, store.ErrNotFound) || m.UserID != userID {
			writeGraphError(w, http.StatusNotFound, "ErrorItemNotFound", fmt.Sprintf("Message '%s' was not found.", msgID))
			return
		}
		if _, err := t.repo.Delete(ctx, kindMessage, msgID); err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		t.notifySubscriptions(ctx, fmt.Sprintf("users/%s/messages/%s", userID, msgID), "deleted", "#Microsoft.Graph.Message", msgID)
		w.WriteHeader(http.StatusNoContent)

	default:
		writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
	}
}

func (t *Twin) handleSendMail(w http.ResponseWriter, r *http.Request, userID string) {
	if r.Method != http.MethodPost {
		writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	var payload struct {
		Message         *MailMessage `json:"message"`
		SaveToSentItems *bool        `json:"saveToSentItems"`
	}
	if err := saasutil.DecodeJSON(r, &payload); err != nil || payload.Message == nil {
		writeGraphError(w, http.StatusBadRequest, "ErrorInvalidParameter", "Request body must include a valid 'message' object.")
		return
	}
	msg := *payload.Message
	if len(msg.ToRecipients) == 0 && len(msg.CcRecipients) == 0 && len(msg.BccRecipients) == 0 {
		writeGraphError(w, http.StatusBadRequest, "ErrorInvalidRecipients", "At least one recipient is required.")
		return
	}

	ctx := r.Context()
	now := store.NowUTC()
	sender := t.userRecipient(ctx, userID)
	if msg.From == nil {
		msg.From = sender
	}
	if msg.Sender == nil {
		msg.Sender = sender
	}
	if msg.Body.ContentType == "" {
		msg.Body.ContentType = "text"
	}
	msg.BodyPreview = truncatePreview(msg.Body.Content, 160)
	if msg.Importance == "" {
		msg.Importance = "normal"
	}
	if msg.ConversationID == "" {
		msg.ConversationID = store.NewUUIDv7()
	}
	msg.IsDraft = false
	msg.SentDateTime = now
	msg.ReceivedDateTime = now
	msg.CreatedDateTime = now
	msg.LastModifiedDateTime = now

	saveSent := payload.SaveToSentItems == nil || *payload.SaveToSentItems
	if saveSent {
		sentCopy := msg
		sentCopy.ID = store.NewUUIDv7()
		sentCopy.UserID = userID
		sentCopy.ParentFolderID = "sentitems"
		sentCopy.IsRead = true
		if err := t.repo.Put(ctx, kindMessage, sentCopy.ID, sentCopy); err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		t.notifySubscriptions(ctx, fmt.Sprintf("users/%s/messages/%s", userID, sentCopy.ID), "created", "#Microsoft.Graph.Message", sentCopy.ID)
	}

	// Deliver to any matching recipient mailboxes in the directory.
	allRecips := make([]Recipient, 0, len(msg.ToRecipients)+len(msg.CcRecipients)+len(msg.BccRecipients))
	allRecips = append(allRecips, msg.ToRecipients...)
	allRecips = append(allRecips, msg.CcRecipients...)
	allRecips = append(allRecips, msg.BccRecipients...)
	delivered := map[string]bool{}
	for _, rc := range allRecips {
		addr := strings.TrimSpace(rc.EmailAddress.Address)
		if addr == "" {
			continue
		}
		rcUserID, ok := t.resolveUserID(ctx, addr)
		if !ok || delivered[rcUserID] {
			continue
		}
		delivered[rcUserID] = true
		inboxCopy := msg
		inboxCopy.ID = store.NewUUIDv7()
		inboxCopy.UserID = rcUserID
		inboxCopy.ParentFolderID = "inbox"
		inboxCopy.IsRead = false
		inboxCopy.BccRecipients = nil
		_ = t.repo.Put(ctx, kindMessage, inboxCopy.ID, inboxCopy)
		t.notifySubscriptions(ctx, fmt.Sprintf("users/%s/messages/%s", rcUserID, inboxCopy.ID), "created", "#Microsoft.Graph.Message", inboxCopy.ID)
	}

	w.WriteHeader(http.StatusAccepted)
}

func (t *Twin) handleReplyMessage(w http.ResponseWriter, r *http.Request, userID, msgID string) {
	if r.Method != http.MethodPost {
		writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var orig MailMessage
	if err := t.repo.Get(ctx, kindMessage, msgID, &orig); errors.Is(err, store.ErrNotFound) || orig.UserID != userID {
		writeGraphError(w, http.StatusNotFound, "ErrorItemNotFound", fmt.Sprintf("Message '%s' was not found.", msgID))
		return
	}

	var payload struct {
		Comment string       `json:"comment"`
		Message *MailMessage `json:"message"`
	}
	if err := saasutil.DecodeJSON(r, &payload); err != nil {
		writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Invalid JSON body.")
		return
	}

	now := store.NowUTC()
	sender := t.userRecipient(ctx, userID)
	subject := orig.Subject
	if !strings.HasPrefix(strings.ToLower(subject), "re:") {
		subject = "Re: " + subject
	}
	bodyText := payload.Comment
	if bodyText == "" && payload.Message != nil {
		bodyText = payload.Message.Body.Content
	}
	var toRecipients []Recipient
	if orig.From != nil {
		toRecipients = []Recipient{*orig.From}
	}
	if payload.Message != nil && len(payload.Message.ToRecipients) > 0 {
		toRecipients = payload.Message.ToRecipients
	}

	reply := MailMessage{
		ID:                   store.NewUUIDv7(),
		UserID:               userID,
		Subject:              subject,
		BodyPreview:          truncatePreview(bodyText, 160),
		Body:                 ItemBody{ContentType: "text", Content: bodyText},
		From:                 sender,
		Sender:               sender,
		ToRecipients:         toRecipients,
		ParentFolderID:       "sentitems",
		IsRead:               true,
		IsDraft:              false,
		Importance:           "normal",
		ConversationID:       orig.ConversationID,
		SentDateTime:         now,
		ReceivedDateTime:     now,
		CreatedDateTime:      now,
		LastModifiedDateTime: now,
	}
	if err := t.repo.Put(ctx, kindMessage, reply.ID, reply); err != nil {
		writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	t.notifySubscriptions(ctx, fmt.Sprintf("users/%s/messages/%s", userID, reply.ID), "created", "#Microsoft.Graph.Message", reply.ID)

	for _, rc := range toRecipients {
		if rcUserID, ok := t.resolveUserID(ctx, rc.EmailAddress.Address); ok && rcUserID != userID {
			copyMsg := reply
			copyMsg.ID = store.NewUUIDv7()
			copyMsg.UserID = rcUserID
			copyMsg.ParentFolderID = "inbox"
			copyMsg.IsRead = false
			_ = t.repo.Put(ctx, kindMessage, copyMsg.ID, copyMsg)
			t.notifySubscriptions(ctx, fmt.Sprintf("users/%s/messages/%s", rcUserID, copyMsg.ID), "created", "#Microsoft.Graph.Message", copyMsg.ID)
		}
	}

	w.WriteHeader(http.StatusAccepted)
}

func (t *Twin) handleMoveMessage(w http.ResponseWriter, r *http.Request, apiVersion, userID, msgID string) {
	if r.Method != http.MethodPost {
		writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var m MailMessage
	if err := t.repo.Get(ctx, kindMessage, msgID, &m); errors.Is(err, store.ErrNotFound) || m.UserID != userID {
		writeGraphError(w, http.StatusNotFound, "ErrorItemNotFound", fmt.Sprintf("Message '%s' was not found.", msgID))
		return
	}
	var body struct {
		DestinationID string `json:"destinationId"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil || strings.TrimSpace(body.DestinationID) == "" {
		writeGraphError(w, http.StatusBadRequest, "ErrorInvalidParameter", "destinationId is required.")
		return
	}

	dest := normalizeFolderID(body.DestinationID)
	m.ParentFolderID = dest
	if dest != "drafts" {
		m.IsDraft = false
	}
	m.LastModifiedDateTime = store.NowUTC()
	if err := t.repo.Put(ctx, kindMessage, m.ID, m); err != nil {
		writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	t.notifySubscriptions(ctx, fmt.Sprintf("users/%s/messages/%s", userID, m.ID), "updated", "#Microsoft.Graph.Message", m.ID)
	writeODataItem(w, r, http.StatusCreated, t.odataContext(apiVersion, fmt.Sprintf("users('%s')/messages/$entity", userID)), m)
}

func normalizeFolderID(raw string) string {
	s := strings.TrimSpace(raw)
	switch strings.ToLower(s) {
	case "inbox":
		return "inbox"
	case "drafts":
		return "drafts"
	case "sentitems", "sent items":
		return "sentitems"
	case "deleteditems", "deleted items":
		return "deleteditems"
	case "archive":
		return "archive"
	case "junkemail", "junk email":
		return "junkemail"
	default:
		return s
	}
}

func (t *Twin) buildUserMailFolders(ctx context.Context, userID string) ([]MailFolder, error) {
	defaults := []MailFolder{
		{ID: "inbox", UserID: userID, DisplayName: "Inbox", WellKnownName: "inbox"},
		{ID: "drafts", UserID: userID, DisplayName: "Drafts", WellKnownName: "drafts"},
		{ID: "sentitems", UserID: userID, DisplayName: "Sent Items", WellKnownName: "sentitems"},
		{ID: "deleteditems", UserID: userID, DisplayName: "Deleted Items", WellKnownName: "deleteditems"},
	}
	byID := make(map[string]MailFolder, len(defaults))
	order := make([]string, 0, len(defaults))
	for _, f := range defaults {
		byID[f.ID] = f
		order = append(order, f.ID)
	}

	if recs, err := t.repo.List(ctx, kindMailFolder); err == nil {
		for _, rec := range recs {
			var f MailFolder
			if err := json.Unmarshal(rec.Payload, &f); err == nil && f.UserID == userID {
				if _, exists := byID[f.ID]; !exists {
					order = append(order, f.ID)
				}
				byID[f.ID] = f
			}
		}
	}

	msgs, err := t.listUserMessages(ctx, userID)
	if err != nil {
		return nil, err
	}
	for _, m := range msgs {
		fid := normalizeFolderID(m.ParentFolderID)
		if f, ok := byID[fid]; ok {
			f.TotalItemCount++
			if !m.IsRead {
				f.UnreadItemCount++
			}
			byID[fid] = f
		}
	}

	out := make([]MailFolder, 0, len(order))
	for _, id := range order {
		out = append(out, byID[id])
	}
	return out, nil
}

func (t *Twin) routeMailFolders(w http.ResponseWriter, r *http.Request, apiVersion, userID string, parts []string) {
	ctx := r.Context()
	if len(parts) == 0 {
		if r.Method != http.MethodGet {
			writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
			return
		}
		folders, err := t.buildUserMailFolders(ctx, userID)
		if err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		writeODataCollection(w, r, t.odataContext(apiVersion, fmt.Sprintf("users('%s')/mailFolders", userID)), folders)
		return
	}

	folderID := normalizeFolderID(parts[0])
	if len(parts) == 1 && r.Method == http.MethodGet {
		folders, err := t.buildUserMailFolders(ctx, userID)
		if err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		for _, f := range folders {
			if strings.EqualFold(f.ID, folderID) || strings.EqualFold(f.WellKnownName, folderID) {
				writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, fmt.Sprintf("users('%s')/mailFolders/$entity", userID)), f)
				return
			}
		}
		writeGraphError(w, http.StatusNotFound, "ErrorItemNotFound", fmt.Sprintf("Mail folder '%s' was not found.", parts[0]))
		return
	}

	if len(parts) == 2 && parts[1] == "messages" && r.Method == http.MethodGet {
		msgs, err := t.listUserMessages(ctx, userID)
		if err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		filtered := make([]MailMessage, 0)
		for _, m := range msgs {
			if strings.EqualFold(normalizeFolderID(m.ParentFolderID), folderID) {
				filtered = append(filtered, m)
			}
		}
		writeODataCollection(w, r, t.odataContext(apiVersion, fmt.Sprintf("users('%s')/mailFolders('%s')/messages", userID, folderID)), filtered)
		return
	}

	writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", "Unknown mailFolders path.")
}

// --- Calendar Routing & Handlers ---

func (t *Twin) listUserEvents(ctx context.Context, userID string) ([]CalendarEvent, error) {
	recs, err := t.repo.List(ctx, kindEvent)
	if err != nil {
		return nil, err
	}
	out := make([]CalendarEvent, 0)
	for _, rec := range recs {
		var ev CalendarEvent
		if err := json.Unmarshal(rec.Payload, &ev); err == nil {
			if ev.UserID == userID {
				out = append(out, ev)
			}
		}
	}
	return out, nil
}

func (t *Twin) routeEvents(w http.ResponseWriter, r *http.Request, apiVersion, userID string, parts []string) {
	ctx := r.Context()
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			events, err := t.listUserEvents(ctx, userID)
			if err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			writeODataCollection(w, r, t.odataContext(apiVersion, fmt.Sprintf("users('%s')/events", userID)), events)

		case http.MethodPost:
			t.mu.Lock()
			defer t.mu.Unlock()
			var req CalendarEvent
			if err := saasutil.DecodeJSON(r, &req); err != nil {
				writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Invalid JSON body.")
				return
			}
			if strings.TrimSpace(req.Subject) == "" || strings.TrimSpace(req.Start.DateTime) == "" || strings.TrimSpace(req.End.DateTime) == "" {
				writeGraphError(w, http.StatusBadRequest, "ErrorInvalidParameter", "subject, start.dateTime, and end.dateTime are required.")
				return
			}
			now := store.NowUTC()
			if req.ID == "" {
				req.ID = store.NewUUIDv7()
			}
			req.UserID = userID
			if req.Start.TimeZone == "" {
				req.Start.TimeZone = "UTC"
			}
			if req.End.TimeZone == "" {
				req.End.TimeZone = "UTC"
			}
			if req.Organizer == nil {
				req.Organizer = t.userRecipient(ctx, userID)
			}
			if req.ShowAs == "" {
				req.ShowAs = "busy"
			}
			if req.ResponseStatus == nil {
				req.ResponseStatus = &ResponseStatus{Response: "organizer", Time: now}
			}
			req.CreatedDateTime = now
			req.LastModifiedDateTime = now
			if err := t.repo.Put(ctx, kindEvent, req.ID, req); err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			t.notifySubscriptions(ctx, fmt.Sprintf("users/%s/events/%s", userID, req.ID), "created", "#Microsoft.Graph.Event", req.ID)
			writeODataItem(w, r, http.StatusCreated, t.odataContext(apiVersion, fmt.Sprintf("users('%s')/events/$entity", userID)), req)

		default:
			writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		}
		return
	}

	eventID := parts[0]
	if len(parts) == 1 {
		t.handleEventItem(w, r, apiVersion, userID, eventID)
		return
	}

	switch parts[1] {
	case "accept", "decline", "tentativelyAccept":
		t.handleEventResponse(w, r, userID, eventID, parts[1])
	default:
		writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", fmt.Sprintf("Unknown event action '%s'.", parts[1]))
	}
}

func (t *Twin) handleEventItem(w http.ResponseWriter, r *http.Request, apiVersion, userID, eventID string) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		var ev CalendarEvent
		if err := t.repo.Get(ctx, kindEvent, eventID, &ev); errors.Is(err, store.ErrNotFound) || ev.UserID != userID {
			writeGraphError(w, http.StatusNotFound, "ErrorItemNotFound", fmt.Sprintf("Event '%s' was not found.", eventID))
			return
		} else if err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, fmt.Sprintf("users('%s')/events/$entity", userID)), ev)

	case http.MethodPatch:
		t.mu.Lock()
		defer t.mu.Unlock()
		var ev CalendarEvent
		if err := t.repo.Get(ctx, kindEvent, eventID, &ev); errors.Is(err, store.ErrNotFound) || ev.UserID != userID {
			writeGraphError(w, http.StatusNotFound, "ErrorItemNotFound", fmt.Sprintf("Event '%s' was not found.", eventID))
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
		if v, ok := patch["subject"].(string); ok {
			ev.Subject = v
		}
		if v, ok := patch["showAs"].(string); ok {
			ev.ShowAs = v
		}
		if v, ok := patch["isAllDay"].(bool); ok {
			ev.IsAllDay = v
		}
		if rawLoc, ok := patch["location"].(map[string]any); ok {
			if dn, ok := rawLoc["displayName"].(string); ok {
				ev.Location.DisplayName = dn
			}
		}
		if rawStart, ok := patch["start"].(map[string]any); ok {
			if dt, ok := rawStart["dateTime"].(string); ok {
				ev.Start.DateTime = dt
			}
			if tz, ok := rawStart["timeZone"].(string); ok {
				ev.Start.TimeZone = tz
			}
		}
		if rawEnd, ok := patch["end"].(map[string]any); ok {
			if dt, ok := rawEnd["dateTime"].(string); ok {
				ev.End.DateTime = dt
			}
			if tz, ok := rawEnd["timeZone"].(string); ok {
				ev.End.TimeZone = tz
			}
		}
		if rawBody, ok := patch["body"].(map[string]any); ok {
			if ct, ok := rawBody["contentType"].(string); ok {
				ev.Body.ContentType = ct
			}
			if c, ok := rawBody["content"].(string); ok {
				ev.Body.Content = c
			}
		}
		ev.LastModifiedDateTime = store.NowUTC()
		if err := t.repo.Put(ctx, kindEvent, ev.ID, ev); err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		t.notifySubscriptions(ctx, fmt.Sprintf("users/%s/events/%s", userID, ev.ID), "updated", "#Microsoft.Graph.Event", ev.ID)
		writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, fmt.Sprintf("users('%s')/events/$entity", userID)), ev)

	case http.MethodDelete:
		t.mu.Lock()
		defer t.mu.Unlock()
		var ev CalendarEvent
		if err := t.repo.Get(ctx, kindEvent, eventID, &ev); errors.Is(err, store.ErrNotFound) || ev.UserID != userID {
			writeGraphError(w, http.StatusNotFound, "ErrorItemNotFound", fmt.Sprintf("Event '%s' was not found.", eventID))
			return
		}
		if _, err := t.repo.Delete(ctx, kindEvent, eventID); err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		t.notifySubscriptions(ctx, fmt.Sprintf("users/%s/events/%s", userID, eventID), "deleted", "#Microsoft.Graph.Event", eventID)
		w.WriteHeader(http.StatusNoContent)

	default:
		writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
	}
}

func (t *Twin) handleEventResponse(w http.ResponseWriter, r *http.Request, userID, eventID, action string) {
	if r.Method != http.MethodPost {
		writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var ev CalendarEvent
	if err := t.repo.Get(ctx, kindEvent, eventID, &ev); errors.Is(err, store.ErrNotFound) || ev.UserID != userID {
		writeGraphError(w, http.StatusNotFound, "ErrorItemNotFound", fmt.Sprintf("Event '%s' was not found.", eventID))
		return
	}

	now := store.NowUTC()
	var respState, showAs string
	switch action {
	case "accept":
		respState = "accepted"
		showAs = "busy"
	case "decline":
		respState = "declined"
		showAs = "free"
	case "tentativelyAccept":
		respState = "tentativelyAccepted"
		showAs = "tentative"
	}

	ev.ResponseStatus = &ResponseStatus{Response: respState, Time: now}
	ev.ShowAs = showAs
	caller := t.userRecipient(ctx, userID)
	for i := range ev.Attendees {
		if strings.EqualFold(ev.Attendees[i].EmailAddress.Address, caller.EmailAddress.Address) {
			ev.Attendees[i].Status = &ResponseStatus{Response: respState, Time: now}
		}
	}
	ev.LastModifiedDateTime = now
	if err := t.repo.Put(ctx, kindEvent, ev.ID, ev); err != nil {
		writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	t.notifySubscriptions(ctx, fmt.Sprintf("users/%s/events/%s", userID, ev.ID), "updated", "#Microsoft.Graph.Event", ev.ID)
	w.WriteHeader(http.StatusAccepted)
}

func (t *Twin) handleCalendarView(w http.ResponseWriter, r *http.Request, apiVersion, userID string) {
	if r.Method != http.MethodGet {
		writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		return
	}
	q := r.URL.Query()
	startRaw := strings.TrimSpace(q.Get("startDateTime"))
	endRaw := strings.TrimSpace(q.Get("endDateTime"))
	if startRaw == "" || endRaw == "" {
		writeGraphError(w, http.StatusBadRequest, "ErrorInvalidParameter", "startDateTime and endDateTime query parameters are required.")
		return
	}
	viewStart, err1 := parseGraphTime(startRaw)
	viewEnd, err2 := parseGraphTime(endRaw)
	if err1 != nil || err2 != nil || !viewEnd.After(viewStart) {
		writeGraphError(w, http.StatusBadRequest, "ErrorInvalidParameter", "Invalid startDateTime or endDateTime range.")
		return
	}

	events, err := t.listUserEvents(r.Context(), userID)
	if err != nil {
		writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}

	inView := make([]CalendarEvent, 0)
	for _, ev := range events {
		evStart, errS := parseGraphTime(ev.Start.DateTime)
		evEnd, errE := parseGraphTime(ev.End.DateTime)
		if errS != nil || errE != nil {
			continue
		}
		if evEnd.After(viewStart) && evStart.Before(viewEnd) {
			inView = append(inView, ev)
		}
	}
	writeODataCollection(w, r, t.odataContext(apiVersion, fmt.Sprintf("users('%s')/calendarView", userID)), inView)
}

func (t *Twin) handleFindMeetingTimes(w http.ResponseWriter, r *http.Request, apiVersion, userID string) {
	if r.Method != http.MethodPost {
		writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		return
	}
	var req struct {
		Attendees []struct {
			Type         string       `json:"type"`
			EmailAddress EmailAddress `json:"emailAddress"`
		} `json:"attendees"`
		TimeConstraint struct {
			ActivityDomain string `json:"activityDomain"`
			TimeSlots      []struct {
				Start DateTimeTimeZone `json:"start"`
				End   DateTimeTimeZone `json:"end"`
			} `json:"timeSlots"`
		} `json:"timeConstraint"`
		MeetingDuration string `json:"meetingDuration"`
		MaxCandidates   int    `json:"maxCandidates"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Invalid JSON body.")
		return
	}

	duration := parseISODuration(req.MeetingDuration)
	if duration <= 0 {
		duration = 30 * time.Minute
	}
	maxCandidates := req.MaxCandidates
	if maxCandidates <= 0 {
		maxCandidates = 5
	}

	ctx := r.Context()
	// Collect busy windows for organizer + attendees.
	type interval struct{ start, end time.Time }
	collectBusy := func(uid string) []interval {
		evs, _ := t.listUserEvents(ctx, uid)
		out := make([]interval, 0, len(evs))
		for _, ev := range evs {
			if ev.IsCancelled || strings.EqualFold(ev.ShowAs, "free") {
				continue
			}
			s, errS := parseGraphTime(ev.Start.DateTime)
			e, errE := parseGraphTime(ev.End.DateTime)
			if errS == nil && errE == nil && e.After(s) {
				out = append(out, interval{s, e})
			}
		}
		return out
	}

	busyByUser := map[string][]interval{
		userID: collectBusy(userID),
	}
	attendeeUIDs := make(map[string]string)
	for _, a := range req.Attendees {
		addr := strings.TrimSpace(a.EmailAddress.Address)
		if addr == "" {
			continue
		}
		if uid, ok := t.resolveUserID(ctx, addr); ok {
			attendeeUIDs[addr] = uid
			if _, exists := busyByUser[uid]; !exists {
				busyByUser[uid] = collectBusy(uid)
			}
		}
	}

	type window struct{ start, end time.Time }
	windows := make([]window, 0, len(req.TimeConstraint.TimeSlots))
	for _, ts := range req.TimeConstraint.TimeSlots {
		s, errS := parseGraphTime(ts.Start.DateTime)
		e, errE := parseGraphTime(ts.End.DateTime)
		if errS == nil && errE == nil && e.After(s) {
			windows = append(windows, window{s, e})
		}
	}
	if len(windows) == 0 {
		base := time.Now().UTC().Truncate(time.Hour).Add(time.Hour)
		windows = append(windows, window{base, base.Add(8 * time.Hour)})
	}

	isFree := func(busy []interval, start, end time.Time) bool {
		for _, b := range busy {
			if b.end.After(start) && b.start.Before(end) {
				return false
			}
		}
		return true
	}

	suggestions := make([]map[string]any, 0)
	for _, win := range windows {
		for cur := win.start; !cur.Add(duration).After(win.end) && len(suggestions) < maxCandidates; cur = cur.Add(duration) {
			slotEnd := cur.Add(duration)
			if !isFree(busyByUser[userID], cur, slotEnd) {
				continue
			}
			allFree := true
			attAvail := make([]map[string]any, 0, len(req.Attendees))
			for _, a := range req.Attendees {
				addr := strings.TrimSpace(a.EmailAddress.Address)
				avail := "free"
				if uid, ok := attendeeUIDs[addr]; ok {
					if !isFree(busyByUser[uid], cur, slotEnd) {
						avail = "busy"
						allFree = false
					}
				}
				attAvail = append(attAvail, map[string]any{
					"attendee": map[string]any{
						"type":         a.Type,
						"emailAddress": a.EmailAddress,
					},
					"availability": avail,
				})
			}
			if !allFree {
				continue
			}
			suggestions = append(suggestions, map[string]any{
				"confidence":            100.0,
				"organizerAvailability": "free",
				"attendeeAvailability":  attAvail,
				"meetingTimeSlot": map[string]any{
					"start": DateTimeTimeZone{DateTime: cur.UTC().Format(time.RFC3339), TimeZone: "UTC"},
					"end":   DateTimeTimeZone{DateTime: slotEnd.UTC().Format(time.RFC3339), TimeZone: "UTC"},
				},
			})
		}
	}

	emptyReason := ""
	if len(suggestions) == 0 {
		emptyReason = "AttendeesUnavailable"
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"@odata.context":         t.odataContext(apiVersion, "microsoft.graph.meetingTimeSuggestionsResult"),
		"emptySuggestionsReason": emptyReason,
		"meetingTimeSuggestions": suggestions,
	})
}

func parseGraphTime(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.9999999",
		"2006-01-02T15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid timestamp %q", raw)
}

var isoDurRe = regexp.MustCompile(`^PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?$`)

func parseISODuration(raw string) time.Duration {
	m := isoDurRe.FindStringSubmatch(strings.ToUpper(strings.TrimSpace(raw)))
	if len(m) == 0 {
		return 0
	}
	var d time.Duration
	if m[1] != "" {
		if h, err := strconv.Atoi(m[1]); err == nil {
			d += time.Duration(h) * time.Hour
		}
	}
	if m[2] != "" {
		if mins, err := strconv.Atoi(m[2]); err == nil {
			d += time.Duration(mins) * time.Minute
		}
	}
	if m[3] != "" {
		if s, err := strconv.Atoi(m[3]); err == nil {
			d += time.Duration(s) * time.Second
		}
	}
	return d
}

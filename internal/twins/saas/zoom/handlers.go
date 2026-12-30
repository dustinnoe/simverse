package zoom

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// -----------------------------------------------------------------------------
// User Resolution & Builders
// -----------------------------------------------------------------------------

func (t *Twin) isDefaultUserDeletedLocked(ctx context.Context) bool {
	var marker bool
	err := t.repo.Get(ctx, kindDeletedDefault, DefaultUserID, &marker)
	return err == nil && marker
}

func (t *Twin) listUsersLocked(ctx context.Context) ([]User, error) {
	recs, err := t.repo.List(ctx, kindUser)
	if err != nil {
		return nil, err
	}
	users := make([]User, 0, len(recs)+1)
	hasDefault := false
	for _, rec := range recs {
		var u User
		if err := json.Unmarshal(rec.Payload, &u); err != nil {
			continue
		}
		if u.ID == DefaultUserID {
			hasDefault = true
		}
		users = append(users, u)
	}
	if !hasDefault && !t.isDefaultUserDeletedLocked(ctx) {
		users = append([]User{t.defaultUser()}, users...)
	}
	return users, nil
}

func (t *Twin) resolveUserLocked(ctx context.Context, userID string, cred saasutil.Credential) (User, bool) {
	userID = strings.TrimSpace(userID)
	users, err := t.listUsersLocked(ctx)
	if err != nil {
		return User{}, false
	}

	if strings.EqualFold(userID, "me") {
		if cred.Owner != "" {
			for _, u := range users {
				if u.ID == cred.Owner || strings.EqualFold(u.Email, cred.Owner) {
					return u, true
				}
			}
		}
		if cred.Email != "" {
			for _, u := range users {
				if strings.EqualFold(u.Email, cred.Email) {
					return u, true
				}
			}
		}
		for _, u := range users {
			if u.ID == DefaultUserID {
				return u, true
			}
		}
		if len(users) > 0 {
			return users[0], true
		}
		return User{}, false
	}

	for _, u := range users {
		if u.ID == userID || strings.EqualFold(u.Email, userID) {
			return u, true
		}
	}
	return User{}, false
}

func (t *Twin) resolveSeedHostLocked(ctx context.Context, hostID, hostEmail string) User {
	if hostID != "" {
		if u, ok := t.resolveUserLocked(ctx, hostID, saasutil.Credential{}); ok {
			return u
		}
	}
	if hostEmail != "" {
		if u, ok := t.resolveUserLocked(ctx, hostEmail, saasutil.Credential{}); ok {
			return u
		}
	}
	def := t.defaultUser()
	if hostID != "" {
		def.ID = hostID
	}
	if hostEmail != "" {
		def.Email = hostEmail
	}
	return def
}

func (t *Twin) buildMeeting(
	host User,
	id int64,
	uuid, topic string,
	mType int,
	status, startTime, endTime string,
	duration int,
	timezone, agenda, password, createdAt, startURL, joinURL, regURL string,
	settings MeetingSettings,
	now string,
) Meeting {
	if id == 0 {
		id = randomDigits(11, 80000000000)
	}
	if uuid == "" {
		uuid = randomZoomUUID()
	}
	if topic == "" {
		topic = "Zoom Meeting"
	}
	if mType == 0 {
		mType = 2
	}
	if status == "" {
		status = "waiting"
	}
	if startTime == "" {
		startTime = now
	}
	if duration <= 0 {
		duration = 60
	}
	if timezone == "" {
		timezone = host.Timezone
		if timezone == "" {
			timezone = "UTC"
		}
	}
	if password == "" {
		password = randomPasscode(6)
	}
	encPass := encryptPasscode(password)
	if createdAt == "" {
		createdAt = now
	}
	if joinURL == "" {
		joinURL = fmt.Sprintf("https://zoom.%s/j/%d?pwd=%s", t.tld, id, encPass)
	}
	if startURL == "" {
		startURL = fmt.Sprintf("https://zoom.%s/s/%d?zak=sim_zak_%s", t.tld, id, saasutil.RandomID("", 12))
	}
	if regURL == "" && (settings.ApprovalType == 0 || settings.ApprovalType == 1) {
		regURL = fmt.Sprintf("https://zoom.%s/meeting/register/%s", t.tld, strings.TrimRight(uuid, "="))
	}
	if settings.Audio == "" {
		settings.Audio = "both"
	}
	if settings.AutoRecording == "" {
		settings.AutoRecording = "none"
	}

	return Meeting{
		UUID:              uuid,
		ID:                id,
		HostID:            host.ID,
		HostEmail:         host.Email,
		Topic:             topic,
		Type:              mType,
		Status:            status,
		StartTime:         startTime,
		EndTime:           endTime,
		Duration:          duration,
		Timezone:          timezone,
		Agenda:            agenda,
		CreatedAt:         createdAt,
		StartURL:          startURL,
		JoinURL:           joinURL,
		RegistrationURL:   regURL,
		Password:          password,
		H323Password:      randomNumericPasscode(6),
		EncryptedPassword: encPass,
		Settings:          settings,
	}
}

func (t *Twin) buildRegistrant(
	meetingID int64,
	id, email, firstName, lastName, org, jobTitle, phone, comments, status, createTime, joinURL string,
	customQuestions []CustomQuestion,
	approvalType int,
	now string,
) Registrant {
	if id == "" {
		id = "reg_" + saasutil.RandomID("", 8)
	}
	if status == "" {
		if approvalType == 1 {
			status = "pending"
		} else {
			status = "approved"
		}
	}
	if createTime == "" {
		createTime = now
	}
	if joinURL == "" {
		joinURL = fmt.Sprintf("https://zoom.%s/w/%d?tk=%s", t.tld, meetingID, saasutil.RandomID("", 12))
	}
	return Registrant{
		ID:              id,
		MeetingID:       meetingID,
		Email:           email,
		FirstName:       firstName,
		LastName:        lastName,
		Org:             org,
		JobTitle:        jobTitle,
		Phone:           phone,
		Comments:        comments,
		Status:          status,
		CreateTime:      createTime,
		JoinURL:         joinURL,
		CustomQuestions: customQuestions,
	}
}

func (t *Twin) buildRecording(
	meetingID int64,
	uuid, accountID, hostID, hostEmail, topic string,
	mType int,
	startTime string,
	duration int,
	shareURL string,
	files []RecordingFile,
	now string,
) Recording {
	if uuid == "" {
		uuid = randomZoomUUID()
	}
	if accountID == "" {
		accountID = DefaultAccountID
	}
	if mType == 0 {
		mType = 2
	}
	if startTime == "" {
		startTime = now
	}
	if duration <= 0 {
		duration = 30
	}
	if shareURL == "" {
		shareURL = fmt.Sprintf("https://zoom.%s/rec/share/%s", t.tld, saasutil.RandomID("", 10))
	}

	normalized := make([]RecordingFile, 0, len(files))
	var totalSize int64
	for _, f := range files {
		if f.ID == "" {
			f.ID = "recfile_" + saasutil.RandomID("", 8)
		}
		if f.MeetingID == "" {
			f.MeetingID = uuid
		}
		if f.RecordingStart == "" {
			f.RecordingStart = startTime
		}
		if f.RecordingEnd == "" {
			f.RecordingEnd = now
		}
		if f.FileType == "" {
			f.FileType = "MP4"
		}
		if f.FileExtension == "" {
			f.FileExtension = f.FileType
		}
		if f.FileSize == 0 {
			f.FileSize = 10485760
		}
		if f.Status == "" {
			f.Status = "completed"
		}
		if f.RecordingType == "" {
			f.RecordingType = "shared_screen_with_speaker_view"
		}
		if f.PlayURL == "" {
			f.PlayURL = fmt.Sprintf("https://zoom.%s/rec/play/%s", t.tld, f.ID)
		}
		if f.DownloadURL == "" {
			f.DownloadURL = fmt.Sprintf("https://api.zoom.%s/v2/meetings/%d/recordings/download/%s", t.tld, meetingID, f.ID)
		}
		totalSize += f.FileSize
		normalized = append(normalized, f)
	}
	if len(normalized) == 0 {
		fID := "recfile_" + saasutil.RandomID("", 8)
		normalized = []RecordingFile{
			{
				ID:             fID,
				MeetingID:      uuid,
				RecordingStart: startTime,
				RecordingEnd:   now,
				FileType:       "MP4",
				FileExtension:  "MP4",
				FileSize:       10485760,
				PlayURL:        fmt.Sprintf("https://zoom.%s/rec/play/%s", t.tld, fID),
				DownloadURL:    fmt.Sprintf("https://api.zoom.%s/v2/meetings/%d/recordings/download/%s", t.tld, meetingID, fID),
				Status:         "completed",
				RecordingType:  "shared_screen_with_speaker_view",
			},
		}
		totalSize = 10485760
	}

	return Recording{
		UUID:           uuid,
		ID:             meetingID,
		AccountID:      accountID,
		HostID:         hostID,
		HostEmail:      hostEmail,
		Topic:          topic,
		Type:           mType,
		StartTime:      startTime,
		Duration:       duration,
		TotalSize:      totalSize,
		RecordingCount: len(normalized),
		ShareURL:       shareURL,
		RecordingFiles: normalized,
	}
}

func (t *Twin) buildWebinar(host User, sw Webinar, now string) Webinar {
	if sw.ID == 0 {
		sw.ID = randomDigits(11, 90000000000)
	}
	if sw.UUID == "" {
		sw.UUID = randomZoomUUID()
	}
	sw.HostID = host.ID
	sw.HostEmail = host.Email
	if sw.Topic == "" {
		sw.Topic = "Zoom Webinar"
	}
	if sw.Type == 0 {
		sw.Type = 5
	}
	if sw.StartTime == "" {
		sw.StartTime = now
	}
	if sw.Duration <= 0 {
		sw.Duration = 60
	}
	if sw.Timezone == "" {
		sw.Timezone = host.Timezone
		if sw.Timezone == "" {
			sw.Timezone = "UTC"
		}
	}
	if sw.Password == "" {
		sw.Password = randomPasscode(6)
	}
	if sw.CreatedAt == "" {
		sw.CreatedAt = now
	}
	if sw.Status == "" {
		sw.Status = "waiting"
	}
	if sw.JoinURL == "" {
		sw.JoinURL = fmt.Sprintf("https://zoom.%s/j/%d", t.tld, sw.ID)
	}
	if sw.StartURL == "" {
		sw.StartURL = fmt.Sprintf("https://zoom.%s/s/%d?zak=sim_zak_%s", t.tld, sw.ID, saasutil.RandomID("", 12))
	}
	if sw.RegistrationURL == "" {
		sw.RegistrationURL = fmt.Sprintf("https://zoom.%s/webinar/register/%s", t.tld, strings.TrimRight(sw.UUID, "="))
	}
	if sw.Settings.Audio == "" {
		sw.Settings.Audio = "both"
	}
	if sw.Settings.AutoRecording == "" {
		sw.Settings.AutoRecording = "none"
	}
	return sw
}

// -----------------------------------------------------------------------------
// Users Routes: /v2/users, /v2/users/{userId}, /v2/users/{userId}/{meetings|recordings|webinars}
// -----------------------------------------------------------------------------

func (t *Twin) routeUsers(w http.ResponseWriter, r *http.Request, parts []string, cred saasutil.Credential) {
	switch len(parts) {
	case 1:
		// /v2/users
		switch r.Method {
		case http.MethodGet:
			t.handleListUsers(w, r)
		case http.MethodPost:
			t.handleCreateUser(w, r, cred)
		default:
			writeZoomError(w, http.StatusMethodNotAllowed, 405, "Method Not Allowed")
		}
	case 2:
		// /v2/users/{userId}
		userID := parts[1]
		switch r.Method {
		case http.MethodGet:
			t.handleGetUser(w, r, userID, cred)
		case http.MethodPatch:
			t.handleUpdateUser(w, r, userID, cred)
		case http.MethodDelete:
			t.handleDeleteUser(w, r, userID, cred)
		default:
			writeZoomError(w, http.StatusMethodNotAllowed, 405, "Method Not Allowed")
		}
	case 3:
		// /v2/users/{userId}/{subresource}
		userID := parts[1]
		switch parts[2] {
		case "meetings":
			switch r.Method {
			case http.MethodGet:
				t.handleListUserMeetings(w, r, userID, cred)
			case http.MethodPost:
				t.handleCreateMeeting(w, r, userID, cred)
			default:
				writeZoomError(w, http.StatusMethodNotAllowed, 405, "Method Not Allowed")
			}
		case "recordings":
			if r.Method == http.MethodGet {
				t.handleListUserRecordings(w, r, userID, cred)
			} else {
				writeZoomError(w, http.StatusMethodNotAllowed, 405, "Method Not Allowed")
			}
		case "webinars":
			switch r.Method {
			case http.MethodGet:
				t.handleListUserWebinars(w, r, userID, cred)
			case http.MethodPost:
				t.handleCreateWebinar(w, r, userID, cred)
			default:
				writeZoomError(w, http.StatusMethodNotAllowed, 405, "Method Not Allowed")
			}
		default:
			writeZoomError(w, http.StatusNotFound, 404, "Not Found")
		}
	default:
		writeZoomError(w, http.StatusNotFound, 404, "Not Found")
	}
}

func (t *Twin) handleListUsers(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	users, err := t.listUsersLocked(r.Context())
	if err != nil {
		writeZoomError(w, http.StatusInternalServerError, 500, "Internal Server Error")
		return
	}

	statusFilter := strings.TrimSpace(strings.ToLower(r.URL.Query().Get("status")))
	roleFilter := strings.TrimSpace(r.URL.Query().Get("role_id"))

	filtered := make([]User, 0, len(users))
	for _, u := range users {
		if statusFilter != "" && statusFilter != "all" && !strings.EqualFold(u.Status, statusFilter) {
			continue
		}
		if roleFilter != "" && u.RoleID != roleFilter {
			continue
		}
		filtered = append(filtered, u)
	}
	writeZoomList(w, r, "users", filtered, nil)
}

func (t *Twin) handleCreateUser(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeZoomError(w, http.StatusBadRequest, 300, "Invalid JSON request body.")
		return
	}

	info := body
	if nested, ok := body["user_info"].(map[string]any); ok {
		info = nested
	}

	email := saasutil.StringParam(info, "email")
	if email == "" {
		writeZoomError(w, http.StatusBadRequest, 300, "Validation Failed: email is required.")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if existing, ok := t.resolveUserLocked(ctx, email, cred); ok && existing.ID != "" {
		writeZoomError(w, http.StatusConflict, 1005, fmt.Sprintf("User already in the account: %s.", email))
		return
	}

	firstName := saasutil.StringParam(info, "first_name")
	lastName := saasutil.StringParam(info, "last_name")
	displayName := saasutil.StringParam(info, "display_name")
	if displayName == "" {
		displayName = strings.TrimSpace(firstName + " " + lastName)
	}
	userType := intParam(info, "type", 2)
	if userType < 1 || userType > 3 {
		writeZoomError(w, http.StatusBadRequest, 300, "Validation Failed: type must be 1, 2, or 3.")
		return
	}
	pmi := int64Param(info, "pmi", 0)
	if pmi == 0 {
		pmi = randomDigits(10, 5000000000)
	}
	tz := saasutil.StringParam(info, "timezone")
	if tz == "" {
		tz = "UTC"
	}
	status := saasutil.StringParam(info, "status")
	if status == "" {
		status = "active"
	}
	acctID := cred.TenantID
	if acctID == "" {
		acctID = DefaultAccountID
	}

	u := User{
		ID:                 "usr_" + saasutil.RandomID("", 8),
		FirstName:          firstName,
		LastName:           lastName,
		DisplayName:        displayName,
		Email:              email,
		Type:               userType,
		PMI:                pmi,
		Timezone:           tz,
		Verified:           1,
		Dept:               saasutil.StringParam(info, "dept"),
		JobTitle:           saasutil.StringParam(info, "job_title"),
		Company:            saasutil.StringParam(info, "company"),
		Status:             status,
		RoleID:             saasutil.StringParam(info, "role_id"),
		AccountID:          acctID,
		PersonalMeetingURL: fmt.Sprintf("https://zoom.%s/j/%d", t.tld, pmi),
		CreatedAt:          store.NowUTC(),
	}
	if u.Dept == "" {
		u.Dept = saasutil.StringParam(info, "department")
	}

	if err := t.repo.Put(ctx, kindUser, u.ID, u); err != nil {
		writeZoomError(w, http.StatusInternalServerError, 500, "Failed to persist user.")
		return
	}

	t.dispatchWebhookEventLocked(ctx, "user.created", acctID, u)
	saasutil.WriteJSON(w, http.StatusCreated, u)
}

func (t *Twin) handleGetUser(w http.ResponseWriter, r *http.Request, userID string, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	u, ok := t.resolveUserLocked(r.Context(), userID, cred)
	if !ok {
		writeZoomError(w, http.StatusNotFound, 1001, fmt.Sprintf("User does not exist: %s.", userID))
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, u)
}

func (t *Twin) handleUpdateUser(w http.ResponseWriter, r *http.Request, userID string, cred saasutil.Credential) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeZoomError(w, http.StatusBadRequest, 300, "Invalid JSON request body.")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	u, ok := t.resolveUserLocked(ctx, userID, cred)
	if !ok {
		writeZoomError(w, http.StatusNotFound, 1001, fmt.Sprintf("User does not exist: %s.", userID))
		return
	}

	if v, exists := body["first_name"]; exists {
		u.FirstName = strings.TrimSpace(fmt.Sprint(v))
	}
	if v, exists := body["last_name"]; exists {
		u.LastName = strings.TrimSpace(fmt.Sprint(v))
	}
	if v, exists := body["display_name"]; exists {
		u.DisplayName = strings.TrimSpace(fmt.Sprint(v))
	} else if _, f := body["first_name"]; f {
		u.DisplayName = strings.TrimSpace(u.FirstName + " " + u.LastName)
	}
	if _, exists := body["type"]; exists {
		u.Type = intParam(body, "type", u.Type)
	}
	if _, exists := body["pmi"]; exists {
		u.PMI = int64Param(body, "pmi", u.PMI)
		u.PersonalMeetingURL = fmt.Sprintf("https://zoom.%s/j/%d", t.tld, u.PMI)
	}
	if v, exists := body["timezone"]; exists {
		u.Timezone = strings.TrimSpace(fmt.Sprint(v))
	}
	if v, exists := body["dept"]; exists {
		u.Dept = strings.TrimSpace(fmt.Sprint(v))
	}
	if v, exists := body["department"]; exists {
		u.Dept = strings.TrimSpace(fmt.Sprint(v))
	}
	if v, exists := body["job_title"]; exists {
		u.JobTitle = strings.TrimSpace(fmt.Sprint(v))
	}
	if v, exists := body["company"]; exists {
		u.Company = strings.TrimSpace(fmt.Sprint(v))
	}
	if v, exists := body["status"]; exists {
		u.Status = strings.TrimSpace(fmt.Sprint(v))
	}
	if v, exists := body["role_id"]; exists {
		u.RoleID = strings.TrimSpace(fmt.Sprint(v))
	}

	if err := t.repo.Put(ctx, kindUser, u.ID, u); err != nil {
		writeZoomError(w, http.StatusInternalServerError, 500, "Failed to update user.")
		return
	}

	t.dispatchWebhookEventLocked(ctx, "user.updated", u.AccountID, u)
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleDeleteUser(w http.ResponseWriter, r *http.Request, userID string, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	u, ok := t.resolveUserLocked(ctx, userID, cred)
	if !ok {
		writeZoomError(w, http.StatusNotFound, 1001, fmt.Sprintf("User does not exist: %s.", userID))
		return
	}

	_, _ = t.repo.Delete(ctx, kindUser, u.ID)
	if u.ID == DefaultUserID {
		_ = t.repo.Put(ctx, kindDeletedDefault, DefaultUserID, true)
	}

	t.dispatchWebhookEventLocked(ctx, "user.deleted", u.AccountID, u)
	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Meetings & Registrants & Recordings Routes: /v2/meetings/...
// -----------------------------------------------------------------------------

func (t *Twin) routeMeetings(w http.ResponseWriter, r *http.Request, parts []string, cred saasutil.Credential) {
	if len(parts) < 2 {
		writeZoomError(w, http.StatusNotFound, 404, "Not Found")
		return
	}
	meetingIDStr := parts[1]

	switch len(parts) {
	case 2:
		// /v2/meetings/{meetingId}
		switch r.Method {
		case http.MethodGet:
			t.handleGetMeeting(w, r, meetingIDStr)
		case http.MethodPatch:
			t.handleUpdateMeeting(w, r, meetingIDStr, cred)
		case http.MethodDelete:
			t.handleDeleteMeeting(w, r, meetingIDStr, cred)
		default:
			writeZoomError(w, http.StatusMethodNotAllowed, 405, "Method Not Allowed")
		}
	case 3:
		// /v2/meetings/{meetingId}/{status|registrants|recordings}
		switch parts[2] {
		case "status":
			if r.Method == http.MethodPut {
				t.handleMeetingStatus(w, r, meetingIDStr, cred)
			} else {
				writeZoomError(w, http.StatusMethodNotAllowed, 405, "Method Not Allowed")
			}
		case "registrants":
			switch r.Method {
			case http.MethodGet:
				t.handleListRegistrants(w, r, meetingIDStr)
			case http.MethodPost:
				t.handleAddRegistrant(w, r, meetingIDStr, cred)
			default:
				writeZoomError(w, http.StatusMethodNotAllowed, 405, "Method Not Allowed")
			}
		case "recordings":
			switch r.Method {
			case http.MethodGet:
				t.handleGetMeetingRecordings(w, r, meetingIDStr)
			case http.MethodDelete:
				t.handleDeleteMeetingRecordings(w, r, meetingIDStr, cred)
			default:
				writeZoomError(w, http.StatusMethodNotAllowed, 405, "Method Not Allowed")
			}
		default:
			writeZoomError(w, http.StatusNotFound, 404, "Not Found")
		}
	case 4:
		switch parts[2] {
		case "registrants":
			if parts[3] == "status" {
				if r.Method == http.MethodPut {
					t.handleUpdateRegistrantsStatus(w, r, meetingIDStr, cred)
				} else {
					writeZoomError(w, http.StatusMethodNotAllowed, 405, "Method Not Allowed")
				}
			} else {
				regID := parts[3]
				switch r.Method {
				case http.MethodGet:
					t.handleGetRegistrant(w, r, meetingIDStr, regID)
				case http.MethodDelete:
					t.handleDeleteRegistrant(w, r, meetingIDStr, regID)
				default:
					writeZoomError(w, http.StatusMethodNotAllowed, 405, "Method Not Allowed")
				}
			}
		case "recordings":
			if r.Method == http.MethodDelete {
				t.handleDeleteRecordingFile(w, r, meetingIDStr, parts[3], cred)
			} else {
				writeZoomError(w, http.StatusMethodNotAllowed, 405, "Method Not Allowed")
			}
		default:
			writeZoomError(w, http.StatusNotFound, 404, "Not Found")
		}
	default:
		writeZoomError(w, http.StatusNotFound, 404, "Not Found")
	}
}

func (t *Twin) handleListUserMeetings(w http.ResponseWriter, r *http.Request, userID string, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	host, ok := t.resolveUserLocked(ctx, userID, cred)
	if !ok {
		writeZoomError(w, http.StatusNotFound, 1001, fmt.Sprintf("User does not exist: %s.", userID))
		return
	}

	recs, err := t.repo.List(ctx, kindMeeting)
	if err != nil {
		writeZoomError(w, http.StatusInternalServerError, 500, "Failed to list meetings.")
		return
	}

	typeFilter := strings.TrimSpace(strings.ToLower(r.URL.Query().Get("type")))
	meetings := make([]Meeting, 0)
	for _, rec := range recs {
		var m Meeting
		if err := json.Unmarshal(rec.Payload, &m); err != nil {
			continue
		}
		if m.HostID != host.ID && !strings.EqualFold(m.HostEmail, host.Email) {
			continue
		}
		switch typeFilter {
		case "live":
			if m.Status != "started" {
				continue
			}
		case "previous_meetings":
			if m.Status != "ended" {
				continue
			}
		case "upcoming", "upcoming_meetings":
			if m.Status == "ended" {
				continue
			}
		}
		meetings = append(meetings, m)
	}

	writeZoomList(w, r, "meetings", meetings, nil)
}

func (t *Twin) handleCreateMeeting(w http.ResponseWriter, r *http.Request, userID string, cred saasutil.Credential) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeZoomError(w, http.StatusBadRequest, 300, "Invalid JSON request body.")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	host, ok := t.resolveUserLocked(ctx, userID, cred)
	if !ok {
		writeZoomError(w, http.StatusNotFound, 1001, fmt.Sprintf("User does not exist: %s.", userID))
		return
	}

	var settings MeetingSettings
	if rawSet, exists := body["settings"]; exists && rawSet != nil {
		if b, err := json.Marshal(rawSet); err == nil {
			_ = json.Unmarshal(b, &settings)
		}
	}

	mType := intParam(body, "type", 2)
	if mType != 1 && mType != 2 && mType != 3 && mType != 8 {
		writeZoomError(w, http.StatusBadRequest, 300, "Validation Failed: type must be 1, 2, 3, or 8.")
		return
	}

	now := store.NowUTC()
	m := t.buildMeeting(
		host,
		0,
		"",
		saasutil.StringParam(body, "topic"),
		mType,
		"waiting",
		saasutil.StringParam(body, "start_time"),
		"",
		intParam(body, "duration", 60),
		saasutil.StringParam(body, "timezone"),
		saasutil.StringParam(body, "agenda"),
		saasutil.StringParam(body, "password"),
		now,
		"", "", "",
		settings,
		now,
	)

	if err := t.repo.Put(ctx, kindMeeting, formatID(m.ID), m); err != nil {
		writeZoomError(w, http.StatusInternalServerError, 500, "Failed to persist meeting.")
		return
	}

	t.dispatchWebhookEventLocked(ctx, "meeting.created", host.AccountID, m)
	saasutil.WriteJSON(w, http.StatusCreated, m)
}

func (t *Twin) getMeetingLocked(ctx context.Context, meetingIDStr string) (Meeting, bool) {
	var m Meeting
	if err := t.repo.Get(ctx, kindMeeting, strings.TrimSpace(meetingIDStr), &m); err == nil {
		return m, true
	}
	return Meeting{}, false
}

func (t *Twin) handleGetMeeting(w http.ResponseWriter, r *http.Request, meetingIDStr string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	m, ok := t.getMeetingLocked(r.Context(), meetingIDStr)
	if !ok {
		writeZoomError(w, http.StatusNotFound, 3001, fmt.Sprintf("Meeting does not exist: %s.", meetingIDStr))
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, m)
}

func (t *Twin) handleUpdateMeeting(w http.ResponseWriter, r *http.Request, meetingIDStr string, cred saasutil.Credential) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeZoomError(w, http.StatusBadRequest, 300, "Invalid JSON request body.")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	m, ok := t.getMeetingLocked(ctx, meetingIDStr)
	if !ok {
		writeZoomError(w, http.StatusNotFound, 3001, fmt.Sprintf("Meeting does not exist: %s.", meetingIDStr))
		return
	}

	if v, exists := body["topic"]; exists {
		m.Topic = strings.TrimSpace(fmt.Sprint(v))
	}
	if _, exists := body["type"]; exists {
		m.Type = intParam(body, "type", m.Type)
	}
	if v, exists := body["start_time"]; exists {
		m.StartTime = strings.TrimSpace(fmt.Sprint(v))
	}
	if _, exists := body["duration"]; exists {
		m.Duration = intParam(body, "duration", m.Duration)
	}
	if v, exists := body["timezone"]; exists {
		m.Timezone = strings.TrimSpace(fmt.Sprint(v))
	}
	if v, exists := body["agenda"]; exists {
		m.Agenda = strings.TrimSpace(fmt.Sprint(v))
	}
	if v, exists := body["password"]; exists {
		pass := strings.TrimSpace(fmt.Sprint(v))
		m.Password = pass
		m.EncryptedPassword = encryptPasscode(pass)
		m.JoinURL = fmt.Sprintf("https://zoom.%s/j/%d?pwd=%s", t.tld, m.ID, m.EncryptedPassword)
	}
	if rawSet, exists := body["settings"].(map[string]any); exists {
		mergeMeetingSettings(&m.Settings, rawSet)
	}

	if err := t.repo.Put(ctx, kindMeeting, formatID(m.ID), m); err != nil {
		writeZoomError(w, http.StatusInternalServerError, 500, "Failed to update meeting.")
		return
	}

	t.dispatchWebhookEventLocked(ctx, "meeting.updated", cred.TenantID, m)
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleDeleteMeeting(w http.ResponseWriter, r *http.Request, meetingIDStr string, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	m, ok := t.getMeetingLocked(ctx, meetingIDStr)
	if !ok {
		writeZoomError(w, http.StatusNotFound, 3001, fmt.Sprintf("Meeting does not exist: %s.", meetingIDStr))
		return
	}

	key := formatID(m.ID)
	// Keep soft-deleted copy so PUT /v2/meetings/{meetingId}/status {"action":"recover"} can restore it.
	_ = t.repo.Put(ctx, kindDeletedMeeting, key, m)
	_, _ = t.repo.Delete(ctx, kindMeeting, key)

	t.dispatchWebhookEventLocked(ctx, "meeting.deleted", cred.TenantID, m)
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleMeetingStatus(w http.ResponseWriter, r *http.Request, meetingIDStr string, cred saasutil.Credential) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeZoomError(w, http.StatusBadRequest, 300, "Invalid JSON request body.")
		return
	}

	action := strings.ToLower(saasutil.StringParam(body, "action"))
	if action != "end" && action != "recover" {
		writeZoomError(w, http.StatusBadRequest, 300, "Validation Failed: action must be 'end' or 'recover'.")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	key := strings.TrimSpace(meetingIDStr)
	acctID := cred.TenantID
	if acctID == "" {
		acctID = DefaultAccountID
	}

	if action == "recover" {
		var m Meeting
		if err := t.repo.Get(ctx, kindDeletedMeeting, key, &m); err == nil {
			m.Status = "waiting"
			m.EndTime = ""
			if err := t.repo.Put(ctx, kindMeeting, formatID(m.ID), m); err != nil {
				writeZoomError(w, http.StatusInternalServerError, 500, "Failed to recover meeting.")
				return
			}
			_, _ = t.repo.Delete(ctx, kindDeletedMeeting, key)
			t.dispatchWebhookEventLocked(ctx, "meeting.recovered", acctID, m)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if existing, ok := t.getMeetingLocked(ctx, key); ok {
			existing.Status = "waiting"
			existing.EndTime = ""
			_ = t.repo.Put(ctx, kindMeeting, formatID(existing.ID), existing)
			t.dispatchWebhookEventLocked(ctx, "meeting.recovered", acctID, existing)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeZoomError(w, http.StatusNotFound, 3001, fmt.Sprintf("Meeting does not exist: %s.", meetingIDStr))
		return
	}

	// action == "end"
	m, ok := t.getMeetingLocked(ctx, key)
	if !ok {
		writeZoomError(w, http.StatusNotFound, 3001, fmt.Sprintf("Meeting does not exist: %s.", meetingIDStr))
		return
	}

	now := store.NowUTC()
	m.Status = "ended"
	m.EndTime = now
	if err := t.repo.Put(ctx, kindMeeting, formatID(m.ID), m); err != nil {
		writeZoomError(w, http.StatusInternalServerError, 500, "Failed to end meeting.")
		return
	}

	t.dispatchWebhookEventLocked(ctx, "meeting.ended", acctID, m)

	// If auto_recording is set to cloud, synthesize a cloud recording on meeting end.
	if strings.EqualFold(m.Settings.AutoRecording, "cloud") {
		var existingRec storedRecording
		if err := t.repo.Get(ctx, kindRecording, formatID(m.ID), &existingRec); isNotFound(err) {
			rec := t.buildRecording(m.ID, m.UUID, acctID, m.HostID, m.HostEmail, m.Topic, m.Type, m.StartTime, m.Duration, "", nil, now)
			_ = t.repo.Put(ctx, kindRecording, formatID(m.ID), storedRecording{Recording: rec})
			t.dispatchWebhookEventLocked(ctx, "recording.completed", acctID, rec)
		}
	}

	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Meeting Registrants Handlers
// -----------------------------------------------------------------------------

func (t *Twin) listRegistrantsLocked(ctx context.Context, meetingID int64) ([]Registrant, error) {
	recs, err := t.repo.List(ctx, kindRegistrant)
	if err != nil {
		return nil, err
	}
	out := make([]Registrant, 0)
	for _, rec := range recs {
		var reg Registrant
		if err := json.Unmarshal(rec.Payload, &reg); err != nil {
			continue
		}
		if reg.MeetingID == meetingID {
			out = append(out, reg)
		}
	}
	return out, nil
}

func (t *Twin) handleListRegistrants(w http.ResponseWriter, r *http.Request, meetingIDStr string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	m, ok := t.getMeetingLocked(ctx, meetingIDStr)
	if !ok {
		writeZoomError(w, http.StatusNotFound, 3001, fmt.Sprintf("Meeting does not exist: %s.", meetingIDStr))
		return
	}

	regs, err := t.listRegistrantsLocked(ctx, m.ID)
	if err != nil {
		writeZoomError(w, http.StatusInternalServerError, 500, "Failed to list registrants.")
		return
	}

	statusFilter := strings.TrimSpace(strings.ToLower(r.URL.Query().Get("status")))
	filtered := make([]Registrant, 0, len(regs))
	for _, reg := range regs {
		if statusFilter != "" && !strings.EqualFold(reg.Status, statusFilter) {
			continue
		}
		filtered = append(filtered, reg)
	}

	writeZoomList(w, r, "registrants", filtered, nil)
}

func (t *Twin) handleAddRegistrant(w http.ResponseWriter, r *http.Request, meetingIDStr string, cred saasutil.Credential) {
	var body struct {
		Email           string           `json:"email"`
		FirstName       string           `json:"first_name"`
		LastName        string           `json:"last_name"`
		Org             string           `json:"org"`
		JobTitle        string           `json:"job_title"`
		Phone           string           `json:"phone"`
		Comments        string           `json:"comments"`
		CustomQuestions []CustomQuestion `json:"custom_questions"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeZoomError(w, http.StatusBadRequest, 300, "Invalid JSON request body.")
		return
	}
	body.Email = strings.TrimSpace(body.Email)
	body.FirstName = strings.TrimSpace(body.FirstName)
	if body.Email == "" || body.FirstName == "" {
		writeZoomError(w, http.StatusBadRequest, 300, "Validation Failed: email and first_name are required.")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	m, ok := t.getMeetingLocked(ctx, meetingIDStr)
	if !ok {
		writeZoomError(w, http.StatusNotFound, 3001, fmt.Sprintf("Meeting does not exist: %s.", meetingIDStr))
		return
	}

	now := store.NowUTC()
	reg := t.buildRegistrant(
		m.ID, "", body.Email, body.FirstName, strings.TrimSpace(body.LastName),
		strings.TrimSpace(body.Org), strings.TrimSpace(body.JobTitle),
		strings.TrimSpace(body.Phone), strings.TrimSpace(body.Comments),
		"", now, "", body.CustomQuestions, m.Settings.ApprovalType, now,
	)

	if err := t.repo.Put(ctx, kindRegistrant, registrantKey(m.ID, reg.ID), reg); err != nil {
		writeZoomError(w, http.StatusInternalServerError, 500, "Failed to persist registrant.")
		return
	}

	t.dispatchWebhookEventLocked(ctx, "meeting.registration_created", cred.TenantID, map[string]any{
		"id":         m.ID,
		"uuid":       m.UUID,
		"topic":      m.Topic,
		"registrant": reg,
	})

	saasutil.WriteJSON(w, http.StatusCreated, map[string]any{
		"id":            m.ID,
		"registrant_id": reg.ID,
		"topic":         m.Topic,
		"start_time":    m.StartTime,
		"join_url":      reg.JoinURL,
		"status":        reg.Status,
	})
}

func (t *Twin) handleUpdateRegistrantsStatus(w http.ResponseWriter, r *http.Request, meetingIDStr string, cred saasutil.Credential) {
	var body struct {
		Action      string `json:"action"`
		Registrants []struct {
			ID    string `json:"id"`
			Email string `json:"email"`
		} `json:"registrants"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeZoomError(w, http.StatusBadRequest, 300, "Invalid JSON request body.")
		return
	}

	action := strings.ToLower(strings.TrimSpace(body.Action))
	var newStatus, webhookEvent string
	switch action {
	case "approve":
		newStatus = "approved"
		webhookEvent = "meeting.registration_approved"
	case "deny":
		newStatus = "denied"
		webhookEvent = "meeting.registration_denied"
	case "cancel":
		newStatus = "cancelled"
		webhookEvent = "meeting.registration_cancelled"
	default:
		writeZoomError(w, http.StatusBadRequest, 300, "Validation Failed: action must be 'approve', 'deny', or 'cancel'.")
		return
	}

	if len(body.Registrants) == 0 {
		writeZoomError(w, http.StatusBadRequest, 300, "Validation Failed: registrants list is required.")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	m, ok := t.getMeetingLocked(ctx, meetingIDStr)
	if !ok {
		writeZoomError(w, http.StatusNotFound, 3001, fmt.Sprintf("Meeting does not exist: %s.", meetingIDStr))
		return
	}

	existing, err := t.listRegistrantsLocked(ctx, m.ID)
	if err != nil {
		writeZoomError(w, http.StatusInternalServerError, 500, "Failed to load registrants.")
		return
	}

	updatedCount := 0
	for _, target := range body.Registrants {
		tid := strings.TrimSpace(target.ID)
		temail := strings.TrimSpace(target.Email)
		for i := range existing {
			reg := existing[i]
			match := (tid != "" && reg.ID == tid) || (temail != "" && strings.EqualFold(reg.Email, temail))
			if !match {
				continue
			}
			reg.Status = newStatus
			if err := t.repo.Put(ctx, kindRegistrant, registrantKey(m.ID, reg.ID), reg); err != nil {
				writeZoomError(w, http.StatusInternalServerError, 500, "Failed to update registrant status.")
				return
			}
			updatedCount++
			t.dispatchWebhookEventLocked(ctx, webhookEvent, cred.TenantID, map[string]any{
				"id":         m.ID,
				"uuid":       m.UUID,
				"topic":      m.Topic,
				"registrant": reg,
			})
		}
	}

	if updatedCount == 0 {
		writeZoomError(w, http.StatusNotFound, 3001, "Registrant does not exist.")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleGetRegistrant(w http.ResponseWriter, r *http.Request, meetingIDStr, regID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	m, ok := t.getMeetingLocked(ctx, meetingIDStr)
	if !ok {
		writeZoomError(w, http.StatusNotFound, 3001, fmt.Sprintf("Meeting does not exist: %s.", meetingIDStr))
		return
	}
	var reg Registrant
	if err := t.repo.Get(ctx, kindRegistrant, registrantKey(m.ID, regID), &reg); err != nil {
		writeZoomError(w, http.StatusNotFound, 3001, "Registrant does not exist.")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, reg)
}

func (t *Twin) handleDeleteRegistrant(w http.ResponseWriter, r *http.Request, meetingIDStr, regID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	m, ok := t.getMeetingLocked(ctx, meetingIDStr)
	if !ok {
		writeZoomError(w, http.StatusNotFound, 3001, fmt.Sprintf("Meeting does not exist: %s.", meetingIDStr))
		return
	}
	deleted, err := t.repo.Delete(ctx, kindRegistrant, registrantKey(m.ID, regID))
	if err != nil || !deleted {
		writeZoomError(w, http.StatusNotFound, 3001, "Registrant does not exist.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Cloud Recordings Handlers
// -----------------------------------------------------------------------------

func (t *Twin) findRecordingLocked(ctx context.Context, meetingIDOrUUID string) (string, storedRecording, bool) {
	key := strings.TrimSpace(meetingIDOrUUID)
	var srec storedRecording
	if err := t.repo.Get(ctx, kindRecording, key, &srec); err == nil {
		return key, srec, true
	}
	recs, err := t.repo.List(ctx, kindRecording)
	if err != nil {
		return "", storedRecording{}, false
	}
	for _, r := range recs {
		var sr storedRecording
		if err := json.Unmarshal(r.Payload, &sr); err != nil {
			continue
		}
		if sr.Recording.UUID == key || formatID(sr.Recording.ID) == key {
			return r.Key, sr, true
		}
	}
	return "", storedRecording{}, false
}

func (t *Twin) handleListUserRecordings(w http.ResponseWriter, r *http.Request, userID string, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	host, ok := t.resolveUserLocked(ctx, userID, cred)
	if !ok {
		writeZoomError(w, http.StatusNotFound, 1001, fmt.Sprintf("User does not exist: %s.", userID))
		return
	}

	recs, err := t.repo.List(ctx, kindRecording)
	if err != nil {
		writeZoomError(w, http.StatusInternalServerError, 500, "Failed to list recordings.")
		return
	}

	wantTrash := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("trash")), "true")
	fromDate := strings.TrimSpace(r.URL.Query().Get("from"))
	toDate := strings.TrimSpace(r.URL.Query().Get("to"))

	out := make([]Recording, 0)
	for _, rec := range recs {
		var sr storedRecording
		if err := json.Unmarshal(rec.Payload, &sr); err != nil {
			continue
		}
		if sr.Trashed != wantTrash {
			continue
		}
		if sr.Recording.HostID != host.ID && !strings.EqualFold(sr.Recording.HostEmail, host.Email) {
			continue
		}
		if fromDate != "" && len(sr.Recording.StartTime) >= 10 && sr.Recording.StartTime[:10] < fromDate {
			continue
		}
		if toDate != "" && len(sr.Recording.StartTime) >= 10 && sr.Recording.StartTime[:10] > toDate {
			continue
		}
		out = append(out, sr.Recording)
	}

	writeZoomList(w, r, "meetings", out, map[string]any{
		"from": fromDate,
		"to":   toDate,
	})
}

func (t *Twin) handleGetMeetingRecordings(w http.ResponseWriter, r *http.Request, meetingIDStr string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	_, sr, ok := t.findRecordingLocked(r.Context(), meetingIDStr)
	if !ok || sr.Trashed {
		writeZoomError(w, http.StatusNotFound, 3301, "There is no recording for this meeting")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, sr.Recording)
}

func (t *Twin) handleDeleteMeetingRecordings(w http.ResponseWriter, r *http.Request, meetingIDStr string, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	key, sr, ok := t.findRecordingLocked(ctx, meetingIDStr)
	if !ok {
		writeZoomError(w, http.StatusNotFound, 3301, "There is no recording for this meeting")
		return
	}

	action := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("action")))
	if action == "" {
		action = "trash"
	}
	if action != "trash" && action != "delete" {
		writeZoomError(w, http.StatusBadRequest, 300, "Validation Failed: action must be 'trash' or 'delete'.")
		return
	}

	if action == "delete" {
		_, _ = t.repo.Delete(ctx, kindRecording, key)
		t.dispatchWebhookEventLocked(ctx, "recording.deleted", cred.TenantID, sr.Recording)
	} else {
		sr.Trashed = true
		sr.TrashedAt = store.NowUTC()
		_ = t.repo.Put(ctx, kindRecording, key, sr)
		t.dispatchWebhookEventLocked(ctx, "recording.trashed", cred.TenantID, sr.Recording)
	}

	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleDeleteRecordingFile(w http.ResponseWriter, r *http.Request, meetingIDStr, fileID string, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	key, sr, ok := t.findRecordingLocked(ctx, meetingIDStr)
	if !ok || sr.Trashed {
		writeZoomError(w, http.StatusNotFound, 3301, "There is no recording for this meeting")
		return
	}

	kept := make([]RecordingFile, 0, len(sr.Recording.RecordingFiles))
	var totalSize int64
	found := false
	for _, f := range sr.Recording.RecordingFiles {
		if f.ID == fileID {
			found = true
			continue
		}
		totalSize += f.FileSize
		kept = append(kept, f)
	}
	if !found {
		writeZoomError(w, http.StatusNotFound, 3301, "Recording file does not exist.")
		return
	}

	sr.Recording.RecordingFiles = kept
	sr.Recording.RecordingCount = len(kept)
	sr.Recording.TotalSize = totalSize
	_ = t.repo.Put(ctx, kindRecording, key, sr)

	t.dispatchWebhookEventLocked(ctx, "recording.deleted", cred.TenantID, sr.Recording)
	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Webinars Handlers: /v2/users/{userId}/webinars, /v2/webinars/{webinarId}
// -----------------------------------------------------------------------------

func (t *Twin) routeWebinars(w http.ResponseWriter, r *http.Request, parts []string, cred saasutil.Credential) {
	if len(parts) < 2 {
		writeZoomError(w, http.StatusNotFound, 404, "Not Found")
		return
	}
	webinarIDStr := parts[1]

	switch len(parts) {
	case 2:
		switch r.Method {
		case http.MethodGet:
			t.handleGetWebinar(w, r, webinarIDStr)
		case http.MethodPatch:
			t.handleUpdateWebinar(w, r, webinarIDStr, cred)
		case http.MethodDelete:
			t.handleDeleteWebinar(w, r, webinarIDStr, cred)
		default:
			writeZoomError(w, http.StatusMethodNotAllowed, 405, "Method Not Allowed")
		}
	case 3:
		if parts[2] == "status" && r.Method == http.MethodPut {
			t.handleWebinarStatus(w, r, webinarIDStr, cred)
			return
		}
		writeZoomError(w, http.StatusNotFound, 404, "Not Found")
	default:
		writeZoomError(w, http.StatusNotFound, 404, "Not Found")
	}
}

func (t *Twin) handleListUserWebinars(w http.ResponseWriter, r *http.Request, userID string, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	host, ok := t.resolveUserLocked(ctx, userID, cred)
	if !ok {
		writeZoomError(w, http.StatusNotFound, 1001, fmt.Sprintf("User does not exist: %s.", userID))
		return
	}

	recs, err := t.repo.List(ctx, kindWebinar)
	if err != nil {
		writeZoomError(w, http.StatusInternalServerError, 500, "Failed to list webinars.")
		return
	}

	out := make([]Webinar, 0)
	for _, rec := range recs {
		var wb Webinar
		if err := json.Unmarshal(rec.Payload, &wb); err != nil {
			continue
		}
		if wb.HostID != host.ID && !strings.EqualFold(wb.HostEmail, host.Email) {
			continue
		}
		out = append(out, wb)
	}
	writeZoomList(w, r, "webinars", out, nil)
}

func (t *Twin) handleCreateWebinar(w http.ResponseWriter, r *http.Request, userID string, cred saasutil.Credential) {
	var body Webinar
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeZoomError(w, http.StatusBadRequest, 300, "Invalid JSON request body.")
		return
	}
	if body.Type != 0 && body.Type != 5 && body.Type != 6 && body.Type != 9 {
		writeZoomError(w, http.StatusBadRequest, 300, "Validation Failed: type must be 5, 6, or 9.")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	host, ok := t.resolveUserLocked(ctx, userID, cred)
	if !ok {
		writeZoomError(w, http.StatusNotFound, 1001, fmt.Sprintf("User does not exist: %s.", userID))
		return
	}

	body.ID = 0
	body.UUID = ""
	wb := t.buildWebinar(host, body, store.NowUTC())
	if err := t.repo.Put(ctx, kindWebinar, formatID(wb.ID), wb); err != nil {
		writeZoomError(w, http.StatusInternalServerError, 500, "Failed to persist webinar.")
		return
	}

	t.dispatchWebhookEventLocked(ctx, "webinar.created", host.AccountID, wb)
	saasutil.WriteJSON(w, http.StatusCreated, wb)
}

func (t *Twin) handleGetWebinar(w http.ResponseWriter, r *http.Request, webinarIDStr string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var wb Webinar
	if err := t.repo.Get(r.Context(), kindWebinar, strings.TrimSpace(webinarIDStr), &wb); err != nil {
		writeZoomError(w, http.StatusNotFound, 3001, fmt.Sprintf("Webinar does not exist: %s.", webinarIDStr))
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, wb)
}

func (t *Twin) handleUpdateWebinar(w http.ResponseWriter, r *http.Request, webinarIDStr string, cred saasutil.Credential) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeZoomError(w, http.StatusBadRequest, 300, "Invalid JSON request body.")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	var wb Webinar
	if err := t.repo.Get(ctx, kindWebinar, strings.TrimSpace(webinarIDStr), &wb); err != nil {
		writeZoomError(w, http.StatusNotFound, 3001, fmt.Sprintf("Webinar does not exist: %s.", webinarIDStr))
		return
	}

	if v, exists := body["topic"]; exists {
		wb.Topic = strings.TrimSpace(fmt.Sprint(v))
	}
	if _, exists := body["type"]; exists {
		wb.Type = intParam(body, "type", wb.Type)
	}
	if v, exists := body["start_time"]; exists {
		wb.StartTime = strings.TrimSpace(fmt.Sprint(v))
	}
	if _, exists := body["duration"]; exists {
		wb.Duration = intParam(body, "duration", wb.Duration)
	}
	if v, exists := body["timezone"]; exists {
		wb.Timezone = strings.TrimSpace(fmt.Sprint(v))
	}
	if v, exists := body["agenda"]; exists {
		wb.Agenda = strings.TrimSpace(fmt.Sprint(v))
	}
	if v, exists := body["password"]; exists {
		wb.Password = strings.TrimSpace(fmt.Sprint(v))
	}
	if rawSet, exists := body["settings"].(map[string]any); exists {
		mergeWebinarSettings(&wb.Settings, rawSet)
	}

	if err := t.repo.Put(ctx, kindWebinar, formatID(wb.ID), wb); err != nil {
		writeZoomError(w, http.StatusInternalServerError, 500, "Failed to update webinar.")
		return
	}

	t.dispatchWebhookEventLocked(ctx, "webinar.updated", cred.TenantID, wb)
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleDeleteWebinar(w http.ResponseWriter, r *http.Request, webinarIDStr string, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	key := strings.TrimSpace(webinarIDStr)
	var wb Webinar
	if err := t.repo.Get(ctx, kindWebinar, key, &wb); err != nil {
		writeZoomError(w, http.StatusNotFound, 3001, fmt.Sprintf("Webinar does not exist: %s.", webinarIDStr))
		return
	}
	_, _ = t.repo.Delete(ctx, kindWebinar, key)
	t.dispatchWebhookEventLocked(ctx, "webinar.deleted", cred.TenantID, wb)
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleWebinarStatus(w http.ResponseWriter, r *http.Request, webinarIDStr string, cred saasutil.Credential) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeZoomError(w, http.StatusBadRequest, 300, "Invalid JSON request body.")
		return
	}
	if strings.ToLower(saasutil.StringParam(body, "action")) != "end" {
		writeZoomError(w, http.StatusBadRequest, 300, "Validation Failed: action must be 'end'.")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	key := strings.TrimSpace(webinarIDStr)
	var wb Webinar
	if err := t.repo.Get(ctx, kindWebinar, key, &wb); err != nil {
		writeZoomError(w, http.StatusNotFound, 3001, fmt.Sprintf("Webinar does not exist: %s.", webinarIDStr))
		return
	}
	wb.Status = "ended"
	_ = t.repo.Put(ctx, kindWebinar, key, wb)
	t.dispatchWebhookEventLocked(ctx, "webinar.ended", cred.TenantID, wb)
	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Webhooks Management Routes: /v2/webhooks, /v2/webhooks/{id}, /v2/webhooks/deliveries
// -----------------------------------------------------------------------------

func (t *Twin) routeWebhooks(w http.ResponseWriter, r *http.Request, parts []string, cred saasutil.Credential) {
	switch len(parts) {
	case 1:
		switch r.Method {
		case http.MethodGet:
			t.handleListWebhooks(w, r)
		case http.MethodPost:
			t.handleCreateWebhook(w, r)
		default:
			writeZoomError(w, http.StatusMethodNotAllowed, 405, "Method Not Allowed")
		}
	case 2:
		if parts[1] == "deliveries" && r.Method == http.MethodGet {
			dels, err := t.webhooks.ListDeliveries(r.Context())
			if err != nil {
				writeZoomError(w, http.StatusInternalServerError, 500, "Failed to list webhook deliveries.")
				return
			}
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{"deliveries": dels})
			return
		}
		if r.Method == http.MethodDelete {
			t.handleDeleteWebhook(w, r, parts[1])
			return
		}
		writeZoomError(w, http.StatusMethodNotAllowed, 405, "Method Not Allowed")
	default:
		writeZoomError(w, http.StatusNotFound, 404, "Not Found")
	}
}

func (t *Twin) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	recs, err := t.repo.List(r.Context(), kindWebhook)
	if err != nil {
		writeZoomError(w, http.StatusInternalServerError, 500, "Failed to list webhooks.")
		return
	}
	hooks := make([]Webhook, 0, len(recs))
	for _, rec := range recs {
		var wh Webhook
		if err := json.Unmarshal(rec.Payload, &wh); err == nil {
			hooks = append(hooks, wh)
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"webhooks": hooks})
}

func (t *Twin) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL         string   `json:"url"`
		EndpointURL string   `json:"endpoint_url"`
		Secret      string   `json:"secret"`
		SecretToken string   `json:"secret_token"`
		Events      []string `json:"events"`
		Active      *bool    `json:"active"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeZoomError(w, http.StatusBadRequest, 300, "Invalid JSON request body.")
		return
	}
	targetURL := strings.TrimSpace(body.URL)
	if targetURL == "" {
		targetURL = strings.TrimSpace(body.EndpointURL)
	}
	if targetURL == "" {
		writeZoomError(w, http.StatusBadRequest, 300, "Validation Failed: url is required.")
		return
	}
	secret := strings.TrimSpace(body.SecretToken)
	if secret == "" {
		secret = strings.TrimSpace(body.Secret)
	}
	if secret == "" {
		secret = saasutil.RandomID("zm_whsec_", 16)
	}
	events := body.Events
	if len(events) == 0 {
		events = []string{"*"}
	}
	active := true
	if body.Active != nil {
		active = *body.Active
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	wh := Webhook{
		ID:        "wh_" + saasutil.RandomID("", 8),
		URL:       targetURL,
		Secret:    secret,
		Events:    events,
		Active:    active,
		CreatedAt: store.NowUTC(),
	}
	if err := t.repo.Put(r.Context(), kindWebhook, wh.ID, wh); err != nil {
		writeZoomError(w, http.StatusInternalServerError, 500, "Failed to persist webhook.")
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, wh)
}

func (t *Twin) handleDeleteWebhook(w http.ResponseWriter, r *http.Request, hookID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	deleted, err := t.repo.Delete(r.Context(), kindWebhook, strings.TrimSpace(hookID))
	if err != nil || !deleted {
		writeZoomError(w, http.StatusNotFound, 404, fmt.Sprintf("Webhook does not exist: %s.", hookID))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Parameter & Settings Merge Helpers
// -----------------------------------------------------------------------------

func intParam(m map[string]any, key string, def int) int {
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case int64:
		return int(x)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(x)); err == nil {
			return n
		}
	}
	return def
}

func int64Param(m map[string]any, key string, def int64) int64 {
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	switch x := v.(type) {
	case float64:
		return int64(x)
	case int:
		return int64(x)
	case int64:
		return x
	case string:
		if n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64); err == nil {
			return n
		}
	}
	return def
}

func boolParam(m map[string]any, key string, def bool) bool {
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	if b, ok := v.(bool); ok {
		return b
	}
	return def
}

func mergeMeetingSettings(dst *MeetingSettings, src map[string]any) {
	if _, ok := src["host_video"]; ok {
		dst.HostVideo = boolParam(src, "host_video", dst.HostVideo)
	}
	if _, ok := src["participant_video"]; ok {
		dst.ParticipantVideo = boolParam(src, "participant_video", dst.ParticipantVideo)
	}
	if _, ok := src["join_before_host"]; ok {
		dst.JoinBeforeHost = boolParam(src, "join_before_host", dst.JoinBeforeHost)
	}
	if _, ok := src["mute_upon_entry"]; ok {
		dst.MuteUponEntry = boolParam(src, "mute_upon_entry", dst.MuteUponEntry)
	}
	if _, ok := src["waiting_room"]; ok {
		dst.WaitingRoom = boolParam(src, "waiting_room", dst.WaitingRoom)
	}
	if _, ok := src["approval_type"]; ok {
		dst.ApprovalType = intParam(src, "approval_type", dst.ApprovalType)
	}
	if _, ok := src["registration_type"]; ok {
		dst.RegistrationType = intParam(src, "registration_type", dst.RegistrationType)
	}
	if v, ok := src["audio"]; ok {
		dst.Audio = strings.TrimSpace(fmt.Sprint(v))
	}
	if v, ok := src["auto_recording"]; ok {
		dst.AutoRecording = strings.TrimSpace(fmt.Sprint(v))
	}
	if v, ok := src["alternative_hosts"]; ok {
		dst.AlternativeHosts = strings.TrimSpace(fmt.Sprint(v))
	}
	if _, ok := src["meeting_authentication"]; ok {
		dst.MeetingAuthentication = boolParam(src, "meeting_authentication", dst.MeetingAuthentication)
	}
}

func mergeWebinarSettings(dst *WebinarSettings, src map[string]any) {
	if _, ok := src["host_video"]; ok {
		dst.HostVideo = boolParam(src, "host_video", dst.HostVideo)
	}
	if _, ok := src["panelists_video"]; ok {
		dst.PanelistsVideo = boolParam(src, "panelists_video", dst.PanelistsVideo)
	}
	if _, ok := src["practice_session"]; ok {
		dst.PracticeSession = boolParam(src, "practice_session", dst.PracticeSession)
	}
	if _, ok := src["hd_video"]; ok {
		dst.HDVideo = boolParam(src, "hd_video", dst.HDVideo)
	}
	if _, ok := src["approval_type"]; ok {
		dst.ApprovalType = intParam(src, "approval_type", dst.ApprovalType)
	}
	if _, ok := src["registration_type"]; ok {
		dst.RegistrationType = intParam(src, "registration_type", dst.RegistrationType)
	}
	if v, ok := src["audio"]; ok {
		dst.Audio = strings.TrimSpace(fmt.Sprint(v))
	}
	if v, ok := src["auto_recording"]; ok {
		dst.AutoRecording = strings.TrimSpace(fmt.Sprint(v))
	}
	if _, ok := src["allow_multiple_devices"]; ok {
		dst.AllowMultipleDevices = boolParam(src, "allow_multiple_devices", dst.AllowMultipleDevices)
	}
	if v, ok := src["contact_name"]; ok {
		dst.ContactName = strings.TrimSpace(fmt.Sprint(v))
	}
	if v, ok := src["contact_email"]; ok {
		dst.ContactEmail = strings.TrimSpace(fmt.Sprint(v))
	}
}

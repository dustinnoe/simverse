package zoom

// User represents a Zoom user resource returned by /v2/users endpoints.
type User struct {
	ID                 string            `json:"id"`
	FirstName          string            `json:"first_name"`
	LastName           string            `json:"last_name"`
	DisplayName        string            `json:"display_name,omitempty"`
	Email              string            `json:"email"`
	Type               int               `json:"type"` // 1=Basic, 2=Licensed, 3=On-prem
	PMI                int64             `json:"pmi"`
	Timezone           string            `json:"timezone,omitempty"`
	Verified           int               `json:"verified"`
	Dept               string            `json:"dept,omitempty"`
	JobTitle           string            `json:"job_title,omitempty"`
	Company            string            `json:"company,omitempty"`
	Status             string            `json:"status"` // active, inactive, pending
	RoleID             string            `json:"role_id,omitempty"`
	AccountID          string            `json:"account_id,omitempty"`
	PersonalMeetingURL string            `json:"personal_meeting_url,omitempty"`
	CreatedAt          string            `json:"created_at"`
	LastLoginTime      string            `json:"last_login_time,omitempty"`
	CustomAttributes   map[string]string `json:"custom_attributes,omitempty"`
}

// MeetingSettings represents configurable Zoom meeting settings.
type MeetingSettings struct {
	HostVideo             bool   `json:"host_video"`
	ParticipantVideo      bool   `json:"participant_video"`
	JoinBeforeHost        bool   `json:"join_before_host"`
	MuteUponEntry         bool   `json:"mute_upon_entry"`
	WaitingRoom           bool   `json:"waiting_room"`
	ApprovalType          int    `json:"approval_type"` // 0=auto, 1=manual, 2=no registration required
	RegistrationType      int    `json:"registration_type,omitempty"`
	Audio                 string `json:"audio,omitempty"`
	AutoRecording         string `json:"auto_recording,omitempty"` // local, cloud, none
	AlternativeHosts      string `json:"alternative_hosts,omitempty"`
	MeetingAuthentication bool   `json:"meeting_authentication,omitempty"`
}

// Meeting represents a Zoom meeting resource returned by /v2/meetings endpoints.
type Meeting struct {
	UUID              string          `json:"uuid"`
	ID                int64           `json:"id"`
	HostID            string          `json:"host_id"`
	HostEmail         string          `json:"host_email,omitempty"`
	Topic             string          `json:"topic"`
	Type              int             `json:"type"`   // 1=Instant, 2=Scheduled, 3=Recurring no fixed time, 8=Recurring fixed time
	Status            string          `json:"status"` // waiting, started, ended
	StartTime         string          `json:"start_time,omitempty"`
	EndTime           string          `json:"end_time,omitempty"`
	Duration          int             `json:"duration"`
	Timezone          string          `json:"timezone,omitempty"`
	Agenda            string          `json:"agenda,omitempty"`
	CreatedAt         string          `json:"created_at"`
	StartURL          string          `json:"start_url,omitempty"`
	JoinURL           string          `json:"join_url"`
	RegistrationURL   string          `json:"registration_url,omitempty"`
	Password          string          `json:"password,omitempty"`
	H323Password      string          `json:"h323_password,omitempty"`
	EncryptedPassword string          `json:"encrypted_password,omitempty"`
	Settings          MeetingSettings `json:"settings"`
}

// CustomQuestion represents a custom registration question answer.
type CustomQuestion struct {
	Title string `json:"title"`
	Value string `json:"value"`
}

// Registrant represents a meeting or webinar registrant.
type Registrant struct {
	ID              string           `json:"id"`
	MeetingID       int64            `json:"meeting_id,omitempty"`
	Email           string           `json:"email"`
	FirstName       string           `json:"first_name"`
	LastName        string           `json:"last_name,omitempty"`
	Org             string           `json:"org,omitempty"`
	JobTitle        string           `json:"job_title,omitempty"`
	Phone           string           `json:"phone,omitempty"`
	Comments        string           `json:"comments,omitempty"`
	Status          string           `json:"status"` // approved, pending, denied, cancelled
	CreateTime      string           `json:"create_time"`
	JoinURL         string           `json:"join_url"`
	CustomQuestions []CustomQuestion `json:"custom_questions,omitempty"`
}

// RecordingFile represents an individual file inside a Zoom cloud recording.
type RecordingFile struct {
	ID             string `json:"id"`
	MeetingID      string `json:"meeting_id"`
	RecordingStart string `json:"recording_start"`
	RecordingEnd   string `json:"recording_end"`
	FileType       string `json:"file_type"`      // MP4, M4A, TIMELINE, TRANSCRIPT, CHAT
	FileExtension  string `json:"file_extension"` // MP4, M4A, VTT, TXT
	FileSize       int64  `json:"file_size"`
	PlayURL        string `json:"play_url,omitempty"`
	DownloadURL    string `json:"download_url,omitempty"`
	Status         string `json:"status"`         // completed
	RecordingType  string `json:"recording_type"` // shared_screen_with_speaker_view, audio_only, audio_transcript
	DeletedTime    string `json:"deleted_time,omitempty"`
}

// Recording represents a Zoom cloud recording for a meeting.
type Recording struct {
	UUID           string          `json:"uuid"`
	ID             int64           `json:"id"`
	AccountID      string          `json:"account_id"`
	HostID         string          `json:"host_id"`
	HostEmail      string          `json:"host_email,omitempty"`
	Topic          string          `json:"topic"`
	Type           int             `json:"type"`
	StartTime      string          `json:"start_time"`
	Duration       int             `json:"duration"`
	TotalSize      int64           `json:"total_size"`
	RecordingCount int             `json:"recording_count"`
	ShareURL       string          `json:"share_url,omitempty"`
	RecordingFiles []RecordingFile `json:"recording_files"`
	Trashed        bool            `json:"-"`
	TrashedAt      string          `json:"-"`
}

// storedRecording persists Recording alongside internal trash state.
type storedRecording struct {
	Recording Recording `json:"recording"`
	Trashed   bool      `json:"trashed,omitempty"`
	TrashedAt string    `json:"trashed_at,omitempty"`
}

// WebinarSettings represents configurable Zoom webinar settings.
type WebinarSettings struct {
	HostVideo            bool   `json:"host_video"`
	PanelistsVideo       bool   `json:"panelists_video"`
	PracticeSession      bool   `json:"practice_session"`
	HDVideo              bool   `json:"hd_video,omitempty"`
	ApprovalType         int    `json:"approval_type"` // 0=auto, 1=manual, 2=no registration
	RegistrationType     int    `json:"registration_type,omitempty"`
	Audio                string `json:"audio,omitempty"`
	AutoRecording        string `json:"auto_recording,omitempty"`
	AllowMultipleDevices bool   `json:"allow_multiple_devices,omitempty"`
	ContactName          string `json:"contact_name,omitempty"`
	ContactEmail         string `json:"contact_email,omitempty"`
}

// Webinar represents a Zoom webinar resource returned by /v2/webinars endpoints.
type Webinar struct {
	UUID            string          `json:"uuid"`
	ID              int64           `json:"id"`
	HostID          string          `json:"host_id"`
	HostEmail       string          `json:"host_email,omitempty"`
	Topic           string          `json:"topic"`
	Type            int             `json:"type"` // 5=Webinar, 6=Recurring no fixed time, 9=Recurring fixed time
	StartTime       string          `json:"start_time,omitempty"`
	Duration        int             `json:"duration"`
	Timezone        string          `json:"timezone,omitempty"`
	Agenda          string          `json:"agenda,omitempty"`
	CreatedAt       string          `json:"created_at"`
	StartURL        string          `json:"start_url,omitempty"`
	JoinURL         string          `json:"join_url"`
	RegistrationURL string          `json:"registration_url,omitempty"`
	Password        string          `json:"password,omitempty"`
	Status          string          `json:"status,omitempty"`
	Settings        WebinarSettings `json:"settings"`
}

// Webhook represents a Zoom event subscription configuration.
type Webhook struct {
	ID        string   `json:"id"`
	URL       string   `json:"url"`
	Secret    string   `json:"secret_token,omitempty"`
	Events    []string `json:"events"`
	Active    bool     `json:"active"`
	CreatedAt string   `json:"created_at"`
}

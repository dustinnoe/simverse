package box

import (
	"crypto/sha1"
	"encoding/hex"
	"strings"
)

const (
	// DefaultBearerToken is the built-in Box developer / OAuth 2.0 Bearer access token.
	DefaultBearerToken = "simverse_box_access_token"
	// DefaultOAuthClientID is the built-in OAuth 2.0 client_id for POST /oauth2/token.
	DefaultOAuthClientID = "simverse-box-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 client_secret for POST /oauth2/token.
	DefaultOAuthClientSecret = "simverse-box-secret"
	// DefaultWebhookPrimaryKey is the default HMAC-SHA256 primary signing key for Box webhooks.
	DefaultWebhookPrimaryKey = "simverse-box-webhook-primary-key"

	// RootFolderID is the canonical Box root folder identifier ("All Files").
	RootFolderID = "0"
	// DefaultUserID is the built-in authenticated Box enterprise user ID.
	DefaultUserID = "100001"
	// DefaultUserName is the built-in Box user display name.
	DefaultUserName = "Simverse User"

	defaultSpaceAmount   int64 = 10737418240 // 10 GiB
	defaultMaxUploadSize int64 = 5368709120  // 5 GiB
	defaultOAuthScopes         = "root_readwrite manage_webhook"
)

const (
	recordKindMeta           = "meta"
	recordKindUser           = "user"
	recordKindFolder         = "folder"
	recordKindFile           = "file"
	recordKindBlob           = "file_blob"
	recordKindCollaboration  = "collaboration"
	recordKindTask           = "task"
	recordKindTaskAssignment = "task_assignment"
	recordKindWebhook        = "webhook"
)

// twinMeta stores persisted twin-level counters and webhook signing configuration.
type twinMeta struct {
	NextID            int64  `json:"next_id"`
	WebhookPrimaryKey string `json:"webhook_primary_key,omitempty"`
}

// BoxError represents the standard Box API v2.0 JSON error envelope.
type BoxError struct {
	Type        string         `json:"type"`
	Status      int            `json:"status"`
	Code        string         `json:"code"`
	Message     string         `json:"message"`
	ContextInfo map[string]any `json:"context_info,omitempty"`
	HelpURL     string         `json:"help_url,omitempty"`
	RequestID   string         `json:"request_id,omitempty"`
}

// UserMini is the compact user representation embedded in Box objects.
type UserMini struct {
	Type  string `json:"type"`
	ID    string `json:"id"`
	Name  string `json:"name,omitempty"`
	Login string `json:"login,omitempty"`
}

// User represents a Box enterprise user resource.
type User struct {
	Type          string `json:"type"`
	ID            string `json:"id"`
	Name          string `json:"name"`
	Login         string `json:"login"`
	CreatedAt     string `json:"created_at,omitempty"`
	ModifiedAt    string `json:"modified_at,omitempty"`
	Language      string `json:"language,omitempty"`
	Timezone      string `json:"timezone,omitempty"`
	SpaceAmount   int64  `json:"space_amount"`
	SpaceUsed     int64  `json:"space_used"`
	MaxUploadSize int64  `json:"max_upload_size"`
	Status        string `json:"status"`
	Role          string `json:"role,omitempty"`
	JobTitle      string `json:"job_title,omitempty"`
	Phone         string `json:"phone,omitempty"`
	Address       string `json:"address,omitempty"`
}

func (u User) mini() UserMini {
	return UserMini{
		Type:  "user",
		ID:    u.ID,
		Name:  u.Name,
		Login: u.Login,
	}
}

// FolderMini is the compact folder reference used in parents and path_collection.
type FolderMini struct {
	Type       string  `json:"type"`
	ID         string  `json:"id"`
	SequenceID *string `json:"sequence_id"`
	ETag       *string `json:"etag"`
	Name       string  `json:"name"`
}

// PathCollection represents the ordered chain of ancestor folders from root ("0").
type PathCollection struct {
	TotalCount int          `json:"total_count"`
	Entries    []FolderMini `json:"entries"`
}

// SharedLinkPermissions controls download and preview permissions on a shared link.
type SharedLinkPermissions struct {
	CanDownload bool `json:"can_download"`
	CanPreview  bool `json:"can_preview"`
	CanEdit     bool `json:"can_edit,omitempty"`
}

// SharedLink represents a Box shared link attached to a file or folder.
type SharedLink struct {
	URL               string                 `json:"url"`
	DownloadURL       *string                `json:"download_url"`
	VanityURL         *string                `json:"vanity_url"`
	VanityName        *string                `json:"vanity_name,omitempty"`
	EffectiveAccess   string                 `json:"effective_access"`
	EffectivePerm     string                 `json:"effective_permission,omitempty"`
	IsPasswordEnabled bool                   `json:"is_password_enabled"`
	UnsharedAt        *string                `json:"unshared_at"`
	DownloadCount     int                    `json:"download_count"`
	PreviewCount      int                    `json:"preview_count"`
	Access            string                 `json:"access"`
	Permissions       *SharedLinkPermissions `json:"permissions,omitempty"`
}

// OrderEntry describes a sort order entry inside Box item collections.
type OrderEntry struct {
	By        string `json:"by"`
	Direction string `json:"direction"`
}

// ItemCollection is a paginated list of items returned inside Folder or /folders/{id}/items.
type ItemCollection struct {
	TotalCount int          `json:"total_count"`
	Entries    []ItemMini   `json:"entries"`
	Offset     int          `json:"offset"`
	Limit      int          `json:"limit"`
	Order      []OrderEntry `json:"order,omitempty"`
}

// ItemMini represents either a folder or file entry inside folder listings or collaborations.
type ItemMini struct {
	Type        string       `json:"type"`
	ID          string       `json:"id"`
	SequenceID  *string      `json:"sequence_id"`
	ETag        *string      `json:"etag"`
	Name        string       `json:"name"`
	SHA1        string       `json:"sha1,omitempty"`
	FileVersion *FileVersion `json:"file_version,omitempty"`
	Size        *int64       `json:"size,omitempty"`
	SharedLink  *SharedLink  `json:"shared_link,omitempty"`
}

// FolderRecord is the persisted form of a Box folder.
type FolderRecord struct {
	ID                string      `json:"id"`
	Name              string      `json:"name"`
	ParentID          string      `json:"parent_id"`
	Description       string      `json:"description,omitempty"`
	Sequence          int64       `json:"sequence"`
	CreatedAt         string      `json:"created_at"`
	ModifiedAt        string      `json:"modified_at"`
	CreatedBy         UserMini    `json:"created_by"`
	ModifiedBy        UserMini    `json:"modified_by"`
	OwnedBy           UserMini    `json:"owned_by"`
	SharedLink        *SharedLink `json:"shared_link,omitempty"`
	Tags              []string    `json:"tags,omitempty"`
	SyncState         string      `json:"sync_state,omitempty"`
	CanNonOwnersInv   bool        `json:"can_non_owners_invite,omitempty"`
	ItemStatus        string      `json:"item_status"`
}

// Folder is the full Box API v2.0 folder response resource.
type Folder struct {
	Type               string          `json:"type"`
	ID                 string          `json:"id"`
	SequenceID         *string         `json:"sequence_id"`
	ETag               *string         `json:"etag"`
	Name               string          `json:"name"`
	CreatedAt          string          `json:"created_at,omitempty"`
	ModifiedAt         string          `json:"modified_at,omitempty"`
	Description        string          `json:"description"`
	Size               int64           `json:"size"`
	PathCollection     PathCollection  `json:"path_collection"`
	CreatedBy          UserMini        `json:"created_by"`
	ModifiedBy         UserMini        `json:"modified_by"`
	OwnedBy            UserMini        `json:"owned_by"`
	SharedLink         *SharedLink     `json:"shared_link"`
	Parent             *FolderMini     `json:"parent"`
	ItemStatus         string          `json:"item_status"`
	Tags               []string        `json:"tags,omitempty"`
	SyncState          string          `json:"sync_state,omitempty"`
	CanNonOwnersInvite bool            `json:"can_non_owners_invite,omitempty"`
	ItemCollection     *ItemCollection `json:"item_collection,omitempty"`
}

// FileVersion represents the current version metadata of a Box file.
type FileVersion struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	SHA1 string `json:"sha1"`
}

// FileLock represents an optional lock on a Box file.
type FileLock struct {
	Type                string   `json:"type,omitempty"`
	ID                  string   `json:"id,omitempty"`
	Access              string   `json:"access,omitempty"`
	ExpiresAt           *string  `json:"expires_at,omitempty"`
	IsDownloadPrevented bool     `json:"is_download_prevented,omitempty"`
	CreatedBy           UserMini `json:"created_by,omitempty"`
	CreatedAt           string   `json:"created_at,omitempty"`
}

// FileRecord is the persisted metadata for a Box file.
type FileRecord struct {
	ID                string      `json:"id"`
	Name              string      `json:"name"`
	ParentID          string      `json:"parent_id"`
	Description       string      `json:"description,omitempty"`
	Size              int64       `json:"size"`
	SHA1              string      `json:"sha1"`
	VersionID         string      `json:"version_id"`
	VersionNumber     int         `json:"version_number"`
	Sequence          int64       `json:"sequence"`
	ContentType       string      `json:"content_type,omitempty"`
	CreatedAt         string      `json:"created_at"`
	ModifiedAt        string      `json:"modified_at"`
	ContentCreatedAt  string      `json:"content_created_at,omitempty"`
	ContentModifiedAt string      `json:"content_modified_at,omitempty"`
	CreatedBy         UserMini    `json:"created_by"`
	ModifiedBy        UserMini    `json:"modified_by"`
	OwnedBy           UserMini    `json:"owned_by"`
	SharedLink        *SharedLink `json:"shared_link,omitempty"`
	Tags              []string    `json:"tags,omitempty"`
	Lock              *FileLock   `json:"lock,omitempty"`
	ItemStatus        string      `json:"item_status"`
}

// File is the full Box API v2.0 file response resource.
type File struct {
	Type              string         `json:"type"`
	ID                string         `json:"id"`
	FileVersion       FileVersion    `json:"file_version"`
	SequenceID        *string        `json:"sequence_id"`
	ETag              *string        `json:"etag"`
	SHA1              string         `json:"sha1"`
	Name              string         `json:"name"`
	Description       string         `json:"description"`
	Size              int64          `json:"size"`
	PathCollection    PathCollection `json:"path_collection"`
	CreatedAt         string         `json:"created_at"`
	ModifiedAt        string         `json:"modified_at"`
	ContentCreatedAt  string         `json:"content_created_at,omitempty"`
	ContentModifiedAt string         `json:"content_modified_at,omitempty"`
	CreatedBy         UserMini       `json:"created_by"`
	ModifiedBy        UserMini       `json:"modified_by"`
	OwnedBy           UserMini       `json:"owned_by"`
	SharedLink        *SharedLink    `json:"shared_link"`
	Parent            *FolderMini    `json:"parent"`
	ItemStatus        string         `json:"item_status"`
	VersionNumber     string         `json:"version_number,omitempty"`
	Tags              []string       `json:"tags,omitempty"`
	Lock              *FileLock      `json:"lock,omitempty"`
}

// fileBlob stores raw file bytes in the repository.
type fileBlob struct {
	ID   string `json:"id"`
	Data []byte `json:"data"`
}

// Collaboration represents a Box collaboration granting access to a file or folder.
type Collaboration struct {
	Type           string    `json:"type"`
	ID             string    `json:"id"`
	Item           ItemMini  `json:"item"`
	AccessibleBy   *UserMini `json:"accessible_by"`
	InviteEmail    *string   `json:"invite_email"`
	Role           string    `json:"role"`
	ExpiresAt      *string   `json:"expires_at"`
	Status         string    `json:"status"`
	CreatedBy      UserMini  `json:"created_by"`
	CreatedAt      string    `json:"created_at"`
	ModifiedAt     string    `json:"modified_at"`
	AcknowledgedAt *string   `json:"acknowledged_at"`
	CanViewPath    bool      `json:"can_view_path"`
}

// TaskAssignmentCollection wraps task assignments inside a Box Task object.
type TaskAssignmentCollection struct {
	TotalCount int              `json:"total_count"`
	Entries    []TaskAssignment `json:"entries"`
}

// Task represents a Box task attached to a file.
type Task struct {
	Type                     string                   `json:"type"`
	ID                       string                   `json:"id"`
	Item                     ItemMini                 `json:"item"`
	DueAt                    *string                  `json:"due_at"`
	Action                   string                   `json:"action"`
	Message                  string                   `json:"message"`
	TaskAssignmentCollection TaskAssignmentCollection `json:"task_assignment_collection"`
	IsCompleted              bool                     `json:"is_completed"`
	CreatedBy                UserMini                 `json:"created_by"`
	CreatedAt                string                   `json:"created_at"`
	CompletionRule           string                   `json:"completion_rule"`
}

// TaskRecord is the persisted form of a Box Task (assignments are stored separately).
type TaskRecord struct {
	ID             string   `json:"id"`
	FileID         string   `json:"file_id"`
	DueAt          *string  `json:"due_at"`
	Action         string   `json:"action"`
	Message        string   `json:"message"`
	IsCompleted    bool     `json:"is_completed"`
	CreatedBy      UserMini `json:"created_by"`
	CreatedAt      string   `json:"created_at"`
	CompletionRule string   `json:"completion_rule"`
}

// TaskAssignment represents an assignment of a Box task to a user.
type TaskAssignment struct {
	Type            string   `json:"type"`
	ID              string   `json:"id"`
	Item            ItemMini `json:"item"`
	AssignedTo      UserMini `json:"assigned_to"`
	Message         string   `json:"message"`
	CompletedAt     *string  `json:"completed_at"`
	AssignedAt      string   `json:"assigned_at"`
	RemindedAt      *string  `json:"reminded_at"`
	ResolutionState string   `json:"resolution_state"`
	AssignedBy      UserMini `json:"assigned_by"`
}

// TaskAssignmentRecord is the persisted form of a Box TaskAssignment.
type TaskAssignmentRecord struct {
	ID              string   `json:"id"`
	TaskID          string   `json:"task_id"`
	FileID          string   `json:"file_id"`
	AssignedTo      UserMini `json:"assigned_to"`
	Message         string   `json:"message"`
	CompletedAt     *string  `json:"completed_at"`
	AssignedAt      string   `json:"assigned_at"`
	RemindedAt      *string  `json:"reminded_at"`
	ResolutionState string   `json:"resolution_state"`
	AssignedBy      UserMini `json:"assigned_by"`
}

// WebhookTarget identifies the file or folder monitored by a Box Webhook v2.
type WebhookTarget struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

// Webhook represents a Box Webhook v2 resource.
type Webhook struct {
	ID        string        `json:"id"`
	Type      string        `json:"type"`
	Target    WebhookTarget `json:"target"`
	CreatedBy UserMini      `json:"created_by"`
	CreatedAt string        `json:"created_at"`
	Address   string        `json:"address"`
	Triggers  []string      `json:"triggers"`
}

// WebhookRecord stores a Webhook along with its HMAC signing keys.
type WebhookRecord struct {
	Webhook
	PrimaryKey   string `json:"primary_key,omitempty"`
	SecondaryKey string `json:"secondary_key,omitempty"`
}

// WebhookMini is embedded inside outbound Box webhook event payloads.
type WebhookMini struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

// WebhookEventPayload is the official Box Webhook v2 outbound event JSON payload.
type WebhookEventPayload struct {
	Type           string         `json:"type"`
	ID             string         `json:"id"`
	CreatedAt      string         `json:"created_at"`
	Trigger        string         `json:"trigger"`
	Webhook        WebhookMini    `json:"webhook"`
	CreatedBy      UserMini       `json:"created_by"`
	Source         any            `json:"source"`
	AdditionalInfo map[string]any `json:"additional_info"`
}

var validCollaborationRoles = map[string]bool{
	"editor":             true,
	"viewer":             true,
	"previewer":          true,
	"uploader":           true,
	"previewer uploader": true,
	"viewer uploader":    true,
	"co-owner":           true,
	"owner":              true,
}

var validCollaborationStatuses = map[string]bool{
	"accepted": true,
	"pending":  true,
	"rejected": true,
}

var validTaskActions = map[string]bool{
	"review":   true,
	"complete": true,
}

var validTaskCompletionRules = map[string]bool{
	"all_assignees": true,
	"any_assignee":  true,
}

var validResolutionStates = map[string]bool{
	"completed":  true,
	"incomplete": true,
	"approved":   true,
	"rejected":   true,
}

var validSharedLinkAccess = map[string]bool{
	"open":          true,
	"company":       true,
	"collaborators": true,
}

func computeSHA1(data []byte) string {
	sum := sha1.Sum(data)
	return hex.EncodeToString(sum[:])
}

func strPtr(s string) *string {
	return &s
}

func int64Ptr(v int64) *int64 {
	return &v
}

func isResolvedState(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "approved", "rejected", "completed":
		return true
	default:
		return false
	}
}

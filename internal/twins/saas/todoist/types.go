package todoist

// Project represents a Todoist REST API v2 project object.
type Project struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	CommentCount   int     `json:"comment_count"`
	Order          int     `json:"order"`
	Color          string  `json:"color"`
	IsShared       bool    `json:"is_shared"`
	IsFavorite     bool    `json:"is_favorite"`
	ParentID       *string `json:"parent_id"`
	IsInboxProject bool    `json:"is_inbox_project"`
	IsTeamInbox    bool    `json:"is_team_inbox"`
	ViewStyle      string  `json:"view_style"`
	URL            string  `json:"url"`
}

// Section represents a Todoist REST API v2 section object.
type Section struct {
	ID        string `json:"id"`
	ProjectID string `json:"project_id"`
	Order     int    `json:"order"`
	Name      string `json:"name"`
}

// Due represents a Todoist REST API v2 task due date/time object.
type Due struct {
	String      string  `json:"string"`
	Date        string  `json:"date"`
	IsRecurring bool    `json:"is_recurring"`
	Datetime    *string `json:"datetime,omitempty"`
	Timezone    *string `json:"timezone,omitempty"`
	Lang        string  `json:"lang,omitempty"`
}

// Duration represents a Todoist REST API v2 task duration object.
type Duration struct {
	Amount int    `json:"amount"`
	Unit   string `json:"unit"`
}

// Task represents a Todoist REST API v2 task object.
type Task struct {
	ID           string    `json:"id"`
	ProjectID    string    `json:"project_id"`
	SectionID    *string   `json:"section_id"`
	Content      string    `json:"content"`
	Description  string    `json:"description"`
	IsCompleted  bool      `json:"is_completed"`
	Labels       []string  `json:"labels"`
	ParentID     *string   `json:"parent_id"`
	Order        int       `json:"order"`
	Priority     int       `json:"priority"`
	Due          *Due      `json:"due"`
	URL          string    `json:"url"`
	CommentCount int       `json:"comment_count"`
	CreatedAt    string    `json:"created_at"`
	CreatorID    string    `json:"creator_id"`
	AssigneeID   *string   `json:"assignee_id"`
	AssignerID   *string   `json:"assigner_id"`
	Duration     *Duration `json:"duration"`
}

// Label represents a Todoist REST API v2 personal label object.
type Label struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Color      string `json:"color"`
	Order      int    `json:"order"`
	IsFavorite bool   `json:"is_favorite"`
}

// Attachment represents an optional file attachment on a Todoist comment.
type Attachment struct {
	FileName     string `json:"file_name,omitempty"`
	FileType     string `json:"file_type,omitempty"`
	FileURL      string `json:"file_url,omitempty"`
	ResourceType string `json:"resource_type,omitempty"`
}

// Comment represents a Todoist REST API v2 comment on a task or project.
type Comment struct {
	ID         string      `json:"id"`
	TaskID     *string     `json:"task_id"`
	ProjectID  *string     `json:"project_id"`
	PostedAt   string      `json:"posted_at"`
	Content    string      `json:"content"`
	Attachment *Attachment `json:"attachment"`
}

// Collaborator represents a Todoist project collaborator.
type Collaborator struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

// Webhook represents a configured outbound Todoist webhook subscription.
type Webhook struct {
	ID        string   `json:"id"`
	URL       string   `json:"url"`
	Secret    string   `json:"secret,omitempty"`
	Events    []string `json:"events"`
	Active    bool     `json:"active"`
	CreatedAt string   `json:"created_at"`
}

// idempotencyEntry caches a POST response keyed by the X-Request-Id header.
type idempotencyEntry struct {
	RequestID   string `json:"request_id"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type,omitempty"`
	Body        string `json:"body,omitempty"`
	CreatedAt   string `json:"created_at"`
}

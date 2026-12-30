package clickup

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultPersonalToken is the built-in ClickUp Personal API Token (raw Authorization header).
	DefaultPersonalToken = "pk_simverse_clickup_token"
	// DefaultOAuthClientID is the built-in ClickUp OAuth 2.0 client_id.
	DefaultOAuthClientID = "simverse-clickup-client"
	// DefaultOAuthClientSecret is the built-in ClickUp OAuth 2.0 client_secret.
	DefaultOAuthClientSecret = "simverse-clickup-secret"

	// DefaultTeamID is the built-in ClickUp Workspace (team) ID when none are seeded.
	DefaultTeamID = "9001001"
	// DefaultTeamName is the built-in ClickUp Workspace name.
	DefaultTeamName = "Simverse Workspace"
	// DefaultUserID is the built-in ClickUp user numeric ID.
	DefaultUserID = 1001
	// DefaultUsername is the built-in ClickUp username.
	DefaultUsername = "Simverse User"
	// DefaultUserEmail is the built-in ClickUp user email.
	DefaultUserEmail = "simverse@example.com"

	defaultTaskPageSize = 100
)

// User represents a ClickUp user object.
type User struct {
	ID                int     `json:"id" yaml:"id"`
	Username          string  `json:"username" yaml:"username"`
	Email             string  `json:"email" yaml:"email"`
	Color             string  `json:"color" yaml:"color"`
	ProfilePicture    *string `json:"profilePicture" yaml:"profilePicture"`
	Initials          string  `json:"initials" yaml:"initials"`
	WeekStartDay      int     `json:"week_start_day,omitempty" yaml:"week_start_day,omitempty"`
	GlobalFontSupport bool    `json:"global_font_support,omitempty" yaml:"global_font_support,omitempty"`
	Timezone          string  `json:"timezone,omitempty" yaml:"timezone,omitempty"`
}

// TeamMember wraps a User in a ClickUp Workspace member list.
type TeamMember struct {
	User      User  `json:"user" yaml:"user"`
	InvitedBy *User `json:"invited_by,omitempty" yaml:"invited_by,omitempty"`
}

// Team represents a ClickUp Workspace (called "team" in API v2).
type Team struct {
	ID      string       `json:"id" yaml:"id"`
	Name    string       `json:"name" yaml:"name"`
	Color   string       `json:"color" yaml:"color"`
	Avatar  *string      `json:"avatar" yaml:"avatar"`
	Members []TeamMember `json:"members" yaml:"members"`
}

// Status represents a ClickUp status definition on a space, list, or task.
type Status struct {
	ID         string `json:"id,omitempty" yaml:"id,omitempty"`
	Status     string `json:"status" yaml:"status"`
	Type       string `json:"type" yaml:"type"`
	OrderIndex int    `json:"orderindex" yaml:"orderindex"`
	Color      string `json:"color" yaml:"color"`
}

// Space represents a ClickUp Space inside a Workspace (Team).
type Space struct {
	ID                string         `json:"id" yaml:"id"`
	TeamID            string         `json:"team_id,omitempty" yaml:"team_id,omitempty"`
	Name              string         `json:"name" yaml:"name"`
	Color             *string        `json:"color" yaml:"color"`
	Private           bool           `json:"private" yaml:"private"`
	AdminCanManage    bool           `json:"admin_can_manage" yaml:"admin_can_manage"`
	Statuses          []Status       `json:"statuses" yaml:"statuses"`
	MultipleAssignees bool           `json:"multiple_assignees" yaml:"multiple_assignees"`
	Features          map[string]any `json:"features" yaml:"features"`
	Archived          bool           `json:"archived" yaml:"archived"`
}

// SpaceRef is a compact reference to a parent Space.
type SpaceRef struct {
	ID     string `json:"id" yaml:"id"`
	Name   string `json:"name,omitempty" yaml:"name,omitempty"`
	Access bool   `json:"access,omitempty" yaml:"access,omitempty"`
}

// FolderRef is a compact reference to a parent Folder.
type FolderRef struct {
	ID     string `json:"id" yaml:"id"`
	Name   string `json:"name" yaml:"name"`
	Hidden bool   `json:"hidden" yaml:"hidden"`
	Access bool   `json:"access" yaml:"access"`
}

// ListRef is a compact reference to a parent List.
type ListRef struct {
	ID     string `json:"id" yaml:"id"`
	Name   string `json:"name,omitempty" yaml:"name,omitempty"`
	Access bool   `json:"access,omitempty" yaml:"access,omitempty"`
}

// Folder represents a ClickUp Folder inside a Space.
type Folder struct {
	ID               string   `json:"id" yaml:"id"`
	TeamID           string   `json:"team_id,omitempty" yaml:"team_id,omitempty"`
	SpaceID          string   `json:"space_id,omitempty" yaml:"space_id,omitempty"`
	Name             string   `json:"name" yaml:"name"`
	OrderIndex       int      `json:"orderindex" yaml:"orderindex"`
	OverrideStatuses bool     `json:"override_statuses" yaml:"override_statuses"`
	Hidden           bool     `json:"hidden" yaml:"hidden"`
	Space            SpaceRef `json:"space" yaml:"space"`
	TaskCount        string   `json:"task_count" yaml:"task_count"`
	Archived         bool     `json:"archived" yaml:"archived"`
	Statuses         []Status `json:"statuses" yaml:"statuses"`
	Lists            []List   `json:"lists" yaml:"lists"`
	PermissionLevel  string   `json:"permission_level" yaml:"permission_level"`
}

// ListStatus is the optional status badge on a List itself.
type ListStatus struct {
	Status    string `json:"status" yaml:"status"`
	Color     string `json:"color" yaml:"color"`
	HideLabel bool   `json:"hide_label" yaml:"hide_label"`
}

// ListPriority is the optional priority badge on a List.
type ListPriority struct {
	Priority string `json:"priority" yaml:"priority"`
	Color    string `json:"color" yaml:"color"`
}

// List represents a ClickUp List inside a Folder or directly inside a Space (folderless).
type List struct {
	ID               string        `json:"id" yaml:"id"`
	TeamID           string        `json:"team_id,omitempty" yaml:"team_id,omitempty"`
	SpaceID          string        `json:"space_id,omitempty" yaml:"space_id,omitempty"`
	FolderID         string        `json:"folder_id,omitempty" yaml:"folder_id,omitempty"`
	Name             string        `json:"name" yaml:"name"`
	OrderIndex       int           `json:"orderindex" yaml:"orderindex"`
	Content          string        `json:"content,omitempty" yaml:"content,omitempty"`
	Status           *ListStatus   `json:"status" yaml:"status"`
	Priority         *ListPriority `json:"priority" yaml:"priority"`
	Assignee         *User         `json:"assignee" yaml:"assignee"`
	TaskCount        int           `json:"task_count" yaml:"task_count"`
	DueDate          *string       `json:"due_date" yaml:"due_date"`
	DueDateTime      bool          `json:"due_date_time" yaml:"due_date_time"`
	StartDate        *string       `json:"start_date" yaml:"start_date"`
	StartDateTime    bool          `json:"start_date_time" yaml:"start_date_time"`
	Folder           FolderRef     `json:"folder" yaml:"folder"`
	Space            SpaceRef      `json:"space" yaml:"space"`
	Archived         bool          `json:"archived" yaml:"archived"`
	OverrideStatuses bool          `json:"override_statuses" yaml:"override_statuses"`
	Statuses         []Status      `json:"statuses" yaml:"statuses"`
	PermissionLevel  string        `json:"permission_level" yaml:"permission_level"`
}

// Tag represents a ClickUp task tag.
type Tag struct {
	Name    string `json:"name" yaml:"name"`
	TagFG   string `json:"tag_fg" yaml:"tag_fg"`
	TagBG   string `json:"tag_bg" yaml:"tag_bg"`
	Creator int    `json:"creator,omitempty" yaml:"creator,omitempty"`
}

// TaskPriority represents a ClickUp task priority object.
type TaskPriority struct {
	ID         string `json:"id" yaml:"id"`
	Priority   string `json:"priority" yaml:"priority"`
	Color      string `json:"color" yaml:"color"`
	OrderIndex string `json:"orderindex" yaml:"orderindex"`
}

// CustomField represents a custom field value attached to a ClickUp task.
type CustomField struct {
	ID         string         `json:"id" yaml:"id"`
	Name       string         `json:"name,omitempty" yaml:"name,omitempty"`
	Type       string         `json:"type,omitempty" yaml:"type,omitempty"`
	TypeConfig map[string]any `json:"type_config,omitempty" yaml:"type_config,omitempty"`
	Value      any            `json:"value" yaml:"value"`
}

// ChecklistItem represents an individual item inside a ClickUp task checklist.
type ChecklistItem struct {
	ID          string          `json:"id" yaml:"id"`
	Name        string          `json:"name" yaml:"name"`
	OrderIndex  int             `json:"orderindex" yaml:"orderindex"`
	Assignee    *User           `json:"assignee" yaml:"assignee"`
	GroupAssign *string         `json:"group_assignee" yaml:"group_assignee"`
	Resolved    bool            `json:"resolved" yaml:"resolved"`
	Parent      *string         `json:"parent" yaml:"parent"`
	DateCreated string          `json:"date_created" yaml:"date_created"`
	Children    []ChecklistItem `json:"children" yaml:"children"`
}

// Checklist represents a ClickUp checklist attached to a task.
type Checklist struct {
	ID          string          `json:"id" yaml:"id"`
	TaskID      string          `json:"task_id" yaml:"task_id"`
	Name        string          `json:"name" yaml:"name"`
	DateCreated string          `json:"date_created" yaml:"date_created"`
	OrderIndex  int             `json:"orderindex" yaml:"orderindex"`
	Creator     int             `json:"creator" yaml:"creator"`
	Resolved    int             `json:"resolved" yaml:"resolved"`
	Unresolved  int             `json:"unresolved" yaml:"unresolved"`
	Items       []ChecklistItem `json:"items" yaml:"items"`
}

// Task represents a ClickUp task returned by the REST API v2.
type Task struct {
	ID            string        `json:"id" yaml:"id"`
	CustomID      *string       `json:"custom_id" yaml:"custom_id"`
	Name          string        `json:"name" yaml:"name"`
	TextContent   string        `json:"text_content" yaml:"text_content"`
	Description   string        `json:"description" yaml:"description"`
	Status        Status        `json:"status" yaml:"status"`
	OrderIndex    string        `json:"orderindex" yaml:"orderindex"`
	DateCreated   string        `json:"date_created" yaml:"date_created"`
	DateUpdated   string        `json:"date_updated" yaml:"date_updated"`
	DateClosed    *string       `json:"date_closed" yaml:"date_closed"`
	DateDone      *string       `json:"date_done" yaml:"date_done"`
	Archived      bool          `json:"archived" yaml:"archived"`
	Creator       User          `json:"creator" yaml:"creator"`
	Assignees     []User        `json:"assignees" yaml:"assignees"`
	Watchers      []User        `json:"watchers" yaml:"watchers"`
	Checklists    []Checklist   `json:"checklists" yaml:"checklists"`
	Tags          []Tag         `json:"tags" yaml:"tags"`
	Parent        *string       `json:"parent" yaml:"parent"`
	Priority      *TaskPriority `json:"priority" yaml:"priority"`
	DueDate       *string       `json:"due_date" yaml:"due_date"`
	DueDateTime   bool          `json:"due_date_time,omitempty" yaml:"due_date_time,omitempty"`
	StartDate     *string       `json:"start_date" yaml:"start_date"`
	StartDateTime bool          `json:"start_date_time,omitempty" yaml:"start_date_time,omitempty"`
	TimeEstimate  *int64        `json:"time_estimate" yaml:"time_estimate"`
	CustomFields  []CustomField `json:"custom_fields" yaml:"custom_fields"`
	TeamID        string        `json:"team_id" yaml:"team_id"`
	URL           string        `json:"url" yaml:"url"`
	List          ListRef       `json:"list" yaml:"list"`
	Project       FolderRef     `json:"project" yaml:"project"`
	Folder        FolderRef     `json:"folder" yaml:"folder"`
	Space         SpaceRef      `json:"space" yaml:"space"`
}

// CommentBlock represents a rich-text segment inside a ClickUp comment.
type CommentBlock struct {
	Text string `json:"text" yaml:"text"`
}

// Comment represents a comment posted on a ClickUp task.
type Comment struct {
	ID          string         `json:"id" yaml:"id"`
	TaskID      string         `json:"task_id,omitempty" yaml:"task_id,omitempty"`
	Comment     []CommentBlock `json:"comment" yaml:"comment"`
	CommentText string         `json:"comment_text" yaml:"comment_text"`
	User        User           `json:"user" yaml:"user"`
	Resolved    bool           `json:"resolved" yaml:"resolved"`
	Assignee    *User          `json:"assignee" yaml:"assignee"`
	AssignedBy  *User          `json:"assigned_by" yaml:"assigned_by"`
	Reactions   []any          `json:"reactions" yaml:"reactions"`
	Date        string         `json:"date" yaml:"date"`
}

// WebhookHealth reports the health status of a ClickUp webhook subscription.
type WebhookHealth struct {
	Status    string `json:"status" yaml:"status"`
	FailCount int    `json:"fail_count" yaml:"fail_count"`
}

// Webhook represents a ClickUp Workspace webhook subscription.
type Webhook struct {
	ID       string        `json:"id" yaml:"id"`
	UserID   int           `json:"userid" yaml:"userid"`
	TeamID   string        `json:"team_id" yaml:"team_id"`
	Endpoint string        `json:"endpoint" yaml:"endpoint"`
	ClientID string        `json:"client_id" yaml:"client_id"`
	Events   []string      `json:"events" yaml:"events"`
	TaskID   *string       `json:"task_id" yaml:"task_id"`
	ListID   *string       `json:"list_id" yaml:"list_id"`
	FolderID *string       `json:"folder_id" yaml:"folder_id"`
	SpaceID  *string       `json:"space_id" yaml:"space_id"`
	Health   WebhookHealth `json:"health" yaml:"health"`
	Secret   string        `json:"secret" yaml:"secret"`
}

func nowMillisInt() int64 {
	return time.Now().UTC().UnixMilli()
}

func nowMillisStr() string {
	return strconv.FormatInt(nowMillisInt(), 10)
}

func defaultUser() User {
	return User{
		ID:                DefaultUserID,
		Username:          DefaultUsername,
		Email:             DefaultUserEmail,
		Color:             "#7b68ee",
		ProfilePicture:    nil,
		Initials:          "SU",
		WeekStartDay:      1,
		GlobalFontSupport: true,
		Timezone:          "UTC",
	}
}

func defaultTeam() Team {
	return Team{
		ID:     DefaultTeamID,
		Name:   DefaultTeamName,
		Color:  "#7b68ee",
		Avatar: nil,
		Members: []TeamMember{
			{User: defaultUser()},
		},
	}
}

func defaultStatuses() []Status {
	return []Status{
		{ID: "st_todo", Status: "to do", Type: "open", OrderIndex: 0, Color: "#d3d3d3"},
		{ID: "st_in_progress", Status: "in progress", Type: "custom", OrderIndex: 1, Color: "#4194f6"},
		{ID: "st_complete", Status: "complete", Type: "closed", OrderIndex: 2, Color: "#6bc950"},
	}
}

func defaultSpaceFeatures() map[string]any {
	return map[string]any{
		"due_dates":          map[string]any{"enabled": true},
		"time_tracking":      map[string]any{"enabled": true},
		"tags":               map[string]any{"enabled": true},
		"checklists":         map[string]any{"enabled": true},
		"custom_fields":      map[string]any{"enabled": true},
		"dependency_warning": map[string]any{"enabled": true},
	}
}

func makeInitials(name string) string {
	fields := strings.Fields(strings.TrimSpace(name))
	if len(fields) == 0 {
		return "CU"
	}
	if len(fields) == 1 {
		r := []rune(fields[0])
		if len(r) >= 2 {
			return strings.ToUpper(string(r[:2]))
		}
		return strings.ToUpper(string(r))
	}
	return strings.ToUpper(string([]rune(fields[0])[0]) + string([]rune(fields[len(fields)-1])[0]))
}

func resolveStatus(name string, available []Status) Status {
	clean := strings.TrimSpace(name)
	if len(available) == 0 {
		available = defaultStatuses()
	}
	if clean == "" {
		return available[0]
	}
	for _, st := range available {
		if strings.EqualFold(st.Status, clean) {
			return st
		}
	}
	lower := strings.ToLower(clean)
	stType := "custom"
	color := "#4194f6"
	switch lower {
	case "complete", "completed", "closed", "done":
		stType = "closed"
		color = "#6bc950"
	case "to do", "todo", "open":
		stType = "open"
		color = "#d3d3d3"
	}
	return Status{
		ID:         "st_" + strings.ReplaceAll(lower, " ", "_"),
		Status:     clean,
		Type:       stType,
		OrderIndex: len(available),
		Color:      color,
	}
}

func isClosedStatus(st Status) bool {
	if strings.EqualFold(st.Type, "closed") {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(st.Status)) {
	case "complete", "completed", "closed", "done":
		return true
	default:
		return false
	}
}

func priorityFromAny(raw any) (*TaskPriority, bool, error) {
	if raw == nil {
		return nil, true, nil
	}
	var level int
	switch v := raw.(type) {
	case float64:
		level = int(v)
	case int:
		level = v
	case int64:
		level = int(v)
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return nil, false, fmt.Errorf("invalid priority value")
		}
		level = int(n)
	case string:
		s := strings.ToLower(strings.TrimSpace(v))
		if s == "" {
			return nil, true, nil
		}
		switch s {
		case "1", "urgent":
			level = 1
		case "2", "high":
			level = 2
		case "3", "normal":
			level = 3
		case "4", "low":
			level = 4
		default:
			return nil, false, fmt.Errorf("invalid priority %q", v)
		}
	case map[string]any:
		if p, ok := v["id"]; ok {
			return priorityFromAny(p)
		}
		if p, ok := v["priority"]; ok {
			return priorityFromAny(p)
		}
		return nil, false, fmt.Errorf("invalid priority object")
	default:
		return nil, false, fmt.Errorf("invalid priority type")
	}

	switch level {
	case 1:
		return &TaskPriority{ID: "1", Priority: "urgent", Color: "#f50000", OrderIndex: "1"}, true, nil
	case 2:
		return &TaskPriority{ID: "2", Priority: "high", Color: "#ffcc00", OrderIndex: "2"}, true, nil
	case 3:
		return &TaskPriority{ID: "3", Priority: "normal", Color: "#6fddff", OrderIndex: "3"}, true, nil
	case 4:
		return &TaskPriority{ID: "4", Priority: "low", Color: "#d8d8d8", OrderIndex: "4"}, true, nil
	default:
		return nil, false, fmt.Errorf("priority must be between 1 and 4")
	}
}

func epochMillisPtrFromAny(raw any) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	switch v := raw.(type) {
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return nil, nil
		}
		if _, err := strconv.ParseInt(s, 10, 64); err == nil {
			return &s, nil
		}
		if ts, err := time.Parse(time.RFC3339, s); err == nil {
			ms := strconv.FormatInt(ts.UnixMilli(), 10)
			return &ms, nil
		}
		return nil, fmt.Errorf("invalid epoch millisecond timestamp %q", v)
	case float64:
		s := strconv.FormatInt(int64(v), 10)
		return &s, nil
	case int:
		s := strconv.Itoa(v)
		return &s, nil
	case int64:
		s := strconv.FormatInt(v, 10)
		return &s, nil
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return nil, err
		}
		s := strconv.FormatInt(n, 10)
		return &s, nil
	default:
		return nil, fmt.Errorf("invalid timestamp type")
	}
}

func intFromAny(raw any) (int, bool) {
	switch v := raw.(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	case json.Number:
		n, err := v.Int64()
		return int(n), err == nil
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		return n, err == nil
	default:
		return 0, false
	}
}

func int64PtrFromAny(raw any) (*int64, bool) {
	if raw == nil {
		return nil, true
	}
	switch v := raw.(type) {
	case int:
		n := int64(v)
		return &n, true
	case int64:
		n := v
		return &n, true
	case float64:
		n := int64(v)
		return &n, true
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return nil, false
		}
		return &n, true
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return nil, true
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return nil, false
		}
		return &n, true
	default:
		return nil, false
	}
}

func parseTagsAny(raw any, creatorID int) []Tag {
	if raw == nil {
		return []Tag{}
	}
	items, ok := raw.([]any)
	if !ok {
		return []Tag{}
	}
	out := make([]Tag, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, it := range items {
		var tag Tag
		switch v := it.(type) {
		case string:
			name := strings.TrimSpace(v)
			if name == "" {
				continue
			}
			tag = Tag{Name: name, TagFG: "#FFFFFF", TagBG: "#7b68ee", Creator: creatorID}
		case map[string]any:
			name, _ := v["name"].(string)
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			fg, _ := v["tag_fg"].(string)
			bg, _ := v["tag_bg"].(string)
			if fg == "" {
				fg = "#FFFFFF"
			}
			if bg == "" {
				bg = "#7b68ee"
			}
			tag = Tag{Name: name, TagFG: fg, TagBG: bg, Creator: creatorID}
		default:
			continue
		}
		key := strings.ToLower(tag.Name)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, tag)
	}
	return out
}

func parseCustomFieldsAny(raw any) []CustomField {
	if raw == nil {
		return []CustomField{}
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return []CustomField{}
	}
	var fields []CustomField
	if err := json.Unmarshal(b, &fields); err != nil {
		return []CustomField{}
	}
	if fields == nil {
		return []CustomField{}
	}
	return fields
}

func recomputeChecklistCounts(c *Checklist) {
	resolved := 0
	unresolved := 0
	for i := range c.Items {
		if c.Items[i].Children == nil {
			c.Items[i].Children = []ChecklistItem{}
		}
		if c.Items[i].Resolved {
			resolved++
		} else {
			unresolved++
		}
	}
	c.Resolved = resolved
	c.Unresolved = unresolved
	if c.Items == nil {
		c.Items = []ChecklistItem{}
	}
}

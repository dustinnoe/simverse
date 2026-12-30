package linear

import (
	"fmt"
	"strings"
)

const (
	defaultOrgID   = "00000000-0000-7000-8000-000000000001"
	defaultUserID  = "00000000-0000-7000-8000-000000000002"
	defaultTeamID  = "00000000-0000-7000-8000-000000000003"
	defaultOrgKey  = "simverse"
	defaultOrgName = "Simverse"
)

// Organization represents a Linear workspace/organization.
type Organization struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	URLKey    string `json:"urlKey"`
	LogoURL   string `json:"logoUrl,omitempty"`
	CreatedAt string `json:"createdAt"`
	UpdatedAt string `json:"updatedAt"`
}

// User represents a Linear workspace member.
type User struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	Email       string `json:"email"`
	Active      bool   `json:"active"`
	Admin       bool   `json:"admin"`
	Guest       bool   `json:"guest"`
	AvatarURL   string `json:"avatarUrl,omitempty"`
	URL         string `json:"url"`
	CreatedAt   string `json:"createdAt"`
	UpdatedAt   string `json:"updatedAt"`
}

// Team represents a Linear team (e.g. ENG) with an auto-incrementing issue counter.
type Team struct {
	ID              string `json:"id"`
	Key             string `json:"key"`
	Name            string `json:"name"`
	Description     string `json:"description,omitempty"`
	Private         bool   `json:"private"`
	NextIssueNumber int    `json:"nextIssueNumber"`
	CreatedAt       string `json:"createdAt"`
	UpdatedAt       string `json:"updatedAt"`
}

// WorkflowState represents an issue workflow state belonging to a Team.
type WorkflowState struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Type        string  `json:"type"` // triage, backlog, unstarted, started, completed, canceled
	Color       string  `json:"color"`
	Description string  `json:"description,omitempty"`
	Position    float64 `json:"position"`
	TeamID      string  `json:"teamId"`
	CreatedAt   string  `json:"createdAt"`
	UpdatedAt   string  `json:"updatedAt"`
}

// IssueLabel represents a workspace or team-scoped issue label.
type IssueLabel struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Color       string `json:"color"`
	Description string `json:"description,omitempty"`
	TeamID      string `json:"teamId,omitempty"`
	CreatedAt   string `json:"createdAt"`
	UpdatedAt   string `json:"updatedAt"`
}

// Project represents a Linear project spanning one or more teams.
type Project struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	SlugID      string   `json:"slugId"`
	State       string   `json:"state"` // backlog, planned, started, paused, completed, canceled
	Progress    float64  `json:"progress"`
	StartDate   string   `json:"startDate,omitempty"`
	TargetDate  string   `json:"targetDate,omitempty"`
	LeadID      string   `json:"leadId,omitempty"`
	TeamIDs     []string `json:"teamIds,omitempty"`
	URL         string   `json:"url"`
	ArchivedAt  string   `json:"archivedAt,omitempty"`
	CreatedAt   string   `json:"createdAt"`
	UpdatedAt   string   `json:"updatedAt"`
}

// Cycle represents a Linear time-boxed sprint/cycle belonging to a team.
type Cycle struct {
	ID          string  `json:"id"`
	Number      int     `json:"number"`
	Name        string  `json:"name,omitempty"`
	Description string  `json:"description,omitempty"`
	StartsAt    string  `json:"startsAt"`
	EndsAt      string  `json:"endsAt"`
	Progress    float64 `json:"progress"`
	TeamID      string  `json:"teamId"`
	CreatedAt   string  `json:"createdAt"`
	UpdatedAt   string  `json:"updatedAt"`
}

// Issue represents a Linear issue with a team-scoped identifier (e.g. ENG-1).
type Issue struct {
	ID          string   `json:"id"`
	Identifier  string   `json:"identifier"`
	Number      int      `json:"number"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Priority    int      `json:"priority"`
	Estimate    *float64 `json:"estimate,omitempty"`
	DueDate     string   `json:"dueDate,omitempty"`
	URL         string   `json:"url"`
	BranchName  string   `json:"branchName"`
	TeamID      string   `json:"teamId"`
	StateID     string   `json:"stateId"`
	AssigneeID  string   `json:"assigneeId,omitempty"`
	CreatorID   string   `json:"creatorId,omitempty"`
	ProjectID   string   `json:"projectId,omitempty"`
	CycleID     string   `json:"cycleId,omitempty"`
	ParentID    string   `json:"parentId,omitempty"`
	LabelIDs    []string `json:"labelIds,omitempty"`
	ArchivedAt  string   `json:"archivedAt,omitempty"`
	Trashed     bool     `json:"trashed,omitempty"`
	StartedAt   string   `json:"startedAt,omitempty"`
	CompletedAt string   `json:"completedAt,omitempty"`
	CanceledAt  string   `json:"canceledAt,omitempty"`
	CreatedAt   string   `json:"createdAt"`
	UpdatedAt   string   `json:"updatedAt"`
}

// Comment represents a comment attached to an Issue.
type Comment struct {
	ID        string `json:"id"`
	Body      string `json:"body"`
	IssueID   string `json:"issueId"`
	UserID    string `json:"userId,omitempty"`
	ParentID  string `json:"parentId,omitempty"`
	URL       string `json:"url"`
	CreatedAt string `json:"createdAt"`
	UpdatedAt string `json:"updatedAt"`
}

// Webhook represents a Linear outbound webhook subscription.
type Webhook struct {
	ID             string   `json:"id"`
	Label          string   `json:"label,omitempty"`
	URL            string   `json:"url"`
	Enabled        bool     `json:"enabled"`
	Secret         string   `json:"secret"`
	TeamID         string   `json:"teamId,omitempty"`
	AllPublicTeams bool     `json:"allPublicTeams"`
	ResourceTypes  []string `json:"resourceTypes"`
	CreatorID      string   `json:"creatorId,omitempty"`
	CreatedAt      string   `json:"createdAt"`
	UpdatedAt      string   `json:"updatedAt"`
}

func priorityLabel(priority int) string {
	switch priority {
	case 1:
		return "Urgent"
	case 2:
		return "High"
	case 3:
		return "Medium"
	case 4:
		return "Low"
	default:
		return "No priority"
	}
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
		if b.Len() >= 48 {
			break
		}
	}
	return strings.Trim(b.String(), "-")
}

func issueURL(tld, orgKey, identifier string) string {
	if orgKey == "" {
		orgKey = defaultOrgKey
	}
	return fmt.Sprintf("https://linear.%s/%s/issue/%s", tld, orgKey, identifier)
}

func projectURL(tld, orgKey, slugID string) string {
	if orgKey == "" {
		orgKey = defaultOrgKey
	}
	return fmt.Sprintf("https://linear.%s/%s/project/%s", tld, orgKey, slugID)
}

func userURL(tld, orgKey, displayName string) string {
	if orgKey == "" {
		orgKey = defaultOrgKey
	}
	slug := slugify(displayName)
	if slug == "" {
		slug = "user"
	}
	return fmt.Sprintf("https://linear.%s/%s/profiles/%s", tld, orgKey, slug)
}

func issueBranchName(identifier, title string) string {
	slug := slugify(title)
	if slug == "" {
		return strings.ToLower(identifier)
	}
	return strings.ToLower(identifier) + "-" + slug
}

func defaultWorkflowStatesForTeam(teamID, now string) []WorkflowState {
	specs := []struct {
		suffix   string
		name     string
		stType   string
		color    string
		position float64
	}{
		{"backlog", "Backlog", "backlog", "#bec2c8", 0},
		{"todo", "Todo", "unstarted", "#e2e2e2", 1},
		{"in-progress", "In Progress", "started", "#f2c94c", 2},
		{"in-review", "In Review", "started", "#5e6ad2", 3},
		{"done", "Done", "completed", "#5e6ad2", 4},
		{"canceled", "Canceled", "canceled", "#95a2b3", 5},
	}
	out := make([]WorkflowState, 0, len(specs))
	for _, s := range specs {
		out = append(out, WorkflowState{
			ID:        fmt.Sprintf("%s-state-%s", teamID, s.suffix),
			Name:      s.name,
			Type:      s.stType,
			Color:     s.color,
			Position:  s.position,
			TeamID:    teamID,
			CreatedAt: now,
			UpdatedAt: now,
		})
	}
	return out
}

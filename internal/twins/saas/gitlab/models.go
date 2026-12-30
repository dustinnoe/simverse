package gitlab

import (
	"encoding/json"
	"strings"
)

// FlexibleStrings unmarshals either a JSON array of strings or a comma-separated string.
// GitLab REST API v4 accepts comma-separated strings for labels/scopes in many endpoints,
// while JSON clients frequently pass string arrays.
type FlexibleStrings []string

func (f *FlexibleStrings) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*f = nil
		return nil
	}
	var arr []string
	if err := json.Unmarshal(data, &arr); err == nil {
		out := make([]string, 0, len(arr))
		for _, s := range arr {
			s = strings.TrimSpace(s)
			if s != "" {
				out = append(out, s)
			}
		}
		*f = out
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err != nil {
		return err
	}
	parts := strings.Split(single, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	*f = out
	return nil
}

// counters tracks monotonically increasing IDs persisted in the unified store so
// Simverse snapshots, rollbacks, and resets preserve exact ID sequences.
type counters struct {
	NextUserID     int `json:"next_user_id"`
	NextPATID      int `json:"next_pat_id"`
	NextProjectID  int `json:"next_project_id"`
	NextIssueID    int `json:"next_issue_id"`
	NextMRID       int `json:"next_mr_id"`
	NextNoteID     int `json:"next_note_id"`
	NextPipelineID int `json:"next_pipeline_id"`
	NextJobID      int `json:"next_job_id"`
	NextHookID     int `json:"next_hook_id"`
}

// User represents a GitLab user account.
type User struct {
	ID               int    `json:"id" yaml:"id"`
	Username         string `json:"username" yaml:"username"`
	Name             string `json:"name" yaml:"name"`
	Email            string `json:"email" yaml:"email"`
	State            string `json:"state" yaml:"state"`
	AvatarURL        string `json:"avatar_url,omitempty" yaml:"avatar_url,omitempty"`
	WebURL           string `json:"web_url" yaml:"web_url"`
	IsAdmin          bool   `json:"is_admin" yaml:"is_admin"`
	CanCreateGroup   bool   `json:"can_create_group" yaml:"can_create_group"`
	CanCreateProject bool   `json:"can_create_project" yaml:"can_create_project"`
	Bio              string `json:"bio,omitempty" yaml:"bio,omitempty"`
	Organization     string `json:"organization,omitempty" yaml:"organization,omitempty"`
	CreatedAt        string `json:"created_at" yaml:"created_at"`
}

// UserBasic is the compact user summary embedded in issues, merge requests, notes, and pipelines.
type UserBasic struct {
	ID       int    `json:"id"`
	Username string `json:"username"`
	Name     string `json:"name"`
	State    string `json:"state"`
	WebURL   string `json:"web_url"`
}

func (u User) Basic() UserBasic {
	return UserBasic{
		ID:       u.ID,
		Username: u.Username,
		Name:     u.Name,
		State:    u.State,
		WebURL:   u.WebURL,
	}
}

// PersonalAccessToken represents a GitLab Personal Access Token stored in persistence.
type PersonalAccessToken struct {
	ID          int      `json:"id" yaml:"id"`
	Name        string   `json:"name" yaml:"name"`
	Revoked     bool     `json:"revoked" yaml:"revoked"`
	CreatedAt   string   `json:"created_at" yaml:"created_at"`
	Description string   `json:"description,omitempty" yaml:"description,omitempty"`
	Scopes      []string `json:"scopes" yaml:"scopes"`
	UserID      int      `json:"user_id" yaml:"user_id"`
	LastUsedAt  *string  `json:"last_used_at" yaml:"last_used_at"`
	Active      bool     `json:"active" yaml:"active"`
	ExpiresAt   *string  `json:"expires_at" yaml:"expires_at"`
	Token       string   `json:"token,omitempty" yaml:"token,omitempty"`
}

// PublicView returns a copy of the PAT with the raw token stripped unless includeToken is true.
func (p PersonalAccessToken) PublicView(includeToken bool) PersonalAccessToken {
	cp := p
	if !includeToken {
		cp.Token = ""
	}
	if cp.Scopes == nil {
		cp.Scopes = []string{}
	}
	return cp
}

// ProjectNamespace represents the namespace block nested inside a GitLab Project.
type ProjectNamespace struct {
	ID       int    `json:"id" yaml:"id"`
	Name     string `json:"name" yaml:"name"`
	Path     string `json:"path" yaml:"path"`
	Kind     string `json:"kind" yaml:"kind"`
	FullPath string `json:"full_path" yaml:"full_path"`
}

// Project represents a GitLab project (repository).
type Project struct {
	ID                int              `json:"id" yaml:"id"`
	Name              string           `json:"name" yaml:"name"`
	Path              string           `json:"path" yaml:"path"`
	PathWithNamespace string           `json:"path_with_namespace" yaml:"path_with_namespace"`
	Namespace         ProjectNamespace `json:"namespace" yaml:"namespace"`
	Description       string           `json:"description" yaml:"description"`
	Visibility        string           `json:"visibility" yaml:"visibility"`
	DefaultBranch     string           `json:"default_branch" yaml:"default_branch"`
	Topics            []string         `json:"topics" yaml:"topics"`
	Archived          bool             `json:"archived" yaml:"archived"`
	WebURL            string           `json:"web_url" yaml:"web_url"`
	HTTPURLToRepo     string           `json:"http_url_to_repo" yaml:"http_url_to_repo"`
	SSHURLToRepo      string           `json:"ssh_url_to_repo" yaml:"ssh_url_to_repo"`
	OwnerID           int              `json:"owner_id,omitempty" yaml:"owner_id,omitempty"`
	CreatedAt         string           `json:"created_at" yaml:"created_at"`
	LastActivityAt    string           `json:"last_activity_at" yaml:"last_activity_at"`
	NextIssueIID      int              `json:"next_issue_iid,omitempty" yaml:"next_issue_iid,omitempty"`
	NextMRIID         int              `json:"next_mr_iid,omitempty" yaml:"next_mr_iid,omitempty"`
	NextPipelineIID   int              `json:"next_pipeline_iid,omitempty" yaml:"next_pipeline_iid,omitempty"`
}

// projectPublic omits internal sequence counters from API responses.
type projectPublic struct {
	ID                int              `json:"id"`
	Name              string           `json:"name"`
	Path              string           `json:"path"`
	PathWithNamespace string           `json:"path_with_namespace"`
	Namespace         ProjectNamespace `json:"namespace"`
	Description       string           `json:"description"`
	Visibility        string           `json:"visibility"`
	DefaultBranch     string           `json:"default_branch"`
	Topics            []string         `json:"topics"`
	Archived          bool             `json:"archived"`
	WebURL            string           `json:"web_url"`
	HTTPURLToRepo     string           `json:"http_url_to_repo"`
	SSHURLToRepo      string           `json:"ssh_url_to_repo"`
	CreatedAt         string           `json:"created_at"`
	LastActivityAt    string           `json:"last_activity_at"`
}

func (p Project) Public() projectPublic {
	topics := p.Topics
	if topics == nil {
		topics = []string{}
	}
	return projectPublic{
		ID:                p.ID,
		Name:              p.Name,
		Path:              p.Path,
		PathWithNamespace: p.PathWithNamespace,
		Namespace:         p.Namespace,
		Description:       p.Description,
		Visibility:        p.Visibility,
		DefaultBranch:     p.DefaultBranch,
		Topics:            topics,
		Archived:          p.Archived,
		WebURL:            p.WebURL,
		HTTPURLToRepo:     p.HTTPURLToRepo,
		SSHURLToRepo:      p.SSHURLToRepo,
		CreatedAt:         p.CreatedAt,
		LastActivityAt:    p.LastActivityAt,
	}
}

// Issue represents a GitLab project issue.
type Issue struct {
	ID           int         `json:"id" yaml:"id"`
	IID          int         `json:"iid" yaml:"iid"`
	ProjectID    int         `json:"project_id" yaml:"project_id"`
	Title        string      `json:"title" yaml:"title"`
	Description  string      `json:"description" yaml:"description"`
	State        string      `json:"state" yaml:"state"`
	Labels       []string    `json:"labels" yaml:"labels"`
	Author       UserBasic   `json:"author" yaml:"author"`
	Assignees    []UserBasic `json:"assignees" yaml:"assignees"`
	Assignee     *UserBasic  `json:"assignee" yaml:"assignee"`
	Confidential bool        `json:"confidential" yaml:"confidential"`
	DueDate      *string     `json:"due_date" yaml:"due_date"`
	Weight       *int        `json:"weight,omitempty" yaml:"weight,omitempty"`
	WebURL       string      `json:"web_url" yaml:"web_url"`
	CreatedAt    string      `json:"created_at" yaml:"created_at"`
	UpdatedAt    string      `json:"updated_at" yaml:"updated_at"`
	ClosedAt     *string     `json:"closed_at" yaml:"closed_at"`
}

// MRApproval wraps an approving user as GitLab returns in approved_by.
type MRApproval struct {
	User UserBasic `json:"user" yaml:"user"`
}

// MergeRequest represents a GitLab merge request.
type MergeRequest struct {
	ID                       int          `json:"id" yaml:"id"`
	IID                      int          `json:"iid" yaml:"iid"`
	ProjectID                int          `json:"project_id" yaml:"project_id"`
	Title                    string       `json:"title" yaml:"title"`
	Description              string       `json:"description" yaml:"description"`
	State                    string       `json:"state" yaml:"state"`
	SourceBranch             string       `json:"source_branch" yaml:"source_branch"`
	TargetBranch             string       `json:"target_branch" yaml:"target_branch"`
	Author                   UserBasic    `json:"author" yaml:"author"`
	Assignee                 *UserBasic   `json:"assignee" yaml:"assignee"`
	Assignees                []UserBasic  `json:"assignees" yaml:"assignees"`
	Reviewers                []UserBasic  `json:"reviewers" yaml:"reviewers"`
	Labels                   []string     `json:"labels" yaml:"labels"`
	Draft                    bool         `json:"draft" yaml:"draft"`
	WorkInProgress           bool         `json:"work_in_progress" yaml:"work_in_progress"`
	MergeStatus              string       `json:"merge_status" yaml:"merge_status"`
	DetailedMergeStatus      string       `json:"detailed_merge_status" yaml:"detailed_merge_status"`
	SHA                      string       `json:"sha" yaml:"sha"`
	MergeCommitSHA           *string      `json:"merge_commit_sha" yaml:"merge_commit_sha"`
	Squash                   bool         `json:"squash" yaml:"squash"`
	ShouldRemoveSourceBranch bool         `json:"should_remove_source_branch" yaml:"should_remove_source_branch"`
	Approved                 bool         `json:"approved" yaml:"approved"`
	ApprovedBy               []MRApproval `json:"approved_by" yaml:"approved_by"`
	MergedBy                 *UserBasic   `json:"merged_by" yaml:"merged_by"`
	MergedAt                 *string      `json:"merged_at" yaml:"merged_at"`
	ClosedBy                 *UserBasic   `json:"closed_by" yaml:"closed_by"`
	ClosedAt                 *string      `json:"closed_at" yaml:"closed_at"`
	WebURL                   string       `json:"web_url" yaml:"web_url"`
	CreatedAt                string       `json:"created_at" yaml:"created_at"`
	UpdatedAt                string       `json:"updated_at" yaml:"updated_at"`
}

// Note represents a comment on a GitLab Issue or Merge Request.
type Note struct {
	ID           int       `json:"id" yaml:"id"`
	Body         string    `json:"body" yaml:"body"`
	Author       UserBasic `json:"author" yaml:"author"`
	CreatedAt    string    `json:"created_at" yaml:"created_at"`
	UpdatedAt    string    `json:"updated_at" yaml:"updated_at"`
	System       bool      `json:"system" yaml:"system"`
	NoteableID   int       `json:"noteable_id" yaml:"noteable_id"`
	NoteableIID  int       `json:"noteable_iid" yaml:"noteable_iid"`
	NoteableType string    `json:"noteable_type" yaml:"noteable_type"`
	ProjectID    int       `json:"project_id" yaml:"project_id"`
	Confidential bool      `json:"confidential" yaml:"confidential"`
	Internal     bool      `json:"internal" yaml:"internal"`
}

// PipelineVariable represents a CI/CD pipeline input variable.
type PipelineVariable struct {
	Key          string `json:"key" yaml:"key"`
	Value        string `json:"value" yaml:"value"`
	VariableType string `json:"variable_type,omitempty" yaml:"variable_type,omitempty"`
}

// Pipeline represents a GitLab CI/CD pipeline.
type Pipeline struct {
	ID         int                `json:"id" yaml:"id"`
	IID        int                `json:"iid" yaml:"iid"`
	ProjectID  int                `json:"project_id" yaml:"project_id"`
	SHA        string             `json:"sha" yaml:"sha"`
	Ref        string             `json:"ref" yaml:"ref"`
	Status     string             `json:"status" yaml:"status"`
	Source     string             `json:"source" yaml:"source"`
	Variables  []PipelineVariable `json:"variables,omitempty" yaml:"variables,omitempty"`
	User       *UserBasic         `json:"user,omitempty" yaml:"user,omitempty"`
	WebURL     string             `json:"web_url" yaml:"web_url"`
	CreatedAt  string             `json:"created_at" yaml:"created_at"`
	UpdatedAt  string             `json:"updated_at" yaml:"updated_at"`
	StartedAt  *string            `json:"started_at" yaml:"started_at"`
	FinishedAt *string            `json:"finished_at" yaml:"finished_at"`
}

// JobPipelineRef is the compact pipeline reference embedded inside a Job response.
type JobPipelineRef struct {
	ID        int    `json:"id"`
	IID       int    `json:"iid"`
	ProjectID int    `json:"project_id"`
	SHA       string `json:"sha"`
	Ref       string `json:"ref"`
	Status    string `json:"status"`
	Source    string `json:"source"`
	WebURL    string `json:"web_url"`
}

// Job represents a CI/CD job within a GitLab pipeline.
type Job struct {
	ID           int            `json:"id" yaml:"id"`
	PipelineID   int            `json:"pipeline_id" yaml:"pipeline_id"`
	ProjectID    int            `json:"project_id" yaml:"project_id"`
	Name         string         `json:"name" yaml:"name"`
	Stage        string         `json:"stage" yaml:"stage"`
	Status       string         `json:"status" yaml:"status"`
	Ref          string         `json:"ref" yaml:"ref"`
	AllowFailure bool           `json:"allow_failure" yaml:"allow_failure"`
	User         *UserBasic     `json:"user,omitempty" yaml:"user,omitempty"`
	Pipeline     JobPipelineRef `json:"pipeline" yaml:"pipeline"`
	WebURL       string         `json:"web_url" yaml:"web_url"`
	CreatedAt    string         `json:"created_at" yaml:"created_at"`
	StartedAt    *string        `json:"started_at" yaml:"started_at"`
	FinishedAt   *string        `json:"finished_at" yaml:"finished_at"`
	Duration     *float64       `json:"duration" yaml:"duration"`
}

// ProjectHook represents a GitLab project webhook subscription.
type ProjectHook struct {
	ID                       int    `json:"id" yaml:"id"`
	ProjectID                int    `json:"project_id" yaml:"project_id"`
	URL                      string `json:"url" yaml:"url"`
	Name                     string `json:"name,omitempty" yaml:"name,omitempty"`
	Description              string `json:"description,omitempty" yaml:"description,omitempty"`
	PushEvents               bool   `json:"push_events" yaml:"push_events"`
	IssuesEvents             bool   `json:"issues_events" yaml:"issues_events"`
	ConfidentialIssuesEvents bool   `json:"confidential_issues_events" yaml:"confidential_issues_events"`
	MergeRequestsEvents      bool   `json:"merge_requests_events" yaml:"merge_requests_events"`
	TagPushEvents            bool   `json:"tag_push_events" yaml:"tag_push_events"`
	NoteEvents               bool   `json:"note_events" yaml:"note_events"`
	JobEvents                bool   `json:"job_events" yaml:"job_events"`
	PipelineEvents           bool   `json:"pipeline_events" yaml:"pipeline_events"`
	EnableSSLVerification    bool   `json:"enable_ssl_verification" yaml:"enable_ssl_verification"`
	Token                    string `json:"token,omitempty" yaml:"token,omitempty"`
	CreatedAt                string `json:"created_at" yaml:"created_at"`
}

// PublicView returns a ProjectHook with the secret Token omitted, matching GitLab REST API v4.
func (h ProjectHook) PublicView() ProjectHook {
	cp := h
	cp.Token = ""
	return cp
}

package vercel

import (
	"regexp"
	"strings"
	"time"
)

const (
	// DefaultAccessToken is the built-in Bearer token accepted by the Vercel twin.
	DefaultAccessToken = "simverse_vercel_access_token"
	// DefaultOAuthClientID is the built-in OAuth 2.0 integration client ID.
	DefaultOAuthClientID = "simverse-vercel-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 integration client secret.
	DefaultOAuthClientSecret = "simverse-vercel-secret"

	defaultUserID       = "usr_simverse_default"
	defaultUsername     = "simverse"
	defaultUserFullName = "Simverse Admin"
	defaultUserEmail    = "admin@simverse.local"
	defaultRegion       = "iad1"

	kindUser       = "user"
	kindTeam       = "team"
	kindProject    = "project"
	kindEnvVar     = "env_var"
	kindDomain     = "domain"
	kindDeployment = "deployment"
	kindWebhook    = "webhook"
)

// ErrorDetail represents the inner Vercel error object.
type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ErrorResponse represents Vercel's standard JSON error envelope.
type ErrorResponse struct {
	Error ErrorDetail `json:"error"`
}

// Pagination represents Vercel's list pagination metadata.
type Pagination struct {
	Count int    `json:"count"`
	Next  *int64 `json:"next"`
	Prev  *int64 `json:"prev"`
}

// User represents a Vercel user account returned by GET /v2/user.
type User struct {
	ID            string  `json:"id"`
	UID           string  `json:"uid"`
	Email         string  `json:"email"`
	Name          string  `json:"name"`
	Username      string  `json:"username"`
	Avatar        *string `json:"avatar"`
	DefaultTeamID *string `json:"defaultTeamId"`
	CreatedAt     int64   `json:"createdAt"`
}

// Team represents a Vercel team workspace for ?teamId= and ?slug= scoping.
type Team struct {
	ID        string `json:"id"`
	Slug      string `json:"slug"`
	Name      string `json:"name"`
	CreatorID string `json:"creatorId,omitempty"`
	CreatedAt int64  `json:"createdAt"`
	UpdatedAt int64  `json:"updatedAt"`
}

// GitRepository links a Vercel project to a Git repository.
type GitRepository struct {
	Type string `json:"type"`
	Repo string `json:"repo"`
}

// Project represents a Vercel project (/v9/projects, /v10/projects).
type Project struct {
	ID                       string         `json:"id"`
	Name                     string         `json:"name"`
	AccountID                string         `json:"accountId"`
	TeamID                   string         `json:"teamId,omitempty"`
	TeamSlug                 string         `json:"-"`
	Framework                *string        `json:"framework"`
	BuildCommand             *string        `json:"buildCommand"`
	DevCommand               *string        `json:"devCommand"`
	InstallCommand           *string        `json:"installCommand"`
	OutputDirectory          *string        `json:"outputDirectory"`
	RootDirectory            *string        `json:"rootDirectory"`
	NodeVersion              string         `json:"nodeVersion"`
	PublicSource             *bool          `json:"publicSource"`
	ServerlessFunctionRegion string         `json:"serverlessFunctionRegion,omitempty"`
	GitRepository            *GitRepository `json:"gitRepository,omitempty"`
	CreatedAt                int64          `json:"createdAt"`
	UpdatedAt                int64          `json:"updatedAt"`
}

// EnvVar represents a Vercel project environment variable.
type EnvVar struct {
	ID        string   `json:"id"`
	ProjectID string   `json:"projectId,omitempty"`
	TeamID    string   `json:"teamId,omitempty"`
	TeamSlug  string   `json:"-"`
	Key       string   `json:"key"`
	Value     string   `json:"value"`
	Type      string   `json:"type"`
	Target    []string `json:"target"`
	GitBranch string   `json:"gitBranch,omitempty"`
	Comment   string   `json:"comment,omitempty"`
	CreatedAt int64    `json:"createdAt"`
	UpdatedAt int64    `json:"updatedAt"`
}

// ProjectDomain represents a domain attached to a Vercel project.
type ProjectDomain struct {
	Name               string  `json:"name"`
	ApexName           string  `json:"apexName"`
	ProjectID          string  `json:"projectId"`
	TeamID             string  `json:"teamId,omitempty"`
	TeamSlug           string  `json:"-"`
	Redirect           *string `json:"redirect"`
	RedirectStatusCode *int    `json:"redirectStatusCode"`
	GitBranch          *string `json:"gitBranch"`
	Verified           bool    `json:"verified"`
	CreatedAt          int64   `json:"createdAt"`
	UpdatedAt          int64   `json:"updatedAt"`
}

// DeploymentCreator identifies the user who created a deployment.
type DeploymentCreator struct {
	UID      string `json:"uid"`
	Email    string `json:"email,omitempty"`
	Username string `json:"username,omitempty"`
}

// Deployment represents a Vercel deployment (/v6/deployments, /v13/deployments).
type Deployment struct {
	ID           string            `json:"id"`
	UID          string            `json:"uid"`
	Name         string            `json:"name"`
	ProjectID    string            `json:"projectId,omitempty"`
	AccountID    string            `json:"accountId,omitempty"`
	TeamID       string            `json:"teamId,omitempty"`
	TeamSlug     string            `json:"-"`
	URL          string            `json:"url"`
	InspectorURL string            `json:"inspectorUrl,omitempty"`
	Target       string            `json:"target,omitempty"`
	ReadyState   string            `json:"readyState"`
	State        string            `json:"state"`
	Status       string            `json:"status"`
	Type         string            `json:"type"`
	Regions      []string          `json:"regions,omitempty"`
	Alias        []string          `json:"alias,omitempty"`
	Meta         map[string]string `json:"meta,omitempty"`
	GitSource    map[string]any    `json:"gitSource,omitempty"`
	Creator      DeploymentCreator `json:"creator"`
	Created      int64             `json:"created"`
	CreatedAt    int64             `json:"createdAt"`
	BuildingAt   int64             `json:"buildingAt,omitempty"`
	Ready        int64             `json:"ready,omitempty"`
	CanceledAt   int64             `json:"canceledAt,omitempty"`
}

// Webhook represents a Vercel webhook subscription (/v1/webhooks).
type Webhook struct {
	ID         string   `json:"id"`
	URL        string   `json:"url"`
	Events     []string `json:"events"`
	ProjectIDs []string `json:"projectIds,omitempty"`
	OwnerID    string   `json:"ownerId"`
	TeamID     string   `json:"teamId,omitempty"`
	TeamSlug   string   `json:"-"`
	Secret     string   `json:"secret,omitempty"`
	CreatedAt  int64    `json:"createdAt"`
	UpdatedAt  int64    `json:"updatedAt"`
}

// WebhookEventEnvelope matches Vercel's outbound webhook payload structure.
type WebhookEventEnvelope struct {
	ID        string         `json:"id"`
	Type      string         `json:"type"`
	CreatedAt int64          `json:"createdAt"`
	Region    string         `json:"region"`
	Payload   map[string]any `json:"payload"`
}

var nonSlugChars = regexp.MustCompile(`[^a-z0-9-]+`)

func nowMilli() int64 {
	return time.Now().UTC().UnixMilli()
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = nonSlugChars.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if s == "" {
		return "app"
	}
	return s
}

func apexDomain(domain string) string {
	domain = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(domain, ".")))
	parts := strings.Split(domain, ".")
	if len(parts) <= 2 {
		return domain
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

func validEnvType(t string) bool {
	switch t {
	case "plain", "encrypted", "secret", "sensitive", "system":
		return true
	default:
		return false
	}
}

func validEnvTarget(t string) bool {
	switch t {
	case "production", "preview", "development":
		return true
	default:
		return false
	}
}

func slicesOverlap(a, b []string) bool {
	set := make(map[string]bool, len(a))
	for _, x := range a {
		set[x] = true
	}
	for _, y := range b {
		if set[y] {
			return true
		}
	}
	return false
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func domainRecordKey(projectID, domain string) string {
	return projectID + "::" + strings.ToLower(strings.TrimSpace(domain))
}

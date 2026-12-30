package zendesk

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Default built-in credentials for the Zendesk SaaS twin.
const (
	DefaultAdminLocalPart    = "admin@acme."
	DefaultAPIToken          = "simverse_zendesk_api_token"
	DefaultPassword          = "simverse-password"
	DefaultOAuthToken        = "simverse_zendesk_oauth_token"
	DefaultOAuthClientID     = "simverse-zendesk-client"
	DefaultOAuthClientSecret = "simverse-zendesk-secret"
	DefaultOAuthScope        = "read write"
	DefaultWebhookSecret     = "simverse-zendesk-webhook-secret"
	DefaultAdminUserID       = int64(1)
)

// Exact Zendesk 401 authentication error message.
const errAuthFailed = "Couldn't authenticate you"

// Repository record kinds persisted under twin namespace "zendesk".
const (
	kindCounters     = "counters"
	kindUser         = "user"
	kindOrganization = "organization"
	kindTicket       = "ticket"
	kindComment      = "comment"
	kindWebhook      = "webhook"
)

// Counters tracks monotonically increasing numeric IDs for Zendesk resources.
type Counters struct {
	NextUserID    int64 `json:"next_user_id"`
	NextOrgID     int64 `json:"next_org_id"`
	NextTicketID  int64 `json:"next_ticket_id"`
	NextCommentID int64 `json:"next_comment_id"`
}

func defaultCounters() Counters {
	return Counters{
		NextUserID:    1001,
		NextOrgID:     2001,
		NextTicketID:  1,
		NextCommentID: 10001,
	}
}

// Organization represents a Zendesk Support organization.
type Organization struct {
	ID                 int64          `json:"id"`
	URL                string         `json:"url"`
	ExternalID         string         `json:"external_id,omitempty"`
	Name               string         `json:"name"`
	CreatedAt          string         `json:"created_at"`
	UpdatedAt          string         `json:"updated_at"`
	DomainNames        []string       `json:"domain_names"`
	Details            string         `json:"details"`
	Notes              string         `json:"notes"`
	GroupID            *int64         `json:"group_id"`
	SharedTickets      bool           `json:"shared_tickets"`
	SharedComments     bool           `json:"shared_comments"`
	Tags               []string       `json:"tags"`
	OrganizationFields map[string]any `json:"organization_fields,omitempty"`
}

// User represents a Zendesk Support user (end-user, agent, or admin).
type User struct {
	ID             int64          `json:"id"`
	URL            string         `json:"url"`
	Name           string         `json:"name"`
	Email          string         `json:"email"`
	CreatedAt      string         `json:"created_at"`
	UpdatedAt      string         `json:"updated_at"`
	TimeZone       string         `json:"time_zone"`
	Locale         string         `json:"locale"`
	Phone          string         `json:"phone,omitempty"`
	OrganizationID *int64         `json:"organization_id"`
	Role           string         `json:"role"`
	Verified       bool           `json:"verified"`
	Active         bool           `json:"active"`
	Suspended      bool           `json:"suspended"`
	ExternalID     string         `json:"external_id,omitempty"`
	Tags           []string       `json:"tags"`
	Notes          string         `json:"notes,omitempty"`
	Details        string         `json:"details,omitempty"`
	UserFields     map[string]any `json:"user_fields,omitempty"`
}

// CustomField represents a Zendesk custom ticket field value.
type CustomField struct {
	ID    int64 `json:"id"`
	Value any   `json:"value"`
}

// Ticket represents a Zendesk Support ticket.
type Ticket struct {
	ID             int64         `json:"id"`
	URL            string        `json:"url"`
	ExternalID     string        `json:"external_id,omitempty"`
	Type           string        `json:"type,omitempty"`
	Subject        string        `json:"subject"`
	RawSubject     string        `json:"raw_subject,omitempty"`
	Description    string        `json:"description"`
	Priority       string        `json:"priority,omitempty"`
	Status         string        `json:"status"`
	Recipient      string        `json:"recipient,omitempty"`
	RequesterID    int64         `json:"requester_id"`
	SubmitterID    int64         `json:"submitter_id"`
	AssigneeID     *int64        `json:"assignee_id"`
	OrganizationID *int64        `json:"organization_id"`
	GroupID        *int64        `json:"group_id"`
	Tags           []string      `json:"tags"`
	CustomFields   []CustomField `json:"custom_fields"`
	CreatedAt      string        `json:"created_at"`
	UpdatedAt      string        `json:"updated_at"`
}

// Via captures the channel metadata for a Zendesk ticket comment.
type Via struct {
	Channel string `json:"channel"`
}

// TicketComment represents a public reply or internal note on a Zendesk ticket.
type TicketComment struct {
	ID        int64  `json:"id"`
	TicketID  int64  `json:"-"`
	Type      string `json:"type"`
	AuthorID  int64  `json:"author_id"`
	Body      string `json:"body"`
	HTMLBody  string `json:"html_body,omitempty"`
	PlainBody string `json:"plain_body,omitempty"`
	Public    bool   `json:"public"`
	CreatedAt string `json:"created_at"`
	Via       *Via   `json:"via,omitempty"`
}

// persistedComment wraps TicketComment with TicketID serialized so comments persist cleanly.
type persistedComment struct {
	TicketID int64         `json:"ticket_id"`
	Comment  TicketComment `json:"comment"`
}

// Webhook represents a Zendesk outbound webhook configuration.
type Webhook struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Description   string            `json:"description,omitempty"`
	Endpoint      string            `json:"endpoint"`
	HTTPMethod    string            `json:"http_method"`
	RequestFormat string            `json:"request_format"`
	Status        string            `json:"status"`
	Subscriptions []string          `json:"subscriptions"`
	SigningSecret string            `json:"signing_secret,omitempty"`
	CustomHeaders map[string]string `json:"custom_headers,omitempty"`
	CreatedAt     string            `json:"created_at"`
	CreatedBy     string            `json:"created_by,omitempty"`
	UpdatedAt     string            `json:"updated_at"`
	UpdatedBy     string            `json:"updated_by,omitempty"`
}

// Validation helpers for Zendesk enums.

var validTicketStatuses = map[string]int{
	"new":     1,
	"open":    2,
	"pending": 3,
	"hold":    4,
	"solved":  5,
	"closed":  6,
}

var validTicketPriorities = map[string]int{
	"low":    1,
	"normal": 2,
	"high":   3,
	"urgent": 4,
}

var validTicketTypes = map[string]bool{
	"problem":  true,
	"incident": true,
	"question": true,
	"task":     true,
}

var validUserRoles = map[string]bool{
	"end-user": true,
	"agent":    true,
	"admin":    true,
}

var validWebhookMethods = map[string]bool{
	"GET":    true,
	"POST":   true,
	"PUT":    true,
	"PATCH":  true,
	"DELETE": true,
}

var validWebhookFormats = map[string]bool{
	"json":            true,
	"xml":             true,
	"form_encoded":    true,
}

var validWebhookStatuses = map[string]bool{
	"active":   true,
	"inactive": true,
}

func isValidTicketStatus(s string) bool {
	_, ok := validTicketStatuses[strings.ToLower(strings.TrimSpace(s))]
	return ok
}

func isValidTicketPriority(p string) bool {
	p = strings.ToLower(strings.TrimSpace(p))
	if p == "" {
		return true
	}
	_, ok := validTicketPriorities[p]
	return ok
}

func isValidTicketType(tp string) bool {
	tp = strings.ToLower(strings.TrimSpace(tp))
	if tp == "" {
		return true
	}
	return validTicketTypes[tp]
}

func isValidUserRole(role string) bool {
	return validUserRoles[strings.ToLower(strings.TrimSpace(role))]
}

// Error writers matching Zendesk REST API v2 conventions.

func writeAuthError(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="Web Password"`)
	saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
		"error": errAuthFailed,
	})
}

func writeNotFound(w http.ResponseWriter) {
	saasutil.WriteJSON(w, http.StatusNotFound, map[string]any{
		"error":       "RecordNotFound",
		"description": "Not found",
	})
}

func writeBadRequest(w http.ResponseWriter, msg string) {
	saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
		"error":       "InvalidRequest",
		"description": msg,
	})
}

func writeValidationError(w http.ResponseWriter, field, code, description string) {
	saasutil.WriteJSON(w, http.StatusUnprocessableEntity, map[string]any{
		"error":       "RecordInvalid",
		"description": "Record validation errors",
		"details": map[string]any{
			field: []map[string]any{
				{
					"description": description,
					"error":       code,
				},
			},
		},
	})
}

func normalizeTags(tags []string) []string {
	if len(tags) == 0 {
		return []string{}
	}
	seen := make(map[string]bool, len(tags))
	out := make([]string, 0, len(tags))
	for _, raw := range tags {
		tag := strings.ToLower(strings.TrimSpace(raw))
		if tag == "" || seen[tag] {
			continue
		}
		seen[tag] = true
		out = append(out, tag)
	}
	return out
}

func normalizeStringSlice(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func commentKey(ticketID, commentID int64) string {
	return fmt.Sprintf("%012d:%012d", ticketID, commentID)
}

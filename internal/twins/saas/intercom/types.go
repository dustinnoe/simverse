package intercom

import (
	"encoding/json"
	"strings"
)

// flexString accepts either a JSON string or JSON number (Intercom SDKs send some IDs as ints or strings).
type flexString string

func (f *flexString) UnmarshalJSON(b []byte) error {
	trimmed := strings.TrimSpace(string(b))
	if trimmed == "" || trimmed == "null" {
		*f = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*f = flexString(s)
		return nil
	}
	var num json.Number
	if err := json.Unmarshal(b, &num); err == nil {
		*f = flexString(num.String())
		return nil
	}
	return json.Unmarshal(b, &s)
}

func (f flexString) String() string {
	return strings.TrimSpace(string(f))
}

// WorkspaceApp represents the Intercom workspace metadata embedded in GET /me.
type WorkspaceApp struct {
	Type                 string `json:"type"`
	IDCode               string `json:"id_code"`
	Name                 string `json:"name"`
	CreatedAt            int64  `json:"created_at"`
	Secure               bool   `json:"secure"`
	IdentityVerification bool   `json:"identity_verification"`
	Timezone             string `json:"timezone"`
	Region               string `json:"region"`
}

// Avatar represents an Intercom admin avatar object.
type Avatar struct {
	Type     string `json:"type"`
	ImageURL string `json:"image_url"`
}

// Admin represents an Intercom workspace administrator / teammate.
type Admin struct {
	Type             string   `json:"type"`
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Email            string   `json:"email"`
	JobTitle         string   `json:"job_title,omitempty"`
	AwayModeEnabled  bool     `json:"away_mode_enabled"`
	AwayModeReassign bool     `json:"away_mode_reassign"`
	HasInboxSeat     bool     `json:"has_inbox_seat"`
	TeamIDs          []string `json:"team_ids"`
	EmailVerified    bool     `json:"email_verified,omitempty"`
	Avatar           *Avatar  `json:"avatar,omitempty"`
}

// MeResponse represents the GET /me Intercom response payload.
type MeResponse struct {
	Type          string       `json:"type"`
	ID            string       `json:"id"`
	Email         string       `json:"email"`
	Name          string       `json:"name"`
	EmailVerified bool         `json:"email_verified"`
	App           WorkspaceApp `json:"app"`
	Avatar        Avatar       `json:"avatar"`
	HasInboxSeat  bool         `json:"has_inbox_seat"`
}

// Tag represents an Intercom tag.
type Tag struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Name string `json:"name"`
}

// CompanyPlan represents a subscription plan attached to a company.
type CompanyPlan struct {
	Type string `json:"type"`
	ID   string `json:"id,omitempty"`
	Name string `json:"name"`
}

// CompanyRecord is the persisted representation of an Intercom company.
type CompanyRecord struct {
	ID               string         `json:"id"`
	CompanyID        string         `json:"company_id"`
	AppID            string         `json:"app_id"`
	Name             string         `json:"name"`
	CreatedAt        int64          `json:"created_at"`
	UpdatedAt        int64          `json:"updated_at"`
	RemoteCreatedAt  int64          `json:"remote_created_at,omitempty"`
	MonthlySpend     int64          `json:"monthly_spend"`
	SessionCount     int64          `json:"session_count"`
	Size             int            `json:"size,omitempty"`
	Website          string         `json:"website,omitempty"`
	Industry         string         `json:"industry,omitempty"`
	Plan             *CompanyPlan   `json:"plan,omitempty"`
	CustomAttributes map[string]any `json:"custom_attributes,omitempty"`
	TagIDs           []string       `json:"tag_ids,omitempty"`
}

// ContactRecord is the persisted representation of an Intercom contact (user or lead).
type ContactRecord struct {
	ID                      string         `json:"id"`
	WorkspaceID             string         `json:"workspace_id"`
	ExternalID              string         `json:"external_id,omitempty"`
	Role                    string         `json:"role"`
	Email                   string         `json:"email,omitempty"`
	Phone                   string         `json:"phone,omitempty"`
	Name                    string         `json:"name,omitempty"`
	Avatar                  string         `json:"avatar,omitempty"`
	OwnerID                 string         `json:"owner_id,omitempty"`
	CreatedAt               int64          `json:"created_at"`
	UpdatedAt               int64          `json:"updated_at"`
	SignedUpAt              int64          `json:"signed_up_at,omitempty"`
	LastSeenAt              int64          `json:"last_seen_at,omitempty"`
	UnsubscribedFromEmails  bool           `json:"unsubscribed_from_emails"`
	CustomAttributes        map[string]any `json:"custom_attributes,omitempty"`
	TagIDs                  []string       `json:"tag_ids,omitempty"`
	CompanyIDs              []string       `json:"company_ids,omitempty"`
}

// AuthorRef represents an Intercom author reference on a conversation source or part.
type AuthorRef struct {
	Type  string `json:"type"`
	ID    string `json:"id"`
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
}

// AssigneeRef represents the target of an assignment conversation part.
type AssigneeRef struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// ConversationSource represents the originating message of a conversation.
type ConversationSource struct {
	Type        string    `json:"type"`
	ID          string    `json:"id"`
	DeliveredAs string    `json:"delivered_as"`
	Subject     string    `json:"subject"`
	Body        string    `json:"body"`
	Author      AuthorRef `json:"author"`
	URL         string    `json:"url,omitempty"`
}

// ConversationPart represents a reply, internal note, assignment, or state transition event.
type ConversationPart struct {
	Type       string       `json:"type"`
	ID         string       `json:"id"`
	PartType   string       `json:"part_type"`
	Body       string       `json:"body,omitempty"`
	CreatedAt  int64        `json:"created_at"`
	UpdatedAt  int64        `json:"updated_at"`
	NotifiedAt int64        `json:"notified_at"`
	AssignedTo *AssigneeRef `json:"assigned_to,omitempty"`
	Author     AuthorRef    `json:"author"`
}

// ConversationRecord is the persisted representation of an Intercom conversation.
type ConversationRecord struct {
	ID               string             `json:"id"`
	Title            string             `json:"title,omitempty"`
	CreatedAt        int64              `json:"created_at"`
	UpdatedAt        int64              `json:"updated_at"`
	WaitingSince     *int64             `json:"waiting_since,omitempty"`
	SnoozedUntil     *int64             `json:"snoozed_until,omitempty"`
	Open             bool               `json:"open"`
	State            string             `json:"state"`
	Read             bool               `json:"read"`
	Priority         string             `json:"priority"`
	AdminAssigneeID  string             `json:"admin_assignee_id,omitempty"`
	TeamAssigneeID   string             `json:"team_assignee_id,omitempty"`
	Source           ConversationSource `json:"source"`
	ContactIDs       []string           `json:"contact_ids,omitempty"`
	TagIDs           []string           `json:"tag_ids,omitempty"`
	CustomAttributes map[string]any     `json:"custom_attributes,omitempty"`
	Parts            []ConversationPart `json:"parts,omitempty"`
}

// EventRecord represents a persisted Intercom data event.
type EventRecord struct {
	Type           string         `json:"type"`
	ID             string         `json:"id"`
	EventName      string         `json:"event_name"`
	CreatedAt      int64          `json:"created_at"`
	UserID         string         `json:"user_id,omitempty"`
	IntercomUserID string         `json:"intercom_user_id,omitempty"`
	Email          string         `json:"email,omitempty"`
	Metadata       map[string]any `json:"metadata,omitempty"`
}

// TicketTypeRef describes the ticket type attached to an Intercom ticket.
type TicketTypeRef struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Name string `json:"name"`
}

// TicketStateRef describes the Intercom v2 ticket state object.
type TicketStateRef struct {
	Type          string `json:"type"`
	ID            string `json:"id"`
	Category      string `json:"category"`
	InternalLabel string `json:"internal_label"`
	ExternalLabel string `json:"external_label"`
}

// TicketRecord is the persisted representation of an Intercom ticket.
type TicketRecord struct {
	ID               string         `json:"id"`
	TicketID         string         `json:"ticket_id"`
	Category         string         `json:"category"`
	TicketType       TicketTypeRef  `json:"ticket_type"`
	TicketAttributes map[string]any `json:"ticket_attributes"`
	TicketState      TicketStateRef `json:"ticket_state"`
	Open             bool           `json:"open"`
	IsShared         bool           `json:"is_shared"`
	AdminAssigneeID  string         `json:"admin_assignee_id,omitempty"`
	TeamAssigneeID   string         `json:"team_assignee_id,omitempty"`
	CompanyID        string         `json:"company_id,omitempty"`
	ContactIDs       []string       `json:"contact_ids,omitempty"`
	SnoozedUntil     *int64         `json:"snoozed_until,omitempty"`
	CreatedAt        int64          `json:"created_at"`
	UpdatedAt        int64          `json:"updated_at"`
}

// WebhookSubscription represents a seeded or registered Intercom webhook target.
type WebhookSubscription struct {
	ID        string   `json:"id"`
	URL       string   `json:"url"`
	Secret    string   `json:"secret,omitempty"`
	Topics    []string `json:"topics,omitempty"`
	Active    bool     `json:"active"`
	CreatedAt int64    `json:"created_at"`
}

// SearchQuery represents an Intercom Search API filter node (leaf or AND/OR group).
type SearchQuery struct {
	Field    string `json:"field,omitempty"`
	Operator string `json:"operator"`
	Value    any    `json:"value"`
}

// SearchPagination represents pagination options on Intercom Search API requests.
type SearchPagination struct {
	PerPage       int    `json:"per_page,omitempty"`
	StartingAfter string `json:"starting_after,omitempty"`
}

// SearchRequest is the request envelope for POST /contacts/search and POST /conversations/search.
type SearchRequest struct {
	Query      *SearchQuery      `json:"query"`
	Pagination *SearchPagination `json:"pagination,omitempty"`
}

package calendly

import (
	"fmt"
	"strings"
)

// ErrorDetail represents a field-level validation detail in a Calendly API v2 error response.
type ErrorDetail struct {
	Parameter string `json:"parameter,omitempty"`
	Message   string `json:"message"`
}

// ErrorResponse matches the Calendly API v2 error envelope.
type ErrorResponse struct {
	Title   string        `json:"title"`
	Message string        `json:"message"`
	Details []ErrorDetail `json:"details,omitempty"`
}

// Pagination matches the Calendly API v2 collection pagination metadata.
type Pagination struct {
	Count             int     `json:"count"`
	NextPage          *string `json:"next_page"`
	PreviousPage      *string `json:"previous_page"`
	NextPageToken     *string `json:"next_page_token"`
	PreviousPageToken *string `json:"previous_page_token"`
}

// User represents a Calendly API v2 user resource.
type User struct {
	URI                 string  `json:"uri"`
	Name                string  `json:"name"`
	Slug                string  `json:"slug"`
	Email               string  `json:"email"`
	SchedulingURL       string  `json:"scheduling_url"`
	Timezone            string  `json:"timezone"`
	AvatarURL           *string `json:"avatar_url"`
	CreatedAt           string  `json:"created_at"`
	UpdatedAt           string  `json:"updated_at"`
	CurrentOrganization string  `json:"current_organization"`
	ResourceType        string  `json:"resource_type,omitempty"`
}

// Profile represents the owner profile embedded in an EventType.
type Profile struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Owner string `json:"owner"`
}

// EventType represents a Calendly API v2 event_type resource.
type EventType struct {
	URI              string  `json:"uri"`
	Name             string  `json:"name"`
	Active           bool    `json:"active"`
	BookingMethod    string  `json:"booking_method"`
	Slug             string  `json:"slug"`
	SchedulingURL    string  `json:"scheduling_url"`
	Duration         int     `json:"duration"`
	Kind             string  `json:"kind"`
	PoolingType      *string `json:"pooling_type"`
	Type             string  `json:"type"`
	Color            string  `json:"color"`
	CreatedAt        string  `json:"created_at"`
	UpdatedAt        string  `json:"updated_at"`
	InternalNote     *string `json:"internal_note"`
	DescriptionPlain *string `json:"description_plain"`
	DescriptionHTML  *string `json:"description_html"`
	Profile          Profile `json:"profile"`
	Secret           bool    `json:"secret"`
	Organization     string  `json:"organization,omitempty"`
}

// AvailableTime represents an open booking slot returned by GET /event_type_available_times.
type AvailableTime struct {
	Status            string `json:"status"`
	InviteesRemaining int    `json:"invitees_remaining"`
	StartTime         string `json:"start_time"`
	SchedulingURL     string `json:"scheduling_url"`
}

// EventLocation describes where a scheduled event takes place.
type EventLocation struct {
	Type     string `json:"type"`
	Location string `json:"location,omitempty"`
	JoinURL  string `json:"join_url,omitempty"`
	Status   string `json:"status,omitempty"`
}

// InviteesCounter tracks invitee capacity and status counts on a scheduled event.
type InviteesCounter struct {
	Total  int `json:"total"`
	Active int `json:"active"`
	Limit  int `json:"limit"`
}

// EventMembership links a host user to a scheduled event.
type EventMembership struct {
	User      string `json:"user"`
	UserEmail string `json:"user_email,omitempty"`
	UserName  string `json:"user_name,omitempty"`
}

// EventGuest represents an additional guest copied on a scheduled event.
type EventGuest struct {
	Email     string `json:"email"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

// Cancellation records who canceled an event or invitee and why.
type Cancellation struct {
	CanceledBy   string `json:"canceled_by"`
	Reason       string `json:"reason"`
	CancelerType string `json:"canceler_type"`
	CreatedAt    string `json:"created_at"`
}

// ScheduledEvent represents a Calendly API v2 scheduled_event resource.
type ScheduledEvent struct {
	URI              string            `json:"uri"`
	Name             string            `json:"name"`
	Status           string            `json:"status"`
	StartTime        string            `json:"start_time"`
	EndTime          string            `json:"end_time"`
	EventType        string            `json:"event_type"`
	Location         *EventLocation    `json:"location,omitempty"`
	InviteesCounter  InviteesCounter   `json:"invitees_counter"`
	CreatedAt        string            `json:"created_at"`
	UpdatedAt        string            `json:"updated_at"`
	EventMemberships []EventMembership `json:"event_memberships"`
	EventGuests      []EventGuest      `json:"event_guests"`
	Cancellation     *Cancellation     `json:"cancellation,omitempty"`
	Organization     string            `json:"organization,omitempty"`
}

// QuestionAndAnswer stores an invitee's response to a custom booking question.
type QuestionAndAnswer struct {
	Question string `json:"question"`
	Answer   string `json:"answer"`
	Position int    `json:"position"`
}

// Invitee represents a Calendly API v2 invitee resource under a scheduled event.
type Invitee struct {
	URI                 string              `json:"uri"`
	Email               string              `json:"email"`
	Name                string              `json:"name"`
	FirstName           *string             `json:"first_name,omitempty"`
	LastName            *string             `json:"last_name,omitempty"`
	Status              string              `json:"status"`
	Timezone            string              `json:"timezone"`
	Event               string              `json:"event"`
	CreatedAt           string              `json:"created_at"`
	UpdatedAt           string              `json:"updated_at"`
	CancelURL           string              `json:"cancel_url"`
	RescheduleURL       string              `json:"reschedule_url"`
	Rescheduled         bool                `json:"rescheduled"`
	QuestionsAndAnswers []QuestionAndAnswer `json:"questions_and_answers"`
	Cancellation        *Cancellation       `json:"cancellation,omitempty"`
}

// InviteeWebhookPayload embeds the scheduled event details inside an invitee webhook payload,
// matching Calendly's webhook delivery schema.
type InviteeWebhookPayload struct {
	Invitee
	ScheduledEvent ScheduledEvent `json:"scheduled_event"`
}

// WebhookSubscription represents a Calendly API v2 webhook_subscription resource.
type WebhookSubscription struct {
	URI            string   `json:"uri"`
	CallbackURL    string   `json:"callback_url"`
	CreatedAt      string   `json:"created_at"`
	UpdatedAt      string   `json:"updated_at"`
	RetryStartedAt *string  `json:"retry_started_at"`
	State          string   `json:"state"`
	Events         []string `json:"events"`
	Scope          string   `json:"scope"`
	Organization   string   `json:"organization"`
	User           *string  `json:"user"`
	Creator        string   `json:"creator"`
	SigningKey     string   `json:"signing_key,omitempty"`
}

// storedWebhookSubscription persists the signing key alongside the public subscription fields.
type storedWebhookSubscription struct {
	Subscription WebhookSubscription `json:"subscription"`
	SigningKey   string              `json:"signing_key"`
}

func (t *Twin) apiBase() string {
	return "https://api.calendly." + t.tld
}

func (t *Twin) webBase() string {
	return "https://calendly." + t.tld
}

func (t *Twin) userURI(uuid string) string {
	return fmt.Sprintf("%s/users/%s", t.apiBase(), extractUUID(uuid))
}

func (t *Twin) orgURI(uuid string) string {
	return fmt.Sprintf("%s/organizations/%s", t.apiBase(), extractUUID(uuid))
}

func (t *Twin) eventTypeURI(uuid string) string {
	return fmt.Sprintf("%s/event_types/%s", t.apiBase(), extractUUID(uuid))
}

func (t *Twin) scheduledEventURI(uuid string) string {
	return fmt.Sprintf("%s/scheduled_events/%s", t.apiBase(), extractUUID(uuid))
}

func (t *Twin) inviteeURI(eventUUID, inviteeUUID string) string {
	return fmt.Sprintf("%s/scheduled_events/%s/invitees/%s", t.apiBase(), extractUUID(eventUUID), extractUUID(inviteeUUID))
}

func (t *Twin) webhookURI(uuid string) string {
	return fmt.Sprintf("%s/webhook_subscriptions/%s", t.apiBase(), extractUUID(uuid))
}

// extractUUID accepts either a full Calendly resource URI or a bare UUID and returns the trailing UUID segment.
func extractUUID(ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	ref = strings.TrimSuffix(ref, "/")
	if idx := strings.LastIndex(ref, "/"); idx >= 0 {
		return strings.TrimSpace(ref[idx+1:])
	}
	return ref
}

func strPtr(s string) *string {
	return &s
}

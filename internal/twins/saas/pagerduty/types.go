package pagerduty

// Built-in default PagerDuty credentials and identifiers.
const (
	DefaultAPIKey            = "u+simverse_pd_api_key"
	DefaultOAuthToken        = "simverse_pd_oauth_token"
	DefaultOAuthClientID     = "simverse-pd-client"
	DefaultOAuthClientSecret = "simverse-pd-secret"
	DefaultRoutingKey        = "simverse_pd_routing_key"
	DefaultOAuthScope        = "read write"

	DefaultUserID             = "PUSER01"
	DefaultEscalationPolicyID = "PESCP01"
	DefaultServiceID          = "PSVC001"
	DefaultIntegrationID      = "PINT001"
)

// Repository record kinds persisted in store.RecordRepository("pagerduty").
const (
	kindMeta                = "meta"
	kindUser                = "user"
	kindEscalationPolicy    = "escalation_policy"
	kindService             = "service"
	kindPriority            = "priority"
	kindIncident            = "incident"
	kindNote                = "incident_note"
	kindLogEntry            = "log_entry"
	kindOnCall              = "oncall"
	kindWebhookSubscription = "webhook_subscription"
)

// twinMeta stores twin bootstrap status and monotonic counters.
type twinMeta struct {
	Bootstrapped       bool `json:"bootstrapped"`
	NextIncidentNumber int  `json:"next_incident_number"`
}

// Reference is the standard PagerDuty REST API v2 polymorphic object reference.
type Reference struct {
	ID      string `json:"id,omitempty"`
	Type    string `json:"type"`
	Summary string `json:"summary,omitempty"`
	Self    string `json:"self,omitempty"`
	HTMLURL string `json:"html_url,omitempty"`
}

// User represents a PagerDuty user (/users).
type User struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	Summary     string `json:"summary"`
	Self        string `json:"self"`
	HTMLURL     string `json:"html_url"`
	Name        string `json:"name"`
	Email       string `json:"email"`
	TimeZone    string `json:"time_zone"`
	Color       string `json:"color,omitempty"`
	Role        string `json:"role"`
	JobTitle    string `json:"job_title,omitempty"`
	Description string `json:"description,omitempty"`
	AvatarURL   string `json:"avatar_url,omitempty"`
	CreatedAt   string `json:"created_at,omitempty"`
	UpdatedAt   string `json:"updated_at,omitempty"`
}

// EscalationRule defines one escalation tier inside an EscalationPolicy.
type EscalationRule struct {
	ID                       string      `json:"id"`
	EscalationDelayInMinutes int         `json:"escalation_delay_in_minutes"`
	Targets                  []Reference `json:"targets"`
}

// EscalationPolicy represents a PagerDuty escalation policy (/escalation_policies).
type EscalationPolicy struct {
	ID              string           `json:"id"`
	Type            string           `json:"type"`
	Summary         string           `json:"summary"`
	Self            string           `json:"self"`
	HTMLURL         string           `json:"html_url"`
	Name            string           `json:"name"`
	Description     string           `json:"description,omitempty"`
	NumLoops        int              `json:"num_loops"`
	EscalationRules []EscalationRule `json:"escalation_rules"`
	Services        []Reference      `json:"services,omitempty"`
	CreatedAt       string           `json:"created_at,omitempty"`
	UpdatedAt       string           `json:"updated_at,omitempty"`
}

// Integration represents an inbound integration on a PagerDuty service.
type Integration struct {
	ID             string     `json:"id"`
	Type           string     `json:"type"`
	Summary        string     `json:"summary"`
	Self           string     `json:"self"`
	HTMLURL        string     `json:"html_url"`
	Name           string     `json:"name"`
	IntegrationKey string     `json:"integration_key"`
	Service        *Reference `json:"service,omitempty"`
	CreatedAt      string     `json:"created_at,omitempty"`
}

// Service represents a PagerDuty technical service (/services).
type Service struct {
	ID                     string        `json:"id"`
	Type                   string        `json:"type"`
	Summary                string        `json:"summary"`
	Self                   string        `json:"self"`
	HTMLURL                string        `json:"html_url"`
	Name                   string        `json:"name"`
	Description            string        `json:"description,omitempty"`
	Status                 string        `json:"status"`
	AlertCreation          string        `json:"alert_creation,omitempty"`
	AutoResolveTimeout     *int          `json:"auto_resolve_timeout"`
	AcknowledgementTimeout *int          `json:"acknowledgement_timeout"`
	EscalationPolicy       Reference     `json:"escalation_policy"`
	IntegrationKey         string        `json:"integration_key"`
	RoutingKey             string        `json:"routing_key"`
	Integrations           []Integration `json:"integrations,omitempty"`
	CreatedAt              string        `json:"created_at"`
	UpdatedAt              string        `json:"updated_at"`
}

// Priority represents a PagerDuty incident priority (/priorities).
type Priority struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	Summary     string `json:"summary"`
	Self        string `json:"self"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Color       string `json:"color,omitempty"`
	Order       int    `json:"order"`
}

// Assignment records an assignee on an incident.
type Assignment struct {
	At       string    `json:"at"`
	Assignee Reference `json:"assignee"`
}

// Acknowledgement records an acknowledgement on an incident.
type Acknowledgement struct {
	At           string    `json:"at"`
	Acknowledger Reference `json:"acknowledger"`
}

// IncidentBody holds extended textual details for an incident.
type IncidentBody struct {
	Type    string `json:"type"`
	Details string `json:"details"`
}

// Incident represents a PagerDuty incident (/incidents).
type Incident struct {
	ID                 string            `json:"id"`
	Type               string            `json:"type"`
	Summary            string            `json:"summary"`
	Self               string            `json:"self"`
	HTMLURL            string            `json:"html_url"`
	IncidentNumber     int               `json:"incident_number"`
	Title              string            `json:"title"`
	Description        string            `json:"description"`
	Status             string            `json:"status"`
	IncidentKey        string            `json:"incident_key"`
	Urgency            string            `json:"urgency"`
	Service            Reference         `json:"service"`
	EscalationPolicy   Reference         `json:"escalation_policy"`
	EscalationLevel    int               `json:"escalation_level"`
	Assignments        []Assignment      `json:"assignments"`
	Acknowledgements   []Acknowledgement `json:"acknowledgements"`
	Priority           *Priority         `json:"priority,omitempty"`
	Body               *IncidentBody     `json:"body,omitempty"`
	LastStatusChangeAt string            `json:"last_status_change_at"`
	LastStatusChangeBy *Reference        `json:"last_status_change_by,omitempty"`
	ResolvedAt         string            `json:"resolved_at,omitempty"`
	Resolution         string            `json:"resolution,omitempty"`
	CreatedAt          string            `json:"created_at"`
	UpdatedAt          string            `json:"updated_at"`
}

// IncidentNote represents a note attached to an incident (/incidents/{id}/notes).
type IncidentNote struct {
	ID         string    `json:"id"`
	IncidentID string    `json:"-"`
	User       Reference `json:"user"`
	Content    string    `json:"content"`
	CreatedAt  string    `json:"created_at"`
}

// LogEntryChannel describes the channel that triggered or updated an incident.
type LogEntryChannel struct {
	Type    string         `json:"type"`
	Summary string         `json:"summary,omitempty"`
	Details map[string]any `json:"details,omitempty"`
}

// LogEntry represents an audit log entry on an incident (/incidents/{id}/log_entries).
type LogEntry struct {
	ID         string           `json:"id"`
	Type       string           `json:"type"`
	Summary    string           `json:"summary"`
	Self       string           `json:"self"`
	HTMLURL    string           `json:"html_url,omitempty"`
	CreatedAt  string           `json:"created_at"`
	Agent      *Reference       `json:"agent,omitempty"`
	Channel    *LogEntryChannel `json:"channel,omitempty"`
	Service    *Reference       `json:"service,omitempty"`
	Incident   *Reference       `json:"incident,omitempty"`
	IncidentID string           `json:"-"`
	Assignees  []Reference      `json:"assignees,omitempty"`
}

// OnCall represents an active on-call entry (/oncalls).
type OnCall struct {
	ID               string     `json:"-"`
	EscalationPolicy Reference  `json:"escalation_policy"`
	EscalationLevel  int        `json:"escalation_level"`
	Schedule         *Reference `json:"schedule"`
	User             Reference  `json:"user"`
	Start            *string    `json:"start"`
	End              *string    `json:"end"`
}

// WebhookFilter scopes which resources trigger a v3 webhook subscription.
type WebhookFilter struct {
	ID   string `json:"id,omitempty"`
	Type string `json:"type"`
}

// WebhookCustomHeader represents a custom HTTP header sent on webhook delivery.
type WebhookCustomHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// WebhookDeliveryMethod describes how a v3 webhook subscription is delivered.
type WebhookDeliveryMethod struct {
	ID                 string                `json:"id,omitempty"`
	Type               string                `json:"type"`
	URL                string                `json:"url"`
	CustomHeaders      []WebhookCustomHeader `json:"custom_headers,omitempty"`
	Secret             string                `json:"secret,omitempty"`
	TemporarilyDisabled bool                 `json:"temporarily_disabled,omitempty"`
}

// WebhookSubscription represents a PagerDuty Webhooks v3 subscription (/webhook_subscriptions).
type WebhookSubscription struct {
	ID             string                `json:"id"`
	Type           string                `json:"type"`
	Summary        string                `json:"summary,omitempty"`
	Self           string                `json:"self,omitempty"`
	Description    string                `json:"description,omitempty"`
	Events         []string              `json:"events"`
	Filter         WebhookFilter         `json:"filter"`
	DeliveryMethod WebhookDeliveryMethod `json:"delivery_method"`
	Active         bool                  `json:"active"`
	CreatedAt      string                `json:"created_at,omitempty"`
	UpdatedAt      string                `json:"updated_at,omitempty"`
}

// EventsV2Request is the payload schema for POST /v2/enqueue (PagerDuty Events API v2).
type EventsV2Request struct {
	RoutingKey  string           `json:"routing_key"`
	EventAction string           `json:"event_action"`
	DedupKey    string           `json:"dedup_key,omitempty"`
	Payload     *EventsV2Payload `json:"payload,omitempty"`
	Client      string           `json:"client,omitempty"`
	ClientURL   string           `json:"client_url,omitempty"`
	Links       []map[string]any `json:"links,omitempty"`
	Images      []map[string]any `json:"images,omitempty"`
}

// EventsV2Payload holds the alert payload for Events API v2 trigger events.
type EventsV2Payload struct {
	Summary       string         `json:"summary"`
	Source        string         `json:"source"`
	Severity      string         `json:"severity"`
	Timestamp     string         `json:"timestamp,omitempty"`
	Component     string         `json:"component,omitempty"`
	Group         string         `json:"group,omitempty"`
	Class         string         `json:"class,omitempty"`
	CustomDetails map[string]any `json:"custom_details,omitempty"`
}

// WebhookV3Envelope is the top-level JSON structure dispatched to Webhooks v3 endpoints.
type WebhookV3Envelope struct {
	Event WebhookV3Event `json:"event"`
}

// WebhookV3Event represents the event object inside a Webhooks v3 delivery payload.
type WebhookV3Event struct {
	ID           string     `json:"id"`
	EventType    string     `json:"event_type"`
	ResourceType string     `json:"resource_type"`
	OccurredAt   string     `json:"occurred_at"`
	Agent        *Reference `json:"agent,omitempty"`
	Client       any        `json:"client"`
	Data         any        `json:"data"`
}

// PagerDuty REST API v2 error response shapes.
type apiErrorEnvelope struct {
	Error apiErrorBody `json:"error"`
}

type apiErrorBody struct {
	Message string   `json:"message"`
	Code    int      `json:"code"`
	Errors  []string `json:"errors,omitempty"`
}

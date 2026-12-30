package typeform

// ErrorResponse matches Typeform's documented JSON error envelope.
type ErrorResponse struct {
	Code        string `json:"code"`
	Description string `json:"description"`
}

// HrefLink represents a Typeform hypermedia link object ({"href": "..."}).
type HrefLink struct {
	Href string `json:"href"`
}

// User represents the authenticated Typeform account returned by GET /me.
type User struct {
	UserID   string `json:"user_id"`
	Alias    string `json:"alias"`
	Email    string `json:"email"`
	Language string `json:"language"`
}

// WorkspaceMember represents a member inside a Typeform workspace.
type WorkspaceMember struct {
	Email string `json:"email"`
	Name  string `json:"name"`
	Role  string `json:"role"`
}

// WorkspaceFormsSummary summarizes the forms belonging to a workspace.
type WorkspaceFormsSummary struct {
	Count int    `json:"count"`
	Href  string `json:"href"`
}

// Workspace represents a Typeform workspace returned by /workspaces endpoints.
type Workspace struct {
	ID        string                `json:"id"`
	Name      string                `json:"name"`
	Default   bool                  `json:"default"`
	Shared    bool                  `json:"shared"`
	AccountID string                `json:"account_id,omitempty"`
	Forms     WorkspaceFormsSummary `json:"forms"`
	Self      HrefLink              `json:"self"`
	Members   []WorkspaceMember     `json:"members"`
	CreatedAt string                `json:"-"`
}

// FormLinks represents the _links block on a Typeform form.
type FormLinks struct {
	Display   string `json:"display"`
	Responses string `json:"responses,omitempty"`
}

// FormField represents a question or block inside a Typeform form.
type FormField struct {
	ID          string         `json:"id"`
	Title       string         `json:"title"`
	Ref         string         `json:"ref,omitempty"`
	Type        string         `json:"type"`
	Properties  map[string]any `json:"properties,omitempty"`
	Validations map[string]any `json:"validations,omitempty"`
	Attachment  map[string]any `json:"attachment,omitempty"`
	Layout      map[string]any `json:"layout,omitempty"`
}

// Form represents a full Typeform Create API form definition.
type Form struct {
	ID              string           `json:"id"`
	Type            string           `json:"type"`
	Title           string           `json:"title"`
	Workspace       HrefLink         `json:"workspace"`
	Theme           HrefLink         `json:"theme"`
	Settings        map[string]any   `json:"settings"`
	WelcomeScreens  []map[string]any `json:"welcome_screens,omitempty"`
	ThankYouScreens []map[string]any `json:"thankyou_screens,omitempty"`
	Fields          []FormField      `json:"fields"`
	Hidden          []string         `json:"hidden,omitempty"`
	Variables       map[string]any   `json:"variables,omitempty"`
	Logic           []map[string]any `json:"logic,omitempty"`
	CreatedAt       string           `json:"created_at"`
	LastUpdatedAt   string           `json:"last_updated_at"`
	Self            HrefLink         `json:"self"`
	Links           FormLinks        `json:"_links"`
}

// FormSummary is the condensed form item returned in GET /forms list responses.
type FormSummary struct {
	ID            string         `json:"id"`
	Type          string         `json:"type"`
	Title         string         `json:"title"`
	LastUpdatedAt string         `json:"last_updated_at"`
	CreatedAt     string         `json:"created_at"`
	Settings      map[string]any `json:"settings"`
	Self          HrefLink       `json:"self"`
	Theme         HrefLink       `json:"theme"`
	Links         FormLinks      `json:"_links"`
}

// AnswerFieldRef identifies the form field corresponding to an answer.
type AnswerFieldRef struct {
	ID   string `json:"id"`
	Type string `json:"type,omitempty"`
	Ref  string `json:"ref,omitempty"`
}

// ChoiceAnswer represents a single-choice answer value.
type ChoiceAnswer struct {
	ID    string `json:"id,omitempty"`
	Label string `json:"label,omitempty"`
	Other string `json:"other,omitempty"`
	Ref   string `json:"ref,omitempty"`
}

// ChoicesAnswer represents a multi-choice answer value.
type ChoicesAnswer struct {
	IDs    []string `json:"ids,omitempty"`
	Labels []string `json:"labels,omitempty"`
	Other  string   `json:"other,omitempty"`
	Refs   []string `json:"refs,omitempty"`
}

// ResponseAnswer represents a single answer in a Typeform form response.
type ResponseAnswer struct {
	Field       AnswerFieldRef `json:"field"`
	Type        string         `json:"type"`
	Text        string         `json:"text,omitempty"`
	Email       string         `json:"email,omitempty"`
	URL         string         `json:"url,omitempty"`
	FileURL     string         `json:"file_url,omitempty"`
	Date        string         `json:"date,omitempty"`
	PhoneNumber string         `json:"phone_number,omitempty"`
	Number      *float64       `json:"number,omitempty"`
	Boolean     *bool          `json:"boolean,omitempty"`
	Choice      *ChoiceAnswer  `json:"choice,omitempty"`
	Choices     *ChoicesAnswer `json:"choices,omitempty"`
	Payment     map[string]any `json:"payment,omitempty"`
}

// ResponseMetadata holds browser/network metadata for a form response.
type ResponseMetadata struct {
	UserAgent string `json:"user_agent,omitempty"`
	Platform  string `json:"platform,omitempty"`
	Referer   string `json:"referer,omitempty"`
	NetworkID string `json:"network_id,omitempty"`
	Browser   string `json:"browser,omitempty"`
}

// Calculated holds calculated response values such as quiz score.
type Calculated struct {
	Score float64 `json:"score"`
}

// FormResponse represents a persisted Typeform response returned by the Responses API.
type FormResponse struct {
	FormID      string            `json:"-"`
	Completed   bool              `json:"-"`
	LandingID   string            `json:"landing_id"`
	Token       string            `json:"token"`
	ResponseID  string            `json:"response_id"`
	LandedAt    string            `json:"landed_at"`
	SubmittedAt string            `json:"submitted_at,omitempty"`
	Metadata    *ResponseMetadata `json:"metadata,omitempty"`
	Hidden      map[string]string `json:"hidden,omitempty"`
	Calculated  *Calculated       `json:"calculated,omitempty"`
	Variables   []map[string]any  `json:"variables,omitempty"`
	Answers     []ResponseAnswer  `json:"answers"`
}

// storedFormResponse wraps FormResponse with storage-only fields that must survive JSON persistence.
type storedFormResponse struct {
	FormID    string       `json:"form_id"`
	Completed bool         `json:"completed"`
	Response  FormResponse `json:"response"`
}

// Webhook represents a Typeform form webhook configuration.
type Webhook struct {
	ID         string          `json:"id"`
	FormID     string          `json:"form_id"`
	Tag        string          `json:"tag"`
	URL        string          `json:"url"`
	Enabled    bool            `json:"enabled"`
	VerifySSL  bool            `json:"verify_ssl"`
	Secret     string          `json:"secret,omitempty"`
	CreatedAt  string          `json:"created_at"`
	UpdatedAt  string          `json:"updated_at"`
	EventTypes map[string]bool `json:"event_types,omitempty"`
}

// WebhookDefinitionField is the condensed field descriptor sent inside a webhook form_response.definition.
type WebhookDefinitionField struct {
	ID                    string         `json:"id"`
	Title                 string         `json:"title"`
	Type                  string         `json:"type"`
	Ref                   string         `json:"ref,omitempty"`
	AllowMultipleSelections bool         `json:"allow_multiple_selections,omitempty"`
	Properties            map[string]any `json:"properties,omitempty"`
}

// WebhookFormDefinition is the form definition snapshot sent in Typeform webhook payloads.
type WebhookFormDefinition struct {
	ID     string                   `json:"id"`
	Title  string                   `json:"title"`
	Fields []WebhookDefinitionField `json:"fields"`
}

// WebhookFormResponseBody is the form_response object inside a Typeform webhook event.
type WebhookFormResponseBody struct {
	FormID      string                `json:"form_id"`
	Token       string                `json:"token"`
	LandedAt    string                `json:"landed_at"`
	SubmittedAt string                `json:"submitted_at"`
	Hidden      map[string]string     `json:"hidden,omitempty"`
	Calculated  *Calculated           `json:"calculated,omitempty"`
	Definition  WebhookFormDefinition `json:"definition"`
	Answers     []ResponseAnswer      `json:"answers"`
}

// WebhookEventPayload is the exact top-level JSON payload dispatched by Typeform webhooks.
type WebhookEventPayload struct {
	EventID      string                  `json:"event_id"`
	EventType    string                  `json:"event_type"`
	FormResponse WebhookFormResponseBody `json:"form_response"`
}

// JSONPatchOp represents a single RFC 6902 JSON Patch operation accepted by PATCH endpoints.
type JSONPatchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

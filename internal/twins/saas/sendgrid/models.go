package sendgrid

// ErrorItem represents a single error entry in SendGrid Web API v3 error responses.
type ErrorItem struct {
	Message string  `json:"message"`
	Field   *string `json:"field"`
	Help    *string `json:"help"`
}

// ErrorResponse is the standard SendGrid Web API v3 error JSON envelope.
type ErrorResponse struct {
	Errors []ErrorItem `json:"errors"`
}

// EmailAddress represents an email address with an optional display name.
type EmailAddress struct {
	Email string `json:"email"`
	Name  string `json:"name,omitempty"`
}

// Personalization represents a SendGrid v3 mail send personalization block.
type Personalization struct {
	To                  []EmailAddress    `json:"to"`
	CC                  []EmailAddress    `json:"cc,omitempty"`
	BCC                 []EmailAddress    `json:"bcc,omitempty"`
	Subject             string            `json:"subject,omitempty"`
	Headers             map[string]string `json:"headers,omitempty"`
	Substitutions       map[string]string `json:"substitutions,omitempty"`
	DynamicTemplateData map[string]any    `json:"dynamic_template_data,omitempty"`
	CustomArgs          map[string]string `json:"custom_args,omitempty"`
	SendAt              int64             `json:"send_at,omitempty"`
}

// MailContent represents a MIME content entry in a SendGrid v3 mail send request.
type MailContent struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// SandboxMode configures SendGrid mail send sandbox mode.
type SandboxMode struct {
	Enable bool `json:"enable"`
}

// MailSettings holds optional mail_settings for POST /v3/mail/send.
type MailSettings struct {
	SandboxMode *SandboxMode `json:"sandbox_mode,omitempty"`
}

// MailSendRequest is the request payload for POST /v3/mail/send.
type MailSendRequest struct {
	Personalizations []Personalization `json:"personalizations"`
	From             EmailAddress      `json:"from"`
	ReplyTo          *EmailAddress     `json:"reply_to,omitempty"`
	Subject          string            `json:"subject,omitempty"`
	Content          []MailContent     `json:"content,omitempty"`
	TemplateID       string            `json:"template_id,omitempty"`
	Categories       []string          `json:"categories,omitempty"`
	CustomArgs       map[string]string `json:"custom_args,omitempty"`
	Headers          map[string]string `json:"headers,omitempty"`
	SendAt           int64             `json:"send_at,omitempty"`
	MailSettings     *MailSettings     `json:"mail_settings,omitempty"`
}

// MessageEvent records a delivery lifecycle event attached to an outbox message.
type MessageEvent struct {
	EventName string `json:"event_name"`
	Processed string `json:"processed"`
	Reason    string `json:"reason,omitempty"`
	Response  string `json:"response,omitempty"`
}

// OutboxMessage represents a persisted message returned by /v3/messages and /v3/messages/{msg_id}.
type OutboxMessage struct {
	MsgID               string            `json:"msg_id"`
	XMessageID          string            `json:"x_message_id,omitempty"`
	FromEmail           string            `json:"from_email"`
	FromName            string            `json:"from_name,omitempty"`
	ReplyTo             string            `json:"reply_to,omitempty"`
	ToEmail             string            `json:"to_email"`
	ToName              string            `json:"to_name,omitempty"`
	RecipientType       string            `json:"recipient_type,omitempty"`
	Subject             string            `json:"subject"`
	Status              string            `json:"status"`
	Reason              string            `json:"reason,omitempty"`
	OpensCount          int               `json:"opens_count"`
	ClicksCount         int               `json:"clicks_count"`
	LastEventTime       string            `json:"last_event_time"`
	TemplateID          string            `json:"template_id,omitempty"`
	Content             []MailContent     `json:"content,omitempty"`
	Categories          []string          `json:"categories,omitempty"`
	CustomArgs          map[string]string `json:"custom_args,omitempty"`
	Headers             map[string]string `json:"headers,omitempty"`
	DynamicTemplateData map[string]any    `json:"dynamic_template_data,omitempty"`
	Events              []MessageEvent    `json:"events,omitempty"`
}

// TemplateVersion represents a version of a SendGrid transactional template.
type TemplateVersion struct {
	ID                   string `json:"id"`
	TemplateID           string `json:"template_id"`
	Active               int    `json:"active"`
	Name                 string `json:"name"`
	HTMLContent          string `json:"html_content,omitempty"`
	PlainContent         string `json:"plain_content,omitempty"`
	GeneratePlainContent bool   `json:"generate_plain_content"`
	Subject              string `json:"subject,omitempty"`
	UpdatedAt            string `json:"updated_at"`
	Editor               string `json:"editor,omitempty"`
	TestData             string `json:"test_data,omitempty"`
}

// Template represents a SendGrid dynamic or legacy transactional template.
type Template struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Generation string            `json:"generation"`
	UpdatedAt  string            `json:"updated_at"`
	Versions   []TemplateVersion `json:"versions"`
}

// SuppressionRecord represents an entry in SendGrid's bounce or block suppression list.
type SuppressionRecord struct {
	Created int64  `json:"created"`
	Email   string `json:"email"`
	Reason  string `json:"reason"`
	Status  string `json:"status,omitempty"`
}

// APIKeySummary represents an item returned by GET /v3/api_keys.
type APIKeySummary struct {
	APIKeyID string `json:"api_key_id"`
	Name     string `json:"name"`
}

// APIKeyDetail represents a key returned by GET/PATCH/PUT /v3/api_keys/{api_key_id}.
type APIKeyDetail struct {
	APIKeyID string   `json:"api_key_id"`
	Name     string   `json:"name"`
	Scopes   []string `json:"scopes"`
}

// APIKeyCreated represents a newly minted API key returned by POST /v3/api_keys.
type APIKeyCreated struct {
	APIKey   string   `json:"api_key"`
	APIKeyID string   `json:"api_key_id"`
	Name     string   `json:"name"`
	Scopes   []string `json:"scopes"`
}

// EventWebhookSettings represents the configuration for /v3/user/webhooks/event/settings.
type EventWebhookSettings struct {
	ID                string  `json:"id"`
	Enabled           bool    `json:"enabled"`
	URL               string  `json:"url"`
	FriendlyName      string  `json:"friendly_name"`
	GroupResubscribe  bool    `json:"group_resubscribe"`
	Delivered         bool    `json:"delivered"`
	GroupUnsubscribe  bool    `json:"group_unsubscribe"`
	SpamReport        bool    `json:"spam_report"`
	Bounce            bool    `json:"bounce"`
	Deferred          bool    `json:"deferred"`
	Unsubscribe       bool    `json:"unsubscribe"`
	Processed         bool    `json:"processed"`
	Open              bool    `json:"open"`
	Click             bool    `json:"click"`
	Dropped           bool    `json:"dropped"`
	Signed            bool    `json:"signed"`
	SigningSecret     string  `json:"signing_secret,omitempty"`
	OAuthClientID     *string `json:"oauth_client_id"`
	OAuthTokenURL     *string `json:"oauth_token_url"`
	CreatedDate       string  `json:"created_date"`
	UpdatedDate       string  `json:"updated_date"`
}

// WebhookEvent represents a single event object in a SendGrid Event Webhook JSON array payload.
type WebhookEvent struct {
	Email       string   `json:"email"`
	Timestamp   int64    `json:"timestamp"`
	SMTPID      string   `json:"smtp-id"`
	Event       string   `json:"event"`
	Category    []string `json:"category,omitempty"`
	SGEventID   string   `json:"sg_event_id"`
	SGMessageID string   `json:"sg_message_id"`
	Response    string   `json:"response,omitempty"`
	Reason      string   `json:"reason,omitempty"`
	Status      string   `json:"status,omitempty"`
}

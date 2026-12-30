package docusign

const (
	// DefaultBearerToken is the built-in Bearer access token accepted by the DocuSign twin.
	DefaultBearerToken = "eyJ0eXAi.simverse_docusign_token"
	// DefaultOAuthClientID is the built-in OAuth 2.0 Integration Key (client_id).
	DefaultOAuthClientID = "simverse-docusign-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 Secret Key (client_secret).
	DefaultOAuthClientSecret = "simverse-docusign-secret"

	// DefaultAccountID is the default DocuSign account returned by GET /oauth/userinfo.
	DefaultAccountID = "simverse-account-01"
	// DefaultAccountName is the display name of the default DocuSign account.
	DefaultAccountName = "Simverse Demo Account"
	// DefaultUserID is the default DocuSign user UUID / sub claim.
	DefaultUserID = "simverse-user-01"
	// DefaultUserName is the default DocuSign user display name.
	DefaultUserName = "Simverse Admin"
	// DefaultUserEmail is the default DocuSign user email address.
	DefaultUserEmail = "admin@acme.simverse"
	// DefaultConnectHMACSecret is the fallback HMAC secret used when a Connect config does not specify one.
	DefaultConnectHMACSecret = "simverse-docusign-connect-hmac-secret"
)

const (
	recordKindAccount  = "account"
	recordKindEnvelope = "envelope"
	recordKindDocBlob  = "document_blob"
	recordKindTemplate = "template"
	recordKindConnect  = "connect_config"
)

// ErrorResponse matches DocuSign eSignature REST API v2.1 error payloads.
type ErrorResponse struct {
	ErrorCode string `json:"errorCode"`
	Message   string `json:"message"`
}

// Account represents a DocuSign account returned by GET /oauth/userinfo.
type Account struct {
	AccountID   string `json:"account_id"`
	IsDefault   bool   `json:"is_default"`
	AccountName string `json:"account_name"`
	BaseURI     string `json:"base_uri"`
}

// UserInfo represents the response from GET /oauth/userinfo.
type UserInfo struct {
	Sub        string    `json:"sub"`
	Name       string    `json:"name"`
	GivenName  string    `json:"given_name"`
	FamilyName string    `json:"family_name"`
	Created    string    `json:"created"`
	Email      string    `json:"email"`
	Accounts   []Account `json:"accounts"`
}

// Document represents document metadata attached to a DocuSign envelope or template.
type Document struct {
	DocumentID     string `json:"documentId"`
	Name           string `json:"name"`
	FileExtension  string `json:"fileExtension,omitempty"`
	URI            string `json:"uri,omitempty"`
	Order          string `json:"order,omitempty"`
	Pages          string `json:"pages,omitempty"`
	Type           string `json:"type,omitempty"`
	DocumentBase64 string `json:"documentBase64,omitempty"`
}

// documentBlob persists decoded document content separately from metadata.
type documentBlob struct {
	DocumentID    string `json:"documentId"`
	Name          string `json:"name"`
	FileExtension string `json:"fileExtension"`
	ContentBase64 string `json:"contentBase64"`
}

// Signer represents a DocuSign envelope or template signer recipient.
type Signer struct {
	RecipientID       string         `json:"recipientId"`
	RecipientIDGuid   string         `json:"recipientIdGuid,omitempty"`
	Name              string         `json:"name"`
	Email             string         `json:"email"`
	RoutingOrder      string         `json:"routingOrder,omitempty"`
	RoleName          string         `json:"roleName,omitempty"`
	ClientUserID      string         `json:"clientUserId,omitempty"`
	Status            string         `json:"status,omitempty"`
	SignedDateTime    string         `json:"signedDateTime,omitempty"`
	DeliveredDateTime string         `json:"deliveredDateTime,omitempty"`
	DeclinedDateTime  string         `json:"declinedDateTime,omitempty"`
	DeclinedReason    string         `json:"declinedReason,omitempty"`
	Tabs              map[string]any `json:"tabs,omitempty"`
}

// CarbonCopy represents a DocuSign CC recipient.
type CarbonCopy struct {
	RecipientID     string `json:"recipientId"`
	RecipientIDGuid string `json:"recipientIdGuid,omitempty"`
	Name            string `json:"name"`
	Email           string `json:"email"`
	RoutingOrder    string `json:"routingOrder,omitempty"`
	RoleName        string `json:"roleName,omitempty"`
	Status          string `json:"status,omitempty"`
}

// Recipients groups signers and carbon copy recipients on an envelope or template.
type Recipients struct {
	Signers             []Signer     `json:"signers"`
	CarbonCopies        []CarbonCopy `json:"carbonCopies,omitempty"`
	RecipientCount      string       `json:"recipientCount,omitempty"`
	CurrentRoutingOrder string       `json:"currentRoutingOrder,omitempty"`
}

// TemplateRole binds a named template role to a concrete recipient during envelope creation.
type TemplateRole struct {
	RoleName     string         `json:"roleName"`
	Name         string         `json:"name"`
	Email        string         `json:"email"`
	RoutingOrder string         `json:"routingOrder,omitempty"`
	ClientUserID string         `json:"clientUserId,omitempty"`
	Tabs         map[string]any `json:"tabs,omitempty"`
}

// Envelope represents a DocuSign eSignature envelope.
type Envelope struct {
	AccountID             string      `json:"-"`
	EnvelopeID            string      `json:"envelopeId"`
	URI                   string      `json:"uri"`
	Status                string      `json:"status"`
	StatusDateTime        string      `json:"statusDateTime"`
	StatusChangedDateTime string      `json:"statusChangedDateTime"`
	CreatedDateTime       string      `json:"createdDateTime"`
	LastModifiedDateTime  string      `json:"lastModifiedDateTime"`
	SentDateTime          string      `json:"sentDateTime,omitempty"`
	DeliveredDateTime     string      `json:"deliveredDateTime,omitempty"`
	CompletedDateTime     string      `json:"completedDateTime,omitempty"`
	DeclinedDateTime      string      `json:"declinedDateTime,omitempty"`
	VoidedDateTime        string      `json:"voidedDateTime,omitempty"`
	VoidedReason          string      `json:"voidedReason,omitempty"`
	EmailSubject          string      `json:"emailSubject"`
	EmailBlurb            string      `json:"emailBlurb,omitempty"`
	TemplateID            string      `json:"templateId,omitempty"`
	DocumentsURI          string      `json:"documentsUri"`
	RecipientsURI         string      `json:"recipientsUri"`
	EnvelopeDocuments     []Document  `json:"envelopeDocuments,omitempty"`
	Recipients            *Recipients `json:"recipients,omitempty"`
}

// storedEnvelope persists an envelope along with its account ownership.
type storedEnvelope struct {
	AccountID string   `json:"accountId"`
	Envelope  Envelope `json:"envelope"`
}

// EnvelopeSummary is returned by POST /envelopes.
type EnvelopeSummary struct {
	EnvelopeID     string `json:"envelopeId"`
	URI            string `json:"uri"`
	StatusDateTime string `json:"statusDateTime"`
	Status         string `json:"status"`
}

// EnvelopeUpdateSummary is returned by PUT /envelopes/{envelopeId}.
type EnvelopeUpdateSummary struct {
	EnvelopeID     string `json:"envelopeId"`
	Status         string `json:"status"`
	StatusDateTime string `json:"statusDateTime"`
	VoidedReason   string `json:"voidedReason,omitempty"`
}

// EnvelopesInformation is returned by GET /envelopes.
type EnvelopesInformation struct {
	ResultSetSize string     `json:"resultSetSize"`
	StartPosition string     `json:"startPosition"`
	EndPosition   string     `json:"endPosition"`
	TotalSetSize  string     `json:"totalSetSize"`
	Envelopes     []Envelope `json:"envelopes"`
}

// EnvelopeDocumentsResult is returned by GET /envelopes/{envelopeId}/documents.
type EnvelopeDocumentsResult struct {
	EnvelopeID        string     `json:"envelopeId"`
	EnvelopeDocuments []Document `json:"envelopeDocuments"`
}

// RecipientUpdateResult represents the per-recipient result of PUT /envelopes/{envelopeId}/recipients.
type RecipientUpdateResult struct {
	RecipientID     string `json:"recipientId"`
	RecipientIDGuid string `json:"recipientIdGuid,omitempty"`
	Status          string `json:"status,omitempty"`
}

// RecipientsUpdateSummary is returned by PUT /envelopes/{envelopeId}/recipients.
type RecipientsUpdateSummary struct {
	EnvelopeID             string                  `json:"envelopeId"`
	EnvelopeStatus         string                  `json:"envelopeStatus"`
	RecipientUpdateResults []RecipientUpdateResult `json:"recipientUpdateResults"`
}

// ViewURL is returned by POST /envelopes/{envelopeId}/views/recipient.
type ViewURL struct {
	URL string `json:"url"`
}

// Template represents a DocuSign envelope template.
type Template struct {
	TemplateID           string      `json:"templateId"`
	Name                 string      `json:"name"`
	Description          string      `json:"description,omitempty"`
	URI                  string      `json:"uri"`
	Shared               string      `json:"shared,omitempty"`
	Created              string      `json:"created"`
	LastModified         string      `json:"lastModified"`
	EmailSubject         string      `json:"emailSubject,omitempty"`
	EmailBlurb           string      `json:"emailBlurb,omitempty"`
	Documents            []Document  `json:"documents,omitempty"`
	Recipients           *Recipients `json:"recipients,omitempty"`
}

// storedTemplate persists a template along with its account ownership.
type storedTemplate struct {
	AccountID string   `json:"accountId"`
	Template  Template `json:"template"`
}

// TemplateSummary is returned by POST /templates.
type TemplateSummary struct {
	TemplateID string `json:"templateId"`
	Name       string `json:"name"`
	URI        string `json:"uri"`
}

// EnvelopeTemplateResults is returned by GET /templates.
type EnvelopeTemplateResults struct {
	ResultSetSize     string     `json:"resultSetSize"`
	StartPosition     string     `json:"startPosition"`
	EndPosition       string     `json:"endPosition"`
	TotalSetSize      string     `json:"totalSetSize"`
	EnvelopeTemplates []Template `json:"envelopeTemplates"`
}

// ConnectConfiguration represents a DocuSign Connect webhook configuration.
type ConnectConfiguration struct {
	ConnectID            string   `json:"connectId"`
	ConfigurationType    string   `json:"configurationType"`
	Name                 string   `json:"name"`
	URLToPublishTo       string   `json:"urlToPublishTo"`
	AllowEnvelopePublish string   `json:"allowEnvelopePublish"`
	EnableLog            string   `json:"enableLog"`
	IncludeHMAC          string   `json:"includeHMAC"`
	DeliveryMode         string   `json:"deliveryMode"`
	AllUsers             string   `json:"allUsers"`
	Events               []string `json:"events"`
	HMACSecret           string   `json:"hmacSecret,omitempty"`
	CreatedDateTime      string   `json:"createdDateTime,omitempty"`
}

// storedConnect persists a Connect configuration scoped to an account.
type storedConnect struct {
	AccountID string               `json:"accountId"`
	Config    ConnectConfiguration `json:"config"`
}

// ConnectConfigResults is returned by GET /connect.
type ConnectConfigResults struct {
	TotalRecords   string                 `json:"totalRecords"`
	Configurations []ConnectConfiguration `json:"configurations"`
}

// ConnectWebhookPayload matches DocuSign Connect 2.0 JSON (SIM) event format.
type ConnectWebhookPayload struct {
	Event             string             `json:"event"`
	APIVersion        string             `json:"apiVersion"`
	URI               string             `json:"uri"`
	RetryCount        int                `json:"retryCount"`
	ConfigurationID   string             `json:"configurationId"`
	GeneratedDateTime string             `json:"generatedDateTime"`
	Data              ConnectWebhookData `json:"data"`
}

// ConnectWebhookData carries the envelope context in a Connect webhook payload.
type ConnectWebhookData struct {
	AccountID       string   `json:"accountId"`
	UserID          string   `json:"userId"`
	EnvelopeID      string   `json:"envelopeId"`
	RecipientID     string   `json:"recipientId,omitempty"`
	EnvelopeSummary Envelope `json:"envelopeSummary"`
}

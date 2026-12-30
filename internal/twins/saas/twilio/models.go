package twilio

// TwilioError matches Twilio's documented REST API error JSON envelope.
type TwilioError struct {
	Code     int    `json:"code"`
	Message  string `json:"message"`
	MoreInfo string `json:"more_info"`
	Status   int    `json:"status"`
}

// Account represents a Twilio Account resource under /2010-04-01/Accounts.
type Account struct {
	SID             string            `json:"sid"`
	FriendlyName    string            `json:"friendly_name"`
	Status          string            `json:"status"`
	Type            string            `json:"type"`
	OwnerAccountSID string            `json:"owner_account_sid"`
	AuthToken       string            `json:"auth_token"`
	DateCreated     string            `json:"date_created"`
	DateUpdated     string            `json:"date_updated"`
	URI             string            `json:"uri"`
	SubresourceURIs map[string]string `json:"subresource_uris"`
}

// Message represents a Twilio Programmable Messaging resource (SMS / WhatsApp).
type Message struct {
	SID                 string            `json:"sid"`
	AccountSID          string            `json:"account_sid"`
	To                  string            `json:"to"`
	From                string            `json:"from"`
	MessagingServiceSID *string           `json:"messaging_service_sid"`
	Body                string            `json:"body"`
	Status              string            `json:"status"`
	Direction           string            `json:"direction"`
	NumSegments         string            `json:"num_segments"`
	NumMedia            string            `json:"num_media"`
	MediaURLs           []string          `json:"media_urls,omitempty"`
	Price               *string           `json:"price"`
	PriceUnit           string            `json:"price_unit"`
	APIVersion          string            `json:"api_version"`
	ErrorCode           *int              `json:"error_code"`
	ErrorMessage        *string           `json:"error_message"`
	DateCreated         string            `json:"date_created"`
	DateUpdated         string            `json:"date_updated"`
	DateSent            *string           `json:"date_sent"`
	URI                 string            `json:"uri"`
	SubresourceURIs     map[string]string `json:"subresource_uris"`

	// Internal tracking fields omitted from API responses.
	DateSentDay    string `json:"date_sent_day,omitempty"`
	StatusCallback string `json:"status_callback,omitempty"`
	CreatedUnix    int64  `json:"created_unix,omitempty"`
}

// messageResponse strips internal storage fields when serializing API responses.
type messageResponse struct {
	SID                 string            `json:"sid"`
	AccountSID          string            `json:"account_sid"`
	To                  string            `json:"to"`
	From                string            `json:"from"`
	MessagingServiceSID *string           `json:"messaging_service_sid"`
	Body                string            `json:"body"`
	Status              string            `json:"status"`
	Direction           string            `json:"direction"`
	NumSegments         string            `json:"num_segments"`
	NumMedia            string            `json:"num_media"`
	Price               *string           `json:"price"`
	PriceUnit           string            `json:"price_unit"`
	APIVersion          string            `json:"api_version"`
	ErrorCode           *int              `json:"error_code"`
	ErrorMessage        *string           `json:"error_message"`
	DateCreated         string            `json:"date_created"`
	DateUpdated         string            `json:"date_updated"`
	DateSent            *string           `json:"date_sent"`
	URI                 string            `json:"uri"`
	SubresourceURIs     map[string]string `json:"subresource_uris"`
}

func (m Message) toResponse() messageResponse {
	return messageResponse{
		SID:                 m.SID,
		AccountSID:          m.AccountSID,
		To:                  m.To,
		From:                m.From,
		MessagingServiceSID: m.MessagingServiceSID,
		Body:                m.Body,
		Status:              m.Status,
		Direction:           m.Direction,
		NumSegments:         m.NumSegments,
		NumMedia:            m.NumMedia,
		Price:               m.Price,
		PriceUnit:           m.PriceUnit,
		APIVersion:          m.APIVersion,
		ErrorCode:           m.ErrorCode,
		ErrorMessage:        m.ErrorMessage,
		DateCreated:         m.DateCreated,
		DateUpdated:         m.DateUpdated,
		DateSent:            m.DateSent,
		URI:                 m.URI,
		SubresourceURIs:     m.SubresourceURIs,
	}
}

// Call represents a Twilio Programmable Voice call resource.
type Call struct {
	SID              string            `json:"sid"`
	AccountSID       string            `json:"account_sid"`
	To               string            `json:"to"`
	ToFormatted      string            `json:"to_formatted"`
	From             string            `json:"from"`
	FromFormatted    string            `json:"from_formatted"`
	Status           string            `json:"status"`
	Direction        string            `json:"direction"`
	Duration         *string           `json:"duration"`
	Price            *string           `json:"price"`
	PriceUnit        string            `json:"price_unit"`
	APIVersion       string            `json:"api_version"`
	AnsweredBy       *string           `json:"answered_by"`
	CallerName       *string           `json:"caller_name"`
	DateCreated      string            `json:"date_created"`
	DateUpdated      string            `json:"date_updated"`
	StartTime        *string           `json:"start_time"`
	EndTime          *string           `json:"end_time"`
	URI              string            `json:"uri"`
	SubresourceURIs  map[string]string `json:"subresource_uris"`

	// Internal tracking fields.
	URL            string `json:"url,omitempty"`
	Twiml          string `json:"twiml,omitempty"`
	ApplicationSID string `json:"application_sid,omitempty"`
	StatusCallback string `json:"status_callback,omitempty"`
	StartDay       string `json:"start_day,omitempty"`
	CreatedUnix    int64  `json:"created_unix,omitempty"`
}

type callResponse struct {
	SID             string            `json:"sid"`
	AccountSID      string            `json:"account_sid"`
	To              string            `json:"to"`
	ToFormatted     string            `json:"to_formatted"`
	From            string            `json:"from"`
	FromFormatted   string            `json:"from_formatted"`
	Status          string            `json:"status"`
	Direction       string            `json:"direction"`
	Duration        *string           `json:"duration"`
	Price           *string           `json:"price"`
	PriceUnit       string            `json:"price_unit"`
	APIVersion      string            `json:"api_version"`
	AnsweredBy      *string           `json:"answered_by"`
	CallerName      *string           `json:"caller_name"`
	DateCreated     string            `json:"date_created"`
	DateUpdated     string            `json:"date_updated"`
	StartTime       *string           `json:"start_time"`
	EndTime         *string           `json:"end_time"`
	URI             string            `json:"uri"`
	SubresourceURIs map[string]string `json:"subresource_uris"`
}

func (c Call) toResponse() callResponse {
	return callResponse{
		SID:             c.SID,
		AccountSID:      c.AccountSID,
		To:              c.To,
		ToFormatted:     c.ToFormatted,
		From:            c.From,
		FromFormatted:   c.FromFormatted,
		Status:          c.Status,
		Direction:       c.Direction,
		Duration:        c.Duration,
		Price:           c.Price,
		PriceUnit:       c.PriceUnit,
		APIVersion:      c.APIVersion,
		AnsweredBy:      c.AnsweredBy,
		CallerName:      c.CallerName,
		DateCreated:     c.DateCreated,
		DateUpdated:     c.DateUpdated,
		StartTime:       c.StartTime,
		EndTime:         c.EndTime,
		URI:             c.URI,
		SubresourceURIs: c.SubresourceURIs,
	}
}

// PhoneCapabilities describes voice/SMS/MMS capabilities of an IncomingPhoneNumber.
type PhoneCapabilities struct {
	Voice bool `json:"voice"`
	SMS   bool `json:"sms"`
	MMS   bool `json:"mms"`
	Fax   bool `json:"fax"`
}

// IncomingPhoneNumber represents a provisioned Twilio phone number.
type IncomingPhoneNumber struct {
	SID                  string            `json:"sid"`
	AccountSID           string            `json:"account_sid"`
	PhoneNumber          string            `json:"phone_number"`
	FriendlyName         string            `json:"friendly_name"`
	APIVersion           string            `json:"api_version"`
	Capabilities         PhoneCapabilities `json:"capabilities"`
	SMSURL               string            `json:"sms_url"`
	SMSMethod            string            `json:"sms_method"`
	VoiceURL             string            `json:"voice_url"`
	VoiceMethod          string            `json:"voice_method"`
	StatusCallback       string            `json:"status_callback"`
	StatusCallbackMethod string            `json:"status_callback_method"`
	Status               string            `json:"status"`
	DateCreated          string            `json:"date_created"`
	DateUpdated          string            `json:"date_updated"`
	URI                  string            `json:"uri"`
	CreatedUnix          int64             `json:"created_unix,omitempty"`
}

// VerifyService represents a Twilio Verify v2 Service resource (VA...).
type VerifyService struct {
	SID                      string            `json:"sid"`
	AccountSID               string            `json:"account_sid"`
	FriendlyName             string            `json:"friendly_name"`
	CodeLength               int               `json:"code_length"`
	LookupEnabled            bool              `json:"lookup_enabled"`
	PSD2Enabled              bool              `json:"psd2_enabled"`
	SkipSMSToLandlines       bool              `json:"skip_sms_to_landlines"`
	DTMFInputRequired        bool              `json:"dtmf_input_required"`
	TTSName                  *string           `json:"tts_name"`
	DoNotShareWarningEnabled bool              `json:"do_not_share_warning_enabled"`
	CustomCodeEnabled        bool              `json:"custom_code_enabled"`
	DateCreated              string            `json:"date_created"`
	DateUpdated              string            `json:"date_updated"`
	URL                      string            `json:"url"`
	Links                    map[string]string `json:"links"`
	CreatedUnix              int64             `json:"created_unix,omitempty"`
}

// SendCodeAttempt records an OTP send attempt on a Verify v2 Verification.
type SendCodeAttempt struct {
	Time       string `json:"time"`
	Channel    string `json:"channel"`
	AttemptSID string `json:"attempt_sid"`
}

// Verification represents a Twilio Verify v2 Verification resource (VE...).
type Verification struct {
	SID              string            `json:"sid"`
	ServiceSID       string            `json:"service_sid"`
	AccountSID       string            `json:"account_sid"`
	To               string            `json:"to"`
	Channel          string            `json:"channel"`
	Status           string            `json:"status"`
	Valid            bool              `json:"valid"`
	Code             string            `json:"code,omitempty"`
	Lookup           map[string]any    `json:"lookup"`
	Amount           *string           `json:"amount"`
	Payee            *string           `json:"payee"`
	SendCodeAttempts []SendCodeAttempt `json:"send_code_attempts"`
	DateCreated      string            `json:"date_created"`
	DateUpdated      string            `json:"date_updated"`
	URL              string            `json:"url"`
	CreatedUnix      int64             `json:"created_unix,omitempty"`
}

// VerificationCheckResponse matches Twilio Verify v2 VerificationCheck response JSON.
type VerificationCheckResponse struct {
	SID         string  `json:"sid"`
	ServiceSID  string  `json:"service_sid"`
	AccountSID  string  `json:"account_sid"`
	To          string  `json:"to"`
	Channel     string  `json:"channel"`
	Status      string  `json:"status"`
	Valid       bool    `json:"valid"`
	Amount      *string `json:"amount"`
	Payee       *string `json:"payee"`
	DateCreated string  `json:"date_created"`
	DateUpdated string  `json:"date_updated"`
}

// VerifyListMeta is the pagination metadata envelope used by Twilio v2 APIs.
type VerifyListMeta struct {
	Page            int     `json:"page"`
	PageSize        int     `json:"page_size"`
	FirstPageURL    string  `json:"first_page_url"`
	PreviousPageURL *string `json:"previous_page_url"`
	URL             string  `json:"url"`
	NextPageURL     *string `json:"next_page_url"`
	Key             string  `json:"key"`
}

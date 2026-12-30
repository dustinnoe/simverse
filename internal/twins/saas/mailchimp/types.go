package mailchimp

const (
	// DefaultAPIKey is the built-in Mailchimp API key (passed as HTTP Basic Auth password with any username).
	DefaultAPIKey = "simverse-mailchimp-key-us1"
	// DefaultOAuthToken is the built-in Mailchimp OAuth 2.0 access token (passed via Bearer or OAuth header).
	DefaultOAuthToken = "simverse_mailchimp_oauth_token"
	// DefaultOAuthClientID is the built-in OAuth 2.0 client identifier for POST /oauth2/token.
	DefaultOAuthClientID = "simverse-mailchimp-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 client secret for POST /oauth2/token.
	DefaultOAuthClientSecret = "simverse-mailchimp-secret"
	// DefaultWebhookSecret is the default HMAC-SHA256 signing secret for outbound webhooks when none is configured.
	DefaultWebhookSecret = "simverse-mailchimp-webhook-secret"
	// DefaultDataCenter is the simulated Mailchimp data center prefix.
	DefaultDataCenter = "us1"

	errorDocsTypeURL = "https://mailchimp.com/developer/marketing/docs/errors/"

	kindList            = "list"
	kindMember          = "member"
	kindSegment         = "segment"
	kindCampaign        = "campaign"
	kindCampaignContent = "campaign_content"
	kindWebhook         = "webhook"
	kindCounter         = "counter"
)

type counterRecord struct {
	Value int64 `json:"value"`
}

// Link represents a HATEOAS link in Mailchimp Marketing API v3.0 responses.
type Link struct {
	Rel          string `json:"rel"`
	Href         string `json:"href"`
	Method       string `json:"method"`
	TargetSchema string `json:"targetSchema,omitempty"`
	Schema       string `json:"schema,omitempty"`
}

// ProblemError represents an RFC 7807 Problem Details error response returned by Mailchimp API v3.0.
type ProblemError struct {
	Type     string       `json:"type"`
	Title    string       `json:"title"`
	Status   int          `json:"status"`
	Detail   string       `json:"detail"`
	Instance string       `json:"instance"`
	Errors   []FieldError `json:"errors,omitempty"`
}

// FieldError provides field-level validation detail inside a ProblemError.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// ListContact represents the physical address and organization metadata for a Mailchimp audience/list.
type ListContact struct {
	Company  string `json:"company"`
	Address1 string `json:"address1"`
	Address2 string `json:"address2,omitempty"`
	City     string `json:"city"`
	State    string `json:"state"`
	Zip      string `json:"zip"`
	Country  string `json:"country"`
	Phone    string `json:"phone,omitempty"`
}

// CampaignDefaults stores default campaign headers for an audience/list.
type CampaignDefaults struct {
	FromName  string `json:"from_name"`
	FromEmail string `json:"from_email"`
	Subject   string `json:"subject"`
	Language  string `json:"language"`
}

// ListStats reports live subscriber and campaign metrics for an audience/list.
type ListStats struct {
	MemberCount               int     `json:"member_count"`
	TotalContacts             int     `json:"total_contacts"`
	UnsubscribeCount          int     `json:"unsubscribe_count"`
	CleanedCount              int     `json:"cleaned_count"`
	MemberCountSinceSend      int     `json:"member_count_since_send"`
	UnsubscribeCountSinceSend int     `json:"unsubscribe_count_since_send"`
	CleanedCountSinceSend     int     `json:"cleaned_count_since_send"`
	CampaignCount             int     `json:"campaign_count"`
	CampaignLastSent          string  `json:"campaign_last_sent"`
	MergeFieldCount           int     `json:"merge_field_count"`
	AvgSubRate                float64 `json:"avg_sub_rate"`
	AvgUnsubRate              float64 `json:"avg_unsub_rate"`
	TargetSubRate             float64 `json:"target_sub_rate"`
	OpenRate                  float64 `json:"open_rate"`
	ClickRate                 float64 `json:"click_rate"`
	LastSubDate               string  `json:"last_sub_date"`
	LastUnsubDate             string  `json:"last_unsub_date"`
}

// List represents a Mailchimp Audience (List) resource.
type List struct {
	ID                   string           `json:"id"`
	WebID                int64            `json:"web_id"`
	Name                 string           `json:"name"`
	Contact              ListContact      `json:"contact"`
	PermissionReminder   string           `json:"permission_reminder"`
	UseArchiveBar        bool             `json:"use_archive_bar"`
	CampaignDefaults     CampaignDefaults `json:"campaign_defaults"`
	NotifyOnSubscribe    string           `json:"notify_on_subscribe"`
	NotifyOnUnsubscribe  string           `json:"notify_on_unsubscribe"`
	DateCreated          string           `json:"date_created"`
	ListRating           int              `json:"list_rating"`
	EmailTypeOption      bool             `json:"email_type_option"`
	SubscribeURLShort    string           `json:"subscribe_url_short"`
	SubscribeURLLong     string           `json:"subscribe_url_long"`
	BeamerAddress        string           `json:"beamer_address"`
	Visibility           string           `json:"visibility"`
	DoubleOptin          bool             `json:"double_optin"`
	HasWelcome           bool             `json:"has_welcome"`
	MarketingPermissions bool             `json:"marketing_permissions"`
	Modules              []string         `json:"modules"`
	Stats                ListStats        `json:"stats"`
	Links                []Link           `json:"_links,omitempty"`
}

// MemberTag represents a tag attached to a list member.
type MemberTag struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	DateAdded string `json:"date_added,omitempty"`
}

// MemberLocation stores optional geographic metadata for a list member.
type MemberLocation struct {
	Latitude    float64 `json:"latitude"`
	Longitude   float64 `json:"longitude"`
	GMTOff      int     `json:"gmtoff"`
	DSTOff      int     `json:"dstoff"`
	CountryCode string  `json:"country_code"`
	Timezone    string  `json:"timezone"`
}

// MemberStats represents engagement metrics for a list member.
type MemberStats struct {
	AvgOpenRate  float64 `json:"avg_open_rate"`
	AvgClickRate float64 `json:"avg_click_rate"`
}

// Member represents a subscriber in a Mailchimp audience/list.
type Member struct {
	ID              string          `json:"id"`
	EmailAddress    string          `json:"email_address"`
	UniqueEmailID   string          `json:"unique_email_id"`
	FullName        string          `json:"full_name"`
	WebID           int64           `json:"web_id"`
	EmailType       string          `json:"email_type"`
	Status          string          `json:"status"`
	UnsubscribeReason string        `json:"unsubscribe_reason,omitempty"`
	MergeFields     map[string]any  `json:"merge_fields"`
	Interests       map[string]bool `json:"interests"`
	Stats           MemberStats     `json:"stats"`
	IPSignup        string          `json:"ip_signup"`
	TimestampSignup string          `json:"timestamp_signup"`
	IPOpt           string          `json:"ip_opt"`
	TimestampOpt    string          `json:"timestamp_opt"`
	MemberRating    int             `json:"member_rating"`
	LastChanged     string          `json:"last_changed"`
	Language        string          `json:"language"`
	VIP             bool            `json:"vip"`
	EmailClient     string          `json:"email_client"`
	Location        MemberLocation  `json:"location"`
	Source          string          `json:"source"`
	TagsCount       int             `json:"tags_count"`
	Tags            []MemberTag     `json:"tags"`
	ListID          string          `json:"list_id"`
	Links           []Link          `json:"_links,omitempty"`
}

// SegmentCondition represents a single rule in a saved segment's options.
type SegmentCondition struct {
	ConditionType string `json:"condition_type,omitempty"`
	Field         string `json:"field,omitempty"`
	Op            string `json:"op,omitempty"`
	Value         any    `json:"value,omitempty"`
}

// SegmentOptions defines matching rules for a saved Mailchimp segment.
type SegmentOptions struct {
	Match      string             `json:"match,omitempty"`
	Conditions []SegmentCondition `json:"conditions,omitempty"`
}

// Segment represents an audience segment (static or saved).
type Segment struct {
	ID            int64           `json:"id"`
	Name          string          `json:"name"`
	MemberCount   int             `json:"member_count"`
	Type          string          `json:"type"`
	CreatedAt     string          `json:"created_at"`
	UpdatedAt     string          `json:"updated_at"`
	Options       *SegmentOptions `json:"options,omitempty"`
	ListID        string          `json:"list_id"`
	StaticMembers []string        `json:"-"`
	Links         []Link          `json:"_links,omitempty"`
}

// storedSegment wraps Segment with StaticMembers persisted to the store.
type storedSegment struct {
	Segment
	StaticMembers []string `json:"static_members,omitempty"`
}

// CampaignSegmentOpts optionally narrows campaign recipients to a segment.
type CampaignSegmentOpts struct {
	SavedSegmentID int64              `json:"saved_segment_id,omitempty"`
	Match          string             `json:"match,omitempty"`
	Conditions     []SegmentCondition `json:"conditions,omitempty"`
}

// CampaignRecipients identifies the target audience and segment for a campaign.
type CampaignRecipients struct {
	ListID         string               `json:"list_id"`
	ListIsActive   bool                 `json:"list_is_active"`
	ListName       string               `json:"list_name"`
	SegmentText    string               `json:"segment_text"`
	RecipientCount int                  `json:"recipient_count"`
	SegmentOpts    *CampaignSegmentOpts `json:"segment_opts,omitempty"`
}

// CampaignSettings configures subject, sender, and metadata for a campaign.
type CampaignSettings struct {
	SubjectLine     string `json:"subject_line"`
	PreviewText     string `json:"preview_text"`
	Title           string `json:"title"`
	FromName        string `json:"from_name"`
	ReplyTo         string `json:"reply_to"`
	UseConversation bool   `json:"use_conversation"`
	ToName          string `json:"to_name"`
	FolderID        string `json:"folder_id"`
	Authenticate    bool   `json:"authenticate"`
	AutoFooter      bool   `json:"auto_footer"`
	InlineCSS       bool   `json:"inline_css"`
	AutoTweet       bool   `json:"auto_tweet"`
	FBComments      bool   `json:"fb_comments"`
	Timewarp        bool   `json:"timewarp"`
	TemplateID      int64  `json:"template_id"`
	DragAndDrop     bool   `json:"drag_and_drop"`
}

// CampaignTracking configures open and click tracking options for a campaign.
type CampaignTracking struct {
	Opens           bool   `json:"opens"`
	HTMLClicks      bool   `json:"html_clicks"`
	TextClicks      bool   `json:"text_clicks"`
	GoalTracking    bool   `json:"goal_tracking"`
	Ecomm360        bool   `json:"ecomm360"`
	GoogleAnalytics string `json:"google_analytics"`
	Clicktale       string `json:"clicktale"`
}

// CampaignDeliveryStatus reports delivery progress for a campaign.
type CampaignDeliveryStatus struct {
	Enabled        bool   `json:"enabled"`
	CanCancel      bool   `json:"can_cancel"`
	Status         string `json:"status"`
	EmailsSent     int    `json:"emails_sent"`
	EmailsCanceled int    `json:"emails_canceled"`
}

// Campaign represents a Mailchimp email campaign resource.
type Campaign struct {
	ID              string                 `json:"id"`
	WebID           int64                  `json:"web_id"`
	Type            string                 `json:"type"`
	CreateTime      string                 `json:"create_time"`
	ArchiveURL      string                 `json:"archive_url"`
	LongArchiveURL  string                 `json:"long_archive_url"`
	Status          string                 `json:"status"`
	EmailsSent      int                    `json:"emails_sent"`
	SendTime        string                 `json:"send_time"`
	ContentType     string                 `json:"content_type"`
	NeedsBlockRefresh bool                 `json:"needs_block_refresh"`
	Resendable      bool                   `json:"resendable"`
	Recipients      CampaignRecipients     `json:"recipients"`
	Settings        CampaignSettings       `json:"settings"`
	Tracking        CampaignTracking       `json:"tracking"`
	DeliveryStatus  CampaignDeliveryStatus `json:"delivery_status"`
	Links           []Link                 `json:"_links,omitempty"`
}

// CampaignContent holds the HTML and plain-text body for a campaign.
type CampaignContent struct {
	CampaignID  string `json:"-"`
	PlainText   string `json:"plain_text"`
	HTML        string `json:"html"`
	ArchiveHTML string `json:"archive_html"`
	Links       []Link `json:"_links,omitempty"`
}

// WebhookEvents defines which list events trigger a Mailchimp webhook.
type WebhookEvents struct {
	Subscribe   bool `json:"subscribe"`
	Unsubscribe bool `json:"unsubscribe"`
	Profile     bool `json:"profile"`
	Cleaned     bool `json:"cleaned"`
	Upemail     bool `json:"upemail"`
	Campaign    bool `json:"campaign"`
}

// WebhookSources defines which mutation sources trigger a Mailchimp webhook.
type WebhookSources struct {
	User  bool `json:"user"`
	Admin bool `json:"admin"`
	API   bool `json:"api"`
}

// Webhook represents a list-scoped Mailchimp webhook subscription.
type Webhook struct {
	ID      string         `json:"id"`
	URL     string         `json:"url"`
	Events  WebhookEvents  `json:"events"`
	Sources WebhookSources `json:"sources"`
	ListID  string         `json:"list_id"`
	Secret  string         `json:"-"`
	Links   []Link         `json:"_links,omitempty"`
}

// storedWebhook persists the optional signing secret alongside the public Webhook fields.
type storedWebhook struct {
	Webhook
	Secret string `json:"secret,omitempty"`
}

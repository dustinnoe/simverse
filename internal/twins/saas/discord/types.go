package discord

// Built-in default credentials and identities for the Discord SaaS twin.
const (
	// DefaultBotToken is the built-in Bot token accepted via "Authorization: Bot <token>".
	DefaultBotToken = "MTsimverse.discord.bot_token"
	// DefaultOAuthToken is the built-in OAuth 2.0 Bearer token accepted via "Authorization: Bearer <token>".
	DefaultOAuthToken = "simverse_discord_oauth_token"
	// DefaultOAuthClientID is the built-in OAuth 2.0 application client_id.
	DefaultOAuthClientID = "simverse-discord-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 application client_secret.
	DefaultOAuthClientSecret = "simverse-discord-secret"

	// DefaultBotUserID is the Snowflake ID of the built-in Simverse Discord bot user.
	DefaultBotUserID = "1200000000000000001"
	// DefaultOAuthUserID is the Snowflake ID of the built-in Simverse OAuth user.
	DefaultOAuthUserID = "1200000000000000002"
	// DefaultApplicationID is the Snowflake ID of the built-in Simverse Discord application.
	DefaultApplicationID = "1200000000000000000"
)

// Discord channel type constants (API v10).
const (
	ChannelTypeGuildText          = 0
	ChannelTypeDM                 = 1
	ChannelTypeGuildVoice         = 2
	ChannelTypeGroupDM            = 3
	ChannelTypeGuildCategory      = 4
	ChannelTypeGuildAnnouncement  = 5
	ChannelTypeAnnouncementThread = 10
	ChannelTypePublicThread       = 11
	ChannelTypePrivateThread      = 12
	ChannelTypeGuildStageVoice    = 13
	ChannelTypeGuildForum         = 15
)

// Discord message type constants (API v10).
const (
	MessageTypeDefault = 0
	MessageTypeReply   = 19
)

// Discord webhook type constants (API v10).
const (
	WebhookTypeIncoming        = 1
	WebhookTypeChannelFollower = 2
	WebhookTypeApplication     = 3
)

// Discord API JSON error codes.
const (
	ErrCodeGeneral             = 0
	ErrCodeUnknownChannel      = 10003
	ErrCodeUnknownGuild        = 10004
	ErrCodeUnknownMember       = 10007
	ErrCodeUnknownMessage      = 10008
	ErrCodeUnknownRole         = 10011
	ErrCodeUnknownUser         = 10013
	ErrCodeUnknownWebhook      = 10015
	ErrCodeUnknownBan          = 10026
	ErrCodeThreadAlreadyExists = 160004
	ErrCodeEmptyMessage        = 50006
	ErrCodeInvalidWebhookToken = 50027
	ErrCodeInvalidFormBody     = 50035
)

// User represents a Discord user object.
type User struct {
	ID            string  `json:"id" yaml:"id"`
	Username      string  `json:"username" yaml:"username"`
	Discriminator string  `json:"discriminator" yaml:"discriminator"`
	GlobalName    *string `json:"global_name" yaml:"global_name"`
	Avatar        *string `json:"avatar" yaml:"avatar"`
	Bot           bool    `json:"bot,omitempty" yaml:"bot,omitempty"`
	System        bool    `json:"system,omitempty" yaml:"system,omitempty"`
	Email         string  `json:"email,omitempty" yaml:"email,omitempty"`
	Verified      bool    `json:"verified,omitempty" yaml:"verified,omitempty"`
	Flags         int     `json:"flags,omitempty" yaml:"flags,omitempty"`
}

// Guild represents a Discord guild (server) object.
type Guild struct {
	ID                          string   `json:"id" yaml:"id"`
	Name                        string   `json:"name" yaml:"name"`
	Icon                        *string  `json:"icon" yaml:"icon"`
	Description                 *string  `json:"description" yaml:"description"`
	OwnerID                     string   `json:"owner_id" yaml:"owner_id"`
	AFKChannelID                *string  `json:"afk_channel_id" yaml:"afk_channel_id"`
	AFKTimeout                  int      `json:"afk_timeout" yaml:"afk_timeout"`
	VerificationLevel           int      `json:"verification_level" yaml:"verification_level"`
	DefaultMessageNotifications int      `json:"default_message_notifications" yaml:"default_message_notifications"`
	ExplicitContentFilter       int      `json:"explicit_content_filter" yaml:"explicit_content_filter"`
	PreferredLocale             string   `json:"preferred_locale" yaml:"preferred_locale"`
	SystemChannelID             *string  `json:"system_channel_id" yaml:"system_channel_id"`
	Features                    []string `json:"features" yaml:"features"`
	Roles                       []Role   `json:"roles,omitempty" yaml:"roles,omitempty"`
}

// PartialGuild is the summary guild object returned by GET /users/@me/guilds.
type PartialGuild struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Icon        *string  `json:"icon"`
	Owner       bool     `json:"owner"`
	Permissions string   `json:"permissions"`
	Features    []string `json:"features"`
}

// PermissionOverwrite represents a channel permission overwrite.
type PermissionOverwrite struct {
	ID    string `json:"id" yaml:"id"`
	Type  int    `json:"type" yaml:"type"`
	Allow string `json:"allow" yaml:"allow"`
	Deny  string `json:"deny" yaml:"deny"`
}

// ThreadMetadata carries thread-specific fields on Discord thread channels.
type ThreadMetadata struct {
	Archived            bool   `json:"archived" yaml:"archived"`
	AutoArchiveDuration int    `json:"auto_archive_duration" yaml:"auto_archive_duration"`
	ArchiveTimestamp    string `json:"archive_timestamp" yaml:"archive_timestamp"`
	Locked              bool   `json:"locked" yaml:"locked"`
	Invitable           *bool  `json:"invitable,omitempty" yaml:"invitable,omitempty"`
	CreateTimestamp     string `json:"create_timestamp,omitempty" yaml:"create_timestamp,omitempty"`
}

// Channel represents a Discord channel or thread object.
type Channel struct {
	ID                   string                `json:"id" yaml:"id"`
	Type                 int                   `json:"type" yaml:"type"`
	GuildID              string                `json:"guild_id,omitempty" yaml:"guild_id,omitempty"`
	Position             int                   `json:"position" yaml:"position"`
	PermissionOverwrites []PermissionOverwrite `json:"permission_overwrites,omitempty" yaml:"permission_overwrites,omitempty"`
	Name                 string                `json:"name" yaml:"name"`
	Topic                *string               `json:"topic" yaml:"topic"`
	NSFW                 bool                  `json:"nsfw" yaml:"nsfw"`
	LastMessageID        *string               `json:"last_message_id" yaml:"last_message_id"`
	Bitrate              int                   `json:"bitrate,omitempty" yaml:"bitrate,omitempty"`
	UserLimit            int                   `json:"user_limit,omitempty" yaml:"user_limit,omitempty"`
	RateLimitPerUser     int                   `json:"rate_limit_per_user" yaml:"rate_limit_per_user"`
	ParentID             *string               `json:"parent_id" yaml:"parent_id"`
	OwnerID              string                `json:"owner_id,omitempty" yaml:"owner_id,omitempty"`
	MessageCount         int                   `json:"message_count,omitempty" yaml:"message_count,omitempty"`
	MemberCount          int                   `json:"member_count,omitempty" yaml:"member_count,omitempty"`
	ThreadMetadata       *ThreadMetadata       `json:"thread_metadata,omitempty" yaml:"thread_metadata,omitempty"`
}

// isThread reports whether the channel is a Discord thread type.
func (c Channel) isThread() bool {
	return c.Type == ChannelTypeAnnouncementThread ||
		c.Type == ChannelTypePublicThread ||
		c.Type == ChannelTypePrivateThread
}

// Role represents a Discord guild role object.
type Role struct {
	ID           string  `json:"id" yaml:"id"`
	GuildID      string  `json:"-" yaml:"guild_id,omitempty"`
	Name         string  `json:"name" yaml:"name"`
	Color        int     `json:"color" yaml:"color"`
	Hoist        bool    `json:"hoist" yaml:"hoist"`
	UnicodeEmoji *string `json:"unicode_emoji" yaml:"unicode_emoji"`
	Position     int     `json:"position" yaml:"position"`
	Permissions  string  `json:"permissions" yaml:"permissions"`
	Managed      bool    `json:"managed" yaml:"managed"`
	Mentionable  bool    `json:"mentionable" yaml:"mentionable"`
	Flags        int     `json:"flags" yaml:"flags"`
}

// storedRole persists Role along with its parent GuildID in the record repository.
type storedRole struct {
	GuildID string `json:"guild_id"`
	Role    Role   `json:"role"`
}

// Member represents a Discord guild member object.
type Member struct {
	GuildID                    string  `json:"-"`
	UserID                     string  `json:"-"`
	User                       *User   `json:"user,omitempty"`
	Nick                       *string `json:"nick"`
	Avatar                     *string `json:"avatar"`
	Roles                      []string `json:"roles"`
	JoinedAt                   string  `json:"joined_at"`
	Deaf                       bool    `json:"deaf"`
	Mute                       bool    `json:"mute"`
	Flags                      int     `json:"flags"`
	Pending                    bool    `json:"pending,omitempty"`
	CommunicationDisabledUntil *string `json:"communication_disabled_until"`
}

// storedMember persists guild membership keyed by guild_id/user_id.
type storedMember struct {
	GuildID                    string   `json:"guild_id"`
	UserID                     string   `json:"user_id"`
	Nick                       *string  `json:"nick"`
	Avatar                     *string  `json:"avatar"`
	Roles                      []string `json:"roles"`
	JoinedAt                   string   `json:"joined_at"`
	Deaf                       bool     `json:"deaf"`
	Mute                       bool     `json:"mute"`
	Flags                      int      `json:"flags"`
	Pending                    bool     `json:"pending,omitempty"`
	CommunicationDisabledUntil *string  `json:"communication_disabled_until"`
}

// Ban represents a Discord guild ban object.
type Ban struct {
	Reason *string `json:"reason"`
	User   User    `json:"user"`
}

// storedBan persists a guild ban keyed by guild_id/user_id.
type storedBan struct {
	GuildID string  `json:"guild_id"`
	UserID  string  `json:"user_id"`
	Reason  *string `json:"reason"`
	User    User    `json:"user"`
}

// MessageReference links a reply or crosspost to a referenced message.
type MessageReference struct {
	Type            int    `json:"type,omitempty" yaml:"type,omitempty"`
	MessageID       string `json:"message_id,omitempty" yaml:"message_id,omitempty"`
	ChannelID       string `json:"channel_id,omitempty" yaml:"channel_id,omitempty"`
	GuildID         string `json:"guild_id,omitempty" yaml:"guild_id,omitempty"`
	FailIfNotExists *bool  `json:"fail_if_not_exists,omitempty" yaml:"fail_if_not_exists,omitempty"`
}

// Emoji represents a partial Discord emoji object used in reactions.
type Emoji struct {
	ID       *string `json:"id"`
	Name     string  `json:"name"`
	Animated bool    `json:"animated,omitempty"`
}

// Reaction represents an aggregated reaction entry on a message.
type Reaction struct {
	Count int   `json:"count"`
	Me    bool  `json:"me"`
	Emoji Emoji `json:"emoji"`
}

// storedReactionEntry tracks the individual users who reacted with an emoji.
type storedReactionEntry struct {
	Emoji   Emoji    `json:"emoji"`
	UserIDs []string `json:"user_ids"`
}

// Message represents a Discord channel message object.
type Message struct {
	ID               string           `json:"id"`
	Type             int              `json:"type"`
	ChannelID        string           `json:"channel_id"`
	Author           User             `json:"author"`
	Content          string           `json:"content"`
	Timestamp        string           `json:"timestamp"`
	EditedTimestamp  *string          `json:"edited_timestamp"`
	TTS              bool             `json:"tts"`
	MentionEveryone  bool             `json:"mention_everyone"`
	Mentions         []User           `json:"mentions"`
	MentionRoles     []string         `json:"mention_roles"`
	Attachments      []map[string]any `json:"attachments"`
	Embeds           []map[string]any `json:"embeds"`
	Components       []map[string]any `json:"components"`
	Reactions        []Reaction       `json:"reactions,omitempty"`
	Pinned           bool             `json:"pinned"`
	WebhookID        string           `json:"webhook_id,omitempty"`
	Flags            int              `json:"flags"`
	MessageReference *MessageReference `json:"message_reference,omitempty"`
	Thread           *Channel         `json:"thread,omitempty"`
}

// storedMessage wraps Message with per-user reaction tracking for accurate counts and "me" flags.
type storedMessage struct {
	Message        Message                        `json:"message"`
	ReactionUsers  map[string]storedReactionEntry `json:"reaction_users,omitempty"`
}

// Webhook represents a Discord channel webhook object.
type Webhook struct {
	ID            string  `json:"id" yaml:"id"`
	Type          int     `json:"type" yaml:"type"`
	GuildID       string  `json:"guild_id,omitempty" yaml:"guild_id,omitempty"`
	ChannelID     string  `json:"channel_id" yaml:"channel_id"`
	User          *User   `json:"user,omitempty" yaml:"user,omitempty"`
	Name          string  `json:"name" yaml:"name"`
	Avatar        *string `json:"avatar" yaml:"avatar"`
	Token         string  `json:"token,omitempty" yaml:"token,omitempty"`
	ApplicationID *string `json:"application_id" yaml:"application_id"`
	URL           string  `json:"url,omitempty" yaml:"url,omitempty"`
}

// EventWebhook configures an outbound HTTP webhook listener for Simverse event dispatch.
type EventWebhook struct {
	ID     string   `json:"id" yaml:"id"`
	URL    string   `json:"url" yaml:"url"`
	Secret string   `json:"secret,omitempty" yaml:"secret,omitempty"`
	Events []string `json:"events,omitempty" yaml:"events,omitempty"`
	Active bool     `json:"active" yaml:"active"`
}

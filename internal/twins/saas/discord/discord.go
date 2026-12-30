package discord

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time verification that Twin satisfies core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

const discordEpochMS int64 = 1420070400000

// Twin implements the Discord HTTP REST API v10 SaaS twin (discord.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
	lastMS   int64
	seq      int64
}

type authContext struct {
	cred saasutil.Credential
	kind string // "bot" or "bearer"
	user User
}

func strPtr(s string) *string { return &s }

func defaultBotUser() User {
	return User{
		ID:            DefaultBotUserID,
		Username:      "simverse-bot",
		Discriminator: "0",
		GlobalName:    strPtr("Simverse Bot"),
		Avatar:        nil,
		Bot:           true,
		Verified:      true,
	}
}

func defaultOAuthUser() User {
	return User{
		ID:            DefaultOAuthUserID,
		Username:      "simverse-user",
		Discriminator: "0",
		GlobalName:    strPtr("Simverse User"),
		Avatar:        nil,
		Bot:           false,
		Email:         "simverse@example.com",
		Verified:      true,
	}
}

func defaultCredentials() []saasutil.Credential {
	return []saasutil.Credential{
		{
			ID:    "default-discord-bot",
			Kind:  saasutil.AuthKindBot,
			Token: DefaultBotToken,
			Owner: DefaultBotUserID,
			Scopes: []string{
				"bot",
				"applications.commands",
			},
			Metadata: map[string]string{
				"username": "simverse-bot",
			},
		},
		{
			ID:    "default-discord-oauth",
			Kind:  saasutil.AuthKindBearer,
			Token: DefaultOAuthToken,
			Owner: DefaultOAuthUserID,
			Email: "simverse@example.com",
			Scopes: []string{
				"identify",
				"guilds",
				"email",
			},
			Metadata: map[string]string{
				"username": "simverse-user",
			},
		},
		{
			ID:           "default-discord-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        DefaultOAuthUserID,
			Email:        "simverse@example.com",
			Scopes:       []string{"identify", "guilds"},
		},
	}
}

// New creates a new Discord SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("discord")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin name.
func (t *Twin) Name() string { return "discord" }

// Hostnames returns the virtual hostnames routed to the Discord twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"discord." + t.tld,
	}
}

// Handler returns the HTTP handler for the Discord twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset wipes all persisted Discord records and resets internal Snowflake sequence state.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lastMS = 0
	t.seq = 0
	return t.repo.ClearTwin(ctx)
}

// Seed populates initial Discord credentials, users, guilds, channels, roles, members, bans, messages, and webhooks.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBot); err != nil {
		return fmt.Errorf("seed discord auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedMessage struct {
		ID               string            `json:"id"`
		ChannelID        string            `json:"channel_id"`
		AuthorID         string            `json:"author_id"`
		Author           *User             `json:"author"`
		Content          string            `json:"content"`
		Embeds           []map[string]any  `json:"embeds"`
		Components       []map[string]any  `json:"components"`
		TTS              bool              `json:"tts"`
		Pinned           bool              `json:"pinned"`
		Timestamp        string            `json:"timestamp"`
		MessageReference *MessageReference `json:"message_reference"`
	}
	type seedWebhook struct {
		ID        string  `json:"id"`
		GuildID   string  `json:"guild_id"`
		ChannelID string  `json:"channel_id"`
		Name      string  `json:"name"`
		Avatar    *string `json:"avatar"`
		Token     string  `json:"token"`
		Type      int     `json:"type"`
	}
	type seedChannel struct {
		ID               string        `json:"id"`
		GuildID          string        `json:"guild_id"`
		Name             string        `json:"name"`
		Type             int           `json:"type"`
		Topic            *string       `json:"topic"`
		Position         int           `json:"position"`
		ParentID         *string       `json:"parent_id"`
		NSFW             bool          `json:"nsfw"`
		RateLimitPerUser int           `json:"rate_limit_per_user"`
		Messages         []seedMessage `json:"messages"`
		Webhooks         []seedWebhook `json:"webhooks"`
	}
	type seedMember struct {
		GuildID  string   `json:"guild_id"`
		UserID   string   `json:"user_id"`
		User     *User    `json:"user"`
		Nick     *string  `json:"nick"`
		Roles    []string `json:"roles"`
		JoinedAt string   `json:"joined_at"`
		Deaf     bool     `json:"deaf"`
		Mute     bool     `json:"mute"`
	}
	type seedBan struct {
		GuildID string  `json:"guild_id"`
		UserID  string  `json:"user_id"`
		User    *User   `json:"user"`
		Reason  *string `json:"reason"`
	}
	type seedGuild struct {
		ID                          string        `json:"id"`
		Name                        string        `json:"name"`
		Icon                        *string       `json:"icon"`
		Description                 *string       `json:"description"`
		OwnerID                     string        `json:"owner_id"`
		VerificationLevel           int           `json:"verification_level"`
		DefaultMessageNotifications int           `json:"default_message_notifications"`
		ExplicitContentFilter       int           `json:"explicit_content_filter"`
		PreferredLocale             string        `json:"preferred_locale"`
		Features                    []string      `json:"features"`
		Roles                       []Role        `json:"roles"`
		Channels                    []seedChannel `json:"channels"`
		Members                     []seedMember  `json:"members"`
		Bans                        []seedBan     `json:"bans"`
	}
	type seedEventWebhook struct {
		ID     string   `json:"id"`
		URL    string   `json:"url"`
		Secret string   `json:"secret"`
		Events []string `json:"events"`
		Active *bool    `json:"active"`
	}

	var seed struct {
		Users         []User             `json:"users"`
		Guilds        []seedGuild        `json:"guilds"`
		Channels      []seedChannel      `json:"channels"`
		Roles         []Role             `json:"roles"`
		Members       []seedMember       `json:"members"`
		Bans          []seedBan          `json:"bans"`
		Messages      []seedMessage      `json:"messages"`
		Webhooks      []seedWebhook      `json:"webhooks"`
		EventWebhooks []seedEventWebhook `json:"event_webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode discord seed: %w", err)
	}

	now := store.NowUTC()

	// 1. Users
	for _, u := range seed.Users {
		if u.ID == "" {
			u.ID = t.nextSnowflakeLocked()
		}
		if u.Discriminator == "" {
			u.Discriminator = "0"
		}
		if u.Username == "" {
			u.Username = "user-" + u.ID
		}
		if err := t.repo.Put(ctx, "user", u.ID, u); err != nil {
			return err
		}
	}

	putRole := func(guildID string, r Role) error {
		if r.ID == "" {
			r.ID = t.nextSnowflakeLocked()
		}
		if r.Name == "" {
			r.Name = "new role"
		}
		if r.Permissions == "" {
			r.Permissions = "0"
		}
		r.GuildID = guildID
		return t.repo.Put(ctx, "role", roleKey(guildID, r.ID), storedRole{GuildID: guildID, Role: r})
	}

	putMember := func(guildID string, m seedMember) error {
		uid := m.UserID
		if m.User != nil {
			if m.User.ID == "" {
				m.User.ID = t.nextSnowflakeLocked()
			}
			if m.User.Discriminator == "" {
				m.User.Discriminator = "0"
			}
			if uid == "" {
				uid = m.User.ID
			}
			if err := t.repo.Put(ctx, "user", m.User.ID, *m.User); err != nil {
				return err
			}
		}
		if uid == "" {
			return nil
		}
		roles := m.Roles
		if roles == nil {
			roles = []string{}
		}
		joinedAt := m.JoinedAt
		if joinedAt == "" {
			joinedAt = now
		}
		sm := storedMember{
			GuildID:  guildID,
			UserID:   uid,
			Nick:     m.Nick,
			Roles:    roles,
			JoinedAt: joinedAt,
			Deaf:     m.Deaf,
			Mute:     m.Mute,
		}
		return t.repo.Put(ctx, "member", memberKey(guildID, uid), sm)
	}

	putBan := func(guildID string, b seedBan) error {
		uid := b.UserID
		var usr User
		if b.User != nil {
			usr = *b.User
			if usr.ID == "" {
				usr.ID = uid
			}
			if usr.ID == "" {
				usr.ID = t.nextSnowflakeLocked()
			}
			if usr.Discriminator == "" {
				usr.Discriminator = "0"
			}
			uid = usr.ID
			_ = t.repo.Put(ctx, "user", usr.ID, usr)
		} else if uid != "" {
			usr = t.resolveUserOrStubLocked(ctx, uid)
		} else {
			return nil
		}
		sb := storedBan{
			GuildID: guildID,
			UserID:  uid,
			Reason:  b.Reason,
			User:    usr,
		}
		return t.repo.Put(ctx, "ban", banKey(guildID, uid), sb)
	}

	putMessage := func(channelID string, sm seedMessage) error {
		if sm.ID == "" {
			sm.ID = t.nextSnowflakeLocked()
		}
		if channelID == "" {
			channelID = sm.ChannelID
		}
		var author User
		if sm.Author != nil {
			author = *sm.Author
			if author.ID == "" {
				author.ID = DefaultBotUserID
			}
			if author.Discriminator == "" {
				author.Discriminator = "0"
			}
		} else if sm.AuthorID != "" {
			author = t.resolveUserOrStubLocked(ctx, sm.AuthorID)
		} else {
			author = defaultBotUser()
		}
		ts := sm.Timestamp
		if ts == "" {
			ts = now
		}
		msgType := MessageTypeDefault
		if sm.MessageReference != nil && sm.MessageReference.MessageID != "" {
			msgType = MessageTypeReply
		}
		msg := Message{
			ID:               sm.ID,
			Type:             msgType,
			ChannelID:        channelID,
			Author:           author,
			Content:          sm.Content,
			Timestamp:        ts,
			TTS:              sm.TTS,
			Pinned:           sm.Pinned,
			Mentions:         []User{},
			MentionRoles:     []string{},
			Attachments:      []map[string]any{},
			Embeds:           nonNilMaps(sm.Embeds),
			Components:       nonNilMaps(sm.Components),
			MessageReference: sm.MessageReference,
		}
		if err := t.repo.Put(ctx, "message", messageKey(channelID, msg.ID), storedMessage{Message: msg}); err != nil {
			return err
		}
		var ch Channel
		if err := t.repo.Get(ctx, "channel", channelID, &ch); err == nil {
			idCopy := msg.ID
			ch.LastMessageID = &idCopy
			_ = t.repo.Put(ctx, "channel", ch.ID, ch)
		}
		return nil
	}

	putWebhook := func(guildID, channelID string, sw seedWebhook) error {
		if sw.ID == "" {
			sw.ID = t.nextSnowflakeLocked()
		}
		if channelID == "" {
			channelID = sw.ChannelID
		}
		if guildID == "" {
			guildID = sw.GuildID
			if guildID == "" && channelID != "" {
				var ch Channel
				if err := t.repo.Get(ctx, "channel", channelID, &ch); err == nil {
					guildID = ch.GuildID
				}
			}
		}
		if sw.Name == "" {
			sw.Name = "Simverse Webhook"
		}
		if sw.Token == "" {
			sw.Token = saasutil.RandomID("wh_", 24)
		}
		whType := sw.Type
		if whType == 0 {
			whType = WebhookTypeIncoming
		}
		bot := defaultBotUser()
		wh := Webhook{
			ID:        sw.ID,
			Type:      whType,
			GuildID:   guildID,
			ChannelID: channelID,
			User:      &bot,
			Name:      sw.Name,
			Avatar:    sw.Avatar,
			Token:     sw.Token,
			URL:       t.webhookURL(sw.ID, sw.Token),
		}
		return t.repo.Put(ctx, "webhook", wh.ID, wh)
	}

	putChannel := func(guildID string, sc seedChannel) error {
		if sc.ID == "" {
			sc.ID = t.nextSnowflakeLocked()
		}
		if guildID == "" {
			guildID = sc.GuildID
		}
		ch := Channel{
			ID:               sc.ID,
			Type:             sc.Type,
			GuildID:          guildID,
			Position:         sc.Position,
			Name:             sc.Name,
			Topic:            sc.Topic,
			NSFW:             sc.NSFW,
			RateLimitPerUser: sc.RateLimitPerUser,
			ParentID:         sc.ParentID,
		}
		if ch.isThread() {
			ch.ThreadMetadata = &ThreadMetadata{
				Archived:            false,
				AutoArchiveDuration: 1440,
				ArchiveTimestamp:    now,
				Locked:              false,
				CreateTimestamp:     now,
			}
			ch.MemberCount = 1
		}
		if err := t.repo.Put(ctx, "channel", ch.ID, ch); err != nil {
			return err
		}
		for _, m := range sc.Messages {
			if err := putMessage(ch.ID, m); err != nil {
				return err
			}
		}
		for _, wh := range sc.Webhooks {
			if err := putWebhook(guildID, ch.ID, wh); err != nil {
				return err
			}
		}
		return nil
	}

	// 2. Guilds (and nested roles/channels/members/bans)
	for _, sg := range seed.Guilds {
		if sg.ID == "" {
			sg.ID = t.nextSnowflakeLocked()
		}
		if sg.OwnerID == "" {
			sg.OwnerID = DefaultBotUserID
		}
		if sg.PreferredLocale == "" {
			sg.PreferredLocale = "en-US"
		}
		features := sg.Features
		if features == nil {
			features = []string{}
		}
		g := Guild{
			ID:                          sg.ID,
			Name:                        sg.Name,
			Icon:                        sg.Icon,
			Description:                 sg.Description,
			OwnerID:                     sg.OwnerID,
			AFKTimeout:                  300,
			VerificationLevel:           sg.VerificationLevel,
			DefaultMessageNotifications: sg.DefaultMessageNotifications,
			ExplicitContentFilter:       sg.ExplicitContentFilter,
			PreferredLocale:             sg.PreferredLocale,
			Features:                    features,
		}
		if err := t.repo.Put(ctx, "guild", g.ID, g); err != nil {
			return err
		}

		// Ensure @everyone role exists unless explicitly seeded.
		hasEveryone := false
		for _, r := range sg.Roles {
			if r.ID == g.ID || r.Name == "@everyone" {
				hasEveryone = true
			}
			if err := putRole(g.ID, r); err != nil {
				return err
			}
		}
		if !hasEveryone {
			if err := putRole(g.ID, Role{
				ID:          g.ID,
				Name:        "@everyone",
				Position:    0,
				Permissions: "1071698660929",
			}); err != nil {
				return err
			}
		}

		for _, sc := range sg.Channels {
			if err := putChannel(g.ID, sc); err != nil {
				return err
			}
		}
		for _, sm := range sg.Members {
			if err := putMember(g.ID, sm); err != nil {
				return err
			}
		}
		for _, sb := range sg.Bans {
			if err := putBan(g.ID, sb); err != nil {
				return err
			}
		}
	}

	// 3. Top-level roles, channels, members, bans, messages, webhooks
	for _, r := range seed.Roles {
		if r.GuildID == "" {
			continue
		}
		if err := putRole(r.GuildID, r); err != nil {
			return err
		}
	}
	for _, sc := range seed.Channels {
		if err := putChannel(sc.GuildID, sc); err != nil {
			return err
		}
	}
	for _, sm := range seed.Members {
		if sm.GuildID == "" {
			continue
		}
		if err := putMember(sm.GuildID, sm); err != nil {
			return err
		}
	}
	for _, sb := range seed.Bans {
		if sb.GuildID == "" {
			continue
		}
		if err := putBan(sb.GuildID, sb); err != nil {
			return err
		}
	}
	for _, sm := range seed.Messages {
		if sm.ChannelID == "" {
			continue
		}
		if err := putMessage(sm.ChannelID, sm); err != nil {
			return err
		}
	}
	for _, sw := range seed.Webhooks {
		if sw.ChannelID == "" {
			continue
		}
		if err := putWebhook(sw.GuildID, sw.ChannelID, sw); err != nil {
			return err
		}
	}

	// 4. Outbound event webhooks
	for _, eh := range seed.EventWebhooks {
		if eh.URL == "" {
			continue
		}
		if eh.ID == "" {
			eh.ID = t.nextSnowflakeLocked()
		}
		active := true
		if eh.Active != nil {
			active = *eh.Active
		}
		events := eh.Events
		if len(events) == 0 {
			events = []string{"*"}
		}
		hook := EventWebhook{
			ID:     eh.ID,
			URL:    eh.URL,
			Secret: eh.Secret,
			Events: events,
			Active: active,
		}
		if err := t.repo.Put(ctx, "event_webhook", hook.ID, hook); err != nil {
			return err
		}
	}

	return nil
}

// nextSnowflakeLocked generates a monotonically increasing 64-bit Discord Snowflake numeric string.
func (t *Twin) nextSnowflakeLocked() string {
	nowMS := time.Now().UTC().UnixMilli()
	if nowMS < discordEpochMS {
		nowMS = discordEpochMS
	}
	if nowMS <= t.lastMS {
		nowMS = t.lastMS
		t.seq = (t.seq + 1) & 0xFFF
		if t.seq == 0 {
			nowMS++
		}
	} else {
		t.seq = 0
	}
	t.lastMS = nowMS
	id := (uint64(nowMS-discordEpochMS) << 22) | (1 << 17) | uint64(t.seq)
	return strconv.FormatUint(id, 10)
}

func (t *Twin) webhookURL(id, token string) string {
	return fmt.Sprintf("https://discord.%s/api/v10/webhooks/%s/%s", t.tld, id, token)
}

// dispatchEvent sends signed outbound webhook notifications for configured EventWebhooks.
func (t *Twin) dispatchEvent(ctx context.Context, eventType string, data any) {
	if t.webhooks == nil {
		return
	}
	recs, err := t.repo.List(ctx, "event_webhook")
	if err != nil || len(recs) == 0 {
		return
	}
	envelope := map[string]any{
		"t":         eventType,
		"timestamp": store.NowUTC(),
		"d":         data,
	}
	payload, err := json.Marshal(envelope)
	if err != nil {
		return
	}
	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	for _, rec := range recs {
		var hook EventWebhook
		if err := json.Unmarshal(rec.Payload, &hook); err != nil || !hook.Active || hook.URL == "" {
			continue
		}
		if !eventMatches(hook.Events, eventType) {
			continue
		}
		headers := map[string]string{
			"X-Discord-Event":       eventType,
			"X-Signature-Timestamp": ts,
		}
		if hook.Secret != "" {
			signed := append([]byte(ts), payload...)
			headers["X-Signature-SHA256"] = saasutil.HMACSHA256Hex(hook.Secret, signed)
		}
		t.webhooks.DispatchAsync(hook.ID, eventType, hook.URL, payload, headers)
	}
}

func eventMatches(events []string, eventType string) bool {
	if len(events) == 0 {
		return true
	}
	for _, e := range events {
		if e == "*" || strings.EqualFold(e, eventType) {
			return true
		}
	}
	return false
}

// authenticate validates Discord's Authorization header ("Bot <token>" or "Bearer <token>").
func (t *Twin) authenticate(r *http.Request) (*authContext, bool) {
	scheme, token := saasutil.ParseAuthHeader(r)
	if scheme == "" || token == "" {
		return nil, false
	}
	ctx := r.Context()
	switch {
	case strings.EqualFold(scheme, "Bot"):
		cred, ok := t.auth.ValidateToken(ctx, token, saasutil.AuthKindBot)
		if !ok {
			return nil, false
		}
		usr := t.resolveUserForCred(ctx, cred, true)
		return &authContext{cred: cred, kind: "bot", user: usr}, true
	case strings.EqualFold(scheme, "Bearer"):
		cred, ok := t.auth.ValidateToken(ctx, token, saasutil.AuthKindBearer, saasutil.AuthKindOAuthAccess)
		if !ok {
			return nil, false
		}
		usr := t.resolveUserForCred(ctx, cred, false)
		return &authContext{cred: cred, kind: "bearer", user: usr}, true
	default:
		return nil, false
	}
}

func (t *Twin) resolveUserForCred(ctx context.Context, cred saasutil.Credential, isBot bool) User {
	if cred.Owner != "" {
		if usr, ok := t.getUser(ctx, cred.Owner); ok {
			return usr
		}
		if cred.Owner == DefaultBotUserID {
			return defaultBotUser()
		}
		if cred.Owner == DefaultOAuthUserID {
			return defaultOAuthUser()
		}
		// Synthesize a user matching the credential owner if not explicitly stored.
		username := cred.Metadata["username"]
		if username == "" {
			username = cred.Owner
		}
		return User{
			ID:            cred.Owner,
			Username:      username,
			Discriminator: "0",
			GlobalName:    strPtr(username),
			Bot:           isBot,
			Email:         cred.Email,
			Verified:      true,
		}
	}
	if isBot {
		return defaultBotUser()
	}
	return defaultOAuthUser()
}

func (t *Twin) getUser(ctx context.Context, userID string) (User, bool) {
	var u User
	if err := t.repo.Get(ctx, "user", userID, &u); err == nil {
		return u, true
	}
	if userID == DefaultBotUserID {
		return defaultBotUser(), true
	}
	if userID == DefaultOAuthUserID {
		return defaultOAuthUser(), true
	}
	return User{}, false
}

func (t *Twin) resolveUserOrStubLocked(ctx context.Context, userID string) User {
	if u, ok := t.getUser(ctx, userID); ok {
		return u
	}
	u := User{
		ID:            userID,
		Username:      "user-" + userID,
		Discriminator: "0",
		GlobalName:    strPtr("User " + userID),
	}
	_ = t.repo.Put(ctx, "user", u.ID, u)
	return u
}

func writeDiscordError(w http.ResponseWriter, status, code int, message string) {
	saasutil.WriteJSON(w, status, map[string]any{
		"message": message,
		"code":    code,
	})
}

func writeUnauthorized(w http.ResponseWriter) {
	writeDiscordError(w, http.StatusUnauthorized, ErrCodeGeneral, "401: Unauthorized")
}

func writeMethodNotAllowed(w http.ResponseWriter) {
	writeDiscordError(w, http.StatusMethodNotAllowed, ErrCodeGeneral, "405: Method Not Allowed")
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	rawPath := r.URL.EscapedPath()
	if rawPath == "" {
		rawPath = r.URL.Path
	}

	// Unauthenticated root/health probe only.
	if r.Method == http.MethodGet && (rawPath == "/" || rawPath == "/health") {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"status":      "ok",
			"service":     "simverse-discord",
			"api_version": "v10",
		})
		return
	}

	// Normalize /api/v10/... or /api/... prefix.
	var rel string
	switch {
	case rawPath == "/api/v10" || rawPath == "/api/v10/":
		rel = ""
	case strings.HasPrefix(rawPath, "/api/v10/"):
		rel = strings.TrimPrefix(rawPath, "/api/v10/")
	case rawPath == "/api" || rawPath == "/api/":
		rel = ""
	case strings.HasPrefix(rawPath, "/api/"):
		rel = strings.TrimPrefix(rawPath, "/api/")
	default:
		writeDiscordError(w, http.StatusNotFound, ErrCodeGeneral, "404: Not Found")
		return
	}

	rel = strings.Trim(rel, "/")
	if rel == "" {
		writeDiscordError(w, http.StatusNotFound, ErrCodeGeneral, "404: Not Found")
		return
	}

	rawSegs := strings.Split(rel, "/")
	segs := make([]string, len(rawSegs))
	for i, s := range rawSegs {
		u, err := url.PathUnescape(s)
		if err != nil {
			segs[i] = s
		} else {
			segs[i] = u
		}
	}

	// 1. Unauthenticated OAuth2 token & revoke endpoints.
	if segs[0] == "oauth2" {
		if len(segs) == 2 && segs[1] == "token" {
			t.handleOAuth2Token(w, r)
			return
		}
		if len(segs) == 3 && segs[1] == "token" && segs[2] == "revoke" {
			t.handleOAuth2Revoke(w, r)
			return
		}
	}

	// 2. Unauthenticated token-URL webhook endpoints:
	//    /webhooks/{id}/{token}
	//    /webhooks/{id}/{token}/messages/{msg_id}
	if segs[0] == "webhooks" && len(segs) >= 3 {
		t.routeWebhookWithToken(w, r, segs[1], segs[2], segs[3:])
		return
	}

	// 3. All remaining API routes require valid Discord Bot or Bearer authentication.
	ac, ok := t.authenticate(r)
	if !ok {
		writeUnauthorized(w)
		return
	}

	switch segs[0] {
	case "oauth2":
		if len(segs) == 2 && segs[1] == "@me" {
			t.handleOAuth2Me(w, r, ac)
			return
		}
	case "users":
		t.routeUsers(w, r, ac, segs[1:])
		return
	case "guilds":
		t.routeGuilds(w, r, ac, segs[1:])
		return
	case "channels":
		t.routeChannels(w, r, ac, segs[1:])
		return
	case "webhooks":
		t.routeWebhooksAuth(w, r, ac, segs[1:])
		return
	}

	writeDiscordError(w, http.StatusNotFound, ErrCodeGeneral, "404: Not Found")
}

// Repository key helpers.
func roleKey(guildID, roleID string) string       { return guildID + "/" + roleID }
func memberKey(guildID, userID string) string     { return guildID + "/" + userID }
func banKey(guildID, userID string) string        { return guildID + "/" + userID }
func messageKey(channelID, msgID string) string   { return channelID + "/" + msgID }

func nonNilMaps(in []map[string]any) []map[string]any {
	if in == nil {
		return []map[string]any{}
	}
	return in
}

func snowflakeLess(a, b string) bool {
	ua, ea := strconv.ParseUint(a, 10, 64)
	ub, eb := strconv.ParseUint(b, 10, 64)
	if ea == nil && eb == nil {
		return ua < ub
	}
	return a < b
}

func isNotFound(err error) bool {
	return errors.Is(err, store.ErrNotFound)
}

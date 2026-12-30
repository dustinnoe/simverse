package discord

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// ==================== OAuth2 ====================

func (t *Twin) handleOAuth2Token(w http.ResponseWriter, r *http.Request) {
	t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
		TokenPrefix:   "discord_at_",
		RefreshPrefix: "discord_rt_",
		DefaultScope:  "identify guilds",
		ExpiresIn:     604800,
		AllowedGrants: []string{"authorization_code", "refresh_token", "client_credentials"},
	})
}

func (t *Twin) handleOAuth2Revoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "malformed revoke request body",
		})
		return
	}

	clientID := saasutil.StringParam(params, "client_id")
	clientSecret := saasutil.StringParam(params, "client_secret")
	if basicUser, basicPass, ok := saasutil.ExtractBasic(r); ok {
		if clientID == "" {
			clientID = basicUser
		}
		if clientSecret == "" {
			clientSecret = basicPass
		}
	}

	if clientID != "" {
		creds, err := t.auth.ListEffective(r.Context())
		if err != nil {
			writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, "internal error")
			return
		}
		validClient := false
		for _, c := range creds {
			if c.Kind == saasutil.AuthKindOAuthClient && c.ClientID == clientID && (c.ClientSecret == "" || c.ClientSecret == clientSecret) && !c.Revoked && !c.IsExpired() {
				validClient = true
				break
			}
		}
		if !validClient {
			saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
				"error":             "invalid_client",
				"error_description": "invalid client credentials",
			})
			return
		}
	}

	token := saasutil.StringParam(params, "token")
	if token == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "token is required",
		})
		return
	}

	t.mu.Lock()
	_, err = t.auth.RevokeByToken(r.Context(), token)
	t.mu.Unlock()
	if err != nil {
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{})
}

func (t *Twin) handleOAuth2Me(w http.ResponseWriter, r *http.Request, ac *authContext) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}
	scopes := ac.cred.Scopes
	if len(scopes) == 0 {
		scopes = []string{"identify", "guilds"}
	}
	expires := ac.cred.ExpiresAt
	if expires == "" {
		expires = time.Now().UTC().Add(7 * 24 * time.Hour).Format(time.RFC3339)
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"application": map[string]any{
			"id":          DefaultApplicationID,
			"name":        "Simverse Discord App",
			"description": "Simverse simulated Discord OAuth2 application",
		},
		"scopes":  scopes,
		"expires": expires,
		"user":    ac.user,
	})
}

// ==================== Users ====================

func (t *Twin) routeUsers(w http.ResponseWriter, r *http.Request, ac *authContext, rest []string) {
	if len(rest) == 1 {
		if rest[0] == "@me" {
			switch r.Method {
			case http.MethodGet:
				saasutil.WriteJSON(w, http.StatusOK, ac.user)
			case http.MethodPatch:
				t.handlePatchCurrentUser(w, r, ac)
			default:
				writeMethodNotAllowed(w)
			}
			return
		}
		if r.Method == http.MethodGet {
			u, ok := t.getUser(r.Context(), rest[0])
			if !ok {
				writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownUser, "Unknown User")
				return
			}
			saasutil.WriteJSON(w, http.StatusOK, u)
			return
		}
		writeMethodNotAllowed(w)
		return
	}
	if len(rest) == 2 && rest[0] == "@me" && rest[1] == "guilds" {
		if r.Method != http.MethodGet {
			writeMethodNotAllowed(w)
			return
		}
		t.handleGetCurrentUserGuilds(w, r, ac)
		return
	}
	writeDiscordError(w, http.StatusNotFound, ErrCodeGeneral, "404: Not Found")
}

func (t *Twin) handlePatchCurrentUser(w http.ResponseWriter, r *http.Request, ac *authContext) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body")
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	u := ac.user
	if v, ok := body["username"].(string); ok && strings.TrimSpace(v) != "" {
		u.Username = strings.TrimSpace(v)
	}
	if v, exists := body["global_name"]; exists {
		if v == nil {
			u.GlobalName = nil
		} else if s, ok := v.(string); ok {
			u.GlobalName = strPtr(s)
		}
	}
	if v, exists := body["avatar"]; exists {
		if v == nil {
			u.Avatar = nil
		} else if s, ok := v.(string); ok {
			u.Avatar = strPtr(s)
		}
	}
	if err := t.repo.Put(r.Context(), "user", u.ID, u); err != nil {
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, u)
}

func (t *Twin) handleGetCurrentUserGuilds(w http.ResponseWriter, r *http.Request, ac *authContext) {
	ctx := r.Context()
	guilds, err := t.listAllGuilds(ctx)
	if err != nil {
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}

	// Build set of guild IDs where user is an explicit member.
	memberGuilds := make(map[string]bool)
	if mrecs, err := t.repo.List(ctx, "member"); err == nil {
		for _, rec := range mrecs {
			var sm storedMember
			if json.Unmarshal(rec.Payload, &sm) == nil && sm.UserID == ac.user.ID {
				memberGuilds[sm.GuildID] = true
			}
		}
	}

	out := make([]PartialGuild, 0, len(guilds))
	for _, g := range guilds {
		isOwner := g.OwnerID == ac.user.ID
		if !isOwner && !memberGuilds[g.ID] {
			continue
		}
		perms := "1071698660929"
		if isOwner {
			perms = "2147483647"
		}
		features := g.Features
		if features == nil {
			features = []string{}
		}
		out = append(out, PartialGuild{
			ID:          g.ID,
			Name:        g.Name,
			Icon:        g.Icon,
			Owner:       isOwner,
			Permissions: perms,
			Features:    features,
		})
	}

	out = filterSnowflakes(out, func(p PartialGuild) string { return p.ID }, r, 200)
	saasutil.WriteJSON(w, http.StatusOK, out)
}

// ==================== Guilds ====================

func (t *Twin) routeGuilds(w http.ResponseWriter, r *http.Request, ac *authContext, rest []string) {
	// /guilds
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListGuilds(w, r)
		case http.MethodPost:
			t.handleCreateGuild(w, r, ac)
		default:
			writeMethodNotAllowed(w)
		}
		return
	}

	guildID := rest[0]

	// /guilds/{guild_id}
	if len(rest) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.handleGetGuild(w, r, guildID)
		case http.MethodPatch:
			t.handlePatchGuild(w, r, guildID)
		case http.MethodDelete:
			t.handleDeleteGuild(w, r, guildID)
		default:
			writeMethodNotAllowed(w)
		}
		return
	}

	switch rest[1] {
	case "channels":
		if len(rest) == 2 {
			switch r.Method {
			case http.MethodGet:
				t.handleListGuildChannels(w, r, guildID)
			case http.MethodPost:
				t.handleCreateGuildChannel(w, r, guildID)
			default:
				writeMethodNotAllowed(w)
			}
			return
		}
	case "roles":
		if len(rest) == 2 {
			switch r.Method {
			case http.MethodGet:
				t.handleListGuildRoles(w, r, guildID)
			case http.MethodPost:
				t.handleCreateGuildRole(w, r, guildID)
			default:
				writeMethodNotAllowed(w)
			}
			return
		}
		if len(rest) == 3 {
			roleID := rest[2]
			switch r.Method {
			case http.MethodPatch:
				t.handlePatchGuildRole(w, r, guildID, roleID)
			case http.MethodDelete:
				t.handleDeleteGuildRole(w, r, guildID, roleID)
			default:
				writeMethodNotAllowed(w)
			}
			return
		}
	case "members":
		if len(rest) == 2 {
			if r.Method == http.MethodGet {
				t.handleListGuildMembers(w, r, guildID)
				return
			}
			writeMethodNotAllowed(w)
			return
		}
		if len(rest) == 3 {
			if rest[2] == "search" && r.Method == http.MethodGet {
				t.handleSearchGuildMembers(w, r, guildID)
				return
			}
			userID := rest[2]
			switch r.Method {
			case http.MethodGet:
				t.handleGetGuildMember(w, r, guildID, userID)
			case http.MethodPut:
				t.handlePutGuildMember(w, r, guildID, userID)
			case http.MethodPatch:
				t.handlePatchGuildMember(w, r, guildID, userID)
			case http.MethodDelete:
				t.handleDeleteGuildMember(w, r, guildID, userID)
			default:
				writeMethodNotAllowed(w)
			}
			return
		}
		if len(rest) == 5 && rest[3] == "roles" {
			userID, roleID := rest[2], rest[4]
			switch r.Method {
			case http.MethodPut:
				t.handleAddMemberRole(w, r, guildID, userID, roleID)
			case http.MethodDelete:
				t.handleRemoveMemberRole(w, r, guildID, userID, roleID)
			default:
				writeMethodNotAllowed(w)
			}
			return
		}
	case "bans":
		if len(rest) == 2 {
			if r.Method == http.MethodGet {
				t.handleListGuildBans(w, r, guildID)
				return
			}
			writeMethodNotAllowed(w)
			return
		}
		if len(rest) == 3 {
			userID := rest[2]
			switch r.Method {
			case http.MethodGet:
				t.handleGetGuildBan(w, r, guildID, userID)
			case http.MethodPut:
				t.handleCreateGuildBan(w, r, guildID, userID)
			case http.MethodDelete:
				t.handleDeleteGuildBan(w, r, guildID, userID)
			default:
				writeMethodNotAllowed(w)
			}
			return
		}
	case "webhooks":
		if len(rest) == 2 && r.Method == http.MethodGet {
			t.handleListGuildWebhooks(w, r, guildID)
			return
		}
	case "threads":
		if len(rest) == 3 && rest[2] == "active" && r.Method == http.MethodGet {
			t.handleListGuildActiveThreads(w, r, guildID)
			return
		}
	}

	writeDiscordError(w, http.StatusNotFound, ErrCodeGeneral, "404: Not Found")
}

func (t *Twin) listAllGuilds(ctx context.Context) ([]Guild, error) {
	recs, err := t.repo.List(ctx, "guild")
	if err != nil {
		return nil, err
	}
	guilds := make([]Guild, 0, len(recs))
	for _, rec := range recs {
		var g Guild
		if json.Unmarshal(rec.Payload, &g) == nil {
			if g.Features == nil {
				g.Features = []string{}
			}
			guilds = append(guilds, g)
		}
	}
	sort.Slice(guilds, func(i, j int) bool { return snowflakeLess(guilds[i].ID, guilds[j].ID) })
	return guilds, nil
}

func (t *Twin) listGuildRoles(ctx context.Context, guildID string) []Role {
	recs, err := t.repo.List(ctx, "role")
	if err != nil {
		return []Role{}
	}
	roles := make([]Role, 0)
	for _, rec := range recs {
		var sr storedRole
		if json.Unmarshal(rec.Payload, &sr) == nil && sr.GuildID == guildID {
			roles = append(roles, sr.Role)
		}
	}
	sort.Slice(roles, func(i, j int) bool {
		if roles[i].Position != roles[j].Position {
			return roles[i].Position < roles[j].Position
		}
		return snowflakeLess(roles[i].ID, roles[j].ID)
	})
	return roles
}

func (t *Twin) handleListGuilds(w http.ResponseWriter, r *http.Request) {
	guilds, err := t.listAllGuilds(r.Context())
	if err != nil {
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	for i := range guilds {
		guilds[i].Roles = t.listGuildRoles(r.Context(), guilds[i].ID)
	}
	guilds = filterSnowflakes(guilds, func(g Guild) string { return g.ID }, r, 200)
	saasutil.WriteJSON(w, http.StatusOK, guilds)
}

func (t *Twin) handleCreateGuild(w http.ResponseWriter, r *http.Request, ac *authContext) {
	var body struct {
		Name                        string    `json:"name"`
		Icon                        *string   `json:"icon"`
		Description                 *string   `json:"description"`
		VerificationLevel           int       `json:"verification_level"`
		DefaultMessageNotifications int       `json:"default_message_notifications"`
		ExplicitContentFilter       int       `json:"explicit_content_filter"`
		PreferredLocale             string    `json:"preferred_locale"`
		Roles                       []Role    `json:"roles"`
		Channels                    []Channel `json:"channels"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if len(body.Name) < 2 || len(body.Name) > 100 {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body: name must be between 2 and 100 characters")
		return
	}
	if body.PreferredLocale == "" {
		body.PreferredLocale = "en-US"
	}

	t.mu.Lock()
	ctx := r.Context()
	g := Guild{
		ID:                          t.nextSnowflakeLocked(),
		Name:                        body.Name,
		Icon:                        body.Icon,
		Description:                 body.Description,
		OwnerID:                     ac.user.ID,
		AFKTimeout:                  300,
		VerificationLevel:           body.VerificationLevel,
		DefaultMessageNotifications: body.DefaultMessageNotifications,
		ExplicitContentFilter:       body.ExplicitContentFilter,
		PreferredLocale:             body.PreferredLocale,
		Features:                    []string{},
	}
	if err := t.repo.Put(ctx, "guild", g.ID, g); err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}

	// Create @everyone role (id == guild_id).
	everyone := Role{
		ID:          g.ID,
		Name:        "@everyone",
		Position:    0,
		Permissions: "1071698660929",
	}
	_ = t.repo.Put(ctx, "role", roleKey(g.ID, everyone.ID), storedRole{GuildID: g.ID, Role: everyone})

	for _, rInput := range body.Roles {
		if rInput.Name == "@everyone" {
			continue
		}
		rInput.ID = t.nextSnowflakeLocked()
		if rInput.Name == "" {
			rInput.Name = "new role"
		}
		if rInput.Permissions == "" {
			rInput.Permissions = "0"
		}
		_ = t.repo.Put(ctx, "role", roleKey(g.ID, rInput.ID), storedRole{GuildID: g.ID, Role: rInput})
	}

	for _, chInput := range body.Channels {
		chInput.ID = t.nextSnowflakeLocked()
		chInput.GuildID = g.ID
		_ = t.repo.Put(ctx, "channel", chInput.ID, chInput)
	}

	// Add creator as guild member.
	_ = t.repo.Put(ctx, "member", memberKey(g.ID, ac.user.ID), storedMember{
		GuildID:  g.ID,
		UserID:   ac.user.ID,
		Roles:    []string{},
		JoinedAt: store.NowUTC(),
	})

	g.Roles = t.listGuildRoles(ctx, g.ID)
	t.mu.Unlock()

	t.dispatchEvent(ctx, "GUILD_CREATE", g)
	saasutil.WriteJSON(w, http.StatusCreated, g)
}

func (t *Twin) handleGetGuild(w http.ResponseWriter, r *http.Request, guildID string) {
	var g Guild
	if err := t.repo.Get(r.Context(), "guild", guildID, &g); isNotFound(err) {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	} else if err != nil {
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	if g.Features == nil {
		g.Features = []string{}
	}
	g.Roles = t.listGuildRoles(r.Context(), g.ID)
	saasutil.WriteJSON(w, http.StatusOK, g)
}

func (t *Twin) handlePatchGuild(w http.ResponseWriter, r *http.Request, guildID string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var g Guild
	if err := t.repo.Get(ctx, "guild", guildID, &g); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	if v, ok := body["name"].(string); ok {
		v = strings.TrimSpace(v)
		if len(v) < 2 || len(v) > 100 {
			t.mu.Unlock()
			writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body: name must be between 2 and 100 characters")
			return
		}
		g.Name = v
	}
	if v, exists := body["description"]; exists {
		if v == nil {
			g.Description = nil
		} else if s, ok := v.(string); ok {
			g.Description = strPtr(s)
		}
	}
	if v, exists := body["icon"]; exists {
		if v == nil {
			g.Icon = nil
		} else if s, ok := v.(string); ok {
			g.Icon = strPtr(s)
		}
	}
	if v, ok := body["owner_id"].(string); ok && v != "" {
		g.OwnerID = v
	}
	if v, ok := body["preferred_locale"].(string); ok && v != "" {
		g.PreferredLocale = v
	}
	if v, ok := body["verification_level"].(float64); ok {
		g.VerificationLevel = int(v)
	}
	if v, ok := body["default_message_notifications"].(float64); ok {
		g.DefaultMessageNotifications = int(v)
	}
	if v, ok := body["explicit_content_filter"].(float64); ok {
		g.ExplicitContentFilter = int(v)
	}
	if v, ok := body["afk_timeout"].(float64); ok {
		g.AFKTimeout = int(v)
	}
	if v, exists := body["afk_channel_id"]; exists {
		if v == nil {
			g.AFKChannelID = nil
		} else if s, ok := v.(string); ok {
			g.AFKChannelID = strPtr(s)
		}
	}
	if v, exists := body["system_channel_id"]; exists {
		if v == nil {
			g.SystemChannelID = nil
		} else if s, ok := v.(string); ok {
			g.SystemChannelID = strPtr(s)
		}
	}
	if err := t.repo.Put(ctx, "guild", g.ID, g); err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	if g.Features == nil {
		g.Features = []string{}
	}
	g.Roles = t.listGuildRoles(ctx, g.ID)
	t.mu.Unlock()

	t.dispatchEvent(ctx, "GUILD_UPDATE", g)
	saasutil.WriteJSON(w, http.StatusOK, g)
}

func (t *Twin) handleDeleteGuild(w http.ResponseWriter, r *http.Request, guildID string) {
	t.mu.Lock()
	ctx := r.Context()
	deleted, err := t.repo.Delete(ctx, "guild", guildID)
	if err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	if !deleted {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}

	// Cascade delete channels (and their messages/webhooks), roles, members, bans.
	if chRecs, err := t.repo.List(ctx, "channel"); err == nil {
		for _, rec := range chRecs {
			var ch Channel
			if json.Unmarshal(rec.Payload, &ch) == nil && ch.GuildID == guildID {
				t.deleteChannelCascadeLocked(ctx, ch.ID)
			}
		}
	}
	if roleRecs, err := t.repo.List(ctx, "role"); err == nil {
		for _, rec := range roleRecs {
			var sr storedRole
			if json.Unmarshal(rec.Payload, &sr) == nil && sr.GuildID == guildID {
				_, _ = t.repo.Delete(ctx, "role", rec.Key)
			}
		}
	}
	if memRecs, err := t.repo.List(ctx, "member"); err == nil {
		for _, rec := range memRecs {
			var sm storedMember
			if json.Unmarshal(rec.Payload, &sm) == nil && sm.GuildID == guildID {
				_, _ = t.repo.Delete(ctx, "member", rec.Key)
			}
		}
	}
	if banRecs, err := t.repo.List(ctx, "ban"); err == nil {
		for _, rec := range banRecs {
			var sb storedBan
			if json.Unmarshal(rec.Payload, &sb) == nil && sb.GuildID == guildID {
				_, _ = t.repo.Delete(ctx, "ban", rec.Key)
			}
		}
	}
	t.mu.Unlock()

	t.dispatchEvent(ctx, "GUILD_DELETE", map[string]any{"id": guildID})
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) deleteChannelCascadeLocked(ctx context.Context, channelID string) {
	_, _ = t.repo.Delete(ctx, "channel", channelID)
	if msgRecs, err := t.repo.List(ctx, "message"); err == nil {
		for _, rec := range msgRecs {
			var sm storedMessage
			if json.Unmarshal(rec.Payload, &sm) == nil && sm.Message.ChannelID == channelID {
				_, _ = t.repo.Delete(ctx, "message", rec.Key)
			}
		}
	}
	if whRecs, err := t.repo.List(ctx, "webhook"); err == nil {
		for _, rec := range whRecs {
			var wh Webhook
			if json.Unmarshal(rec.Payload, &wh) == nil && wh.ChannelID == channelID {
				_, _ = t.repo.Delete(ctx, "webhook", rec.Key)
			}
		}
	}
}

// ==================== Channels ====================

func (t *Twin) handleListGuildChannels(w http.ResponseWriter, r *http.Request, guildID string) {
	ctx := r.Context()
	var g Guild
	if err := t.repo.Get(ctx, "guild", guildID, &g); isNotFound(err) {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	recs, err := t.repo.List(ctx, "channel")
	if err != nil {
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	out := make([]Channel, 0)
	for _, rec := range recs {
		var ch Channel
		if json.Unmarshal(rec.Payload, &ch) == nil && ch.GuildID == guildID && !ch.isThread() {
			out = append(out, ch)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Position != out[j].Position {
			return out[i].Position < out[j].Position
		}
		return snowflakeLess(out[i].ID, out[j].ID)
	})
	saasutil.WriteJSON(w, http.StatusOK, out)
}

func (t *Twin) handleCreateGuildChannel(w http.ResponseWriter, r *http.Request, guildID string) {
	var body struct {
		Name                 string                `json:"name"`
		Type                 int                   `json:"type"`
		Topic                *string               `json:"topic"`
		Bitrate              int                   `json:"bitrate"`
		UserLimit            int                   `json:"user_limit"`
		RateLimitPerUser     int                   `json:"rate_limit_per_user"`
		Position             int                   `json:"position"`
		ParentID             *string               `json:"parent_id"`
		NSFW                 bool                  `json:"nsfw"`
		PermissionOverwrites []PermissionOverwrite `json:"permission_overwrites"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" || len(body.Name) > 100 {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body: name must be between 1 and 100 characters")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var g Guild
	if err := t.repo.Get(ctx, "guild", guildID, &g); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	ch := Channel{
		ID:                   t.nextSnowflakeLocked(),
		Type:                 body.Type,
		GuildID:              guildID,
		Position:             body.Position,
		PermissionOverwrites: body.PermissionOverwrites,
		Name:                 body.Name,
		Topic:                body.Topic,
		NSFW:                 body.NSFW,
		Bitrate:              body.Bitrate,
		UserLimit:            body.UserLimit,
		RateLimitPerUser:     body.RateLimitPerUser,
		ParentID:             body.ParentID,
	}
	if err := t.repo.Put(ctx, "channel", ch.ID, ch); err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	t.mu.Unlock()

	t.dispatchEvent(ctx, "CHANNEL_CREATE", ch)
	saasutil.WriteJSON(w, http.StatusCreated, ch)
}

func (t *Twin) routeChannels(w http.ResponseWriter, r *http.Request, ac *authContext, rest []string) {
	if len(rest) == 0 {
		writeDiscordError(w, http.StatusNotFound, ErrCodeGeneral, "404: Not Found")
		return
	}
	channelID := rest[0]

	// /channels/{channel_id}
	if len(rest) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.handleGetChannel(w, r, channelID)
		case http.MethodPatch:
			t.handlePatchChannel(w, r, channelID)
		case http.MethodDelete:
			t.handleDeleteChannel(w, r, channelID)
		default:
			writeMethodNotAllowed(w)
		}
		return
	}

	switch rest[1] {
	case "messages":
		// /channels/{channel_id}/messages
		if len(rest) == 2 {
			switch r.Method {
			case http.MethodGet:
				t.handleListMessages(w, r, ac, channelID)
			case http.MethodPost:
				t.handleCreateMessage(w, r, ac, channelID)
			default:
				writeMethodNotAllowed(w)
			}
			return
		}
		msgID := rest[2]
		// /channels/{channel_id}/messages/{msg_id}
		if len(rest) == 3 {
			switch r.Method {
			case http.MethodGet:
				t.handleGetMessage(w, r, ac, channelID, msgID)
			case http.MethodPatch:
				t.handlePatchMessage(w, r, ac, channelID, msgID)
			case http.MethodDelete:
				t.handleDeleteMessage(w, r, channelID, msgID)
			default:
				writeMethodNotAllowed(w)
			}
			return
		}
		// /channels/{channel_id}/messages/{msg_id}/threads
		if len(rest) == 4 && rest[3] == "threads" {
			if r.Method == http.MethodPost {
				t.handleStartThreadFromMessage(w, r, ac, channelID, msgID)
				return
			}
			writeMethodNotAllowed(w)
			return
		}
		// /channels/{channel_id}/messages/{msg_id}/reactions/{emoji}
		if len(rest) == 5 && rest[3] == "reactions" {
			if r.Method == http.MethodGet {
				t.handleGetReactionUsers(w, r, channelID, msgID, rest[4])
				return
			}
			writeMethodNotAllowed(w)
			return
		}
		// /channels/{channel_id}/messages/{msg_id}/reactions/{emoji}/@me
		if len(rest) == 6 && rest[3] == "reactions" && rest[5] == "@me" {
			emojiParam := rest[4]
			switch r.Method {
			case http.MethodPut:
				t.handleAddReaction(w, r, ac, channelID, msgID, emojiParam)
			case http.MethodDelete:
				t.handleDeleteReaction(w, r, ac, channelID, msgID, emojiParam)
			default:
				writeMethodNotAllowed(w)
			}
			return
		}
	case "threads":
		if len(rest) == 2 {
			if r.Method == http.MethodPost {
				t.handleStartThreadWithoutMessage(w, r, ac, channelID)
				return
			}
			writeMethodNotAllowed(w)
			return
		}
	case "webhooks":
		if len(rest) == 2 {
			switch r.Method {
			case http.MethodGet:
				t.handleListChannelWebhooks(w, r, channelID)
			case http.MethodPost:
				t.handleCreateChannelWebhook(w, r, ac, channelID)
			default:
				writeMethodNotAllowed(w)
			}
			return
		}
	}

	writeDiscordError(w, http.StatusNotFound, ErrCodeGeneral, "404: Not Found")
}

func (t *Twin) handleGetChannel(w http.ResponseWriter, r *http.Request, channelID string) {
	var ch Channel
	if err := t.repo.Get(r.Context(), "channel", channelID, &ch); isNotFound(err) {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownChannel, "Unknown Channel")
		return
	} else if err != nil {
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ch)
}

func (t *Twin) handlePatchChannel(w http.ResponseWriter, r *http.Request, channelID string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var ch Channel
	if err := t.repo.Get(ctx, "channel", channelID, &ch); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownChannel, "Unknown Channel")
		return
	}
	if v, ok := body["name"].(string); ok && strings.TrimSpace(v) != "" {
		ch.Name = strings.TrimSpace(v)
	}
	if v, exists := body["topic"]; exists {
		if v == nil {
			ch.Topic = nil
		} else if s, ok := v.(string); ok {
			ch.Topic = strPtr(s)
		}
	}
	if v, ok := body["type"].(float64); ok {
		ch.Type = int(v)
	}
	if v, ok := body["position"].(float64); ok {
		ch.Position = int(v)
	}
	if v, ok := body["nsfw"].(bool); ok {
		ch.NSFW = v
	}
	if v, ok := body["rate_limit_per_user"].(float64); ok {
		ch.RateLimitPerUser = int(v)
	}
	if v, exists := body["parent_id"]; exists {
		if v == nil {
			ch.ParentID = nil
		} else if s, ok := v.(string); ok {
			ch.ParentID = strPtr(s)
		}
	}
	if ch.isThread() {
		if ch.ThreadMetadata == nil {
			ch.ThreadMetadata = &ThreadMetadata{AutoArchiveDuration: 1440, ArchiveTimestamp: store.NowUTC()}
		}
		if v, ok := body["archived"].(bool); ok {
			ch.ThreadMetadata.Archived = v
			ch.ThreadMetadata.ArchiveTimestamp = store.NowUTC()
		}
		if v, ok := body["locked"].(bool); ok {
			ch.ThreadMetadata.Locked = v
		}
		if v, ok := body["auto_archive_duration"].(float64); ok {
			ch.ThreadMetadata.AutoArchiveDuration = int(v)
		}
	}
	if err := t.repo.Put(ctx, "channel", ch.ID, ch); err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	t.mu.Unlock()

	t.dispatchEvent(ctx, "CHANNEL_UPDATE", ch)
	saasutil.WriteJSON(w, http.StatusOK, ch)
}

func (t *Twin) handleDeleteChannel(w http.ResponseWriter, r *http.Request, channelID string) {
	t.mu.Lock()
	ctx := r.Context()
	var ch Channel
	if err := t.repo.Get(ctx, "channel", channelID, &ch); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownChannel, "Unknown Channel")
		return
	}
	t.deleteChannelCascadeLocked(ctx, channelID)
	t.mu.Unlock()

	t.dispatchEvent(ctx, "CHANNEL_DELETE", ch)
	// Per Discord API v10 docs, DELETE /channels/{channel.id} returns the deleted channel object with 200 OK.
	saasutil.WriteJSON(w, http.StatusOK, ch)
}

// ==================== Roles ====================

func (t *Twin) handleListGuildRoles(w http.ResponseWriter, r *http.Request, guildID string) {
	var g Guild
	if err := t.repo.Get(r.Context(), "guild", guildID, &g); isNotFound(err) {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.listGuildRoles(r.Context(), guildID))
}

func (t *Twin) handleCreateGuildRole(w http.ResponseWriter, r *http.Request, guildID string) {
	var body struct {
		Name         string  `json:"name"`
		Permissions  string  `json:"permissions"`
		Color        int     `json:"color"`
		Hoist        bool    `json:"hoist"`
		UnicodeEmoji *string `json:"unicode_emoji"`
		Mentionable  bool    `json:"mentionable"`
		Position     int     `json:"position"`
	}
	// Discord allows an empty body for POST /guilds/{id}/roles (defaults to "new role").
	_ = saasutil.DecodeJSON(r, &body)

	t.mu.Lock()
	ctx := r.Context()
	var g Guild
	if err := t.repo.Get(ctx, "guild", guildID, &g); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = "new role"
	}
	perms := body.Permissions
	if perms == "" {
		perms = "0"
	}
	pos := body.Position
	if pos == 0 {
		pos = len(t.listGuildRoles(ctx, guildID))
	}
	role := Role{
		ID:           t.nextSnowflakeLocked(),
		GuildID:      guildID,
		Name:         name,
		Color:        body.Color,
		Hoist:        body.Hoist,
		UnicodeEmoji: body.UnicodeEmoji,
		Position:     pos,
		Permissions:  perms,
		Mentionable:  body.Mentionable,
	}
	if err := t.repo.Put(ctx, "role", roleKey(guildID, role.ID), storedRole{GuildID: guildID, Role: role}); err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	t.mu.Unlock()

	t.dispatchEvent(ctx, "GUILD_ROLE_CREATE", map[string]any{"guild_id": guildID, "role": role})
	saasutil.WriteJSON(w, http.StatusOK, role)
}

func (t *Twin) handlePatchGuildRole(w http.ResponseWriter, r *http.Request, guildID, roleID string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var g Guild
	if err := t.repo.Get(ctx, "guild", guildID, &g); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	var sr storedRole
	if err := t.repo.Get(ctx, "role", roleKey(guildID, roleID), &sr); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownRole, "Unknown Role")
		return
	}
	if v, ok := body["name"].(string); ok && strings.TrimSpace(v) != "" {
		sr.Role.Name = strings.TrimSpace(v)
	}
	if v, ok := body["permissions"].(string); ok {
		sr.Role.Permissions = v
	}
	if v, ok := body["color"].(float64); ok {
		sr.Role.Color = int(v)
	}
	if v, ok := body["hoist"].(bool); ok {
		sr.Role.Hoist = v
	}
	if v, ok := body["mentionable"].(bool); ok {
		sr.Role.Mentionable = v
	}
	if v, ok := body["position"].(float64); ok {
		sr.Role.Position = int(v)
	}
	if v, exists := body["unicode_emoji"]; exists {
		if v == nil {
			sr.Role.UnicodeEmoji = nil
		} else if s, ok := v.(string); ok {
			sr.Role.UnicodeEmoji = strPtr(s)
		}
	}
	if err := t.repo.Put(ctx, "role", roleKey(guildID, roleID), sr); err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	t.mu.Unlock()

	t.dispatchEvent(ctx, "GUILD_ROLE_UPDATE", map[string]any{"guild_id": guildID, "role": sr.Role})
	saasutil.WriteJSON(w, http.StatusOK, sr.Role)
}

func (t *Twin) handleDeleteGuildRole(w http.ResponseWriter, r *http.Request, guildID, roleID string) {
	t.mu.Lock()
	ctx := r.Context()
	var g Guild
	if err := t.repo.Get(ctx, "guild", guildID, &g); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	if roleID == guildID {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Cannot delete @everyone role")
		return
	}
	deleted, err := t.repo.Delete(ctx, "role", roleKey(guildID, roleID))
	if err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	if !deleted {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownRole, "Unknown Role")
		return
	}

	// Remove deleted role ID from all members in this guild.
	if memRecs, err := t.repo.List(ctx, "member"); err == nil {
		for _, rec := range memRecs {
			var sm storedMember
			if json.Unmarshal(rec.Payload, &sm) == nil && sm.GuildID == guildID {
				filtered := make([]string, 0, len(sm.Roles))
				changed := false
				for _, rid := range sm.Roles {
					if rid == roleID {
						changed = true
						continue
					}
					filtered = append(filtered, rid)
				}
				if changed {
					sm.Roles = filtered
					_ = t.repo.Put(ctx, "member", rec.Key, sm)
				}
			}
		}
	}
	t.mu.Unlock()

	t.dispatchEvent(ctx, "GUILD_ROLE_DELETE", map[string]any{"guild_id": guildID, "role_id": roleID})
	w.WriteHeader(http.StatusNoContent)
}

// ==================== Members ====================

func (t *Twin) hydrateMember(ctx context.Context, sm storedMember) Member {
	usr, ok := t.getUser(ctx, sm.UserID)
	if !ok {
		usr = User{ID: sm.UserID, Username: "user-" + sm.UserID, Discriminator: "0"}
	}
	roles := sm.Roles
	if roles == nil {
		roles = []string{}
	}
	return Member{
		GuildID:                    sm.GuildID,
		UserID:                     sm.UserID,
		User:                       &usr,
		Nick:                       sm.Nick,
		Avatar:                     sm.Avatar,
		Roles:                      roles,
		JoinedAt:                   sm.JoinedAt,
		Deaf:                       sm.Deaf,
		Mute:                       sm.Mute,
		Flags:                      sm.Flags,
		Pending:                    sm.Pending,
		CommunicationDisabledUntil: sm.CommunicationDisabledUntil,
	}
}

func (t *Twin) handleListGuildMembers(w http.ResponseWriter, r *http.Request, guildID string) {
	ctx := r.Context()
	var g Guild
	if err := t.repo.Get(ctx, "guild", guildID, &g); isNotFound(err) {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	recs, err := t.repo.List(ctx, "member")
	if err != nil {
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	out := make([]Member, 0)
	for _, rec := range recs {
		var sm storedMember
		if json.Unmarshal(rec.Payload, &sm) == nil && sm.GuildID == guildID {
			out = append(out, t.hydrateMember(ctx, sm))
		}
	}
	sort.Slice(out, func(i, j int) bool { return snowflakeLess(out[i].UserID, out[j].UserID) })
	out = filterSnowflakes(out, func(m Member) string { return m.UserID }, r, 1000)
	saasutil.WriteJSON(w, http.StatusOK, out)
}

func (t *Twin) handleSearchGuildMembers(w http.ResponseWriter, r *http.Request, guildID string) {
	ctx := r.Context()
	var g Guild
	if err := t.repo.Get(ctx, "guild", guildID, &g); isNotFound(err) {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("query")))
	limit := saasutil.IntQuery(r, "limit", 100, 1000)
	recs, _ := t.repo.List(ctx, "member")
	out := make([]Member, 0)
	for _, rec := range recs {
		var sm storedMember
		if json.Unmarshal(rec.Payload, &sm) == nil && sm.GuildID == guildID {
			m := t.hydrateMember(ctx, sm)
			nick := ""
			if m.Nick != nil {
				nick = strings.ToLower(*m.Nick)
			}
			uname := ""
			if m.User != nil {
				uname = strings.ToLower(m.User.Username)
			}
			if q == "" || strings.HasPrefix(uname, q) || strings.HasPrefix(nick, q) || strings.Contains(uname, q) {
				out = append(out, m)
				if len(out) >= limit {
					break
				}
			}
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, out)
}

func (t *Twin) handleGetGuildMember(w http.ResponseWriter, r *http.Request, guildID, userID string) {
	ctx := r.Context()
	var g Guild
	if err := t.repo.Get(ctx, "guild", guildID, &g); isNotFound(err) {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	var sm storedMember
	if err := t.repo.Get(ctx, "member", memberKey(guildID, userID), &sm); isNotFound(err) {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownMember, "Unknown Member")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.hydrateMember(ctx, sm))
}

func (t *Twin) handlePutGuildMember(w http.ResponseWriter, r *http.Request, guildID, userID string) {
	var body struct {
		Nick  *string  `json:"nick"`
		Roles []string `json:"roles"`
		Mute  bool     `json:"mute"`
		Deaf  bool     `json:"deaf"`
	}
	_ = saasutil.DecodeJSON(r, &body)

	t.mu.Lock()
	ctx := r.Context()
	var g Guild
	if err := t.repo.Get(ctx, "guild", guildID, &g); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	var existing storedMember
	if err := t.repo.Get(ctx, "member", memberKey(guildID, userID), &existing); err == nil {
		t.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	_ = t.resolveUserOrStubLocked(ctx, userID)
	roles := body.Roles
	if roles == nil {
		roles = []string{}
	}
	sm := storedMember{
		GuildID:  guildID,
		UserID:   userID,
		Nick:     body.Nick,
		Roles:    roles,
		JoinedAt: store.NowUTC(),
		Mute:     body.Mute,
		Deaf:     body.Deaf,
	}
	if err := t.repo.Put(ctx, "member", memberKey(guildID, userID), sm); err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	m := t.hydrateMember(ctx, sm)
	t.mu.Unlock()

	t.dispatchEvent(ctx, "GUILD_MEMBER_ADD", m)
	saasutil.WriteJSON(w, http.StatusCreated, m)
}

func (t *Twin) handlePatchGuildMember(w http.ResponseWriter, r *http.Request, guildID, userID string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var g Guild
	if err := t.repo.Get(ctx, "guild", guildID, &g); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	var sm storedMember
	if err := t.repo.Get(ctx, "member", memberKey(guildID, userID), &sm); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownMember, "Unknown Member")
		return
	}
	if v, exists := body["nick"]; exists {
		if v == nil {
			sm.Nick = nil
		} else if s, ok := v.(string); ok {
			sm.Nick = strPtr(s)
		}
	}
	if v, ok := body["mute"].(bool); ok {
		sm.Mute = v
	}
	if v, ok := body["deaf"].(bool); ok {
		sm.Deaf = v
	}
	if v, exists := body["communication_disabled_until"]; exists {
		if v == nil {
			sm.CommunicationDisabledUntil = nil
		} else if s, ok := v.(string); ok {
			sm.CommunicationDisabledUntil = strPtr(s)
		}
	}
	if rawRoles, exists := body["roles"]; exists {
		if arr, ok := rawRoles.([]any); ok {
			next := make([]string, 0, len(arr))
			for _, item := range arr {
				if s, ok := item.(string); ok && s != "" {
					next = append(next, s)
				}
			}
			sm.Roles = next
		}
	}
	if err := t.repo.Put(ctx, "member", memberKey(guildID, userID), sm); err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	m := t.hydrateMember(ctx, sm)
	t.mu.Unlock()

	t.dispatchEvent(ctx, "GUILD_MEMBER_UPDATE", m)
	saasutil.WriteJSON(w, http.StatusOK, m)
}

func (t *Twin) handleDeleteGuildMember(w http.ResponseWriter, r *http.Request, guildID, userID string) {
	t.mu.Lock()
	ctx := r.Context()
	var g Guild
	if err := t.repo.Get(ctx, "guild", guildID, &g); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	deleted, err := t.repo.Delete(ctx, "member", memberKey(guildID, userID))
	t.mu.Unlock()
	if err != nil {
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	if !deleted {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownMember, "Unknown Member")
		return
	}
	t.dispatchEvent(ctx, "GUILD_MEMBER_REMOVE", map[string]any{"guild_id": guildID, "user_id": userID})
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleAddMemberRole(w http.ResponseWriter, r *http.Request, guildID, userID, roleID string) {
	t.mu.Lock()
	ctx := r.Context()
	var g Guild
	if err := t.repo.Get(ctx, "guild", guildID, &g); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	var sr storedRole
	if err := t.repo.Get(ctx, "role", roleKey(guildID, roleID), &sr); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownRole, "Unknown Role")
		return
	}
	var sm storedMember
	if err := t.repo.Get(ctx, "member", memberKey(guildID, userID), &sm); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownMember, "Unknown Member")
		return
	}
	exists := false
	for _, rid := range sm.Roles {
		if rid == roleID {
			exists = true
			break
		}
	}
	if !exists {
		sm.Roles = append(sm.Roles, roleID)
		if err := t.repo.Put(ctx, "member", memberKey(guildID, userID), sm); err != nil {
			t.mu.Unlock()
			writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
			return
		}
	}
	t.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleRemoveMemberRole(w http.ResponseWriter, r *http.Request, guildID, userID, roleID string) {
	t.mu.Lock()
	ctx := r.Context()
	var g Guild
	if err := t.repo.Get(ctx, "guild", guildID, &g); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	var sr storedRole
	if err := t.repo.Get(ctx, "role", roleKey(guildID, roleID), &sr); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownRole, "Unknown Role")
		return
	}
	var sm storedMember
	if err := t.repo.Get(ctx, "member", memberKey(guildID, userID), &sm); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownMember, "Unknown Member")
		return
	}
	next := make([]string, 0, len(sm.Roles))
	for _, rid := range sm.Roles {
		if rid != roleID {
			next = append(next, rid)
		}
	}
	sm.Roles = next
	if err := t.repo.Put(ctx, "member", memberKey(guildID, userID), sm); err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	t.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// ==================== Bans ====================

func (t *Twin) handleListGuildBans(w http.ResponseWriter, r *http.Request, guildID string) {
	ctx := r.Context()
	var g Guild
	if err := t.repo.Get(ctx, "guild", guildID, &g); isNotFound(err) {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	recs, err := t.repo.List(ctx, "ban")
	if err != nil {
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	out := make([]Ban, 0)
	for _, rec := range recs {
		var sb storedBan
		if json.Unmarshal(rec.Payload, &sb) == nil && sb.GuildID == guildID {
			out = append(out, Ban{Reason: sb.Reason, User: sb.User})
		}
	}
	sort.Slice(out, func(i, j int) bool { return snowflakeLess(out[i].User.ID, out[j].User.ID) })
	out = filterSnowflakes(out, func(b Ban) string { return b.User.ID }, r, 1000)
	saasutil.WriteJSON(w, http.StatusOK, out)
}

func (t *Twin) handleGetGuildBan(w http.ResponseWriter, r *http.Request, guildID, userID string) {
	ctx := r.Context()
	var g Guild
	if err := t.repo.Get(ctx, "guild", guildID, &g); isNotFound(err) {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	var sb storedBan
	if err := t.repo.Get(ctx, "ban", banKey(guildID, userID), &sb); isNotFound(err) {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownBan, "Unknown Ban")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, Ban{Reason: sb.Reason, User: sb.User})
}

func (t *Twin) handleCreateGuildBan(w http.ResponseWriter, r *http.Request, guildID, userID string) {
	var body struct {
		DeleteMessageSeconds int     `json:"delete_message_seconds"`
		DeleteMessageDays    int     `json:"delete_message_days"`
		Reason               *string `json:"reason"`
	}
	_ = saasutil.DecodeJSON(r, &body)

	reason := body.Reason
	if reason == nil {
		if hdr := strings.TrimSpace(r.Header.Get("X-Audit-Log-Reason")); hdr != "" {
			reason = strPtr(hdr)
		}
	}

	t.mu.Lock()
	ctx := r.Context()
	var g Guild
	if err := t.repo.Get(ctx, "guild", guildID, &g); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	usr := t.resolveUserOrStubLocked(ctx, userID)
	sb := storedBan{
		GuildID: guildID,
		UserID:  userID,
		Reason:  reason,
		User:    usr,
	}
	if err := t.repo.Put(ctx, "ban", banKey(guildID, userID), sb); err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	// Remove banned user from guild members if present.
	_, _ = t.repo.Delete(ctx, "member", memberKey(guildID, userID))
	t.mu.Unlock()

	t.dispatchEvent(ctx, "GUILD_BAN_ADD", map[string]any{"guild_id": guildID, "user": usr, "reason": reason})
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleDeleteGuildBan(w http.ResponseWriter, r *http.Request, guildID, userID string) {
	t.mu.Lock()
	ctx := r.Context()
	var g Guild
	if err := t.repo.Get(ctx, "guild", guildID, &g); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	deleted, err := t.repo.Delete(ctx, "ban", banKey(guildID, userID))
	t.mu.Unlock()
	if err != nil {
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	if !deleted {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownBan, "Unknown Ban")
		return
	}
	t.dispatchEvent(ctx, "GUILD_BAN_REMOVE", map[string]any{"guild_id": guildID, "user_id": userID})
	w.WriteHeader(http.StatusNoContent)
}

// ==================== Messages ====================

func materializeMessage(sm storedMessage, viewerID string) Message {
	msg := sm.Message
	if msg.Mentions == nil {
		msg.Mentions = []User{}
	}
	if msg.MentionRoles == nil {
		msg.MentionRoles = []string{}
	}
	if msg.Attachments == nil {
		msg.Attachments = []map[string]any{}
	}
	if msg.Embeds == nil {
		msg.Embeds = []map[string]any{}
	}
	if msg.Components == nil {
		msg.Components = []map[string]any{}
	}
	if len(sm.ReactionUsers) > 0 {
		keys := make([]string, 0, len(sm.ReactionUsers))
		for k := range sm.ReactionUsers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		reactions := make([]Reaction, 0, len(keys))
		for _, k := range keys {
			entry := sm.ReactionUsers[k]
			if len(entry.UserIDs) == 0 {
				continue
			}
			me := false
			for _, uid := range entry.UserIDs {
				if uid == viewerID {
					me = true
					break
				}
			}
			reactions = append(reactions, Reaction{
				Count: len(entry.UserIDs),
				Me:    me,
				Emoji: entry.Emoji,
			})
		}
		if len(reactions) > 0 {
			msg.Reactions = reactions
		}
	}
	return msg
}

func (t *Twin) handleListMessages(w http.ResponseWriter, r *http.Request, ac *authContext, channelID string) {
	ctx := r.Context()
	var ch Channel
	if err := t.repo.Get(ctx, "channel", channelID, &ch); isNotFound(err) {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownChannel, "Unknown Channel")
		return
	}
	recs, err := t.repo.List(ctx, "message")
	if err != nil {
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	msgs := make([]Message, 0)
	for _, rec := range recs {
		var sm storedMessage
		if json.Unmarshal(rec.Payload, &sm) == nil && sm.Message.ChannelID == channelID {
			msgs = append(msgs, materializeMessage(sm, ac.user.ID))
		}
	}

	// Discord returns messages newest-first (descending Snowflake ID).
	sort.Slice(msgs, func(i, j int) bool { return snowflakeLess(msgs[j].ID, msgs[i].ID) })

	limit := saasutil.IntQuery(r, "limit", 50, 100)
	before := strings.TrimSpace(r.URL.Query().Get("before"))
	after := strings.TrimSpace(r.URL.Query().Get("after"))
	around := strings.TrimSpace(r.URL.Query().Get("around"))

	filtered := make([]Message, 0, len(msgs))
	switch {
	case before != "":
		for _, m := range msgs {
			if snowflakeLess(m.ID, before) {
				filtered = append(filtered, m)
			}
		}
	case after != "":
		for _, m := range msgs {
			if snowflakeLess(after, m.ID) {
				filtered = append(filtered, m)
			}
		}
	case around != "":
		// Find closest index and take window around it.
		idx := 0
		for i, m := range msgs {
			if m.ID == around || snowflakeLess(m.ID, around) {
				idx = i
				break
			}
			idx = i
		}
		half := limit / 2
		start := idx - half
		if start < 0 {
			start = 0
		}
		end := start + limit
		if end > len(msgs) {
			end = len(msgs)
		}
		filtered = msgs[start:end]
	default:
		filtered = msgs
	}

	if len(filtered) > limit {
		filtered = filtered[:limit]
	}
	saasutil.WriteJSON(w, http.StatusOK, filtered)
}

func (t *Twin) handleCreateMessage(w http.ResponseWriter, r *http.Request, ac *authContext, channelID string) {
	var body struct {
		Content          string            `json:"content"`
		TTS              bool              `json:"tts"`
		Embeds           []map[string]any  `json:"embeds"`
		Components       []map[string]any  `json:"components"`
		MessageReference *MessageReference `json:"message_reference"`
		Flags            int               `json:"flags"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body")
		return
	}
	if strings.TrimSpace(body.Content) == "" && len(body.Embeds) == 0 && len(body.Components) == 0 {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeEmptyMessage, "Cannot send an empty message")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var ch Channel
	if err := t.repo.Get(ctx, "channel", channelID, &ch); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownChannel, "Unknown Channel")
		return
	}

	msgType := MessageTypeDefault
	var ref *MessageReference
	if body.MessageReference != nil && body.MessageReference.MessageID != "" {
		refCopy := *body.MessageReference
		if refCopy.ChannelID == "" {
			refCopy.ChannelID = channelID
		}
		if refCopy.GuildID == "" && ch.GuildID != "" {
			refCopy.GuildID = ch.GuildID
		}
		ref = &refCopy
		msgType = MessageTypeReply
	}

	msg := Message{
		ID:               t.nextSnowflakeLocked(),
		Type:             msgType,
		ChannelID:        channelID,
		Author:           ac.user,
		Content:          body.Content,
		Timestamp:        store.NowUTC(),
		TTS:              body.TTS,
		Mentions:         []User{},
		MentionRoles:     []string{},
		Attachments:      []map[string]any{},
		Embeds:           nonNilMaps(body.Embeds),
		Components:       nonNilMaps(body.Components),
		Flags:            body.Flags,
		MessageReference: ref,
	}
	if err := t.repo.Put(ctx, "message", messageKey(channelID, msg.ID), storedMessage{Message: msg}); err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	idCopy := msg.ID
	ch.LastMessageID = &idCopy
	if ch.isThread() {
		ch.MessageCount++
	}
	_ = t.repo.Put(ctx, "channel", ch.ID, ch)
	t.mu.Unlock()

	t.dispatchEvent(ctx, "MESSAGE_CREATE", msg)
	saasutil.WriteJSON(w, http.StatusOK, msg)
}

func (t *Twin) handleGetMessage(w http.ResponseWriter, r *http.Request, ac *authContext, channelID, msgID string) {
	ctx := r.Context()
	var ch Channel
	if err := t.repo.Get(ctx, "channel", channelID, &ch); isNotFound(err) {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownChannel, "Unknown Channel")
		return
	}
	var sm storedMessage
	if err := t.repo.Get(ctx, "message", messageKey(channelID, msgID), &sm); isNotFound(err) {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownMessage, "Unknown Message")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, materializeMessage(sm, ac.user.ID))
}

func (t *Twin) handlePatchMessage(w http.ResponseWriter, r *http.Request, ac *authContext, channelID, msgID string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var ch Channel
	if err := t.repo.Get(ctx, "channel", channelID, &ch); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownChannel, "Unknown Channel")
		return
	}
	var sm storedMessage
	if err := t.repo.Get(ctx, "message", messageKey(channelID, msgID), &sm); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownMessage, "Unknown Message")
		return
	}
	if v, ok := body["content"].(string); ok {
		sm.Message.Content = v
	}
	if v, exists := body["embeds"]; exists {
		sm.Message.Embeds = toMapSlice(v)
	}
	if v, exists := body["components"]; exists {
		sm.Message.Components = toMapSlice(v)
	}
	if v, ok := body["flags"].(float64); ok {
		sm.Message.Flags = int(v)
	}
	now := store.NowUTC()
	sm.Message.EditedTimestamp = &now
	if err := t.repo.Put(ctx, "message", messageKey(channelID, msgID), sm); err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	out := materializeMessage(sm, ac.user.ID)
	t.mu.Unlock()

	t.dispatchEvent(ctx, "MESSAGE_UPDATE", out)
	saasutil.WriteJSON(w, http.StatusOK, out)
}

func (t *Twin) handleDeleteMessage(w http.ResponseWriter, r *http.Request, channelID, msgID string) {
	t.mu.Lock()
	ctx := r.Context()
	var ch Channel
	if err := t.repo.Get(ctx, "channel", channelID, &ch); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownChannel, "Unknown Channel")
		return
	}
	deleted, err := t.repo.Delete(ctx, "message", messageKey(channelID, msgID))
	t.mu.Unlock()
	if err != nil {
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	if !deleted {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownMessage, "Unknown Message")
		return
	}
	t.dispatchEvent(ctx, "MESSAGE_DELETE", map[string]any{"id": msgID, "channel_id": channelID, "guild_id": ch.GuildID})
	w.WriteHeader(http.StatusNoContent)
}

// ==================== Threads ====================

func (t *Twin) handleStartThreadWithoutMessage(w http.ResponseWriter, r *http.Request, ac *authContext, channelID string) {
	var body struct {
		Name                string `json:"name"`
		AutoArchiveDuration int    `json:"auto_archive_duration"`
		Type                int    `json:"type"`
		Invitable           *bool  `json:"invitable"`
		RateLimitPerUser    int    `json:"rate_limit_per_user"`
		Message             *struct {
			Content    string           `json:"content"`
			Embeds     []map[string]any `json:"embeds"`
			Components []map[string]any `json:"components"`
		} `json:"message"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" || len(body.Name) > 100 {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body: name must be between 1 and 100 characters")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var parent Channel
	if err := t.repo.Get(ctx, "channel", channelID, &parent); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownChannel, "Unknown Channel")
		return
	}
	threadType := body.Type
	if threadType == 0 {
		threadType = ChannelTypePublicThread
	}
	autoArchive := body.AutoArchiveDuration
	if autoArchive == 0 {
		autoArchive = 1440
	}
	now := store.NowUTC()
	parentCopy := parent.ID
	thread := Channel{
		ID:               t.nextSnowflakeLocked(),
		Type:             threadType,
		GuildID:          parent.GuildID,
		Name:             body.Name,
		ParentID:         &parentCopy,
		OwnerID:          ac.user.ID,
		RateLimitPerUser: body.RateLimitPerUser,
		MemberCount:      1,
		MessageCount:     0,
		ThreadMetadata: &ThreadMetadata{
			Archived:            false,
			AutoArchiveDuration: autoArchive,
			ArchiveTimestamp:    now,
			Locked:              false,
			Invitable:           body.Invitable,
			CreateTimestamp:     now,
		},
	}

	// If forum-style starter message was supplied, persist it in the new thread.
	if body.Message != nil && (strings.TrimSpace(body.Message.Content) != "" || len(body.Message.Embeds) > 0 || len(body.Message.Components) > 0) {
		starter := Message{
			ID:           thread.ID,
			Type:         MessageTypeDefault,
			ChannelID:    thread.ID,
			Author:       ac.user,
			Content:      body.Message.Content,
			Timestamp:    now,
			Mentions:     []User{},
			MentionRoles: []string{},
			Attachments:  []map[string]any{},
			Embeds:       nonNilMaps(body.Message.Embeds),
			Components:   nonNilMaps(body.Message.Components),
		}
		_ = t.repo.Put(ctx, "message", messageKey(thread.ID, starter.ID), storedMessage{Message: starter})
		idCopy := starter.ID
		thread.LastMessageID = &idCopy
		thread.MessageCount = 1
	}

	if err := t.repo.Put(ctx, "channel", thread.ID, thread); err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	t.mu.Unlock()

	t.dispatchEvent(ctx, "THREAD_CREATE", thread)
	saasutil.WriteJSON(w, http.StatusCreated, thread)
}

func (t *Twin) handleStartThreadFromMessage(w http.ResponseWriter, r *http.Request, ac *authContext, channelID, msgID string) {
	var body struct {
		Name                string `json:"name"`
		AutoArchiveDuration int    `json:"auto_archive_duration"`
		RateLimitPerUser    int    `json:"rate_limit_per_user"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" || len(body.Name) > 100 {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body: name must be between 1 and 100 characters")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var parent Channel
	if err := t.repo.Get(ctx, "channel", channelID, &parent); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownChannel, "Unknown Channel")
		return
	}
	var sm storedMessage
	if err := t.repo.Get(ctx, "message", messageKey(channelID, msgID), &sm); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownMessage, "Unknown Message")
		return
	}
	var existingThread Channel
	if err := t.repo.Get(ctx, "channel", msgID, &existingThread); err == nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusBadRequest, ErrCodeThreadAlreadyExists, "A thread has already been created for this message")
		return
	}

	threadType := ChannelTypePublicThread
	if parent.Type == ChannelTypeGuildAnnouncement {
		threadType = ChannelTypeAnnouncementThread
	}
	autoArchive := body.AutoArchiveDuration
	if autoArchive == 0 {
		autoArchive = 1440
	}
	now := store.NowUTC()
	parentCopy := parent.ID
	thread := Channel{
		ID:               msgID, // Per Discord API v10, thread ID created from a message equals the message ID.
		Type:             threadType,
		GuildID:          parent.GuildID,
		Name:             body.Name,
		ParentID:         &parentCopy,
		OwnerID:          ac.user.ID,
		RateLimitPerUser: body.RateLimitPerUser,
		MemberCount:      1,
		MessageCount:     0,
		ThreadMetadata: &ThreadMetadata{
			Archived:            false,
			AutoArchiveDuration: autoArchive,
			ArchiveTimestamp:    now,
			Locked:              false,
			CreateTimestamp:     now,
		},
	}
	if err := t.repo.Put(ctx, "channel", thread.ID, thread); err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	// Link thread onto the source message as Discord does.
	threadCopy := thread
	sm.Message.Thread = &threadCopy
	_ = t.repo.Put(ctx, "message", messageKey(channelID, msgID), sm)
	t.mu.Unlock()

	t.dispatchEvent(ctx, "THREAD_CREATE", thread)
	saasutil.WriteJSON(w, http.StatusCreated, thread)
}

func (t *Twin) handleListGuildActiveThreads(w http.ResponseWriter, r *http.Request, guildID string) {
	ctx := r.Context()
	var g Guild
	if err := t.repo.Get(ctx, "guild", guildID, &g); isNotFound(err) {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	recs, _ := t.repo.List(ctx, "channel")
	threads := make([]Channel, 0)
	for _, rec := range recs {
		var ch Channel
		if json.Unmarshal(rec.Payload, &ch) == nil && ch.GuildID == guildID && ch.isThread() {
			if ch.ThreadMetadata == nil || !ch.ThreadMetadata.Archived {
				threads = append(threads, ch)
			}
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"threads": threads,
		"members": []any{},
	})
}

// ==================== Reactions ====================

func parseEmojiParam(raw string) (key string, emoji Emoji) {
	raw = strings.TrimSpace(raw)
	// Custom emoji format: name:id or a:name:id
	if parts := strings.Split(raw, ":"); len(parts) == 2 && parts[1] != "" {
		id := parts[1]
		return parts[0] + ":" + id, Emoji{ID: &id, Name: parts[0]}
	} else if len(parts) == 3 && parts[0] == "a" && parts[2] != "" {
		id := parts[2]
		return parts[1] + ":" + id, Emoji{ID: &id, Name: parts[1], Animated: true}
	}
	return raw, Emoji{ID: nil, Name: raw}
}

func (t *Twin) handleAddReaction(w http.ResponseWriter, r *http.Request, ac *authContext, channelID, msgID, emojiParam string) {
	key, emoji := parseEmojiParam(emojiParam)
	if key == "" {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Emoji")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var ch Channel
	if err := t.repo.Get(ctx, "channel", channelID, &ch); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownChannel, "Unknown Channel")
		return
	}
	var sm storedMessage
	if err := t.repo.Get(ctx, "message", messageKey(channelID, msgID), &sm); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownMessage, "Unknown Message")
		return
	}
	if sm.ReactionUsers == nil {
		sm.ReactionUsers = make(map[string]storedReactionEntry)
	}
	entry := sm.ReactionUsers[key]
	entry.Emoji = emoji
	exists := false
	for _, uid := range entry.UserIDs {
		if uid == ac.user.ID {
			exists = true
			break
		}
	}
	if !exists {
		entry.UserIDs = append(entry.UserIDs, ac.user.ID)
	}
	sm.ReactionUsers[key] = entry
	if err := t.repo.Put(ctx, "message", messageKey(channelID, msgID), sm); err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	t.mu.Unlock()

	t.dispatchEvent(ctx, "MESSAGE_REACTION_ADD", map[string]any{
		"user_id":    ac.user.ID,
		"channel_id": channelID,
		"message_id": msgID,
		"guild_id":   ch.GuildID,
		"emoji":      emoji,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleDeleteReaction(w http.ResponseWriter, r *http.Request, ac *authContext, channelID, msgID, emojiParam string) {
	key, emoji := parseEmojiParam(emojiParam)
	if key == "" {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Emoji")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var ch Channel
	if err := t.repo.Get(ctx, "channel", channelID, &ch); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownChannel, "Unknown Channel")
		return
	}
	var sm storedMessage
	if err := t.repo.Get(ctx, "message", messageKey(channelID, msgID), &sm); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownMessage, "Unknown Message")
		return
	}
	if sm.ReactionUsers != nil {
		if entry, ok := sm.ReactionUsers[key]; ok {
			next := make([]string, 0, len(entry.UserIDs))
			for _, uid := range entry.UserIDs {
				if uid != ac.user.ID {
					next = append(next, uid)
				}
			}
			if len(next) == 0 {
				delete(sm.ReactionUsers, key)
			} else {
				entry.UserIDs = next
				sm.ReactionUsers[key] = entry
			}
			_ = t.repo.Put(ctx, "message", messageKey(channelID, msgID), sm)
		}
	}
	t.mu.Unlock()

	t.dispatchEvent(ctx, "MESSAGE_REACTION_REMOVE", map[string]any{
		"user_id":    ac.user.ID,
		"channel_id": channelID,
		"message_id": msgID,
		"guild_id":   ch.GuildID,
		"emoji":      emoji,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleGetReactionUsers(w http.ResponseWriter, r *http.Request, channelID, msgID, emojiParam string) {
	key, _ := parseEmojiParam(emojiParam)
	ctx := r.Context()
	var ch Channel
	if err := t.repo.Get(ctx, "channel", channelID, &ch); isNotFound(err) {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownChannel, "Unknown Channel")
		return
	}
	var sm storedMessage
	if err := t.repo.Get(ctx, "message", messageKey(channelID, msgID), &sm); isNotFound(err) {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownMessage, "Unknown Message")
		return
	}
	users := make([]User, 0)
	if entry, ok := sm.ReactionUsers[key]; ok {
		for _, uid := range entry.UserIDs {
			if u, found := t.getUser(ctx, uid); found {
				users = append(users, u)
			}
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, users)
}

// ==================== Webhooks ====================

func (t *Twin) handleListChannelWebhooks(w http.ResponseWriter, r *http.Request, channelID string) {
	ctx := r.Context()
	var ch Channel
	if err := t.repo.Get(ctx, "channel", channelID, &ch); isNotFound(err) {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownChannel, "Unknown Channel")
		return
	}
	recs, err := t.repo.List(ctx, "webhook")
	if err != nil {
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	out := make([]Webhook, 0)
	for _, rec := range recs {
		var wh Webhook
		if json.Unmarshal(rec.Payload, &wh) == nil && wh.ChannelID == channelID {
			out = append(out, wh)
		}
	}
	sort.Slice(out, func(i, j int) bool { return snowflakeLess(out[i].ID, out[j].ID) })
	saasutil.WriteJSON(w, http.StatusOK, out)
}

func (t *Twin) handleListGuildWebhooks(w http.ResponseWriter, r *http.Request, guildID string) {
	ctx := r.Context()
	var g Guild
	if err := t.repo.Get(ctx, "guild", guildID, &g); isNotFound(err) {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownGuild, "Unknown Guild")
		return
	}
	recs, _ := t.repo.List(ctx, "webhook")
	out := make([]Webhook, 0)
	for _, rec := range recs {
		var wh Webhook
		if json.Unmarshal(rec.Payload, &wh) == nil && wh.GuildID == guildID {
			out = append(out, wh)
		}
	}
	sort.Slice(out, func(i, j int) bool { return snowflakeLess(out[i].ID, out[j].ID) })
	saasutil.WriteJSON(w, http.StatusOK, out)
}

func (t *Twin) handleCreateChannelWebhook(w http.ResponseWriter, r *http.Request, ac *authContext, channelID string) {
	var body struct {
		Name   string  `json:"name"`
		Avatar *string `json:"avatar"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body")
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" || len(body.Name) > 80 {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body: name must be between 1 and 80 characters")
		return
	}

	t.mu.Lock()
	ctx := r.Context()
	var ch Channel
	if err := t.repo.Get(ctx, "channel", channelID, &ch); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownChannel, "Unknown Channel")
		return
	}
	whID := t.nextSnowflakeLocked()
	whTok := saasutil.RandomID("wh_", 24)
	creator := ac.user
	wh := Webhook{
		ID:        whID,
		Type:      WebhookTypeIncoming,
		GuildID:   ch.GuildID,
		ChannelID: ch.ID,
		User:      &creator,
		Name:      body.Name,
		Avatar:    body.Avatar,
		Token:     whTok,
		URL:       t.webhookURL(whID, whTok),
	}
	if err := t.repo.Put(ctx, "webhook", wh.ID, wh); err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	t.mu.Unlock()

	t.dispatchEvent(ctx, "WEBHOOKS_UPDATE", map[string]any{"guild_id": ch.GuildID, "channel_id": ch.ID})
	saasutil.WriteJSON(w, http.StatusOK, wh)
}

func (t *Twin) routeWebhooksAuth(w http.ResponseWriter, r *http.Request, _ *authContext, rest []string) {
	if len(rest) != 1 {
		writeDiscordError(w, http.StatusNotFound, ErrCodeGeneral, "404: Not Found")
		return
	}
	webhookID := rest[0]
	switch r.Method {
	case http.MethodGet:
		var wh Webhook
		if err := t.repo.Get(r.Context(), "webhook", webhookID, &wh); isNotFound(err) {
			writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownWebhook, "Unknown Webhook")
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, wh)
	case http.MethodPatch:
		t.handlePatchWebhook(w, r, webhookID, false)
	case http.MethodDelete:
		t.mu.Lock()
		deleted, err := t.repo.Delete(r.Context(), "webhook", webhookID)
		t.mu.Unlock()
		if err != nil {
			writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
			return
		}
		if !deleted {
			writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownWebhook, "Unknown Webhook")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeMethodNotAllowed(w)
	}
}

func (t *Twin) handlePatchWebhook(w http.ResponseWriter, r *http.Request, webhookID string, byToken bool) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body")
		return
	}
	t.mu.Lock()
	ctx := r.Context()
	var wh Webhook
	if err := t.repo.Get(ctx, "webhook", webhookID, &wh); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownWebhook, "Unknown Webhook")
		return
	}
	if v, ok := body["name"].(string); ok && strings.TrimSpace(v) != "" {
		wh.Name = strings.TrimSpace(v)
	}
	if v, exists := body["avatar"]; exists {
		if v == nil {
			wh.Avatar = nil
		} else if s, ok := v.(string); ok {
			wh.Avatar = strPtr(s)
		}
	}
	if !byToken {
		if v, ok := body["channel_id"].(string); ok && v != "" {
			var ch Channel
			if err := t.repo.Get(ctx, "channel", v, &ch); isNotFound(err) {
				t.mu.Unlock()
				writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownChannel, "Unknown Channel")
				return
			}
			wh.ChannelID = ch.ID
			wh.GuildID = ch.GuildID
		}
	}
	if err := t.repo.Put(ctx, "webhook", wh.ID, wh); err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	t.mu.Unlock()
	saasutil.WriteJSON(w, http.StatusOK, wh)
}

// routeWebhookWithToken handles Discord's token-URL webhook endpoints without requiring an Authorization header.
func (t *Twin) routeWebhookWithToken(w http.ResponseWriter, r *http.Request, webhookID, webhookToken string, tail []string) {
	ctx := r.Context()
	var wh Webhook
	if err := t.repo.Get(ctx, "webhook", webhookID, &wh); isNotFound(err) {
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownWebhook, "Unknown Webhook")
		return
	} else if err != nil {
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	if wh.Token == "" || webhookToken != wh.Token {
		writeDiscordError(w, http.StatusUnauthorized, ErrCodeInvalidWebhookToken, "Invalid Webhook Token")
		return
	}

	// /webhooks/{id}/{token}
	if len(tail) == 0 {
		switch r.Method {
		case http.MethodPost:
			t.handleExecuteWebhook(w, r, wh)
		case http.MethodGet:
			// Per Discord docs, GET /webhooks/{id}/{token} omits the user object.
			whCopy := wh
			whCopy.User = nil
			saasutil.WriteJSON(w, http.StatusOK, whCopy)
		case http.MethodPatch:
			t.handlePatchWebhook(w, r, webhookID, true)
		case http.MethodDelete:
			t.mu.Lock()
			_, _ = t.repo.Delete(ctx, "webhook", webhookID)
			t.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			writeMethodNotAllowed(w)
		}
		return
	}

	// /webhooks/{id}/{token}/messages/{msg_id}
	if len(tail) == 2 && tail[0] == "messages" {
		msgID := tail[1]
		targetChannelID := wh.ChannelID
		if tid := strings.TrimSpace(r.URL.Query().Get("thread_id")); tid != "" {
			targetChannelID = tid
		}
		switch r.Method {
		case http.MethodGet:
			var sm storedMessage
			if err := t.repo.Get(ctx, "message", messageKey(targetChannelID, msgID), &sm); isNotFound(err) || sm.Message.WebhookID != wh.ID {
				writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownMessage, "Unknown Message")
				return
			}
			saasutil.WriteJSON(w, http.StatusOK, materializeMessage(sm, wh.ID))
		case http.MethodPatch:
			t.handlePatchWebhookMessage(w, r, wh, targetChannelID, msgID)
		case http.MethodDelete:
			t.mu.Lock()
			var sm storedMessage
			if err := t.repo.Get(ctx, "message", messageKey(targetChannelID, msgID), &sm); isNotFound(err) || sm.Message.WebhookID != wh.ID {
				t.mu.Unlock()
				writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownMessage, "Unknown Message")
				return
			}
			_, _ = t.repo.Delete(ctx, "message", messageKey(targetChannelID, msgID))
			t.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			writeMethodNotAllowed(w)
		}
		return
	}

	writeDiscordError(w, http.StatusNotFound, ErrCodeGeneral, "404: Not Found")
}

func (t *Twin) handleExecuteWebhook(w http.ResponseWriter, r *http.Request, wh Webhook) {
	var body struct {
		Content    string           `json:"content"`
		Username   string           `json:"username"`
		AvatarURL  *string          `json:"avatar_url"`
		TTS        bool             `json:"tts"`
		Embeds     []map[string]any `json:"embeds"`
		Components []map[string]any `json:"components"`
		Flags      int              `json:"flags"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body")
		return
	}
	if strings.TrimSpace(body.Content) == "" && len(body.Embeds) == 0 && len(body.Components) == 0 {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeEmptyMessage, "Cannot send an empty message")
		return
	}

	targetChannelID := wh.ChannelID
	if tid := strings.TrimSpace(r.URL.Query().Get("thread_id")); tid != "" {
		targetChannelID = tid
	}

	t.mu.Lock()
	ctx := r.Context()
	var ch Channel
	if err := t.repo.Get(ctx, "channel", targetChannelID, &ch); isNotFound(err) {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownChannel, "Unknown Channel")
		return
	}

	authorName := wh.Name
	if strings.TrimSpace(body.Username) != "" {
		authorName = strings.TrimSpace(body.Username)
	}
	authorAvatar := wh.Avatar
	if body.AvatarURL != nil {
		authorAvatar = body.AvatarURL
	}
	author := User{
		ID:            wh.ID,
		Username:      authorName,
		Discriminator: "0000",
		Avatar:        authorAvatar,
		Bot:           true,
	}

	msg := Message{
		ID:           t.nextSnowflakeLocked(),
		Type:         MessageTypeDefault,
		ChannelID:    targetChannelID,
		Author:       author,
		Content:      body.Content,
		Timestamp:    store.NowUTC(),
		TTS:          body.TTS,
		Mentions:     []User{},
		MentionRoles: []string{},
		Attachments:  []map[string]any{},
		Embeds:       nonNilMaps(body.Embeds),
		Components:   nonNilMaps(body.Components),
		WebhookID:    wh.ID,
		Flags:        body.Flags,
	}
	if err := t.repo.Put(ctx, "message", messageKey(targetChannelID, msg.ID), storedMessage{Message: msg}); err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	idCopy := msg.ID
	ch.LastMessageID = &idCopy
	if ch.isThread() {
		ch.MessageCount++
	}
	_ = t.repo.Put(ctx, "channel", ch.ID, ch)
	t.mu.Unlock()

	t.dispatchEvent(ctx, "MESSAGE_CREATE", msg)

	if strings.EqualFold(r.URL.Query().Get("wait"), "true") {
		saasutil.WriteJSON(w, http.StatusOK, msg)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handlePatchWebhookMessage(w http.ResponseWriter, r *http.Request, wh Webhook, channelID, msgID string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeDiscordError(w, http.StatusBadRequest, ErrCodeInvalidFormBody, "Invalid Form Body")
		return
	}
	t.mu.Lock()
	ctx := r.Context()
	var sm storedMessage
	if err := t.repo.Get(ctx, "message", messageKey(channelID, msgID), &sm); isNotFound(err) || sm.Message.WebhookID != wh.ID {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusNotFound, ErrCodeUnknownMessage, "Unknown Message")
		return
	}
	if v, ok := body["content"].(string); ok {
		sm.Message.Content = v
	}
	if v, exists := body["embeds"]; exists {
		sm.Message.Embeds = toMapSlice(v)
	}
	if v, exists := body["components"]; exists {
		sm.Message.Components = toMapSlice(v)
	}
	now := store.NowUTC()
	sm.Message.EditedTimestamp = &now
	if err := t.repo.Put(ctx, "message", messageKey(channelID, msgID), sm); err != nil {
		t.mu.Unlock()
		writeDiscordError(w, http.StatusInternalServerError, ErrCodeGeneral, err.Error())
		return
	}
	out := materializeMessage(sm, wh.ID)
	t.mu.Unlock()
	saasutil.WriteJSON(w, http.StatusOK, out)
}

// ==================== Helpers ====================

func filterSnowflakes[T any](items []T, getID func(T) string, r *http.Request, maxLimit int) []T {
	after := strings.TrimSpace(r.URL.Query().Get("after"))
	before := strings.TrimSpace(r.URL.Query().Get("before"))
	limit := saasutil.IntQuery(r, "limit", maxLimit, maxLimit)

	out := make([]T, 0, len(items))
	for _, it := range items {
		id := getID(it)
		if after != "" && !snowflakeLess(after, id) {
			continue
		}
		if before != "" && !snowflakeLess(id, before) {
			continue
		}
		out = append(out, it)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func toMapSlice(v any) []map[string]any {
	if v == nil {
		return []map[string]any{}
	}
	arr, ok := v.([]any)
	if !ok {
		return []map[string]any{}
	}
	out := make([]map[string]any, 0, len(arr))
	for _, item := range arr {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

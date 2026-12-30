package discord_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/discord"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func newTestTwin(t *testing.T) (*discord.Twin, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://"+filepath.Join(t.TempDir(), "discord.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return discord.New("simverse", st), st
}

func doJSON(t *testing.T, tw *discord.Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rBody = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rBody)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, req)
	return rec
}

func doForm(t *testing.T, tw *discord.Twin, method, path string, form url.Values, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, req)
	return rec
}

func botHeaders(token string) map[string]string {
	return map[string]string{"Authorization": "Bot " + token}
}

func defaultBotHeaders() map[string]string {
	return botHeaders(discord.DefaultBotToken)
}

func bearerHeaders(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

func defaultBearerHeaders() map[string]string {
	return bearerHeaders(discord.DefaultOAuthToken)
}

func basicHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode map (status %d): %v\nbody: %s", rec.Code, err, rec.Body.String())
	}
	return m
}

func decodeSlice(t *testing.T, rec *httptest.ResponseRecorder) []map[string]any {
	t.Helper()
	var s []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil {
		t.Fatalf("decode slice (status %d): %v\nbody: %s", rec.Code, err, rec.Body.String())
	}
	return s
}

func assertSnowflake(t *testing.T, id any) string {
	t.Helper()
	s, ok := id.(string)
	if !ok || s == "" {
		t.Fatalf("expected non-empty numeric string snowflake, got %T (%v)", id, id)
	}
	if _, err := strconv.ParseUint(s, 10, 64); err != nil {
		t.Fatalf("expected numeric snowflake string, got %q: %v", s, err)
	}
	return s
}

func assertDiscord401(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401, got %d: %s", rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	if m["message"] != "401: Unauthorized" {
		t.Fatalf("expected exact 401 message %q, got %v", "401: Unauthorized", m["message"])
	}
	code, ok := m["code"].(float64)
	if !ok || int(code) != 0 {
		t.Fatalf("expected exact 401 code 0, got %v", m["code"])
	}
}

func assertDiscordError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus, wantCode int) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("expected status %d, got %d: %s", wantStatus, rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	code, ok := m["code"].(float64)
	if !ok || int(code) != wantCode {
		t.Fatalf("expected Discord error code %d, got %v (body: %s)", wantCode, m["code"], rec.Body.String())
	}
}

func TestMetadataAndHealth(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "discord" {
		t.Fatalf("expected name discord, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 1 || hosts[0] != "discord.simverse" {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}

	for _, p := range []string{"/", "/health"} {
		rec := doJSON(t, tw, http.MethodGet, p, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 on %s, got %d", p, rec.Code)
		}
	}

	rec := doJSON(t, tw, http.MethodGet, "/unknown/path", nil, defaultBotHeaders())
	assertDiscordError(t, rec, http.StatusNotFound, 0)
}

func TestAuthenticationSchemesAndErrors(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. Missing Authorization header -> 401 {"message":"401: Unauthorized","code":0}
	rec := doJSON(t, tw, http.MethodGet, "/api/v10/users/@me", nil, nil)
	assertDiscord401(t, rec)

	// 2. Wrong schemes (Basic, Token, bare token) -> 401
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/users/@me", nil, map[string]string{
		"Authorization": basicHeader(discord.DefaultOAuthClientID, discord.DefaultOAuthClientSecret),
	})
	assertDiscord401(t, rec)

	rec = doJSON(t, tw, http.MethodGet, "/api/v10/users/@me", nil, map[string]string{
		"Authorization": "Token " + discord.DefaultBotToken,
	})
	assertDiscord401(t, rec)

	rec = doJSON(t, tw, http.MethodGet, "/api/v10/users/@me", nil, map[string]string{
		"Authorization": discord.DefaultBotToken,
	})
	assertDiscord401(t, rec)

	// 3. Cross-scheme mismatch: Bot token under Bearer and OAuth token under Bot -> 401
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/users/@me", nil, bearerHeaders(discord.DefaultBotToken))
	assertDiscord401(t, rec)

	rec = doJSON(t, tw, http.MethodGet, "/api/v10/users/@me", nil, botHeaders(discord.DefaultOAuthToken))
	assertDiscord401(t, rec)

	// 4. Unknown tokens -> 401
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/users/@me", nil, botHeaders("MTinvalid.bot.token"))
	assertDiscord401(t, rec)

	rec = doJSON(t, tw, http.MethodGet, "/api/v10/users/@me", nil, bearerHeaders("invalid_oauth_token"))
	assertDiscord401(t, rec)

	// 5. Valid default Bot token -> 200
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/users/@me", nil, defaultBotHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default bot token, got %d: %s", rec.Code, rec.Body.String())
	}
	meBot := decodeMap(t, rec)
	if meBot["id"] != discord.DefaultBotUserID || meBot["bot"] != true {
		t.Fatalf("unexpected bot /users/@me payload: %v", meBot)
	}

	// 6. Valid default OAuth Bearer token -> 200 (also verify /api/... alias)
	rec = doJSON(t, tw, http.MethodGet, "/api/users/@me", nil, defaultBearerHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default oauth token on /api alias, got %d: %s", rec.Code, rec.Body.String())
	}
	meUser := decodeMap(t, rec)
	if meUser["id"] != discord.DefaultOAuthUserID {
		t.Fatalf("unexpected oauth /users/@me payload: %v", meUser)
	}

	// 7. Seeded custom bot token, bearer token, and revoked token
	err := tw.Seed(context.Background(), map[string]any{
		"users": []map[string]any{
			{"id": "1200000000000000099", "username": "secops-bot", "bot": true},
			{"id": "1200000000000000098", "username": "alice", "email": "alice@acme.simverse"},
		},
		"tokens": []map[string]any{
			{"id": "bot-secops", "kind": "bot", "token": "MTcustom.secops.bot", "owner": "1200000000000000099"},
			{"id": "oauth-alice", "kind": "bearer", "token": "alice_oauth_tok", "owner": "1200000000000000098"},
			{"id": "bot-revoked", "kind": "bot", "token": "MTrevoked.bot.tok", "owner": "1200000000000000099", "revoked": true},
		},
	})
	if err != nil {
		t.Fatalf("seed custom tokens: %v", err)
	}

	rec = doJSON(t, tw, http.MethodGet, "/api/v10/users/@me", nil, botHeaders("MTcustom.secops.bot"))
	if rec.Code != http.StatusOK || decodeMap(t, rec)["username"] != "secops-bot" {
		t.Fatalf("expected seeded bot user, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, tw, http.MethodGet, "/api/v10/users/@me", nil, bearerHeaders("alice_oauth_tok"))
	if rec.Code != http.StatusOK || decodeMap(t, rec)["username"] != "alice" {
		t.Fatalf("expected seeded oauth user, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, tw, http.MethodGet, "/api/v10/users/@me", nil, botHeaders("MTrevoked.bot.tok"))
	assertDiscord401(t, rec)

	// GET /users/{user_id}
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/users/1200000000000000098", nil, defaultBotHeaders())
	if rec.Code != http.StatusOK || decodeMap(t, rec)["username"] != "alice" {
		t.Fatalf("expected user lookup for alice, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/users/999999999999999999", nil, defaultBotHeaders())
	assertDiscordError(t, rec, http.StatusNotFound, discord.ErrCodeUnknownUser)
}

func TestOAuth2TokenExchangeRefreshAndRevoke(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. Invalid client -> 401
	rec := doForm(t, tw, http.MethodPost, "/api/v10/oauth2/token", url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {"wrong-client"},
		"client_secret": {"wrong-secret"},
	}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad oauth client, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. authorization_code missing code -> 400
	rec = doForm(t, tw, http.MethodPost, "/api/v10/oauth2/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {discord.DefaultOAuthClientID},
		"client_secret": {discord.DefaultOAuthClientSecret},
	}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when code omitted, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. authorization_code exchange -> 200
	rec = doForm(t, tw, http.MethodPost, "/api/v10/oauth2/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {discord.DefaultOAuthClientID},
		"client_secret": {discord.DefaultOAuthClientSecret},
		"code":          {"sim_auth_code_123"},
		"redirect_uri":  {"https://app.simverse/callback"},
		"scope":         {"identify guilds"},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on authorization_code exchange, got %d: %s", rec.Code, rec.Body.String())
	}
	tokResp := decodeMap(t, rec)
	accessTok, _ := tokResp["access_token"].(string)
	refreshTok, _ := tokResp["refresh_token"].(string)
	if !strings.HasPrefix(accessTok, "discord_at_") || !strings.HasPrefix(refreshTok, "discord_rt_") {
		t.Fatalf("unexpected oauth token prefixes: %v", tokResp)
	}
	if tokResp["token_type"] != "Bearer" || int(tokResp["expires_in"].(float64)) != 604800 {
		t.Fatalf("unexpected oauth metadata: %v", tokResp)
	}

	// Use minted Bearer token on protected endpoints
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/users/@me", nil, bearerHeaders(accessTok))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected minted oauth access token to work, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/oauth2/@me", nil, bearerHeaders(accessTok))
	if rec.Code != http.StatusOK || decodeMap(t, rec)["application"] == nil {
		t.Fatalf("expected /oauth2/@me response, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. client_credentials via HTTP Basic Auth
	rec = doForm(t, tw, http.MethodPost, "/api/v10/oauth2/token", url.Values{
		"grant_type": {"client_credentials"},
		"scope":      {"identify"},
	}, map[string]string{
		"Authorization": basicHeader(discord.DefaultOAuthClientID, discord.DefaultOAuthClientSecret),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on client_credentials grant, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. refresh_token grant
	rec = doForm(t, tw, http.MethodPost, "/api/v10/oauth2/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshTok},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on refresh_token grant, got %d: %s", rec.Code, rec.Body.String())
	}
	refreshedAccess, _ := decodeMap(t, rec)["access_token"].(string)
	if refreshedAccess == "" || refreshedAccess == accessTok {
		t.Fatalf("expected fresh access_token on refresh, got %q", refreshedAccess)
	}

	// 6. Revoke original access_token -> subsequent call returns 401
	rec = doForm(t, tw, http.MethodPost, "/api/v10/oauth2/token/revoke", url.Values{
		"token":         {accessTok},
		"client_id":     {discord.DefaultOAuthClientID},
		"client_secret": {discord.DefaultOAuthClientSecret},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on revoke, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, tw, http.MethodGet, "/api/v10/users/@me", nil, bearerHeaders(accessTok))
	assertDiscord401(t, rec)

	// Refreshed access token still works
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/users/@me", nil, bearerHeaders(refreshedAccess))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected refreshed token to still work, got %d", rec.Code)
	}
}

func TestGuildsChannelsRolesMembersAndBans(t *testing.T) {
	tw, _ := newTestTwin(t)
	hdrs := defaultBotHeaders()

	// Create guild
	rec := doJSON(t, tw, http.MethodPost, "/api/v10/guilds", map[string]any{
		"name":        "Acme SecOps",
		"description": "Security operations workspace",
	}, hdrs)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating guild, got %d: %s", rec.Code, rec.Body.String())
	}
	guild := decodeMap(t, rec)
	guildID := assertSnowflake(t, guild["id"])
	if guild["owner_id"] != discord.DefaultBotUserID {
		t.Fatalf("expected owner_id %s, got %v", discord.DefaultBotUserID, guild["owner_id"])
	}

	// List guilds and /users/@me/guilds
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/guilds", nil, hdrs)
	if rec.Code != http.StatusOK || len(decodeSlice(t, rec)) != 1 {
		t.Fatalf("expected 1 guild in GET /guilds, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/users/@me/guilds", nil, hdrs)
	myGuilds := decodeSlice(t, rec)
	if rec.Code != http.StatusOK || len(myGuilds) != 1 || myGuilds[0]["owner"] != true {
		t.Fatalf("unexpected /users/@me/guilds: %d %v", rec.Code, myGuilds)
	}

	// Update guild
	rec = doJSON(t, tw, http.MethodPatch, "/api/v10/guilds/"+guildID, map[string]any{
		"name": "Acme Incident Response",
	}, hdrs)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["name"] != "Acme Incident Response" {
		t.Fatalf("unexpected PATCH guild: %d %s", rec.Code, rec.Body.String())
	}

	// Create, get, patch, list, delete channel
	rec = doJSON(t, tw, http.MethodPost, "/api/v10/guilds/"+guildID+"/channels", map[string]any{
		"name":  "incidents",
		"type":  discord.ChannelTypeGuildText,
		"topic": "Active incidents",
	}, hdrs)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating channel, got %d: %s", rec.Code, rec.Body.String())
	}
	chID := assertSnowflake(t, decodeMap(t, rec)["id"])

	rec = doJSON(t, tw, http.MethodGet, "/api/v10/guilds/"+guildID+"/channels", nil, hdrs)
	if rec.Code != http.StatusOK || len(decodeSlice(t, rec)) != 1 {
		t.Fatalf("expected 1 guild channel, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, tw, http.MethodPatch, "/api/v10/channels/"+chID, map[string]any{
		"topic": "P0/P1 Incident Bridge",
		"nsfw":  false,
	}, hdrs)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["topic"] != "P0/P1 Incident Bridge" {
		t.Fatalf("unexpected PATCH channel: %d %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, tw, http.MethodGet, "/api/v10/channels/"+chID, nil, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 GET channel, got %d", rec.Code)
	}

	// Roles: @everyone already exists; create Incident Commander role
	rec = doJSON(t, tw, http.MethodPost, "/api/v10/guilds/"+guildID+"/roles", map[string]any{
		"name":        "Incident Commander",
		"color":       15158332,
		"permissions": "8",
		"hoist":       true,
	}, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 creating role, got %d: %s", rec.Code, rec.Body.String())
	}
	roleID := assertSnowflake(t, decodeMap(t, rec)["id"])

	rec = doJSON(t, tw, http.MethodGet, "/api/v10/guilds/"+guildID+"/roles", nil, hdrs)
	if len(decodeSlice(t, rec)) != 2 {
		t.Fatalf("expected 2 roles (@everyone + IC), got %s", rec.Body.String())
	}

	rec = doJSON(t, tw, http.MethodPatch, "/api/v10/guilds/"+guildID+"/roles/"+roleID, map[string]any{
		"name":        "SOC Lead",
		"mentionable": true,
	}, hdrs)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["name"] != "SOC Lead" {
		t.Fatalf("unexpected PATCH role: %d %s", rec.Code, rec.Body.String())
	}

	// Deleting @everyone role fails with 400
	rec = doJSON(t, tw, http.MethodDelete, "/api/v10/guilds/"+guildID+"/roles/"+guildID, nil, hdrs)
	assertDiscordError(t, rec, http.StatusBadRequest, discord.ErrCodeInvalidFormBody)

	// Members: add member, assign role, patch nick, remove role, kick
	targetUserID := "1200000000000000501"
	rec = doJSON(t, tw, http.MethodPut, "/api/v10/guilds/"+guildID+"/members/"+targetUserID, map[string]any{
		"nick": "responder-1",
	}, hdrs)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 adding member, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, tw, http.MethodPut, "/api/v10/guilds/"+guildID+"/members/"+targetUserID+"/roles/"+roleID, nil, hdrs)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 adding member role, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, tw, http.MethodGet, "/api/v10/guilds/"+guildID+"/members/"+targetUserID, nil, hdrs)
	mem := decodeMap(t, rec)
	rolesAny := mem["roles"].([]any)
	if len(rolesAny) != 1 || rolesAny[0] != roleID {
		t.Fatalf("expected role %s on member, got %v", roleID, rolesAny)
	}

	rec = doJSON(t, tw, http.MethodPatch, "/api/v10/guilds/"+guildID+"/members/"+targetUserID, map[string]any{
		"nick": "oncall-lead",
		"mute": true,
	}, hdrs)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["nick"] != "oncall-lead" || decodeMap(t, rec)["mute"] != true {
		t.Fatalf("unexpected PATCH member: %d %s", rec.Code, rec.Body.String())
	}

	// Remove role from member
	rec = doJSON(t, tw, http.MethodDelete, "/api/v10/guilds/"+guildID+"/members/"+targetUserID+"/roles/"+roleID, nil, hdrs)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 removing member role, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/guilds/"+guildID+"/members/"+targetUserID, nil, hdrs)
	if len(decodeMap(t, rec)["roles"].([]any)) != 0 {
		t.Fatalf("expected 0 roles after removal, got %s", rec.Body.String())
	}

	// Search members
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/guilds/"+guildID+"/members/search?query=oncall", nil, hdrs)
	if rec.Code != http.StatusOK || len(decodeSlice(t, rec)) != 1 {
		t.Fatalf("expected 1 member from search, got %d: %s", rec.Code, rec.Body.String())
	}

	// Ban user (should also remove from members)
	banHdrs := map[string]string{
		"Authorization":      "Bot " + discord.DefaultBotToken,
		"X-Audit-Log-Reason": "Compromised account containment",
	}
	rec = doJSON(t, tw, http.MethodPut, "/api/v10/guilds/"+guildID+"/bans/"+targetUserID, map[string]any{
		"delete_message_seconds": 3600,
	}, banHdrs)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 creating ban, got %d: %s", rec.Code, rec.Body.String())
	}

	// Member should now be gone
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/guilds/"+guildID+"/members/"+targetUserID, nil, hdrs)
	assertDiscordError(t, rec, http.StatusNotFound, discord.ErrCodeUnknownMember)

	// List bans
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/guilds/"+guildID+"/bans", nil, hdrs)
	bans := decodeSlice(t, rec)
	if rec.Code != http.StatusOK || len(bans) != 1 || bans[0]["reason"] != "Compromised account containment" {
		t.Fatalf("unexpected bans list: %d %s", rec.Code, rec.Body.String())
	}

	// Unban user
	rec = doJSON(t, tw, http.MethodDelete, "/api/v10/guilds/"+guildID+"/bans/"+targetUserID, nil, hdrs)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting ban, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/guilds/"+guildID+"/bans/"+targetUserID, nil, hdrs)
	assertDiscordError(t, rec, http.StatusNotFound, discord.ErrCodeUnknownBan)

	// Delete role
	rec = doJSON(t, tw, http.MethodDelete, "/api/v10/guilds/"+guildID+"/roles/"+roleID, nil, hdrs)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting role, got %d", rec.Code)
	}

	// Delete channel returns 200 with channel object
	rec = doJSON(t, tw, http.MethodDelete, "/api/v10/channels/"+chID, nil, hdrs)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["id"] != chID {
		t.Fatalf("expected 200 with deleted channel, got %d: %s", rec.Code, rec.Body.String())
	}

	// Delete guild returns 204
	rec = doJSON(t, tw, http.MethodDelete, "/api/v10/guilds/"+guildID, nil, hdrs)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting guild, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/guilds/"+guildID, nil, hdrs)
	assertDiscordError(t, rec, http.StatusNotFound, discord.ErrCodeUnknownGuild)
}

func TestMessagesThreadsAndReactions(t *testing.T) {
	tw, _ := newTestTwin(t)
	hdrs := defaultBotHeaders()

	// Setup guild & channel
	rec := doJSON(t, tw, http.MethodPost, "/api/v10/guilds", map[string]any{"name": "Ops Guild"}, hdrs)
	guildID := decodeMap(t, rec)["id"].(string)
	rec = doJSON(t, tw, http.MethodPost, "/api/v10/guilds/"+guildID+"/channels", map[string]any{"name": "alerts"}, hdrs)
	chID := decodeMap(t, rec)["id"].(string)

	// Empty message -> 400 code 50006
	rec = doJSON(t, tw, http.MethodPost, "/api/v10/channels/"+chID+"/messages", map[string]any{}, hdrs)
	assertDiscordError(t, rec, http.StatusBadRequest, discord.ErrCodeEmptyMessage)

	// Post message 1 with embeds & components
	rec = doJSON(t, tw, http.MethodPost, "/api/v10/channels/"+chID+"/messages", map[string]any{
		"content": "Alert: anomalous egress detected",
		"embeds": []map[string]any{
			{"title": "IDS Alert #404", "color": 16711680},
		},
		"components": []map[string]any{
			{"type": 1, "components": []map[string]any{{"type": 2, "style": 4, "label": "Isolate Host", "custom_id": "isolate_1"}}},
		},
	}, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 posting message, got %d: %s", rec.Code, rec.Body.String())
	}
	m1 := decodeMap(t, rec)
	m1ID := assertSnowflake(t, m1["id"])
	if len(m1["embeds"].([]any)) != 1 || len(m1["components"].([]any)) != 1 {
		t.Fatalf("expected embeds & components preserved: %v", m1)
	}

	// Post reply message 2 with message_reference
	rec = doJSON(t, tw, http.MethodPost, "/api/v10/channels/"+chID+"/messages", map[string]any{
		"content":           "Acknowledged, investigating now.",
		"message_reference": map[string]any{"message_id": m1ID},
	}, defaultBearerHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 posting reply, got %d: %s", rec.Code, rec.Body.String())
	}
	m2 := decodeMap(t, rec)
	m2ID := assertSnowflake(t, m2["id"])
	if int(m2["type"].(float64)) != discord.MessageTypeReply {
		t.Fatalf("expected reply message type %d, got %v", discord.MessageTypeReply, m2["type"])
	}

	// List messages: newest-first (m2 before m1) + before/after pagination
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/channels/"+chID+"/messages", nil, hdrs)
	msgs := decodeSlice(t, rec)
	if len(msgs) != 2 || msgs[0]["id"] != m2ID || msgs[1]["id"] != m1ID {
		t.Fatalf("expected newest-first [m2, m1], got %v", msgs)
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/channels/"+chID+"/messages?before="+m2ID, nil, hdrs)
	beforeMsgs := decodeSlice(t, rec)
	if len(beforeMsgs) != 1 || beforeMsgs[0]["id"] != m1ID {
		t.Fatalf("expected only m1 before m2, got %v", beforeMsgs)
	}

	// Edit message 1
	rec = doJSON(t, tw, http.MethodPatch, "/api/v10/channels/"+chID+"/messages/"+m1ID, map[string]any{
		"content": "Alert: anomalous egress contained",
	}, hdrs)
	edited := decodeMap(t, rec)
	if rec.Code != http.StatusOK || edited["content"] != "Alert: anomalous egress contained" || edited["edited_timestamp"] == nil {
		t.Fatalf("unexpected PATCH message: %d %s", rec.Code, rec.Body.String())
	}

	// Reactions: Bot adds 👍 (URL-encoded), OAuth user also adds 👍, verify count=2 & me=true, then delete
	emojiEncoded := url.PathEscape("👍")
	rec = doJSON(t, tw, http.MethodPut, "/api/v10/channels/"+chID+"/messages/"+m1ID+"/reactions/"+emojiEncoded+"/@me", nil, hdrs)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 adding reaction, got %d: %s", rec.Code, rec.Body.String())
	}
	// Idempotent duplicate PUT by same user
	rec = doJSON(t, tw, http.MethodPut, "/api/v10/channels/"+chID+"/messages/"+m1ID+"/reactions/"+emojiEncoded+"/@me", nil, hdrs)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on duplicate reaction, got %d", rec.Code)
	}
	// Second user reacts
	rec = doJSON(t, tw, http.MethodPut, "/api/v10/channels/"+chID+"/messages/"+m1ID+"/reactions/"+emojiEncoded+"/@me", nil, defaultBearerHeaders())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on second user reaction, got %d", rec.Code)
	}

	rec = doJSON(t, tw, http.MethodGet, "/api/v10/channels/"+chID+"/messages/"+m1ID, nil, hdrs)
	m1WithReact := decodeMap(t, rec)
	reactions := m1WithReact["reactions"].([]any)
	if len(reactions) != 1 {
		t.Fatalf("expected 1 reaction aggregate, got %v", reactions)
	}
	r0 := reactions[0].(map[string]any)
	if int(r0["count"].(float64)) != 2 || r0["me"] != true {
		t.Fatalf("expected count=2, me=true, got %v", r0)
	}

	// List users who reacted
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/channels/"+chID+"/messages/"+m1ID+"/reactions/"+emojiEncoded, nil, hdrs)
	if rec.Code != http.StatusOK || len(decodeSlice(t, rec)) != 2 {
		t.Fatalf("expected 2 reacting users, got %d: %s", rec.Code, rec.Body.String())
	}

	// Bot removes its reaction -> count drops to 1 and me becomes false for bot
	rec = doJSON(t, tw, http.MethodDelete, "/api/v10/channels/"+chID+"/messages/"+m1ID+"/reactions/"+emojiEncoded+"/@me", nil, hdrs)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting reaction, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/channels/"+chID+"/messages/"+m1ID, nil, hdrs)
	rAfter := decodeMap(t, rec)["reactions"].([]any)[0].(map[string]any)
	if int(rAfter["count"].(float64)) != 1 || rAfter["me"] != false {
		t.Fatalf("expected count=1, me=false after bot removal, got %v", rAfter)
	}

	// Start thread from message
	rec = doJSON(t, tw, http.MethodPost, "/api/v10/channels/"+chID+"/messages/"+m1ID+"/threads", map[string]any{
		"name":                  "INC-404 War Room",
		"auto_archive_duration": 1440,
	}, hdrs)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 starting thread from message, got %d: %s", rec.Code, rec.Body.String())
	}
	threadFromMsg := decodeMap(t, rec)
	if threadFromMsg["id"] != m1ID || threadFromMsg["parent_id"] != chID {
		t.Fatalf("expected thread id == msg id (%s) and parent_id == %s, got %v", m1ID, chID, threadFromMsg)
	}

	// Duplicate thread on same message -> 400 160004
	rec = doJSON(t, tw, http.MethodPost, "/api/v10/channels/"+chID+"/messages/"+m1ID+"/threads", map[string]any{
		"name": "Duplicate Thread",
	}, hdrs)
	assertDiscordError(t, rec, http.StatusBadRequest, discord.ErrCodeThreadAlreadyExists)

	// Start standalone thread without message
	rec = doJSON(t, tw, http.MethodPost, "/api/v10/channels/"+chID+"/threads", map[string]any{
		"name": "Postmortem Notes",
		"type": discord.ChannelTypePrivateThread,
	}, hdrs)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 starting standalone thread, got %d: %s", rec.Code, rec.Body.String())
	}
	standaloneThreadID := assertSnowflake(t, decodeMap(t, rec)["id"])

	// Post a message inside the thread channel
	rec = doJSON(t, tw, http.MethodPost, "/api/v10/channels/"+standaloneThreadID+"/messages", map[string]any{
		"content": "Drafting timeline...",
	}, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 posting in thread, got %d: %s", rec.Code, rec.Body.String())
	}

	// Delete message 2
	rec = doJSON(t, tw, http.MethodDelete, "/api/v10/channels/"+chID+"/messages/"+m2ID, nil, hdrs)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting message, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/channels/"+chID+"/messages/"+m2ID, nil, hdrs)
	assertDiscordError(t, rec, http.StatusNotFound, discord.ErrCodeUnknownMessage)
}

func TestIncomingAndOutboundWebhooks(t *testing.T) {
	tw, _ := newTestTwin(t)
	hdrs := defaultBotHeaders()

	// Outbound event webhook receiver
	var (
		mu         sync.Mutex
		gotEvent   string
		gotTS      string
		gotSig     string
		gotPayload []byte
		done       = make(chan struct{}, 4)
	)
	secret := "discord_event_secret_42"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotEvent = r.Header.Get("X-Discord-Event")
		gotTS = r.Header.Get("X-Signature-Timestamp")
		gotSig = r.Header.Get("X-Signature-SHA256")
		gotPayload = body
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		select {
		case done <- struct{}{}:
		default:
		}
	}))
	defer srv.Close()

	if err := tw.Seed(context.Background(), map[string]any{
		"event_webhooks": []map[string]any{
			{"id": "ev-1", "url": srv.URL, "secret": secret, "events": []string{"MESSAGE_CREATE"}},
		},
	}); err != nil {
		t.Fatalf("seed event webhook: %v", err)
	}

	// Create guild + channel
	rec := doJSON(t, tw, http.MethodPost, "/api/v10/guilds", map[string]any{"name": "Alerts Guild"}, hdrs)
	guildID := decodeMap(t, rec)["id"].(string)
	rec = doJSON(t, tw, http.MethodPost, "/api/v10/guilds/"+guildID+"/channels", map[string]any{"name": "ci-alerts"}, hdrs)
	chID := decodeMap(t, rec)["id"].(string)

	// Create incoming channel webhook (authenticated)
	rec = doJSON(t, tw, http.MethodPost, "/api/v10/channels/"+chID+"/webhooks", map[string]any{
		"name": "CI Deploy Bot",
	}, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 creating webhook, got %d: %s", rec.Code, rec.Body.String())
	}
	wh := decodeMap(t, rec)
	whID := assertSnowflake(t, wh["id"])
	whToken, _ := wh["token"].(string)
	if whToken == "" {
		t.Fatalf("expected non-empty webhook token: %v", wh)
	}

	// List channel webhooks & get webhook by ID
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/channels/"+chID+"/webhooks", nil, hdrs)
	if rec.Code != http.StatusOK || len(decodeSlice(t, rec)) != 1 {
		t.Fatalf("expected 1 channel webhook, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/webhooks/"+whID, nil, hdrs)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["name"] != "CI Deploy Bot" {
		t.Fatalf("expected webhook details, got %d: %s", rec.Code, rec.Body.String())
	}

	// Unauthenticated token-URL execution with WRONG token -> 401 code 50027
	rec = doJSON(t, tw, http.MethodPost, "/api/v10/webhooks/"+whID+"/wrong_token_value", map[string]any{
		"content": "Should be rejected",
	}, nil)
	assertDiscordError(t, rec, http.StatusUnauthorized, discord.ErrCodeInvalidWebhookToken)

	// Unauthenticated token-URL execution with UNKNOWN webhook ID -> 404 code 10015
	rec = doJSON(t, tw, http.MethodPost, "/api/v10/webhooks/999999999999999999/"+whToken, map[string]any{
		"content": "Should 404",
	}, nil)
	assertDiscordError(t, rec, http.StatusNotFound, discord.ErrCodeUnknownWebhook)

	// Unauthenticated token-URL execution WITHOUT Authorization header (default wait=false -> 204)
	rec = doJSON(t, tw, http.MethodPost, "/api/v10/webhooks/"+whID+"/"+whToken, map[string]any{
		"content":  "Build #42 deployed to prod",
		"username": "GitHub Actions",
	}, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on unauthenticated webhook execute, got %d: %s", rec.Code, rec.Body.String())
	}

	// Verify outbound signed event webhook received MESSAGE_CREATE
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for outbound event webhook delivery")
	}
	mu.Lock()
	wantSig := saasutil.HMACSHA256Hex(secret, append([]byte(gotTS), gotPayload...))
	if gotEvent != "MESSAGE_CREATE" || gotSig != wantSig {
		mu.Unlock()
		t.Fatalf("outbound webhook mismatch: event=%q sig=%q wantSig=%q", gotEvent, gotSig, wantSig)
	}
	mu.Unlock()

	// Unauthenticated token-URL execution WITH ?wait=true -> 200 OK with created Message JSON
	rec = doJSON(t, tw, http.MethodPost, "/api/v10/webhooks/"+whID+"/"+whToken+"?wait=true", map[string]any{
		"content": "Canary verified",
		"embeds":  []map[string]any{{"title": "Deploy OK"}},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on webhook execute with wait=true, got %d: %s", rec.Code, rec.Body.String())
	}
	whMsg := decodeMap(t, rec)
	whMsgID := assertSnowflake(t, whMsg["id"])
	if whMsg["webhook_id"] != whID {
		t.Fatalf("expected webhook_id=%s on message, got %v", whID, whMsg["webhook_id"])
	}

	// Edit webhook message via token URL without Authorization header
	rec = doJSON(t, tw, http.MethodPatch, "/api/v10/webhooks/"+whID+"/"+whToken+"/messages/"+whMsgID, map[string]any{
		"content": "Canary verified (100% traffic)",
	}, nil)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["content"] != "Canary verified (100% traffic)" {
		t.Fatalf("unexpected webhook message edit: %d %s", rec.Code, rec.Body.String())
	}

	// Verify both webhook messages exist in the channel
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/channels/"+chID+"/messages", nil, hdrs)
	chMsgs := decodeSlice(t, rec)
	if len(chMsgs) != 2 {
		t.Fatalf("expected 2 webhook messages in channel, got %d", len(chMsgs))
	}
	if chMsgs[1]["author"].(map[string]any)["username"] != "GitHub Actions" {
		t.Fatalf("expected overridden webhook username, got %v", chMsgs[1]["author"])
	}

	// Delete webhook (authenticated) -> 204
	rec = doJSON(t, tw, http.MethodDelete, "/api/v10/webhooks/"+whID, nil, hdrs)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting webhook, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodPost, "/api/v10/webhooks/"+whID+"/"+whToken, map[string]any{"content": "gone"}, nil)
	assertDiscordError(t, rec, http.StatusNotFound, discord.ErrCodeUnknownWebhook)
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"tokens": []map[string]any{
			{"id": "tok-scenario", "kind": "bot", "token": "MTscenario.bot.token", "owner": discord.DefaultBotUserID},
		},
		"users": []map[string]any{
			{"id": "1200000000000000777", "username": "bob", "global_name": "Bob Analyst"},
		},
		"guilds": []map[string]any{
			{
				"id":   "1200000000000001000",
				"name": "Simverse SOC",
				"roles": []map[string]any{
					{"id": "1200000000000001100", "name": "Responder", "permissions": "268435456"},
				},
				"members": []map[string]any{
					{"user_id": "1200000000000000777", "nick": "Bob (SOC)", "roles": []string{"1200000000000001100"}},
				},
				"channels": []map[string]any{
					{
						"id":   "1200000000000002000",
						"name": "triage",
						"type": 0,
						"messages": []map[string]any{
							{"id": "1200000000000003000", "author_id": "1200000000000000777", "content": "Initial alert posted"},
						},
						"webhooks": []map[string]any{
							{"id": "1200000000000004000", "name": "SIEM Forwarder", "token": "seeded_siem_secret_tok"},
						},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("seed discord twin: %v", err)
	}

	// Verify seeded bot token & seeded guild/channel/message/webhook work
	rec := doJSON(t, tw, http.MethodGet, "/api/v10/guilds/1200000000000001000", nil, botHeaders("MTscenario.bot.token"))
	if rec.Code != http.StatusOK || decodeMap(t, rec)["name"] != "Simverse SOC" {
		t.Fatalf("expected seeded guild, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, tw, http.MethodPost, "/api/v10/webhooks/1200000000000004000/seeded_siem_secret_tok?wait=true", map[string]any{
		"content": "SIEM correlated finding",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected seeded webhook execution to succeed, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, tw, http.MethodGet, "/api/v10/channels/1200000000000002000/messages", nil, defaultBotHeaders())
	if len(decodeSlice(t, rec)) != 2 {
		t.Fatalf("expected 2 messages in seeded channel, got %s", rec.Body.String())
	}

	// Reset wipes all seeded domain records and custom tokens
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("reset discord twin: %v", err)
	}

	rec = doJSON(t, tw, http.MethodGet, "/api/v10/users/@me", nil, botHeaders("MTscenario.bot.token"))
	assertDiscord401(t, rec)

	rec = doJSON(t, tw, http.MethodGet, "/api/v10/guilds/1200000000000001000", nil, defaultBotHeaders())
	assertDiscordError(t, rec, http.StatusNotFound, discord.ErrCodeUnknownGuild)

	// Built-in default credentials remain valid after Reset
	rec = doJSON(t, tw, http.MethodGet, "/api/v10/users/@me", nil, defaultBotHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected default bot token valid after reset, got %d", rec.Code)
	}
}

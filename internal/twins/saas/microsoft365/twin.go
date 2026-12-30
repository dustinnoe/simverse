package microsoft365

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

const (
	twinName = "microsoft365"

	DefaultBearerToken  = "eyJ0eXAi.simverse-msgraph-token"
	DefaultClientID     = "simverse-ms-client"
	DefaultClientSecret = "simverse-ms-secret"
	DefaultTenantID     = "simverse-tenant"
	DefaultUserID       = "user-me"
	DefaultUserEmail    = "admin@simverse.onmicrosoft.com"
	DefaultUserName     = "Simverse Admin"
)

// Compile-time check that Twin implements core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

// Twin implements the Microsoft 365 / Microsoft Graph + Entra ID OAuth2 SaaS twin.
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

// New creates a Microsoft 365 SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository(twinName)
	defaults := []saasutil.Credential{
		{
			ID:       "msgraph-default-bearer",
			Kind:     saasutil.AuthKindBearer,
			Token:    DefaultBearerToken,
			Owner:    DefaultUserID,
			Email:    DefaultUserEmail,
			TenantID: DefaultTenantID,
			Scopes: []string{
				"User.ReadWrite.All",
				"Group.ReadWrite.All",
				"Mail.ReadWrite",
				"Mail.Send",
				"Calendars.ReadWrite",
				"Files.ReadWrite.All",
				"Sites.ReadWrite.All",
				"Team.ReadBasic.All",
				"ChannelMessage.Send",
				"Chat.ReadWrite",
				"SecurityEvents.ReadWrite.All",
			},
		},
		{
			ID:           "msgraph-default-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultClientID,
			ClientSecret: DefaultClientSecret,
			Owner:        DefaultUserID,
			Email:        DefaultUserEmail,
			TenantID:     DefaultTenantID,
			Scopes:       []string{"https://graph.microsoft.com/.default"},
		},
	}
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaults),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

func (t *Twin) Name() string { return twinName }

func (t *Twin) Hostnames() []string {
	return []string{
		"microsoft365." + t.tld,
		"graph." + t.tld,
		"graph.microsoft." + t.tld,
		"login.microsoftonline." + t.tld,
	}
}

func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed microsoft365 auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	var seed struct {
		Users           []User           `json:"users"`
		Groups          []Group          `json:"groups"`
		MailFolders     []MailFolder     `json:"mail_folders"`
		Messages        []MailMessage    `json:"messages"`
		Events          []CalendarEvent  `json:"events"`
		DriveItems      []seedDriveItem  `json:"drive_items"`
		Sites           []Site           `json:"sites"`
		Lists           []SiteList       `json:"lists"`
		ListItems       []SiteListItem   `json:"list_items"`
		Teams           []Team           `json:"teams"`
		Channels        []TeamChannel    `json:"channels"`
		ChannelMessages []ChatMessage    `json:"channel_messages"`
		Chats           []Chat           `json:"chats"`
		ChatMessages    []ChatMessage    `json:"chat_messages"`
		Subscriptions   []Subscription   `json:"subscriptions"`
		SecurityAlerts  []SecurityAlert  `json:"security_alerts"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode microsoft365 seed: %w", err)
	}

	now := store.NowUTC()

	for _, u := range seed.Users {
		if u.ID == "" {
			u.ID = store.NewUUIDv7()
		}
		if u.Mail == "" && u.UserPrincipalName != "" {
			u.Mail = u.UserPrincipalName
		}
		if u.UserPrincipalName == "" && u.Mail != "" {
			u.UserPrincipalName = u.Mail
		}
		if u.MailNickname == "" && u.UserPrincipalName != "" {
			u.MailNickname = strings.Split(u.UserPrincipalName, "@")[0]
		}
		if u.AccountEnabled == nil {
			enabled := true
			u.AccountEnabled = &enabled
		}
		if u.CreatedDateTime == "" {
			u.CreatedDateTime = now
		}
		if err := t.repo.Put(ctx, kindUser, u.ID, u); err != nil {
			return err
		}
	}

	for _, g := range seed.Groups {
		if g.ID == "" {
			g.ID = store.NewUUIDv7()
		}
		if g.CreatedDateTime == "" {
			g.CreatedDateTime = now
		}
		if g.MailNickname == "" {
			g.MailNickname = sanitizeNickname(g.DisplayName)
		}
		if g.MemberIDs == nil {
			g.MemberIDs = []string{}
		}
		if err := t.repo.Put(ctx, kindGroup, g.ID, g); err != nil {
			return err
		}
	}

	for _, f := range seed.MailFolders {
		if f.ID == "" {
			f.ID = store.NewUUIDv7()
		}
		if f.UserID == "" {
			f.UserID = DefaultUserID
		}
		if err := t.repo.Put(ctx, kindMailFolder, f.ID, f); err != nil {
			return err
		}
	}

	for _, m := range seed.Messages {
		if m.ID == "" {
			m.ID = store.NewUUIDv7()
		}
		if m.UserID == "" {
			m.UserID = DefaultUserID
		}
		if m.ParentFolderID == "" {
			m.ParentFolderID = "inbox"
		}
		if m.Body.ContentType == "" {
			m.Body.ContentType = "text"
		}
		if m.BodyPreview == "" {
			m.BodyPreview = truncatePreview(m.Body.Content, 160)
		}
		if m.Importance == "" {
			m.Importance = "normal"
		}
		if m.ConversationID == "" {
			m.ConversationID = store.NewUUIDv7()
		}
		if m.CreatedDateTime == "" {
			m.CreatedDateTime = now
		}
		if m.ReceivedDateTime == "" {
			m.ReceivedDateTime = now
		}
		if m.LastModifiedDateTime == "" {
			m.LastModifiedDateTime = now
		}
		if err := t.repo.Put(ctx, kindMessage, m.ID, m); err != nil {
			return err
		}
	}

	for _, ev := range seed.Events {
		if ev.ID == "" {
			ev.ID = store.NewUUIDv7()
		}
		if ev.UserID == "" {
			ev.UserID = DefaultUserID
		}
		if ev.ShowAs == "" {
			ev.ShowAs = "busy"
		}
		if ev.CreatedDateTime == "" {
			ev.CreatedDateTime = now
		}
		if ev.LastModifiedDateTime == "" {
			ev.LastModifiedDateTime = now
		}
		if err := t.repo.Put(ctx, kindEvent, ev.ID, ev); err != nil {
			return err
		}
	}

	for _, di := range seed.DriveItems {
		item := di.DriveItem
		if item.ID == "" {
			item.ID = store.NewUUIDv7()
		}
		if item.OwnerID == "" {
			item.OwnerID = DefaultUserID
		}
		item.Path = normalizeDrivePath(item.Path)
		if item.Path == "" && item.Name != "" {
			item.Path = item.Name
		}
		if item.Name == "" && item.Path != "" {
			parts := strings.Split(item.Path, "/")
			item.Name = parts[len(parts)-1]
		}
		var rawBytes []byte
		if di.ContentBase64 != "" {
			if decoded, err := base64.StdEncoding.DecodeString(di.ContentBase64); err == nil {
				rawBytes = decoded
			}
		} else if di.Content != "" {
			rawBytes = []byte(di.Content)
		}
		if item.Size == 0 && len(rawBytes) > 0 {
			item.Size = int64(len(rawBytes))
		}
		if item.File == nil && item.Folder == nil {
			ct := di.ContentType
			if ct == "" {
				ct = "application/octet-stream"
			}
			item.File = &DriveFileFacet{MimeType: ct}
		}
		if item.ParentReference == nil {
			item.ParentReference = driveParentRef(item.Path)
		}
		if item.WebURL == "" {
			item.WebURL = fmt.Sprintf("https://microsoft365.%s/drive/items/%s", t.tld, item.ID)
		}
		if item.CreatedDateTime == "" {
			item.CreatedDateTime = now
		}
		if item.LastModifiedDateTime == "" {
			item.LastModifiedDateTime = now
		}
		if err := t.repo.Put(ctx, kindDriveItem, item.ID, item); err != nil {
			return err
		}
		if len(rawBytes) > 0 {
			ct := "application/octet-stream"
			if item.File != nil && item.File.MimeType != "" {
				ct = item.File.MimeType
			}
			rec := driveContentRecord{
				ItemID:        item.ID,
				ContentType:   ct,
				ContentBase64: base64.StdEncoding.EncodeToString(rawBytes),
			}
			if err := t.repo.Put(ctx, kindDriveContent, item.ID, rec); err != nil {
				return err
			}
		}
	}

	for _, s := range seed.Sites {
		if s.ID == "" {
			s.ID = store.NewUUIDv7()
		}
		if s.WebURL == "" {
			slug := sanitizeNickname(s.Name)
			if slug == "" {
				slug = sanitizeNickname(s.DisplayName)
			}
			s.WebURL = fmt.Sprintf("https://microsoft365.%s/sites/%s", t.tld, slug)
		}
		if s.CreatedDateTime == "" {
			s.CreatedDateTime = now
		}
		if s.LastModifiedDateTime == "" {
			s.LastModifiedDateTime = now
		}
		if err := t.repo.Put(ctx, kindSite, s.ID, s); err != nil {
			return err
		}
	}

	for _, l := range seed.Lists {
		if l.ID == "" {
			l.ID = store.NewUUIDv7()
		}
		if l.CreatedDateTime == "" {
			l.CreatedDateTime = now
		}
		if l.LastModifiedDateTime == "" {
			l.LastModifiedDateTime = now
		}
		if l.List == nil {
			l.List = &ListInfo{Template: "genericList"}
		}
		if err := t.repo.Put(ctx, kindSiteList, l.ID, l); err != nil {
			return err
		}
	}

	for _, li := range seed.ListItems {
		if li.ID == "" {
			li.ID = store.NewUUIDv7()
		}
		if li.Fields == nil {
			li.Fields = map[string]any{}
		}
		if li.CreatedDateTime == "" {
			li.CreatedDateTime = now
		}
		if li.LastModifiedDateTime == "" {
			li.LastModifiedDateTime = now
		}
		if err := t.repo.Put(ctx, kindSiteListItem, li.ID, li); err != nil {
			return err
		}
	}

	for _, tm := range seed.Teams {
		if tm.ID == "" {
			tm.ID = store.NewUUIDv7()
		}
		if tm.Visibility == "" {
			tm.Visibility = "private"
		}
		if tm.CreatedDateTime == "" {
			tm.CreatedDateTime = now
		}
		if err := t.repo.Put(ctx, kindTeam, tm.ID, tm); err != nil {
			return err
		}
	}

	for _, ch := range seed.Channels {
		if ch.ID == "" {
			ch.ID = store.NewUUIDv7()
		}
		if ch.MembershipType == "" {
			ch.MembershipType = "standard"
		}
		if ch.CreatedDateTime == "" {
			ch.CreatedDateTime = now
		}
		if err := t.repo.Put(ctx, kindChannel, ch.ID, ch); err != nil {
			return err
		}
	}

	for _, cm := range seed.ChannelMessages {
		if cm.ID == "" {
			cm.ID = store.NewUUIDv7()
		}
		if cm.MessageType == "" {
			cm.MessageType = "message"
		}
		if cm.CreatedDateTime == "" {
			cm.CreatedDateTime = now
		}
		if err := t.repo.Put(ctx, kindChannelMsg, cm.ID, cm); err != nil {
			return err
		}
	}

	for _, c := range seed.Chats {
		if c.ID == "" {
			c.ID = store.NewUUIDv7()
		}
		if c.ChatType == "" {
			c.ChatType = "group"
		}
		if c.CreatedDateTime == "" {
			c.CreatedDateTime = now
		}
		if c.LastUpdatedDateTime == "" {
			c.LastUpdatedDateTime = now
		}
		if err := t.repo.Put(ctx, kindChat, c.ID, c); err != nil {
			return err
		}
	}

	for _, cm := range seed.ChatMessages {
		if cm.ID == "" {
			cm.ID = store.NewUUIDv7()
		}
		if cm.MessageType == "" {
			cm.MessageType = "message"
		}
		if cm.CreatedDateTime == "" {
			cm.CreatedDateTime = now
		}
		if err := t.repo.Put(ctx, kindChatMsg, cm.ID, cm); err != nil {
			return err
		}
	}

	for _, sub := range seed.Subscriptions {
		if sub.ID == "" {
			sub.ID = store.NewUUIDv7()
		}
		if sub.ApplicationID == "" {
			sub.ApplicationID = DefaultClientID
		}
		if err := t.repo.Put(ctx, kindSubscription, sub.ID, sub); err != nil {
			return err
		}
	}

	for _, a := range seed.SecurityAlerts {
		if a.ID == "" {
			a.ID = store.NewUUIDv7()
		}
		if a.Status == "" {
			a.Status = "new"
		}
		if a.Severity == "" {
			a.Severity = "medium"
		}
		if a.Classification == "" {
			a.Classification = "unknown"
		}
		if a.Determination == "" {
			a.Determination = "unknown"
		}
		if a.CreatedDateTime == "" {
			a.CreatedDateTime = now
		}
		if a.LastUpdateDateTime == "" {
			a.LastUpdateDateTime = now
		}
		if err := t.repo.Put(ctx, kindSecurityAlert, a.ID, a); err != nil {
			return err
		}
	}

	return nil
}

// serveHTTP dispatches incoming requests by Host header and URL path.
func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	host := stripHostPort(r.Host)
	path := r.URL.Path
	isLoginHost := strings.HasPrefix(host, "login.microsoftonline.")
	isM365Host := strings.HasPrefix(host, "microsoft365.") || host == "" || host == "localhost" || host == "127.0.0.1"

	// Entra ID OAuth2 and OIDC discovery endpoints (login.microsoftonline.<tld> and microsoft365.<tld>).
	if tenant, subPath, ok := parseEntraPath(path); ok {
		if !isLoginHost && !isM365Host {
			writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", "Resource not found on this host.")
			return
		}
		switch subPath {
		case "oauth2/v2.0/token":
			t.handleOAuth2Token(w, r, tenant)
			return
		case "v2.0/.well-known/openid-configuration":
			t.handleOpenIDConfig(w, r, tenant)
			return
		}
	}

	if isLoginHost {
		if path == "/" || path == "" {
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{
				"service": "simverse-entra-id",
				"issuer":  fmt.Sprintf("https://login.microsoftonline.%s/%s/v2.0", t.tld, DefaultTenantID),
			})
			return
		}
		writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", "Unknown Entra ID endpoint.")
		return
	}

	// Root health endpoint (unauthenticated).
	if path == "/" || path == "" {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"service":  "simverse-microsoft365",
			"versions": []string{"v1.0", "beta"},
		})
		return
	}

	// Microsoft Graph API endpoints require /v1.0/ or /beta/ prefix.
	apiVersion, relPath, ok := parseGraphVersion(path)
	if !ok {
		writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", "Resource not found. Expected /v1.0/ or /beta/ prefix.")
		return
	}

	// Enforce OAuth 2.0 Bearer authentication on all Graph API endpoints.
	cred, ok := t.authenticateGraph(w, r)
	if !ok {
		return
	}

	t.routeGraph(w, r, apiVersion, relPath, cred)
}

func (t *Twin) authenticateGraph(w http.ResponseWriter, r *http.Request) (saasutil.Credential, bool) {
	token, ok := saasutil.ExtractBearer(r)
	if !ok {
		writeGraphError(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "Access token is empty or invalid.")
		return saasutil.Credential{}, false
	}
	cred, valid := t.auth.ValidateToken(r.Context(), token, saasutil.AuthKindBearer, saasutil.AuthKindOAuthAccess)
	if !valid {
		writeGraphError(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "Access token is empty or invalid.")
		return saasutil.Credential{}, false
	}
	return cred, true
}

func (t *Twin) handleOAuth2Token(w http.ResponseWriter, r *http.Request, tenant string) {
	t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
		TokenPrefix:   "eyJ0eXAi.sim_",
		RefreshPrefix: "0.AUIA.sim_",
		DefaultScope:  "https://graph.microsoft.com/.default",
		ExpiresIn:     3599,
		AllowedGrants: []string{"client_credentials", "authorization_code", "refresh_token"},
		ExtraFields: func(req map[string]any, access, refresh string) map[string]any {
			return map[string]any{
				"ext_expires_in": 3599,
				"tenant":         tenant,
			}
		},
	})
}

func (t *Twin) handleOpenIDConfig(w http.ResponseWriter, r *http.Request, tenant string) {
	if r.Method != http.MethodGet {
		writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		return
	}
	base := fmt.Sprintf("https://login.microsoftonline.%s/%s", t.tld, tenant)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"issuer":                                base + "/v2.0",
		"authorization_endpoint":                base + "/oauth2/v2.0/authorize",
		"token_endpoint":                        base + "/oauth2/v2.0/token",
		"device_authorization_endpoint":         base + "/oauth2/v2.0/devicecode",
		"end_session_endpoint":                  base + "/oauth2/v2.0/logout",
		"jwks_uri":                              base + "/discovery/v2.0/keys",
		"response_types_supported":              []string{"code", "id_token", "code id_token", "id_token token"},
		"response_modes_supported":              []string{"query", "fragment", "form_post"},
		"subject_types_supported":               []string{"pairwise"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"scopes_supported": []string{
			"openid", "profile", "email", "offline_access",
			"User.Read", "User.ReadWrite.All", "Group.ReadWrite.All",
			"Mail.ReadWrite", "Mail.Send", "Calendars.ReadWrite",
			"Files.ReadWrite.All", "Sites.ReadWrite.All", "Chat.ReadWrite",
		},
		"token_endpoint_auth_methods_supported": []string{"client_secret_post", "private_key_jwt", "client_secret_basic"},
		"claims_supported":                      []string{"sub", "iss", "aud", "exp", "iat", "tid", "oid", "preferred_username", "name", "email"},
		"tenant_region_scope":                   "NA",
	})
}

func (t *Twin) routeGraph(w http.ResponseWriter, r *http.Request, apiVersion, relPath string, cred saasutil.Credential) {
	relPath = strings.TrimPrefix(relPath, "/")
	if relPath == "" {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"@odata.context": t.odataContext(apiVersion, ""),
			"value": []map[string]any{
				{"name": "users", "kind": "EntitySet", "url": "users"},
				{"name": "groups", "kind": "EntitySet", "url": "groups"},
				{"name": "sites", "kind": "EntitySet", "url": "sites"},
				{"name": "teams", "kind": "EntitySet", "url": "teams"},
				{"name": "chats", "kind": "EntitySet", "url": "chats"},
				{"name": "subscriptions", "kind": "EntitySet", "url": "subscriptions"},
			},
		})
		return
	}

	// Handle /me/... and /users/{id}/... user-scoped subresources before generic splitting
	// so OneDrive colon paths (/drive/root:/a/b/c:/content) stay intact.
	if relPath == "me" || strings.HasPrefix(relPath, "me/") {
		userID := t.resolveCallerUserID(r.Context(), cred)
		sub := strings.TrimPrefix(relPath, "me")
		sub = strings.TrimPrefix(sub, "/")
		if sub == "" {
			t.handleMe(w, r, apiVersion, userID, cred)
			return
		}
		t.routeUserSubresource(w, r, apiVersion, userID, sub, cred)
		return
	}

	if relPath == "drive" || strings.HasPrefix(relPath, "drive/") {
		userID := t.resolveCallerUserID(r.Context(), cred)
		t.routeDrive(w, r, apiVersion, userID, strings.TrimPrefix(relPath, "drive"))
		return
	}

	parts := splitPath(relPath)
	if len(parts) == 0 {
		writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", "Resource not found.")
		return
	}

	switch parts[0] {
	case "users":
		if len(parts) == 1 {
			t.handleUsersCollection(w, r, apiVersion)
			return
		}
		target := parts[1]
		if len(parts) == 2 {
			t.handleUserItem(w, r, apiVersion, target)
			return
		}
		if len(parts) == 3 && parts[2] == "revokeSignInSessions" {
			t.handleRevokeSignInSessions(w, r, apiVersion, target)
			return
		}
		// Resolve user subresources (mail, calendar, drive, chats).
		userID, found := t.resolveUserID(r.Context(), target)
		if !found {
			writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", fmt.Sprintf("Resource '%s' does not exist or one of its queried reference-property objects are not present.", target))
			return
		}
		prefix := "users/" + target + "/"
		sub := strings.TrimPrefix(relPath, prefix)
		t.routeUserSubresource(w, r, apiVersion, userID, sub, cred)
		return

	case "groups":
		t.routeGroups(w, r, apiVersion, parts[1:])
		return

	case "sites":
		t.routeSites(w, r, apiVersion, parts[1:])
		return

	case "teams":
		t.routeTeams(w, r, apiVersion, parts[1:], cred)
		return

	case "chats":
		t.routeChats(w, r, apiVersion, parts[1:], cred)
		return

	case "subscriptions":
		t.routeSubscriptions(w, r, apiVersion, parts[1:])
		return

	case "security":
		t.routeSecurity(w, r, apiVersion, parts[1:])
		return

	default:
		writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", fmt.Sprintf("Resource segment '%s' not found.", parts[0]))
	}
}

func (t *Twin) routeUserSubresource(w http.ResponseWriter, r *http.Request, apiVersion, userID, sub string, cred saasutil.Credential) {
	if sub == "drive" || strings.HasPrefix(sub, "drive/") {
		t.routeDrive(w, r, apiVersion, userID, strings.TrimPrefix(sub, "drive"))
		return
	}
	parts := splitPath(sub)
	if len(parts) == 0 {
		writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", "Resource not found.")
		return
	}
	switch parts[0] {
	case "revokeSignInSessions":
		t.handleRevokeSignInSessions(w, r, apiVersion, userID)
	case "messages":
		t.routeMessages(w, r, apiVersion, userID, parts[1:])
	case "sendMail":
		t.handleSendMail(w, r, userID)
	case "mailFolders":
		t.routeMailFolders(w, r, apiVersion, userID, parts[1:])
	case "events":
		t.routeEvents(w, r, apiVersion, userID, parts[1:])
	case "calendarView":
		t.handleCalendarView(w, r, apiVersion, userID)
	case "findMeetingTimes":
		t.handleFindMeetingTimes(w, r, apiVersion, userID)
	case "chats":
		t.routeChats(w, r, apiVersion, parts[1:], cred)
	default:
		writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", fmt.Sprintf("Unsupported user subresource '%s'.", parts[0]))
	}
}

// --- Helper utilities & OData engine ---

func stripHostPort(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if idx := strings.LastIndex(host, ":"); idx != -1 && !strings.Contains(host[idx:], "]") {
		return host[:idx]
	}
	return host
}

func parseEntraPath(path string) (tenant, subPath string, ok bool) {
	trimmed := strings.TrimPrefix(path, "/")
	parts := strings.SplitN(trimmed, "/", 2)
	if len(parts) != 2 || parts[0] == "" {
		return "", "", false
	}
	tenant = parts[0]
	subPath = strings.TrimSuffix(parts[1], "/")
	if subPath == "oauth2/v2.0/token" || subPath == "v2.0/.well-known/openid-configuration" {
		return tenant, subPath, true
	}
	return "", "", false
}

func parseGraphVersion(path string) (version, rel string, ok bool) {
	switch {
	case path == "/v1.0" || path == "/v1.0/":
		return "v1.0", "", true
	case strings.HasPrefix(path, "/v1.0/"):
		return "v1.0", strings.TrimPrefix(path, "/v1.0/"), true
	case path == "/beta" || path == "/beta/":
		return "beta", "", true
	case strings.HasPrefix(path, "/beta/"):
		return "beta", strings.TrimPrefix(path, "/beta/"), true
	default:
		return "", "", false
	}
}

func splitPath(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	raw := strings.Split(p, "/")
	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		if seg == "" {
			continue
		}
		if decoded, err := url.PathUnescape(seg); err == nil {
			out = append(out, decoded)
		} else {
			out = append(out, seg)
		}
	}
	return out
}

func (t *Twin) odataContext(apiVersion, fragment string) string {
	base := fmt.Sprintf("https://graph.%s/%s/$metadata", t.tld, apiVersion)
	if fragment == "" {
		return base
	}
	return base + "#" + fragment
}

func writeGraphError(w http.ResponseWriter, status int, code, message string) {
	saasutil.WriteJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": message,
		},
	})
}

func writeODataItem(w http.ResponseWriter, r *http.Request, status int, contextURL string, item any) {
	m := toMap(item)
	if sel := strings.TrimSpace(r.URL.Query().Get("$select")); sel != "" {
		m = applySelect(m, sel)
	}
	if contextURL != "" {
		m["@odata.context"] = contextURL
	}
	saasutil.WriteJSON(w, status, m)
}

func writeODataCollection[T any](w http.ResponseWriter, r *http.Request, contextURL string, items []T) {
	q := r.URL.Query()
	filterExpr := strings.TrimSpace(q.Get("$filter"))
	selectExpr := strings.TrimSpace(q.Get("$select"))
	topRaw := strings.TrimSpace(q.Get("$top"))
	skipRaw := strings.TrimSpace(q.Get("$skip"))
	wantCount := strings.EqualFold(strings.TrimSpace(q.Get("$count")), "true")

	maps := make([]map[string]any, 0, len(items))
	for _, it := range items {
		m := toMap(it)
		if filterExpr != "" && !matchODataFilter(m, filterExpr) {
			continue
		}
		maps = append(maps, m)
	}

	totalCount := len(maps)

	skip := 0
	if skipRaw != "" {
		if v, err := strconv.Atoi(skipRaw); err == nil && v > 0 {
			skip = v
		}
	}
	if skip >= len(maps) {
		maps = []map[string]any{}
	} else if skip > 0 {
		maps = maps[skip:]
	}

	if topRaw != "" {
		if top, err := strconv.Atoi(topRaw); err == nil && top >= 0 && top < len(maps) {
			maps = maps[:top]
		}
	}

	if selectExpr != "" {
		projected := make([]map[string]any, len(maps))
		for i, m := range maps {
			projected[i] = applySelect(m, selectExpr)
		}
		maps = projected
	}

	resp := map[string]any{
		"@odata.context": contextURL,
		"value":          maps,
	}
	if wantCount {
		resp["@odata.count"] = totalCount
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func toMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		cp := make(map[string]any, len(m))
		for k, val := range m {
			cp[k] = val
		}
		return cp
	}
	b, err := json.Marshal(v)
	if err != nil {
		return map[string]any{}
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil || out == nil {
		return map[string]any{}
	}
	return out
}

func applySelect(m map[string]any, selectExpr string) map[string]any {
	fields := strings.Split(selectExpr, ",")
	want := make(map[string]bool, len(fields))
	for _, f := range fields {
		f = strings.ToLower(strings.TrimSpace(f))
		if f != "" {
			want[f] = true
		}
	}
	out := make(map[string]any, len(want))
	for k, v := range m {
		if want[strings.ToLower(k)] {
			out[k] = v
		}
	}
	return out
}

// matchODataFilter evaluates basic OData $filter expressions:
// - Logical "and" / "or"
// - eq / ne (string, bool, numeric)
// - startswith(field,'value')
// - contains(field,'value')
func matchODataFilter(item map[string]any, expr string) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return true
	}
	// Strip balanced outer parentheses.
	for strings.HasPrefix(expr, "(") && strings.HasSuffix(expr, ")") && balancedOuterParens(expr) {
		expr = strings.TrimSpace(expr[1 : len(expr)-1])
	}

	// Split by top-level " or " first (lower precedence).
	if parts := splitTopLevelKeyword(expr, " or "); len(parts) > 1 {
		for _, p := range parts {
			if matchODataFilter(item, p) {
				return true
			}
		}
		return false
	}
	// Split by top-level " and ".
	if parts := splitTopLevelKeyword(expr, " and "); len(parts) > 1 {
		for _, p := range parts {
			if !matchODataFilter(item, p) {
				return false
			}
		}
		return true
	}

	lower := strings.ToLower(expr)
	if strings.HasPrefix(lower, "startswith(") && strings.HasSuffix(expr, ")") {
		inner := expr[len("startswith(") : len(expr)-1]
		field, val, ok := parseFuncArgs(inner)
		if !ok {
			return false
		}
		got := lookupFieldString(item, field)
		return strings.HasPrefix(strings.ToLower(got), strings.ToLower(val))
	}
	if strings.HasPrefix(lower, "contains(") && strings.HasSuffix(expr, ")") {
		inner := expr[len("contains(") : len(expr)-1]
		field, val, ok := parseFuncArgs(inner)
		if !ok {
			return false
		}
		got := lookupFieldString(item, field)
		return strings.Contains(strings.ToLower(got), strings.ToLower(val))
	}

	if left, right, ok := splitBinaryOp(expr, " eq "); ok {
		return compareField(item, left, right, true)
	}
	if left, right, ok := splitBinaryOp(expr, " ne "); ok {
		return compareField(item, left, right, false)
	}
	return true
}

func balancedOuterParens(s string) bool {
	depth := 0
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			inQuote = !inQuote
		case '(':
			if !inQuote {
				depth++
			}
		case ')':
			if !inQuote {
				depth--
				if depth == 0 && i < len(s)-1 {
					return false
				}
			}
		}
	}
	return depth == 0
}

func splitTopLevelKeyword(s, kw string) []string {
	lower := strings.ToLower(s)
	var parts []string
	depth := 0
	inQuote := false
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			inQuote = !inQuote
		case '(':
			if !inQuote {
				depth++
			}
		case ')':
			if !inQuote && depth > 0 {
				depth--
			}
		}
		if !inQuote && depth == 0 && i+len(kw) <= len(s) && lower[i:i+len(kw)] == kw {
			parts = append(parts, strings.TrimSpace(s[start:i]))
			start = i + len(kw)
			i += len(kw) - 1
		}
	}
	if len(parts) > 0 {
		parts = append(parts, strings.TrimSpace(s[start:]))
	}
	return parts
}

func splitBinaryOp(s, op string) (string, string, bool) {
	parts := splitTopLevelKeyword(s, op)
	if len(parts) != 2 {
		return "", "", false
	}
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), true
}

func parseFuncArgs(inner string) (string, string, bool) {
	inQuote := false
	for i := 0; i < len(inner); i++ {
		if inner[i] == '\'' {
			inQuote = !inQuote
		} else if inner[i] == ',' && !inQuote {
			field := strings.TrimSpace(inner[:i])
			val := unquoteOData(strings.TrimSpace(inner[i+1:]))
			return field, val, true
		}
	}
	return "", "", false
}

func unquoteOData(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	return s
}

func compareField(item map[string]any, field, rawVal string, wantEqual bool) bool {
	gotVal, exists := lookupField(item, field)
	trimmed := strings.TrimSpace(rawVal)
	if strings.EqualFold(trimmed, "null") {
		eq := !exists || gotVal == nil
		return eq == wantEqual
	}
	if !exists || gotVal == nil {
		return !wantEqual
	}
	expected := unquoteOData(trimmed)
	var eq bool
	switch v := gotVal.(type) {
	case string:
		eq = strings.EqualFold(v, expected)
	case bool:
		eq = strings.EqualFold(strconv.FormatBool(v), expected)
	case float64:
		if f, err := strconv.ParseFloat(expected, 64); err == nil {
			eq = v == f
		}
	default:
		eq = strings.EqualFold(fmt.Sprint(v), expected)
	}
	return eq == wantEqual
}

func lookupField(item map[string]any, field string) (any, bool) {
	field = strings.TrimSpace(field)
	if field == "" {
		return nil, false
	}
	// Support both "/" (OData navigation path) and "." separators.
	sep := "/"
	if !strings.Contains(field, "/") && strings.Contains(field, ".") {
		sep = "."
	}
	segs := strings.Split(field, sep)
	var cur any = item
	for _, seg := range segs {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		found := false
		for k, v := range m {
			if strings.EqualFold(k, seg) {
				cur = v
				found = true
				break
			}
		}
		if !found {
			return nil, false
		}
	}
	return cur, true
}

func lookupFieldString(item map[string]any, field string) string {
	v, ok := lookupField(item, field)
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func sanitizeNickname(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "item"
	}
	return b.String()
}

func truncatePreview(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

func sortByID[T any](items []T, idFn func(T) string) {
	sort.Slice(items, func(i, j int) bool {
		return idFn(items[i]) < idFn(items[j])
	})
}

// Record kind constants in RecordRepository.
const (
	kindUser          = "user"
	kindGroup         = "group"
	kindMailFolder    = "mail_folder"
	kindMessage       = "message"
	kindEvent         = "event"
	kindDriveItem     = "drive_item"
	kindDriveContent  = "drive_content"
	kindSite          = "site"
	kindSiteList      = "site_list"
	kindSiteListItem  = "site_list_item"
	kindTeam          = "team"
	kindChannel       = "team_channel"
	kindChannelMsg    = "channel_message"
	kindChat          = "chat"
	kindChatMsg       = "chat_message"
	kindSubscription  = "subscription"
	kindSecurityAlert = "security_alert"
)

package zoom

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

const (
	// DefaultAccessToken is the built-in Zoom OAuth Bearer access token accepted by the twin.
	DefaultAccessToken = "eyJhbGci.simverse_zoom_access_token"
	// DefaultOAuthClientID is the built-in OAuth 2.0 / Server-to-Server client_id.
	DefaultOAuthClientID = "simverse-zoom-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 / Server-to-Server client_secret.
	DefaultOAuthClientSecret = "simverse-zoom-secret"
	// DefaultAccountID is the built-in Zoom account ID used for Server-to-Server OAuth.
	DefaultAccountID = "simverse-zoom-account"

	// DefaultUserID is the built-in default Zoom user ID resolved by the "me" alias.
	DefaultUserID = "usr_simverse_zoom_01"
	// DefaultUserEmail is the built-in default Zoom user email.
	DefaultUserEmail = "admin@simverse.example"
	// DefaultFirstName is the built-in default user's first name.
	DefaultFirstName = "Simverse"
	// DefaultLastName is the built-in default user's last name.
	DefaultLastName = "Admin"
	// DefaultPMI is the built-in default user's Personal Meeting ID.
	DefaultPMI int64 = 5551234567
)

const (
	kindUser           = "user"
	kindDeletedDefault = "deleted_default"
	kindMeeting        = "meeting"
	kindDeletedMeeting = "deleted_meeting"
	kindRegistrant     = "registrant"
	kindRecording      = "recording"
	kindWebinar        = "webinar"
	kindWebhook        = "webhook"
)

// Twin implements the Zoom REST API v2 and OAuth 2.0 SaaS twin (zoom.<tld>, api.zoom.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

func defaultCredentials() []saasutil.Credential {
	return []saasutil.Credential{
		{
			ID:       "default-zoom-access-token",
			Kind:     saasutil.AuthKindBearer,
			Token:    DefaultAccessToken,
			Owner:    DefaultUserID,
			Email:    DefaultUserEmail,
			TenantID: DefaultAccountID,
			Scopes: []string{
				"user:read:admin", "user:write:admin",
				"meeting:read:admin", "meeting:write:admin",
				"recording:read:admin", "recording:write:admin",
				"webinar:read:admin", "webinar:write:admin",
			},
		},
		{
			ID:           "default-zoom-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        DefaultUserID,
			Email:        DefaultUserEmail,
			TenantID:     DefaultAccountID,
		},
	}
}

func (t *Twin) defaultUser() User {
	return User{
		ID:                 DefaultUserID,
		FirstName:          DefaultFirstName,
		LastName:           DefaultLastName,
		DisplayName:        DefaultFirstName + " " + DefaultLastName,
		Email:              DefaultUserEmail,
		Type:               2,
		PMI:                DefaultPMI,
		Timezone:           "UTC",
		Verified:           1,
		Dept:               "IT Operations",
		JobTitle:           "Account Administrator",
		Company:            "Simverse",
		Status:             "active",
		RoleID:             "0",
		AccountID:          DefaultAccountID,
		PersonalMeetingURL: fmt.Sprintf("https://zoom.%s/j/%d", t.tld, DefaultPMI),
		CreatedAt:          "2026-01-01T00:00:00Z",
	}
}

// New creates a new Zoom SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("zoom")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin name.
func (t *Twin) Name() string { return "zoom" }

// Hostnames returns the virtual hostnames routed to the Zoom twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"zoom." + t.tld,
		"api.zoom." + t.tld,
	}
}

// Handler returns the HTTP handler for the Zoom twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset wipes all persisted Zoom records from the store.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// Seed populates initial Zoom credentials, users, meetings, registrants, cloud recordings, webinars, and webhooks.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}

	// Normalize Zoom-style "account_id" onto "tenant_id" inside oauth_clients before AuthStore ingestion.
	normalized := normalizeSeedAuth(data)
	if err := t.auth.SeedFromMap(ctx, normalized, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed zoom auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedRegistrant struct {
		ID              string           `json:"id"`
		MeetingID       int64            `json:"meeting_id"`
		Email           string           `json:"email"`
		FirstName       string           `json:"first_name"`
		LastName        string           `json:"last_name"`
		Org             string           `json:"org"`
		JobTitle        string           `json:"job_title"`
		Phone           string           `json:"phone"`
		Comments        string           `json:"comments"`
		Status          string           `json:"status"`
		CreateTime      string           `json:"create_time"`
		JoinURL         string           `json:"join_url"`
		CustomQuestions []CustomQuestion `json:"custom_questions"`
	}
	type seedMeeting struct {
		UUID            string           `json:"uuid"`
		ID              int64            `json:"id"`
		HostID          string           `json:"host_id"`
		HostEmail       string           `json:"host_email"`
		Topic           string           `json:"topic"`
		Type            int              `json:"type"`
		Status          string           `json:"status"`
		StartTime       string           `json:"start_time"`
		EndTime         string           `json:"end_time"`
		Duration        int              `json:"duration"`
		Timezone        string           `json:"timezone"`
		Agenda          string           `json:"agenda"`
		CreatedAt       string           `json:"created_at"`
		StartURL        string           `json:"start_url"`
		JoinURL         string           `json:"join_url"`
		RegistrationURL string           `json:"registration_url"`
		Password        string           `json:"password"`
		Settings        MeetingSettings  `json:"settings"`
		Registrants     []seedRegistrant `json:"registrants"`
		RecordingFiles  []RecordingFile  `json:"recording_files"`
	}
	type seedRecording struct {
		UUID           string          `json:"uuid"`
		ID             int64           `json:"id"`
		MeetingID      int64           `json:"meeting_id"`
		AccountID      string          `json:"account_id"`
		HostID         string          `json:"host_id"`
		HostEmail      string          `json:"host_email"`
		Topic          string          `json:"topic"`
		Type           int             `json:"type"`
		StartTime      string          `json:"start_time"`
		Duration       int             `json:"duration"`
		ShareURL       string          `json:"share_url"`
		RecordingFiles []RecordingFile `json:"recording_files"`
		Trashed        bool            `json:"trashed"`
	}
	type seedWebhook struct {
		ID          string   `json:"id"`
		URL         string   `json:"url"`
		EndpointURL string   `json:"endpoint_url"`
		Secret      string   `json:"secret"`
		SecretToken string   `json:"secret_token"`
		Events      []string `json:"events"`
		Active      *bool    `json:"active"`
	}

	var seed struct {
		Users       []User           `json:"users"`
		Meetings    []seedMeeting    `json:"meetings"`
		Registrants []seedRegistrant `json:"registrants"`
		Recordings  []seedRecording  `json:"recordings"`
		Webinars    []Webinar        `json:"webinars"`
		Webhooks    []seedWebhook    `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode zoom seed: %w", err)
	}

	now := store.NowUTC()

	// 1. Users
	for _, u := range seed.Users {
		if strings.TrimSpace(u.ID) == "" {
			u.ID = "usr_" + saasutil.RandomID("", 8)
		}
		if u.Type == 0 {
			u.Type = 2
		}
		if u.PMI == 0 {
			u.PMI = randomDigits(10, 5000000000)
		}
		if u.Status == "" {
			u.Status = "active"
		}
		if u.Timezone == "" {
			u.Timezone = "UTC"
		}
		if u.DisplayName == "" {
			u.DisplayName = strings.TrimSpace(u.FirstName + " " + u.LastName)
		}
		if u.AccountID == "" {
			u.AccountID = DefaultAccountID
		}
		if u.PersonalMeetingURL == "" {
			u.PersonalMeetingURL = fmt.Sprintf("https://zoom.%s/j/%d", t.tld, u.PMI)
		}
		if u.CreatedAt == "" {
			u.CreatedAt = now
		}
		u.Verified = 1
		if err := t.repo.Put(ctx, kindUser, u.ID, u); err != nil {
			return err
		}
	}

	// 2. Meetings (with optional nested registrants & recording files)
	for _, sm := range seed.Meetings {
		host := t.resolveSeedHostLocked(ctx, sm.HostID, sm.HostEmail)
		m := t.buildMeeting(host, sm.ID, sm.UUID, sm.Topic, sm.Type, sm.Status, sm.StartTime, sm.EndTime, sm.Duration, sm.Timezone, sm.Agenda, sm.Password, sm.CreatedAt, sm.StartURL, sm.JoinURL, sm.RegistrationURL, sm.Settings, now)
		if err := t.repo.Put(ctx, kindMeeting, formatID(m.ID), m); err != nil {
			return err
		}
		for _, sr := range sm.Registrants {
			reg := t.buildRegistrant(m.ID, sr.ID, sr.Email, sr.FirstName, sr.LastName, sr.Org, sr.JobTitle, sr.Phone, sr.Comments, sr.Status, sr.CreateTime, sr.JoinURL, sr.CustomQuestions, m.Settings.ApprovalType, now)
			if err := t.repo.Put(ctx, kindRegistrant, registrantKey(m.ID, reg.ID), reg); err != nil {
				return err
			}
		}
		if len(sm.RecordingFiles) > 0 {
			rec := t.buildRecording(m.ID, m.UUID, DefaultAccountID, host.ID, host.Email, m.Topic, m.Type, m.StartTime, m.Duration, "", sm.RecordingFiles, now)
			if err := t.repo.Put(ctx, kindRecording, formatID(rec.ID), storedRecording{Recording: rec}); err != nil {
				return err
			}
		}
	}

	// 3. Top-level Registrants
	for _, sr := range seed.Registrants {
		if sr.MeetingID == 0 {
			continue
		}
		approvalType := 0
		var m Meeting
		if err := t.repo.Get(ctx, kindMeeting, formatID(sr.MeetingID), &m); err == nil {
			approvalType = m.Settings.ApprovalType
		}
		reg := t.buildRegistrant(sr.MeetingID, sr.ID, sr.Email, sr.FirstName, sr.LastName, sr.Org, sr.JobTitle, sr.Phone, sr.Comments, sr.Status, sr.CreateTime, sr.JoinURL, sr.CustomQuestions, approvalType, now)
		if err := t.repo.Put(ctx, kindRegistrant, registrantKey(sr.MeetingID, reg.ID), reg); err != nil {
			return err
		}
	}

	// 4. Cloud Recordings
	for _, sr := range seed.Recordings {
		meetingID := sr.ID
		if meetingID == 0 {
			meetingID = sr.MeetingID
		}
		if meetingID == 0 {
			meetingID = randomDigits(11, 80000000000)
		}
		host := t.resolveSeedHostLocked(ctx, sr.HostID, sr.HostEmail)
		topic := sr.Topic
		if topic == "" {
			var m Meeting
			if err := t.repo.Get(ctx, kindMeeting, formatID(meetingID), &m); err == nil {
				topic = m.Topic
			} else {
				topic = "Recorded Zoom Meeting"
			}
		}
		rec := t.buildRecording(meetingID, sr.UUID, sr.AccountID, host.ID, host.Email, topic, sr.Type, sr.StartTime, sr.Duration, sr.ShareURL, sr.RecordingFiles, now)
		srec := storedRecording{Recording: rec, Trashed: sr.Trashed}
		if sr.Trashed {
			srec.TrashedAt = now
		}
		if err := t.repo.Put(ctx, kindRecording, formatID(rec.ID), srec); err != nil {
			return err
		}
	}

	// 5. Webinars
	for _, sw := range seed.Webinars {
		host := t.resolveSeedHostLocked(ctx, sw.HostID, sw.HostEmail)
		wb := t.buildWebinar(host, sw, now)
		if err := t.repo.Put(ctx, kindWebinar, formatID(wb.ID), wb); err != nil {
			return err
		}
	}

	// 6. Webhooks
	for _, swh := range seed.Webhooks {
		targetURL := strings.TrimSpace(swh.URL)
		if targetURL == "" {
			targetURL = strings.TrimSpace(swh.EndpointURL)
		}
		if targetURL == "" {
			continue
		}
		id := strings.TrimSpace(swh.ID)
		if id == "" {
			id = "wh_" + saasutil.RandomID("", 8)
		}
		secret := strings.TrimSpace(swh.SecretToken)
		if secret == "" {
			secret = strings.TrimSpace(swh.Secret)
		}
		if secret == "" {
			secret = saasutil.RandomID("zm_whsec_", 16)
		}
		events := swh.Events
		if len(events) == 0 {
			events = []string{"*"}
		}
		active := true
		if swh.Active != nil {
			active = *swh.Active
		}
		wh := Webhook{
			ID:        id,
			URL:       targetURL,
			Secret:    secret,
			Events:    events,
			Active:    active,
			CreatedAt: now,
		}
		if err := t.repo.Put(ctx, kindWebhook, wh.ID, wh); err != nil {
			return err
		}
	}

	return nil
}

func normalizeSeedAuth(data map[string]any) map[string]any {
	out := make(map[string]any, len(data))
	for k, v := range data {
		out[k] = v
	}
	fixClients := func(raw any) any {
		b, err := json.Marshal(raw)
		if err != nil {
			return raw
		}
		var list []map[string]any
		if err := json.Unmarshal(b, &list); err != nil {
			return raw
		}
		for _, item := range list {
			if _, hasTenant := item["tenant_id"]; !hasTenant {
				if acct, ok := item["account_id"]; ok {
					item["tenant_id"] = acct
				}
			}
		}
		return list
	}
	if oc, ok := out["oauth_clients"]; ok {
		out["oauth_clients"] = fixClients(oc)
	}
	if authBlock, ok := out["auth"].(map[string]any); ok {
		out["auth"] = normalizeSeedAuth(authBlock)
	}
	return out
}

// -----------------------------------------------------------------------------
// HTTP Routing & Error Helpers
// -----------------------------------------------------------------------------

func writeZoomError(w http.ResponseWriter, status, code int, message string) {
	saasutil.WriteJSON(w, status, map[string]any{
		"code":    code,
		"message": message,
	})
}

func writeInvalidAccessToken(w http.ResponseWriter) {
	writeZoomError(w, http.StatusUnauthorized, 124, "Invalid access token.")
}

func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, bool) {
	tok, ok := saasutil.ExtractBearer(r)
	if !ok {
		return saasutil.Credential{}, false
	}
	return t.auth.ValidateToken(r.Context(), tok, saasutil.AuthKindBearer, saasutil.AuthKindOAuthAccess)
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "" {
		if r.Method == http.MethodGet {
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{
				"service":     "simverse-zoom",
				"status":      "ok",
				"api_version": "v2",
			})
			return
		}
		writeZoomError(w, http.StatusMethodNotAllowed, 405, "Method Not Allowed")
		return
	}

	// OAuth 2.0 endpoints (outside /v2)
	switch path {
	case "/oauth/token":
		t.handleOAuthToken(w, r)
		return
	case "/oauth/revoke":
		t.handleOAuthRevoke(w, r)
		return
	}

	if !strings.HasPrefix(path, "/v2/") && path != "/v2" {
		writeZoomError(w, http.StatusNotFound, 404, "Not Found")
		return
	}

	// Enforce Bearer authentication on all /v2/* endpoints.
	cred, ok := t.authenticate(r)
	if !ok {
		writeInvalidAccessToken(w)
		return
	}

	sub := strings.TrimPrefix(path, "/v2/")
	parts := splitPath(sub)
	if len(parts) == 0 {
		writeZoomError(w, http.StatusNotFound, 404, "Not Found")
		return
	}

	switch parts[0] {
	case "users":
		t.routeUsers(w, r, parts, cred)
	case "meetings":
		t.routeMeetings(w, r, parts, cred)
	case "webinars":
		t.routeWebinars(w, r, parts, cred)
	case "webhooks":
		t.routeWebhooks(w, r, parts, cred)
	default:
		writeZoomError(w, http.StatusNotFound, 404, "Not Found")
	}
}

// -----------------------------------------------------------------------------
// OAuth 2.0 Endpoints (POST /oauth/token, POST /oauth/revoke)
// -----------------------------------------------------------------------------

func (t *Twin) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		saasutil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"error":  "invalid_request",
			"reason": "token endpoint requires POST",
		})
		return
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":  "invalid_request",
			"reason": "failed to read request body",
		})
		return
	}
	// Restore body for downstream HandleOAuth2Token parsing.
	r.Body = io.NopCloser(bytes.NewReader(bodyBytes))

	// Parse combined params (body + query) to apply Zoom-specific account_credentials checks.
	params := parseCombinedParams(r, bodyBytes)
	grantType := saasutil.StringParam(params, "grant_type")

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

	if grantType == "account_credentials" {
		accountID := saasutil.StringParam(params, "account_id")
		if accountID == "" {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"error":  "invalid_request",
				"reason": "Invalid request : account_id is required.",
			})
			return
		}
		// Validate OAuth client and account_id alignment before minting.
		if matched, ok := t.findOAuthClient(r.Context(), clientID, clientSecret); ok {
			if matched.TenantID != "" && matched.TenantID != accountID {
				saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
					"error":  "invalid_grant",
					"reason": "Invalid account_id.",
				})
				return
			}
		}
	}

	if grantType == "refresh_token" && (clientID != "" || r.Header.Get("Authorization") != "") {
		if _, ok := t.findOAuthClient(r.Context(), clientID, clientSecret); !ok {
			saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
				"error":  "invalid_client",
				"reason": "Invalid client credentials.",
			})
			return
		}
	}

	t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
		TokenPrefix:   "eyJhbGci.",
		RefreshPrefix: "eyJhbGci.rt_",
		DefaultScope:  "user:read:admin user:write:admin meeting:read:admin meeting:write:admin recording:read:admin recording:write:admin webinar:read:admin webinar:write:admin",
		ExpiresIn:     3600,
		AllowedGrants: []string{
			"account_credentials",
			"authorization_code",
			"refresh_token",
			"client_credentials",
		},
		ExtraFields: func(req map[string]any, access, refresh string) map[string]any {
			return map[string]any{
				"api_url": "https://api.zoom." + t.tld,
			}
		},
	})
}

func (t *Twin) handleOAuthRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		saasutil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"error":  "invalid_request",
			"reason": "revoke endpoint requires POST",
		})
		return
	}

	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":  "invalid_request",
			"reason": "malformed request body",
		})
		return
	}
	for k, vals := range r.URL.Query() {
		if _, exists := params[k]; !exists && len(vals) > 0 {
			params[k] = vals[0]
		}
	}

	// If client credentials are supplied (via Basic auth or params), validate them.
	clientID := saasutil.StringParam(params, "client_id")
	clientSecret := saasutil.StringParam(params, "client_secret")
	hasClientAuth := clientID != "" || r.Header.Get("Authorization") != ""
	if basicUser, basicPass, ok := saasutil.ExtractBasic(r); ok {
		if clientID == "" {
			clientID = basicUser
		}
		if clientSecret == "" {
			clientSecret = basicPass
		}
	}
	if hasClientAuth {
		if _, ok := t.findOAuthClient(r.Context(), clientID, clientSecret); !ok {
			saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
				"error":  "invalid_client",
				"reason": "Invalid client credentials.",
			})
			return
		}
	}

	tok := saasutil.StringParam(params, "token")
	if tok == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":  "invalid_request",
			"reason": "token is required",
		})
		return
	}

	if _, err := t.auth.RevokeByToken(r.Context(), tok); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{
			"error":  "server_error",
			"reason": "failed to revoke token",
		})
		return
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"status": "success",
	})
}

func (t *Twin) findOAuthClient(ctx context.Context, clientID, clientSecret string) (saasutil.Credential, bool) {
	if clientID == "" {
		return saasutil.Credential{}, false
	}
	creds, err := t.auth.ListEffective(ctx)
	if err != nil {
		return saasutil.Credential{}, false
	}
	for _, c := range creds {
		if c.Kind == saasutil.AuthKindOAuthClient && c.ClientID == clientID && (c.ClientSecret == "" || c.ClientSecret == clientSecret) {
			if c.Revoked || c.IsExpired() {
				return saasutil.Credential{}, false
			}
			return c, true
		}
	}
	return saasutil.Credential{}, false
}

func parseCombinedParams(r *http.Request, bodyBytes []byte) map[string]any {
	params := map[string]any{}
	trimmed := strings.TrimSpace(string(bodyBytes))
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if trimmed != "" {
		if strings.Contains(ct, "application/json") || strings.HasPrefix(trimmed, "{") {
			var m map[string]any
			if err := json.Unmarshal(bodyBytes, &m); err == nil && m != nil {
				params = m
			}
		} else if vals, err := url.ParseQuery(trimmed); err == nil {
			for k, v := range vals {
				if len(v) > 0 {
					params[k] = v[0]
				}
			}
		}
	}
	for k, vals := range r.URL.Query() {
		if _, exists := params[k]; !exists && len(vals) > 0 {
			params[k] = vals[0]
		}
	}
	return params
}

// -----------------------------------------------------------------------------
// Webhook Dispatch (Zoom v0 HMAC-SHA256 Signing)
// -----------------------------------------------------------------------------

func (t *Twin) dispatchWebhookEventLocked(ctx context.Context, event, accountID string, object any) {
	recs, err := t.repo.List(ctx, kindWebhook)
	if err != nil || len(recs) == 0 {
		return
	}
	if accountID == "" {
		accountID = DefaultAccountID
	}

	now := time.Now().UTC()
	ts := strconv.FormatInt(now.Unix(), 10)
	envelope := map[string]any{
		"event":    event,
		"event_ts": now.UnixMilli(),
		"payload": map[string]any{
			"account_id": accountID,
			"object":     object,
		},
	}
	body, err := json.Marshal(envelope)
	if err != nil {
		return
	}

	for _, rec := range recs {
		var wh Webhook
		if err := json.Unmarshal(rec.Payload, &wh); err != nil {
			continue
		}
		if !wh.Active || strings.TrimSpace(wh.URL) == "" {
			continue
		}
		if !webhookMatchesEvent(wh.Events, event) {
			continue
		}
		message := "v0:" + ts + ":" + string(body)
		sig := saasutil.HMACSHA256Hex(wh.Secret, []byte(message))
		headers := map[string]string{
			"x-zm-request-timestamp": ts,
			"x-zm-signature":         "v0=" + sig,
		}
		t.webhooks.DispatchAsync(wh.ID, event, wh.URL, body, headers)
	}
}

func webhookMatchesEvent(subscribed []string, event string) bool {
	if len(subscribed) == 0 {
		return true
	}
	for _, pattern := range subscribed {
		pattern = strings.TrimSpace(pattern)
		if pattern == "*" || strings.EqualFold(pattern, event) {
			return true
		}
		if strings.HasSuffix(pattern, ".*") {
			prefix := strings.TrimSuffix(pattern, "*")
			if strings.HasPrefix(strings.ToLower(event), strings.ToLower(prefix)) {
				return true
			}
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// Pagination & Utility Helpers
// -----------------------------------------------------------------------------

func writeZoomList[T any](w http.ResponseWriter, r *http.Request, key string, items []T, extra map[string]any) {
	if items == nil {
		items = []T{}
	}
	pageSize := saasutil.IntQuery(r, "page_size", 30, 300)
	if pageSize <= 0 {
		pageSize = 30
	}
	pageNum := saasutil.IntQuery(r, "page_number", 1, 10000)
	if pageNum <= 0 {
		pageNum = 1
	}

	offset := (pageNum - 1) * pageSize
	if tok := strings.TrimSpace(r.URL.Query().Get("next_page_token")); tok != "" {
		if decoded, ok := decodePageToken(tok); ok {
			offset = decoded
			pageNum = (offset / pageSize) + 1
		}
	}

	total := len(items)
	pageCount := 0
	if total > 0 {
		pageCount = (total + pageSize - 1) / pageSize
	}
	page, hasMore := saasutil.PaginateSlice(items, offset, pageSize)

	nextTok := ""
	if hasMore {
		nextTok = encodePageToken(offset + len(page))
	}

	resp := map[string]any{
		"page_count":      pageCount,
		"page_number":     pageNum,
		"page_size":       pageSize,
		"total_records":   total,
		"next_page_token": nextTok,
		key:               page,
	}
	for k, v := range extra {
		resp[k] = v
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func encodePageToken(offset int) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(offset)))
}

func decodePageToken(tok string) (int, bool) {
	b, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil {
		return 0, false
	}
	n, err := strconv.Atoi(string(b))
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func splitPath(p string) []string {
	raw := strings.Split(strings.Trim(p, "/"), "/")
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

func formatID(id int64) string {
	return strconv.FormatInt(id, 10)
}

func registrantKey(meetingID int64, regID string) string {
	return formatID(meetingID) + ":" + regID
}

func randomDigits(digits int, base int64) int64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	v := binary.BigEndian.Uint64(b[:])
	mod := uint64(1)
	for i := 1; i < digits; i++ {
		mod *= 10
	}
	return base + int64(v%mod)
}

func randomZoomUUID() string {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf) + "=="
}

func randomPasscode(n int) string {
	const alphabet = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	out := make([]byte, n)
	for i, b := range buf {
		out[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(out)
}

func randomNumericPasscode(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	out := make([]byte, n)
	for i, b := range buf {
		out[i] = byte('0' + int(b)%10)
	}
	return string(out)
}

func encryptPasscode(pass string) string {
	return base64.RawURLEncoding.EncodeToString([]byte("zm:" + pass))
}

func isNotFound(err error) bool {
	return errors.Is(err, store.ErrNotFound)
}

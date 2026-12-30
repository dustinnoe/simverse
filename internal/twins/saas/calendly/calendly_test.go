package calendly_test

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
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/calendly"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func newTestTwin(t *testing.T) (*calendly.Twin, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://"+filepath.Join(t.TempDir(), "calendly.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return calendly.New("simverse", st), st
}

func doJSON(t *testing.T, tw *calendly.Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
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

func doForm(t *testing.T, tw *calendly.Twin, host, method, path string, form url.Values, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	if host != "" {
		req.Host = host
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, req)
	return rec
}

func bearerHeaders(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

func defaultHeaders() map[string]string {
	return bearerHeaders(calendly.DefaultPAT)
}

func basicHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode JSON (status %d): %v\nbody: %s", rec.Code, err, rec.Body.String())
	}
	return m
}

func assertUnauthenticated(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401, got %d: %s", rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	if m["title"] != "Unauthenticated" || m["message"] != "The access token is invalid" {
		t.Fatalf("expected exact Calendly 401 payload, got: %v", m)
	}
}

func assertCalendlyError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantTitle string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("expected status %d, got %d: %s", wantStatus, rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	if m["title"] != wantTitle {
		t.Fatalf("expected error title %q, got %v", wantTitle, m)
	}
}

func extractTrailingUUID(uri string) string {
	idx := strings.LastIndex(uri, "/")
	if idx < 0 {
		return uri
	}
	return uri[idx+1:]
}

func TestMetadataAndHealth(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "calendly" {
		t.Fatalf("expected name calendly, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	wantHosts := []string{"calendly.simverse", "api.calendly.simverse", "auth.calendly.simverse"}
	if len(hosts) != len(wantHosts) {
		t.Fatalf("expected %d hostnames, got %v", len(wantHosts), hosts)
	}
	for i, w := range wantHosts {
		if hosts[i] != w {
			t.Fatalf("hostname[%d]: want %q, got %q", i, w, hosts[i])
		}
	}

	rec := doJSON(t, tw, http.MethodGet, "/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on root health, got %d", rec.Code)
	}
	body := decodeMap(t, rec)
	if body["service"] != "simverse-calendly" || body["api_version"] != "v2" {
		t.Fatalf("unexpected health response: %v", body)
	}
}

func TestAuthenticationEnforcement(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. Missing Authorization header -> 401 exact Calendly envelope
	rec := doJSON(t, tw, http.MethodGet, "/users/me", nil, nil)
	assertUnauthenticated(t, rec)

	// 2. Wrong scheme (Basic instead of Bearer) -> 401
	rec = doJSON(t, tw, http.MethodGet, "/users/me", nil, map[string]string{
		"Authorization": basicHeader(calendly.DefaultOAuthClientID, calendly.DefaultOAuthClientSecret),
	})
	assertUnauthenticated(t, rec)

	// 3. Wrong scheme (Token instead of Bearer) -> 401
	rec = doJSON(t, tw, http.MethodGet, "/users/me", nil, map[string]string{
		"Authorization": "Token " + calendly.DefaultPAT,
	})
	assertUnauthenticated(t, rec)

	// 4. Invalid / unknown Bearer token -> 401
	rec = doJSON(t, tw, http.MethodGet, "/users/me", nil, bearerHeaders("eyJraWQi.invalid_token"))
	assertUnauthenticated(t, rec)

	// 5. Valid built-in default PAT -> 200
	rec = doJSON(t, tw, http.MethodGet, "/users/me", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default PAT, got %d: %s", rec.Code, rec.Body.String())
	}
	me := decodeMap(t, rec)["resource"].(map[string]any)
	if me["uri"] != "https://api.calendly.simverse/users/"+calendly.DefaultUserUUID {
		t.Fatalf("unexpected /users/me URI: %v", me)
	}
	if me["email"] != calendly.DefaultUserEmail {
		t.Fatalf("unexpected /users/me email: %v", me)
	}

	// 6. Seeded custom PAT and revoked PAT
	if err := tw.Seed(context.Background(), map[string]any{
		"tokens": []map[string]any{
			{"id": "pat-custom", "token": "eyJraWQi.custom_seeded_pat", "owner": "usr-sec-01", "email": "sec@acme.simverse"},
			{"id": "pat-revoked", "token": "eyJraWQi.revoked_pat", "owner": "usr-sec-02", "revoked": true},
		},
		"users": []map[string]any{
			{"uuid": "usr-sec-01", "name": "Alice Security", "slug": "alice-sec", "email": "sec@acme.simverse"},
		},
	}); err != nil {
		t.Fatalf("seed tokens: %v", err)
	}

	rec = doJSON(t, tw, http.MethodGet, "/users/me", nil, bearerHeaders("eyJraWQi.custom_seeded_pat"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded custom PAT, got %d: %s", rec.Code, rec.Body.String())
	}
	customMe := decodeMap(t, rec)["resource"].(map[string]any)
	if customMe["name"] != "Alice Security" || customMe["email"] != "sec@acme.simverse" {
		t.Fatalf("unexpected seeded /users/me resource: %v", customMe)
	}

	// Revoked PAT -> 401
	rec = doJSON(t, tw, http.MethodGet, "/users/me", nil, bearerHeaders("eyJraWQi.revoked_pat"))
	assertUnauthenticated(t, rec)

	// GET /users/{uuid}
	rec = doJSON(t, tw, http.MethodGet, "/users/usr-sec-01", nil, defaultHeaders())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /users/usr-sec-01 failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/users/nonexistent-uuid", nil, defaultHeaders())
	assertCalendlyError(t, rec, http.StatusNotFound, "Resource Not Found")
}

func TestOAuth2TokenAndRevocation(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. Invalid client credentials -> 401
	rec := doForm(t, tw, "auth.calendly.simverse", http.MethodPost, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {calendly.DefaultOAuthClientID},
		"client_secret": {"wrong-secret"},
		"code":          {"code_123"},
	}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong client_secret, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. authorization_code grant without code -> 400
	rec = doForm(t, tw, "auth.calendly.simverse", http.MethodPost, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {calendly.DefaultOAuthClientID},
		"client_secret": {calendly.DefaultOAuthClientSecret},
	}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when code is missing, got %d", rec.Code)
	}

	// 3. Valid authorization_code grant on auth.calendly.simverse
	rec = doForm(t, tw, "auth.calendly.simverse", http.MethodPost, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {calendly.DefaultOAuthClientID},
		"client_secret": {calendly.DefaultOAuthClientSecret},
		"code":          {"cal_authz_code_42"},
		"redirect_uri":  {"https://app.simverse/callback"},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on authorization_code grant, got %d: %s", rec.Code, rec.Body.String())
	}
	tokResp := decodeMap(t, rec)
	accessToken, _ := tokResp["access_token"].(string)
	refreshToken, _ := tokResp["refresh_token"].(string)
	if accessToken == "" || refreshToken == "" || tokResp["token_type"] != "Bearer" {
		t.Fatalf("unexpected token response: %v", tokResp)
	}
	if tokResp["owner"] != "https://api.calendly.simverse/users/"+calendly.DefaultUserUUID {
		t.Fatalf("expected owner URI in token response, got %v", tokResp)
	}
	if tokResp["organization"] != "https://api.calendly.simverse/organizations/"+calendly.DefaultOrganizationUUID {
		t.Fatalf("expected organization URI in token response, got %v", tokResp)
	}

	// Minted OAuth access_token works on protected API routes
	rec = doJSON(t, tw, http.MethodGet, "/event_types", nil, bearerHeaders(accessToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected minted oauth token to authorize /event_types, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. refresh_token grant on calendly.simverse
	rec = doForm(t, tw, "calendly.simverse", http.MethodPost, "/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {calendly.DefaultOAuthClientID},
		"client_secret": {calendly.DefaultOAuthClientSecret},
		"refresh_token": {refreshToken},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on refresh_token grant, got %d: %s", rec.Code, rec.Body.String())
	}
	refreshedAccess, _ := decodeMap(t, rec)["access_token"].(string)
	if refreshedAccess == "" || refreshedAccess == accessToken {
		t.Fatalf("expected distinct refreshed access token")
	}

	// 5. client_credentials grant using HTTP Basic auth
	rec = doJSON(t, tw, http.MethodPost, "/oauth/token", map[string]any{
		"grant_type": "client_credentials",
	}, map[string]string{
		"Authorization": basicHeader(calendly.DefaultOAuthClientID, calendly.DefaultOAuthClientSecret),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on client_credentials grant, got %d: %s", rec.Code, rec.Body.String())
	}
	ccAccess, _ := decodeMap(t, rec)["access_token"].(string)
	rec = doJSON(t, tw, http.MethodGet, "/users/me", nil, bearerHeaders(ccAccess))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected client_credentials token to work, got %d", rec.Code)
	}

	// 6. Revoke access token with wrong client secret -> 401
	rec = doForm(t, tw, "auth.calendly.simverse", http.MethodPost, "/oauth/revoke", url.Values{
		"client_id":     {calendly.DefaultOAuthClientID},
		"client_secret": {"bad-secret"},
		"token":         {accessToken},
	}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on revoke with invalid client secret, got %d", rec.Code)
	}

	// 7. Revoke access token -> subsequent API request returns 401
	rec = doForm(t, tw, "auth.calendly.simverse", http.MethodPost, "/oauth/revoke", url.Values{
		"client_id":     {calendly.DefaultOAuthClientID},
		"client_secret": {calendly.DefaultOAuthClientSecret},
		"token":         {accessToken},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on oauth/revoke, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/users/me", nil, bearerHeaders(accessToken))
	assertUnauthenticated(t, rec)
}

func TestEventTypesAndAvailableTimes(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultHeaders()

	// Seed additional user and active/inactive event types
	activeFalse := false
	if err := tw.Seed(context.Background(), map[string]any{
		"users": []map[string]any{
			{"uuid": "usr-bob", "name": "Bob Ops", "slug": "bob-ops", "email": "bob@acme.simverse", "organization": "org-acme"},
		},
		"event_types": []map[string]any{
			{
				"uuid":         "et-triage-60",
				"name":         "Incident Triage",
				"slug":         "incident-triage",
				"duration":     60,
				"active":       true,
				"user":         "usr-bob",
				"organization": "org-acme",
			},
			{
				"uuid":         "et-archived",
				"name":         "Legacy Sync",
				"slug":         "legacy-sync",
				"duration":     15,
				"active":       activeFalse,
				"user":         "usr-bob",
				"organization": "org-acme",
			},
		},
	}); err != nil {
		t.Fatalf("seed event types: %v", err)
	}

	// List all event types (default + 2 seeded = 3)
	rec := doJSON(t, tw, http.MethodGet, "/event_types", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /event_types failed: %d %s", rec.Code, rec.Body.String())
	}
	allETs := decodeMap(t, rec)["collection"].([]any)
	if len(allETs) != 3 {
		t.Fatalf("expected 3 event types, got %d", len(allETs))
	}

	// Filter by user (full URI), organization, and active=true
	userURI := url.QueryEscape("https://api.calendly.simverse/users/usr-bob")
	orgURI := url.QueryEscape("https://api.calendly.simverse/organizations/org-acme")
	rec = doJSON(t, tw, http.MethodGet, "/event_types?user="+userURI+"&organization="+orgURI+"&active=true", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("filtered GET /event_types failed: %d %s", rec.Code, rec.Body.String())
	}
	filtered := decodeMap(t, rec)["collection"].([]any)
	if len(filtered) != 1 || filtered[0].(map[string]any)["name"] != "Incident Triage" {
		t.Fatalf("unexpected filtered event types: %v", filtered)
	}

	// Filter by active=false
	rec = doJSON(t, tw, http.MethodGet, "/event_types?active=false", nil, h)
	inactive := decodeMap(t, rec)["collection"].([]any)
	if len(inactive) != 1 || inactive[0].(map[string]any)["name"] != "Legacy Sync" {
		t.Fatalf("expected 1 inactive event type, got %v", inactive)
	}

	// Get single event type + 404
	rec = doJSON(t, tw, http.MethodGet, "/event_types/et-triage-60", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /event_types/et-triage-60 failed: %d", rec.Code)
	}
	etObj := decodeMap(t, rec)["resource"].(map[string]any)
	if etObj["duration"] != float64(60) {
		t.Fatalf("expected duration 60, got %v", etObj["duration"])
	}
	rec = doJSON(t, tw, http.MethodGet, "/event_types/unknown-et", nil, h)
	assertCalendlyError(t, rec, http.StatusNotFound, "Resource Not Found")

	// Available times validation errors -> 400
	rec = doJSON(t, tw, http.MethodGet, "/event_type_available_times", nil, h)
	assertCalendlyError(t, rec, http.StatusBadRequest, "Invalid Argument")

	// Range > 7 days -> 400
	etURI := url.QueryEscape("https://api.calendly.simverse/event_types/" + calendly.DefaultEventTypeUUID)
	rec = doJSON(t, tw, http.MethodGet, "/event_type_available_times?event_type="+etURI+"&start_time=2026-12-30T10:00:00Z&end_time=2027-01-10T10:00:00Z", nil, h)
	assertCalendlyError(t, rec, http.StatusBadRequest, "Invalid Argument")

	// 2-hour window for 30-min default event type -> 4 available slots
	availPath := "/event_type_available_times?event_type=" + etURI + "&start_time=2026-12-30T10:00:00Z&end_time=2026-12-30T12:00:00Z"
	rec = doJSON(t, tw, http.MethodGet, availPath, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /event_type_available_times failed: %d %s", rec.Code, rec.Body.String())
	}
	slots := decodeMap(t, rec)["collection"].([]any)
	if len(slots) != 4 {
		t.Fatalf("expected 4 slots in 2-hour window for 30m meeting, got %d: %v", len(slots), slots)
	}

	// Book 10:30-11:00 slot -> available slots drops to 3
	rec = doJSON(t, tw, http.MethodPost, "/scheduled_events", map[string]any{
		"event_type":    "https://api.calendly.simverse/event_types/" + calendly.DefaultEventTypeUUID,
		"start_time":    "2026-12-30T10:30:00Z",
		"invitee_name":  "Dana Guest",
		"invitee_email": "dana@client.example",
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /scheduled_events failed: %d %s", rec.Code, rec.Body.String())
	}
	createdEv := decodeMap(t, rec)["resource"].(map[string]any)
	evUUID := extractTrailingUUID(createdEv["uri"].(string))

	rec = doJSON(t, tw, http.MethodGet, availPath, nil, h)
	slotsAfterBook := decodeMap(t, rec)["collection"].([]any)
	if len(slotsAfterBook) != 3 {
		t.Fatalf("expected 3 slots after booking 10:30, got %d: %v", len(slotsAfterBook), slotsAfterBook)
	}

	// Cancel that event -> slot 10:30 opens back up (4 slots)
	rec = doJSON(t, tw, http.MethodPost, "/scheduled_events/"+evUUID+"/cancellation", map[string]any{
		"reason": "Rescheduled",
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST cancellation failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(t, tw, http.MethodGet, availPath, nil, h)
	slotsAfterCancel := decodeMap(t, rec)["collection"].([]any)
	if len(slotsAfterCancel) != 4 {
		t.Fatalf("expected 4 slots restored after cancellation, got %d", len(slotsAfterCancel))
	}
}

func TestScheduledEventsInviteesFilteringAndCancellation(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultHeaders()

	// Validation: missing invitee_email -> 400
	rec := doJSON(t, tw, http.MethodPost, "/scheduled_events", map[string]any{
		"name":       "Missing Invitee",
		"start_time": "2026-12-30T14:00:00Z",
	}, h)
	assertCalendlyError(t, rec, http.StatusBadRequest, "Invalid Argument")

	// Create two scheduled events
	rec = doJSON(t, tw, http.MethodPost, "/scheduled_events", map[string]any{
		"name":       "Security Architecture Review",
		"start_time": "2026-12-30T14:00:00Z",
		"invitee": map[string]any{
			"name":     "Charlie Client",
			"email":    "charlie@partner.io",
			"timezone": "America/New_York",
			"questions_and_answers": []map[string]any{
				{"question": "Topic", "answer": "Zero-trust review", "position": 0},
			},
		},
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST first scheduled event failed: %d %s", rec.Code, rec.Body.String())
	}
	ev1Resp := decodeMap(t, rec)
	ev1 := ev1Resp["resource"].(map[string]any)
	inv1 := ev1Resp["invitee"].(map[string]any)
	ev1UUID := extractTrailingUUID(ev1["uri"].(string))
	inv1UUID := extractTrailingUUID(inv1["uri"].(string))

	rec = doJSON(t, tw, http.MethodPost, "/scheduled_events", map[string]any{
		"name":          "Onboarding Kickoff",
		"start_time":    "2026-12-31T16:00:00Z",
		"invitee_name":  "Eve Customer",
		"invitee_email": "eve@customer.io",
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST second scheduled event failed: %d %s", rec.Code, rec.Body.String())
	}
	ev2UUID := extractTrailingUUID(decodeMap(t, rec)["resource"].(map[string]any)["uri"].(string))

	// GET single scheduled event
	rec = doJSON(t, tw, http.MethodGet, "/scheduled_events/"+ev1UUID, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /scheduled_events/{uuid} failed: %d", rec.Code)
	}
	if decodeMap(t, rec)["resource"].(map[string]any)["name"] != "Security Architecture Review" {
		t.Fatalf("unexpected event name")
	}

	// GET invitees for event 1 and GET single invitee
	rec = doJSON(t, tw, http.MethodGet, "/scheduled_events/"+ev1UUID+"/invitees", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET invitees failed: %d", rec.Code)
	}
	invList := decodeMap(t, rec)["collection"].([]any)
	if len(invList) != 1 || invList[0].(map[string]any)["email"] != "charlie@partner.io" {
		t.Fatalf("unexpected invitees list: %v", invList)
	}

	rec = doJSON(t, tw, http.MethodGet, "/scheduled_events/"+ev1UUID+"/invitees/"+inv1UUID, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET single invitee failed: %d %s", rec.Code, rec.Body.String())
	}
	if decodeMap(t, rec)["resource"].(map[string]any)["timezone"] != "America/New_York" {
		t.Fatalf("unexpected single invitee payload")
	}

	// Mismatched event/invitee -> 404
	rec = doJSON(t, tw, http.MethodGet, "/scheduled_events/"+ev2UUID+"/invitees/"+inv1UUID, nil, h)
	assertCalendlyError(t, rec, http.StatusNotFound, "Resource Not Found")

	// Filter scheduled events by invitee_email, min_start_time, max_start_time
	rec = doJSON(t, tw, http.MethodGet, "/scheduled_events?invitee_email=CHARLIE@partner.io", nil, h)
	byEmail := decodeMap(t, rec)["collection"].([]any)
	if len(byEmail) != 1 || extractTrailingUUID(byEmail[0].(map[string]any)["uri"].(string)) != ev1UUID {
		t.Fatalf("expected only ev1 when filtering by invitee_email, got %v", byEmail)
	}

	rec = doJSON(t, tw, http.MethodGet, "/scheduled_events?min_start_time=2026-12-31T00:00:00Z&max_start_time=2027-01-01T00:00:00Z", nil, h)
	byRange := decodeMap(t, rec)["collection"].([]any)
	if len(byRange) != 1 || extractTrailingUUID(byRange[0].(map[string]any)["uri"].(string)) != ev2UUID {
		t.Fatalf("expected only ev2 in time range, got %v", byRange)
	}

	// Pagination with count=1
	rec = doJSON(t, tw, http.MethodGet, "/scheduled_events?count=1", nil, h)
	page1 := decodeMap(t, rec)
	if len(page1["collection"].([]any)) != 1 {
		t.Fatalf("expected 1 event on page 1")
	}
	pag := page1["pagination"].(map[string]any)
	nextTok, ok := pag["next_page_token"].(string)
	if !ok || nextTok == "" {
		t.Fatalf("expected next_page_token on page 1, got %v", pag)
	}
	rec = doJSON(t, tw, http.MethodGet, "/scheduled_events?count=1&page_token="+nextTok, nil, h)
	page2 := decodeMap(t, rec)
	if len(page2["collection"].([]any)) != 1 || page2["pagination"].(map[string]any)["next_page_token"] != nil {
		t.Fatalf("unexpected page 2 pagination: %v", page2)
	}

	// Cancel event 1 -> sets status=canceled on event & invitee
	rec = doJSON(t, tw, http.MethodPost, "/scheduled_events/"+ev1UUID+"/cancellation", map[string]any{
		"reason": "Conflict with incident call",
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST cancellation failed: %d %s", rec.Code, rec.Body.String())
	}
	cancelRes := decodeMap(t, rec)["resource"].(map[string]any)
	if cancelRes["reason"] != "Conflict with incident call" || cancelRes["canceler_type"] != "host" {
		t.Fatalf("unexpected cancellation resource: %v", cancelRes)
	}

	// Double cancellation -> 403 Permission Denied
	rec = doJSON(t, tw, http.MethodPost, "/scheduled_events/"+ev1UUID+"/cancellation", map[string]any{"reason": "Again"}, h)
	assertCalendlyError(t, rec, http.StatusForbidden, "Permission Denied")

	// Filter by status=canceled and status=active
	rec = doJSON(t, tw, http.MethodGet, "/scheduled_events?status=canceled", nil, h)
	canceledList := decodeMap(t, rec)["collection"].([]any)
	if len(canceledList) != 1 || extractTrailingUUID(canceledList[0].(map[string]any)["uri"].(string)) != ev1UUID {
		t.Fatalf("expected 1 canceled event, got %v", canceledList)
	}
	rec = doJSON(t, tw, http.MethodGet, "/scheduled_events?status=active", nil, h)
	activeList := decodeMap(t, rec)["collection"].([]any)
	if len(activeList) != 1 || extractTrailingUUID(activeList[0].(map[string]any)["uri"].(string)) != ev2UUID {
		t.Fatalf("expected 1 active event, got %v", activeList)
	}

	// Verify invitee 1 is also marked canceled
	rec = doJSON(t, tw, http.MethodGet, "/scheduled_events/"+ev1UUID+"/invitees/"+inv1UUID, nil, h)
	if decodeMap(t, rec)["resource"].(map[string]any)["status"] != "canceled" {
		t.Fatalf("expected invitee status=canceled after event cancellation")
	}
}

func TestWebhookSubscriptionsAndSignedDelivery(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := defaultHeaders()

	type delivery struct {
		SigHeader string
		Body      []byte
	}
	deliveries := make(chan delivery, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		deliveries <- delivery{
			SigHeader: r.Header.Get("Calendly-Webhook-Signature"),
			Body:      b,
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Validation: unsupported event -> 400
	rec := doJSON(t, tw, http.MethodPost, "/webhook_subscriptions", map[string]any{
		"url":    srv.URL,
		"events": []string{"unknown.event"},
		"scope":  "organization",
	}, h)
	assertCalendlyError(t, rec, http.StatusBadRequest, "Invalid Argument")

	// Register valid webhook subscription for invitee.created + invitee.canceled
	const signingKey = "whsec_calendly_test_key_123"
	rec = doJSON(t, tw, http.MethodPost, "/webhook_subscriptions", map[string]any{
		"url":          srv.URL,
		"events":       []string{"invitee.created", "invitee.canceled"},
		"organization": "https://api.calendly.simverse/organizations/" + calendly.DefaultOrganizationUUID,
		"scope":        "organization",
		"signing_key":  signingKey,
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /webhook_subscriptions failed: %d %s", rec.Code, rec.Body.String())
	}
	whRes := decodeMap(t, rec)["resource"].(map[string]any)
	whUUID := extractTrailingUUID(whRes["uri"].(string))
	if whRes["state"] != "active" || whRes["callback_url"] != srv.URL {
		t.Fatalf("unexpected webhook resource: %v", whRes)
	}

	// List & Get webhook subscription
	rec = doJSON(t, tw, http.MethodGet, "/webhook_subscriptions?scope=organization", nil, h)
	if rec.Code != http.StatusOK || len(decodeMap(t, rec)["collection"].([]any)) != 1 {
		t.Fatalf("expected 1 webhook subscription: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/webhook_subscriptions/"+whUUID, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /webhook_subscriptions/{uuid} failed: %d", rec.Code)
	}

	verifySignature := func(t *testing.T, sigHeader string, body []byte, wantEvent string) {
		t.Helper()
		parts := strings.Split(sigHeader, ",")
		if len(parts) != 2 || !strings.HasPrefix(parts[0], "t=") || !strings.HasPrefix(parts[1], "v1=") {
			t.Fatalf("malformed Calendly-Webhook-Signature header: %q", sigHeader)
		}
		tsStr := strings.TrimPrefix(parts[0], "t=")
		gotV1 := strings.TrimPrefix(parts[1], "v1=")
		ts, err := strconv.ParseInt(tsStr, 10, 64)
		if err != nil || ts <= 0 {
			t.Fatalf("invalid timestamp in signature header: %q", sigHeader)
		}
		expectedSig := saasutil.HMACSHA256Hex(signingKey, append([]byte(tsStr+"."), body...))
		if gotV1 != expectedSig {
			t.Fatalf("Calendly-Webhook-Signature mismatch: got %q, want %q", gotV1, expectedSig)
		}
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatalf("unmarshal webhook body: %v", err)
		}
		if payload["event"] != wantEvent {
			t.Fatalf("expected webhook event %q, got %v", wantEvent, payload["event"])
		}
		inner, ok := payload["payload"].(map[string]any)
		if !ok || inner["scheduled_event"] == nil {
			t.Fatalf("expected invitee payload with scheduled_event, got %v", payload)
		}
	}

	// 1. Trigger invitee.created via POST /scheduled_events
	rec = doJSON(t, tw, http.MethodPost, "/scheduled_events", map[string]any{
		"name":          "Webhook Demo Call",
		"start_time":    "2026-12-30T15:00:00Z",
		"invitee_name":  "Grace Hopper",
		"invitee_email": "grace@example.org",
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /scheduled_events failed: %d", rec.Code)
	}
	evUUID := extractTrailingUUID(decodeMap(t, rec)["resource"].(map[string]any)["uri"].(string))

	select {
	case del := <-deliveries:
		verifySignature(t, del.SigHeader, del.Body, "invitee.created")
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for invitee.created webhook")
	}

	// 2. Trigger invitee.canceled via POST /scheduled_events/{uuid}/cancellation
	rec = doJSON(t, tw, http.MethodPost, "/scheduled_events/"+evUUID+"/cancellation", map[string]any{
		"reason": "Host unavailable",
	}, h)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST cancellation failed: %d", rec.Code)
	}

	select {
	case del := <-deliveries:
		verifySignature(t, del.SigHeader, del.Body, "invitee.canceled")
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for invitee.canceled webhook")
	}

	// 3. Delete webhook subscription -> 204 No Content and 404 thereafter
	rec = doJSON(t, tw, http.MethodDelete, "/webhook_subscriptions/"+whUUID, nil, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on DELETE webhook_subscription, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/webhook_subscriptions/"+whUUID, nil, h)
	assertCalendlyError(t, rec, http.StatusNotFound, "Resource Not Found")
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"auth": map[string]any{
			"tokens": []string{"eyJraWQi.scenario_seeded_pat"},
		},
		"users": []map[string]any{
			{"uuid": "usr-ops", "name": "Ops Lead", "slug": "ops-lead", "email": "ops@acme.simverse", "organization": "org-acme"},
		},
		"event_types": []map[string]any{
			{"uuid": "et-postmortem", "name": "Postmortem Review", "slug": "postmortem", "duration": 45, "user": "usr-ops", "organization": "org-acme"},
		},
		"scheduled_events": []map[string]any{
			{
				"uuid":         "ev-pm-01",
				"name":         "SEV-1 Postmortem",
				"status":       "active",
				"start_time":   "2026-12-30T18:00:00Z",
				"event_type":   "et-postmortem",
				"user":         "usr-ops",
				"organization": "org-acme",
				"invitees": []map[string]any{
					{"uuid": "inv-pm-01", "name": "SRE OnCall", "email": "sre@acme.simverse"},
				},
			},
		},
		"webhook_subscriptions": []map[string]any{
			{
				"uuid":         "wh-seed-01",
				"url":          "https://collector.simverse/calendly",
				"events":       []string{"invitee.created", "invitee.canceled"},
				"organization": "org-acme",
				"scope":        "organization",
				"signing_key":  "whsec_seeded",
			},
		},
	})
	if err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	seededH := bearerHeaders("eyJraWQi.scenario_seeded_pat")

	rec := doJSON(t, tw, http.MethodGet, "/scheduled_events/ev-pm-01", nil, seededH)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET seeded scheduled event failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/scheduled_events/ev-pm-01/invitees/inv-pm-01", nil, seededH)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET seeded invitee failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/webhook_subscriptions/wh-seed-01", nil, seededH)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET seeded webhook subscription failed: %d %s", rec.Code, rec.Body.String())
	}

	// Reset wipes seeded records and seeded credentials
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}

	// Seeded PAT is no longer accepted
	rec = doJSON(t, tw, http.MethodGet, "/users/me", nil, seededH)
	assertUnauthenticated(t, rec)

	// Default PAT still works, and seeded entities are gone
	rec = doJSON(t, tw, http.MethodGet, "/scheduled_events/ev-pm-01", nil, defaultHeaders())
	assertCalendlyError(t, rec, http.StatusNotFound, "Resource Not Found")
	rec = doJSON(t, tw, http.MethodGet, "/webhook_subscriptions/wh-seed-01", nil, defaultHeaders())
	assertCalendlyError(t, rec, http.StatusNotFound, "Resource Not Found")
}

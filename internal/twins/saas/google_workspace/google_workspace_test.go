package google_workspace_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"strings"
	"testing"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/google_workspace"
)

func newTestTwin(t *testing.T) (*google_workspace.Twin, *store.Store) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite://:memory:")
	if err != nil {
		t.Fatalf("open memory store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	twin := google_workspace.New("simverse", st)
	if err := twin.Reset(ctx); err != nil {
		t.Fatalf("reset twin: %v", err)
	}
	return twin, st
}

func doReq(t *testing.T, twin *google_workspace.Twin, host, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	ct := ""
	switch v := body.(type) {
	case nil:
	case string:
		reader = strings.NewReader(v)
	case []byte:
		reader = bytes.NewReader(v)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(b)
		ct = "application/json"
	}
	req := httptest.NewRequest(method, "https://"+host+path, reader)
	req.Host = host
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	for k, val := range headers {
		req.Header.Set(k, val)
	}
	rec := httptest.NewRecorder()
	twin.Handler().ServeHTTP(rec, req)
	return rec
}

func authHeaders(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("unmarshal response (status=%d, body=%q): %v", rec.Code, rec.Body.String(), err)
	}
	return m
}

func TestIdentityAndHostnames(t *testing.T) {
	twin, _ := newTestTwin(t)
	if twin.Name() != "google_workspace" {
		t.Fatalf("unexpected Name(): %q", twin.Name())
	}
	want := []string{
		"google.simverse",
		"oauth2.googleapis.simverse",
		"gmail.googleapis.simverse",
		"calendar.googleapis.simverse",
		"sheets.googleapis.simverse",
		"drive.googleapis.simverse",
		"docs.googleapis.simverse",
		"chat.googleapis.simverse",
		"forms.googleapis.simverse",
		"admin.googleapis.simverse",
	}
	got := twin.Hostnames()
	if len(got) != len(want) {
		t.Fatalf("hostnames len = %d, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("hostnames[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestAuthEnforcementAndOAuth2(t *testing.T) {
	twin, _ := newTestTwin(t)

	// 1. Missing auth -> 401 with exact Google API error envelope.
	rec := doReq(t, twin, "gmail.googleapis.simverse", http.MethodGet, "/gmail/v1/users/me/messages", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing auth status = %d, want 401", rec.Code)
	}
	errEnv := decodeMap(t, rec)
	errObj, ok := errEnv["error"].(map[string]any)
	if !ok || errObj["status"] != "UNAUTHENTICATED" || errObj["code"].(float64) != 401 {
		t.Fatalf("unexpected 401 envelope: %v", errEnv)
	}

	// 2. Wrong auth scheme -> 401.
	rec = doReq(t, twin, "gmail.googleapis.simverse", http.MethodGet, "/gmail/v1/users/me/messages", nil, map[string]string{
		"Authorization": "Basic dXNlcjpwYXNz",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong scheme status = %d, want 401", rec.Code)
	}

	// 3. Invalid Bearer token -> 401.
	rec = doReq(t, twin, "drive.googleapis.simverse", http.MethodGet, "/drive/v3/files", nil, authHeaders("ya29.invalid"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid token status = %d, want 401", rec.Code)
	}

	// 4. Valid default Bearer token -> 200 (also tests host port stripping).
	rec = doReq(t, twin, "gmail.googleapis.simverse:443", http.MethodGet, "/gmail/v1/users/me/messages", nil, authHeaders(google_workspace.DefaultBearerToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("default bearer status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// 5. Valid default API key on GET -> 200; invalid API key -> 401; API key on POST write -> 401.
	rec = doReq(t, twin, "drive.googleapis.simverse", http.MethodGet, "/drive/v3/files?key="+google_workspace.DefaultAPIKey, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid api key GET status = %d, body = %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, twin, "drive.googleapis.simverse", http.MethodGet, "/drive/v3/files?key=bad-key", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid api key GET status = %d, want 401", rec.Code)
	}
	rec = doReq(t, twin, "drive.googleapis.simverse", http.MethodPost, "/drive/v3/files?key="+google_workspace.DefaultAPIKey, map[string]any{"name": "nope"}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("api key POST status = %d, want 401", rec.Code)
	}

	// 6. OAuth2 token exchange: client_credentials.
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {google_workspace.DefaultClientID},
		"client_secret": {google_workspace.DefaultClientSecret},
	}.Encode()
	rec = doReq(t, twin, "oauth2.googleapis.simverse", http.MethodPost, "/token", form, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("client_credentials status = %d, body = %s", rec.Code, rec.Body.String())
	}
	tokResp := decodeMap(t, rec)
	accessTok, _ := tokResp["access_token"].(string)
	refreshTok, _ := tokResp["refresh_token"].(string)
	if !strings.HasPrefix(accessTok, "ya29.") || !strings.HasPrefix(refreshTok, "1//") {
		t.Fatalf("unexpected minted tokens: %v", tokResp)
	}

	// 7. Token works on API and /tokeninfo.
	rec = doReq(t, twin, "calendar.googleapis.simverse", http.MethodGet, "/calendar/v3/users/me/calendarList", nil, authHeaders(accessTok))
	if rec.Code != http.StatusOK {
		t.Fatalf("minted token calendar status = %d", rec.Code)
	}
	rec = doReq(t, twin, "oauth2.googleapis.simverse", http.MethodGet, "/tokeninfo?access_token="+url.QueryEscape(accessTok), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("tokeninfo status = %d, body = %s", rec.Code, rec.Body.String())
	}
	ti := decodeMap(t, rec)
	if ti["aud"] != google_workspace.DefaultClientID {
		t.Fatalf("unexpected tokeninfo aud: %v", ti)
	}

	// 8. OAuth2 authorization_code, refresh_token, and jwt-bearer grants.
	authCodeForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {google_workspace.DefaultClientID},
		"client_secret": {google_workspace.DefaultClientSecret},
		"code":          {"4/0AY0e-g7simverse-auth-code"},
	}.Encode()
	rec = doReq(t, twin, "oauth2.googleapis.simverse", http.MethodPost, "/token", authCodeForm, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("authorization_code status = %d, body = %s", rec.Code, rec.Body.String())
	}

	refreshForm := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshTok},
	}.Encode()
	rec = doReq(t, twin, "oauth2.googleapis.simverse", http.MethodPost, "/token", refreshForm, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("refresh_token status = %d, body = %s", rec.Code, rec.Body.String())
	}

	jwtForm := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {"eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJzdmNAc2ltdmVyc2UuaWFtLmdzZXJ2aWNlYWNjb3VudC5jb20ifQ.sig"},
	}.Encode()
	rec = doReq(t, twin, "oauth2.googleapis.simverse", http.MethodPost, "/token", jwtForm, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("jwt-bearer status = %d, body = %s", rec.Code, rec.Body.String())
	}
	jwtTok := decodeMap(t, rec)["access_token"].(string)
	rec = doReq(t, twin, "admin.googleapis.simverse", http.MethodGet, "/admin/directory/v1/users", nil, authHeaders(jwtTok))
	if rec.Code != http.StatusOK {
		t.Fatalf("jwt-bearer token failed on admin API: %d", rec.Code)
	}

	// 9. Revoke minted token -> subsequent API & tokeninfo fail.
	rec = doReq(t, twin, "oauth2.googleapis.simverse", http.MethodPost, "/revoke?token="+url.QueryEscape(accessTok), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d, body = %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, twin, "calendar.googleapis.simverse", http.MethodGet, "/calendar/v3/users/me/calendarList", nil, authHeaders(accessTok))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token should fail with 401, got %d", rec.Code)
	}
	rec = doReq(t, twin, "oauth2.googleapis.simverse", http.MethodGet, "/tokeninfo?access_token="+url.QueryEscape(accessTok), nil, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("revoked tokeninfo should fail with 400, got %d", rec.Code)
	}

	// 10. Unified google.<tld> host path-prefix routing.
	rec = doReq(t, twin, "google.simverse", http.MethodGet, "/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("google.simverse root status = %d", rec.Code)
	}
	rec = doReq(t, twin, "google.simverse", http.MethodGet, "/gmail/v1/users/me/labels", nil, authHeaders(google_workspace.DefaultBearerToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("google.simverse gmail path status = %d", rec.Code)
	}
}

func TestGmailWorkflows(t *testing.T) {
	twin, _ := newTestTwin(t)
	h := authHeaders(google_workspace.DefaultBearerToken)
	host := "gmail.googleapis.simverse"

	// Create custom label.
	rec := doReq(t, twin, host, http.MethodPost, "/gmail/v1/users/me/labels", map[string]any{"name": "SecurityAlerts"}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create label: %d %s", rec.Code, rec.Body.String())
	}
	customLabelID := decodeMap(t, rec)["id"].(string)

	// Cannot delete system label.
	rec = doReq(t, twin, host, http.MethodDelete, "/gmail/v1/users/me/labels/INBOX", nil, h)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("delete system label = %d, want 400", rec.Code)
	}

	// Send RFC 2822 base64url raw message.
	rawRFC := "From: alice@acme.simverse\r\nTo: secops@acme.simverse\r\nSubject: Incident 402 Alert\r\n\r\nSuspicious login detected from 203.0.113.5."
	rawEnc := base64.RawURLEncoding.EncodeToString([]byte(rawRFC))
	rec = doReq(t, twin, host, http.MethodPost, "/gmail/v1/users/me/messages/send", map[string]any{"raw": rawEnc}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("send raw message: %d %s", rec.Code, rec.Body.String())
	}
	sent := decodeMap(t, rec)
	msgID := sent["id"].(string)
	threadID := sent["threadId"].(string)

	// Reply in the same thread via JSON fields + insert unread message.
	rec = doReq(t, twin, host, http.MethodPost, "/gmail/v1/users/me/messages", map[string]any{
		"threadId": threadID,
		"from":     "bob@acme.simverse",
		"to":       "alice@acme.simverse",
		"subject":  "Re: Incident 402 Alert",
		"body":     "Blocking IP now.",
		"labelIds": []string{"INBOX", "UNREAD", customLabelID},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("insert reply message: %d %s", rec.Code, rec.Body.String())
	}
	replyID := decodeMap(t, rec)["id"].(string)

	// Search with q=from:, to:, subject:, is:unread, label:, plain text.
	for _, query := range []string{
		"from:alice@acme.simverse",
		"to:secops",
		`subject:"Incident 402"`,
		"203.0.113.5",
	} {
		rec = doReq(t, twin, host, http.MethodGet, "/gmail/v1/users/me/messages?q="+url.QueryEscape(query), nil, h)
		if rec.Code != http.StatusOK {
			t.Fatalf("query %q status = %d", query, rec.Code)
		}
		msgs := decodeMap(t, rec)["messages"].([]any)
		if len(msgs) == 0 {
			t.Fatalf("expected match for query %q, got 0", query)
		}
	}

	rec = doReq(t, twin, host, http.MethodGet, "/gmail/v1/users/me/messages?q="+url.QueryEscape("is:unread label:SecurityAlerts"), nil, h)
	if rec.Code != http.StatusOK || len(decodeMap(t, rec)["messages"].([]any)) != 1 {
		t.Fatalf("expected 1 unread SecurityAlerts message: %s", rec.Body.String())
	}

	// Modify labels: mark reply read.
	rec = doReq(t, twin, host, http.MethodPost, "/gmail/v1/users/me/messages/"+replyID+"/modify", map[string]any{
		"addLabelIds":    []string{"STARRED"},
		"removeLabelIds": []string{"UNREAD"},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("modify message: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, twin, host, http.MethodGet, "/gmail/v1/users/me/messages?q=is:unread", nil, h)
	if len(decodeMap(t, rec)["messages"].([]any)) != 0 {
		t.Fatalf("expected 0 unread messages after modify")
	}

	// Inspect thread with both messages.
	rec = doReq(t, twin, host, http.MethodGet, "/gmail/v1/users/me/threads/"+threadID, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("get thread: %d %s", rec.Code, rec.Body.String())
	}
	thr := decodeMap(t, rec)
	if len(thr["messages"].([]any)) != 2 {
		t.Fatalf("expected 2 messages in thread, got %d", len(thr["messages"].([]any)))
	}

	// Drafts create -> list -> send.
	rec = doReq(t, twin, host, http.MethodPost, "/gmail/v1/users/me/drafts", map[string]any{
		"message": map[string]any{
			"to":      "cto@acme.simverse",
			"subject": "Weekly Report",
			"body":    "All systems green.",
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create draft: %d %s", rec.Code, rec.Body.String())
	}
	draftID := decodeMap(t, rec)["id"].(string)

	rec = doReq(t, twin, host, http.MethodPost, "/gmail/v1/users/me/drafts/send", map[string]any{"id": draftID}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("send draft: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, twin, host, http.MethodGet, "/gmail/v1/users/me/drafts", nil, h)
	if len(decodeMap(t, rec)["drafts"].([]any)) != 0 {
		t.Fatalf("expected draft to be removed after send")
	}

	// Trash message -> excluded from default list, included when includeSpamTrash=true.
	rec = doReq(t, twin, host, http.MethodPost, "/gmail/v1/users/me/messages/"+msgID+"/trash", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("trash message: %d", rec.Code)
	}
	rec = doReq(t, twin, host, http.MethodDelete, "/gmail/v1/users/me/messages/"+msgID, nil, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete message = %d, want 204", rec.Code)
	}
	rec = doReq(t, twin, host, http.MethodGet, "/gmail/v1/users/me/messages/"+msgID, nil, h)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("get deleted message = %d, want 404", rec.Code)
	}

	// Delete custom label.
	rec = doReq(t, twin, host, http.MethodDelete, "/gmail/v1/users/me/labels/"+customLabelID, nil, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete custom label = %d, want 204", rec.Code)
	}
}

func TestCalendarWorkflows(t *testing.T) {
	twin, _ := newTestTwin(t)
	h := authHeaders(google_workspace.DefaultBearerToken)
	host := "calendar.googleapis.simverse"

	// Primary calendar exists by default.
	rec := doReq(t, twin, host, http.MethodGet, "/calendar/v3/users/me/calendarList", nil, h)
	if rec.Code != http.StatusOK || len(decodeMap(t, rec)["items"].([]any)) != 1 {
		t.Fatalf("calendarList: %d %s", rec.Code, rec.Body.String())
	}

	// Create secondary calendar.
	rec = doReq(t, twin, host, http.MethodPost, "/calendar/v3/calendars", map[string]any{
		"summary":  "On-Call Rotation",
		"timeZone": "America/Chicago",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create calendar: %d %s", rec.Code, rec.Body.String())
	}
	calID := decodeMap(t, rec)["id"].(string)

	// Create event with attendees.
	rec = doReq(t, twin, host, http.MethodPost, "/calendar/v3/calendars/"+url.PathEscape(calID)+"/events", map[string]any{
		"summary":     "Incident Postmortem",
		"description": "Review database failover timeline",
		"start":       map[string]string{"dateTime": "2026-05-10T15:00:00Z"},
		"end":         map[string]string{"dateTime": "2026-05-10T16:00:00Z"},
		"attendees": []map[string]any{
			{"email": "alice@acme.simverse"},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create event: %d %s", rec.Code, rec.Body.String())
	}
	ev := decodeMap(t, rec)
	evID := ev["id"].(string)
	atts := ev["attendees"].([]any)
	if atts[0].(map[string]any)["responseStatus"] != "needsAction" {
		t.Fatalf("expected default responseStatus=needsAction, got %v", atts[0])
	}

	// PATCH event to accept invite.
	rec = doReq(t, twin, host, http.MethodPatch, "/calendar/v3/calendars/"+url.PathEscape(calID)+"/events/"+evID, map[string]any{
		"attendees": []map[string]any{
			{"email": "alice@acme.simverse", "responseStatus": "accepted"},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch event: %d %s", rec.Code, rec.Body.String())
	}
	patchedAtts := decodeMap(t, rec)["attendees"].([]any)
	if patchedAtts[0].(map[string]any)["responseStatus"] != "accepted" {
		t.Fatalf("expected responseStatus=accepted, got %v", patchedAtts[0])
	}

	// List events with timeMin, timeMax, and q.
	qPath := fmt.Sprintf("/calendar/v3/calendars/%s/events?timeMin=2026-05-10T14:00:00Z&timeMax=2026-05-10T17:00:00Z&q=postmortem", url.PathEscape(calID))
	rec = doReq(t, twin, host, http.MethodGet, qPath, nil, h)
	if rec.Code != http.StatusOK || len(decodeMap(t, rec)["items"].([]any)) != 1 {
		t.Fatalf("filtered events: %d %s", rec.Code, rec.Body.String())
	}

	// FreeBusy query.
	rec = doReq(t, twin, host, http.MethodPost, "/calendar/v3/freeBusy", map[string]any{
		"timeMin": "2026-05-10T12:00:00Z",
		"timeMax": "2026-05-10T18:00:00Z",
		"items":   []map[string]string{{"id": calID}, {"id": "primary"}},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("freeBusy: %d %s", rec.Code, rec.Body.String())
	}
	fb := decodeMap(t, rec)["calendars"].(map[string]any)
	busy := fb[calID].(map[string]any)["busy"].([]any)
	if len(busy) != 1 {
		t.Fatalf("expected 1 busy slot, got %v", busy)
	}

	// Delete event.
	rec = doReq(t, twin, host, http.MethodDelete, "/calendar/v3/calendars/"+url.PathEscape(calID)+"/events/"+evID, nil, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete event = %d, want 204", rec.Code)
	}
}

func TestDriveSheetsDocsSync(t *testing.T) {
	twin, _ := newTestTwin(t)
	h := authHeaders(google_workspace.DefaultBearerToken)

	// 1. Create Spreadsheet -> verify it appears in Drive!
	rec := doReq(t, twin, "sheets.googleapis.simverse", http.MethodPost, "/v4/spreadsheets", map[string]any{
		"properties": map[string]string{"title": "Q1 Budget"},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create spreadsheet: %d %s", rec.Code, rec.Body.String())
	}
	ssID := decodeMap(t, rec)["spreadsheetId"].(string)

	// Verify synced in Drive with mimeType filter.
	driveQ := url.QueryEscape("name contains 'Budget' and mimeType = 'application/vnd.google-apps.spreadsheet' and trashed = false")
	rec = doReq(t, twin, "drive.googleapis.simverse", http.MethodGet, "/drive/v3/files?q="+driveQ, nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("drive query synced sheet: %d %s", rec.Code, rec.Body.String())
	}
	files := decodeMap(t, rec)["files"].([]any)
	if len(files) != 1 || files[0].(map[string]any)["id"] != ssID {
		t.Fatalf("expected synced spreadsheet in Drive, got %v", files)
	}

	// 2. Sheets values PUT, GET, append, batchGet, clear, batchUpdate (addSheet/deleteSheet).
	rec = doReq(t, twin, "sheets.googleapis.simverse", http.MethodPut, "/v4/spreadsheets/"+ssID+"/values/Sheet1!A1:C2", map[string]any{
		"values": [][]any{
			{"Item", "Qty", "Cost"},
			{"Servers", 4, 12000},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("put values: %d %s", rec.Code, rec.Body.String())
	}
	if decodeMap(t, rec)["updatedCells"].(float64) != 6 {
		t.Fatalf("expected 6 updated cells: %s", rec.Body.String())
	}

	rec = doReq(t, twin, "sheets.googleapis.simverse", http.MethodPost, "/v4/spreadsheets/"+ssID+"/values/Sheet1!A1:C1:append", map[string]any{
		"values": [][]any{
			{"Licenses", 10, 5000},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("append values: %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, twin, "sheets.googleapis.simverse", http.MethodGet, "/v4/spreadsheets/"+ssID+"/values/Sheet1", nil, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("get sheet values: %d %s", rec.Code, rec.Body.String())
	}
	rows := decodeMap(t, rec)["values"].([]any)
	if len(rows) != 3 {
		t.Fatalf("expected 3 rows after append, got %d: %v", len(rows), rows)
	}

	// batchGet (POST)
	rec = doReq(t, twin, "sheets.googleapis.simverse", http.MethodPost, "/v4/spreadsheets/"+ssID+"/values:batchGet", map[string]any{
		"ranges": []string{"Sheet1!A1:A3", "Sheet1!C2:C3"},
	}, h)
	if rec.Code != http.StatusOK || len(decodeMap(t, rec)["valueRanges"].([]any)) != 2 {
		t.Fatalf("batchGet: %d %s", rec.Code, rec.Body.String())
	}

	// clear range
	rec = doReq(t, twin, "sheets.googleapis.simverse", http.MethodPost, "/v4/spreadsheets/"+ssID+"/values/Sheet1!A3:C3:clear", map[string]any{}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear values: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, twin, "sheets.googleapis.simverse", http.MethodGet, "/v4/spreadsheets/"+ssID+"/values/Sheet1", nil, h)
	if len(decodeMap(t, rec)["values"].([]any)) != 2 {
		t.Fatalf("expected 2 rows after clearing row 3")
	}

	// batchUpdate addSheet + deleteSheet.
	rec = doReq(t, twin, "sheets.googleapis.simverse", http.MethodPost, "/v4/spreadsheets/"+ssID+":batchUpdate", map[string]any{
		"requests": []map[string]any{
			{"addSheet": map[string]any{"properties": map[string]any{"title": "Summary"}}},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("addSheet: %d %s", rec.Code, rec.Body.String())
	}
	replies := decodeMap(t, rec)["replies"].([]any)
	newSheetID := int(replies[0].(map[string]any)["addSheet"].(map[string]any)["properties"].(map[string]any)["sheetId"].(float64))

	rec = doReq(t, twin, "sheets.googleapis.simverse", http.MethodPost, "/v4/spreadsheets/"+ssID+":batchUpdate", map[string]any{
		"requests": []map[string]any{
			{"deleteSheet": map[string]any{"sheetId": newSheetID}},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("deleteSheet: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Google Docs create -> synced in Drive -> batchUpdate insertText + replaceAllText.
	rec = doReq(t, twin, "docs.googleapis.simverse", http.MethodPost, "/v1/documents", map[string]any{
		"title": "Customer Proposal Template",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create doc: %d %s", rec.Code, rec.Body.String())
	}
	docID := decodeMap(t, rec)["documentId"].(string)

	// Verify synced in Drive.
	rec = doReq(t, twin, "drive.googleapis.simverse", http.MethodGet, "/drive/v3/files/"+docID, nil, h)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["mimeType"] != "application/vnd.google-apps.document" {
		t.Fatalf("doc not synced in Drive: %d %s", rec.Code, rec.Body.String())
	}

	// batchUpdate: insertText then replaceAllText.
	rec = doReq(t, twin, "docs.googleapis.simverse", http.MethodPost, "/v1/documents/"+docID+":batchUpdate", map[string]any{
		"requests": []map[string]any{
			{"insertText": map[string]any{"location": map[string]int{"index": 1}, "text": "Hello {{name}}, welcome {{name}}!"}},
			{"replaceAllText": map[string]any{
				"containsText": map[string]any{"text": "{{name}}", "matchCase": true},
				"replaceText":  "Acme Corp",
			}},
		},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("docs batchUpdate: %d %s", rec.Code, rec.Body.String())
	}
	docReplies := decodeMap(t, rec)["replies"].([]any)
	changed := docReplies[1].(map[string]any)["replaceAllText"].(map[string]any)["occurrencesChanged"].(float64)
	if changed != 2 {
		t.Fatalf("expected occurrencesChanged=2, got %v", changed)
	}

	rec = doReq(t, twin, "docs.googleapis.simverse", http.MethodGet, "/v1/documents/"+docID, nil, h)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Hello Acme Corp, welcome Acme Corp!") {
		t.Fatalf("unexpected doc body: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Google Drive folder, multipart upload, ?alt=media, permissions, comments.
	rec = doReq(t, twin, "drive.googleapis.simverse", http.MethodPost, "/drive/v3/files", map[string]any{
		"name":     "Runbooks",
		"mimeType": "application/vnd.google-apps.folder",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create folder: %d", rec.Code)
	}
	folderID := decodeMap(t, rec)["id"].(string)

	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	metaPart, _ := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {"application/json; charset=UTF-8"}})
	_, _ = fmt.Fprintf(metaPart, `{"name":"incident-playbook.txt","mimeType":"text/plain","parents":["%s"]}`, folderID)
	filePart, _ := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {"text/plain"}})
	_, _ = filePart.Write([]byte("Step 1: Isolate host"))
	_ = mw.Close()

	rec = doReq(t, twin, "drive.googleapis.simverse", http.MethodPost, "/upload/drive/v3/files?uploadType=multipart", mpBuf.Bytes(), map[string]string{
		"Authorization": "Bearer " + google_workspace.DefaultBearerToken,
		"Content-Type":  "multipart/related; boundary=" + mw.Boundary(),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("multipart upload: %d %s", rec.Code, rec.Body.String())
	}
	fileID := decodeMap(t, rec)["id"].(string)

	// Query by parent folder.
	parentQ := url.QueryEscape(fmt.Sprintf("'%s' in parents and trashed = false", folderID))
	rec = doReq(t, twin, "drive.googleapis.simverse", http.MethodGet, "/drive/v3/files?q="+parentQ, nil, h)
	if len(decodeMap(t, rec)["files"].([]any)) != 1 {
		t.Fatalf("expected 1 file in folder %s: %s", folderID, rec.Body.String())
	}

	// Download raw content with ?alt=media.
	rec = doReq(t, twin, "drive.googleapis.simverse", http.MethodGet, "/drive/v3/files/"+fileID+"?alt=media", nil, h)
	if rec.Code != http.StatusOK || rec.Body.String() != "Step 1: Isolate host" {
		t.Fatalf("alt=media mismatch: %d %q", rec.Code, rec.Body.String())
	}

	// Permissions & comments.
	rec = doReq(t, twin, "drive.googleapis.simverse", http.MethodPost, "/drive/v3/files/"+fileID+"/permissions", map[string]any{
		"type":         "user",
		"role":         "writer",
		"emailAddress": "bob@acme.simverse",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create permission: %d %s", rec.Code, rec.Body.String())
	}
	permID := decodeMap(t, rec)["id"].(string)

	rec = doReq(t, twin, "drive.googleapis.simverse", http.MethodDelete, "/drive/v3/files/"+fileID+"/permissions/"+permID, nil, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete permission = %d, want 204", rec.Code)
	}

	rec = doReq(t, twin, "drive.googleapis.simverse", http.MethodPost, "/drive/v3/files/"+fileID+"/comments", map[string]any{
		"content": "Updated containment checklist.",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create comment: %d", rec.Code)
	}
	rec = doReq(t, twin, "drive.googleapis.simverse", http.MethodGet, "/drive/v3/files/"+fileID+"/comments", nil, h)
	if len(decodeMap(t, rec)["comments"].([]any)) != 1 {
		t.Fatalf("expected 1 comment: %s", rec.Body.String())
	}
}

func TestChatFormsAndAdminDirectory(t *testing.T) {
	twin, _ := newTestTwin(t)
	h := authHeaders(google_workspace.DefaultBearerToken)

	// 1. Google Chat: create space, post and list messages.
	rec := doReq(t, twin, "chat.googleapis.simverse", http.MethodPost, "/v1/spaces", map[string]any{
		"displayName": "SRE War Room",
		"spaceType":   "SPACE",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create space: %d %s", rec.Code, rec.Body.String())
	}
	spaceName := decodeMap(t, rec)["name"].(string)
	spaceID := strings.TrimPrefix(spaceName, "spaces/")

	rec = doReq(t, twin, "chat.googleapis.simverse", http.MethodPost, "/v1/spaces/"+spaceID+"/messages", map[string]any{
		"text": "Failover completed cleanly.",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create chat message: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, twin, "chat.googleapis.simverse", http.MethodGet, "/v1/spaces/"+spaceID+"/messages", nil, h)
	if len(decodeMap(t, rec)["messages"].([]any)) != 1 {
		t.Fatalf("expected 1 chat message: %s", rec.Body.String())
	}

	// 2. Google Forms: create form, submit & list responses.
	rec = doReq(t, twin, "forms.googleapis.simverse", http.MethodPost, "/v1/forms", map[string]any{
		"info": map[string]string{"title": "Security Access Request"},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create form: %d %s", rec.Code, rec.Body.String())
	}
	formID := decodeMap(t, rec)["formId"].(string)

	rec = doReq(t, twin, "forms.googleapis.simverse", http.MethodPost, "/v1/forms/"+formID+"/responses", map[string]any{
		"respondentEmail": "alice@acme.simverse",
		"answers":         map[string]any{"q1": "Production read-only"},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("submit form response: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, twin, "forms.googleapis.simverse", http.MethodGet, "/v1/forms/"+formID+"/responses", nil, h)
	if len(decodeMap(t, rec)["responses"].([]any)) != 1 {
		t.Fatalf("expected 1 form response: %s", rec.Body.String())
	}

	// 3. Admin Directory: users (create, duplicate 409, suspend, unsuspend, delete) & groups/members.
	rec = doReq(t, twin, "admin.googleapis.simverse", http.MethodPost, "/admin/directory/v1/users", map[string]any{
		"primaryEmail": "contractor@acme.simverse",
		"name":         map[string]string{"givenName": "Casey", "familyName": "Contractor"},
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create user: %d %s", rec.Code, rec.Body.String())
	}
	// Duplicate user -> 409.
	rec = doReq(t, twin, "admin.googleapis.simverse", http.MethodPost, "/admin/directory/v1/users", map[string]any{
		"primaryEmail": "contractor@acme.simverse",
	}, h)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate user = %d, want 409", rec.Code)
	}

	// Suspend user.
	rec = doReq(t, twin, "admin.googleapis.simverse", http.MethodPut, "/admin/directory/v1/users/contractor@acme.simverse", map[string]any{
		"suspended": true,
	}, h)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["suspended"] != true {
		t.Fatalf("suspend user: %d %s", rec.Code, rec.Body.String())
	}
	// Unsuspend user.
	rec = doReq(t, twin, "admin.googleapis.simverse", http.MethodPut, "/admin/directory/v1/users/contractor@acme.simverse", map[string]any{
		"suspended": false,
	}, h)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["suspended"] != false {
		t.Fatalf("unsuspend user: %d %s", rec.Code, rec.Body.String())
	}

	// Groups & members.
	rec = doReq(t, twin, "admin.googleapis.simverse", http.MethodPost, "/admin/directory/v1/groups", map[string]any{
		"email": "secops@acme.simverse",
		"name":  "Security Operations",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("create group: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, twin, "admin.googleapis.simverse", http.MethodPost, "/admin/directory/v1/groups/secops@acme.simverse/members", map[string]any{
		"email": "contractor@acme.simverse",
		"role":  "MEMBER",
	}, h)
	if rec.Code != http.StatusOK {
		t.Fatalf("add member: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, twin, "admin.googleapis.simverse", http.MethodGet, "/admin/directory/v1/groups/secops@acme.simverse/members", nil, h)
	if len(decodeMap(t, rec)["members"].([]any)) != 1 {
		t.Fatalf("expected 1 member: %s", rec.Body.String())
	}
	rec = doReq(t, twin, "admin.googleapis.simverse", http.MethodDelete, "/admin/directory/v1/groups/secops@acme.simverse/members/contractor@acme.simverse", nil, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete member = %d, want 204", rec.Code)
	}
	rec = doReq(t, twin, "admin.googleapis.simverse", http.MethodDelete, "/admin/directory/v1/users/contractor@acme.simverse", nil, h)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete user = %d, want 204", rec.Code)
	}
}

func TestSeedAndReset(t *testing.T) {
	twin, _ := newTestTwin(t)
	ctx := context.Background()

	seedData := map[string]any{
		"tokens": []map[string]any{
			{
				"token": "ya29.custom-seeded-token",
				"owner": "bot@acme.simverse",
				"email": "bot@acme.simverse",
			},
		},
		"gmail_messages": []map[string]any{
			{
				"id":      "msg-seed-1",
				"from":    "alerts@acme.simverse",
				"to":      "bot@acme.simverse",
				"subject": "Seeded Alert",
				"body":    "Check cluster health.",
			},
		},
		"events": []map[string]any{
			{
				"id":      "evt-seed-1",
				"summary": "Daily Standup",
				"start":   map[string]string{"dateTime": "2026-06-01T09:00:00Z"},
				"end":     map[string]string{"dateTime": "2026-06-01T09:30:00Z"},
			},
		},
		"spreadsheets": []map[string]any{
			{
				"id":    "ss-seed-1",
				"title": "Asset Inventory",
				"values": map[string][][]any{
					"Sheet1": {{"Host", "IP"}, {"fw01", "10.0.0.1"}},
				},
			},
		},
		"documents": []map[string]any{
			{
				"id":      "doc-seed-1",
				"title":   "Runbook",
				"content": "Restart service {{svc}}",
			},
		},
		"users": []map[string]any{
			{
				"primaryEmail": "alice@acme.simverse",
				"name":         map[string]string{"givenName": "Alice", "familyName": "Admin"},
				"isAdmin":      true,
			},
		},
		"groups": []map[string]any{
			{
				"email":   "eng@acme.simverse",
				"name":    "Engineering",
				"members": []map[string]string{{"email": "alice@acme.simverse", "role": "OWNER"}},
			},
		},
	}

	if err := twin.Seed(ctx, seedData); err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	customAuth := authHeaders("ya29.custom-seeded-token")

	// Seeded custom token works and sees seeded records.
	rec := doReq(t, twin, "gmail.googleapis.simverse", http.MethodGet, "/gmail/v1/users/me/messages/msg-seed-1", nil, customAuth)
	if rec.Code != http.StatusOK {
		t.Fatalf("seeded gmail message: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, twin, "sheets.googleapis.simverse", http.MethodGet, "/v4/spreadsheets/ss-seed-1/values/Sheet1!A1:B2", nil, customAuth)
	if rec.Code != http.StatusOK || len(decodeMap(t, rec)["values"].([]any)) != 2 {
		t.Fatalf("seeded spreadsheet values: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, twin, "drive.googleapis.simverse", http.MethodGet, "/drive/v3/files/doc-seed-1", nil, customAuth)
	if rec.Code != http.StatusOK {
		t.Fatalf("seeded doc in drive: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, twin, "admin.googleapis.simverse", http.MethodGet, "/admin/directory/v1/groups/eng@acme.simverse/members", nil, customAuth)
	if rec.Code != http.StatusOK || len(decodeMap(t, rec)["members"].([]any)) != 1 {
		t.Fatalf("seeded group members: %d %s", rec.Code, rec.Body.String())
	}

	// Reset clears seeded tokens and records, while built-in defaults stay active.
	if err := twin.Reset(ctx); err != nil {
		t.Fatalf("reset failed: %v", err)
	}
	rec = doReq(t, twin, "gmail.googleapis.simverse", http.MethodGet, "/gmail/v1/users/me/messages", nil, customAuth)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("seeded token should fail after Reset(), got %d", rec.Code)
	}
	rec = doReq(t, twin, "gmail.googleapis.simverse", http.MethodGet, "/gmail/v1/users/me/messages/msg-seed-1", nil, authHeaders(google_workspace.DefaultBearerToken))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("seeded message should be gone after Reset(), got %d", rec.Code)
	}
}

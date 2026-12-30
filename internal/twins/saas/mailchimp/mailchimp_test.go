package mailchimp_test

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/mailchimp"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func newTestTwin(t *testing.T) (*mailchimp.Twin, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://"+filepath.Join(t.TempDir(), "mailchimp.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return mailchimp.New("simverse", st), st
}

func basicAuthHeader(user, pass string) map[string]string {
	raw := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return map[string]string{"Authorization": "Basic " + raw}
}

func defaultBasicAuth() map[string]string {
	return basicAuthHeader("anystring", mailchimp.DefaultAPIKey)
}

func bearerAuthHeader(tok string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + tok}
}

func oauthAuthHeader(tok string) map[string]string {
	return map[string]string{"Authorization": "OAuth " + tok}
}

func doJSON(t *testing.T, tw *mailchimp.Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	tw.Handler().ServeHTTP(rr, req)
	return rr
}

func decodeMap(t *testing.T, rr *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode JSON (status=%d, body=%q): %v", rr.Code, rr.Body.String(), err)
	}
	return m
}

func assertProblemError(t *testing.T, rr *httptest.ResponseRecorder, wantStatus int, wantTitle string) map[string]any {
	t.Helper()
	if rr.Code != wantStatus {
		t.Fatalf("expected status %d, got %d (body=%s)", wantStatus, rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); !strings.Contains(ct, "application/problem+json") {
		t.Fatalf("expected RFC 7807 Content-Type application/problem+json, got %q", ct)
	}
	m := decodeMap(t, rr)
	if m["type"] != "https://mailchimp.com/developer/marketing/docs/errors/" {
		t.Fatalf("unexpected problem type: %v", m["type"])
	}
	if m["title"] != wantTitle {
		t.Fatalf("expected title %q, got %v", wantTitle, m["title"])
	}
	if int(m["status"].(float64)) != wantStatus {
		t.Fatalf("expected problem status %d, got %v", wantStatus, m["status"])
	}
	if detail, _ := m["detail"].(string); detail == "" {
		t.Fatalf("expected non-empty problem detail")
	}
	if inst, _ := m["instance"].(string); inst == "" {
		t.Fatalf("expected non-empty problem instance")
	}
	return m
}

func TestTwinIdentityAndHealth(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "mailchimp" {
		t.Fatalf("expected name 'mailchimp', got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	wantHosts := []string{"mailchimp.simverse", "us1.api.mailchimp.simverse"}
	if len(hosts) != len(wantHosts) || hosts[0] != wantHosts[0] || hosts[1] != wantHosts[1] {
		t.Fatalf("expected hostnames %v, got %v", wantHosts, hosts)
	}

	// Unauthenticated root health probe.
	rr := doJSON(t, tw, http.MethodGet, "/", nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on /, got %d", rr.Code)
	}
	m := decodeMap(t, rr)
	if m["service"] != "simverse-mailchimp" || m["status"] != "ok" {
		t.Fatalf("unexpected root health payload: %v", m)
	}
}

func TestAuthenticationAndOAuth2(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. Missing Authorization header -> 401 RFC 7807 Problem JSON.
	rr := doJSON(t, tw, http.MethodGet, "/3.0/ping", nil, nil)
	assertProblemError(t, rr, http.StatusUnauthorized, "API Key Invalid")

	// 2. Wrong schemes -> 401.
	for _, hdr := range []map[string]string{
		{"Authorization": "Token " + mailchimp.DefaultAPIKey},
		{"X-API-Key": mailchimp.DefaultAPIKey},
		bearerAuthHeader(mailchimp.DefaultAPIKey),                // API key sent via Bearer
		basicAuthHeader("anystring", mailchimp.DefaultOAuthToken), // OAuth token sent via Basic
		basicAuthHeader("anystring", ""),                          // empty password
	} {
		rr = doJSON(t, tw, http.MethodGet, "/3.0/ping", nil, hdr)
		assertProblemError(t, rr, http.StatusUnauthorized, "API Key Invalid")
	}

	// 3. Invalid / unknown credentials -> 401.
	rr = doJSON(t, tw, http.MethodGet, "/3.0/ping", nil, basicAuthHeader("user", "invalid-key-us1"))
	assertProblemError(t, rr, http.StatusUnauthorized, "API Key Invalid")
	rr = doJSON(t, tw, http.MethodGet, "/3.0/ping", nil, bearerAuthHeader("bad_oauth_token"))
	assertProblemError(t, rr, http.StatusUnauthorized, "API Key Invalid")

	// 4. Valid default Basic Auth with any username (including arbitrary or empty username).
	for _, user := range []string{"anystring", "alice", ""} {
		rr = doJSON(t, tw, http.MethodGet, "/3.0/ping", nil, basicAuthHeader(user, mailchimp.DefaultAPIKey))
		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200 for Basic user=%q, got %d: %s", user, rr.Code, rr.Body.String())
		}
		m := decodeMap(t, rr)
		if m["health_status"] != "Everything's Chimpy!" {
			t.Fatalf("unexpected ping response: %v", m)
		}
	}

	// 5. Valid default Bearer and OAuth headers.
	for _, hdr := range []map[string]string{
		bearerAuthHeader(mailchimp.DefaultOAuthToken),
		oauthAuthHeader(mailchimp.DefaultOAuthToken),
	} {
		rr = doJSON(t, tw, http.MethodGet, "/3.0/ping", nil, hdr)
		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200 for %v, got %d", hdr, rr.Code)
		}
	}

	// 6. API Root /3.0/ returns account metadata.
	rr = doJSON(t, tw, http.MethodGet, "/3.0/", nil, defaultBasicAuth())
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on /3.0/, got %d", rr.Code)
	}
	root := decodeMap(t, rr)
	if root["account_name"] != "Simverse Mailchimp" {
		t.Fatalf("unexpected /3.0/ response: %v", root)
	}

	// 7. OAuth 2.0 token exchange + metadata + refresh.
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {mailchimp.DefaultOAuthClientID},
		"client_secret": {mailchimp.DefaultOAuthClientSecret},
		"code":          {"simverse-auth-code-123"},
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	tw.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on /oauth2/token, got %d: %s", rr.Code, rr.Body.String())
	}
	tokResp := decodeMap(t, rr)
	accessTok, _ := tokResp["access_token"].(string)
	refreshTok, _ := tokResp["refresh_token"].(string)
	if !strings.HasPrefix(accessTok, "mc_at_") || !strings.HasPrefix(refreshTok, "mc_rt_") {
		t.Fatalf("unexpected OAuth2 token response: %v", tokResp)
	}

	// Minted token works on /3.0/ping and /oauth2/metadata.
	rr = doJSON(t, tw, http.MethodGet, "/3.0/ping", nil, bearerAuthHeader(accessTok))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 with minted OAuth token, got %d", rr.Code)
	}
	rr = doJSON(t, tw, http.MethodGet, "/oauth2/metadata", nil, oauthAuthHeader(accessTok))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on /oauth2/metadata, got %d: %s", rr.Code, rr.Body.String())
	}
	meta := decodeMap(t, rr)
	if meta["dc"] != "us1" || meta["api_endpoint"] != "https://us1.api.mailchimp.simverse" {
		t.Fatalf("unexpected metadata: %v", meta)
	}

	// Refresh token grant mints a fresh access token.
	refForm := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshTok},
	}
	req = httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(refForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	tw.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on refresh_token grant, got %d: %s", rr.Code, rr.Body.String())
	}
	refResp := decodeMap(t, rr)
	refreshedTok, _ := refResp["access_token"].(string)
	if refreshedTok == "" || refreshedTok == accessTok {
		t.Fatalf("expected new refreshed access token, got %v", refResp)
	}
	if rr := doJSON(t, tw, http.MethodGet, "/3.0/ping", nil, bearerAuthHeader(refreshedTok)); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 with refreshed OAuth token, got %d", rr.Code)
	}

	// Invalid OAuth client fails with 401.
	badForm := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {"wrong-client"},
		"client_secret": {"wrong-secret"},
	}
	req = httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(badForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	tw.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad OAuth client, got %d", rr.Code)
	}

	// 8. Revoking a token or API key rejects subsequent calls.
	if _, err := tw.AuthStore().RevokeByToken(context.Background(), accessTok); err != nil {
		t.Fatalf("revoke access token: %v", err)
	}
	rr = doJSON(t, tw, http.MethodGet, "/3.0/ping", nil, bearerAuthHeader(accessTok))
	assertProblemError(t, rr, http.StatusUnauthorized, "API Key Invalid")

	if _, err := tw.AuthStore().RevokeByToken(context.Background(), mailchimp.DefaultAPIKey); err != nil {
		t.Fatalf("revoke default API key: %v", err)
	}
	rr = doJSON(t, tw, http.MethodGet, "/3.0/ping", nil, defaultBasicAuth())
	assertProblemError(t, rr, http.StatusUnauthorized, "API Key Invalid")
}

func TestListsMembersTagsAndMD5Hash(t *testing.T) {
	tw, _ := newTestTwin(t)
	auth := defaultBasicAuth()

	// Validation failure: missing name.
	rr := doJSON(t, tw, http.MethodPost, "/3.0/lists", map[string]any{}, auth)
	assertProblemError(t, rr, http.StatusBadRequest, "Invalid Resource")

	// Create audience/list.
	rr = doJSON(t, tw, http.MethodPost, "/3.0/lists", map[string]any{
		"name":                "Acme Product Updates",
		"permission_reminder": "You signed up at acme.simverse.",
		"email_type_option":   true,
		"contact": map[string]any{
			"company":  "Acme Corp",
			"address1": "123 Market St",
			"city":     "San Francisco",
			"state":    "CA",
			"zip":      "94105",
			"country":  "US",
		},
		"campaign_defaults": map[string]any{
			"from_name":  "Acme Team",
			"from_email": "updates@acme.simverse",
			"subject":    "Monthly Digest",
			"language":   "en",
		},
	}, auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("create list failed: %d %s", rr.Code, rr.Body.String())
	}
	listResp := decodeMap(t, rr)
	listID := listResp["id"].(string)
	if listID == "" || listResp["name"] != "Acme Product Updates" {
		t.Fatalf("unexpected list response: %v", listResp)
	}

	// PATCH list.
	rr = doJSON(t, tw, http.MethodPatch, "/3.0/lists/"+listID, map[string]any{
		"name": "Acme Engineering Digest",
	}, auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("patch list failed: %d %s", rr.Code, rr.Body.String())
	}
	if decodeMap(t, rr)["name"] != "Acme Engineering Digest" {
		t.Fatalf("expected updated list name")
	}

	// Add member with mixed-case email -> verify exact lowercase MD5 hash.
	rawEmail := "Alice.Chen@Acme.Simverse"
	expectedSum := md5.Sum([]byte(strings.ToLower(rawEmail)))
	expectedHash := hex.EncodeToString(expectedSum[:])
	if got := mailchimp.SubscriberHash("  " + rawEmail + " "); got != expectedHash {
		t.Fatalf("SubscriberHash mismatch: want %s, got %s", expectedHash, got)
	}

	rr = doJSON(t, tw, http.MethodPost, "/3.0/lists/"+listID+"/members", map[string]any{
		"email_address": rawEmail,
		"status":        "subscribed",
		"merge_fields":  map[string]any{"FNAME": "Alice", "LNAME": "Chen"},
		"tags":          []string{"early-adopter", "vip"},
		"vip":           true,
	}, auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("create member failed: %d %s", rr.Code, rr.Body.String())
	}
	member := decodeMap(t, rr)
	if member["id"] != expectedHash {
		t.Fatalf("expected subscriber_hash %s, got %v", expectedHash, member["id"])
	}
	if member["full_name"] != "Alice Chen" || int(member["tags_count"].(float64)) != 2 {
		t.Fatalf("unexpected member fields: %v", member)
	}

	// Duplicate POST -> 400 Member Exists.
	rr = doJSON(t, tw, http.MethodPost, "/3.0/lists/"+listID+"/members", map[string]any{
		"email_address": strings.ToLower(rawEmail),
		"status":        "subscribed",
	}, auth)
	assertProblemError(t, rr, http.StatusBadRequest, "Member Exists")

	// Invalid status -> 400 Invalid Resource.
	rr = doJSON(t, tw, http.MethodPost, "/3.0/lists/"+listID+"/members", map[string]any{
		"email_address": "bob@acme.simverse",
		"status":        "bogus_status",
	}, auth)
	assertProblemError(t, rr, http.StatusBadRequest, "Invalid Resource")

	// PUT upsert: creates Bob when absent using status_if_new.
	bobEmail := "bob@acme.simverse"
	bobHash := mailchimp.SubscriberHash(bobEmail)
	rr = doJSON(t, tw, http.MethodPut, "/3.0/lists/"+listID+"/members/"+bobHash, map[string]any{
		"email_address": bobEmail,
		"status_if_new": "pending",
		"merge_fields":  map[string]any{"FNAME": "Bob"},
	}, auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT upsert create failed: %d %s", rr.Code, rr.Body.String())
	}
	if decodeMap(t, rr)["status"] != "pending" {
		t.Fatalf("expected status 'pending' from PUT create")
	}

	// PUT upsert: updates existing Bob (status_if_new ignored, status applied, merge_fields merged).
	rr = doJSON(t, tw, http.MethodPut, "/3.0/lists/"+listID+"/members/"+bobHash, map[string]any{
		"email_address": bobEmail,
		"status":        "subscribed",
		"merge_fields":  map[string]any{"LNAME": "Miller"},
	}, auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT upsert update failed: %d %s", rr.Code, rr.Body.String())
	}
	bobUpdated := decodeMap(t, rr)
	if bobUpdated["status"] != "subscribed" || bobUpdated["full_name"] != "Bob Miller" {
		t.Fatalf("expected merged full_name 'Bob Miller' and subscribed status, got %v", bobUpdated)
	}

	// Member tags: POST activate/deactivate -> 204, then GET tags.
	rr = doJSON(t, tw, http.MethodPost, "/3.0/lists/"+listID+"/members/"+expectedHash+"/tags", map[string]any{
		"tags": []map[string]string{
			{"name": "early-adopter", "status": "inactive"},
			{"name": "enterprise", "status": "active"},
		},
	}, auth)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204 updating tags, got %d: %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(t, tw, http.MethodGet, "/3.0/lists/"+listID+"/members/"+expectedHash+"/tags", nil, auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET tags failed: %d", rr.Code)
	}
	tagsResp := decodeMap(t, rr)
	tagItems := tagsResp["tags"].([]any)
	if len(tagItems) != 2 {
		t.Fatalf("expected 2 active tags (vip + enterprise), got %v", tagItems)
	}
	tagNames := map[string]bool{}
	for _, it := range tagItems {
		tagNames[it.(map[string]any)["name"].(string)] = true
	}
	if !tagNames["vip"] || !tagNames["enterprise"] || tagNames["early-adopter"] {
		t.Fatalf("unexpected active tag set: %v", tagNames)
	}

	// Filter members by vip_only=true and status=subscribed.
	rr = doJSON(t, tw, http.MethodGet, "/3.0/lists/"+listID+"/members?vip_only=true&status=subscribed", nil, auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("list members failed: %d", rr.Code)
	}
	membersResp := decodeMap(t, rr)
	if int(membersResp["total_items"].(float64)) != 1 {
		t.Fatalf("expected 1 VIP member, got %v", membersResp["total_items"])
	}

	// Verify live list stats reflect 2 subscribed members.
	rr = doJSON(t, tw, http.MethodGet, "/3.0/lists/"+listID, nil, auth)
	stats := decodeMap(t, rr)["stats"].(map[string]any)
	if int(stats["member_count"].(float64)) != 2 {
		t.Fatalf("expected list stats member_count=2, got %v", stats)
	}

	// Filter GET /3.0/lists?email=... returns matching list only.
	rr = doJSON(t, tw, http.MethodGet, "/3.0/lists?email=bob@acme.simverse", nil, auth)
	if int(decodeMap(t, rr)["total_items"].(float64)) != 1 {
		t.Fatalf("expected 1 list containing bob@acme.simverse")
	}

	// Delete member -> 204, subsequent GET -> 404.
	rr = doJSON(t, tw, http.MethodDelete, "/3.0/lists/"+listID+"/members/"+bobHash, nil, auth)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting member, got %d", rr.Code)
	}
	rr = doJSON(t, tw, http.MethodGet, "/3.0/lists/"+listID+"/members/"+bobHash, nil, auth)
	assertProblemError(t, rr, http.StatusNotFound, "Resource Not Found")

	// Delete list -> 204, subsequent GET -> 404.
	rr = doJSON(t, tw, http.MethodDelete, "/3.0/lists/"+listID, nil, auth)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting list, got %d", rr.Code)
	}
	rr = doJSON(t, tw, http.MethodGet, "/3.0/lists/"+listID, nil, auth)
	assertProblemError(t, rr, http.StatusNotFound, "Resource Not Found")
}

func TestSegmentsAndCampaignLifecycle(t *testing.T) {
	tw, _ := newTestTwin(t)
	auth := defaultBasicAuth()

	// Create audience and 3 members (2 subscribed, 1 unsubscribed).
	listID := decodeMap(t, doJSON(t, tw, http.MethodPost, "/3.0/lists", map[string]any{
		"name": "Q4 Launch Audience",
	}, auth))["id"].(string)

	for _, m := range []map[string]any{
		{"email_address": "sub1@acme.simverse", "status": "subscribed", "vip": true},
		{"email_address": "sub2@acme.simverse", "status": "subscribed", "vip": false},
		{"email_address": "unsub@acme.simverse", "status": "unsubscribed", "vip": false},
	} {
		if rr := doJSON(t, tw, http.MethodPost, "/3.0/lists/"+listID+"/members", m, auth); rr.Code != http.StatusOK {
			t.Fatalf("add member failed: %d %s", rr.Code, rr.Body.String())
		}
	}

	// Create static segment + saved segment.
	rr := doJSON(t, tw, http.MethodPost, "/3.0/lists/"+listID+"/segments", map[string]any{
		"name":           "Beta Testers",
		"static_segment": []string{"sub1@acme.simverse"},
	}, auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("create static segment failed: %d %s", rr.Code, rr.Body.String())
	}
	staticSeg := decodeMap(t, rr)
	staticSegID := int64(staticSeg["id"].(float64))
	if staticSeg["type"] != "static" || int(staticSeg["member_count"].(float64)) != 1 {
		t.Fatalf("unexpected static segment: %v", staticSeg)
	}

	rr = doJSON(t, tw, http.MethodPost, "/3.0/lists/"+listID+"/segments", map[string]any{
		"name": "VIP Subscribers",
		"options": map[string]any{
			"match": "all",
			"conditions": []map[string]any{
				{"field": "vip", "op": "is", "value": "true"},
			},
		},
	}, auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("create saved segment failed: %d %s", rr.Code, rr.Body.String())
	}
	savedSeg := decodeMap(t, rr)
	if savedSeg["type"] != "saved" || int(savedSeg["member_count"].(float64)) != 1 {
		t.Fatalf("unexpected saved segment: %v", savedSeg)
	}

	// Filter segments by type=static, PATCH, and DELETE.
	rr = doJSON(t, tw, http.MethodGet, "/3.0/lists/"+listID+"/segments?type=static", nil, auth)
	if int(decodeMap(t, rr)["total_items"].(float64)) != 1 {
		t.Fatalf("expected 1 static segment")
	}
	segPath := "/3.0/lists/" + listID + "/segments/" + "1001"
	if staticSegID != 1001 {
		t.Fatalf("expected first segment ID 1001, got %d", staticSegID)
	}
	rr = doJSON(t, tw, http.MethodPatch, segPath, map[string]any{
		"name":           "Beta Testers v2",
		"static_segment": []string{"sub1@acme.simverse", "sub2@acme.simverse"},
	}, auth)
	if rr.Code != http.StatusOK || int(decodeMap(t, rr)["member_count"].(float64)) != 2 {
		t.Fatalf("patch segment failed: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doJSON(t, tw, http.MethodDelete, segPath, nil, auth); rr.Code != http.StatusNoContent {
		t.Fatalf("delete segment failed: %d", rr.Code)
	}
	assertProblemError(t, doJSON(t, tw, http.MethodGet, segPath, nil, auth), http.StatusNotFound, "Resource Not Found")

	// Create campaign targeting list.
	rr = doJSON(t, tw, http.MethodPost, "/3.0/campaigns", map[string]any{
		"type":       "regular",
		"recipients": map[string]any{"list_id": listID},
		"settings": map[string]any{
			"subject_line": "Introducing Simverse 2.0",
			"title":        "Q4 Launch",
			"from_name":    "Acme Team",
			"reply_to":     "hello@acme.simverse",
		},
	}, auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("create campaign failed: %d %s", rr.Code, rr.Body.String())
	}
	camp := decodeMap(t, rr)
	campID := camp["id"].(string)
	if camp["status"] != "save" {
		t.Fatalf("expected initial status 'save', got %v", camp["status"])
	}

	// PATCH campaign settings.
	rr = doJSON(t, tw, http.MethodPatch, "/3.0/campaigns/"+campID, map[string]any{
		"settings": map[string]any{"preview_text": "See what's new"},
	}, auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("patch campaign failed: %d %s", rr.Code, rr.Body.String())
	}

	// PUT and GET campaign content.
	rr = doJSON(t, tw, http.MethodPut, "/3.0/campaigns/"+campID+"/content", map[string]any{
		"html":       "<h1>Hello Subscribers</h1>",
		"plain_text": "Hello Subscribers",
	}, auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("put campaign content failed: %d %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(t, tw, http.MethodGet, "/3.0/campaigns/"+campID+"/content", nil, auth)
	content := decodeMap(t, rr)
	if content["html"] != "<h1>Hello Subscribers</h1>" || content["plain_text"] != "Hello Subscribers" {
		t.Fatalf("unexpected campaign content: %v", content)
	}

	// POST /actions/send -> 204, transitions save -> sent, records 2 subscribed recipients.
	rr = doJSON(t, tw, http.MethodPost, "/3.0/campaigns/"+campID+"/actions/send", nil, auth)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204 sending campaign, got %d: %s", rr.Code, rr.Body.String())
	}

	rr = doJSON(t, tw, http.MethodGet, "/3.0/campaigns/"+campID, nil, auth)
	sentCamp := decodeMap(t, rr)
	if sentCamp["status"] != "sent" {
		t.Fatalf("expected status 'sent', got %v", sentCamp["status"])
	}
	if int(sentCamp["emails_sent"].(float64)) != 2 {
		t.Fatalf("expected emails_sent=2 (subscribed members only), got %v", sentCamp["emails_sent"])
	}
	recs := sentCamp["recipients"].(map[string]any)
	if int(recs["recipient_count"].(float64)) != 2 {
		t.Fatalf("expected recipient_count=2, got %v", recs["recipient_count"])
	}
	if sentCamp["send_time"] == "" {
		t.Fatalf("expected non-empty send_time")
	}

	// Re-sending or patching a sent campaign fails with 400.
	assertProblemError(t, doJSON(t, tw, http.MethodPost, "/3.0/campaigns/"+campID+"/actions/send", nil, auth), http.StatusBadRequest, "Bad Request")
	assertProblemError(t, doJSON(t, tw, http.MethodPatch, "/3.0/campaigns/"+campID, map[string]any{"settings": map[string]any{"title": "Nope"}}, auth), http.StatusBadRequest, "Invalid Action")

	// Filter campaigns by status=sent.
	rr = doJSON(t, tw, http.MethodGet, "/3.0/campaigns?status=sent&list_id="+listID, nil, auth)
	if int(decodeMap(t, rr)["total_items"].(float64)) != 1 {
		t.Fatalf("expected 1 sent campaign for list")
	}

	// Delete campaign -> 204.
	if rr := doJSON(t, tw, http.MethodDelete, "/3.0/campaigns/"+campID, nil, auth); rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204 deleting campaign, got %d", rr.Code)
	}
	assertProblemError(t, doJSON(t, tw, http.MethodGet, "/3.0/campaigns/"+campID, nil, auth), http.StatusNotFound, "Resource Not Found")
}

func TestWebhooksCRUDAndOutboundDispatch(t *testing.T) {
	tw, _ := newTestTwin(t)
	auth := defaultBasicAuth()

	type capturedHook struct {
		Event       string
		Signature   string
		UserAgent   string
		ContentType string
		RawBody     []byte
		Form        url.Values
	}

	var (
		mu       sync.Mutex
		received []capturedHook
	)
	eventCh := make(chan capturedHook, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		ch := capturedHook{
			Event:       r.Header.Get("X-Mailchimp-Event"),
			Signature:   r.Header.Get("X-Mailchimp-Signature"),
			UserAgent:   r.Header.Get("User-Agent"),
			ContentType: r.Header.Get("Content-Type"),
			RawBody:     body,
			Form:        form,
		}
		mu.Lock()
		received = append(received, ch)
		mu.Unlock()
		eventCh <- ch
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Create audience.
	listID := decodeMap(t, doJSON(t, tw, http.MethodPost, "/3.0/lists", map[string]any{
		"name": "Webhook Audience",
	}, auth))["id"].(string)

	// Register webhook with custom secret.
	secret := "mc-test-webhook-secret"
	rr := doJSON(t, tw, http.MethodPost, "/3.0/lists/"+listID+"/webhooks", map[string]any{
		"url":    srv.URL,
		"secret": secret,
		"events": map[string]bool{
			"subscribe":   true,
			"unsubscribe": true,
			"profile":     true,
			"cleaned":     false,
			"upemail":     true,
			"campaign":    true,
		},
		"sources": map[string]bool{
			"user":  true,
			"admin": true,
			"api":   true,
		},
	}, auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("create webhook failed: %d %s", rr.Code, rr.Body.String())
	}
	hookID := decodeMap(t, rr)["id"].(string)

	// GET and PATCH webhook.
	if rr := doJSON(t, tw, http.MethodGet, "/3.0/lists/"+listID+"/webhooks/"+hookID, nil, auth); rr.Code != http.StatusOK {
		t.Fatalf("get webhook failed: %d", rr.Code)
	}
	if rr := doJSON(t, tw, http.MethodPatch, "/3.0/lists/"+listID+"/webhooks/"+hookID, map[string]any{
		"url": srv.URL + "/events",
	}, auth); rr.Code != http.StatusOK {
		t.Fatalf("patch webhook failed: %d", rr.Code)
	}

	waitForEvent := func(wantType string) capturedHook {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for {
			select {
			case ev := <-eventCh:
				if ev.Form.Get("type") == wantType {
					return ev
				}
			case <-deadline:
				t.Fatalf("timed out waiting for webhook event %q", wantType)
			}
		}
	}

	// 1. PUT upsert new subscribed member -> fires 'subscribe'.
	email := "hookuser@acme.simverse"
	hash := mailchimp.SubscriberHash(email)
	rr = doJSON(t, tw, http.MethodPut, "/3.0/lists/"+listID+"/members/"+hash, map[string]any{
		"email_address": email,
		"status_if_new": "subscribed",
		"merge_fields":  map[string]any{"FNAME": "Dana"},
	}, auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT subscribe failed: %d %s", rr.Code, rr.Body.String())
	}
	evSub := waitForEvent("subscribe")
	if evSub.UserAgent != "MailChimp" {
		t.Fatalf("expected User-Agent MailChimp, got %q", evSub.UserAgent)
	}
	if !strings.Contains(evSub.ContentType, "application/x-www-form-urlencoded") {
		t.Fatalf("expected form-urlencoded content type, got %q", evSub.ContentType)
	}
	wantSig := "sha256=" + saasutil.HMACSHA256Hex(secret, evSub.RawBody)
	if evSub.Signature != wantSig {
		t.Fatalf("webhook signature mismatch: want %s, got %s", wantSig, evSub.Signature)
	}
	if evSub.Form.Get("data[email]") != email || evSub.Form.Get("data[merges][FNAME]") != "Dana" {
		t.Fatalf("unexpected subscribe webhook payload: %v", evSub.Form)
	}

	// 2. PUT update merge_fields + unsubscribe -> fires 'unsubscribe' and 'profile'.
	rr = doJSON(t, tw, http.MethodPut, "/3.0/lists/"+listID+"/members/"+hash, map[string]any{
		"status":       "unsubscribed",
		"merge_fields": map[string]any{"LNAME": "Scully"},
	}, auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT unsubscribe failed: %d %s", rr.Code, rr.Body.String())
	}
	gotTypes := map[string]bool{}
	deadline := time.After(3 * time.Second)
	for !gotTypes["unsubscribe"] || !gotTypes["profile"] {
		select {
		case ev := <-eventCh:
			gotTypes[ev.Form.Get("type")] = true
		case <-deadline:
			t.Fatalf("timed out waiting for unsubscribe + profile webhooks, got %v", gotTypes)
		}
	}

	// 3. PATCH email change -> re-keys under new MD5 hash and fires 'upemail'.
	newEmail := "dana.scully@acme.simverse"
	newHash := mailchimp.SubscriberHash(newEmail)
	rr = doJSON(t, tw, http.MethodPatch, "/3.0/lists/"+listID+"/members/"+hash, map[string]any{
		"email_address": newEmail,
		"status":        "subscribed",
	}, auth)
	if rr.Code != http.StatusOK {
		t.Fatalf("PATCH email change failed: %d %s", rr.Code, rr.Body.String())
	}
	if decodeMap(t, rr)["id"] != newHash {
		t.Fatalf("expected re-hashed member ID %s", newHash)
	}
	evUpemail := waitForEvent("upemail")
	if evUpemail.Form.Get("data[old_email]") != email || evUpemail.Form.Get("data[new_email]") != newEmail {
		t.Fatalf("unexpected upemail webhook payload: %v", evUpemail.Form)
	}

	// 4. Send campaign -> fires 'campaign' webhook.
	campID := decodeMap(t, doJSON(t, tw, http.MethodPost, "/3.0/campaigns", map[string]any{
		"type":       "regular",
		"recipients": map[string]any{"list_id": listID},
		"settings":   map[string]any{"subject_line": "Webhook Test Campaign"},
	}, auth))["id"].(string)
	if rr := doJSON(t, tw, http.MethodPost, "/3.0/campaigns/"+campID+"/actions/send", nil, auth); rr.Code != http.StatusNoContent {
		t.Fatalf("send campaign failed: %d %s", rr.Code, rr.Body.String())
	}
	evCamp := waitForEvent("campaign")
	if evCamp.Form.Get("data[id]") != campID || evCamp.Form.Get("data[status]") != "sent" {
		t.Fatalf("unexpected campaign webhook payload: %v", evCamp.Form)
	}

	// 5. Delete webhook -> 204, list webhooks -> 0.
	if rr := doJSON(t, tw, http.MethodDelete, "/3.0/lists/"+listID+"/webhooks/"+hookID, nil, auth); rr.Code != http.StatusNoContent {
		t.Fatalf("delete webhook failed: %d", rr.Code)
	}
	rr = doJSON(t, tw, http.MethodGet, "/3.0/lists/"+listID+"/webhooks", nil, auth)
	if int(decodeMap(t, rr)["total_items"].(float64)) != 0 {
		t.Fatalf("expected 0 webhooks after delete")
	}

	// Wait briefly for async delivery log writes and check WebhookDeliveries.
	time.Sleep(100 * time.Millisecond)
	deliveries, err := tw.WebhookDeliveries(context.Background())
	if err != nil {
		t.Fatalf("WebhookDeliveries error: %v", err)
	}
	if len(deliveries) < 3 {
		t.Fatalf("expected at least 3 recorded webhook deliveries, got %d", len(deliveries))
	}
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"api_keys": []string{"custom-seeded-key-us1"},
		"tokens":   []string{"custom-seeded-oauth-token"},
		"lists": []map[string]any{
			{
				"id":   "listseed01",
				"name": "Seeded Customers",
			},
		},
		"members": []map[string]any{
			{
				"list_id":       "listseed01",
				"email_address": "ceo@acme.simverse",
				"status":        "subscribed",
				"merge_fields":  map[string]any{"FNAME": "Claire"},
				"tags":          []string{"founder"},
			},
		},
		"segments": []map[string]any{
			{
				"id":             501,
				"list_id":        "listseed01",
				"name":           "Founders",
				"static_segment": []string{"ceo@acme.simverse"},
			},
		},
		"campaigns": []map[string]any{
			{
				"id":   "campseed01",
				"type": "regular",
				"recipients": map[string]any{
					"list_id": "listseed01",
				},
				"settings": map[string]any{
					"subject_line": "Welcome",
					"title":        "Seeded Campaign",
				},
				"html": "<p>Welcome!</p>",
			},
		},
		"webhooks": []map[string]any{
			{
				"id":      "hookseed01",
				"list_id": "listseed01",
				"url":     "https://collector.simverse/mc",
			},
		},
	})
	if err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	// Custom seeded API key and OAuth token work.
	if rr := doJSON(t, tw, http.MethodGet, "/3.0/ping", nil, basicAuthHeader("any", "custom-seeded-key-us1")); rr.Code != http.StatusOK {
		t.Fatalf("seeded API key failed: %d", rr.Code)
	}
	if rr := doJSON(t, tw, http.MethodGet, "/3.0/ping", nil, bearerAuthHeader("custom-seeded-oauth-token")); rr.Code != http.StatusOK {
		t.Fatalf("seeded OAuth token failed: %d", rr.Code)
	}

	// Verify seeded resources exist.
	customAuth := basicAuthHeader("any", "custom-seeded-key-us1")
	if rr := doJSON(t, tw, http.MethodGet, "/3.0/lists/listseed01", nil, customAuth); rr.Code != http.StatusOK {
		t.Fatalf("seeded list not found: %d", rr.Code)
	}
	ceoHash := mailchimp.SubscriberHash("ceo@acme.simverse")
	if rr := doJSON(t, tw, http.MethodGet, "/3.0/lists/listseed01/members/"+ceoHash, nil, customAuth); rr.Code != http.StatusOK {
		t.Fatalf("seeded member not found: %d", rr.Code)
	}
	if rr := doJSON(t, tw, http.MethodGet, "/3.0/lists/listseed01/segments/501", nil, customAuth); rr.Code != http.StatusOK {
		t.Fatalf("seeded segment not found: %d", rr.Code)
	}
	if rr := doJSON(t, tw, http.MethodGet, "/3.0/campaigns/campseed01/content", nil, customAuth); rr.Code != http.StatusOK || decodeMap(t, rr)["html"] != "<p>Welcome!</p>" {
		t.Fatalf("seeded campaign content mismatch: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doJSON(t, tw, http.MethodGet, "/3.0/lists/listseed01/webhooks/hookseed01", nil, customAuth); rr.Code != http.StatusOK {
		t.Fatalf("seeded webhook not found: %d", rr.Code)
	}

	// Reset clears all seeded state and custom credentials, while built-in defaults continue working.
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	assertProblemError(t, doJSON(t, tw, http.MethodGet, "/3.0/ping", nil, customAuth), http.StatusUnauthorized, "API Key Invalid")
	if rr := doJSON(t, tw, http.MethodGet, "/3.0/lists", nil, defaultBasicAuth()); rr.Code != http.StatusOK || int(decodeMap(t, rr)["total_items"].(float64)) != 0 {
		t.Fatalf("expected 0 lists after Reset, got %d %s", rr.Code, rr.Body.String())
	}
}

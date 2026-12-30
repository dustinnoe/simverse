package miro_test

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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/miro"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func newTestTwin(t *testing.T) (*miro.Twin, *store.Store) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "miro.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return miro.New("simverse", st), st
}

func doJSON(t *testing.T, tw *miro.Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rBody io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			rBody = strings.NewReader(v)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			rBody = bytes.NewReader(b)
		}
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

func doForm(t *testing.T, tw *miro.Twin, method, path string, values url.Values, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(values.Encode()))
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

func defaultAuth() map[string]string {
	return bearerHeaders(miro.DefaultAccessToken)
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON (%d): %v; body=%s", rec.Code, err, rec.Body.String())
	}
	return out
}

func assertMiroError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantCode string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("expected HTTP %d, got %d; body=%s", wantStatus, rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec)
	if m["type"] != "error" {
		t.Errorf("expected error type='error', got %v", m["type"])
	}
	if int(m["status"].(float64)) != wantStatus {
		t.Errorf("expected error status=%d, got %v", wantStatus, m["status"])
	}
	if wantCode != "" && m["code"] != wantCode {
		t.Errorf("expected error code=%q, got %v", wantCode, m["code"])
	}
	if msg, _ := m["message"].(string); msg == "" {
		t.Errorf("expected non-empty error message, got %v", m)
	}
}

func TestIdentityAndHealth(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "miro" {
		t.Fatalf("expected Name()='miro', got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "miro.simverse" || hosts[1] != "api.miro.simverse" {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}

	rec := doJSON(t, tw, http.MethodGet, "/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on root health check, got %d", rec.Code)
	}
	body := decodeMap(t, rec)
	if body["service"] != "simverse-miro" || body["status"] != "ok" {
		t.Fatalf("unexpected root payload: %v", body)
	}
}

func TestAuthenticationEnforcement(t *testing.T) {
	tw, _ := newTestTwin(t)

	// 1. Missing Authorization header -> 401 tokenNotProvided
	rec := doJSON(t, tw, http.MethodGet, "/v2/boards", nil, nil)
	assertMiroError(t, rec, http.StatusUnauthorized, "tokenNotProvided")

	// 2. Wrong auth scheme (Basic, Token, raw value) -> 401 invalidToken
	for _, hdr := range []string{
		"Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass")),
		"Token " + miro.DefaultAccessToken,
		miro.DefaultAccessToken,
		"Bearer ",
	} {
		rec = doJSON(t, tw, http.MethodGet, "/v2/boards", nil, map[string]string{"Authorization": hdr})
		assertMiroError(t, rec, http.StatusUnauthorized, "invalidToken")
	}

	// 3. Unknown Bearer token -> 401 tokenNotValid
	rec = doJSON(t, tw, http.MethodGet, "/v2/boards", nil, bearerHeaders("miro-unknown-token"))
	assertMiroError(t, rec, http.StatusUnauthorized, "tokenNotValid")

	// 4. Valid default Bearer token -> 200
	rec = doJSON(t, tw, http.MethodGet, "/v2/boards", nil, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default token, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Seed custom active, revoked, and expired tokens
	ctx := context.Background()
	err := tw.Seed(ctx, map[string]any{
		"tokens": []map[string]any{
			{
				"id":    "tok-custom",
				"token": "miro-custom-token-123",
				"owner": "Alice",
				"email": "alice@example.com",
			},
			{
				"id":      "tok-revoked",
				"token":   "miro-revoked-token",
				"revoked": true,
			},
			{
				"id":         "tok-expired",
				"token":      "miro-expired-token",
				"expires_at": time.Now().UTC().Add(-time.Hour).Format(time.RFC3339),
			},
		},
	})
	if err != nil {
		t.Fatalf("seed tokens: %v", err)
	}

	rec = doJSON(t, tw, http.MethodGet, "/v2/boards", nil, bearerHeaders("miro-custom-token-123"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded custom token, got %d", rec.Code)
	}

	rec = doJSON(t, tw, http.MethodGet, "/v2/boards", nil, bearerHeaders("miro-revoked-token"))
	assertMiroError(t, rec, http.StatusUnauthorized, "tokenNotValid")

	rec = doJSON(t, tw, http.MethodGet, "/v2/boards", nil, bearerHeaders("miro-expired-token"))
	assertMiroError(t, rec, http.StatusUnauthorized, "tokenNotValid")

	// 6. Revoke custom token via POST /v1/oauth/revoke -> subsequent API call returns 401
	rec = doForm(t, tw, http.MethodPost, "/v1/oauth/revoke", url.Values{
		"access_token": {"miro-custom-token-123"},
	}, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on revoke, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/boards", nil, bearerHeaders("miro-custom-token-123"))
	assertMiroError(t, rec, http.StatusUnauthorized, "tokenNotValid")
}

func TestOAuth2TokenExchangeAndRefresh(t *testing.T) {
	tw, _ := newTestTwin(t)

	// Invalid client credentials -> 401
	rec := doForm(t, tw, http.MethodPost, "/v1/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"wrong-client"},
		"client_secret": {"wrong-secret"},
		"code":          {"abc"},
	}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad oauth client, got %d: %s", rec.Code, rec.Body.String())
	}

	// Missing authorization code -> 400
	rec = doForm(t, tw, http.MethodPost, "/v1/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {miro.DefaultOAuthClientID},
		"client_secret": {miro.DefaultOAuthClientSecret},
	}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing code, got %d: %s", rec.Code, rec.Body.String())
	}

	// Valid authorization_code exchange
	rec = doForm(t, tw, http.MethodPost, "/v1/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {miro.DefaultOAuthClientID},
		"client_secret": {miro.DefaultOAuthClientSecret},
		"code":          {"authz-code-01"},
		"redirect_uri":  {"https://app.example.com/callback"},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on authorization_code grant, got %d: %s", rec.Code, rec.Body.String())
	}
	tokResp := decodeMap(t, rec)
	accessTok, _ := tokResp["access_token"].(string)
	refreshTok, _ := tokResp["refresh_token"].(string)
	if accessTok == "" || refreshTok == "" {
		t.Fatalf("expected access_token and refresh_token, got %v", tokResp)
	}
	if tokResp["token_type"] != "bearer" {
		t.Errorf("expected token_type='bearer', got %v", tokResp["token_type"])
	}
	if tokResp["team_id"] != miro.DefaultTeamID || tokResp["user_id"] != miro.DefaultUserID {
		t.Errorf("expected team_id and user_id in OAuth response, got %v", tokResp)
	}

	// Use minted access token on /v2/boards and /v1/oauth-token
	rec = doJSON(t, tw, http.MethodGet, "/v2/boards", nil, bearerHeaders(accessTok))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 using minted access token, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, "/v1/oauth-token", nil, bearerHeaders(accessTok))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /v1/oauth-token, got %d: %s", rec.Code, rec.Body.String())
	}
	info := decodeMap(t, rec)
	if info["type"] != "oAuthToken" {
		t.Errorf("expected type='oAuthToken', got %v", info["type"])
	}

	// Refresh token grant
	rec = doForm(t, tw, http.MethodPost, "/v1/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshTok},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on refresh_token grant, got %d: %s", rec.Code, rec.Body.String())
	}
	refreshed := decodeMap(t, rec)
	newAccess, _ := refreshed["access_token"].(string)
	if newAccess == "" || newAccess == accessTok {
		t.Fatalf("expected new access_token on refresh, got %q", newAccess)
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/boards", nil, bearerHeaders(newAccess))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 using refreshed token, got %d", rec.Code)
	}

	// client_credentials grant via HTTP Basic Auth
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(miro.DefaultOAuthClientID+":"+miro.DefaultOAuthClientSecret))
	rec = doForm(t, tw, http.MethodPost, "/v1/oauth/token", url.Values{
		"grant_type": {"client_credentials"},
	}, map[string]string{"Authorization": basic})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on client_credentials grant, got %d: %s", rec.Code, rec.Body.String())
	}
	ccResp := decodeMap(t, rec)
	ccTok, _ := ccResp["access_token"].(string)
	rec = doJSON(t, tw, http.MethodGet, "/v2/boards", nil, bearerHeaders(ccTok))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 using client_credentials token, got %d", rec.Code)
	}
}

func TestBoardsCRUDFilteringAndPagination(t *testing.T) {
	tw, _ := newTestTwin(t)

	// Create 3 boards
	names := []struct {
		name string
		desc string
	}{
		{"Architecture Map", "System design diagrams"},
		{"Incident Retrospective", "Postmortem sticky board"},
		{"Product Roadmap", "Q4 architecture and milestones"},
	}
	createdIDs := make([]string, 0, len(names))
	for _, n := range names {
		rec := doJSON(t, tw, http.MethodPost, "/v2/boards", map[string]any{
			"name":        n.name,
			"description": n.desc,
		}, defaultAuth())
		if rec.Code != http.StatusCreated {
			t.Fatalf("create board %q: expected 201, got %d: %s", n.name, rec.Code, rec.Body.String())
		}
		b := decodeMap(t, rec)
		id, _ := b["id"].(string)
		if id == "" || b["type"] != "board" || b["name"] != n.name {
			t.Fatalf("unexpected board response: %v", b)
		}
		createdIDs = append(createdIDs, id)
	}

	// List with query filter (matches name OR description, case-insensitive)
	rec := doJSON(t, tw, http.MethodGet, "/v2/boards?query=architecture", nil, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("list boards query: got %d", rec.Code)
	}
	list := decodeMap(t, rec)
	if int(list["total"].(float64)) != 2 || int(list["size"].(float64)) != 2 {
		t.Fatalf("expected 2 boards matching 'architecture', got total=%v size=%v", list["total"], list["size"])
	}

	// Pagination with limit & offset
	rec = doJSON(t, tw, http.MethodGet, "/v2/boards?limit=2&offset=0", nil, defaultAuth())
	page1 := decodeMap(t, rec)
	if int(page1["total"].(float64)) != 3 || int(page1["size"].(float64)) != 2 {
		t.Fatalf("unexpected page1: %v", page1)
	}
	links := page1["links"].(map[string]any)
	if links["next"] == nil || links["next"] == "" {
		t.Fatalf("expected links.next on page1")
	}

	rec = doJSON(t, tw, http.MethodGet, "/v2/boards?limit=2&offset=2", nil, defaultAuth())
	page2 := decodeMap(t, rec)
	if int(page2["size"].(float64)) != 1 {
		t.Fatalf("expected 1 board on page2, got %v", page2["size"])
	}

	// GET single board
	boardID := createdIDs[0]
	rec = doJSON(t, tw, http.MethodGet, "/v2/boards/"+url.PathEscape(boardID), nil, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("get board: got %d", rec.Code)
	}
	got := decodeMap(t, rec)
	if got["name"] != "Architecture Map" {
		t.Fatalf("expected name='Architecture Map', got %v", got["name"])
	}

	// PATCH board
	rec = doJSON(t, tw, http.MethodPatch, "/v2/boards/"+url.PathEscape(boardID), map[string]any{
		"name":        "Core Architecture Map",
		"description": "Updated diagram",
		"policy": map[string]any{
			"sharingPolicy": map[string]any{"access": "comment"},
		},
	}, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("patch board: got %d: %s", rec.Code, rec.Body.String())
	}
	patched := decodeMap(t, rec)
	if patched["name"] != "Core Architecture Map" || patched["description"] != "Updated diagram" {
		t.Fatalf("unexpected patched board: %v", patched)
	}

	// Add a sticky note to verify cascade delete
	rec = doJSON(t, tw, http.MethodPost, "/v2/boards/"+url.PathEscape(boardID)+"/sticky_notes", map[string]any{
		"data": map[string]any{"content": "Cascade check"},
	}, defaultAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("create sticky note: got %d", rec.Code)
	}

	// DELETE board -> 204
	rec = doJSON(t, tw, http.MethodDelete, "/v2/boards/"+url.PathEscape(boardID), nil, defaultAuth())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete board: expected 204, got %d", rec.Code)
	}

	// Subsequent GET -> 404
	rec = doJSON(t, tw, http.MethodGet, "/v2/boards/"+url.PathEscape(boardID), nil, defaultAuth())
	assertMiroError(t, rec, http.StatusNotFound, "boardNotFound")
}

func TestBoardItemsTypedEndpointsFramesAndConnectors(t *testing.T) {
	tw, _ := newTestTwin(t)

	// Create board
	rec := doJSON(t, tw, http.MethodPost, "/v2/boards", map[string]any{"name": "Sprint Planning"}, defaultAuth())
	boardID := decodeMap(t, rec)["id"].(string)
	base := "/v2/boards/" + url.PathEscape(boardID)

	// 1. Frame CRUD
	rec = doJSON(t, tw, http.MethodPost, base+"/frames", map[string]any{
		"data":     map[string]any{"title": "Backend Work", "format": "custom"},
		"position": map[string]any{"x": 0, "y": 0},
		"geometry": map[string]any{"width": 1200, "height": 800},
	}, defaultAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("create frame: got %d: %s", rec.Code, rec.Body.String())
	}
	frame := decodeMap(t, rec)
	frameID := frame["id"].(string)
	if frame["type"] != "frame" {
		t.Fatalf("expected type='frame', got %v", frame["type"])
	}

	rec = doJSON(t, tw, http.MethodPatch, base+"/frames/"+frameID, map[string]any{
		"data": map[string]any{"title": "Backend Sprint 14"},
	}, defaultAuth())
	if rec.Code != http.StatusOK || decodeMap(t, rec)["data"].(map[string]any)["title"] != "Backend Sprint 14" {
		t.Fatalf("patch frame failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Sticky Note CRUD (placed inside the frame)
	rec = doJSON(t, tw, http.MethodPost, base+"/sticky_notes", map[string]any{
		"data":     map[string]any{"content": "Investigate latency spike", "shape": "square"},
		"style":    map[string]any{"fillColor": "light_pink"},
		"position": map[string]any{"x": 100, "y": 50},
		"parent":   map[string]any{"id": frameID},
	}, defaultAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("create sticky_note: got %d: %s", rec.Code, rec.Body.String())
	}
	sticky := decodeMap(t, rec)
	stickyID := sticky["id"].(string)
	if sticky["type"] != "sticky_note" {
		t.Fatalf("expected type='sticky_note', got %v", sticky["type"])
	}

	// Invalid sticky shape -> 400
	rec = doJSON(t, tw, http.MethodPost, base+"/sticky_notes", map[string]any{
		"data": map[string]any{"content": "Bad", "shape": "hexagon"},
	}, defaultAuth())
	assertMiroError(t, rec, http.StatusBadRequest, "invalidParameters")

	rec = doJSON(t, tw, http.MethodPatch, base+"/sticky_notes/"+stickyID, map[string]any{
		"data": map[string]any{"content": "Latency resolved"},
	}, defaultAuth())
	if rec.Code != http.StatusOK || decodeMap(t, rec)["data"].(map[string]any)["content"] != "Latency resolved" {
		t.Fatalf("patch sticky_note failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Card CRUD & validation
	rec = doJSON(t, tw, http.MethodPost, base+"/cards", map[string]any{
		"data": map[string]any{"description": "missing title"},
	}, defaultAuth())
	assertMiroError(t, rec, http.StatusBadRequest, "invalidParameters")

	rec = doJSON(t, tw, http.MethodPost, base+"/cards", map[string]any{
		"data": map[string]any{
			"title":       "Rotate OAuth secrets",
			"description": "Quarterly rotation task",
			"dueDate":     "2026-12-31T00:00:00Z",
		},
		"parent": map[string]any{"id": frameID},
	}, defaultAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("create card: got %d: %s", rec.Code, rec.Body.String())
	}
	cardID := decodeMap(t, rec)["id"].(string)

	// Type isolation: fetching a card via /sticky_notes/{cardID} returns 404
	rec = doJSON(t, tw, http.MethodGet, base+"/sticky_notes/"+cardID, nil, defaultAuth())
	assertMiroError(t, rec, http.StatusNotFound, "itemNotFound")

	rec = doJSON(t, tw, http.MethodPatch, base+"/cards/"+cardID, map[string]any{
		"data": map[string]any{"title": "Rotate OAuth & API secrets"},
	}, defaultAuth())
	if rec.Code != http.StatusOK || decodeMap(t, rec)["data"].(map[string]any)["title"] != "Rotate OAuth & API secrets" {
		t.Fatalf("patch card failed: %d", rec.Code)
	}

	// 4. Shape CRUD
	rec = doJSON(t, tw, http.MethodPost, base+"/shapes", map[string]any{
		"data":     map[string]any{"content": "API Gateway", "shape": "round_rectangle"},
		"style":    map[string]any{"fillColor": "#e6f4ea"},
		"position": map[string]any{"x": 400, "y": 200},
	}, defaultAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("create shape: got %d: %s", rec.Code, rec.Body.String())
	}
	shapeID := decodeMap(t, rec)["id"].(string)

	rec = doJSON(t, tw, http.MethodPatch, base+"/shapes/"+shapeID, map[string]any{
		"data": map[string]any{"content": "Edge Gateway"},
	}, defaultAuth())
	if rec.Code != http.StatusOK || decodeMap(t, rec)["data"].(map[string]any)["content"] != "Edge Gateway" {
		t.Fatalf("patch shape failed: %d", rec.Code)
	}

	// 5. Generic /items listing, type filtering, cursor pagination, and frame children
	rec = doJSON(t, tw, http.MethodGet, base+"/items?limit=2", nil, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("list items: got %d", rec.Code)
	}
	itemsPage1 := decodeMap(t, rec)
	if int(itemsPage1["total"].(float64)) != 4 || int(itemsPage1["size"].(float64)) != 2 {
		t.Fatalf("expected total=4 size=2, got %v", itemsPage1)
	}
	cursor, _ := itemsPage1["cursor"].(string)
	if cursor == "" {
		t.Fatalf("expected non-empty cursor")
	}

	rec = doJSON(t, tw, http.MethodGet, base+"/items?limit=2&cursor="+url.QueryEscape(cursor), nil, defaultAuth())
	itemsPage2 := decodeMap(t, rec)
	if int(itemsPage2["size"].(float64)) != 2 {
		t.Fatalf("expected 2 items on page 2, got %v", itemsPage2["size"])
	}

	// Filter by type=sticky_note,card
	rec = doJSON(t, tw, http.MethodGet, base+"/items?type=sticky_note,card", nil, defaultAuth())
	filtered := decodeMap(t, rec)
	if int(filtered["total"].(float64)) != 2 {
		t.Fatalf("expected 2 items matching sticky_note,card, got %v", filtered["total"])
	}

	// List items inside frame
	rec = doJSON(t, tw, http.MethodGet, base+"/frames/"+frameID+"/items", nil, defaultAuth())
	frameItems := decodeMap(t, rec)
	if int(frameItems["total"].(float64)) != 2 {
		t.Fatalf("expected 2 items inside frame, got %v", frameItems["total"])
	}

	// 6. Connectors CRUD & validation
	// Missing endpoints -> 400
	rec = doJSON(t, tw, http.MethodPost, base+"/connectors", map[string]any{
		"startItem": map[string]any{"id": stickyID},
	}, defaultAuth())
	assertMiroError(t, rec, http.StatusBadRequest, "invalidParameters")

	// Self-loop -> 400
	rec = doJSON(t, tw, http.MethodPost, base+"/connectors", map[string]any{
		"startItem": map[string]any{"id": stickyID},
		"endItem":   map[string]any{"id": stickyID},
	}, defaultAuth())
	assertMiroError(t, rec, http.StatusBadRequest, "invalidParameters")

	// Nonexistent endpoint -> 404
	rec = doJSON(t, tw, http.MethodPost, base+"/connectors", map[string]any{
		"startItem": map[string]any{"id": stickyID},
		"endItem":   map[string]any{"id": "999999999"},
	}, defaultAuth())
	assertMiroError(t, rec, http.StatusNotFound, "itemNotFound")

	// Valid connector
	rec = doJSON(t, tw, http.MethodPost, base+"/connectors", map[string]any{
		"startItem": map[string]any{"id": stickyID, "snapTo": "right"},
		"endItem":   map[string]any{"id": shapeID, "snapTo": "left"},
		"shape":     "elbowed",
		"captions":  []map[string]any{{"content": "triggers"}},
	}, defaultAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("create connector: got %d: %s", rec.Code, rec.Body.String())
	}
	connID := decodeMap(t, rec)["id"].(string)

	// GET list & single connector
	rec = doJSON(t, tw, http.MethodGet, base+"/connectors", nil, defaultAuth())
	if rec.Code != http.StatusOK || int(decodeMap(t, rec)["total"].(float64)) != 1 {
		t.Fatalf("list connectors failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, base+"/connectors/"+connID, nil, defaultAuth())
	if rec.Code != http.StatusOK || decodeMap(t, rec)["shape"] != "elbowed" {
		t.Fatalf("get connector failed: %d %s", rec.Code, rec.Body.String())
	}

	// PATCH connector
	rec = doJSON(t, tw, http.MethodPatch, base+"/connectors/"+connID, map[string]any{
		"shape":   "straight",
		"endItem": map[string]any{"id": cardID, "snapTo": "top"},
	}, defaultAuth())
	if rec.Code != http.StatusOK || decodeMap(t, rec)["shape"] != "straight" {
		t.Fatalf("patch connector failed: %d %s", rec.Code, rec.Body.String())
	}

	// DELETE connector -> 204
	rec = doJSON(t, tw, http.MethodDelete, base+"/connectors/"+connID, nil, defaultAuth())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete connector: expected 204, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, base+"/connectors/"+connID, nil, defaultAuth())
	assertMiroError(t, rec, http.StatusNotFound, "itemNotFound")

	// DELETE frame -> children detached (parent cleared)
	rec = doJSON(t, tw, http.MethodDelete, base+"/frames/"+frameID, nil, defaultAuth())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete frame: expected 204, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, base+"/items/"+stickyID, nil, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("get sticky after frame delete: got %d", rec.Code)
	}
	if decodeMap(t, rec)["parent"] != nil {
		t.Fatalf("expected child parent to be cleared after frame deletion")
	}

	// DELETE sticky note via generic /items/{id}
	rec = doJSON(t, tw, http.MethodDelete, base+"/items/"+stickyID, nil, defaultAuth())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete item: expected 204, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, base+"/items/"+stickyID, nil, defaultAuth())
	assertMiroError(t, rec, http.StatusNotFound, "itemNotFound")
}

func TestBoardMembersLifecycle(t *testing.T) {
	tw, _ := newTestTwin(t)

	rec := doJSON(t, tw, http.MethodPost, "/v2/boards", map[string]any{"name": "Team Workspace"}, defaultAuth())
	boardID := decodeMap(t, rec)["id"].(string)
	base := "/v2/boards/" + url.PathEscape(boardID) + "/members"

	// Owner is automatically added as member
	rec = doJSON(t, tw, http.MethodGet, base, nil, defaultAuth())
	if rec.Code != http.StatusOK || int(decodeMap(t, rec)["total"].(float64)) != 1 {
		t.Fatalf("expected 1 initial owner member, got %d: %s", rec.Code, rec.Body.String())
	}

	// Invalid role -> 400
	rec = doJSON(t, tw, http.MethodPost, base, map[string]any{
		"emails": []string{"alice@example.com"},
		"role":   "superadmin",
	}, defaultAuth())
	assertMiroError(t, rec, http.StatusBadRequest, "invalidParameters")

	// Share board with valid + invalid email
	rec = doJSON(t, tw, http.MethodPost, base, map[string]any{
		"emails": []string{"alice@example.com", "not-an-email"},
		"role":   "editor",
	}, defaultAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("share board: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	inv := decodeMap(t, rec)
	succ := inv["successful"].([]any)
	failed := inv["failed"].([]any)
	if len(succ) != 1 || len(failed) != 1 {
		t.Fatalf("expected 1 successful and 1 failed invite, got %v", inv)
	}
	memberID := succ[0].(string)

	// GET member
	rec = doJSON(t, tw, http.MethodGet, base+"/"+memberID, nil, defaultAuth())
	if rec.Code != http.StatusOK || decodeMap(t, rec)["role"] != "editor" {
		t.Fatalf("get member failed: %d %s", rec.Code, rec.Body.String())
	}

	// PATCH member role -> coowner
	rec = doJSON(t, tw, http.MethodPatch, base+"/"+memberID, map[string]any{"role": "coowner"}, defaultAuth())
	if rec.Code != http.StatusOK || decodeMap(t, rec)["role"] != "coowner" {
		t.Fatalf("patch member failed: %d %s", rec.Code, rec.Body.String())
	}

	// PATCH invalid role -> 400
	rec = doJSON(t, tw, http.MethodPatch, base+"/"+memberID, map[string]any{"role": "invalid"}, defaultAuth())
	assertMiroError(t, rec, http.StatusBadRequest, "invalidParameters")

	// DELETE member -> 204
	rec = doJSON(t, tw, http.MethodDelete, base+"/"+memberID, nil, defaultAuth())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete member: expected 204, got %d", rec.Code)
	}
	rec = doJSON(t, tw, http.MethodGet, base+"/"+memberID, nil, defaultAuth())
	assertMiroError(t, rec, http.StatusNotFound, "memberNotFound")
}

func TestOutboundWebhooks(t *testing.T) {
	tw, _ := newTestTwin(t)

	var (
		mu       sync.Mutex
		received []byte
		sigHdr   string
		evHdr    string
		done     = make(chan struct{}, 1)
	)
	secret := "miro-webhook-signing-secret"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = body
		sigHdr = r.Header.Get("X-Miro-Signature")
		evHdr = r.Header.Get("X-Miro-Event")
		mu.Unlock()
		select {
		case done <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Create a board first
	rec := doJSON(t, tw, http.MethodPost, "/v2/boards", map[string]any{"name": "Webhook Board"}, defaultAuth())
	boardID := decodeMap(t, rec)["id"].(string)

	// Register a board webhook subscription
	rec = doJSON(t, tw, http.MethodPost, "/v2-experimental/webhooks/board_subscriptions", map[string]any{
		"boardId":     boardID,
		"callbackUrl": srv.URL,
		"secret":      secret,
		"events":      []string{"item.created"},
	}, defaultAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("register webhook: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	// Trigger item.created event
	rec = doJSON(t, tw, http.MethodPost, "/v2/boards/"+url.PathEscape(boardID)+"/sticky_notes", map[string]any{
		"data": map[string]any{"content": "Webhook event payload"},
	}, defaultAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("create sticky note: got %d", rec.Code)
	}

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for outbound Miro webhook delivery")
	}

	mu.Lock()
	defer mu.Unlock()
	if evHdr != "item.created" {
		t.Errorf("expected X-Miro-Event='item.created', got %q", evHdr)
	}
	wantSig := saasutil.HMACSHA256Base64(secret, received)
	if sigHdr != wantSig {
		t.Errorf("expected X-Miro-Signature=%q, got %q", wantSig, sigHdr)
	}
	var env map[string]any
	if err := json.Unmarshal(received, &env); err != nil {
		t.Fatalf("unmarshal webhook body: %v", err)
	}
	evObj := env["event"].(map[string]any)
	if evObj["boardId"] != boardID || evObj["type"] != "item.created" {
		t.Errorf("unexpected webhook event payload: %v", env)
	}
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"tokens": []map[string]any{
			{"id": "tok-seed", "token": "miro-seeded-token", "owner": "Seed Admin"},
		},
		"boards": []map[string]any{
			{
				"id":          "uXjVSeedBoard1=",
				"name":        "Incident War Room",
				"description": "Live containment timeline",
				"members": []map[string]any{
					{"id": "3458764500000000009", "name": "Bob Analyst", "email": "bob@acme.simverse", "role": "editor"},
				},
				"items": []map[string]any{
					{
						"id":   "3458764500000001001",
						"type": "sticky_note",
						"data": map[string]any{"content": "Block egress IP", "shape": "square"},
					},
					{
						"id":   "3458764500000001002",
						"type": "card",
						"data": map[string]any{"title": "Notify legal"},
					},
				},
				"connectors": []map[string]any{
					{
						"id":        "3458764500000002001",
						"startItem": map[string]any{"id": "3458764500000001001"},
						"endItem":   map[string]any{"id": "3458764500000001002"},
						"shape":     "curved",
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("seed miro: %v", err)
	}

	// Verify seeded token and board/items/connectors/members
	headers := bearerHeaders("miro-seeded-token")
	rec := doJSON(t, tw, http.MethodGet, "/v2/boards/uXjVSeedBoard1=", nil, headers)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["name"] != "Incident War Room" {
		t.Fatalf("get seeded board failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/boards/uXjVSeedBoard1=/items", nil, headers)
	if rec.Code != http.StatusOK || int(decodeMap(t, rec)["total"].(float64)) != 2 {
		t.Fatalf("list seeded items failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/boards/uXjVSeedBoard1=/connectors", nil, headers)
	if rec.Code != http.StatusOK || int(decodeMap(t, rec)["total"].(float64)) != 1 {
		t.Fatalf("list seeded connectors failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/boards/uXjVSeedBoard1=/members", nil, headers)
	if rec.Code != http.StatusOK || int(decodeMap(t, rec)["total"].(float64)) != 2 {
		t.Fatalf("list seeded members failed (owner + bob): %d %s", rec.Code, rec.Body.String())
	}

	// Reset wipes seeded boards and custom token, while built-in default token still works
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("reset miro: %v", err)
	}
	rec = doJSON(t, tw, http.MethodGet, "/v2/boards", nil, headers)
	assertMiroError(t, rec, http.StatusUnauthorized, "tokenNotValid")

	rec = doJSON(t, tw, http.MethodGet, "/v2/boards", nil, defaultAuth())
	if rec.Code != http.StatusOK || int(decodeMap(t, rec)["total"].(float64)) != 0 {
		t.Fatalf("expected 0 boards after reset, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestMalformedJSONAndMethodNotAllowed(t *testing.T) {
	tw, _ := newTestTwin(t)

	rec := doJSON(t, tw, http.MethodPost, "/v2/boards", "{invalid-json", defaultAuth())
	assertMiroError(t, rec, http.StatusBadRequest, "invalidJson")

	rec = doJSON(t, tw, http.MethodPut, "/v2/boards", nil, defaultAuth())
	assertMiroError(t, rec, http.StatusMethodNotAllowed, "methodNotAllowed")

	rec = doJSON(t, tw, http.MethodGet, "/v2/unknown-resource", nil, defaultAuth())
	assertMiroError(t, rec, http.StatusNotFound, "notFound")
}

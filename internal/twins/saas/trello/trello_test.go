package trello

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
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
)

func newTestTwin(t *testing.T) (*Twin, *store.Store) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "trello.db")
	st, err := store.Open(ctx, "sqlite://"+dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return New("simverse", st), st
}

func doReq(t *testing.T, h http.Handler, method, path, authHeader string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	contentType := ""
	switch v := body.(type) {
	case nil:
	case string:
		reader = strings.NewReader(v)
		contentType = "application/x-www-form-urlencoded"
	default:
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(b)
		contentType = "application/json"
	}
	req := httptest.NewRequest(method, "https://api.trello.simverse"+path, reader)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func withDefaultQueryAuth(path string) string {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return fmt.Sprintf("%s%skey=%s&token=%s", path, sep, url.QueryEscape(DefaultAPIKey), url.QueryEscape(DefaultAPIToken))
}

func defaultOAuthHeader() string {
	return fmt.Sprintf(`OAuth oauth_consumer_key="%s", oauth_token="%s"`, DefaultAPIKey, DefaultAPIToken)
}

func decodeMap(t *testing.T, rr *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON map (status=%d, body=%q): %v", rr.Code, rr.Body.String(), err)
	}
	return out
}

func decodeSlice(t *testing.T, rr *httptest.ResponseRecorder) []map[string]any {
	t.Helper()
	var out []map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON slice (status=%d, body=%q): %v", rr.Code, rr.Body.String(), err)
	}
	return out
}

func assertUnauthorized(t *testing.T, rr *httptest.ResponseRecorder, wantMessage string) {
	t.Helper()
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized, got %d: %s", rr.Code, rr.Body.String())
	}
	m := decodeMap(t, rr)
	msg, _ := m["message"].(string)
	if msg != wantMessage {
		t.Fatalf("expected message %q, got %q (full body: %s)", wantMessage, msg, rr.Body.String())
	}
}

func TestIdentityAndHostnames(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "trello" {
		t.Fatalf("expected name trello, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "trello.simverse" || hosts[1] != "api.trello.simverse" {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}
}

func TestAuthenticationSchemesAndErrors(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()

	// 1. Missing auth -> 401 invalid key
	rr := doReq(t, h, http.MethodGet, "/1/members/me", "", nil)
	assertUnauthorized(t, rr, "invalid key")

	// 2. Bearer-only auth (wrong scheme; Trello does NOT use Bearer) -> 401 invalid key
	rr = doReq(t, h, http.MethodGet, "/1/members/me", "Bearer "+DefaultAPIToken, nil)
	assertUnauthorized(t, rr, "invalid key")

	// 3. Basic auth (wrong scheme) -> 401 invalid key
	rr = doReq(t, h, http.MethodGet, "/1/members/me", "Basic c2ltOnRva2Vu", nil)
	assertUnauthorized(t, rr, "invalid key")

	// 4. Invalid key in query -> 401 invalid key
	rr = doReq(t, h, http.MethodGet, "/1/members/me?key=wrong_key&token="+DefaultAPIToken, "", nil)
	assertUnauthorized(t, rr, "invalid key")

	// 5. Valid key, missing token -> 401 invalid token
	rr = doReq(t, h, http.MethodGet, "/1/members/me?key="+DefaultAPIKey, "", nil)
	assertUnauthorized(t, rr, "invalid token")

	// 6. Valid key, invalid token -> 401 invalid token
	rr = doReq(t, h, http.MethodGet, "/1/members/me?key="+DefaultAPIKey+"&token=bad_token", "", nil)
	assertUnauthorized(t, rr, "invalid token")

	// 7. Invalid OAuth header consumer key -> 401 invalid key
	rr = doReq(t, h, http.MethodGet, "/1/members/me", `OAuth oauth_consumer_key="wrong", oauth_token="`+DefaultAPIToken+`"`, nil)
	assertUnauthorized(t, rr, "invalid key")

	// 8. Valid OAuth consumer key, invalid OAuth token -> 401 invalid token
	rr = doReq(t, h, http.MethodGet, "/1/members/me", `OAuth oauth_consumer_key="`+DefaultAPIKey+`", oauth_token="wrong"`, nil)
	assertUnauthorized(t, rr, "invalid token")

	// 9. Valid default key+token via query parameters -> 200
	rr = doReq(t, h, http.MethodGet, withDefaultQueryAuth("/1/members/me"), "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for query auth, got %d: %s", rr.Code, rr.Body.String())
	}
	me := decodeMap(t, rr)
	if me["username"] != DefaultMemberUsername {
		t.Fatalf("expected default username %q, got %v", DefaultMemberUsername, me["username"])
	}

	// 10. Valid default key+token via OAuth Authorization header -> 200
	rr = doReq(t, h, http.MethodGet, "/1/members/me", defaultOAuthHeader(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for OAuth header auth, got %d: %s", rr.Code, rr.Body.String())
	}

	// 11. Valid key+token via JSON body on POST -> 200
	rr = doReq(t, h, http.MethodPost, "/1/boards", "", map[string]any{
		"key":          DefaultAPIKey,
		"token":        DefaultAPIToken,
		"name":         "JSON Auth Board",
		"defaultLists": false,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for JSON body auth, got %d: %s", rr.Code, rr.Body.String())
	}
	boardID := decodeMap(t, rr)["id"].(string)

	// 12. Valid key+token via form-urlencoded body on PUT -> 200
	form := url.Values{
		"key":   {DefaultAPIKey},
		"token": {DefaultAPIToken},
		"desc":  {"Updated via form body auth"},
	}.Encode()
	rr = doReq(t, h, http.MethodPut, "/1/boards/"+boardID, "", form)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for form body auth on PUT, got %d: %s", rr.Code, rr.Body.String())
	}
	if decodeMap(t, rr)["desc"] != "Updated via form body auth" {
		t.Fatalf("expected updated board desc, got %s", rr.Body.String())
	}
}

func TestSeededCredentialsAndRevocation(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"credentials": []map[string]any{
			{
				"id":            "cred-alice",
				"key":           "alice_api_key",
				"token":         "ATTA_alice_token_01",
				"client_secret": "alice_oauth_secret",
				"owner":         "alice",
				"email":         "alice@acme.simverse",
			},
		},
		"members": []map[string]any{
			{
				"id":       "5f0000000000000000000099",
				"username": "alice",
				"fullName": "Alice Security",
				"email":    "alice@acme.simverse",
			},
		},
	})
	if err != nil {
		t.Fatalf("seed: %v", err)
	}

	// Custom credential authenticates and resolves to alice on /1/members/me.
	rr := doReq(t, h, http.MethodGet, "/1/members/me?key=alice_api_key&token=ATTA_alice_token_01", "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for seeded cred, got %d: %s", rr.Code, rr.Body.String())
	}
	me := decodeMap(t, rr)
	if me["username"] != "alice" || me["id"] != "5f0000000000000000000099" {
		t.Fatalf("expected alice member, got %v", me)
	}

	// Lookup member by ID and by username.
	rr = doReq(t, h, http.MethodGet, "/1/members/alice?key=alice_api_key&token=ATTA_alice_token_01", "", nil)
	if rr.Code != http.StatusOK || decodeMap(t, rr)["fullName"] != "Alice Security" {
		t.Fatalf("expected alice lookup by username, got %d: %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, "/1/members/5f0000000000000000000099?key=alice_api_key&token=ATTA_alice_token_01", "", nil)
	if rr.Code != http.StatusOK || decodeMap(t, rr)["username"] != "alice" {
		t.Fatalf("expected alice lookup by ID, got %d: %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, "/1/members/nonexistent?key=alice_api_key&token=ATTA_alice_token_01", "", nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown member, got %d", rr.Code)
	}

	// Revoke token via DELETE /1/tokens/{token}.
	rr = doReq(t, h, http.MethodDelete, "/1/tokens/ATTA_alice_token_01?key=alice_api_key&token=ATTA_alice_token_01", "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 revoking token, got %d: %s", rr.Code, rr.Body.String())
	}

	// Revoked token is immediately rejected with 401 invalid token.
	rr = doReq(t, h, http.MethodGet, "/1/members/me?key=alice_api_key&token=ATTA_alice_token_01", "", nil)
	assertUnauthorized(t, rr, "invalid token")
}

func TestBoardsListsLabelsAndMembersBoards(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()

	// Creating a board without name fails with 400.
	rr := doReq(t, h, http.MethodPost, withDefaultQueryAuth("/1/boards"), "", map[string]any{})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing board name, got %d", rr.Code)
	}

	// Create board with defaultLists=true & defaultLabels=true.
	rr = doReq(t, h, http.MethodPost, withDefaultQueryAuth("/1/boards?name=Incident+Response&desc=SOC+tracking"), "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("create board failed: %d %s", rr.Code, rr.Body.String())
	}
	board := decodeMap(t, rr)
	boardID := board["id"].(string)
	if board["name"] != "Incident Response" || board["desc"] != "SOC tracking" {
		t.Fatalf("unexpected board fields: %v", board)
	}

	// Verify GET /1/boards and GET /1/members/me/boards.
	rr = doReq(t, h, http.MethodGet, withDefaultQueryAuth("/1/boards"), "", nil)
	if rr.Code != http.StatusOK || len(decodeSlice(t, rr)) != 1 {
		t.Fatalf("expected 1 board in GET /1/boards, got %d: %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, withDefaultQueryAuth("/1/members/me/boards"), "", nil)
	if rr.Code != http.StatusOK || len(decodeSlice(t, rr)) != 1 {
		t.Fatalf("expected 1 board in GET /1/members/me/boards, got %d: %s", rr.Code, rr.Body.String())
	}

	// Verify default lists (To Do, Doing, Done) and default labels (6 colors).
	rr = doReq(t, h, http.MethodGet, withDefaultQueryAuth("/1/boards/"+boardID+"/lists"), "", nil)
	lists := decodeSlice(t, rr)
	if len(lists) != 3 {
		t.Fatalf("expected 3 default lists, got %d", len(lists))
	}
	rr = doReq(t, h, http.MethodGet, withDefaultQueryAuth("/1/boards/"+boardID+"/labels"), "", nil)
	labels := decodeSlice(t, rr)
	if len(labels) != 6 {
		t.Fatalf("expected 6 default labels, got %d", len(labels))
	}

	// Create custom label on board.
	rr = doReq(t, h, http.MethodPost, withDefaultQueryAuth("/1/boards/"+boardID+"/labels"), "", map[string]any{
		"name":  "P1-Critical",
		"color": "red",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create label failed: %d %s", rr.Code, rr.Body.String())
	}
	lbl := decodeMap(t, rr)
	if lbl["name"] != "P1-Critical" || lbl["color"] != "red" {
		t.Fatalf("unexpected label: %v", lbl)
	}

	// Create list via POST /1/boards/{id}/lists and via POST /1/lists.
	rr = doReq(t, h, http.MethodPost, withDefaultQueryAuth("/1/boards/"+boardID+"/lists"), "", map[string]any{
		"name": "Triage",
		"pos":  "top",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /1/boards/{id}/lists failed: %d %s", rr.Code, rr.Body.String())
	}
	triageID := decodeMap(t, rr)["id"].(string)

	rr = doReq(t, h, http.MethodPost, withDefaultQueryAuth("/1/lists"), "", map[string]any{
		"name":    "Postmortem",
		"idBoard": boardID,
		"pos":     "bottom",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /1/lists failed: %d %s", rr.Code, rr.Body.String())
	}
	postmortemID := decodeMap(t, rr)["id"].(string)

	// GET & PUT /1/lists/{id}
	rr = doReq(t, h, http.MethodGet, withDefaultQueryAuth("/1/lists/"+triageID), "", nil)
	if rr.Code != http.StatusOK || decodeMap(t, rr)["name"] != "Triage" {
		t.Fatalf("GET list failed: %d %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodPut, withDefaultQueryAuth("/1/lists/"+triageID), "", map[string]any{
		"name": "Incoming Triage",
	})
	if rr.Code != http.StatusOK || decodeMap(t, rr)["name"] != "Incoming Triage" {
		t.Fatalf("PUT list failed: %d %s", rr.Code, rr.Body.String())
	}

	// Archive list via PUT /1/lists/{id}/closed?value=true
	rr = doReq(t, h, http.MethodPut, withDefaultQueryAuth("/1/lists/"+postmortemID+"/closed?value=true"), "", nil)
	if rr.Code != http.StatusOK || decodeMap(t, rr)["closed"] != true {
		t.Fatalf("archive list failed: %d %s", rr.Code, rr.Body.String())
	}

	// Verify open vs all vs closed list filtering.
	rr = doReq(t, h, http.MethodGet, withDefaultQueryAuth("/1/boards/"+boardID+"/lists?filter=open"), "", nil)
	if len(decodeSlice(t, rr)) != 4 {
		t.Fatalf("expected 4 open lists, got %d", len(decodeSlice(t, rr)))
	}
	rr = doReq(t, h, http.MethodGet, withDefaultQueryAuth("/1/boards/"+boardID+"/lists?filter=closed"), "", nil)
	if len(decodeSlice(t, rr)) != 1 {
		t.Fatalf("expected 1 closed list, got %d", len(decodeSlice(t, rr)))
	}
	rr = doReq(t, h, http.MethodGet, withDefaultQueryAuth("/1/boards/"+boardID+"/lists?filter=all"), "", nil)
	if len(decodeSlice(t, rr)) != 5 {
		t.Fatalf("expected 5 total lists, got %d", len(decodeSlice(t, rr)))
	}

	// Update and delete board.
	rr = doReq(t, h, http.MethodPut, withDefaultQueryAuth("/1/boards/"+boardID), "", map[string]any{
		"name":   "IR Board Renamed",
		"closed": true,
	})
	if rr.Code != http.StatusOK || decodeMap(t, rr)["name"] != "IR Board Renamed" || decodeMap(t, rr)["closed"] != true {
		t.Fatalf("PUT board failed: %d %s", rr.Code, rr.Body.String())
	}

	rr = doReq(t, h, http.MethodDelete, withDefaultQueryAuth("/1/boards/"+boardID), "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("DELETE board failed: %d %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, withDefaultQueryAuth("/1/boards/"+boardID), "", nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after deleting board, got %d", rr.Code)
	}
}

func TestCardsChecklistsCommentsLabelsAndSearch(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()

	// Setup board with two lists and two labels.
	rr := doReq(t, h, http.MethodPost, "/1/boards", defaultOAuthHeader(), map[string]any{
		"name":          "Platform Engineering",
		"desc":          "Core reliability and networking",
		"defaultLists":  false,
		"defaultLabels": false,
	})
	boardID := decodeMap(t, rr)["id"].(string)

	rr = doReq(t, h, http.MethodPost, "/1/boards/"+boardID+"/lists", defaultOAuthHeader(), map[string]any{"name": "Backlog", "pos": 100})
	listBacklog := decodeMap(t, rr)["id"].(string)
	rr = doReq(t, h, http.MethodPost, "/1/boards/"+boardID+"/lists", defaultOAuthHeader(), map[string]any{"name": "In Progress", "pos": 200})
	listInProgress := decodeMap(t, rr)["id"].(string)

	rr = doReq(t, h, http.MethodPost, "/1/boards/"+boardID+"/labels", defaultOAuthHeader(), map[string]any{"name": "security", "color": "red"})
	labelSec := decodeMap(t, rr)["id"].(string)
	rr = doReq(t, h, http.MethodPost, "/1/boards/"+boardID+"/labels", defaultOAuthHeader(), map[string]any{"name": "networking", "color": "blue"})
	labelNet := decodeMap(t, rr)["id"].(string)

	// Missing idList -> 400.
	rr = doReq(t, h, http.MethodPost, "/1/cards", defaultOAuthHeader(), map[string]any{"name": "Orphan"})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing idList, got %d", rr.Code)
	}

	// Create card 1 via query parameters.
	qPath := fmt.Sprintf("/1/cards?idList=%s&name=%s&desc=%s&due=%s&idMembers=%s&idLabels=%s&pos=top",
		listBacklog,
		url.QueryEscape("Rotate WireGuard keys"),
		url.QueryEscape("Quarterly rotation across edge gateways"),
		url.QueryEscape("2026-12-31T23:59:59.000Z"),
		DefaultMemberID,
		labelSec,
	)
	rr = doReq(t, h, http.MethodPost, withDefaultQueryAuth(qPath), "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("create card via query failed: %d %s", rr.Code, rr.Body.String())
	}
	card1 := decodeMap(t, rr)
	card1ID := card1["id"].(string)
	if card1["idList"] != listBacklog || card1["idBoard"] != boardID || card1["name"] != "Rotate WireGuard keys" {
		t.Fatalf("unexpected card1: %v", card1)
	}
	if card1["due"] != "2026-12-31T23:59:59.000Z" {
		t.Fatalf("expected due date preserved, got %v", card1["due"])
	}

	// Create card 2 via JSON body.
	rr = doReq(t, h, http.MethodPost, "/1/cards", defaultOAuthHeader(), map[string]any{
		"idList":    listBacklog,
		"name":      "Audit TLS certificates",
		"desc":      "Verify internal CA chain",
		"pos":       "bottom",
		"idMembers": []string{DefaultMemberID},
		"idLabels":  []string{labelSec},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create card via JSON failed: %d %s", rr.Code, rr.Body.String())
	}
	card2ID := decodeMap(t, rr)["id"].(string)

	// Verify list & board card listings.
	rr = doReq(t, h, http.MethodGet, "/1/lists/"+listBacklog+"/cards", defaultOAuthHeader(), nil)
	if len(decodeSlice(t, rr)) != 2 {
		t.Fatalf("expected 2 cards in Backlog, got %s", rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, "/1/boards/"+boardID+"/cards", defaultOAuthHeader(), nil)
	if len(decodeSlice(t, rr)) != 2 {
		t.Fatalf("expected 2 cards on board, got %s", rr.Body.String())
	}

	// Add second label via POST /1/cards/{id}/idLabels.
	rr = doReq(t, h, http.MethodPost, "/1/cards/"+card1ID+"/idLabels", defaultOAuthHeader(), map[string]any{
		"value": labelNet,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("add card label failed: %d %s", rr.Code, rr.Body.String())
	}
	var labelIDs []string
	if err := json.Unmarshal(rr.Body.Bytes(), &labelIDs); err != nil || len(labelIDs) != 2 {
		t.Fatalf("expected 2 label IDs, got %s", rr.Body.String())
	}

	// Move card 1 from Backlog -> In Progress via PUT /1/cards/{id}.
	rr = doReq(t, h, http.MethodPut, "/1/cards/"+card1ID, defaultOAuthHeader(), map[string]any{
		"idList": listInProgress,
	})
	if rr.Code != http.StatusOK || decodeMap(t, rr)["idList"] != listInProgress {
		t.Fatalf("move card failed: %d %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, "/1/lists/"+listBacklog+"/cards", defaultOAuthHeader(), nil)
	if len(decodeSlice(t, rr)) != 1 {
		t.Fatalf("expected 1 card remaining in Backlog")
	}
	rr = doReq(t, h, http.MethodGet, "/1/lists/"+listInProgress+"/cards", defaultOAuthHeader(), nil)
	if len(decodeSlice(t, rr)) != 1 {
		t.Fatalf("expected 1 card in In Progress")
	}

	// Archive card 2 via PUT /1/cards/{id} with closed=true.
	rr = doReq(t, h, http.MethodPut, "/1/cards/"+card2ID, defaultOAuthHeader(), map[string]any{"closed": true})
	if rr.Code != http.StatusOK || decodeMap(t, rr)["closed"] != true {
		t.Fatalf("archive card failed: %d %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, "/1/boards/"+boardID+"/cards?filter=open", defaultOAuthHeader(), nil)
	if len(decodeSlice(t, rr)) != 1 {
		t.Fatalf("expected 1 open card on board")
	}
	rr = doReq(t, h, http.MethodGet, "/1/boards/"+boardID+"/cards?filter=closed", defaultOAuthHeader(), nil)
	if len(decodeSlice(t, rr)) != 1 {
		t.Fatalf("expected 1 closed card on board")
	}

	// Create checklist on card 1 and add checkItem.
	rr = doReq(t, h, http.MethodPost, "/1/cards/"+card1ID+"/checklists", defaultOAuthHeader(), map[string]any{
		"name": "Rotation Steps",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create checklist failed: %d %s", rr.Code, rr.Body.String())
	}
	checklistID := decodeMap(t, rr)["id"].(string)

	rr = doReq(t, h, http.MethodPost, "/1/checklists/"+checklistID+"/checkItems", defaultOAuthHeader(), map[string]any{
		"name": "Generate new keypair",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create checkItem failed: %d %s", rr.Code, rr.Body.String())
	}
	checkItemID := decodeMap(t, rr)["id"].(string)

	// Mark checkItem complete via PUT /1/cards/{id}/checkItem/{idCheckItem}.
	rr = doReq(t, h, http.MethodPut, "/1/cards/"+card1ID+"/checkItem/"+checkItemID, defaultOAuthHeader(), map[string]any{
		"state": "complete",
	})
	if rr.Code != http.StatusOK || decodeMap(t, rr)["state"] != "complete" {
		t.Fatalf("complete checkItem failed: %d %s", rr.Code, rr.Body.String())
	}

	// Invalid checkItem state -> 400.
	rr = doReq(t, h, http.MethodPut, "/1/cards/"+card1ID+"/checkItem/"+checkItemID, defaultOAuthHeader(), map[string]any{
		"state": "bogus",
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid checkItem state, got %d", rr.Code)
	}

	// Toggle back to incomplete.
	rr = doReq(t, h, http.MethodPut, "/1/cards/"+card1ID+"/checkItem/"+checkItemID+"?state=incomplete", defaultOAuthHeader(), nil)
	if rr.Code != http.StatusOK || decodeMap(t, rr)["state"] != "incomplete" {
		t.Fatalf("incomplete checkItem failed: %d %s", rr.Code, rr.Body.String())
	}

	// GET /1/cards/{id}/checklists verifies checkItem persisted.
	rr = doReq(t, h, http.MethodGet, "/1/cards/"+card1ID+"/checklists", defaultOAuthHeader(), nil)
	cls := decodeSlice(t, rr)
	if len(cls) != 1 {
		t.Fatalf("expected 1 checklist, got %d", len(cls))
	}

	// Add comment via POST /1/cards/{id}/actions/comments.
	rr = doReq(t, h, http.MethodPost, "/1/cards/"+card1ID+"/actions/comments", defaultOAuthHeader(), map[string]any{
		"text": "Verified gateway failover before rotating keys.",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("add comment failed: %d %s", rr.Code, rr.Body.String())
	}
	commentAct := decodeMap(t, rr)
	if commentAct["type"] != "commentCard" {
		t.Fatalf("expected commentCard action, got %v", commentAct["type"])
	}

	// Empty comment text -> 400.
	rr = doReq(t, h, http.MethodPost, "/1/cards/"+card1ID+"/actions/comments", defaultOAuthHeader(), map[string]any{})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty comment text, got %d", rr.Code)
	}

	// GET /1/cards/{id}/actions (all & filtered by commentCard).
	rr = doReq(t, h, http.MethodGet, "/1/cards/"+card1ID+"/actions?filter=commentCard", defaultOAuthHeader(), nil)
	commentActions := decodeSlice(t, rr)
	if len(commentActions) != 1 {
		t.Fatalf("expected 1 commentCard action, got %d", len(commentActions))
	}
	rr = doReq(t, h, http.MethodGet, "/1/cards/"+card1ID+"/actions", defaultOAuthHeader(), nil)
	if len(decodeSlice(t, rr)) < 4 {
		t.Fatalf("expected multiple actions on card1, got %d", len(decodeSlice(t, rr)))
	}

	// Search: GET /1/search?query=...
	rr = doReq(t, h, http.MethodGet, "/1/search?query=WireGuard", defaultOAuthHeader(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("search failed: %d %s", rr.Code, rr.Body.String())
	}
	sr := decodeMap(t, rr)
	srCards := sr["cards"].([]any)
	srBoards := sr["boards"].([]any)
	if len(srCards) != 1 || len(srBoards) != 0 {
		t.Fatalf("expected 1 card and 0 boards for 'WireGuard', got cards=%d boards=%d", len(srCards), len(srBoards))
	}

	// Search matching board name.
	rr = doReq(t, h, http.MethodGet, "/1/search?query=Platform", defaultOAuthHeader(), nil)
	sr = decodeMap(t, rr)
	if len(sr["boards"].([]any)) != 1 {
		t.Fatalf("expected 1 board matching 'Platform', got %v", sr["boards"])
	}

	// Search with is:archived modifier matches only card 2.
	rr = doReq(t, h, http.MethodGet, "/1/search?query="+url.QueryEscape("is:archived TLS"), defaultOAuthHeader(), nil)
	sr = decodeMap(t, rr)
	if len(sr["cards"].([]any)) != 1 {
		t.Fatalf("expected 1 archived card matching TLS, got %v", sr["cards"])
	}

	// Search without query -> 400.
	rr = doReq(t, h, http.MethodGet, "/1/search", defaultOAuthHeader(), nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing query, got %d", rr.Code)
	}

	// Delete card 2 and verify 404.
	rr = doReq(t, h, http.MethodDelete, "/1/cards/"+card2ID, defaultOAuthHeader(), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete card failed: %d %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, "/1/cards/"+card2ID, defaultOAuthHeader(), nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete card, got %d", rr.Code)
	}
}

func TestWebhooksValidationAndSignedDelivery(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()

	// Create board + list.
	rr := doReq(t, h, http.MethodPost, withDefaultQueryAuth("/1/boards?name=Webhook+Board&defaultLists=false"), "", nil)
	boardID := decodeMap(t, rr)["id"].(string)
	rr = doReq(t, h, http.MethodPost, withDefaultQueryAuth("/1/boards/"+boardID+"/lists?name=Queue"), "", nil)
	listID := decodeMap(t, rr)["id"].(string)

	// Invalid callbackURL -> 400.
	rr = doReq(t, h, http.MethodPost, withDefaultQueryAuth("/1/webhooks"), "", map[string]any{
		"callbackURL": "not-a-url",
		"idModel":     boardID,
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid callbackURL, got %d", rr.Code)
	}

	// Non-existent idModel -> 400.
	rr = doReq(t, h, http.MethodPost, withDefaultQueryAuth("/1/webhooks"), "", map[string]any{
		"callbackURL": "https://hooks.acme.simverse/trello",
		"idModel":     "000000000000000000000000",
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for nonexistent idModel, got %d", rr.Code)
	}

	// Spin up a real webhook receiver server.
	type receivedEvent struct {
		body []byte
		sig  string
	}
	var mu sync.Mutex
	var received []receivedEvent
	notify := make(chan struct{}, 10)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, receivedEvent{
			body: body,
			sig:  r.Header.Get("X-Trello-Webhook"),
		})
		mu.Unlock()
		select {
		case notify <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	callbackURL := srv.URL + "/trello/hook"

	// Register webhook watching the board.
	rr = doReq(t, h, http.MethodPost, withDefaultQueryAuth("/1/webhooks"), "", map[string]any{
		"description": "Board activity watcher",
		"callbackURL": callbackURL,
		"idModel":     boardID,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("register webhook failed: %d %s", rr.Code, rr.Body.String())
	}
	hook := decodeMap(t, rr)
	hookID := hook["id"].(string)
	if hook["callbackURL"] != callbackURL || hook["idModel"] != boardID || hook["active"] != true {
		t.Fatalf("unexpected webhook object: %v", hook)
	}

	// GET /1/webhooks/{id}
	rr = doReq(t, h, http.MethodGet, withDefaultQueryAuth("/1/webhooks/"+hookID), "", nil)
	if rr.Code != http.StatusOK || decodeMap(t, rr)["description"] != "Board activity watcher" {
		t.Fatalf("GET webhook failed: %d %s", rr.Code, rr.Body.String())
	}

	// Trigger event: create a card on the watched board.
	rr = doReq(t, h, http.MethodPost, withDefaultQueryAuth("/1/cards"), "", map[string]any{
		"idList": listID,
		"name":   "Trigger webhook event",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create card failed: %d %s", rr.Code, rr.Body.String())
	}

	select {
	case <-notify:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for outbound Trello webhook")
	}

	mu.Lock()
	if len(received) == 0 {
		mu.Unlock()
		t.Fatalf("expected at least 1 webhook delivery")
	}
	ev := received[0]
	mu.Unlock()

	// Independently compute base64(HMAC-SHA1(DefaultAPISecret, body + callbackURL)).
	mac := hmac.New(sha1.New, []byte(DefaultAPISecret))
	_, _ = mac.Write(ev.body)
	_, _ = mac.Write([]byte(callbackURL))
	wantSig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if ev.sig != wantSig {
		t.Fatalf("X-Trello-Webhook mismatch: got %q, want %q", ev.sig, wantSig)
	}

	var payload map[string]any
	if err := json.Unmarshal(ev.body, &payload); err != nil {
		t.Fatalf("decode webhook payload: %v", err)
	}
	actObj := payload["action"].(map[string]any)
	if actObj["type"] != "createCard" {
		t.Fatalf("expected createCard action in webhook, got %v", actObj["type"])
	}
	modelObj := payload["model"].(map[string]any)
	if modelObj["id"] != boardID {
		t.Fatalf("expected board model %q, got %v", boardID, modelObj["id"])
	}

	// Delete webhook and verify 404.
	rr = doReq(t, h, http.MethodDelete, withDefaultQueryAuth("/1/webhooks/"+hookID), "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("DELETE webhook failed: %d %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, withDefaultQueryAuth("/1/webhooks/"+hookID), "", nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after deleting webhook, got %d", rr.Code)
	}
}

func TestSeedAndResetPersistence(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"boards": []map[string]any{
			{
				"id":   "650000000000000000000001",
				"name": "SOC Playbooks",
				"desc": "Seeded incident board",
				"labels": []map[string]any{
					{"id": "650000000000000000000010", "name": "urgent", "color": "red"},
				},
				"lists": []map[string]any{
					{
						"id":   "650000000000000000000020",
						"name": "Active Incidents",
						"cards": []map[string]any{
							{
								"id":       "650000000000000000000030",
								"name":     "Investigate anomalous DNS tunneling",
								"desc":     "Check egress resolver logs",
								"idLabels": []string{"650000000000000000000010"},
								"checklists": []map[string]any{
									{
										"id":   "650000000000000000000040",
										"name": "Containment",
										"checkItems": []map[string]any{
											{"id": "650000000000000000000041", "name": "Block domain", "state": "incomplete"},
										},
									},
								},
								"comments": []map[string]any{
									{"text": "Escalated to Tier 2"},
								},
							},
						},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	// Verify seeded board, card, labels, checklist, and comment.
	rr := doReq(t, h, http.MethodGet, withDefaultQueryAuth("/1/cards/650000000000000000000030"), "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected seeded card, got %d: %s", rr.Code, rr.Body.String())
	}
	card := decodeMap(t, rr)
	badges := card["badges"].(map[string]any)
	if badges["comments"].(float64) != 1 || badges["checkItems"].(float64) != 1 {
		t.Fatalf("unexpected seeded card badges: %v", badges)
	}
	if len(card["labels"].([]any)) != 1 {
		t.Fatalf("expected 1 enriched label on seeded card, got %v", card["labels"])
	}

	// Reset clears all seeded records while keeping built-in default auth functional.
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("reset failed: %v", err)
	}
	rr = doReq(t, h, http.MethodGet, withDefaultQueryAuth("/1/boards"), "", nil)
	if rr.Code != http.StatusOK || len(decodeSlice(t, rr)) != 0 {
		t.Fatalf("expected 0 boards after reset, got %d: %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, h, http.MethodGet, withDefaultQueryAuth("/1/cards/650000000000000000000030"), "", nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for seeded card after reset, got %d", rr.Code)
	}
}

func TestShortLinksTrailingSlashesAndCustomWebhookSecret(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	ctx := context.Background()

	// Seed a custom credential with a custom webhook signing secret.
	err := tw.Seed(ctx, map[string]any{
		"credentials": []map[string]any{
			{
				"key":           "custom_key_99",
				"token":         "ATTA_custom_token_99",
				"client_secret": "custom_hmac_secret_99",
				"owner":         "simverse",
			},
		},
	})
	if err != nil {
		t.Fatalf("seed: %v", err)
	}

	customAuth := `OAuth oauth_consumer_key="custom_key_99", oauth_token="ATTA_custom_token_99"`

	// Trailing slash on POST /1/boards/ works.
	rr := doReq(t, h, http.MethodPost, "/1/boards/", customAuth, map[string]any{
		"name":         "Trailing Slash Board",
		"defaultLists": false,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /1/boards/ failed: %d %s", rr.Code, rr.Body.String())
	}
	board := decodeMap(t, rr)
	boardID := board["id"].(string)
	boardShort := board["shortLink"].(string)

	// Lookup board by shortLink.
	rr = doReq(t, h, http.MethodGet, "/1/boards/"+boardShort, customAuth, nil)
	if rr.Code != http.StatusOK || decodeMap(t, rr)["id"] != boardID {
		t.Fatalf("lookup board by shortLink failed: %d %s", rr.Code, rr.Body.String())
	}

	rr = doReq(t, h, http.MethodPost, "/1/boards/"+boardID+"/lists", customAuth, map[string]any{"name": "Doing"})
	listID := decodeMap(t, rr)["id"].(string)

	// Register webhook using custom credential and verify custom secret signs X-Trello-Webhook.
	sigCh := make(chan struct {
		body []byte
		sig  string
	}, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sigCh <- struct {
			body []byte
			sig  string
		}{body: b, sig: r.Header.Get("X-Trello-Webhook")}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cbURL := srv.URL + "/events"
	rr = doReq(t, h, http.MethodPost, "/1/webhooks", customAuth, map[string]any{
		"idModel":     listID,
		"callbackURL": cbURL,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create webhook failed: %d %s", rr.Code, rr.Body.String())
	}

	// Create card on watched list and lookup card by shortLink.
	rr = doReq(t, h, http.MethodPost, "/1/cards/", customAuth, map[string]any{
		"idList": listID,
		"name":   "ShortLink Card",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create card failed: %d %s", rr.Code, rr.Body.String())
	}
	card := decodeMap(t, rr)
	cardID := card["id"].(string)
	cardShort := card["shortLink"].(string)

	rr = doReq(t, h, http.MethodGet, "/1/cards/"+cardShort, customAuth, nil)
	if rr.Code != http.StatusOK || decodeMap(t, rr)["id"] != cardID {
		t.Fatalf("lookup card by shortLink failed: %d %s", rr.Code, rr.Body.String())
	}

	select {
	case got := <-sigCh:
		want := ComputeWebhookSignature("custom_hmac_secret_99", got.body, cbURL)
		if got.sig != want {
			t.Fatalf("custom secret signature mismatch: got %q, want %q", got.sig, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for custom-signed webhook")
	}

	// Wait briefly for async delivery record write and verify WebhookDeliveries().
	deadline := time.Now().Add(2 * time.Second)
	for {
		dels, err := tw.WebhookDeliveries(ctx)
		if err != nil {
			t.Fatalf("list deliveries: %v", err)
		}
		if len(dels) > 0 && dels[0].StatusCode == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected recorded webhook delivery with status 200, got %+v", dels)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

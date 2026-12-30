package monday

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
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
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func newTestTwin(t *testing.T) (*Twin, *store.Store) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "monday.db")
	st, err := store.Open(ctx, "sqlite://"+dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return New("simverse", st), st
}

func doReq(t *testing.T, h http.Handler, method, path, authHeader string, extraHeaders map[string]string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	contentType := ""
	switch v := body.(type) {
	case nil:
	case string:
		reader = strings.NewReader(v)
		contentType = "application/x-www-form-urlencoded"
	case []byte:
		reader = bytes.NewReader(v)
		contentType = "application/json"
	default:
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(b)
		contentType = "application/json"
	}
	req := httptest.NewRequest(method, "https://api.monday.simverse"+path, reader)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func doGQL(t *testing.T, h http.Handler, authHeader, query string, vars map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	payload := map[string]any{"query": query}
	if vars != nil {
		payload["variables"] = vars
	}
	return doReq(t, h, http.MethodPost, "/v2", authHeader, nil, payload)
}

func decodeMap(t *testing.T, rr *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON (status=%d, body=%q): %v", rr.Code, rr.Body.String(), err)
	}
	return out
}

func assertAuthError(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized, got %d: %s", rr.Code, rr.Body.String())
	}
	m := decodeMap(t, rr)
	errs, ok := m["errors"].([]any)
	if !ok || len(errs) != 1 || errs[0] != "Not Authenticated" {
		t.Fatalf("expected {\"errors\":[\"Not Authenticated\"]}, got %s", rr.Body.String())
	}
}

func mustData(t *testing.T, rr *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rr.Code, rr.Body.String())
	}
	m := decodeMap(t, rr)
	if errs, hasErr := m["errors"]; hasErr && errs != nil {
		t.Fatalf("unexpected GraphQL errors: %s", rr.Body.String())
	}
	if acc, ok := m["account_id"].(float64); !ok || acc <= 0 {
		t.Fatalf("expected positive numeric account_id, got %v", m["account_id"])
	}
	data, ok := m["data"].(map[string]any)
	if !ok {
		t.Fatalf("expected data object, got %s", rr.Body.String())
	}
	return data
}

func TestIdentityAndHostnames(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "monday" {
		t.Fatalf("expected name monday, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "monday.simverse" || hosts[1] != "api.monday.simverse" {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}

	rr := doReq(t, tw.Handler(), http.MethodGet, "/health", "", nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on /health, got %d", rr.Code)
	}
	m := decodeMap(t, rr)
	if m["status"] != "ok" || m["service"] != "monday" {
		t.Fatalf("unexpected health body: %v", m)
	}
}

func TestAuthenticationAndOAuth2(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	meQuery := `{ me { id name email account { id slug } } }`

	// 1. Missing Authorization header -> 401
	assertAuthError(t, doGQL(t, h, "", meQuery, nil))
	assertAuthError(t, doReq(t, h, http.MethodGet, "/v2/file", "", nil, nil))

	// 2. Wrong schemes -> 401
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(DefaultAPIToken+":"))
	assertAuthError(t, doGQL(t, h, basic, meQuery, nil))
	assertAuthError(t, doGQL(t, h, "Token "+DefaultAPIToken, meQuery, nil))
	assertAuthError(t, doGQL(t, h, "SSWS "+DefaultAPIToken, meQuery, nil))

	// 3. Unknown token (raw and Bearer) -> 401
	assertAuthError(t, doGQL(t, h, "eyJhbGci.invalid_token", meQuery, nil))
	assertAuthError(t, doGQL(t, h, "Bearer eyJhbGci.invalid_token", meQuery, nil))

	// 4. Valid default raw API token -> 200
	rr := doGQL(t, h, DefaultAPIToken, meQuery, nil)
	m := decodeMap(t, rr)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	if int64(m["account_id"].(float64)) != DefaultAccountID {
		t.Fatalf("expected account_id %d, got %v", DefaultAccountID, m["account_id"])
	}
	me := m["data"].(map[string]any)["me"].(map[string]any)
	if me["id"] != DefaultUserID || me["name"] != DefaultUserName || me["email"] != DefaultUserEmail {
		t.Fatalf("unexpected me response: %v", me)
	}

	// 5. Valid default token via Authorization: Bearer <token> -> 200
	data := mustData(t, doGQL(t, h, "Bearer "+DefaultAPIToken, meQuery, nil))
	if data["me"].(map[string]any)["email"] != DefaultUserEmail {
		t.Fatalf("unexpected me with Bearer: %v", data)
	}

	// 6. OAuth2 client_credentials exchange -> usable access_token + refresh_token
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {DefaultOAuthClientSecret},
	}.Encode()
	tokRR := doReq(t, h, http.MethodPost, "/oauth2/token", "", nil, form)
	if tokRR.Code != http.StatusOK {
		t.Fatalf("expected 200 from /oauth2/token, got %d: %s", tokRR.Code, tokRR.Body.String())
	}
	tokResp := decodeMap(t, tokRR)
	accessToken, _ := tokResp["access_token"].(string)
	refreshToken, _ := tokResp["refresh_token"].(string)
	if accessToken == "" || refreshToken == "" {
		t.Fatalf("expected access_token and refresh_token, got %v", tokResp)
	}
	// Access token works with Bearer and raw header.
	mustData(t, doGQL(t, h, "Bearer "+accessToken, meQuery, nil))
	mustData(t, doGQL(t, h, accessToken, meQuery, nil))

	// Refresh token grant issues a new access token.
	refForm := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
	}.Encode()
	refRR := doReq(t, h, http.MethodPost, "/oauth2/token", "", nil, refForm)
	if refRR.Code != http.StatusOK {
		t.Fatalf("expected 200 on refresh_token grant, got %d: %s", refRR.Code, refRR.Body.String())
	}
	refAccess, _ := decodeMap(t, refRR)["access_token"].(string)
	mustData(t, doGQL(t, h, "Bearer "+refAccess, meQuery, nil))

	// 7. Seeded custom credential + expired credential + revocation
	ctx := context.Background()
	err := tw.Seed(ctx, map[string]any{
		"tokens": []map[string]any{
			{
				"id":        "tok-custom",
				"token":     "eyJhbGci.custom_ops_token",
				"owner":     "Ops Bot",
				"email":     "ops@acme.simverse",
				"tenant_id": "200002",
				"metadata":  map[string]string{"user_id": "2002"},
			},
			{
				"id":         "tok-expired",
				"token":      "eyJhbGci.expired_token",
				"owner":      "Expired User",
				"expires_at": time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339),
			},
		},
	})
	if err != nil {
		t.Fatalf("seed custom tokens: %v", err)
	}

	customRR := doGQL(t, h, "eyJhbGci.custom_ops_token", meQuery, nil)
	customMap := decodeMap(t, customRR)
	if int64(customMap["account_id"].(float64)) != 200002 {
		t.Fatalf("expected custom account_id 200002, got %v", customMap["account_id"])
	}
	customMe := customMap["data"].(map[string]any)["me"].(map[string]any)
	if customMe["id"] != "2002" || customMe["name"] != "Ops Bot" || customMe["email"] != "ops@acme.simverse" {
		t.Fatalf("unexpected custom me: %v", customMe)
	}

	// Expired token -> 401
	assertAuthError(t, doGQL(t, h, "eyJhbGci.expired_token", meQuery, nil))

	// Revoke custom token -> 401
	if revoked, err := tw.auth.RevokeByToken(ctx, "eyJhbGci.custom_ops_token"); err != nil || !revoked {
		t.Fatalf("expected revoke to succeed, revoked=%v err=%v", revoked, err)
	}
	assertAuthError(t, doGQL(t, h, "eyJhbGci.custom_ops_token", meQuery, nil))

	// 8. Method not allowed on GET /v2 & 404 on unknown route
	if rr := doReq(t, h, http.MethodGet, "/v2", DefaultAPIToken, nil, nil); rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /v2, got %d", rr.Code)
	}
	if rr := doReq(t, h, http.MethodGet, "/unknown", DefaultAPIToken, nil, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on /unknown, got %d", rr.Code)
	}
}

func TestGraphQLProtocolAndFeatures(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()

	// API-Version header echoed back.
	rr := doReq(t, h, http.MethodPost, "/v2", DefaultAPIToken, map[string]string{"API-Version": "2024-10"}, map[string]any{
		"query": `{ me { id } }`,
	})
	if rr.Code != http.StatusOK || rr.Header().Get("API-Version") != "2024-10" {
		t.Fatalf("expected API-Version 2024-10, got status=%d header=%q", rr.Code, rr.Header().Get("API-Version"))
	}

	// Malformed JSON -> 400
	badJSON := doReq(t, h, http.MethodPost, "/v2", DefaultAPIToken, nil, []byte(`{"query":`))
	if badJSON.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed JSON, got %d", badJSON.Code)
	}

	// Empty query -> 400
	emptyQ := doReq(t, h, http.MethodPost, "/v2", DefaultAPIToken, nil, map[string]any{"query": "   "})
	if emptyQ.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty query, got %d", emptyQ.Code)
	}

	// GraphQL syntax error -> 200 with errors
	synRR := doGQL(t, h, DefaultAPIToken, `{ me { id `, nil)
	if synRR.Code != http.StatusOK {
		t.Fatalf("expected 200 for GraphQL parse error, got %d", synRR.Code)
	}
	synMap := decodeMap(t, synRR)
	if errs, ok := synMap["errors"].([]any); !ok || len(errs) == 0 {
		t.Fatalf("expected GraphQL parse errors, got %s", synRR.Body.String())
	}

	// Named operations, aliases, fragments, comments, and @include/@skip directives
	multiDoc := `
		# First operation
		fragment UserBasic on User {
			id
			name
		}
		query GetMe($withEmail: Boolean = true) {
			currentUser: me {
				...UserBasic
				email @include(if: $withEmail)
				title @skip(if: true)
			}
		}
		query GetWorkspaces {
			workspaces { id name }
		}
	`
	opRR := doReq(t, h, http.MethodPost, "/v2", DefaultAPIToken, nil, map[string]any{
		"query":         multiDoc,
		"operationName": "GetMe",
	})
	opData := mustData(t, opRR)
	cu := opData["currentUser"].(map[string]any)
	if cu["id"] != DefaultUserID || cu["email"] != DefaultUserEmail {
		t.Fatalf("unexpected aliased fragment result: %v", cu)
	}
	if _, hasTitle := cu["title"]; hasTitle {
		t.Fatalf("expected title to be skipped via @skip(if: true), got %v", cu)
	}

	// Unknown query field returns GraphQL error
	unkRR := doGQL(t, h, DefaultAPIToken, `{ nonexistent_field { id } }`, nil)
	unkMap := decodeMap(t, unkRR)
	if errs, ok := unkMap["errors"].([]any); !ok || len(errs) == 0 {
		t.Fatalf("expected error for unknown field, got %s", unkRR.Body.String())
	}
}

func TestWorkspacesBoardsGroupsColumnsAndItemsLifecycle(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()

	// 1. Create workspace and query workspaces
	wsData := mustData(t, doGQL(t, h, DefaultAPIToken, `
		mutation {
			create_workspace(name: "Engineering", kind: open, description: "Core eng") {
				id
				name
				kind
			}
		}
	`, nil))
	ws := wsData["create_workspace"].(map[string]any)
	wsID := ws["id"].(string)
	if ws["name"] != "Engineering" || ws["kind"] != "open" {
		t.Fatalf("unexpected workspace: %v", ws)
	}

	wsListData := mustData(t, doGQL(t, h, DefaultAPIToken, `{ workspaces { id name kind } }`, nil))
	wsList := wsListData["workspaces"].([]any)
	if len(wsList) != 1 || wsList[0].(map[string]any)["id"] != wsID {
		t.Fatalf("unexpected workspaces list: %v", wsList)
	}

	// 2. Create board in workspace using variables
	boardData := mustData(t, doGQL(t, h, DefaultAPIToken, `
		mutation CreateBoard($name: String!, $wsId: ID!) {
			create_board(board_name: $name, board_kind: private, workspace_id: $wsId) {
				id
				name
				board_kind
				workspace_id
				columns { id title type }
				groups { id title }
			}
		}
	`, map[string]any{
		"name": "Q1 Roadmap",
		"wsId": wsID,
	}))
	board := boardData["create_board"].(map[string]any)
	boardID := board["id"].(string)
	if board["name"] != "Q1 Roadmap" || board["board_kind"] != "private" || board["workspace_id"] != wsID {
		t.Fatalf("unexpected board: %v", board)
	}

	// 3. Create group and custom columns
	grpData := mustData(t, doGQL(t, h, DefaultAPIToken, `
		mutation($boardId: ID!) {
			create_group(board_id: $boardId, group_name: "In Progress") {
				id
				title
			}
		}
	`, map[string]any{"boardId": boardID}))
	grp := grpData["create_group"].(map[string]any)
	grpID := grp["id"].(string)
	if grpID != "in_progress" || grp["title"] != "In Progress" {
		t.Fatalf("unexpected group: %v", grp)
	}

	colData := mustData(t, doGQL(t, h, DefaultAPIToken, `
		mutation($boardId: ID!) {
			c1: create_column(board_id: $boardId, title: "Priority", column_type: status) {
				id
				title
				type
			}
			c2: create_column(board_id: $boardId, title: "Owner Notes", column_type: text) {
				id
				title
				type
			}
			c3: create_column(board_id: $boardId, title: "Story Points", column_type: numbers) {
				id
				title
				type
			}
		}
	`, map[string]any{"boardId": boardID}))
	priorityColID := colData["c1"].(map[string]any)["id"].(string)
	notesColID := colData["c2"].(map[string]any)["id"].(string)
	pointsColID := colData["c3"].(map[string]any)["id"].(string)
	if priorityColID != "priority" || notesColID != "owner_notes" || pointsColID != "story_points" {
		t.Fatalf("unexpected column IDs: %v", colData)
	}

	// 4. Create 3 items (1 in default group, 2 in "in_progress")
	createItemQ := `
		mutation CreateItem($boardId: ID!, $groupId: String, $name: String!, $vals: JSON) {
			create_item(board_id: $boardId, group_id: $groupId, item_name: $name, column_values: $vals) {
				id
				name
				state
				group { id title }
				column_values { id text value type }
			}
		}
	`
	i1 := mustData(t, doGQL(t, h, DefaultAPIToken, createItemQ, map[string]any{
		"boardId": boardID,
		"name":    "Rotate TLS certs",
		"vals":    `{"status":"Working on it","priority":"High","owner_notes":"Check CA chain","story_points":"5"}`,
	}))["create_item"].(map[string]any)
	item1ID := i1["id"].(string)
	if i1["group"].(map[string]any)["id"] != "topics" {
		t.Fatalf("expected default group topics, got %v", i1["group"])
	}

	i2 := mustData(t, doGQL(t, h, DefaultAPIToken, createItemQ, map[string]any{
		"boardId": boardID,
		"groupId": grpID,
		"name":    "Audit RBAC rules",
		"vals":    `{"status":"Done","priority":"High","owner_notes":"Completed review","story_points":"3"}`,
	}))["create_item"].(map[string]any)
	item2ID := i2["id"].(string)

	i3 := mustData(t, doGQL(t, h, DefaultAPIToken, createItemQ, map[string]any{
		"boardId": boardID,
		"groupId": grpID,
		"name":    "Upgrade DNS resolver",
		"vals":    `{"status":"Stuck","priority":"Low","story_points":"8"}`,
	}))["create_item"].(map[string]any)
	item3ID := i3["id"].(string)

	// 5. Update single column via change_simple_column_value
	mustData(t, doGQL(t, h, DefaultAPIToken, `
		mutation($b: ID!, $i: ID!) {
			change_simple_column_value(board_id: $b, item_id: $i, column_id: "status", value: "Done") {
				id
				column_values(ids: ["status"]) { id text value type }
			}
		}
	`, map[string]any{"b": boardID, "i": item1ID}))

	// 6. Update multiple columns via change_multiple_column_values
	mcData := mustData(t, doGQL(t, h, DefaultAPIToken, `
		mutation($b: ID!, $i: ID!, $vals: JSON!) {
			change_multiple_column_values(board_id: $b, item_id: $i, column_values: $vals) {
				id
				column_values(ids: ["owner_notes", "story_points"]) { id text value type }
			}
		}
	`, map[string]any{
		"b":    boardID,
		"i":    item1ID,
		"vals": `{"owner_notes":"Certs rotated","story_points":"8"}`,
	}))
	mcCVs := mcData["change_multiple_column_values"].(map[string]any)["column_values"].([]any)
	if len(mcCVs) != 2 || mcCVs[0].(map[string]any)["text"] != "Certs rotated" || mcCVs[1].(map[string]any)["text"] != "8" {
		t.Fatalf("unexpected updated column_values: %v", mcCVs)
	}

	// Invalid column ID in change_multiple_column_values returns error without partial write
	badColRR := doGQL(t, h, DefaultAPIToken, `
		mutation($b: ID!, $i: ID!) {
			change_multiple_column_values(board_id: $b, item_id: $i, column_values: "{\"nonexistent\":\"x\"}") { id }
		}
	`, map[string]any{"b": boardID, "i": item1ID})
	if errs, ok := decodeMap(t, badColRR)["errors"].([]any); !ok || len(errs) == 0 {
		t.Fatalf("expected GraphQL error for invalid column ID")
	}

	// 7. Move item 1 to "in_progress" group
	mvData := mustData(t, doGQL(t, h, DefaultAPIToken, `
		mutation($i: ID!, $g: String!) {
			move_item_to_group(item_id: $i, group_id: $g) {
				id
				group { id title }
			}
		}
	`, map[string]any{"i": item1ID, "g": grpID}))
	if mvData["move_item_to_group"].(map[string]any)["group"].(map[string]any)["id"] != grpID {
		t.Fatalf("expected moved group %s, got %v", grpID, mvData)
	}

	// 8. Create an update on item 1
	updData := mustData(t, doGQL(t, h, DefaultAPIToken, `
		mutation($i: ID!) {
			create_update(item_id: $i, body: "<p>Verified in staging</p>") {
				id
				body
				text_body
				item_id
			}
		}
	`, map[string]any{"i": item1ID}))
	upd := updData["create_update"].(map[string]any)
	if upd["body"] != "<p>Verified in staging</p>" || upd["text_body"] != "Verified in staging" {
		t.Fatalf("unexpected update: %v", upd)
	}

	// 9. Query boards with items_page cursor pagination (limit: 2 -> 2 items + cursor -> 1 item + null cursor)
	page1Data := mustData(t, doGQL(t, h, DefaultAPIToken, `
		query($ids: [ID!]) {
			boards(ids: $ids, limit: 5) {
				id
				name
				board_kind
				workspace_id
				items_page(limit: 2) {
					cursor
					items {
						id
						name
						state
						group { id title }
						column_values { id text value type }
						updates { id body }
					}
				}
			}
		}
	`, map[string]any{"ids": []string{boardID}}))
	boards := page1Data["boards"].([]any)
	if len(boards) != 1 {
		t.Fatalf("expected 1 board, got %d", len(boards))
	}
	ip1 := boards[0].(map[string]any)["items_page"].(map[string]any)
	page1Items := ip1["items"].([]any)
	cursor1, _ := ip1["cursor"].(string)
	if len(page1Items) != 2 || cursor1 == "" {
		t.Fatalf("expected 2 items + non-empty cursor, got len=%d cursor=%q", len(page1Items), cursor1)
	}
	// Verify item 1 carries its update.
	item1Upds := page1Items[0].(map[string]any)["updates"].([]any)
	if len(item1Upds) != 1 || item1Upds[0].(map[string]any)["body"] != "<p>Verified in staging</p>" {
		t.Fatalf("expected update on item 1, got %v", item1Upds)
	}

	// Fetch second page via next_items_page
	page2Data := mustData(t, doGQL(t, h, DefaultAPIToken, `
		query($cur: String!) {
			next_items_page(limit: 2, cursor: $cur) {
				cursor
				items { id name }
			}
		}
	`, map[string]any{"cur": cursor1}))
	ip2 := page2Data["next_items_page"].(map[string]any)
	if len(ip2["items"].([]any)) != 1 || ip2["cursor"] != nil {
		t.Fatalf("expected 1 remaining item and nil cursor, got %v", ip2)
	}

	// 10. Filter via items_page_by_column_values (AND across status=Done & priority=High)
	filterData := mustData(t, doGQL(t, h, DefaultAPIToken, `
		query($b: ID!) {
			items_page_by_column_values(
				board_id: $b,
				columns: [
					{ column_id: "status", column_values: ["Done"] },
					{ column_id: "priority", column_values: ["High"] }
				]
			) {
				cursor
				items { id name }
			}
		}
	`, map[string]any{"b": boardID}))
	filteredItems := filterData["items_page_by_column_values"].(map[string]any)["items"].([]any)
	if len(filteredItems) != 2 {
		t.Fatalf("expected 2 items matching Done + High, got %v", filteredItems)
	}

	// 11. Archive item 2 -> state=archived, excluded from board items_page, visible via items(ids)
	archData := mustData(t, doGQL(t, h, DefaultAPIToken, `
		mutation($i: ID!) { archive_item(item_id: $i) { id state } }
	`, map[string]any{"i": item2ID}))
	if archData["archive_item"].(map[string]any)["state"] != "archived" {
		t.Fatalf("expected archived state, got %v", archData)
	}
	itemsLookup := mustData(t, doGQL(t, h, DefaultAPIToken, `
		query($ids: [ID!]) { items(ids: $ids) { id state } }
	`, map[string]any{"ids": []string{item2ID}}))["items"].([]any)
	if len(itemsLookup) != 1 || itemsLookup[0].(map[string]any)["state"] != "archived" {
		t.Fatalf("expected archived item from items(ids), got %v", itemsLookup)
	}

	// 12. Delete item 3 -> state=deleted, no longer returned by items(ids)
	delData := mustData(t, doGQL(t, h, DefaultAPIToken, `
		mutation($i: ID!) { delete_item(item_id: $i) { id state } }
	`, map[string]any{"i": item3ID}))
	if delData["delete_item"].(map[string]any)["state"] != "deleted" {
		t.Fatalf("expected deleted state, got %v", delData)
	}
	afterDel := mustData(t, doGQL(t, h, DefaultAPIToken, `
		query($ids: [ID!]) { items(ids: $ids) { id } }
	`, map[string]any{"ids": []string{item3ID}}))["items"].([]any)
	if len(afterDel) != 0 {
		t.Fatalf("expected 0 items after delete, got %v", afterDel)
	}
	// Board active items_page should now have only item 1.
	remData := mustData(t, doGQL(t, h, DefaultAPIToken, `
		query($ids: [ID!]) { boards(ids: $ids) { items_count items_page { items { id } } } }
	`, map[string]any{"ids": []string{boardID}}))
	b0 := remData["boards"].([]any)[0].(map[string]any)
	if int(b0["items_count"].(float64)) != 1 || len(b0["items_page"].(map[string]any)["items"].([]any)) != 1 {
		t.Fatalf("expected 1 active item remaining, got %v", b0)
	}
}

func TestWebhooksChallengeAndDelivery(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()

	// Create a board first.
	bData := mustData(t, doGQL(t, h, DefaultAPIToken, `
		mutation { create_board(board_name: "Webhook Board", board_kind: public) { id } }
	`, nil))
	boardID := bData["create_board"].(map[string]any)["id"].(string)

	// 1. Failing challenge server (returns 500) -> create_webhook fails
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(failSrv.Close)

	failRR := doGQL(t, h, DefaultAPIToken, `
		mutation($b: ID!, $u: String!) {
			create_webhook(board_id: $b, url: $u, event: create_item) { id }
		}
	`, map[string]any{"b": boardID, "u": failSrv.URL})
	if errs, ok := decodeMap(t, failRR)["errors"].([]any); !ok || len(errs) == 0 {
		t.Fatalf("expected webhook challenge error for 500 server, got %s", failRR.Body.String())
	}

	// 2. Wrong-challenge echo server -> create_webhook fails
	mismatchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		saasutil.WriteJSON(w, http.StatusOK, map[string]string{"challenge": "wrong-value"})
	}))
	t.Cleanup(mismatchSrv.Close)

	misRR := doGQL(t, h, DefaultAPIToken, `
		mutation($b: ID!, $u: String!) {
			create_webhook(board_id: $b, url: $u, event: create_item) { id }
		}
	`, map[string]any{"b": boardID, "u": mismatchSrv.URL})
	if errs, ok := decodeMap(t, misRR)["errors"].([]any); !ok || len(errs) == 0 {
		t.Fatalf("expected webhook challenge error for mismatched echo, got %s", misRR.Body.String())
	}

	// 3. Compliant webhook server: echoes challenge, records delivered event payloads and headers
	type capturedDelivery struct {
		Body      []byte
		Event     map[string]any
		AuthJWT   string
		Signature string
	}
	var (
		capMu      sync.Mutex
		challenges int
		deliveries []capturedDelivery
		notifyCh   = make(chan struct{}, 10)
	)
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		if ch, ok := m["challenge"].(string); ok && ch != "" {
			capMu.Lock()
			challenges++
			capMu.Unlock()
			saasutil.WriteJSON(w, http.StatusOK, map[string]string{"challenge": ch})
			return
		}
		capMu.Lock()
		ev, _ := m["event"].(map[string]any)
		deliveries = append(deliveries, capturedDelivery{
			Body:      raw,
			Event:     ev,
			AuthJWT:   r.Header.Get("Authorization"),
			Signature: r.Header.Get("X-Monday-Signature"),
		})
		capMu.Unlock()
		select {
		case notifyCh <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(okSrv.Close)

	// Register two webhooks: create_item and change_column_value
	wh1Data := mustData(t, doGQL(t, h, DefaultAPIToken, `
		mutation($b: ID!, $u: String!) {
			create_webhook(board_id: $b, url: $u, event: create_item) { id board_id event }
		}
	`, map[string]any{"b": boardID, "u": okSrv.URL}))
	wh1 := wh1Data["create_webhook"].(map[string]any)
	wh1ID := wh1["id"].(string)
	if wh1["board_id"] != boardID || wh1["event"] != "create_item" {
		t.Fatalf("unexpected webhook1: %v", wh1)
	}

	wh2Data := mustData(t, doGQL(t, h, DefaultAPIToken, `
		mutation($b: ID!, $u: String!) {
			create_webhook(board_id: $b, url: $u, event: change_column_value) { id board_id event }
		}
	`, map[string]any{"b": boardID, "u": okSrv.URL}))
	wh2ID := wh2Data["create_webhook"].(map[string]any)["id"].(string)

	capMu.Lock()
	gotChallenges := challenges
	capMu.Unlock()
	if gotChallenges != 2 {
		t.Fatalf("expected 2 challenge handshakes, got %d", gotChallenges)
	}

	// Verify webhooks(board_id) query lists both
	whList := mustData(t, doGQL(t, h, DefaultAPIToken, `
		query($b: ID!) { webhooks(board_id: $b) { id board_id event } }
	`, map[string]any{"b": boardID}))["webhooks"].([]any)
	if len(whList) != 2 {
		t.Fatalf("expected 2 webhooks, got %v", whList)
	}

	// Trigger create_item -> should fire create_item webhook
	itemData := mustData(t, doGQL(t, h, DefaultAPIToken, `
		mutation($b: ID!) {
			create_item(board_id: $b, item_name: "Triggered Task") { id }
		}
	`, map[string]any{"b": boardID}))
	itemID := itemData["create_item"].(map[string]any)["id"].(string)

	// Trigger change_simple_column_value -> should fire change_column_value webhook
	mustData(t, doGQL(t, h, DefaultAPIToken, `
		mutation($b: ID!, $i: ID!) {
			change_simple_column_value(board_id: $b, item_id: $i, column_id: "status", value: "Done") { id }
		}
	`, map[string]any{"b": boardID, "i": itemID}))

	// Wait for 2 outbound deliveries
	deadline := time.After(3 * time.Second)
	for {
		capMu.Lock()
		n := len(deliveries)
		capMu.Unlock()
		if n >= 2 {
			break
		}
		select {
		case <-notifyCh:
		case <-deadline:
			t.Fatalf("timed out waiting for 2 webhook deliveries, got %d", n)
		}
	}

	capMu.Lock()
	snap := append([]capturedDelivery(nil), deliveries...)
	capMu.Unlock()

	seenTypes := map[string]bool{}
	for _, d := range snap {
		if d.Event == nil {
			t.Fatalf("expected event payload, got %s", string(d.Body))
		}
		evType, _ := d.Event["type"].(string)
		seenTypes[evType] = true

		// Verify HMAC signature
		mac := hmac.New(sha256.New, []byte(DefaultWebhookSigningSecret))
		_, _ = mac.Write(d.Body)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if d.Signature != wantSig {
			t.Fatalf("signature mismatch: got %q want %q", d.Signature, wantSig)
		}

		// Verify HS256 JWT Authorization header structure & signature
		parts := strings.Split(d.AuthJWT, ".")
		if len(parts) != 3 {
			t.Fatalf("expected 3-part HS256 JWT in Authorization header, got %q", d.AuthJWT)
		}
		jwtMac := hmac.New(sha256.New, []byte(DefaultWebhookSigningSecret))
		_, _ = jwtMac.Write([]byte(parts[0] + "." + parts[1]))
		wantJWTSig := base64.RawURLEncoding.EncodeToString(jwtMac.Sum(nil))
		if parts[2] != wantJWTSig {
			t.Fatalf("JWT signature mismatch: got %q want %q", parts[2], wantJWTSig)
		}
	}
	if !seenTypes["create_pulse"] || !seenTypes["update_column_value"] {
		t.Fatalf("expected create_pulse and update_column_value events, saw %v", seenTypes)
	}

	// 4. Delete both webhooks and verify webhooks(board_id) is empty
	mustData(t, doGQL(t, h, DefaultAPIToken, `mutation($id: ID!) { delete_webhook(id: $id) { id } }`, map[string]any{"id": wh1ID}))
	mustData(t, doGQL(t, h, DefaultAPIToken, `mutation($id: ID!) { delete_webhook(id: $id) { id } }`, map[string]any{"id": wh2ID}))

	whAfter := mustData(t, doGQL(t, h, DefaultAPIToken, `
		query($b: ID!) { webhooks(board_id: $b) { id } }
	`, map[string]any{"b": boardID}))["webhooks"].([]any)
	if len(whAfter) != 0 {
		t.Fatalf("expected 0 webhooks after deletion, got %v", whAfter)
	}
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"tokens": []map[string]any{
			{
				"id":    "tok-seed",
				"token": "eyJhbGci.seeded_token",
				"owner": "Seeded User",
				"email": "seeded@acme.simverse",
			},
		},
		"workspaces": []map[string]any{
			{"id": "5001", "name": "Security Ops", "kind": "closed"},
		},
		"boards": []map[string]any{
			{
				"id":           "6001",
				"name":         "Incident Queue",
				"board_kind":   "private",
				"workspace_id": "5001",
				"columns": []map[string]any{
					{"id": "name", "title": "Name", "type": "name"},
					{"id": "status", "title": "Status", "type": "status"},
					{"id": "severity", "title": "Severity", "type": "status"},
				},
				"groups": []map[string]any{
					{"id": "triage", "title": "Triage"},
				},
				"items": []map[string]any{
					{
						"id":       "7001",
						"group_id": "triage",
						"name":     "Investigate suspicious PAT",
						"column_values": map[string]any{
							"status":   "Working on it",
							"severity": "Critical",
						},
						"updates": []map[string]any{
							{"id": "8001", "body": "Initial triage started"},
						},
					},
				},
			},
		},
		"webhooks": []map[string]any{
			{"id": "9001", "board_id": "6001", "event": "create_item", "url": "https://hooks.acme.simverse/monday"},
		},
	})
	if err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	// Query seeded state with seeded token
	data := mustData(t, doGQL(t, h, "eyJhbGci.seeded_token", `
		{
			workspaces { id name kind }
			boards(ids: [6001]) {
				id
				name
				workspace_id
				items_page {
					items {
						id
						name
						group { id title }
						column_values { id text }
						updates { id body }
					}
				}
			}
			webhooks(board_id: 6001) { id event }
		}
	`, nil))
	if len(data["workspaces"].([]any)) != 1 {
		t.Fatalf("expected 1 seeded workspace, got %v", data["workspaces"])
	}
	b := data["boards"].([]any)[0].(map[string]any)
	items := b["items_page"].(map[string]any)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["name"] != "Investigate suspicious PAT" {
		t.Fatalf("unexpected seeded items: %v", items)
	}
	if len(data["webhooks"].([]any)) != 1 {
		t.Fatalf("expected 1 seeded webhook, got %v", data["webhooks"])
	}

	// Reset wipes seeded records and seeded tokens, keeping built-in defaults active
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	assertAuthError(t, doGQL(t, h, "eyJhbGci.seeded_token", `{ me { id } }`, nil))

	afterReset := mustData(t, doGQL(t, h, DefaultAPIToken, `
		{
			workspaces { id }
			boards { id }
			items { id }
		}
	`, nil))
	if len(afterReset["workspaces"].([]any)) != 0 || len(afterReset["boards"].([]any)) != 0 || len(afterReset["items"].([]any)) != 0 {
		t.Fatalf("expected empty state after Reset, got %v", afterReset)
	}
}

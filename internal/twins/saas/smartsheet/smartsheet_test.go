package smartsheet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func newTestTwin(t *testing.T) (*Twin, *store.Store) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "smartsheet_test.db")
	st, err := store.Open(context.Background(), "sqlite://"+dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return New("simverse", st), st
}

func doReq(t *testing.T, h http.Handler, method, path, authHeader string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rBody io.Reader
	var contentType string
	switch v := body.(type) {
	case nil:
	case string:
		rBody = strings.NewReader(v)
		contentType = "application/x-www-form-urlencoded"
	case url.Values:
		rBody = strings.NewReader(v.Encode())
		contentType = "application/x-www-form-urlencoded"
	default:
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rBody = bytes.NewReader(b)
		contentType = "application/json"
	}
	req := httptest.NewRequest(method, path, rBody)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func assertInvalidToken401(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected HTTP 401, got %d: %s", rec.Code, rec.Body.String())
	}
	var errResp ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("decode error JSON: %v (body=%s)", err, rec.Body.String())
	}
	if errResp.ErrorCode != 1002 {
		t.Fatalf("expected errorCode 1002, got %d", errResp.ErrorCode)
	}
	if errResp.Message != "Your Access Token is invalid." {
		t.Fatalf("expected exact Smartsheet message, got %q", errResp.Message)
	}
	if errResp.RefID == "" {
		t.Fatalf("expected non-empty refId")
	}
}

func TestMetadata(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "smartsheet" {
		t.Fatalf("Name() = %q, want smartsheet", tw.Name())
	}
	hosts := tw.Hostnames()
	want := []string{"smartsheet.simverse", "api.smartsheet.simverse"}
	if len(hosts) != len(want) || hosts[0] != want[0] || hosts[1] != want[1] {
		t.Fatalf("Hostnames() = %v, want %v", hosts, want)
	}
}

func TestAuthenticationAndOAuth2(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	defaultAuth := "Bearer " + DefaultAccessToken

	// 1. Missing Authorization header -> 401 errorCode 1002
	assertInvalidToken401(t, doReq(t, h, http.MethodGet, "/2.0/users/me", "", nil))
	assertInvalidToken401(t, doReq(t, h, http.MethodGet, "/2.0/sheets", "", nil))

	// 2. Wrong auth schemes -> 401 errorCode 1002
	assertInvalidToken401(t, doReq(t, h, http.MethodGet, "/2.0/users/me", "Basic c2ltOnNlY3JldA==", nil))
	assertInvalidToken401(t, doReq(t, h, http.MethodGet, "/2.0/users/me", "Token "+DefaultAccessToken, nil))
	assertInvalidToken401(t, doReq(t, h, http.MethodGet, "/2.0/users/me", DefaultAccessToken, nil))

	// 3. Unknown Bearer token -> 401 errorCode 1002
	assertInvalidToken401(t, doReq(t, h, http.MethodGet, "/2.0/users/me", "Bearer unknown-token-xyz", nil))

	// 4. Valid default Bearer token -> 200 on GET /2.0/users/me
	rec := doReq(t, h, http.MethodGet, "/2.0/users/me", defaultAuth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var me UserProfile
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil {
		t.Fatalf("decode /users/me: %v", err)
	}
	if me.ID != DefaultUserID || me.Email != DefaultUserEmail || !me.Admin {
		t.Fatalf("unexpected user profile: %+v", me)
	}

	// 5. OAuth 2.0 client_credentials grant
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {DefaultOAuthClientSecret},
	}
	rec = doReq(t, h, http.MethodPost, "/2.0/token", "", form)
	if rec.Code != http.StatusOK {
		t.Fatalf("client_credentials token failed: %d %s", rec.Code, rec.Body.String())
	}
	var tokResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int    `json:"expires_in"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokResp); err != nil {
		t.Fatalf("decode token resp: %v", err)
	}
	if tokResp.AccessToken == "" || tokResp.RefreshToken == "" || tokResp.ExpiresIn <= 0 {
		t.Fatalf("unexpected token response: %+v", tokResp)
	}

	// Minted OAuth2 access token works on protected routes.
	rec = doReq(t, h, http.MethodGet, "/2.0/users/me", "Bearer "+tokResp.AccessToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with minted OAuth token, got %d", rec.Code)
	}

	// 6. OAuth 2.0 authorization_code grant using Smartsheet native SHA-256 `hash`
	code := "smartsheet-auth-code-99"
	sum := sha256.Sum256([]byte(DefaultOAuthClientSecret + "|" + code))
	hashHex := hex.EncodeToString(sum[:])
	rec = doReq(t, h, http.MethodPost, "/2.0/token", "", url.Values{
		"grant_type": {"authorization_code"},
		"client_id":  {DefaultOAuthClientID},
		"code":       {code},
		"hash":       {hashHex},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("authorization_code with hash failed: %d %s", rec.Code, rec.Body.String())
	}
	var authCodeTok struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &authCodeTok)
	if authCodeTok.AccessToken == "" || authCodeTok.RefreshToken == "" {
		t.Fatalf("expected tokens from authorization_code grant")
	}

	// 7. OAuth 2.0 refresh_token grant
	rec = doReq(t, h, http.MethodPost, "/2.0/token", "", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {DefaultOAuthClientID},
		"refresh_token": {authCodeTok.RefreshToken},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("refresh_token grant failed: %d %s", rec.Code, rec.Body.String())
	}
	var refreshed struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &refreshed)
	if refreshed.AccessToken == "" || refreshed.AccessToken == authCodeTok.AccessToken {
		t.Fatalf("expected newly minted access_token on refresh")
	}
	rec = doReq(t, h, http.MethodGet, "/2.0/users/me", "Bearer "+refreshed.AccessToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("refreshed token failed: %d", rec.Code)
	}

	// 8. Invalid OAuth2 requests
	rec = doReq(t, h, http.MethodPost, "/2.0/token", "", url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {"wrong-secret"},
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad client_secret, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodPost, "/2.0/token", "", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {"invalid-refresh"},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid refresh_token, got %d", rec.Code)
	}

	// 9. Revoke access token via DELETE /2.0/token -> subsequent request returns 401 1002
	rec = doReq(t, h, http.MethodDelete, "/2.0/token", "Bearer "+refreshed.AccessToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /2.0/token failed: %d %s", rec.Code, rec.Body.String())
	}
	assertInvalidToken401(t, doReq(t, h, http.MethodGet, "/2.0/users/me", "Bearer "+refreshed.AccessToken, nil))

	// 10. Seeded custom credential & expired credential
	err := tw.Seed(context.Background(), map[string]any{
		"tokens": []map[string]any{
			{
				"id":    "tok-alice",
				"token": "ss_custom_alice_token",
				"owner": "2000000000000002",
				"email": "alice@acme.simverse",
			},
			{
				"id":         "tok-expired",
				"token":      "ss_expired_token",
				"owner":      "2000000000000002",
				"email":      "alice@acme.simverse",
				"expires_at": "2020-01-01T00:00:00Z",
			},
		},
		"users": []map[string]any{
			{
				"id":        int64(2000000000000002),
				"email":     "alice@acme.simverse",
				"firstName": "Alice",
				"lastName":  "Chen",
				"admin":     true,
			},
		},
	})
	if err != nil {
		t.Fatalf("seed custom auth: %v", err)
	}
	rec = doReq(t, h, http.MethodGet, "/2.0/users/me", "Bearer ss_custom_alice_token", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("custom token failed: %d %s", rec.Code, rec.Body.String())
	}
	var alice UserProfile
	_ = json.Unmarshal(rec.Body.Bytes(), &alice)
	if alice.Email != "alice@acme.simverse" || alice.FirstName != "Alice" {
		t.Fatalf("unexpected custom user profile: %+v", alice)
	}
	assertInvalidToken401(t, doReq(t, h, http.MethodGet, "/2.0/users/me", "Bearer ss_expired_token", nil))
}

func TestWorkspacesAndSheetsLifecycle(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	auth := "Bearer " + DefaultAccessToken

	// Missing workspace name -> 400 errorCode 1012
	rec := doReq(t, h, http.MethodPost, "/2.0/workspaces", auth, map[string]any{"name": ""})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty workspace name, got %d", rec.Code)
	}

	// Create two workspaces
	rec = doReq(t, h, http.MethodPost, "/2.0/workspaces", auth, map[string]any{"name": "Security Operations"})
	if rec.Code != http.StatusOK {
		t.Fatalf("create workspace failed: %d %s", rec.Code, rec.Body.String())
	}
	var wsCreate struct {
		Message    string           `json:"message"`
		ResultCode int              `json:"resultCode"`
		Result     WorkspaceSummary `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &wsCreate)
	if wsCreate.Message != "SUCCESS" || wsCreate.Result.ID == 0 || wsCreate.Result.Name != "Security Operations" {
		t.Fatalf("unexpected workspace create: %+v", wsCreate)
	}
	wsID := wsCreate.Result.ID

	_ = doReq(t, h, http.MethodPost, "/2.0/workspaces", auth, map[string]any{"name": "IT Engineering"})

	// List workspaces with pagination
	rec = doReq(t, h, http.MethodGet, "/2.0/workspaces?page=1&pageSize=1", auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list workspaces failed: %d", rec.Code)
	}
	var wsList struct {
		PageNumber int                `json:"pageNumber"`
		PageSize   int                `json:"pageSize"`
		TotalPages int                `json:"totalPages"`
		TotalCount int                `json:"totalCount"`
		Data       []WorkspaceSummary `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &wsList)
	if wsList.TotalCount != 2 || wsList.TotalPages != 2 || len(wsList.Data) != 1 {
		t.Fatalf("unexpected workspace pagination: %+v", wsList)
	}

	// Create sheet inside workspace
	rec = doReq(t, h, http.MethodPost, fmt.Sprintf("/2.0/workspaces/%d/sheets", wsID), auth, map[string]any{
		"name": "Incident Tracker",
		"columns": []map[string]any{
			{"title": "Incident", "type": "TEXT_NUMBER", "primary": true},
			{"title": "Severity", "type": "PICKLIST", "options": []string{"Low", "Medium", "High", "Critical"}},
			{"title": "Resolved", "type": "CHECKBOX"},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create sheet failed: %d %s", rec.Code, rec.Body.String())
	}
	var shCreate struct {
		Result Sheet `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &shCreate)
	sheetID := shCreate.Result.ID
	if sheetID == 0 || len(shCreate.Result.Columns) != 3 || !shCreate.Result.Columns[0].Primary {
		t.Fatalf("unexpected created sheet: %+v", shCreate.Result)
	}

	// GET workspace shows nested sheet
	rec = doReq(t, h, http.MethodGet, fmt.Sprintf("/2.0/workspaces/%d", wsID), auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get workspace failed: %d", rec.Code)
	}
	var wsDetail Workspace
	_ = json.Unmarshal(rec.Body.Bytes(), &wsDetail)
	if len(wsDetail.Sheets) != 1 || wsDetail.Sheets[0].ID != sheetID {
		t.Fatalf("expected sheet %d inside workspace, got %+v", sheetID, wsDetail.Sheets)
	}

	// Unknown workspace -> 404 1006
	rec = doReq(t, h, http.MethodGet, "/2.0/workspaces/999999999999999", auth, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown workspace, got %d", rec.Code)
	}

	// Add column to sheet via POST /2.0/sheets/{sheetId}/columns (inserted at index 1)
	rec = doReq(t, h, http.MethodPost, fmt.Sprintf("/2.0/sheets/%d/columns", sheetID), auth, map[string]any{
		"title": "Owner",
		"type":  "TEXT_NUMBER",
		"index": 1,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("add column failed: %d %s", rec.Code, rec.Body.String())
	}
	var colAdd struct {
		Version int    `json:"version"`
		Result  Column `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &colAdd)
	if colAdd.Result.Index != 1 || colAdd.Result.Title != "Owner" || colAdd.Version != 2 {
		t.Fatalf("unexpected added column: %+v", colAdd)
	}

	// GET /2.0/sheets/{sheetId}/columns verifies index order
	rec = doReq(t, h, http.MethodGet, fmt.Sprintf("/2.0/sheets/%d/columns", sheetID), auth, nil)
	var colList struct {
		TotalCount int      `json:"totalCount"`
		Data       []Column `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &colList)
	if colList.TotalCount != 4 || colList.Data[1].Title != "Owner" || colList.Data[2].Title != "Severity" {
		t.Fatalf("unexpected columns after insert: %+v", colList.Data)
	}

	// Attempting to delete primary column returns 400 errorCode 1054
	rec = doReq(t, h, http.MethodDelete, fmt.Sprintf("/2.0/sheets/%d/columns/%d", sheetID, colList.Data[0].ID), auth, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 deleting primary column, got %d", rec.Code)
	}

	// Update sheet name
	rec = doReq(t, h, http.MethodPut, fmt.Sprintf("/2.0/sheets/%d", sheetID), auth, map[string]any{"name": "SOC Incident Tracker"})
	if rec.Code != http.StatusOK {
		t.Fatalf("update sheet failed: %d %s", rec.Code, rec.Body.String())
	}
	var shUpd struct {
		Version int   `json:"version"`
		Result  Sheet `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &shUpd)
	if shUpd.Result.Name != "SOC Incident Tracker" || shUpd.Version != 3 {
		t.Fatalf("unexpected sheet update: %+v", shUpd)
	}

	// Delete sheet -> subsequent GET returns 404
	rec = doReq(t, h, http.MethodDelete, fmt.Sprintf("/2.0/sheets/%d", sheetID), auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete sheet failed: %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, fmt.Sprintf("/2.0/sheets/%d", sheetID), auth, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete sheet, got %d", rec.Code)
	}
}

func TestRowsCellsAndDiscussions(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	auth := "Bearer " + DefaultAccessToken

	// Create sheet
	rec := doReq(t, h, http.MethodPost, "/2.0/sheets", auth, map[string]any{
		"name": "Vulnerability Remediation",
		"columns": []map[string]any{
			{"title": "CVE", "type": "TEXT_NUMBER", "primary": true},
			{"title": "Status", "type": "PICKLIST", "options": []string{"Open", "In Progress", "Patched"}},
			{"title": "CVSS", "type": "TEXT_NUMBER"},
		},
	})
	var shRes struct {
		Result Sheet `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &shRes)
	sheetID := shRes.Result.ID
	colCVE := shRes.Result.Columns[0].ID
	colStatus := shRes.Result.Columns[1].ID
	colCVSS := shRes.Result.Columns[2].ID

	// Invalid columnId -> 400 errorCode 1036
	rec = doReq(t, h, http.MethodPost, fmt.Sprintf("/2.0/sheets/%d/rows", sheetID), auth, map[string]any{
		"toBottom": true,
		"cells":    []map[string]any{{"columnId": int64(999999), "value": "bad"}},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid columnId, got %d: %s", rec.Code, rec.Body.String())
	}

	// Add single row at bottom
	rec = doReq(t, h, http.MethodPost, fmt.Sprintf("/2.0/sheets/%d/rows", sheetID), auth, map[string]any{
		"toBottom": true,
		"cells": []map[string]any{
			{"columnId": colCVE, "value": "CVE-2026-1001"},
			{"columnId": colStatus, "value": "Open"},
			{"columnId": colCVSS, "value": 7.5},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("add single row failed: %d %s", rec.Code, rec.Body.String())
	}
	var singleRowRes struct {
		Result Row `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &singleRowRes)
	rowBottomID := singleRowRes.Result.ID
	if rowBottomID == 0 || singleRowRes.Result.RowNumber != 1 {
		t.Fatalf("unexpected single row: %+v", singleRowRes.Result)
	}

	// Add batch of two rows at top (`toTop: true`)
	rec = doReq(t, h, http.MethodPost, fmt.Sprintf("/2.0/sheets/%d/rows", sheetID), auth, []map[string]any{
		{
			"toTop": true,
			"cells": []map[string]any{
				{"columnId": colCVE, "value": "CVE-2026-9999"},
				{"columnId": colStatus, "value": "Open"},
				{"columnId": colCVSS, "value": 9.8},
			},
		},
		{
			"toTop": true,
			"cells": []map[string]any{
				{"columnId": colCVE, "value": "CVE-2026-8888"},
				{"columnId": colStatus, "value": "In Progress"},
				{"columnId": colCVSS, "value": 8.2},
			},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("add batch rows failed: %d %s", rec.Code, rec.Body.String())
	}
	var batchRowRes struct {
		Result []Row `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &batchRowRes)
	if len(batchRowRes.Result) != 2 || batchRowRes.Result[0].RowNumber != 1 || batchRowRes.Result[1].RowNumber != 2 {
		t.Fatalf("unexpected batch toTop rows: %+v", batchRowRes.Result)
	}
	rowTop1 := batchRowRes.Result[0].ID
	rowTop2 := batchRowRes.Result[1].ID

	// GET single row verifies rowBottomID shifted to rowNumber 3
	rec = doReq(t, h, http.MethodGet, fmt.Sprintf("/2.0/sheets/%d/rows/%d", sheetID, rowBottomID), auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get single row failed: %d", rec.Code)
	}
	var fetchedRow Row
	_ = json.Unmarshal(rec.Body.Bytes(), &fetchedRow)
	if fetchedRow.RowNumber != 3 {
		t.Fatalf("expected shifted rowNumber 3, got %d", fetchedRow.RowNumber)
	}

	// Single row PUT updates only provided cell while preserving untouched cells
	rec = doReq(t, h, http.MethodPut, fmt.Sprintf("/2.0/sheets/%d/rows/%d", sheetID, rowTop1), auth, map[string]any{
		"cells": []map[string]any{
			{"columnId": colStatus, "value": "Patched"},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update single row failed: %d %s", rec.Code, rec.Body.String())
	}
	var updSingle struct {
		Result Row `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &updSingle)
	if updSingle.Result.Cells[0].Value != "CVE-2026-9999" || updSingle.Result.Cells[1].Value != "Patched" {
		t.Fatalf("expected preserved CVE and updated Status, got %+v", updSingle.Result.Cells)
	}

	// Batch PUT /2.0/sheets/{sheetId}/rows
	rec = doReq(t, h, http.MethodPut, fmt.Sprintf("/2.0/sheets/%d/rows", sheetID), auth, []map[string]any{
		{
			"id": rowTop2,
			"cells": []map[string]any{
				{"columnId": colStatus, "value": "Patched"},
			},
		},
		{
			"id": rowBottomID,
			"cells": []map[string]any{
				{"columnId": colStatus, "value": "In Progress"},
			},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("batch update rows failed: %d %s", rec.Code, rec.Body.String())
	}

	// Filter sheet by columnIds & rowNumbers
	rec = doReq(t, h, http.MethodGet, fmt.Sprintf("/2.0/sheets/%d?rowNumbers=1,3&columnIds=%d", sheetID, colCVE), auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("filtered get sheet failed: %d", rec.Code)
	}
	var filteredSheet Sheet
	_ = json.Unmarshal(rec.Body.Bytes(), &filteredSheet)
	if len(filteredSheet.Rows) != 2 || len(filteredSheet.Columns) != 1 || len(filteredSheet.Rows[0].Cells) != 1 {
		t.Fatalf("unexpected filtered sheet: cols=%d rows=%d", len(filteredSheet.Columns), len(filteredSheet.Rows))
	}

	// Discussions & Comments
	rec = doReq(t, h, http.MethodPost, fmt.Sprintf("/2.0/sheets/%d/discussions", sheetID), auth, map[string]any{
		"title":   "Patch Window",
		"comment": map[string]any{"text": "Schedule CVE-2026-9999 hotfix tonight."},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create discussion failed: %d %s", rec.Code, rec.Body.String())
	}
	var discRes struct {
		Result Discussion `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &discRes)
	discID := discRes.Result.ID
	if discID == 0 || discRes.Result.CommentCount != 1 || discRes.Result.Comments[0].Text != "Schedule CVE-2026-9999 hotfix tonight." {
		t.Fatalf("unexpected created discussion: %+v", discRes.Result)
	}

	// Add comment to discussion
	rec = doReq(t, h, http.MethodPost, fmt.Sprintf("/2.0/sheets/%d/discussions/%d/comments", sheetID, discID), auth, map[string]any{
		"text": "Approved by change advisory board.",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("add comment failed: %d %s", rec.Code, rec.Body.String())
	}

	// List discussions verifies commentCount == 2
	rec = doReq(t, h, http.MethodGet, fmt.Sprintf("/2.0/sheets/%d/discussions", sheetID), auth, nil)
	var discList struct {
		TotalCount int          `json:"totalCount"`
		Data       []Discussion `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &discList)
	if discList.TotalCount != 1 || discList.Data[0].CommentCount != 2 || len(discList.Data[0].Comments) != 2 {
		t.Fatalf("unexpected discussions list: %+v", discList)
	}

	// Batch DELETE rows via ?ids=...
	rec = doReq(t, h, http.MethodDelete, fmt.Sprintf("/2.0/sheets/%d/rows?ids=%d,%d", sheetID, rowTop1, rowBottomID), auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("batch delete rows failed: %d %s", rec.Code, rec.Body.String())
	}
	var delRes struct {
		Result []int64 `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &delRes)
	if len(delRes.Result) != 2 {
		t.Fatalf("expected 2 deleted row IDs, got %v", delRes.Result)
	}

	// Remaining row (rowTop2) is renumbered to 1
	rec = doReq(t, h, http.MethodGet, fmt.Sprintf("/2.0/sheets/%d", sheetID), auth, nil)
	var afterDel Sheet
	_ = json.Unmarshal(rec.Body.Bytes(), &afterDel)
	if afterDel.TotalRowCount != 1 || len(afterDel.Rows) != 1 || afterDel.Rows[0].ID != rowTop2 || afterDel.Rows[0].RowNumber != 1 {
		t.Fatalf("unexpected sheet after batch row delete: %+v", afterDel.Rows)
	}

	// Batch delete missing ids query param -> 400
	rec = doReq(t, h, http.MethodDelete, fmt.Sprintf("/2.0/sheets/%d/rows", sheetID), auth, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing ids param, got %d", rec.Code)
	}

	// Single row delete
	rec = doReq(t, h, http.MethodDelete, fmt.Sprintf("/2.0/sheets/%d/rows/%d", sheetID, rowTop2), auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("single delete row failed: %d", rec.Code)
	}

	// ignoreRowsNotFound=true succeeds even when IDs don't exist; without it returns 404
	rec = doReq(t, h, http.MethodDelete, fmt.Sprintf("/2.0/sheets/%d/rows?ids=999999999", sheetID), auth, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting unknown row ID, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodDelete, fmt.Sprintf("/2.0/sheets/%d/rows?ids=999999999&ignoreRowsNotFound=true", sheetID), auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with ignoreRowsNotFound=true, got %d", rec.Code)
	}

	// Sibling positioning (above=true / above=false) & row-level discussions
	rec = doReq(t, h, http.MethodPost, fmt.Sprintf("/2.0/sheets/%d/rows", sheetID), auth, map[string]any{
		"toBottom": true,
		"cells":    []map[string]any{{"columnId": colCVE, "value": "BASE"}},
	})
	var baseRow struct {
		Result Row `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &baseRow)

	rec = doReq(t, h, http.MethodPost, fmt.Sprintf("/2.0/sheets/%d/rows", sheetID), auth, map[string]any{
		"siblingId": baseRow.Result.ID,
		"above":     true,
		"cells":     []map[string]any{{"columnId": colCVE, "value": "ABOVE_BASE"}},
	})
	var aboveRow struct {
		Result Row `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &aboveRow)
	if aboveRow.Result.RowNumber != 1 {
		t.Fatalf("expected ABOVE_BASE at rowNumber 1, got %d", aboveRow.Result.RowNumber)
	}

	rec = doReq(t, h, http.MethodPost, fmt.Sprintf("/2.0/sheets/%d/rows/%d/discussions", sheetID, baseRow.Result.ID), auth, map[string]any{
		"title":   "Row Note",
		"comment": map[string]any{"text": "Verified on staging."},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create row discussion failed: %d %s", rec.Code, rec.Body.String())
	}
	var rowDisc struct {
		Result Discussion `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &rowDisc)
	if rowDisc.Result.ParentType != "ROW" || rowDisc.Result.ParentID != baseRow.Result.ID {
		t.Fatalf("unexpected row discussion parent: %+v", rowDisc.Result)
	}
}

func TestWebhooksChallengeVerificationAndSignedDelivery(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	auth := "Bearer " + DefaultAccessToken

	// Create a sheet to observe
	rec := doReq(t, h, http.MethodPost, "/2.0/sheets", auth, map[string]any{
		"name":    "Audit Log",
		"columns": []map[string]any{{"title": "Event", "type": "TEXT_NUMBER", "primary": true}},
	})
	var shRes struct {
		Result Sheet `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &shRes)
	sheetID := shRes.Result.ID
	colID := shRes.Result.Columns[0].ID

	// 1. Callback server echoing Smartsheet-Hook-Response header and capturing signed event deliveries
	var (
		mu             sync.Mutex
		challengeSeen  string
		receivedBody   []byte
		receivedSig    string
		eventCh        = make(chan struct{}, 4)
	)
	cbServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if ch := r.Header.Get("Smartsheet-Hook-Challenge"); ch != "" {
			mu.Lock()
			challengeSeen = ch
			mu.Unlock()
			w.Header().Set("Smartsheet-Hook-Response", ch)
			w.WriteHeader(http.StatusOK)
			return
		}
		mu.Lock()
		receivedBody = body
		receivedSig = r.Header.Get("Smartsheet-Hmac-SHA256")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		select {
		case eventCh <- struct{}{}:
		default:
		}
	}))
	defer cbServer.Close()

	// Create webhook -> starts disabled in NEW_NOT_VERIFIED
	rec = doReq(t, h, http.MethodPost, "/2.0/webhooks", auth, map[string]any{
		"name":          "Audit Hook",
		"callbackUrl":   cbServer.URL,
		"scope":         "sheet",
		"scopeObjectId": sheetID,
		"events":        []string{"*.*"},
		"version":       1,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create webhook failed: %d %s", rec.Code, rec.Body.String())
	}
	var whCreate struct {
		Result Webhook `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &whCreate)
	wh := whCreate.Result
	if wh.ID == 0 || wh.Enabled || wh.Status != "NEW_NOT_VERIFIED" || wh.SharedSecret == "" {
		t.Fatalf("unexpected initial webhook: %+v", wh)
	}

	// Enable webhook -> triggers Smartsheet-Hook-Challenge verification
	rec = doReq(t, h, http.MethodPut, fmt.Sprintf("/2.0/webhooks/%d", wh.ID), auth, map[string]any{"enabled": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("enable webhook failed: %d %s", rec.Code, rec.Body.String())
	}
	var whEnabled struct {
		Result Webhook `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &whEnabled)
	if !whEnabled.Result.Enabled || whEnabled.Result.Status != "ENABLED" {
		t.Fatalf("expected ENABLED webhook, got %+v", whEnabled.Result)
	}
	mu.Lock()
	chSeen := challengeSeen
	mu.Unlock()
	if chSeen == "" {
		t.Fatalf("expected Smartsheet-Hook-Challenge header during verification")
	}

	// Trigger row mutation on watched sheet -> expect signed event delivery
	rec = doReq(t, h, http.MethodPost, fmt.Sprintf("/2.0/sheets/%d/rows", sheetID), auth, map[string]any{
		"toBottom": true,
		"cells":    []map[string]any{{"columnId": colID, "value": "Firewall rule updated"}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("add row failed: %d %s", rec.Code, rec.Body.String())
	}

	select {
	case <-eventCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for webhook delivery")
	}

	mu.Lock()
	gotBody := append([]byte(nil), receivedBody...)
	gotSig := receivedSig
	mu.Unlock()

	wantSig := saasutil.HMACSHA256Hex(wh.SharedSecret, gotBody)
	if gotSig != wantSig {
		t.Fatalf("Smartsheet-Hmac-SHA256 mismatch: got %q, want %q", gotSig, wantSig)
	}
	var cbPayload WebhookCallbackPayload
	if err := json.Unmarshal(gotBody, &cbPayload); err != nil {
		t.Fatalf("decode callback payload: %v", err)
	}
	if cbPayload.WebhookID != wh.ID || cbPayload.ScopeObjectID != sheetID || len(cbPayload.Events) < 1 {
		t.Fatalf("unexpected callback payload: %+v", cbPayload)
	}
	if cbPayload.Events[0].ObjectType != "row" || cbPayload.Events[0].EventType != "created" {
		t.Fatalf("expected row.created event, got %+v", cbPayload.Events[0])
	}

	// 2. Callback server echoing JSON body {"smartsheetHookResponse": challenge}
	jsonCbServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ch := r.Header.Get("Smartsheet-Hook-Challenge")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"smartsheetHookResponse": ch})
	}))
	defer jsonCbServer.Close()

	rec = doReq(t, h, http.MethodPost, "/2.0/webhooks", auth, map[string]any{
		"name":          "JSON Challenge Hook",
		"callbackUrl":   jsonCbServer.URL,
		"scope":         "sheet",
		"scopeObjectId": sheetID,
		"events":        []string{"row.*"},
	})
	var wh2Create struct {
		Result Webhook `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &wh2Create)
	rec = doReq(t, h, http.MethodPut, fmt.Sprintf("/2.0/webhooks/%d", wh2Create.Result.ID), auth, map[string]any{"enabled": true})
	var wh2Enabled struct {
		Result Webhook `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &wh2Enabled)
	if !wh2Enabled.Result.Enabled || wh2Enabled.Result.Status != "ENABLED" {
		t.Fatalf("expected JSON challenge response to succeed, got %+v", wh2Enabled.Result)
	}

	// 3. Callback server failing challenge -> DISABLED_VERIFICATION_FAILED
	badCbServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Smartsheet-Hook-Response", "wrong-challenge")
		w.WriteHeader(http.StatusOK)
	}))
	defer badCbServer.Close()

	rec = doReq(t, h, http.MethodPost, "/2.0/webhooks", auth, map[string]any{
		"name":          "Bad Challenge Hook",
		"callbackUrl":   badCbServer.URL,
		"scope":         "sheet",
		"scopeObjectId": sheetID,
		"events":        []string{"*.*"},
	})
	var wh3Create struct {
		Result Webhook `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &wh3Create)
	rec = doReq(t, h, http.MethodPut, fmt.Sprintf("/2.0/webhooks/%d", wh3Create.Result.ID), auth, map[string]any{"enabled": true})
	var wh3Failed struct {
		Result Webhook `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &wh3Failed)
	if wh3Failed.Result.Enabled || wh3Failed.Result.Status != "DISABLED_VERIFICATION_FAILED" {
		t.Fatalf("expected DISABLED_VERIFICATION_FAILED, got %+v", wh3Failed.Result)
	}

	// Reset shared secret & delete webhook
	rec = doReq(t, h, http.MethodPost, fmt.Sprintf("/2.0/webhooks/%d/resetsharedsecret", wh.ID), auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("resetsharedsecret failed: %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodDelete, fmt.Sprintf("/2.0/webhooks/%d", wh.ID), auth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete webhook failed: %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, fmt.Sprintf("/2.0/webhooks/%d", wh.ID), auth, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete webhook, got %d", rec.Code)
	}
}

func TestSeedPersistenceAndReset(t *testing.T) {
	tw, st := newTestTwin(t)
	ctx := context.Background()

	err := tw.Seed(ctx, map[string]any{
		"tokens": []map[string]any{
			{
				"id":    "seed-tok-1",
				"token": "ss_seeded_ops_token",
				"owner": "3000000000000001",
				"email": "ops@acme.simverse",
			},
		},
		"workspaces": []map[string]any{
			{
				"id":   int64(4000000000000001),
				"name": "Compliance",
				"sheets": []map[string]any{
					{
						"id":   int64(5000000000000001),
						"name": "SOC2 Controls",
						"columns": []map[string]any{
							{"id": int64(6000000000000001), "title": "Control ID", "type": "TEXT_NUMBER", "primary": true},
							{"id": int64(6000000000000002), "title": "Status", "type": "PICKLIST"},
						},
						"rows": []map[string]any{
							{
								"id": int64(7000000000000001),
								"cells": []map[string]any{
									{"columnId": int64(6000000000000001), "value": "CC6.1"},
									{"columnId": int64(6000000000000002), "value": "Verified"},
								},
							},
						},
						"discussions": []map[string]any{
							{
								"id":      int64(8000000000000001),
								"title":   "Evidence Check",
								"comment": map[string]any{"text": "MFA logs attached."},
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

	// Verify persistence across a fresh Twin instance backed by the same store.
	tw2 := New("simverse", st)
	h2 := tw2.Handler()
	seededAuth := "Bearer ss_seeded_ops_token"

	rec := doReq(t, h2, http.MethodGet, "/2.0/sheets/5000000000000001?include=discussions", seededAuth, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected persisted seeded sheet, got %d: %s", rec.Code, rec.Body.String())
	}
	var sh Sheet
	_ = json.Unmarshal(rec.Body.Bytes(), &sh)
	if sh.Name != "SOC2 Controls" || len(sh.Rows) != 1 || len(sh.Discussions) != 1 {
		t.Fatalf("unexpected persisted sheet: %+v", sh)
	}

	// Reset wipes all persisted records and seeded credentials.
	if err := tw2.Reset(ctx); err != nil {
		t.Fatalf("reset failed: %v", err)
	}
	assertInvalidToken401(t, doReq(t, h2, http.MethodGet, "/2.0/sheets", seededAuth, nil))

	// Default token still works and sheets list is empty.
	rec = doReq(t, h2, http.MethodGet, "/2.0/sheets", "Bearer "+DefaultAccessToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("default token after reset failed: %d", rec.Code)
	}
	var list struct {
		TotalCount int `json:"totalCount"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if list.TotalCount != 0 {
		t.Fatalf("expected 0 sheets after reset, got %d", list.TotalCount)
	}
}

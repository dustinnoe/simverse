package airtable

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
)

func newTestTwin(t *testing.T) (*Twin, *store.Store) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "airtable.db")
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
			t.Fatalf("marshal request body: %v", err)
		}
		reader = bytes.NewReader(b)
		contentType = "application/json"
	}
	req := httptest.NewRequest(method, "https://api.airtable.simverse"+path, reader)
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

func decodeMap(t *testing.T, rr *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON response (status=%d, body=%q): %v", rr.Code, rr.Body.String(), err)
	}
	return out
}

func assertAuthError(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized, got %d: %s", rr.Code, rr.Body.String())
	}
	m := decodeMap(t, rr)
	errObj, ok := m["error"].(map[string]any)
	if !ok {
		t.Fatalf("expected error object, got %v", m)
	}
	if errObj["type"] != "AUTHENTICATION_REQUIRED" {
		t.Fatalf("expected error.type=AUTHENTICATION_REQUIRED, got %v", errObj["type"])
	}
	if msg, _ := errObj["message"].(string); msg == "" {
		t.Fatalf("expected non-empty error.message, got %v", errObj)
	}
}

func TestIdentityAndHostnames(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "airtable" {
		t.Fatalf("expected name airtable, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "airtable.simverse" || hosts[1] != "api.airtable.simverse" {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}
}

func TestAuthenticationAndOAuth2(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()

	// 1. Missing Authorization header -> 401
	assertAuthError(t, doReq(t, h, http.MethodGet, "/v0/meta/whoami", "", nil))
	assertAuthError(t, doReq(t, h, http.MethodGet, "/v0/meta/bases", "", nil))

	// 2. Wrong schemes -> 401
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(DefaultPAT+":"))
	assertAuthError(t, doReq(t, h, http.MethodGet, "/v0/meta/whoami", basic, nil))
	assertAuthError(t, doReq(t, h, http.MethodGet, "/v0/meta/whoami", "Token "+DefaultPAT, nil))
	assertAuthError(t, doReq(t, h, http.MethodGet, "/v0/meta/whoami", DefaultPAT, nil))

	// 3. Invalid token -> 401
	assertAuthError(t, doReq(t, h, http.MethodGet, "/v0/meta/whoami", "Bearer patInvalidToken", nil))

	// 4. Valid default PAT -> 200
	rr := doReq(t, h, http.MethodGet, "/v0/meta/whoami", "Bearer "+DefaultPAT, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 with default PAT, got %d: %s", rr.Code, rr.Body.String())
	}
	who := decodeMap(t, rr)
	if who["id"] != DefaultUserID {
		t.Fatalf("expected whoami id=%q, got %v", DefaultUserID, who["id"])
	}

	// 5. OAuth2 token exchange via HTTP Basic
	clientBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte(DefaultOAuthClientID+":"+DefaultOAuthClientSecret))
	tokRR := doReq(t, h, http.MethodPost, "/oauth2/v1/token", clientBasic, "grant_type=client_credentials")
	if tokRR.Code != http.StatusOK {
		t.Fatalf("expected 200 from oauth2 token endpoint, got %d: %s", tokRR.Code, tokRR.Body.String())
	}
	tokResp := decodeMap(t, tokRR)
	accessTok, _ := tokResp["access_token"].(string)
	refreshTok, _ := tokResp["refresh_token"].(string)
	if accessTok == "" || refreshTok == "" {
		t.Fatalf("expected access_token and refresh_token, got %v", tokResp)
	}
	if tokResp["token_type"] != "Bearer" {
		t.Fatalf("expected token_type Bearer, got %v", tokResp["token_type"])
	}
	if _, ok := tokResp["refresh_expires_in"]; !ok {
		t.Fatalf("expected refresh_expires_in in Airtable OAuth2 response: %v", tokResp)
	}

	// Minted OAuth2 access token works on API routes
	rr = doReq(t, h, http.MethodGet, "/v0/meta/whoami", "Bearer "+accessTok, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 with OAuth2 access token, got %d: %s", rr.Code, rr.Body.String())
	}

	// 6. OAuth2 token exchange via form client_id/client_secret + authorization_code
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {"sim-auth-code-123"},
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {DefaultOAuthClientSecret},
	}.Encode()
	tokRR2 := doReq(t, h, http.MethodPost, "/oauth2/v1/token", "", form)
	if tokRR2.Code != http.StatusOK {
		t.Fatalf("expected 200 for form authorization_code exchange, got %d: %s", tokRR2.Code, tokRR2.Body.String())
	}

	// 7. OAuth2 refresh_token exchange
	refreshForm := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshTok},
	}.Encode()
	refRR := doReq(t, h, http.MethodPost, "/oauth2/v1/token", "", refreshForm)
	if refRR.Code != http.StatusOK {
		t.Fatalf("expected 200 for refresh_token grant, got %d: %s", refRR.Code, refRR.Body.String())
	}

	// Invalid client credentials -> 401
	badClient := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {"wrong-secret"},
	}.Encode()
	badRR := doReq(t, h, http.MethodPost, "/oauth2/v1/token", "", badClient)
	if badRR.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad oauth client secret, got %d: %s", badRR.Code, badRR.Body.String())
	}

	// 8. Seeded custom credential and revocation
	if err := tw.Seed(context.Background(), map[string]any{
		"tokens": []map[string]any{
			{
				"id":     "pat-custom-1",
				"token":  "patCustomSeededToken99",
				"owner":  "usrCustom99",
				"email":  "custom@example.com",
				"scopes": []string{"data.records:read"},
			},
			{
				"id":      "pat-revoked-1",
				"token":   "patRevokedToken00",
				"owner":   "usrRevoked",
				"revoked": true,
			},
		},
	}); err != nil {
		t.Fatalf("seed custom tokens: %v", err)
	}

	customRR := doReq(t, h, http.MethodGet, "/v0/meta/whoami", "Bearer patCustomSeededToken99", nil)
	if customRR.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded custom PAT, got %d: %s", customRR.Code, customRR.Body.String())
	}
	if decodeMap(t, customRR)["id"] != "usrCustom99" {
		t.Fatalf("unexpected custom whoami: %s", customRR.Body.String())
	}

	// Revoked token -> 401
	assertAuthError(t, doReq(t, h, http.MethodGet, "/v0/meta/whoami", "Bearer patRevokedToken00", nil))

	// Revoking default PAT persists and blocks it until Reset
	if _, err := tw.auth.RevokeByToken(context.Background(), DefaultPAT); err != nil {
		t.Fatalf("revoke default PAT: %v", err)
	}
	assertAuthError(t, doReq(t, h, http.MethodGet, "/v0/meta/whoami", "Bearer "+DefaultPAT, nil))

	// Reset restores built-in defaults and removes custom tokens
	if err := tw.Reset(context.Background()); err != nil {
		t.Fatalf("reset: %v", err)
	}
	rr = doReq(t, h, http.MethodGet, "/v0/meta/whoami", "Bearer "+DefaultPAT, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected default PAT to work again after Reset, got %d", rr.Code)
	}
	assertAuthError(t, doReq(t, h, http.MethodGet, "/v0/meta/whoami", "Bearer patCustomSeededToken99", nil))
}

func TestMetadataBasesTablesFields(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	auth := "Bearer " + DefaultPAT

	// Create base with an initial table
	createResp := doReq(t, h, http.MethodPost, "/v0/meta/bases", auth, map[string]any{
		"name":        "Product Roadmap",
		"workspaceId": "wspSim01",
		"tables": []map[string]any{
			{
				"name":        "Project Tasks",
				"description": "Engineering deliverables",
				"fields": []map[string]any{
					{"name": "Title", "type": "singleLineText"},
					{"name": "Status", "type": "singleSelect"},
				},
			},
		},
	})
	if createResp.Code != http.StatusOK {
		t.Fatalf("create base failed (%d): %s", createResp.Code, createResp.Body.String())
	}
	baseData := decodeMap(t, createResp)
	baseID, _ := baseData["id"].(string)
	if !strings.HasPrefix(baseID, "app") {
		t.Fatalf("expected app-prefixed base ID, got %q", baseID)
	}

	// List bases
	listResp := doReq(t, h, http.MethodGet, "/v0/meta/bases", auth, nil)
	if listResp.Code != http.StatusOK {
		t.Fatalf("list bases failed (%d): %s", listResp.Code, listResp.Body.String())
	}
	bases := decodeMap(t, listResp)["bases"].([]any)
	if len(bases) != 1 {
		t.Fatalf("expected 1 base, got %d", len(bases))
	}

	// Create a second table
	tblResp := doReq(t, h, http.MethodPost, "/v0/meta/bases/"+baseID+"/tables", auth, map[string]any{
		"name": "Milestones",
		"fields": []map[string]any{
			{"name": "Name", "type": "singleLineText"},
		},
	})
	if tblResp.Code != http.StatusOK {
		t.Fatalf("create table failed (%d): %s", tblResp.Code, tblResp.Body.String())
	}
	tblData := decodeMap(t, tblResp)
	tableID, _ := tblData["id"].(string)
	if !strings.HasPrefix(tableID, "tbl") {
		t.Fatalf("expected tbl-prefixed ID, got %q", tableID)
	}

	// Duplicate table name -> 422
	dupTbl := doReq(t, h, http.MethodPost, "/v0/meta/bases/"+baseID+"/tables", auth, map[string]any{
		"name": "Milestones",
	})
	if dupTbl.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on duplicate table, got %d: %s", dupTbl.Code, dupTbl.Body.String())
	}

	// Add field to table
	fldResp := doReq(t, h, http.MethodPost, "/v0/meta/bases/"+baseID+"/tables/"+tableID+"/fields", auth, map[string]any{
		"name":        "Target Date",
		"type":        "date",
		"description": "Planned delivery date",
	})
	if fldResp.Code != http.StatusOK {
		t.Fatalf("create field failed (%d): %s", fldResp.Code, fldResp.Body.String())
	}
	fldData := decodeMap(t, fldResp)
	if !strings.HasPrefix(fldData["id"].(string), "fld") {
		t.Fatalf("expected fld-prefixed field ID, got %v", fldData["id"])
	}

	// List tables and verify field persisted
	tablesResp := doReq(t, h, http.MethodGet, "/v0/meta/bases/"+baseID+"/tables", auth, nil)
	if tablesResp.Code != http.StatusOK {
		t.Fatalf("list tables failed (%d): %s", tablesResp.Code, tablesResp.Body.String())
	}
	tables := decodeMap(t, tablesResp)["tables"].([]any)
	if len(tables) != 2 {
		t.Fatalf("expected 2 tables, got %d", len(tables))
	}

	// Unknown base -> 404
	notFound := doReq(t, h, http.MethodGet, "/v0/meta/bases/appMissing/tables", auth, nil)
	if notFound.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown base, got %d", notFound.Code)
	}
}

func TestRecordsCRUDFormulaSortingPaginationAndUpsert(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	auth := "Bearer " + DefaultPAT

	// Seed a base and table
	if err := tw.Seed(context.Background(), map[string]any{
		"bases": []map[string]any{
			{
				"id":   "appRoadmap01",
				"name": "Roadmap",
				"tables": []map[string]any{
					{
						"id":   "tblTasks01",
						"name": "Project Tasks",
						"fields": []map[string]any{
							{"id": "fldTitle", "name": "Title", "type": "singleLineText"},
							{"id": "fldStatus", "name": "Status", "type": "singleSelect"},
							{"id": "fldPriority", "name": "Priority", "type": "number"},
							{"id": "fldEmail", "name": "OwnerEmail", "type": "email"},
						},
					},
				},
			},
		},
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// Single record create using URL-encoded table NAME
	singleResp := doReq(t, h, http.MethodPost, "/v0/appRoadmap01/Project%20Tasks", auth, map[string]any{
		"fields": map[string]any{
			"Title":      "Implement OAuth flow",
			"Status":     "Done",
			"Priority":   1,
			"OwnerEmail": "alice@example.com",
		},
	})
	if singleResp.Code != http.StatusOK {
		t.Fatalf("single create failed (%d): %s", singleResp.Code, singleResp.Body.String())
	}
	rec1 := decodeMap(t, singleResp)
	rec1ID := rec1["id"].(string)
	if !strings.HasPrefix(rec1ID, "rec") {
		t.Fatalf("expected rec-prefixed ID, got %q", rec1ID)
	}

	// Batch create using table ID
	batchResp := doReq(t, h, http.MethodPost, "/v0/appRoadmap01/tblTasks01", auth, map[string]any{
		"records": []map[string]any{
			{"fields": map[string]any{"Title": "Fix auth cache bug", "Status": "Open", "Priority": 3, "OwnerEmail": "bob@example.com"}},
			{"fields": map[string]any{"Title": "Write API docs", "Status": "Open", "Priority": 2, "OwnerEmail": "carol@example.com"}},
			{"fields": map[string]any{"Title": "Rotate TLS certs", "Status": "In Progress", "Priority": 5, "OwnerEmail": "dave@example.com"}},
		},
	})
	if batchResp.Code != http.StatusOK {
		t.Fatalf("batch create failed (%d): %s", batchResp.Code, batchResp.Body.String())
	}
	batchRecs := decodeMap(t, batchResp)["records"].([]any)
	if len(batchRecs) != 3 {
		t.Fatalf("expected 3 created records, got %d", len(batchRecs))
	}
	rec2ID := batchRecs[0].(map[string]any)["id"].(string)
	rec3ID := batchRecs[1].(map[string]any)["id"].(string)

	// Batch > 10 records -> 422
	tooMany := make([]map[string]any, 11)
	for i := range tooMany {
		tooMany[i] = map[string]any{"fields": map[string]any{"Title": "x"}}
	}
	overLimit := doReq(t, h, http.MethodPost, "/v0/appRoadmap01/tblTasks01", auth, map[string]any{"records": tooMany})
	if overLimit.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for >10 records, got %d: %s", overLimit.Code, overLimit.Body.String())
	}

	// GET single record
	getResp := doReq(t, h, http.MethodGet, "/v0/appRoadmap01/Project%20Tasks/"+rec1ID, auth, nil)
	if getResp.Code != http.StatusOK {
		t.Fatalf("get record failed (%d): %s", getResp.Code, getResp.Body.String())
	}
	if decodeMap(t, getResp)["fields"].(map[string]any)["Status"] != "Done" {
		t.Fatalf("unexpected record fields: %s", getResp.Body.String())
	}

	// FilterByFormula tests: equality, AND, OR, NOT, FIND
	formulaCases := []struct {
		formula string
		want    int
	}{
		{`{Status}='Done'`, 1},
		{`AND({Status}='Open', {Priority}>=3)`, 1},
		{`OR({Status}='Done', {Priority}=5)`, 2},
		{`NOT({Status}='Done')`, 3},
		{`FIND('auth', {Title})`, 1},
		{`SEARCH('AUTH', {Title})`, 2},
	}
	for _, tc := range formulaCases {
		q := url.Values{"filterByFormula": {tc.formula}}.Encode()
		rr := doReq(t, h, http.MethodGet, "/v0/appRoadmap01/tblTasks01?"+q, auth, nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("formula %q failed (%d): %s", tc.formula, rr.Code, rr.Body.String())
		}
		recs := decodeMap(t, rr)["records"].([]any)
		if len(recs) != tc.want {
			t.Fatalf("formula %q: expected %d records, got %d (%s)", tc.formula, tc.want, len(recs), rr.Body.String())
		}
	}

	// Invalid formula syntax -> 422 INVALID_FILTER_BY_FORMULA
	badFormula := doReq(t, h, http.MethodGet, "/v0/appRoadmap01/tblTasks01?filterByFormula="+url.QueryEscape("AND({Status}='Done'"), auth, nil)
	if badFormula.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for invalid formula, got %d: %s", badFormula.Code, badFormula.Body.String())
	}
	if decodeMap(t, badFormula)["error"].(map[string]any)["type"] != "INVALID_FILTER_BY_FORMULA" {
		t.Fatalf("unexpected error type: %s", badFormula.Body.String())
	}

	// Sort desc + fields[] projection + pagination (pageSize=2, maxRecords=3)
	q := url.Values{
		"sort[0][field]":     {"Priority"},
		"sort[0][direction]": {"desc"},
		"fields[]":           {"Title", "Priority"},
		"pageSize":           {"2"},
		"maxRecords":         {"3"},
	}.Encode()
	page1RR := doReq(t, h, http.MethodGet, "/v0/appRoadmap01/tblTasks01?"+q, auth, nil)
	if page1RR.Code != http.StatusOK {
		t.Fatalf("page1 failed (%d): %s", page1RR.Code, page1RR.Body.String())
	}
	p1 := decodeMap(t, page1RR)
	p1Recs := p1["records"].([]any)
	if len(p1Recs) != 2 {
		t.Fatalf("expected 2 records on page 1, got %d", len(p1Recs))
	}
	firstFields := p1Recs[0].(map[string]any)["fields"].(map[string]any)
	if firstFields["Priority"].(float64) != 5 {
		t.Fatalf("expected highest priority (5) first, got %v", firstFields)
	}
	if _, hasStatus := firstFields["Status"]; hasStatus {
		t.Fatalf("fields[] projection failed: Status should be omitted, got %v", firstFields)
	}
	offset, _ := p1["offset"].(string)
	if offset == "" {
		t.Fatalf("expected offset cursor on page 1, got %v", p1)
	}

	// Page 2 using offset (only 1 record remains due to maxRecords=3)
	q2 := url.Values{
		"sort[0][field]":     {"Priority"},
		"sort[0][direction]": {"desc"},
		"pageSize":           {"2"},
		"maxRecords":         {"3"},
		"offset":             {offset},
	}.Encode()
	page2RR := doReq(t, h, http.MethodGet, "/v0/appRoadmap01/tblTasks01?"+q2, auth, nil)
	if page2RR.Code != http.StatusOK {
		t.Fatalf("page2 failed (%d): %s", page2RR.Code, page2RR.Body.String())
	}
	p2 := decodeMap(t, page2RR)
	if len(p2["records"].([]any)) != 1 {
		t.Fatalf("expected 1 record on page 2, got %d", len(p2["records"].([]any)))
	}
	if _, hasMore := p2["offset"]; hasMore {
		t.Fatalf("expected no offset on final page, got %v", p2["offset"])
	}

	// Single PATCH (merges) vs PUT (replaces)
	patchRR := doReq(t, h, http.MethodPatch, "/v0/appRoadmap01/tblTasks01/"+rec1ID, auth, map[string]any{
		"fields": map[string]any{"Priority": 10},
	})
	if patchRR.Code != http.StatusOK {
		t.Fatalf("patch failed (%d): %s", patchRR.Code, patchRR.Body.String())
	}
	patchedFields := decodeMap(t, patchRR)["fields"].(map[string]any)
	if patchedFields["Title"] != "Implement OAuth flow" || patchedFields["Priority"].(float64) != 10 {
		t.Fatalf("patch did not preserve existing fields: %v", patchedFields)
	}

	putRR := doReq(t, h, http.MethodPut, "/v0/appRoadmap01/tblTasks01/"+rec1ID, auth, map[string]any{
		"fields": map[string]any{"Title": "Replaced Title", "OwnerEmail": "alice@example.com"},
	})
	if putRR.Code != http.StatusOK {
		t.Fatalf("put failed (%d): %s", putRR.Code, putRR.Body.String())
	}
	putFields := decodeMap(t, putRR)["fields"].(map[string]any)
	if _, hasPriority := putFields["Priority"]; hasPriority {
		t.Fatalf("PUT should replace fields destructively, got %v", putFields)
	}

	// Batch PATCH with performUpsert: updates alice@example.com, creates eve@example.com
	upsertRR := doReq(t, h, http.MethodPatch, "/v0/appRoadmap01/tblTasks01", auth, map[string]any{
		"performUpsert": map[string]any{
			"fieldsToMergeOn": []string{"OwnerEmail"},
		},
		"records": []map[string]any{
			{"fields": map[string]any{"OwnerEmail": "alice@example.com", "Status": "Archived"}},
			{"fields": map[string]any{"OwnerEmail": "eve@example.com", "Title": "Onboard Eve", "Status": "Open", "Priority": 4}},
		},
	})
	if upsertRR.Code != http.StatusOK {
		t.Fatalf("upsert failed (%d): %s", upsertRR.Code, upsertRR.Body.String())
	}
	upResp := decodeMap(t, upsertRR)
	updatedIDs := upResp["updatedRecords"].([]any)
	createdIDs := upResp["createdRecords"].([]any)
	if len(updatedIDs) != 1 || updatedIDs[0].(string) != rec1ID {
		t.Fatalf("expected updatedRecords=[%s], got %v", rec1ID, updatedIDs)
	}
	if len(createdIDs) != 1 {
		t.Fatalf("expected 1 createdRecord, got %v", createdIDs)
	}

	// Single DELETE
	delSingle := doReq(t, h, http.MethodDelete, "/v0/appRoadmap01/tblTasks01/"+rec1ID, auth, nil)
	if delSingle.Code != http.StatusOK {
		t.Fatalf("delete single failed (%d): %s", delSingle.Code, delSingle.Body.String())
	}
	if decodeMap(t, delSingle)["deleted"] != true {
		t.Fatalf("expected deleted=true, got %s", delSingle.Body.String())
	}
	// Second delete -> 404
	if rr := doReq(t, h, http.MethodDelete, "/v0/appRoadmap01/tblTasks01/"+rec1ID, auth, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting missing record, got %d", rr.Code)
	}

	// Batch DELETE via ?records[]=...
	delQ := url.Values{"records[]": {rec2ID, rec3ID}}.Encode()
	delBatch := doReq(t, h, http.MethodDelete, "/v0/appRoadmap01/tblTasks01?"+delQ, auth, nil)
	if delBatch.Code != http.StatusOK {
		t.Fatalf("batch delete failed (%d): %s", delBatch.Code, delBatch.Body.String())
	}
	if len(decodeMap(t, delBatch)["records"].([]any)) != 2 {
		t.Fatalf("expected 2 deleted items, got %s", delBatch.Body.String())
	}
}

func TestCommentsAndWebhooksWithHMACPing(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	auth := "Bearer " + DefaultPAT

	if err := tw.Seed(context.Background(), map[string]any{
		"bases": []map[string]any{
			{
				"id":   "appOps01",
				"name": "Ops Tracker",
				"tables": []map[string]any{
					{
						"id":   "tblIncidents",
						"name": "Incidents",
						"fields": []map[string]any{
							{"id": "fldSummary", "name": "Summary", "type": "singleLineText"},
						},
						"records": []map[string]any{
							{
								"id":     "recInc01",
								"fields": map[string]any{"Summary": "Elevated 5xx on gateway"},
							},
						},
					},
				},
			},
		},
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// Comments API: create + list + update + delete
	comCreate := doReq(t, h, http.MethodPost, "/v0/appOps01/Incidents/recInc01/comments", auth, map[string]any{
		"text": "Investigating upstream latency.",
	})
	if comCreate.Code != http.StatusOK {
		t.Fatalf("create comment failed (%d): %s", comCreate.Code, comCreate.Body.String())
	}
	comID := decodeMap(t, comCreate)["id"].(string)
	if !strings.HasPrefix(comID, "com") {
		t.Fatalf("expected com-prefixed comment ID, got %q", comID)
	}

	comList := doReq(t, h, http.MethodGet, "/v0/appOps01/tblIncidents/recInc01/comments", auth, nil)
	if comList.Code != http.StatusOK {
		t.Fatalf("list comments failed (%d): %s", comList.Code, comList.Body.String())
	}
	if len(decodeMap(t, comList)["comments"].([]any)) != 1 {
		t.Fatalf("expected 1 comment, got %s", comList.Body.String())
	}

	// Missing record comment -> 404
	if rr := doReq(t, h, http.MethodGet, "/v0/appOps01/tblIncidents/recMissing/comments", auth, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for comments on missing record, got %d", rr.Code)
	}

	// Webhook receiver server
	type receivedPing struct {
		body []byte
		mac  string
	}
	pingCh := make(chan receivedPing, 4)
	var srvMu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		srvMu.Lock()
		pingCh <- receivedPing{
			body: body,
			mac:  r.Header.Get("X-Airtable-Content-MAC"),
		}
		srvMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Register webhook
	whCreate := doReq(t, h, http.MethodPost, "/v0/bases/appOps01/webhooks", auth, map[string]any{
		"notificationUrl": srv.URL,
		"specification": map[string]any{
			"options": map[string]any{
				"filters": map[string]any{
					"dataTypes":         []string{"tableData"},
					"recordChangeScope": "tblIncidents",
				},
			},
		},
	})
	if whCreate.Code != http.StatusOK {
		t.Fatalf("create webhook failed (%d): %s", whCreate.Code, whCreate.Body.String())
	}
	whResp := decodeMap(t, whCreate)
	whID := whResp["id"].(string)
	macSecretBase64 := whResp["macSecretBase64"].(string)
	if !strings.HasPrefix(whID, "ach") || macSecretBase64 == "" {
		t.Fatalf("unexpected webhook create response: %v", whResp)
	}

	// List webhooks
	whList := doReq(t, h, http.MethodGet, "/v0/bases/appOps01/webhooks", auth, nil)
	if whList.Code != http.StatusOK {
		t.Fatalf("list webhooks failed (%d): %s", whList.Code, whList.Body.String())
	}
	if len(decodeMap(t, whList)["webhooks"].([]any)) != 1 {
		t.Fatalf("expected 1 webhook, got %s", whList.Body.String())
	}

	// Trigger record creation + update to generate 2 webhook transactions & async pings
	cr := doReq(t, h, http.MethodPost, "/v0/appOps01/tblIncidents", auth, map[string]any{
		"fields": map[string]any{"Summary": "DB connection pool exhausted"},
	})
	if cr.Code != http.StatusOK {
		t.Fatalf("create record failed: %s", cr.Body.String())
	}

	// Wait for async ping and verify X-Airtable-Content-MAC
	select {
	case ping := <-pingCh:
		secretBytes, err := base64.StdEncoding.DecodeString(macSecretBase64)
		if err != nil {
			t.Fatalf("decode macSecretBase64: %v", err)
		}
		mac := hmac.New(sha256.New, secretBytes)
		_, _ = mac.Write(ping.body)
		wantMAC := "hmac-sha256=" + hex.EncodeToString(mac.Sum(nil))
		if ping.mac != wantMAC {
			t.Fatalf("HMAC mismatch:\ngot:  %s\nwant: %s", ping.mac, wantMAC)
		}
		var pingJSON map[string]any
		if err := json.Unmarshal(ping.body, &pingJSON); err != nil {
			t.Fatalf("unmarshal ping body: %v", err)
		}
		if pingJSON["base"].(map[string]any)["id"] != "appOps01" || pingJSON["webhook"].(map[string]any)["id"] != whID {
			t.Fatalf("unexpected ping payload: %v", pingJSON)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for async Airtable webhook notification ping")
	}

	// Fetch webhook payloads
	payResp := doReq(t, h, http.MethodGet, "/v0/bases/appOps01/webhooks/"+whID+"/payloads?cursor=1", auth, nil)
	if payResp.Code != http.StatusOK {
		t.Fatalf("get webhook payloads failed (%d): %s", payResp.Code, payResp.Body.String())
	}
	payData := decodeMap(t, payResp)
	payloads := payData["payloads"].([]any)
	if len(payloads) != 1 {
		t.Fatalf("expected 1 webhook payload, got %d (%s)", len(payloads), payResp.Body.String())
	}
	if payData["cursor"].(float64) != 2 {
		t.Fatalf("expected next cursor=2, got %v", payData["cursor"])
	}

	// Delete webhook
	delWH := doReq(t, h, http.MethodDelete, "/v0/bases/appOps01/webhooks/"+whID, auth, nil)
	if delWH.Code != http.StatusOK {
		t.Fatalf("delete webhook failed (%d): %s", delWH.Code, delWH.Body.String())
	}
	// Fetching payloads of deleted webhook -> 404
	if rr := doReq(t, h, http.MethodGet, "/v0/bases/appOps01/webhooks/"+whID+"/payloads", auth, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for deleted webhook payloads, got %d", rr.Code)
	}
}

func TestEdgeCasesSeedResetAndListRecordsPost(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	auth := "Bearer " + DefaultPAT

	if err := tw.Seed(context.Background(), map[string]any{
		"bases": []map[string]any{
			{
				"id":   "appSeed01",
				"name": "Seeded Base",
				"tables": []map[string]any{
					{
						"id":   "tblItems01",
						"name": "Items",
						"fields": []map[string]any{
							{"id": "fldSku", "name": "SKU", "type": "singleLineText"},
							{"id": "fldQty", "name": "Qty", "type": "number"},
						},
						"records": []map[string]any{
							{
								"id":     "recItem1",
								"fields": map[string]any{"SKU": "DUP-1", "Qty": 10},
								"comments": []map[string]any{
									{"id": "comSeed1", "text": "Initial stock count"},
								},
							},
							{
								"id":     "recItem2",
								"fields": map[string]any{"SKU": "DUP-1", "Qty": 20},
							},
						},
					},
				},
			},
		},
	}); err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	// POST /listRecords with returnFieldsByFieldId=true
	lr := doReq(t, h, http.MethodPost, "/v0/appSeed01/Items/listRecords", auth, map[string]any{
		"filterByFormula":       "{Qty}>15",
		"returnFieldsByFieldId": true,
	})
	if lr.Code != http.StatusOK {
		t.Fatalf("listRecords POST failed (%d): %s", lr.Code, lr.Body.String())
	}
	recs := decodeMap(t, lr)["records"].([]any)
	if len(recs) != 1 {
		t.Fatalf("expected 1 record from listRecords, got %d", len(recs))
	}
	fields := recs[0].(map[string]any)["fields"].(map[string]any)
	if fields["fldSku"] != "DUP-1" {
		t.Fatalf("expected field ID key fldSku, got %v", fields)
	}

	// Upsert ambiguity (>1 match on SKU=DUP-1) -> 422
	ambig := doReq(t, h, http.MethodPatch, "/v0/appSeed01/tblItems01", auth, map[string]any{
		"performUpsert": map[string]any{"fieldsToMergeOn": []string{"SKU"}},
		"records": []map[string]any{
			{"fields": map[string]any{"SKU": "DUP-1", "Qty": 99}},
		},
	})
	if ambig.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on ambiguous upsert, got %d: %s", ambig.Code, ambig.Body.String())
	}

	// Comment PATCH and DELETE
	comPatch := doReq(t, h, http.MethodPatch, "/v0/appSeed01/tblItems01/recItem1/comments/comSeed1", auth, map[string]any{
		"text": "Updated stock count",
	})
	if comPatch.Code != http.StatusOK || decodeMap(t, comPatch)["text"] != "Updated stock count" {
		t.Fatalf("comment patch failed (%d): %s", comPatch.Code, comPatch.Body.String())
	}
	comDel := doReq(t, h, http.MethodDelete, "/v0/appSeed01/tblItems01/recItem1/comments/comSeed1", auth, nil)
	if comDel.Code != http.StatusOK || decodeMap(t, comDel)["deleted"] != true {
		t.Fatalf("comment delete failed (%d): %s", comDel.Code, comDel.Body.String())
	}

	// Reset clears all seeded state cleanly
	if err := tw.Reset(context.Background()); err != nil {
		t.Fatalf("reset failed: %v", err)
	}
	basesAfter := doReq(t, h, http.MethodGet, "/v0/meta/bases", auth, nil)
	if basesAfter.Code != http.StatusOK {
		t.Fatalf("list bases after reset failed: %d", basesAfter.Code)
	}
	if len(decodeMap(t, basesAfter)["bases"].([]any)) != 0 {
		t.Fatalf("expected 0 bases after Reset, got %s", basesAfter.Body.String())
	}
}

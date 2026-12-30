package coda

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func newTestTwin(t *testing.T) (*Twin, *store.Store) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "coda.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return New("simverse", st), st
}

func doReq(t *testing.T, tw *Twin, method, target string, body any, authHeader string) *httptest.ResponseRecorder {
	t.Helper()
	var rBody io.Reader
	if body != nil {
		switch b := body.(type) {
		case string:
			rBody = strings.NewReader(b)
		default:
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			rBody = bytes.NewReader(raw)
		}
	}
	req := httptest.NewRequest(method, target, rBody)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	rec := httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, req)
	return rec
}

func authBearer(tok string) string {
	return "Bearer " + tok
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode JSON body %q: %v", rec.Body.String(), err)
	}
	return m
}

func assertUnauthorizedJSON(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized, got %d (%s)", rec.Code, rec.Body.String())
	}
	var got struct {
		StatusCode    int    `json:"statusCode"`
		StatusMessage string `json:"statusMessage"`
		Message       string `json:"message"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("invalid JSON error body %q: %v", rec.Body.String(), err)
	}
	if got.StatusCode != 401 || got.StatusMessage != "Unauthorized" || got.Message != "Unauthorized" {
		t.Fatalf("expected exact Coda 401 envelope, got %+v", got)
	}
}

func TestMetadata(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "coda" {
		t.Fatalf("expected Name() == 'coda', got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 1 || hosts[0] != "coda.simverse" {
		t.Fatalf("expected Hostnames() == [coda.simverse], got %v", hosts)
	}

	// Root health endpoint returns 200 without auth.
	rec := doReq(t, tw, http.MethodGet, "/", nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /, got %d", rec.Code)
	}
}

func TestAuthenticationEnforcement(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	// Seed a custom active token, a revoked token, and an expired token.
	expiredAt := time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339)
	if err := tw.Seed(ctx, map[string]any{
		"tokens": []map[string]any{
			{
				"id":        "tok-alice",
				"token":     "coda-custom-alice-token",
				"owner":     "Alice Ops",
				"email":     "alice@acme.simverse",
				"tenant_id": "ws-acme",
				"scopes":    []string{"docs:read", "docs:write"},
			},
			{
				"id":      "tok-revoked",
				"token":   "coda-revoked-token",
				"owner":   "Revoked User",
				"revoked": true,
			},
			{
				"id":         "tok-expired",
				"token":      "coda-expired-token",
				"owner":      "Expired User",
				"expires_at": expiredAt,
			},
		},
	}); err != nil {
		t.Fatalf("seed tokens: %v", err)
	}

	protectedPaths := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/apis/v1/whoami"},
		{http.MethodGet, "/apis/v1/docs"},
		{http.MethodPost, "/apis/v1/docs"},
		{http.MethodGet, "/apis/v1/docs/doc-1/pages"},
		{http.MethodGet, "/apis/v1/docs/doc-1/tables"},
		{http.MethodGet, "/apis/v1/docs/doc-1/tables/tbl-1/rows"},
	}

	for _, ep := range protectedPaths {
		// Missing auth header.
		assertUnauthorizedJSON(t, doReq(t, tw, ep.method, ep.path, nil, ""))
		// Wrong auth schemes.
		assertUnauthorizedJSON(t, doReq(t, tw, ep.method, ep.path, nil, "Basic dXNlcjpwYXNz"))
		assertUnauthorizedJSON(t, doReq(t, tw, ep.method, ep.path, nil, "Token "+DefaultAPIToken))
		assertUnauthorizedJSON(t, doReq(t, tw, ep.method, ep.path, nil, DefaultAPIToken))
		// Unknown, revoked, and expired Bearer tokens.
		assertUnauthorizedJSON(t, doReq(t, tw, ep.method, ep.path, nil, authBearer("unknown-token")))
		assertUnauthorizedJSON(t, doReq(t, tw, ep.method, ep.path, nil, authBearer("coda-revoked-token")))
		assertUnauthorizedJSON(t, doReq(t, tw, ep.method, ep.path, nil, authBearer("coda-expired-token")))
	}

	// Valid built-in default token -> 200 on /apis/v1/whoami.
	rec := doReq(t, tw, http.MethodGet, "/apis/v1/whoami", nil, authBearer(DefaultAPIToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default token, got %d (%s)", rec.Code, rec.Body.String())
	}
	who := decodeMap(t, rec)
	if who["name"] != DefaultUserName || who["loginId"] != DefaultUserLoginID || who["type"] != "user" {
		t.Fatalf("unexpected default whoami payload: %v", who)
	}
	if who["scoped"] != false {
		t.Fatalf("expected default token scoped=false, got %v", who["scoped"])
	}

	// Valid custom seeded token -> 200 on /apis/v1/whoami with seeded identity.
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/whoami", nil, authBearer("coda-custom-alice-token"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with custom token, got %d (%s)", rec.Code, rec.Body.String())
	}
	whoAlice := decodeMap(t, rec)
	if whoAlice["name"] != "Alice Ops" || whoAlice["loginId"] != "alice@acme.simverse" || whoAlice["scoped"] != true {
		t.Fatalf("unexpected custom whoami payload: %v", whoAlice)
	}
	ws := whoAlice["workspace"].(map[string]any)
	if ws["id"] != "ws-acme" {
		t.Fatalf("expected workspace ws-acme, got %v", ws)
	}

	// Revoke custom token dynamically and verify 401.
	revoked, err := tw.auth.RevokeByToken(ctx, "coda-custom-alice-token")
	if err != nil || !revoked {
		t.Fatalf("expected RevokeByToken=true, got %v, err=%v", revoked, err)
	}
	assertUnauthorizedJSON(t, doReq(t, tw, http.MethodGet, "/apis/v1/whoami", nil, authBearer("coda-custom-alice-token")))
}

func TestDocsAndPagesLifecycle(t *testing.T) {
	tw, _ := newTestTwin(t)
	auth := authBearer(DefaultAPIToken)

	// Missing title and sourceDoc -> 400.
	rec := doReq(t, tw, http.MethodPost, "/apis/v1/docs", map[string]any{}, auth)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing title, got %d", rec.Code)
	}

	// Create doc with initialPage.
	rec = doReq(t, tw, http.MethodPost, "/apis/v1/docs", map[string]any{
		"title":    "Incident Response Hub",
		"folderId": "fl-secops",
		"initialPage": map[string]any{
			"name":     "Runbook Overview",
			"subtitle": "Triage steps",
			"iconName": "shield",
			"pageContent": map[string]any{
				"type": "canvas",
				"canvasContent": map[string]any{
					"format":  "markdown",
					"content": "# Triage Steps",
				},
			},
		},
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating doc, got %d (%s)", rec.Code, rec.Body.String())
	}
	doc1 := decodeMap(t, rec)
	doc1ID := doc1["id"].(string)
	if doc1["name"] != "Incident Response Hub" || doc1["folderId"] != "fl-secops" {
		t.Fatalf("unexpected doc1: %v", doc1)
	}
	rootPageID := doc1["rootPageId"].(string)
	if rootPageID == "" {
		t.Fatalf("expected rootPageId to be populated")
	}

	// Create a second doc to test filtering and pagination.
	rec = doReq(t, tw, http.MethodPost, "/apis/v1/docs", map[string]any{
		"title":    "Q4 Roadmap",
		"folderId": "fl-product",
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating doc2, got %d", rec.Code)
	}
	doc2ID := decodeMap(t, rec)["id"].(string)

	// List docs with query filter.
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs?query=incident", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 listing docs, got %d", rec.Code)
	}
	listResp := decodeMap(t, rec)
	items := listResp["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["id"] != doc1ID {
		t.Fatalf("expected 1 doc matching 'incident', got %v", items)
	}

	// List docs with pagination limit=1.
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs?limit=1", nil, auth)
	p1 := decodeMap(t, rec)
	if len(p1["items"].([]any)) != 1 || p1["nextPageToken"] == nil {
		t.Fatalf("expected page 1 with nextPageToken, got %v", p1)
	}
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs?limit=1&pageToken="+url.QueryEscape(p1["nextPageToken"].(string)), nil, auth)
	p2 := decodeMap(t, rec)
	if len(p2["items"].([]any)) != 1 || p2["nextPageToken"] != nil {
		t.Fatalf("expected page 2 as last page, got %v", p2)
	}

	// Get doc by ID.
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+doc1ID, nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 getting doc1, got %d", rec.Code)
	}
	if decodeMap(t, rec)["docSize"].(map[string]any)["pageCount"].(float64) != 1 {
		t.Fatalf("expected pageCount=1 on doc1")
	}

	// Create child page under rootPageID.
	rec = doReq(t, tw, http.MethodPost, "/apis/v1/docs/"+doc1ID+"/pages", map[string]any{
		"name":         "Escalation Matrix",
		"subtitle":     "On-call contacts",
		"parentPageId": rootPageID,
		"pageContent": map[string]any{
			"type": "canvas",
			"canvasContent": map[string]any{
				"format":  "markdown",
				"content": "Primary: Alice",
			},
		},
	}, auth)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 creating page, got %d (%s)", rec.Code, rec.Body.String())
	}
	childCreate := decodeMap(t, rec)
	childPageID := childCreate["id"].(string)
	if childCreate["requestId"] == "" {
		t.Fatalf("expected requestId on create page")
	}

	// Fetch child page by URL-encoded name.
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+doc1ID+"/pages/Escalation%20Matrix", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 getting page by name, got %d (%s)", rec.Code, rec.Body.String())
	}
	childPage := decodeMap(t, rec)
	if childPage["id"] != childPageID || childPage["parent"].(map[string]any)["id"] != rootPageID {
		t.Fatalf("unexpected child page: %v", childPage)
	}

	// Fetch parent page by ID and verify children list includes childPageID.
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+doc1ID+"/pages/"+rootPageID, nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 getting parent page, got %d", rec.Code)
	}
	parentPage := decodeMap(t, rec)
	children := parentPage["children"].([]any)
	if len(children) != 1 || children[0].(map[string]any)["id"] != childPageID {
		t.Fatalf("expected parent page children to include %s, got %v", childPageID, children)
	}

	// Update child page (rename + append content).
	rec = doReq(t, tw, http.MethodPut, "/apis/v1/docs/"+doc1ID+"/pages/"+childPageID, map[string]any{
		"name":     "On-Call Escalations",
		"subtitle": "Updated contacts",
		"contentUpdate": map[string]any{
			"insertionMode": "append",
			"canvasContent": map[string]any{
				"format":  "markdown",
				"content": "Secondary: Bob",
			},
		},
	}, auth)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 updating page, got %d (%s)", rec.Code, rec.Body.String())
	}

	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+doc1ID+"/pages/"+childPageID, nil, auth)
	updatedPage := decodeMap(t, rec)
	if updatedPage["name"] != "On-Call Escalations" || !strings.Contains(updatedPage["content"].(string), "Secondary: Bob") {
		t.Fatalf("unexpected updated page: %v", updatedPage)
	}

	// Clone doc1 using sourceDoc.
	rec = doReq(t, tw, http.MethodPost, "/apis/v1/docs", map[string]any{
		"sourceDoc": doc1ID,
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 cloning doc, got %d (%s)", rec.Code, rec.Body.String())
	}
	cloned := decodeMap(t, rec)
	clonedID := cloned["id"].(string)
	if cloned["name"] != "Copy of Incident Response Hub" {
		t.Fatalf("expected default clone title, got %v", cloned["name"])
	}
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+clonedID+"/pages", nil, auth)
	if len(decodeMap(t, rec)["items"].([]any)) != 2 {
		t.Fatalf("expected cloned doc to have 2 pages")
	}

	// Delete child page.
	rec = doReq(t, tw, http.MethodDelete, "/apis/v1/docs/"+doc1ID+"/pages/"+childPageID, nil, auth)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 deleting page, got %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+doc1ID+"/pages/"+childPageID, nil, auth)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after deleting page, got %d", rec.Code)
	}

	// Delete doc2 and verify 404 afterward.
	rec = doReq(t, tw, http.MethodDelete, "/apis/v1/docs/"+doc2ID, nil, auth)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 deleting doc, got %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+doc2ID, nil, auth)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 getting deleted doc, got %d", rec.Code)
	}
}

func TestTablesColumnsRowsUpsertAndButtons(t *testing.T) {
	tw, _ := newTestTwin(t)
	auth := authBearer(DefaultAPIToken)

	// Create doc.
	rec := doReq(t, tw, http.MethodPost, "/apis/v1/docs", map[string]any{
		"title": "Security Operations",
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create doc failed: %d", rec.Code)
	}
	docID := decodeMap(t, rec)["id"].(string)

	// Create table with columns including a button column.
	rec = doReq(t, tw, http.MethodPost, "/apis/v1/docs/"+docID+"/tables", map[string]any{
		"name":          "Active Alerts",
		"displayColumn": "Title",
		"columns": []map[string]any{
			{"id": "c-key", "name": "AlertKey", "format": map[string]any{"type": "text"}},
			{"id": "c-title", "name": "Title", "format": map[string]any{"type": "text"}},
			{"id": "c-status", "name": "Status", "format": map[string]any{"type": "select"}},
			{"id": "c-escalate", "name": "Escalate", "format": map[string]any{"type": "button"}},
		},
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating table, got %d (%s)", rec.Code, rec.Body.String())
	}
	tbl := decodeMap(t, rec)
	tableID := tbl["id"].(string)
	if tbl["displayColumn"].(map[string]any)["id"] != "c-title" {
		t.Fatalf("expected displayColumn=c-title, got %v", tbl["displayColumn"])
	}

	// Create a view to verify tableTypes filtering and sortBy=name.
	rec = doReq(t, tw, http.MethodPost, "/apis/v1/docs/"+docID+"/tables", map[string]any{
		"name":      "A-View Alerts",
		"tableType": "view",
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating view, got %d", rec.Code)
	}

	// List tables with sortBy=name.
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+docID+"/tables?sortBy=name", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 listing tables, got %d", rec.Code)
	}
	tblItems := decodeMap(t, rec)["items"].([]any)
	if len(tblItems) != 2 || tblItems[0].(map[string]any)["name"] != "A-View Alerts" {
		t.Fatalf("expected sorted tables starting with A-View Alerts, got %v", tblItems)
	}

	// Filter by tableTypes=view.
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+docID+"/tables?tableTypes=view", nil, auth)
	viewItems := decodeMap(t, rec)["items"].([]any)
	if len(viewItems) != 1 || viewItems[0].(map[string]any)["tableType"] != "view" {
		t.Fatalf("expected 1 view table, got %v", viewItems)
	}

	// Get table by URL-encoded name.
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+docID+"/tables/Active%20Alerts", nil, auth)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["id"] != tableID {
		t.Fatalf("expected get table by name to return %s, got %d %s", tableID, rec.Code, rec.Body.String())
	}

	// List columns.
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+docID+"/tables/Active%20Alerts/columns", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 listing columns, got %d", rec.Code)
	}
	cols := decodeMap(t, rec)["items"].([]any)
	if len(cols) != 4 {
		t.Fatalf("expected 4 columns, got %d", len(cols))
	}

	// Batch insert 3 rows (mixing column IDs and column names).
	rec = doReq(t, tw, http.MethodPost, "/apis/v1/docs/"+docID+"/tables/"+tableID+"/rows", map[string]any{
		"rows": []map[string]any{
			{"cells": []map[string]any{
				{"column": "c-key", "value": "AL-1"},
				{"column": "Title", "value": "Suspicious SSH login"},
				{"column": "Status", "value": "Open"},
			}},
			{"cells": []map[string]any{
				{"column": "AlertKey", "value": "AL-2"},
				{"column": "c-title", "value": "TLS cert expiring"},
				{"column": "c-status", "value": "In Progress"},
			}},
			{"cells": []map[string]any{
				{"column": "AlertKey", "value": "AL-3"},
				{"column": "Title", "value": "Bucket policy drift"},
				{"column": "Status", "value": "Open"},
			}},
		},
	}, auth)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 inserting rows, got %d (%s)", rec.Code, rec.Body.String())
	}
	insResp := decodeMap(t, rec)
	addedIDs := insResp["addedRowIds"].([]any)
	if len(addedIDs) != 3 || insResp["requestId"] == "" {
		t.Fatalf("expected 3 addedRowIds and requestId, got %v", insResp)
	}
	row1ID := addedIDs[0].(string)
	row2ID := addedIDs[1].(string)
	row3ID := addedIDs[2].(string)

	// Verify live rowCount on GET table.
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+docID+"/tables/"+tableID, nil, auth)
	if decodeMap(t, rec)["rowCount"].(float64) != 3 {
		t.Fatalf("expected rowCount=3 on table")
	}

	// Upsert with keyColumns: update AL-1 and insert AL-4.
	rec = doReq(t, tw, http.MethodPost, "/apis/v1/docs/"+docID+"/tables/"+tableID+"/rows", map[string]any{
		"keyColumns": []string{"AlertKey"},
		"rows": []map[string]any{
			{"cells": []map[string]any{
				{"column": "AlertKey", "value": "AL-1"},
				{"column": "Status", "value": "Resolved"},
			}},
			{"cells": []map[string]any{
				{"column": "AlertKey", "value": "AL-4"},
				{"column": "Title", "value": "Leaked API token"},
				{"column": "Status", "value": "In Progress"},
			}},
		},
	}, auth)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on upsert, got %d (%s)", rec.Code, rec.Body.String())
	}
	upsertResp := decodeMap(t, rec)
	upsertAdded := upsertResp["addedRowIds"].([]any)
	if len(upsertAdded) != 1 {
		t.Fatalf("expected exactly 1 newly added row on upsert, got %v", upsertAdded)
	}
	row4ID := upsertAdded[0].(string)

	// Verify AL-1 was updated in place without creating a duplicate.
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+docID+"/tables/"+tableID+"/rows/"+row1ID+"?useColumnNames=true", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 getting row1, got %d", rec.Code)
	}
	r1Vals := decodeMap(t, rec)["values"].(map[string]any)
	if r1Vals["Status"] != "Resolved" || r1Vals["Title"] != "Suspicious SSH login" {
		t.Fatalf("expected AL-1 updated to Resolved keeping Title, got %v", r1Vals)
	}

	// Query rows with query=<col>:<val> (quoted value with space) and useColumnNames=false (default).
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+docID+"/tables/"+tableID+"/rows?query="+url.QueryEscape(`Status:"In Progress"`), nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 querying rows, got %d (%s)", rec.Code, rec.Body.String())
	}
	qRows := decodeMap(t, rec)["items"].([]any)
	if len(qRows) != 2 {
		t.Fatalf("expected 2 rows with Status=In Progress, got %d (%v)", len(qRows), qRows)
	}
	// Default useColumnNames=false returns column IDs.
	firstRowVals := qRows[0].(map[string]any)["values"].(map[string]any)
	if firstRowVals["c-status"] != "In Progress" {
		t.Fatalf("expected column ID keys when useColumnNames=false, got %v", firstRowVals)
	}

	// Invalid query syntax (missing colon) -> 400.
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+docID+"/tables/"+tableID+"/rows?query=InvalidNoColon", nil, auth)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid query syntax, got %d", rec.Code)
	}

	// Pagination over rows (4 total rows, limit=2).
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+docID+"/tables/"+tableID+"/rows?limit=2&useColumnNames=true", nil, auth)
	rp1 := decodeMap(t, rec)
	if len(rp1["items"].([]any)) != 2 || rp1["nextPageToken"] == nil {
		t.Fatalf("expected 2 rows on page 1 with nextPageToken, got %v", rp1)
	}
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+docID+"/tables/"+tableID+"/rows?limit=2&useColumnNames=true&pageToken="+url.QueryEscape(rp1["nextPageToken"].(string)), nil, auth)
	rp2 := decodeMap(t, rec)
	if len(rp2["items"].([]any)) != 2 || rp2["nextPageToken"] != nil {
		t.Fatalf("expected 2 rows on final page 2, got %v", rp2)
	}

	// Fetch row by display column name.
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+docID+"/tables/Active%20Alerts/rows/TLS%20cert%20expiring?useColumnNames=true", nil, auth)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["id"] != row2ID {
		t.Fatalf("expected row lookup by name to find %s, got %d %s", row2ID, rec.Code, rec.Body.String())
	}

	// PUT single row update.
	rec = doReq(t, tw, http.MethodPut, "/apis/v1/docs/"+docID+"/tables/"+tableID+"/rows/"+row3ID, map[string]any{
		"row": map[string]any{
			"cells": []map[string]any{
				{"column": "Status", "value": "Mitigated"},
			},
		},
	}, auth)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 updating row, got %d (%s)", rec.Code, rec.Body.String())
	}
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+docID+"/tables/"+tableID+"/rows/"+row3ID+"?useColumnNames=true", nil, auth)
	if decodeMap(t, rec)["values"].(map[string]any)["Status"] != "Mitigated" {
		t.Fatalf("expected row3 Status=Mitigated")
	}

	// Push button column by name -> 202 + persisted ButtonEvent + mutationStatus.
	rec = doReq(t, tw, http.MethodPost, "/apis/v1/docs/"+docID+"/tables/Active%20Alerts/rows/"+row4ID+"/buttons/Escalate", nil, auth)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 pushing button, got %d (%s)", rec.Code, rec.Body.String())
	}
	btnResp := decodeMap(t, rec)
	btnReqID := btnResp["requestId"].(string)
	if btnResp["rowId"] != row4ID || btnResp["columnId"] != "c-escalate" || btnReqID == "" {
		t.Fatalf("unexpected pushButton response: %v", btnResp)
	}

	// Verify button push event persisted via GET and Twin.ListButtonEvents.
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+docID+"/tables/"+tableID+"/rows/"+row4ID+"/buttons/c-escalate", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 listing button events, got %d", rec.Code)
	}
	btnEvents := decodeMap(t, rec)["items"].([]any)
	if len(btnEvents) != 1 || btnEvents[0].(map[string]any)["requestId"] != btnReqID {
		t.Fatalf("expected 1 recorded button event matching %s, got %v", btnReqID, btnEvents)
	}
	allEvents, err := tw.ListButtonEvents(context.Background())
	if err != nil || len(allEvents) != 1 || allEvents[0].ColumnName != "Escalate" {
		t.Fatalf("unexpected ListButtonEvents: %v, err=%v", allEvents, err)
	}

	// Verify GET /apis/v1/mutationStatus/{requestId}.
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/mutationStatus/"+btnReqID, nil, auth)
	if rec.Code != http.StatusOK || decodeMap(t, rec)["completed"] != true {
		t.Fatalf("expected completed=true for mutationStatus, got %d %s", rec.Code, rec.Body.String())
	}

	// Pushing a non-button column -> 400.
	rec = doReq(t, tw, http.MethodPost, "/apis/v1/docs/"+docID+"/tables/"+tableID+"/rows/"+row4ID+"/buttons/Status", nil, auth)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 pushing non-button column, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Unknown column on insert -> 400.
	rec = doReq(t, tw, http.MethodPost, "/apis/v1/docs/"+docID+"/tables/"+tableID+"/rows", map[string]any{
		"rows": []map[string]any{
			{"cells": []map[string]any{{"column": "DoesNotExist", "value": "x"}}},
		},
	}, auth)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown column, got %d", rec.Code)
	}

	// DELETE single row.
	rec = doReq(t, tw, http.MethodDelete, "/apis/v1/docs/"+docID+"/tables/"+tableID+"/rows/"+row3ID, nil, auth)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 deleting single row, got %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+docID+"/tables/"+tableID+"/rows/"+row3ID, nil, auth)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for deleted row3, got %d", rec.Code)
	}

	// DELETE batch rows.
	rec = doReq(t, tw, http.MethodDelete, "/apis/v1/docs/"+docID+"/tables/"+tableID+"/rows", map[string]any{
		"rowIds": []string{row1ID, row2ID},
	}, auth)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on batch delete, got %d (%s)", rec.Code, rec.Body.String())
	}
	delResp := decodeMap(t, rec)
	if len(delResp["rowIds"].([]any)) != 2 {
		t.Fatalf("expected 2 deleted rowIds, got %v", delResp)
	}

	// Verify only row4 remains.
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs/"+docID+"/tables/"+tableID+"/rows", nil, auth)
	rem := decodeMap(t, rec)["items"].([]any)
	if len(rem) != 1 || rem[0].(map[string]any)["id"] != row4ID {
		t.Fatalf("expected only %s remaining, got %v", row4ID, rem)
	}
}

func TestWebhooksDelivery(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	type receivedHook struct {
		event string
		sig   string
		body  []byte
	}
	ch := make(chan receivedHook, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ch <- receivedHook{
			event: r.Header.Get("X-Coda-Event"),
			sig:   r.Header.Get("X-Coda-Signature"),
			body:  b,
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	secret := "coda-wh-secret-123"
	if err := tw.Seed(ctx, map[string]any{
		"docs": []map[string]any{
			{
				"id":   "doc-wh",
				"name": "Automation Doc",
				"tables": []map[string]any{
					{
						"id":   "grid-wh",
						"name": "Tasks",
						"columns": []map[string]any{
							{"id": "c-name", "name": "Name", "format": map[string]any{"type": "text"}},
							{"id": "c-run", "name": "Run", "format": map[string]any{"type": "button"}},
						},
						"rows": []map[string]any{
							{"id": "i-wh1", "values": map[string]any{"Name": "Deploy patch"}},
						},
					},
				},
			},
		},
		"webhooks": []map[string]any{
			{
				"id":     "wh-1",
				"docId":  "doc-wh",
				"url":    srv.URL,
				"secret": secret,
				"events": []string{"button.pushed"},
			},
		},
	}); err != nil {
		t.Fatalf("seed webhook scenario: %v", err)
	}

	rec := doReq(t, tw, http.MethodPost, "/apis/v1/docs/doc-wh/tables/grid-wh/rows/i-wh1/buttons/Run", nil, authBearer(DefaultAPIToken))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 pushing button, got %d (%s)", rec.Code, rec.Body.String())
	}

	select {
	case got := <-ch:
		if got.event != "button.pushed" {
			t.Fatalf("expected X-Coda-Event=button.pushed, got %q", got.event)
		}
		wantSig := "sha256=" + saasutil.HMACSHA256Hex(secret, got.body)
		if got.sig != wantSig {
			t.Fatalf("signature mismatch: got %q, want %q", got.sig, wantSig)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for webhook delivery")
	}
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	if err := tw.Seed(ctx, map[string]any{
		"tokens": []map[string]any{
			{"id": "tok-seed", "token": "coda-seed-tok", "owner": "Seed Bot", "email": "seed@acme.simverse"},
		},
		"docs": []map[string]any{
			{
				"id":   "doc-ops",
				"name": "Ops Tracker",
				"pages": []map[string]any{
					{"id": "canvas-home", "name": "Home", "content": "Welcome"},
				},
				"tables": []map[string]any{
					{
						"id":   "grid-tasks",
						"name": "Tasks",
						"columns": []map[string]any{
							{"id": "c-task", "name": "Task", "format": map[string]any{"type": "text"}},
							{"id": "c-state", "name": "State", "format": map[string]any{"type": "select"}},
						},
						"rows": []map[string]any{
							{"id": "i-t1", "values": map[string]any{"Task": "Audit IAM", "State": "Open"}},
						},
					},
				},
			},
		},
	}); err != nil {
		t.Fatalf("seed coda: %v", err)
	}

	// Verify seeded token and seeded records are accessible.
	rec := doReq(t, tw, http.MethodGet, "/apis/v1/docs/doc-ops/tables/Tasks/rows?useColumnNames=true", nil, authBearer("coda-seed-tok"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded token, got %d (%s)", rec.Code, rec.Body.String())
	}
	items := decodeMap(t, rec)["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["values"].(map[string]any)["Task"] != "Audit IAM" {
		t.Fatalf("unexpected seeded rows: %v", items)
	}

	// Reset clears all seeded state and custom tokens.
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("reset: %v", err)
	}

	// Seeded token no longer valid.
	assertUnauthorizedJSON(t, doReq(t, tw, http.MethodGet, "/apis/v1/whoami", nil, authBearer("coda-seed-tok")))

	// Built-in default token still works and docs list is now empty.
	rec = doReq(t, tw, http.MethodGet, "/apis/v1/docs", nil, authBearer(DefaultAPIToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 after reset with default token, got %d", rec.Code)
	}
	if len(decodeMap(t, rec)["items"].([]any)) != 0 {
		t.Fatalf("expected 0 docs after Reset()")
	}
}

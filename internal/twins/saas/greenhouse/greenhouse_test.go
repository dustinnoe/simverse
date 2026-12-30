package greenhouse

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func newTestTwin(t *testing.T) *Twin {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://:memory:")
	if err != nil {
		t.Fatalf("open memory store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	tw := New("simverse", st)
	if err := tw.Reset(context.Background()); err != nil {
		t.Fatalf("reset twin: %v", err)
	}
	return tw
}

func basicHeader(user, pass string) map[string]string {
	enc := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return map[string]string{
		"Authorization": "Basic " + enc,
	}
}

func defaultAuth() map[string]string {
	return basicHeader(DefaultAPIKey, "")
}

func withOnBehalfOf(base map[string]string, userID string) map[string]string {
	out := make(map[string]string, len(base)+1)
	for k, v := range base {
		out[k] = v
	}
	out["On-Behalf-Of"] = userID
	return out
}

func doReq(t *testing.T, tw *Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			rdr = strings.NewReader(v)
		case []byte:
			rdr = bytes.NewReader(v)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal request body: %v", err)
			}
			rdr = bytes.NewReader(b)
		}
	}
	req := httptest.NewRequest(method, path, rdr)
	req.Host = "harvest.greenhouse.simverse"
	if body != nil && headers["Content-Type"] == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, req)
	return rec
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON map (status=%d): %v; body=%s", rec.Code, err, rec.Body.String())
	}
	return out
}

func decodeSlice(t *testing.T, rec *httptest.ResponseRecorder) []map[string]any {
	t.Helper()
	var out []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode JSON slice (status=%d): %v; body=%s", rec.Code, err, rec.Body.String())
	}
	return out
}

func TestTwinMetadataAndHealth(t *testing.T) {
	tw := newTestTwin(t)
	if tw.Name() != "greenhouse" {
		t.Fatalf("expected name greenhouse, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	want := []string{"greenhouse.simverse", "harvest.greenhouse.simverse"}
	if len(hosts) != len(want) || hosts[0] != want[0] || hosts[1] != want[1] {
		t.Fatalf("unexpected hostnames: got %v want %v", hosts, want)
	}

	for _, path := range []string{"/", "/health"} {
		rec := doReq(t, tw, http.MethodGet, path, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", path, rec.Code)
		}
		m := decodeMap(t, rec)
		if m["service"] != "simverse-greenhouse" || m["status"] != "ok" {
			t.Fatalf("unexpected health body for %s: %v", path, m)
		}
	}
}

func TestAuthenticationEnforcement(t *testing.T) {
	tw := newTestTwin(t)
	ctx := context.Background()

	assertAuth401 := func(name string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: expected 401, got %d (body=%s)", name, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("WWW-Authenticate"); got != `Basic realm="Greenhouse Harvest API"` {
			t.Fatalf("%s: unexpected WWW-Authenticate header: %q", name, got)
		}
		m := decodeMap(t, rec)
		if m["message"] != "Invalid Basic Auth credentials" {
			t.Fatalf("%s: expected exact Greenhouse auth error message, got %v", name, m)
		}
	}

	// 1. Missing Authorization header -> 401
	assertAuth401("missing auth", doReq(t, tw, http.MethodGet, "/v1/jobs", nil, nil))

	// 2. Bearer auth with valid key -> 401 (Greenhouse Harvest v1 is Basic ONLY)
	assertAuth401("bearer scheme", doReq(t, tw, http.MethodGet, "/v1/jobs", nil, map[string]string{
		"Authorization": "Bearer " + DefaultAPIKey,
	}))

	// 3. Token scheme -> 401
	assertAuth401("token scheme", doReq(t, tw, http.MethodGet, "/v1/jobs", nil, map[string]string{
		"Authorization": "Token " + DefaultAPIKey,
	}))

	// 4. Basic auth with non-empty password -> 401 (Harvest API requires empty password)
	assertAuth401("basic non-empty password", doReq(t, tw, http.MethodGet, "/v1/jobs", nil, basicHeader(DefaultAPIKey, "notempty")))

	// 5. Unknown Basic API key -> 401
	assertAuth401("unknown api key", doReq(t, tw, http.MethodGet, "/v1/jobs", nil, basicHeader("unknown_harvest_key", "")))

	// 6. Valid default Basic Auth (<api_key>:) -> 200
	rec := doReq(t, tw, http.MethodGet, "/v1/jobs", nil, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("valid default auth expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 7. Seed custom API key and expired key
	if err := tw.Seed(ctx, map[string]any{
		"api_keys": []string{"gh_custom_seeded_key_123"},
		"credentials": []map[string]any{
			{
				"id":         "expired-key",
				"kind":       "api_key",
				"token":      "gh_expired_key",
				"expires_at": time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339),
			},
		},
	}); err != nil {
		t.Fatalf("seed auth: %v", err)
	}

	rec = doReq(t, tw, http.MethodGet, "/v1/jobs", nil, basicHeader("gh_custom_seeded_key_123", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("seeded custom key expected 200, got %d", rec.Code)
	}

	// Expired key rejected
	assertAuth401("expired key", doReq(t, tw, http.MethodGet, "/v1/jobs", nil, basicHeader("gh_expired_key", "")))

	// 8. Revoke seeded custom key -> 401
	revoked, err := tw.AuthStore().RevokeByToken(ctx, "gh_custom_seeded_key_123")
	if err != nil || !revoked {
		t.Fatalf("expected revocation to succeed, revoked=%v err=%v", revoked, err)
	}
	assertAuth401("revoked custom key", doReq(t, tw, http.MethodGet, "/v1/jobs", nil, basicHeader("gh_custom_seeded_key_123", "")))

	// 9. Revoke default key -> 401
	revoked, err = tw.AuthStore().RevokeByToken(ctx, DefaultAPIKey)
	if err != nil || !revoked {
		t.Fatalf("expected default revocation to succeed, revoked=%v err=%v", revoked, err)
	}
	assertAuth401("revoked default key", doReq(t, tw, http.MethodGet, "/v1/jobs", nil, defaultAuth()))
}

func TestJobsAndStagesCRUD(t *testing.T) {
	tw := newTestTwin(t)

	// Invalid JSON -> 400
	rec := doReq(t, tw, http.MethodPost, "/v1/jobs", "{bad json", defaultAuth())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed JSON, got %d", rec.Code)
	}

	// Missing name -> 422
	rec = doReq(t, tw, http.MethodPost, "/v1/jobs", map[string]any{"requisition_id": "REQ-1"}, defaultAuth())
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on missing name, got %d", rec.Code)
	}

	// Invalid On-Behalf-Of -> 422
	rec = doReq(t, tw, http.MethodPost, "/v1/jobs", map[string]any{"name": "Staff Engineer"}, withOnBehalfOf(defaultAuth(), "not-a-number"))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on invalid On-Behalf-Of, got %d", rec.Code)
	}

	// Create Job 1 with On-Behalf-Of
	rec = doReq(t, tw, http.MethodPost, "/v1/jobs", map[string]any{
		"name":               "Senior Security Engineer",
		"requisition_id":     "SEC-2026-01",
		"status":             "open",
		"department_ids":     []int64{10},
		"office_ids":         []int64{20},
		"number_of_openings": 2,
	}, withOnBehalfOf(defaultAuth(), "9001"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/jobs expected 201, got %d (%s)", rec.Code, rec.Body.String())
	}
	job1 := decodeMap(t, rec)
	job1ID := int64(job1["id"].(float64))
	if job1["name"] != "Senior Security Engineer" || job1["status"] != "open" {
		t.Fatalf("unexpected job1: %v", job1)
	}
	if int64(job1["created_by_user_id"].(float64)) != 9001 {
		t.Fatalf("expected created_by_user_id=9001, got %v", job1["created_by_user_id"])
	}

	// Create Job 2 (draft)
	rec = doReq(t, tw, http.MethodPost, "/v1/jobs", map[string]any{
		"name":           "Staff Platform Engineer",
		"requisition_id": "ENG-2026-02",
		"status":         "draft",
	}, defaultAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/jobs #2 expected 201, got %d", rec.Code)
	}

	// List Jobs with status filter
	rec = doReq(t, tw, http.MethodGet, "/v1/jobs?status=open", nil, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/jobs?status=open expected 200, got %d", rec.Code)
	}
	openJobs := decodeSlice(t, rec)
	if len(openJobs) != 1 || openJobs[0]["requisition_id"] != "SEC-2026-01" {
		t.Fatalf("expected 1 open job, got %v", openJobs)
	}

	// Pagination Link header check
	rec = doReq(t, tw, http.MethodGet, "/v1/jobs?per_page=1&page=1", nil, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("paginated GET /v1/jobs expected 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("Link"), `rel="next"`) {
		t.Fatalf("expected Link rel=next header, got %q", rec.Header().Get("Link"))
	}

	// Get Job & 404
	rec = doReq(t, tw, http.MethodGet, "/v1/jobs/999999", nil, defaultAuth())
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown job, got %d", rec.Code)
	}

	// PATCH Job -> close it
	rec = doReq(t, tw, http.MethodPatch, "/v1/jobs/"+idKey(job1ID), map[string]any{
		"name":   "Principal Security Engineer",
		"status": "closed",
		"notes":  "Filled internally",
	}, withOnBehalfOf(defaultAuth(), "9002"))
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH /v1/jobs expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	updated := decodeMap(t, rec)
	if updated["name"] != "Principal Security Engineer" || updated["status"] != "closed" || updated["closed_at"] == nil {
		t.Fatalf("unexpected updated job: %v", updated)
	}
	if int64(updated["updated_by_user_id"].(float64)) != 9002 {
		t.Fatalf("expected updated_by_user_id=9002, got %v", updated["updated_by_user_id"])
	}

	// GET /v1/jobs/{id}/stages returns the 5 default stages in priority order
	rec = doReq(t, tw, http.MethodGet, "/v1/jobs/"+idKey(job1ID)+"/stages", nil, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/jobs/{id}/stages expected 200, got %d", rec.Code)
	}
	stages := decodeSlice(t, rec)
	if len(stages) != 5 {
		t.Fatalf("expected 5 default stages, got %d", len(stages))
	}
	if stages[0]["name"] != "Application Review" || stages[4]["name"] != "Offer" {
		t.Fatalf("unexpected default stage order: %v", stages)
	}

	// Missing job stages -> 404
	rec = doReq(t, tw, http.MethodGet, "/v1/jobs/999999/stages", nil, defaultAuth())
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown job stages, got %d", rec.Code)
	}
}

func TestCandidatesNotesAndDelete(t *testing.T) {
	tw := newTestTwin(t)

	// Create a job first
	jobRec := doReq(t, tw, http.MethodPost, "/v1/jobs", map[string]any{"name": "Backend Engineer"}, defaultAuth())
	jobID := int64(decodeMap(t, jobRec)["id"].(float64))

	// Create Candidate 1 with inline email & application
	rec := doReq(t, tw, http.MethodPost, "/v1/candidates", map[string]any{
		"first_name": "Alice",
		"last_name":  "Mercer",
		"company":    "Acme Corp",
		"title":      "Engineer",
		"email_addresses": []map[string]any{
			{"value": "Alice.Mercer@example.com", "type": "personal"},
		},
		"tags": []string{"golang", "security"},
		"applications": []map[string]any{
			{"job_id": jobID},
		},
	}, withOnBehalfOf(defaultAuth(), "4201"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/candidates expected 201, got %d (%s)", rec.Code, rec.Body.String())
	}
	cand1 := decodeMap(t, rec)
	cand1ID := int64(cand1["id"].(float64))
	if int64(cand1["created_by_user_id"].(float64)) != 4201 {
		t.Fatalf("expected created_by_user_id=4201, got %v", cand1["created_by_user_id"])
	}
	appIDs := cand1["application_ids"].([]any)
	if len(appIDs) != 1 {
		t.Fatalf("expected 1 inline application, got %v", appIDs)
	}

	// Create Candidate 2 with a different email
	rec = doReq(t, tw, http.MethodPost, "/v1/candidates", map[string]any{
		"first_name": "Bob",
		"last_name":  "Vance",
		"email_addresses": []map[string]any{
			{"value": "bob@vance.example", "type": "work"},
		},
	}, defaultAuth())
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/candidates #2 expected 201, got %d", rec.Code)
	}

	// Filter candidates by ?email= (case-insensitive)
	rec = doReq(t, tw, http.MethodGet, "/v1/candidates?email=alice.mercer@example.com", nil, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/candidates?email expected 200, got %d", rec.Code)
	}
	list := decodeSlice(t, rec)
	if len(list) != 1 || int64(list[0]["id"].(float64)) != cand1ID {
		t.Fatalf("expected only Alice from email filter, got %v", list)
	}

	// PATCH candidate
	rec = doReq(t, tw, http.MethodPatch, "/v1/candidates/"+idKey(cand1ID), map[string]any{
		"title": "Senior Engineer",
		"tags":  []string{"golang", "security", "referral"},
	}, withOnBehalfOf(defaultAuth(), "4202"))
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH /v1/candidates expected 200, got %d", rec.Code)
	}
	patched := decodeMap(t, rec)
	if patched["title"] != "Senior Engineer" || int64(patched["updated_by_user_id"].(float64)) != 4202 {
		t.Fatalf("unexpected patched candidate: %v", patched)
	}

	// POST /v1/candidates/{id}/activity_feed/notes (uses On-Behalf-Of when user_id omitted)
	rec = doReq(t, tw, http.MethodPost, "/v1/candidates/"+idKey(cand1ID)+"/activity_feed/notes", map[string]any{
		"body":       "Strong systems architecture background.",
		"visibility": "private",
	}, withOnBehalfOf(defaultAuth(), "4203"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST activity_feed/notes expected 201, got %d (%s)", rec.Code, rec.Body.String())
	}
	note := decodeMap(t, rec)
	if note["body"] != "Strong systems architecture background." || note["private"] != true {
		t.Fatalf("unexpected note: %v", note)
	}
	if int64(note["user_id"].(float64)) != 4203 || int64(note["created_by_user_id"].(float64)) != 4203 {
		t.Fatalf("expected On-Behalf-Of user_id 4203 on note, got %v", note)
	}

	// Verify note persisted in activity feed
	rec = doReq(t, tw, http.MethodGet, "/v1/candidates/"+idKey(cand1ID)+"/activity_feed/notes", nil, defaultAuth())
	if rec.Code != http.StatusOK || len(decodeSlice(t, rec)) != 1 {
		t.Fatalf("expected 1 persisted note, got status=%d body=%s", rec.Code, rec.Body.String())
	}

	// DELETE candidate with On-Behalf-Of
	rec = doReq(t, tw, http.MethodDelete, "/v1/candidates/"+idKey(cand1ID), nil, withOnBehalfOf(defaultAuth(), "4209"))
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/candidates expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	delResp := decodeMap(t, rec)
	if int64(delResp["on_behalf_of"].(float64)) != 4209 {
		t.Fatalf("expected on_behalf_of=4209 in delete response, got %v", delResp)
	}

	// Candidate and cascaded application are gone
	rec = doReq(t, tw, http.MethodGet, "/v1/candidates/"+idKey(cand1ID), nil, defaultAuth())
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after candidate delete, got %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/applications", nil, defaultAuth())
	if len(decodeSlice(t, rec)) != 0 {
		t.Fatalf("expected applications cascaded on candidate delete")
	}

	// Verify audit logs captured On-Behalf-Of writes
	audits, err := tw.AuditLogs(context.Background())
	if err != nil || len(audits) < 4 {
		t.Fatalf("expected >=4 audit records, got %d (err=%v)", len(audits), err)
	}
}

func TestApplicationLifecycleAndSignedHireWebhook(t *testing.T) {
	tw := newTestTwin(t)
	ctx := context.Background()

	// Spin up an httptest webhook receiver to verify Greenhouse's exact Signature header and payload.
	const whSecret = "greenhouse_super_secret_key_99"
	type capturedDelivery struct {
		Sig     string
		EventID string
		Body    []byte
	}
	var (
		mu         sync.Mutex
		deliveries []capturedDelivery
		gotHire    = make(chan capturedDelivery, 4)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		d := capturedDelivery{
			Sig:     r.Header.Get("Signature"),
			EventID: r.Header.Get("Greenhouse-Event-ID"),
			Body:    raw,
		}
		mu.Lock()
		deliveries = append(deliveries, d)
		mu.Unlock()
		var env map[string]any
		if json.Unmarshal(raw, &env) == nil && env["action"] == "hire_candidate" {
			gotHire <- d
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Seed job, two candidates, and webhook subscribed to hire_candidate
	if err := tw.Seed(ctx, map[string]any{
		"jobs": []map[string]any{
			{"id": 100, "name": "Detection Engineer", "status": "open"},
		},
		"candidates": []map[string]any{
			{"id": 200, "first_name": "Elena", "last_name": "Rostova", "email": "elena@simverse.test"},
			{"id": 201, "first_name": "Marcus", "last_name": "Cole", "email": "marcus@simverse.test"},
		},
		"webhooks": []map[string]any{
			{
				"id":     "wh-hire-1",
				"name":   "HRIS Onboarding Hook",
				"url":    srv.URL,
				"secret": whSecret,
				"events": []string{"hire_candidate"},
				"active": true,
			},
		},
	}); err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	// Fetch job stages so we know their exact IDs
	stageRec := doReq(t, tw, http.MethodGet, "/v1/jobs/100/stages", nil, defaultAuth())
	stages := decodeSlice(t, stageRec)
	if len(stages) != 5 {
		t.Fatalf("expected 5 stages, got %d", len(stages))
	}
	stage0ID := int64(stages[0]["id"].(float64))
	stage1ID := int64(stages[1]["id"].(float64))
	stage4ID := int64(stages[4]["id"].(float64))

	// Create application for Elena -> POST /v1/candidates/200/applications
	rec := doReq(t, tw, http.MethodPost, "/v1/candidates/200/applications", map[string]any{
		"job_id": 100,
	}, withOnBehalfOf(defaultAuth(), "777"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/candidates/200/applications expected 201, got %d (%s)", rec.Code, rec.Body.String())
	}
	app1 := decodeMap(t, rec)
	app1ID := int64(app1["id"].(float64))
	if app1["status"] != "active" {
		t.Fatalf("expected active status, got %v", app1["status"])
	}
	curStage := app1["current_stage"].(map[string]any)
	if int64(curStage["id"].(float64)) != stage0ID {
		t.Fatalf("expected initial stage %d, got %v", stage0ID, curStage)
	}

	// Advance with wrong from_stage_id -> 422
	rec = doReq(t, tw, http.MethodPost, "/v1/applications/"+idKey(app1ID)+"/advance", map[string]any{
		"from_stage_id": stage4ID,
	}, defaultAuth())
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on mismatched from_stage_id, got %d", rec.Code)
	}

	// Advance -> stage 1 (Recruiter Screen)
	rec = doReq(t, tw, http.MethodPost, "/v1/applications/"+idKey(app1ID)+"/advance", map[string]any{
		"from_stage_id": stage0ID,
	}, withOnBehalfOf(defaultAuth(), "778"))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /advance expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	advApp := decodeMap(t, rec)
	if int64(advApp["current_stage"].(map[string]any)["id"].(float64)) != stage1ID {
		t.Fatalf("expected stage %d after advance, got %v", stage1ID, advApp["current_stage"])
	}

	// Move from stage 1 -> stage 4 (Offer)
	rec = doReq(t, tw, http.MethodPost, "/v1/applications/"+idKey(app1ID)+"/move", map[string]any{
		"from_stage_id": stage1ID,
		"to_stage_id":   stage4ID,
	}, withOnBehalfOf(defaultAuth(), "779"))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /move expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	movedApp := decodeMap(t, rec)
	if int64(movedApp["current_stage"].(map[string]any)["id"].(float64)) != stage4ID {
		t.Fatalf("expected stage %d after move, got %v", stage4ID, movedApp["current_stage"])
	}

	// Attempting to advance past final stage -> 422
	rec = doReq(t, tw, http.MethodPost, "/v1/applications/"+idKey(app1ID)+"/advance", nil, defaultAuth())
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 advancing past final stage, got %d", rec.Code)
	}

	// Hire Elena -> POST /v1/applications/{id}/hire (fires hire_candidate webhook!)
	rec = doReq(t, tw, http.MethodPost, "/v1/applications/"+idKey(app1ID)+"/hire", map[string]any{
		"start_date": "2027-01-15",
	}, withOnBehalfOf(defaultAuth(), "780"))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /hire expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	hiredApp := decodeMap(t, rec)
	if hiredApp["status"] != "hired" || hiredApp["start_date"] != "2027-01-15" || hiredApp["current_stage"] != nil {
		t.Fatalf("unexpected hired application: %v", hiredApp)
	}

	// Wait for signed hire_candidate webhook delivery
	select {
	case del := <-gotHire:
		wantSig := "sha256 " + saasutil.HMACSHA256Hex(whSecret, del.Body)
		if del.Sig != wantSig {
			t.Fatalf("webhook Signature mismatch: got %q want %q", del.Sig, wantSig)
		}
		if del.EventID == "" {
			t.Fatalf("expected Greenhouse-Event-ID header on webhook delivery")
		}
		var env map[string]any
		if err := json.Unmarshal(del.Body, &env); err != nil {
			t.Fatalf("unmarshal webhook body: %v", err)
		}
		if env["action"] != "hire_candidate" {
			t.Fatalf("expected action=hire_candidate, got %v", env["action"])
		}
		pl := env["payload"].(map[string]any)
		whApp := pl["application"].(map[string]any)
		if whApp["status"] != "hired" || int64(whApp["id"].(float64)) != app1ID {
			t.Fatalf("unexpected webhook application payload: %v", whApp)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for hire_candidate webhook delivery")
	}

	// Verify delivery recorded in store (poll briefly for async repo Put)
	deadline := time.Now().Add(2 * time.Second)
	for {
		dels, err := tw.WebhookDeliveries(ctx)
		if err == nil && len(dels) > 0 && dels[0].StatusCode == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected recorded webhook delivery with status 200, got %v (err=%v)", dels, err)
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Create application for Marcus and reject it
	rec = doReq(t, tw, http.MethodPost, "/v1/candidates/201/applications", map[string]any{"job_id": 100}, defaultAuth())
	app2ID := int64(decodeMap(t, rec)["id"].(float64))

	rec = doReq(t, tw, http.MethodPost, "/v1/applications/"+idKey(app2ID)+"/reject", map[string]any{
		"rejection_reason_id": 5,
		"rejection_reason":    "Lacking required Go experience",
		"notes":               "Encourage reapplying next year",
	}, withOnBehalfOf(defaultAuth(), "781"))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /reject expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	rejApp := decodeMap(t, rec)
	if rejApp["status"] != "rejected" || rejApp["rejected_at"] == nil {
		t.Fatalf("unexpected rejected application: %v", rejApp)
	}

	// Rejecting or advancing an already rejected application -> 422
	rec = doReq(t, tw, http.MethodPost, "/v1/applications/"+idKey(app2ID)+"/advance", nil, defaultAuth())
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 advancing rejected application, got %d", rec.Code)
	}

	// Filter applications by status=hired and status=rejected
	rec = doReq(t, tw, http.MethodGet, "/v1/applications?status=hired", nil, defaultAuth())
	if len(decodeSlice(t, rec)) != 1 {
		t.Fatalf("expected 1 hired application")
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/applications?status=rejected", nil, defaultAuth())
	if len(decodeSlice(t, rec)) != 1 {
		t.Fatalf("expected 1 rejected application")
	}
}

func TestOffersInterviewsScorecardsAndReset(t *testing.T) {
	tw := newTestTwin(t)
	ctx := context.Background()

	if err := tw.Seed(ctx, map[string]any{
		"api_keys": []string{"gh_seed_key_reset_test"},
		"jobs": []map[string]any{
			{"id": 500, "name": "Cloud Security Architect"},
		},
		"candidates": []map[string]any{
			{"id": 600, "first_name": "Nadia", "last_name": "Kouri", "email": "nadia@example.com"},
		},
		"applications": []map[string]any{
			{"id": 700, "candidate_id": 600, "job_id": 500, "status": "active"},
		},
		"offers": []map[string]any{
			{
				"id":             800,
				"application_id": 700,
				"job_id":         500,
				"candidate_id":   600,
				"status":         "unresolved",
				"starts_at":      "2027-02-01",
			},
		},
		"scorecards": []map[string]any{
			{
				"id":                     900,
				"application_id":         700,
				"candidate_id":           600,
				"interview":              "System Design",
				"overall_recommendation": "strong_yes",
				"attributes": []map[string]any{
					{"name": "Cloud Security", "type": "Skills", "rating": "strong_yes"},
				},
			},
		},
	}); err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	// Offers: GET list, GET single, PATCH status -> accepted
	rec := doReq(t, tw, http.MethodGet, "/v1/offers?application_id=700", nil, defaultAuth())
	if rec.Code != http.StatusOK || len(decodeSlice(t, rec)) != 1 {
		t.Fatalf("GET /v1/offers expected 1 offer, got status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, tw, http.MethodGet, "/v1/offers/800", nil, defaultAuth())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/offers/800 expected 200, got %d", rec.Code)
	}

	rec = doReq(t, tw, http.MethodPatch, "/v1/offers/800", map[string]any{
		"status":    "accepted",
		"starts_at": "2027-02-15",
	}, withOnBehalfOf(defaultAuth(), "555"))
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH /v1/offers/800 expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	off := decodeMap(t, rec)
	if off["status"] != "accepted" || off["starts_at"] != "2027-02-15" || off["resolved_at"] == nil {
		t.Fatalf("unexpected patched offer: %v", off)
	}
	if int64(off["updated_by_user_id"].(float64)) != 555 {
		t.Fatalf("expected updated_by_user_id=555, got %v", off["updated_by_user_id"])
	}

	// Invalid offer status -> 422
	rec = doReq(t, tw, http.MethodPatch, "/v1/offers/800", map[string]any{"status": "bogus"}, defaultAuth())
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on invalid offer status, got %d", rec.Code)
	}

	// Scheduled Interviews: POST, GET list, PATCH, DELETE
	rec = doReq(t, tw, http.MethodPost, "/v1/scheduled_interviews", map[string]any{
		"application_id":         700,
		"start":                  "2027-01-10T16:00:00Z",
		"end":                    "2027-01-10T17:00:00Z",
		"location":               "Zoom Room A",
		"video_conferencing_url": "https://zoom.simverse/j/123456",
		"interview":              map[string]any{"id": 12, "name": "Architecture Deep Dive"},
		"interviewers": []map[string]any{
			{"id": 301, "name": "Principal Eng", "email": "principal@acme.simverse"},
		},
	}, withOnBehalfOf(defaultAuth(), "556"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/scheduled_interviews expected 201, got %d (%s)", rec.Code, rec.Body.String())
	}
	iv := decodeMap(t, rec)
	ivID := int64(iv["id"].(float64))
	if iv["status"] != "scheduled" || iv["start"].(map[string]any)["date_time"] != "2027-01-10T16:00:00Z" {
		t.Fatalf("unexpected scheduled interview: %v", iv)
	}
	if int64(iv["created_by_user_id"].(float64)) != 556 {
		t.Fatalf("expected created_by_user_id=556, got %v", iv["created_by_user_id"])
	}

	rec = doReq(t, tw, http.MethodGet, "/v1/scheduled_interviews?application_id=700", nil, defaultAuth())
	if rec.Code != http.StatusOK || len(decodeSlice(t, rec)) != 1 {
		t.Fatalf("GET /v1/scheduled_interviews expected 1 item, got %d (%s)", rec.Code, rec.Body.String())
	}

	rec = doReq(t, tw, http.MethodPatch, "/v1/scheduled_interviews/"+idKey(ivID), map[string]any{
		"status": "complete",
	}, defaultAuth())
	if rec.Code != http.StatusOK || decodeMap(t, rec)["status"] != "complete" {
		t.Fatalf("PATCH /v1/scheduled_interviews expected status=complete")
	}

	// Scorecards: GET /v1/scorecards and GET /v1/applications/{id}/scorecards
	rec = doReq(t, tw, http.MethodGet, "/v1/scorecards", nil, defaultAuth())
	if rec.Code != http.StatusOK || len(decodeSlice(t, rec)) != 1 {
		t.Fatalf("GET /v1/scorecards expected 1 scorecard, got %d (%s)", rec.Code, rec.Body.String())
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/applications/700/scorecards", nil, defaultAuth())
	scs := decodeSlice(t, rec)
	if rec.Code != http.StatusOK || len(scs) != 1 || scs[0]["overall_recommendation"] != "strong_yes" {
		t.Fatalf("GET /v1/applications/700/scorecards unexpected: %d %v", rec.Code, scs)
	}
	rec = doReq(t, tw, http.MethodGet, "/v1/applications/999999/scorecards", nil, defaultAuth())
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown application scorecards, got %d", rec.Code)
	}

	// Reset clears all seeded records and custom keys while preserving built-in default key
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}

	rec = doReq(t, tw, http.MethodGet, "/v1/jobs", nil, basicHeader("gh_seed_key_reset_test", ""))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected seeded key to be cleared after Reset, got %d", rec.Code)
	}

	for _, path := range []string{"/v1/jobs", "/v1/candidates", "/v1/applications", "/v1/offers", "/v1/scheduled_interviews", "/v1/scorecards"} {
		rec = doReq(t, tw, http.MethodGet, path, nil, defaultAuth())
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s after Reset expected 200 with default key, got %d", path, rec.Code)
		}
		if len(decodeSlice(t, rec)) != 0 {
			t.Fatalf("expected empty list for %s after Reset", path)
		}
	}
}

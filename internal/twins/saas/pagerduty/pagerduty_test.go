package pagerduty

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	return New("simverse", st)
}

func doReq(t *testing.T, h http.Handler, method, target string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		switch b := body.(type) {
		case string:
			rdr = strings.NewReader(b)
		default:
			raw, err := json.Marshal(b)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			rdr = bytes.NewReader(raw)
		}
	}
	req := httptest.NewRequest(method, target, rdr)
	if body != nil && (headers == nil || headers["Content-Type"] == "") {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func tokenAuthHeader(tok string) map[string]string {
	return map[string]string{"Authorization": "Token token=" + tok}
}

func bearerAuthHeader(tok string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + tok}
}

func assertUnauthorizedJSON(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d: %s", rec.Code, rec.Body.String())
	}
	var env apiErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode 401 body: %v (%s)", err, rec.Body.String())
	}
	if env.Error.Code != 2006 || env.Error.Message != "You are not authorized to perform this action" {
		t.Fatalf("unexpected PagerDuty 401 envelope: %+v", env)
	}
}

func TestMetadataAndHealth(t *testing.T) {
	twin := newTestTwin(t)
	if twin.Name() != "pagerduty" {
		t.Fatalf("expected name pagerduty, got %q", twin.Name())
	}
	hosts := twin.Hostnames()
	want := []string{"pagerduty.simverse", "api.pagerduty.simverse", "events.pagerduty.simverse"}
	if len(hosts) != len(want) {
		t.Fatalf("expected hosts %v, got %v", want, hosts)
	}
	for i := range want {
		if hosts[i] != want[i] {
			t.Fatalf("host[%d]: want %q, got %q", i, want[i], hosts[i])
		}
	}

	for _, p := range []string{"/", "/health"} {
		rec := doReq(t, twin.Handler(), http.MethodGet, "https://api.pagerduty.simverse"+p, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", p, rec.Code)
		}
	}
}

func TestRESTAuthAndOAuth2(t *testing.T) {
	twin := newTestTwin(t)
	h := twin.Handler()

	// 1. Missing Authorization header -> 401 exact PagerDuty JSON
	rec := doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/incidents", nil, nil)
	assertUnauthorizedJSON(t, rec)

	// 2. Wrong schemes -> 401
	wrongHeaders := []map[string]string{
		{"Authorization": "Basic YWRtaW46cGFzcw=="},
		{"Authorization": "Token " + DefaultAPIKey}, // missing token=
		{"Authorization": "Bearer " + DefaultAPIKey}, // API key sent with Bearer scheme
		{"Authorization": "Token token=" + DefaultOAuthToken}, // OAuth token sent with Token scheme
		{"X-API-Key": DefaultAPIKey},
		{"Authorization": "Token token=u+unknown_key"},
		{"Authorization": "Bearer unknown_oauth_token"},
	}
	for _, hdrs := range wrongHeaders {
		rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/users/me", nil, hdrs)
		assertUnauthorizedJSON(t, rec)
	}

	// 3. Valid default REST API key (Token token=<key>) -> 200
	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/users/me", nil, tokenAuthHeader(DefaultAPIKey))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default API key, got %d: %s", rec.Code, rec.Body.String())
	}
	var meResp struct {
		User User `json:"user"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &meResp); err != nil {
		t.Fatalf("decode /users/me: %v", err)
	}
	if meResp.User.ID != DefaultUserID || meResp.User.Email != "oncall@acme.simverse" {
		t.Fatalf("unexpected /users/me user: %+v", meResp.User)
	}

	// 4. Valid default OAuth Bearer token -> 200
	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/services", nil, bearerAuthHeader(DefaultOAuthToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default OAuth token, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. OAuth 2.0 token exchange (POST /oauth/token) - invalid client -> 401
	formBad := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {"wrong-client"},
		"client_secret": {"wrong-secret"},
	}
	rec = doReq(t, h, http.MethodPost, "https://pagerduty.simverse/oauth/token", formBad.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad oauth client, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. OAuth 2.0 token exchange - valid client_credentials -> mints Bearer access + refresh token
	formOK := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {DefaultOAuthClientID},
		"client_secret": {DefaultOAuthClientSecret},
		"scope":         {"read write"},
	}
	rec = doReq(t, h, http.MethodPost, "https://pagerduty.simverse/oauth/token", formOK.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for oauth token exchange, got %d: %s", rec.Code, rec.Body.String())
	}
	var tokResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokResp); err != nil {
		t.Fatalf("decode oauth token: %v", err)
	}
	if tokResp.AccessToken == "" || tokResp.RefreshToken == "" || tokResp.TokenType != "Bearer" {
		t.Fatalf("unexpected oauth response: %+v", tokResp)
	}

	// Minted token works with Bearer auth
	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/incidents", nil, bearerAuthHeader(tokResp.AccessToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with minted oauth token, got %d: %s", rec.Code, rec.Body.String())
	}

	// 7. Refresh token grant works
	formRef := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokResp.RefreshToken},
	}
	rec = doReq(t, h, http.MethodPost, "https://pagerduty.simverse/oauth/token", formRef.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for refresh_token grant, got %d: %s", rec.Code, rec.Body.String())
	}

	// 8. Revoking a token immediately returns 401
	revoked, err := twin.AuthStore().RevokeByToken(context.Background(), tokResp.AccessToken)
	if err != nil || !revoked {
		t.Fatalf("expected revoke success, got revoked=%v err=%v", revoked, err)
	}
	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/incidents", nil, bearerAuthHeader(tokResp.AccessToken))
	assertUnauthorizedJSON(t, rec)

	// 9. Revoking default API key also persists and returns 401
	revoked, err = twin.AuthStore().RevokeByToken(context.Background(), DefaultAPIKey)
	if err != nil || !revoked {
		t.Fatalf("expected revoke of default API key, got revoked=%v err=%v", revoked, err)
	}
	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/incidents", nil, tokenAuthHeader(DefaultAPIKey))
	assertUnauthorizedJSON(t, rec)
}

func TestEventsAPIv2LifecycleAndDeduplication(t *testing.T) {
	twin := newTestTwin(t)
	h := twin.Handler()

	// 1. Missing routing_key -> 400
	rec := doReq(t, h, http.MethodPost, "https://events.pagerduty.simverse/v2/enqueue", map[string]any{
		"event_action": "trigger",
		"payload":      map[string]any{"summary": "Disk full", "source": "db-01", "severity": "critical"},
	}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing routing_key, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Unknown routing_key -> 403
	rec = doReq(t, h, http.MethodPost, "https://events.pagerduty.simverse/v2/enqueue", map[string]any{
		"routing_key":  "unknown_routing_key",
		"event_action": "trigger",
		"payload":      map[string]any{"summary": "Disk full", "source": "db-01", "severity": "critical"},
	}, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unknown routing_key, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Invalid event_action -> 400
	rec = doReq(t, h, http.MethodPost, "https://events.pagerduty.simverse/v2/enqueue", map[string]any{
		"routing_key":  DefaultRoutingKey,
		"event_action": "explode",
	}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid event_action, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Trigger event WITHOUT Authorization header using default routing key -> 202 Accepted
	rec = doReq(t, h, http.MethodPost, "https://events.pagerduty.simverse/v2/enqueue", map[string]any{
		"routing_key":  DefaultRoutingKey,
		"event_action": "trigger",
		"dedup_key":    "db-01/disk-full",
		"payload": map[string]any{
			"summary":  "Primary Postgres volume at 98%",
			"source":   "db-01.prod.simverse",
			"severity": "critical",
		},
	}, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted, got %d: %s", rec.Code, rec.Body.String())
	}
	var evResp struct {
		Status   string `json:"status"`
		Message  string `json:"message"`
		DedupKey string `json:"dedup_key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &evResp); err != nil {
		t.Fatalf("decode events response: %v", err)
	}
	if evResp.Status != "success" || evResp.Message != "Event processed" || evResp.DedupKey != "db-01/disk-full" {
		t.Fatalf("unexpected events response: %+v", evResp)
	}

	// 5. Trigger duplicate event with same dedup_key -> deduplicates into existing open incident
	rec = doReq(t, h, http.MethodPost, "https://events.pagerduty.simverse/v2/enqueue", map[string]any{
		"routing_key":  DefaultRoutingKey,
		"event_action": "trigger",
		"dedup_key":    "db-01/disk-full",
		"payload": map[string]any{
			"summary":  "Primary Postgres volume at 99%",
			"source":   "db-01.prod.simverse",
			"severity": "critical",
		},
	}, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on dedup trigger, got %d", rec.Code)
	}

	// Verify only 1 incident exists
	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/incidents", nil, tokenAuthHeader(DefaultAPIKey))
	var listResp struct {
		Incidents []Incident `json:"incidents"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &listResp)
	if len(listResp.Incidents) != 1 {
		t.Fatalf("expected 1 deduplicated incident, got %d", len(listResp.Incidents))
	}
	incID := listResp.Incidents[0].ID
	if listResp.Incidents[0].Status != "triggered" || listResp.Incidents[0].Urgency != "high" {
		t.Fatalf("unexpected incident state: %+v", listResp.Incidents[0])
	}

	// 6. Acknowledge via Events API v2
	rec = doReq(t, h, http.MethodPost, "https://events.pagerduty.simverse/v2/enqueue", map[string]any{
		"routing_key":  DefaultRoutingKey,
		"event_action": "acknowledge",
		"dedup_key":    "db-01/disk-full",
	}, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on acknowledge, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/incidents/"+incID, nil, tokenAuthHeader(DefaultAPIKey))
	var getResp struct {
		Incident Incident `json:"incident"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &getResp)
	if getResp.Incident.Status != "acknowledged" {
		t.Fatalf("expected acknowledged status, got %q", getResp.Incident.Status)
	}

	// 7. Resolve via Events API v2
	rec = doReq(t, h, http.MethodPost, "https://events.pagerduty.simverse/v2/enqueue", map[string]any{
		"routing_key":  DefaultRoutingKey,
		"event_action": "resolve",
		"dedup_key":    "db-01/disk-full",
	}, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on resolve, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/incidents/"+incID, nil, tokenAuthHeader(DefaultAPIKey))
	_ = json.Unmarshal(rec.Body.Bytes(), &getResp)
	if getResp.Incident.Status != "resolved" || getResp.Incident.ResolvedAt == "" {
		t.Fatalf("expected resolved status with resolved_at, got %+v", getResp.Incident)
	}

	// 8. Triggering again with same dedup_key AFTER resolve creates a NEW incident
	rec = doReq(t, h, http.MethodPost, "https://events.pagerduty.simverse/v2/enqueue", map[string]any{
		"routing_key":  DefaultRoutingKey,
		"event_action": "trigger",
		"dedup_key":    "db-01/disk-full",
		"payload": map[string]any{
			"summary":  "Primary Postgres volume spiked again",
			"source":   "db-01.prod.simverse",
			"severity": "warning",
		},
	}, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on re-trigger after resolve, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/incidents", nil, tokenAuthHeader(DefaultAPIKey))
	_ = json.Unmarshal(rec.Body.Bytes(), &listResp)
	if len(listResp.Incidents) != 2 {
		t.Fatalf("expected 2 incidents after re-triggering resolved dedup_key, got %d", len(listResp.Incidents))
	}
	if listResp.Incidents[1].Urgency != "low" {
		t.Fatalf("expected warning severity to map to low urgency, got %q", listResp.Incidents[1].Urgency)
	}
}

func TestRESTStatefulWorkflows(t *testing.T) {
	twin := newTestTwin(t)
	h := twin.Handler()
	auth := tokenAuthHeader(DefaultAPIKey)

	// 1. Create two users (Alice & Bob)
	rec := doReq(t, h, http.MethodPost, "https://api.pagerduty.simverse/users", map[string]any{
		"user": map[string]any{
			"name":      "Alice Primary",
			"email":     "alice@acme.simverse",
			"role":      "user",
			"time_zone": "America/Chicago",
		},
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create alice expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var uResp struct {
		User User `json:"user"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &uResp)
	alice := uResp.User

	rec = doReq(t, h, http.MethodPost, "https://api.pagerduty.simverse/users", map[string]any{
		"user": map[string]any{
			"name":  "Bob Secondary",
			"email": "bob@acme.simverse",
			"role":  "manager",
		},
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create bob expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &uResp)
	bob := uResp.User

	// Duplicate email returns 400
	rec = doReq(t, h, http.MethodPost, "https://api.pagerduty.simverse/users", map[string]any{
		"user": map[string]any{"name": "Dup", "email": "alice@acme.simverse"},
	}, auth)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for duplicate email, got %d", rec.Code)
	}

	// 2. Create 2-tier escalation policy
	rec = doReq(t, h, http.MethodPost, "https://api.pagerduty.simverse/escalation_policies", map[string]any{
		"escalation_policy": map[string]any{
			"name":        "Payments Escalation",
			"description": "Primary Alice -> Secondary Bob",
			"escalation_rules": []map[string]any{
				{
					"escalation_delay_in_minutes": 15,
					"targets":                     []map[string]any{{"id": alice.ID, "type": "user_reference"}},
				},
				{
					"escalation_delay_in_minutes": 30,
					"targets":                     []map[string]any{{"id": bob.ID, "type": "user_reference"}},
				},
			},
		},
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create escalation policy expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var epResp struct {
		EscalationPolicy EscalationPolicy `json:"escalation_policy"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &epResp)
	ep := epResp.EscalationPolicy

	// Verify /oncalls reflects both tiers and filters by escalation_policy_ids[]
	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/oncalls?escalation_policy_ids[]="+ep.ID, nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /oncalls expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var ocResp struct {
		OnCalls []OnCall `json:"oncalls"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &ocResp)
	if len(ocResp.OnCalls) != 2 {
		t.Fatalf("expected 2 oncall entries for 2-tier policy, got %d: %+v", len(ocResp.OnCalls), ocResp.OnCalls)
	}
	if ocResp.OnCalls[0].User.ID != alice.ID || ocResp.OnCalls[0].EscalationLevel != 1 || ocResp.OnCalls[1].User.ID != bob.ID || ocResp.OnCalls[1].EscalationLevel != 2 {
		t.Fatalf("unexpected oncall entries: %+v", ocResp.OnCalls)
	}

	// 3. Create service linked to escalation policy, verify custom integration_key works with Events API v2
	rec = doReq(t, h, http.MethodPost, "https://api.pagerduty.simverse/services", map[string]any{
		"service": map[string]any{
			"name":              "Payments API",
			"description":       "Checkout and billing service",
			"escalation_policy": map[string]any{"id": ep.ID, "type": "escalation_policy_reference"},
		},
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create service expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var svcResp struct {
		Service Service `json:"service"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &svcResp)
	svc := svcResp.Service
	if svc.IntegrationKey == "" || svc.RoutingKey != svc.IntegrationKey {
		t.Fatalf("expected auto-generated integration_key/routing_key on service: %+v", svc)
	}

	// Update service description
	rec = doReq(t, h, http.MethodPut, "https://api.pagerduty.simverse/services/"+svc.ID, map[string]any{
		"service": map[string]any{"description": "Updated billing service"},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /services/{id} expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// Trigger event using the new service's integration_key!
	rec = doReq(t, h, http.MethodPost, "https://events.pagerduty.simverse/v2/enqueue", map[string]any{
		"routing_key":  svc.IntegrationKey,
		"event_action": "trigger",
		"dedup_key":    "payments/500-spike",
		"payload": map[string]any{
			"summary":  "HTTP 500 spike on /checkout",
			"source":   "payments-api",
			"severity": "critical",
		},
	}, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for service-specific integration_key, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Create an incident via REST API v2 with From header attribution
	restHeaders := map[string]string{
		"Authorization": "Token token=" + DefaultAPIKey,
		"From":          "alice@acme.simverse",
	}
	rec = doReq(t, h, http.MethodPost, "https://api.pagerduty.simverse/incidents", map[string]any{
		"incident": map[string]any{
			"type":    "incident",
			"title":   "TLS certificate expires in 2 hours",
			"service": map[string]any{"id": svc.ID, "type": "service_reference"},
			"urgency": "low",
			"body":    map[string]any{"type": "incident_body", "details": "Renew edge TLS cert immediately"},
		},
	}, restHeaders)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /incidents expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var incResp struct {
		Incident Incident `json:"incident"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &incResp)
	inc := incResp.Incident
	if inc.LastStatusChangeBy == nil || inc.LastStatusChangeBy.ID != alice.ID {
		t.Fatalf("expected From header actor to be Alice, got %+v", inc.LastStatusChangeBy)
	}
	if len(inc.Assignments) != 1 || inc.Assignments[0].Assignee.ID != alice.ID {
		t.Fatalf("expected level-1 assignment to Alice, got %+v", inc.Assignments)
	}

	// 5. Filter incidents by statuses[], service_ids[], urgencies[]
	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/incidents?statuses[]=triggered&service_ids[]="+svc.ID+"&urgencies[]=low", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /incidents filtered expected 200, got %d", rec.Code)
	}
	var incList struct {
		Incidents []Incident `json:"incidents"`
		Total     int        `json:"total"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &incList)
	if len(incList.Incidents) != 1 || incList.Incidents[0].ID != inc.ID {
		t.Fatalf("expected 1 filtered low-urgency incident, got %+v", incList.Incidents)
	}

	// 6. PUT /incidents/{id}: acknowledge, escalate to level 2 (auto-assigns Bob), set P1 priority
	rec = doReq(t, h, http.MethodPut, "https://api.pagerduty.simverse/incidents/"+inc.ID, map[string]any{
		"incident": map[string]any{
			"status":           "acknowledged",
			"escalation_level": 2,
			"priority":         map[string]any{"id": "PPRI001", "type": "priority_reference"},
		},
	}, map[string]string{
		"Authorization": "Token token=" + DefaultAPIKey,
		"From":          "bob@acme.simverse",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /incidents/{id} expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &incResp)
	inc = incResp.Incident
	if inc.Status != "acknowledged" || inc.EscalationLevel != 2 || inc.Priority == nil || inc.Priority.Name != "P1" {
		t.Fatalf("unexpected updated incident: %+v", inc)
	}
	if len(inc.Assignments) != 1 || inc.Assignments[0].Assignee.ID != bob.ID {
		t.Fatalf("expected level-2 escalation to assign Bob, got %+v", inc.Assignments)
	}

	// 7. POST & GET /incidents/{id}/notes
	rec = doReq(t, h, http.MethodPost, "https://api.pagerduty.simverse/incidents/"+inc.ID+"/notes", map[string]any{
		"note": map[string]any{"content": "Initiated ACME cert renewal via cert-manager"},
	}, map[string]string{
		"Authorization": "Token token=" + DefaultAPIKey,
		"From":          "bob@acme.simverse",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /incidents/{id}/notes expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/incidents/"+inc.ID+"/notes", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /incidents/{id}/notes expected 200, got %d", rec.Code)
	}
	var notesResp struct {
		Notes []IncidentNote `json:"notes"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &notesResp)
	if len(notesResp.Notes) != 1 || notesResp.Notes[0].User.ID != bob.ID {
		t.Fatalf("unexpected incident notes: %+v", notesResp.Notes)
	}

	// 8. Resolve incident and inspect GET /incidents/{id}/log_entries
	rec = doReq(t, h, http.MethodPut, "https://api.pagerduty.simverse/incidents/"+inc.ID, map[string]any{
		"incident": map[string]any{"status": "resolved", "resolution": "Certificate renewed and verified"},
	}, restHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("resolve incident expected 200, got %d", rec.Code)
	}

	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/incidents/"+inc.ID+"/log_entries", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /log_entries expected 200, got %d", rec.Code)
	}
	var logsResp struct {
		LogEntries []LogEntry `json:"log_entries"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &logsResp)
	typesSeen := make(map[string]bool)
	for _, le := range logsResp.LogEntries {
		typesSeen[le.Type] = true
	}
	for _, wantType := range []string{"trigger_log_entry", "escalate_log_entry", "priority_updated_log_entry", "acknowledge_log_entry", "annotate_log_entry", "resolve_log_entry"} {
		if !typesSeen[wantType] {
			t.Fatalf("expected log entry type %q in %+v", wantType, logsResp.LogEntries)
		}
	}

	// 9. Error responses (404 / 400)
	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/incidents/PNONE99", nil, auth)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown incident, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodPut, "https://api.pagerduty.simverse/incidents/"+inc.ID, map[string]any{
		"incident": map[string]any{"status": "invalid_state"},
	}, auth)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid incident status, got %d", rec.Code)
	}

	// 10. Delete service returns 204 and subsequent GET returns 404
	rec = doReq(t, h, http.MethodDelete, "https://api.pagerduty.simverse/services/"+svc.ID, nil, auth)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /services/{id} expected 204, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/services/"+svc.ID, nil, auth)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after deleting service, got %d", rec.Code)
	}
}

func TestWebhookSubscriptionsAndSignedDelivery(t *testing.T) {
	twin := newTestTwin(t)
	h := twin.Handler()
	auth := tokenAuthHeader(DefaultAPIKey)

	type receivedHook struct {
		EventType string
		Signature string
		CustomHdr string
		Body      []byte
	}
	var (
		mu       sync.Mutex
		received []receivedHook
	)
	gotCh := make(chan struct{}, 10)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, receivedHook{
			EventType: r.Header.Get("X-PagerDuty-Event-Type"),
			Signature: r.Header.Get("X-PagerDuty-Signature"),
			CustomHdr: r.Header.Get("X-Simverse-Test"),
			Body:      body,
		})
		mu.Unlock()
		gotCh <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Create Webhook Subscription (v3)
	rec := doReq(t, h, http.MethodPost, "https://api.pagerduty.simverse/webhook_subscriptions", map[string]any{
		"webhook_subscription": map[string]any{
			"description": "SOAR incident receiver",
			"events":      []string{"incident.triggered", "incident.acknowledged", "incident.resolved"},
			"filter":      map[string]any{"type": "account_reference"},
			"delivery_method": map[string]any{
				"type":   "http_delivery_method",
				"url":    srv.URL,
				"secret": "pd_test_webhook_secret",
				"custom_headers": []map[string]any{
					{"name": "X-Simverse-Test", "value": "enabled"},
				},
			},
			"active": true,
		},
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /webhook_subscriptions expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var subResp struct {
		WebhookSubscription WebhookSubscription `json:"webhook_subscription"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &subResp)
	sub := subResp.WebhookSubscription
	if sub.ID == "" || sub.DeliveryMethod.Secret != "pd_test_webhook_secret" {
		t.Fatalf("unexpected webhook subscription: %+v", sub)
	}

	// GET & PUT webhook subscription
	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/webhook_subscriptions/"+sub.ID, nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /webhook_subscriptions/{id} expected 200, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodPut, "https://api.pagerduty.simverse/webhook_subscriptions/"+sub.ID, map[string]any{
		"webhook_subscription": map[string]any{"description": "Updated SOAR receiver"},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /webhook_subscriptions/{id} expected 200, got %d", rec.Code)
	}

	// Trigger, acknowledge, and resolve via Events API v2 -> should fire 3 signed webhooks!
	for _, ev := range []map[string]any{
		{
			"routing_key":  DefaultRoutingKey,
			"event_action": "trigger",
			"dedup_key":    "wh-test-1",
			"payload":      map[string]any{"summary": "API latency critical", "source": "edge-gw", "severity": "critical"},
		},
		{
			"routing_key":  DefaultRoutingKey,
			"event_action": "acknowledge",
			"dedup_key":    "wh-test-1",
		},
		{
			"routing_key":  DefaultRoutingKey,
			"event_action": "resolve",
			"dedup_key":    "wh-test-1",
		},
	} {
		rec = doReq(t, h, http.MethodPost, "https://events.pagerduty.simverse/v2/enqueue", ev, nil)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("enqueue expected 202, got %d: %s", rec.Code, rec.Body.String())
		}
	}

	// Wait for all 3 async deliveries
	deadline := time.After(3 * time.Second)
	for i := 0; i < 3; i++ {
		select {
		case <-gotCh:
		case <-deadline:
			t.Fatalf("timed out waiting for webhook delivery %d/3", i+1)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	seenEvents := make(map[string]bool)
	for _, hook := range received {
		wantSig := "v1=" + saasutil.HMACSHA256Hex("pd_test_webhook_secret", hook.Body)
		if hook.Signature != wantSig {
			t.Fatalf("signature mismatch: want %q, got %q", wantSig, hook.Signature)
		}
		if hook.CustomHdr != "enabled" {
			t.Fatalf("expected custom header 'enabled', got %q", hook.CustomHdr)
		}
		var env WebhookV3Envelope
		if err := json.Unmarshal(hook.Body, &env); err != nil {
			t.Fatalf("decode webhook envelope: %v", err)
		}
		seenEvents[env.Event.EventType] = true
	}
	for _, wantEv := range []string{"incident.triggered", "incident.acknowledged", "incident.resolved"} {
		if !seenEvents[wantEv] {
			t.Fatalf("missing webhook event %q; saw %v", wantEv, seenEvents)
		}
	}

	// DELETE webhook subscription
	rec = doReq(t, h, http.MethodDelete, "https://api.pagerduty.simverse/webhook_subscriptions/"+sub.ID, nil, auth)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /webhook_subscriptions/{id} expected 204, got %d", rec.Code)
	}
}

func TestSeedAndReset(t *testing.T) {
	twin := newTestTwin(t)
	h := twin.Handler()
	ctx := context.Background()

	err := twin.Seed(ctx, map[string]any{
		"api_keys": []map[string]any{
			{
				"token": "u+seeded_soc_key",
				"owner": "SOC Automation",
				"email": "soc@acme.simverse",
			},
		},
		"tokens": []string{"seeded_oauth_bearer_123"},
		"users": []map[string]any{
			{
				"id":    "PUSR_SOC",
				"name":  "SOC Lead",
				"email": "soc@acme.simverse",
				"role":  "admin",
			},
		},
		"escalation_policies": []map[string]any{
			{
				"id":   "PESP_SEC",
				"name": "Security IR Policy",
				"escalation_rules": []map[string]any{
					{
						"escalation_delay_in_minutes": 10,
						"targets":                     []map[string]any{{"id": "PUSR_SOC", "type": "user_reference"}},
					},
				},
			},
		},
		"services": []map[string]any{
			{
				"id":                   "PSVC_SIEM",
				"name":                 "SIEM Alerts",
				"escalation_policy_id": "PESP_SEC",
				"routing_key":          "siem_custom_routing_key",
			},
		},
		"incidents": []map[string]any{
			{
				"id":         "PINC_SEED1",
				"title":      "Suspicious IAM privilege escalation",
				"service_id": "PSVC_SIEM",
				"status":     "triggered",
				"urgency":    "high",
				"dedup_key":  "iam-priv-esc-42",
				"notes": []map[string]any{
					{"user_id": "PUSR_SOC", "content": "Investigating CloudTrail logs"},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	// Custom seeded API key works with Token token=... and resolves /users/me to SOC Lead
	rec := doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/users/me", nil, tokenAuthHeader("u+seeded_soc_key"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded API key, got %d: %s", rec.Code, rec.Body.String())
	}
	var meResp struct {
		User User `json:"user"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &meResp)
	if meResp.User.ID != "PUSR_SOC" {
		t.Fatalf("expected PUSR_SOC from /users/me, got %+v", meResp.User)
	}

	// Custom seeded Bearer token works
	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/incidents/PINC_SEED1", nil, bearerAuthHeader("seeded_oauth_bearer_123"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded bearer token, got %d: %s", rec.Code, rec.Body.String())
	}

	// Seeded note exists
	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/incidents/PINC_SEED1/notes", nil, tokenAuthHeader("u+seeded_soc_key"))
	var notesResp struct {
		Notes []IncidentNote `json:"notes"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &notesResp)
	if len(notesResp.Notes) != 1 || notesResp.Notes[0].Content != "Investigating CloudTrail logs" {
		t.Fatalf("unexpected seeded notes: %+v", notesResp.Notes)
	}

	// Seeded service routing_key works on Events API v2 and acknowledges seeded incident via dedup_key!
	rec = doReq(t, h, http.MethodPost, "https://events.pagerduty.simverse/v2/enqueue", map[string]any{
		"routing_key":  "siem_custom_routing_key",
		"event_action": "acknowledge",
		"dedup_key":    "iam-priv-esc-42",
	}, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 with seeded routing_key, got %d: %s", rec.Code, rec.Body.String())
	}

	// Reset wipes seeded data & seeded credentials and cleanly restores defaults
	if err := twin.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}

	// Seeded API key should now fail with 401
	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/incidents", nil, tokenAuthHeader("u+seeded_soc_key"))
	assertUnauthorizedJSON(t, rec)

	// Default API key works and sees 0 incidents after Reset
	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/incidents", nil, tokenAuthHeader(DefaultAPIKey))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default API key after reset, got %d", rec.Code)
	}
	var incList struct {
		Incidents []Incident `json:"incidents"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &incList)
	if len(incList.Incidents) != 0 {
		t.Fatalf("expected 0 incidents after Reset, got %d", len(incList.Incidents))
	}
}

func TestEdgeCasesAndSecondaryIntegrations(t *testing.T) {
	twin := newTestTwin(t)
	h := twin.Handler()
	auth := tokenAuthHeader(DefaultAPIKey)

	// 1. GET /priorities returns P1..P5
	rec := doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/priorities", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /priorities expected 200, got %d", rec.Code)
	}
	var priResp struct {
		Priorities []Priority `json:"priorities"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &priResp)
	if len(priResp.Priorities) != 5 || priResp.Priorities[0].Name != "P1" {
		t.Fatalf("unexpected priorities: %+v", priResp.Priorities)
	}

	// 2. Add a secondary integration key to the default service and trigger via Events API v2
	rec = doReq(t, h, http.MethodPost, "https://api.pagerduty.simverse/services/"+DefaultServiceID+"/integrations", map[string]any{
		"integration": map[string]any{
			"name":            "Prometheus Alertmanager",
			"integration_key": "prom_secondary_rk_99",
		},
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /services/{id}/integrations expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, http.MethodPost, "https://events.pagerduty.simverse/v2/enqueue", map[string]any{
		"routing_key":  "prom_secondary_rk_99",
		"event_action": "trigger",
		"dedup_key":    "prom-alert-1",
		"payload":      map[string]any{"summary": "High CPU on node-3", "source": "prometheus", "severity": "error"},
	}, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for secondary integration key, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Bulk PUT /incidents resolves the incident
	rec = doReq(t, h, http.MethodGet, "https://api.pagerduty.simverse/incidents?incident_key=prom-alert-1", nil, auth)
	var listResp struct {
		Incidents []Incident `json:"incidents"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &listResp)
	if len(listResp.Incidents) != 1 {
		t.Fatalf("expected 1 incident matching incident_key, got %d", len(listResp.Incidents))
	}
	incID := listResp.Incidents[0].ID

	rec = doReq(t, h, http.MethodPut, "https://api.pagerduty.simverse/incidents", map[string]any{
		"incidents": []map[string]any{
			{"id": incID, "status": "resolved"},
		},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk PUT /incidents expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Service-scoped webhook filter ignores incidents for other services
	var hits int
	var hitsMu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsMu.Lock()
		hits++
		hitsMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	rec = doReq(t, h, http.MethodPost, "https://api.pagerduty.simverse/webhook_subscriptions", map[string]any{
		"webhook_subscription": map[string]any{
			"description": "Only other service",
			"events":      []string{"incident.triggered"},
			"filter":      map[string]any{"type": "service_reference", "id": "PSVC_OTHER"},
			"delivery_method": map[string]any{
				"type": "http_delivery_method",
				"url":  srv.URL,
			},
		},
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create scoped webhook expected 201, got %d", rec.Code)
	}

	// Trigger on DefaultServiceID (not PSVC_OTHER)
	rec = doReq(t, h, http.MethodPost, "https://events.pagerduty.simverse/v2/enqueue", map[string]any{
		"routing_key":  DefaultRoutingKey,
		"event_action": "trigger",
		"payload":      map[string]any{"summary": "Unmatched service event", "source": "app", "severity": "info"},
	}, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", rec.Code)
	}
	time.Sleep(150 * time.Millisecond)
	hitsMu.Lock()
	if hits != 0 {
		hitsMu.Unlock()
		t.Fatalf("expected 0 webhook deliveries for non-matching service_reference filter, got %d", hits)
	}
	hitsMu.Unlock()
}

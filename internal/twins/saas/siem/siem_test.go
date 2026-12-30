package siem

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
)

func openMemStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://:memory:")
	if err != nil {
		t.Fatalf("open memory store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func newTestTwin(t *testing.T) *Twin {
	t.Helper()
	return New("simverse", openMemStore(t))
}

func doReq(t *testing.T, h http.Handler, method, target string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		switch b := body.(type) {
		case string:
			rdr = strings.NewReader(b)
		case []byte:
			rdr = bytes.NewReader(b)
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
		if _, isStr := body.(string); !isStr {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func hecAuth(tok string) map[string]string {
	return map[string]string{"Authorization": "Splunk " + tok}
}

func bearerAuth(tok string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + tok}
}

func basicAuth(user, pass string) map[string]string {
	enc := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return map[string]string{"Authorization": "Basic " + enc}
}

func TestMetadataAndHealth(t *testing.T) {
	tw := newTestTwin(t)
	if tw.Name() != "siem" {
		t.Fatalf("expected name 'siem', got %q", tw.Name())
	}
	wantHosts := []string{"siem.simverse", "splunk.simverse", "hec.splunk.simverse"}
	gotHosts := tw.Hostnames()
	if len(gotHosts) != len(wantHosts) {
		t.Fatalf("want hosts %v, got %v", wantHosts, gotHosts)
	}
	for i := range wantHosts {
		if gotHosts[i] != wantHosts[i] {
			t.Fatalf("host[%d]: want %q, got %q", i, wantHosts[i], gotHosts[i])
		}
	}

	// Custom TLD normalization
	custom := New(".corp.internal", nil)
	if got := custom.Hostnames(); got[0] != "siem.corp.internal" || got[2] != "hec.splunk.corp.internal" {
		t.Fatalf("unexpected custom TLD hostnames: %v", got)
	}

	h := tw.Handler()
	for _, path := range []string{"/", "/health"} {
		rec := doReq(t, h, http.MethodGet, "https://siem.simverse"+path, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d: %s", path, rec.Code, rec.Body.String())
		}
	}

	// Unauthenticated HEC health endpoint
	rec := doReq(t, h, http.MethodGet, "https://hec.splunk.simverse/services/collector/health", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /services/collector/health expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var hc hecResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &hc); err != nil {
		t.Fatalf("decode hec health: %v", err)
	}
	if hc.Code != 17 || hc.Text != "HEC is healthy" {
		t.Fatalf("unexpected HEC health response: %+v", hc)
	}
}

func TestAuthenticationEnforcementAndSeeding(t *testing.T) {
	tw := newTestTwin(t)
	h := tw.Handler()

	// 1. HEC missing Authorization -> 401 code 2
	rec := doReq(t, h, http.MethodPost, "https://hec.splunk.simverse/services/collector/event", map[string]any{"event": "hello"}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing HEC token, got %d: %s", rec.Code, rec.Body.String())
	}
	var hecErr hecResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &hecErr); err != nil || hecErr.Code != 2 {
		t.Fatalf("expected HEC code 2 on missing token, got %+v (err=%v)", hecErr, err)
	}

	// 2. HEC invalid token or wrong scheme (Bearer / Basic) -> 403 code 4
	for _, hdrs := range []map[string]string{
		hecAuth("wrong-token"),
		bearerAuth(DefaultBearerToken),
		basicAuth(DefaultBasicUser, DefaultBasicPassword),
		{"Authorization": "Splunk"},
	} {
		rec = doReq(t, h, http.MethodPost, "https://hec.splunk.simverse/services/collector/event", map[string]any{"event": "hello"}, hdrs)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for invalid HEC auth %v, got %d: %s", hdrs, rec.Code, rec.Body.String())
		}
		var errBody hecResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil || errBody.Code != 4 {
			t.Fatalf("expected HEC code 4, got %+v", errBody)
		}
	}

	// 3. HEC valid default token -> 200
	rec = doReq(t, h, http.MethodPost, "https://hec.splunk.simverse/services/collector/event", map[string]any{"event": "ok"}, hecAuth(DefaultHECToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default HEC token, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Management / Search / REST endpoints reject missing, wrong, and HEC-scheme credentials -> 401
	mgmtEndpoints := []string{
		"https://splunk.simverse/services/search/jobs",
		"https://splunk.simverse/services/saved/searches",
		"https://siem.simverse/api/v1/events",
		"https://siem.simverse/api/v1/indexes",
		"https://siem.simverse/api/v1/alerts",
	}
	for _, ep := range mgmtEndpoints {
		for _, hdrs := range []map[string]string{
			nil,
			hecAuth(DefaultHECToken),
			bearerAuth("wrong-bearer"),
			basicAuth("admin", "wrongpass"),
			basicAuth("nobody", "simverse"),
		} {
			rec = doReq(t, h, http.MethodGet, ep, nil, hdrs)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("GET %s with %v expected 401, got %d: %s", ep, hdrs, rec.Code, rec.Body.String())
			}
		}
	}

	// 5. Splunk endpoints return Splunk messages JSON envelope on 401
	rec = doReq(t, h, http.MethodGet, "https://splunk.simverse/services/saved/searches", nil, nil)
	var splErr splunkErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &splErr); err != nil || len(splErr.Messages) == 0 {
		t.Fatalf("expected Splunk messages envelope on 401, got: %s", rec.Body.String())
	}

	// 6. Management valid HTTP Basic Auth & Bearer token -> 200
	for _, hdrs := range []map[string]string{
		basicAuth(DefaultBasicUser, DefaultBasicPassword),
		bearerAuth(DefaultBearerToken),
	} {
		rec = doReq(t, h, http.MethodGet, "https://siem.simverse/api/v1/events", nil, hdrs)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 with valid mgmt auth, got %d: %s", rec.Code, rec.Body.String())
		}
		rec = doReq(t, h, http.MethodGet, "https://splunk.simverse/services/saved/searches", nil, hdrs)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 on saved searches with valid mgmt auth, got %d: %s", rec.Code, rec.Body.String())
		}
	}

	// 7. Seed custom HEC, Bearer, and Basic credentials and verify revocation
	ctx := context.Background()
	err := tw.Seed(ctx, map[string]any{
		"hec_tokens": []string{"custom-hec-999"},
		"tokens":     []string{"custom-bearer-999"},
		"users": []map[string]any{
			{"username": "analyst", "password": "secret-password"},
		},
	})
	if err != nil {
		t.Fatalf("seed custom creds: %v", err)
	}

	if rec := doReq(t, h, http.MethodPost, "https://hec.splunk.simverse/services/collector/event", map[string]any{"event": "seeded-hec"}, hecAuth("custom-hec-999")); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded HEC token, got %d", rec.Code)
	}
	if rec := doReq(t, h, http.MethodGet, "https://siem.simverse/api/v1/indexes", nil, bearerAuth("custom-bearer-999")); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded Bearer token, got %d", rec.Code)
	}
	if rec := doReq(t, h, http.MethodGet, "https://siem.simverse/api/v1/indexes", nil, basicAuth("analyst", "secret-password")); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded Basic user, got %d", rec.Code)
	}

	// Revoke custom bearer token -> 401
	revoked, err := tw.AuthStore().RevokeByToken(ctx, "custom-bearer-999")
	if err != nil || !revoked {
		t.Fatalf("expected revoke success, got revoked=%v err=%v", revoked, err)
	}
	if rec := doReq(t, h, http.MethodGet, "https://siem.simverse/api/v1/indexes", nil, bearerAuth("custom-bearer-999")); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after revoking bearer token, got %d", rec.Code)
	}
}

func TestHECIngestionSingleBatchAndRaw(t *testing.T) {
	tw := newTestTwin(t)
	h := tw.Handler()

	// Empty body -> 400 code 5
	rec := doReq(t, h, http.MethodPost, "https://hec.splunk.simverse/services/collector/event", "", hecAuth(DefaultHECToken))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty HEC body, got %d", rec.Code)
	}

	// Malformed JSON -> 400 code 6
	rec = doReq(t, h, http.MethodPost, "https://hec.splunk.simverse/services/collector/event", "{not-json", hecAuth(DefaultHECToken))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed HEC JSON, got %d", rec.Code)
	}

	// Single structured JSON event with channel ack
	hdrs := hecAuth(DefaultHECToken)
	hdrs["X-Splunk-Request-Channel"] = "FE0ECFAD-13D5-401B-847D-77833BD77131"
	rec = doReq(t, h, http.MethodPost, "https://hec.splunk.simverse/services/collector/event", map[string]any{
		"time":       1700000100.5,
		"host":       "web-01",
		"source":     "nginx",
		"sourcetype": "access_combined",
		"index":      "web",
		"fields":     map[string]any{"severity": "warn", "category": "http", "env": "prod"},
		"event":      map[string]any{"message": "HTTP 502 upstream timeout", "status": 502},
	}, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("single HEC event expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp hecResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Code != 0 || resp.EventsIngested != 1 || resp.AckID == nil || *resp.AckID != 1 {
		t.Fatalf("unexpected HEC response: %+v", resp)
	}

	// Newline-delimited multi-event batch
	ndjson := strings.Join([]string{
		`{"time":1700000200,"host":"fw-01","source":"paloalto","sourcetype":"pan:traffic","index":"security","fields":{"severity":"critical","category":"firewall"},"event":"DENY TCP 198.51.100.42 -> 10.10.1.5:445"}`,
		`{"time":1700000201,"host":"fw-01","source":"paloalto","sourcetype":"pan:traffic","index":"security","fields":{"severity":"info","category":"firewall"},"event":"ALLOW TCP 10.10.1.20 -> 10.10.1.5:443"}`,
	}, "\n")
	rec = doReq(t, h, http.MethodPost, "https://hec.splunk.simverse/services/collector/event", ndjson, hecAuth(DefaultHECToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("NDJSON batch expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.EventsIngested != 2 {
		t.Fatalf("expected 2 events ingested from NDJSON, got %+v", resp)
	}

	// Raw multi-line endpoint
	rawBody := "Dec 29 10:00:01 sshd[101]: Failed password for root from 203.0.113.9\n\nDec 29 10:00:05 sshd[102]: Accepted publickey for ops from 10.0.0.2\n"
	rec = doReq(t, h, http.MethodPost,
		"https://hec.splunk.simverse/services/collector/raw?index=linux&source=/var/log/auth.log&sourcetype=syslog&host=bastion-01&severity=error&category=auth",
		rawBody, hecAuth(DefaultHECToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("HEC raw expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.EventsIngested != 2 {
		t.Fatalf("expected 2 raw events ingested, got %+v", resp)
	}

	// Verify /api/v1/indexes reports main, simverse, web, security, linux with accurate counts
	rec = doReq(t, h, http.MethodGet, "https://siem.simverse/api/v1/indexes", nil, bearerAuth(DefaultBearerToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/indexes expected 200, got %d", rec.Code)
	}
	var idxResp struct {
		Indexes []IndexInfo `json:"indexes"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &idxResp)
	counts := map[string]int{}
	for _, ix := range idxResp.Indexes {
		counts[ix.Name] = ix.EventCount
	}
	if counts["web"] != 1 || counts["security"] != 2 || counts["linux"] != 2 {
		t.Fatalf("unexpected index counts: %+v", counts)
	}
	if _, hasSim := counts["simverse"]; !hasSim {
		t.Fatalf("expected default 'simverse' index to be listed: %+v", counts)
	}
}

func TestLiveTelemetryBusSubscriptionAndClose(t *testing.T) {
	tw := newTestTwin(t)
	h := tw.Handler()

	// Create a detection rule targeting TelemetryBus events in the simverse index
	rec := doReq(t, h, http.MethodPost, "https://splunk.simverse/services/saved/searches", map[string]any{
		"name":        "Critical Firewall Alert",
		"search":      `index=simverse source=fw01 severity=critical "port scan"`,
		"severity":    "critical",
		"description": "Triggers on critical port scan telemetry from fw01",
	}, bearerAuth(DefaultBearerToken))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create saved search expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	bus1 := core.NewTelemetryBus(100)
	tw.SetTelemetryBus(bus1)

	// Publish two events from simulated twins
	bus1.Publish(core.TelemetryEvent{
		Source:   "fw01",
		Category: "security",
		Severity: "critical",
		Protocol: "tcp",
		Message:  "Inbound port scan detected from 198.51.100.77",
		Fields:   map[string]any{"src_ip": "198.51.100.77", "host": "fw01.net.simverse"},
	})
	bus1.Publish(core.TelemetryEvent{
		Source:   "plc01",
		Category: "ics",
		Severity: "warn",
		Protocol: "modbus",
		Message:  "Coil 0x0004 forced ON by 10.20.0.9",
	})

	// Verify both events were automatically ingested into index=simverse
	rec = doReq(t, h, http.MethodGet, "https://siem.simverse/api/v1/events?index=simverse", nil, bearerAuth(DefaultBearerToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/events expected 200, got %d", rec.Code)
	}
	var evResp struct {
		Events []Event `json:"events"`
		Total  int     `json:"total"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &evResp)
	if evResp.Total != 2 {
		t.Fatalf("expected 2 telemetry events in simverse index (no self-loop), got %d: %+v", evResp.Total, evResp.Events)
	}

	// Verify detection rule auto-fired 1 alert for fw01 critical port scan
	rec = doReq(t, h, http.MethodGet, "https://siem.simverse/api/v1/alerts", nil, bearerAuth(DefaultBearerToken))
	var alResp struct {
		Alerts []Alert `json:"alerts"`
		Total  int     `json:"total"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &alResp)
	if alResp.Total != 1 || alResp.Alerts[0].RuleName != "Critical Firewall Alert" || alResp.Alerts[0].Severity != "critical" {
		t.Fatalf("expected 1 fired alert for fw01, got %+v", alResp.Alerts)
	}

	// Verify SIEM also emitted an outbound alert telemetry event onto bus1 without infinite recursion
	busAlerts := bus1.Query(core.TelemetryFilter{Source: "siem"})
	if len(busAlerts) != 1 {
		t.Fatalf("expected 1 outbound siem alert telemetry event on bus1, got %d", len(busAlerts))
	}

	// Switch to bus2: bus1 must be unsubscribed, bus2 must be subscribed
	bus2 := core.NewTelemetryBus(100)
	tw.SetTelemetryBus(bus2)

	bus1.Publish(core.TelemetryEvent{Source: "old-bus", Category: "syslog", Severity: "info", Message: "should NOT be ingested"})
	bus2.Publish(core.TelemetryEvent{Source: "ad01", Category: "auth", Severity: "warn", Message: "Kerberos pre-auth failure for svc_backup"})

	rec = doReq(t, h, http.MethodGet, "https://siem.simverse/api/v1/events?index=simverse", nil, bearerAuth(DefaultBearerToken))
	_ = json.Unmarshal(rec.Body.Bytes(), &evResp)
	if evResp.Total != 3 {
		t.Fatalf("expected 3 events after switching bus (old-bus ignored, ad01 ingested), got %d", evResp.Total)
	}

	// Close twin -> cleanly unsubscribes from bus2
	if err := tw.Close(context.Background()); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	bus2.Publish(core.TelemetryEvent{Source: "after-close", Category: "syslog", Severity: "info", Message: "must not be ingested"})

	rec = doReq(t, h, http.MethodGet, "https://siem.simverse/api/v1/events?index=simverse", nil, bearerAuth(DefaultBearerToken))
	_ = json.Unmarshal(rec.Body.Bytes(), &evResp)
	if evResp.Total != 3 {
		t.Fatalf("expected still 3 events after Close, got %d", evResp.Total)
	}
}

func TestSPLSearchJobsExportAndSavedSearches(t *testing.T) {
	tw := newTestTwin(t)
	h := tw.Handler()
	mgmt := basicAuth(DefaultBasicUser, DefaultBasicPassword)

	// Ingest varied events
	batch := strings.Join([]string{
		`{"time":1700001000,"index":"prod","host":"app-01","source":"checkout","sourcetype":"app:json","fields":{"severity":"error","category":"payments"},"event":"Payment gateway timeout for order 1001"}`,
		`{"time":1700001010,"index":"prod","host":"app-02","source":"checkout","sourcetype":"app:json","fields":{"severity":"info","category":"payments"},"event":"Payment succeeded for order 1002"}`,
		`{"time":1700001020,"index":"security","host":"idp-01","source":"okta","sourcetype":"okta:syslog","fields":{"severity":"critical","category":"auth"},"event":"Impossible travel login for alice@acme.simverse"}`,
		`{"time":1700001030,"index":"prod","host":"app-01","source":"auth","sourcetype":"app:json","fields":{"severity":"error","category":"auth"},"event":"Invalid JWT signature"}`,
	}, "\n")
	if rec := doReq(t, h, http.MethodPost, "https://hec.splunk.simverse/services/collector/event", batch, hecAuth(DefaultHECToken)); rec.Code != http.StatusOK {
		t.Fatalf("ingest batch failed: %d %s", rec.Code, rec.Body.String())
	}

	// 1. POST /services/search/jobs (form-encoded like real Splunk clients)
	form := url.Values{"search": {`search index=prod host=app-01 severity=error "gateway timeout"`}}
	rec := doReq(t, h, http.MethodPost, "https://splunk.simverse/services/search/jobs", form.Encode(), map[string]string{
		"Authorization": mgmt["Authorization"],
		"Content-Type":  "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /services/search/jobs expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var createJobResp struct {
		SID         string `json:"sid"`
		IsDone      bool   `json:"isDone"`
		ResultCount int    `json:"resultCount"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &createJobResp)
	if createJobResp.SID == "" || !createJobResp.IsDone || createJobResp.ResultCount != 1 {
		t.Fatalf("unexpected search job response: %+v", createJobResp)
	}

	// 2. GET /services/search/jobs/{sid}
	rec = doReq(t, h, http.MethodGet, "https://splunk.simverse/services/search/jobs/"+createJobResp.SID, nil, mgmt)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET job expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var getJobResp struct {
		SID           string `json:"sid"`
		DispatchState string `json:"dispatchState"`
		EventCount    int    `json:"eventCount"`
		ScanCount     int    `json:"scanCount"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &getJobResp)
	if getJobResp.DispatchState != "DONE" || getJobResp.EventCount != 1 || getJobResp.ScanCount != 4 {
		t.Fatalf("unexpected GET job response: %+v", getJobResp)
	}

	// 3. GET /services/search/jobs/{sid}/results
	rec = doReq(t, h, http.MethodGet, "https://splunk.simverse/services/search/jobs/"+createJobResp.SID+"/results", nil, mgmt)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET job results expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var resResp struct {
		Results []SearchResult `json:"results"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resResp)
	if len(resResp.Results) != 1 || !strings.Contains(resResp.Results[0]["_raw"].(string), "order 1001") {
		t.Fatalf("unexpected job results: %+v", resResp.Results)
	}

	// 4. GET /services/search/jobs/export with sourcetype & wildcard & stats pipe
	exportURL := "https://splunk.simverse/services/search/jobs/export?search=" + url.QueryEscape("index=prod sourcetype=app:* | stats count by host")
	rec = doReq(t, h, http.MethodGet, exportURL, nil, bearerAuth(DefaultBearerToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET export expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resResp)
	if len(resResp.Results) != 2 {
		t.Fatalf("expected 2 grouped host rows from stats count by host, got %+v", resResp.Results)
	}

	// 5. POST /services/search/jobs/export with OR, NOT, and free-text
	rec = doReq(t, h, http.MethodPost, "https://splunk.simverse/services/search/jobs/export", map[string]any{
		"search": `source=okta OR (index=prod NOT severity=info) | head 2`,
	}, bearerAuth(DefaultBearerToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST export expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resResp)
	if len(resResp.Results) != 2 {
		t.Fatalf("expected 2 rows after | head 2, got %d: %+v", len(resResp.Results), resResp.Results)
	}

	// 6. Namespaced /servicesNS/admin/search/saved/searches works identically
	rec = doReq(t, h, http.MethodPost, "https://splunk.simverse/servicesNS/admin/search/saved/searches", map[string]any{
		"name":     "Disabled Rule",
		"search":   "index=security",
		"disabled": true,
	}, mgmt)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create disabled saved search expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	// Duplicate name -> 409
	rec = doReq(t, h, http.MethodPost, "https://splunk.simverse/services/saved/searches", map[string]any{
		"name":   "Disabled Rule",
		"search": "index=security",
	}, mgmt)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate saved search expected 409, got %d", rec.Code)
	}

	// Enabled rule + disabled rule: ingesting matching HEC event fires ONLY enabled rule
	rec = doReq(t, h, http.MethodPost, "https://splunk.simverse/services/saved/searches", map[string]any{
		"name":     "Brute Force Rule",
		"search":   "index=security brute",
		"severity": "high",
	}, mgmt)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create enabled saved search expected 201, got %d", rec.Code)
	}

	rec = doReq(t, h, http.MethodPost, "https://hec.splunk.simverse/services/collector/event", map[string]any{
		"index": "security",
		"host":  "ssh-01",
		"event": "SSH brute force attempt detected",
	}, hecAuth(DefaultHECToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("HEC ingest expected 200, got %d", rec.Code)
	}

	rec = doReq(t, h, http.MethodGet, "https://siem.simverse/api/v1/alerts", nil, mgmt)
	var alResp struct {
		Alerts []Alert `json:"alerts"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &alResp)
	if len(alResp.Alerts) != 1 || alResp.Alerts[0].RuleName != "Brute Force Rule" {
		t.Fatalf("expected only enabled rule to fire 1 alert, got %+v", alResp.Alerts)
	}

	// Unknown job SID -> 404
	if rec := doReq(t, h, http.MethodGet, "https://splunk.simverse/services/search/jobs/999999.9", nil, mgmt); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown SID, got %d", rec.Code)
	}
}

func TestAPIv1EventsAndAlertLifecycle(t *testing.T) {
	tw := newTestTwin(t)
	h := tw.Handler()
	auth := bearerAuth(DefaultBearerToken)

	// Ingest 3 events
	batch := strings.Join([]string{
		`{"index":"sec","source":"edr","fields":{"category":"malware","severity":"critical"},"event":"Ransomware binary quarantined on wkst-09"}`,
		`{"index":"sec","source":"edr","fields":{"category":"malware","severity":"warn"},"event":"Suspicious powershell encoded command"}`,
		`{"index":"ops","source":"k8s","fields":{"category":"infra","severity":"info"},"event":"Pod api-7f8d restarted"}`,
	}, "\n")
	if rec := doReq(t, h, http.MethodPost, "https://hec.splunk.simverse/services/collector/event", batch, hecAuth(DefaultHECToken)); rec.Code != http.StatusOK {
		t.Fatalf("ingest failed: %d", rec.Code)
	}

	// Filter /api/v1/events by index, source, category, severity, q, limit
	rec := doReq(t, h, http.MethodGet, "https://siem.simverse/api/v1/events?index=sec&source=edr&category=malware&severity=critical&q=ransomware&limit=5", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/events filtered expected 200, got %d", rec.Code)
	}
	var evResp struct {
		Events []Event `json:"events"`
		Count  int     `json:"count"`
		Total  int     `json:"total"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &evResp)
	if evResp.Count != 1 || evResp.Total != 1 || !strings.Contains(evResp.Events[0].Raw, "Ransomware") {
		t.Fatalf("unexpected filtered events: %+v", evResp)
	}

	// Limit clamping
	rec = doReq(t, h, http.MethodGet, "https://siem.simverse/api/v1/events?limit=1", nil, auth)
	_ = json.Unmarshal(rec.Body.Bytes(), &evResp)
	if evResp.Count != 1 || evResp.Total != 3 {
		t.Fatalf("expected limit=1 with total=3, got count=%d total=%d", evResp.Count, evResp.Total)
	}

	// Create alert via POST /api/v1/alerts
	rec = doReq(t, h, http.MethodPost, "https://siem.simverse/api/v1/alerts", map[string]any{
		"title":    "Ransomware execution detected",
		"severity": "critical",
		"source":   "edr",
		"host":     "wkst-09",
		"message":  "Quarantined payload on workstation",
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/alerts expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var created Alert
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if created.ID == "" || created.Status != "open" || created.Severity != "critical" {
		t.Fatalf("unexpected created alert: %+v", created)
	}

	// GET /api/v1/alerts/{id}
	rec = doReq(t, h, http.MethodGet, "https://siem.simverse/api/v1/alerts/"+created.ID, nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET alert expected 200, got %d", rec.Code)
	}

	// POST /api/v1/alerts/{id}/acknowledge
	rec = doReq(t, h, http.MethodPost, "https://siem.simverse/api/v1/alerts/"+created.ID+"/acknowledge", map[string]any{
		"actor": "soc-analyst-1",
		"note":  "Isolating endpoint via EDR",
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("acknowledge expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var acked Alert
	_ = json.Unmarshal(rec.Body.Bytes(), &acked)
	if acked.Status != "acknowledged" || acked.AcknowledgedBy != "soc-analyst-1" || acked.AcknowledgedAt == "" || acked.Note != "Isolating endpoint via EDR" {
		t.Fatalf("unexpected acknowledged alert: %+v", acked)
	}

	// POST /api/v1/alerts/{id}/close
	rec = doReq(t, h, http.MethodPost, "https://siem.simverse/api/v1/alerts/"+created.ID+"/close", map[string]any{
		"actor":      "soc-lead",
		"resolution": "Host reimaged and cleared",
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("close expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var closed Alert
	_ = json.Unmarshal(rec.Body.Bytes(), &closed)
	if closed.Status != "closed" || closed.ClosedBy != "soc-lead" || closed.ClosedAt == "" || closed.Resolution != "Host reimaged and cleared" {
		t.Fatalf("unexpected closed alert: %+v", closed)
	}

	// Acknowledging a closed alert returns 409 Conflict
	rec = doReq(t, h, http.MethodPost, "https://siem.simverse/api/v1/alerts/"+created.ID+"/acknowledge", nil, auth)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 acknowledging closed alert, got %d", rec.Code)
	}

	// Unknown alert -> 404
	rec = doReq(t, h, http.MethodGet, "https://siem.simverse/api/v1/alerts/alert_missing", nil, auth)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown alert, got %d", rec.Code)
	}
}

func TestPersistenceAcrossReloadSeedAndReset(t *testing.T) {
	st := openMemStore(t)
	ctx := context.Background()

	tw1 := New("simverse", st)
	// Empty & nil seed must succeed cleanly
	if err := tw1.Seed(ctx, nil); err != nil {
		t.Fatalf("Seed(nil) failed: %v", err)
	}
	if err := tw1.Seed(ctx, map[string]any{}); err != nil {
		t.Fatalf("Seed(empty) failed: %v", err)
	}

	// Seed full state
	err := tw1.Seed(ctx, map[string]any{
		"auth": map[string]any{
			"hec_tokens": []string{"seed-hec-tok"},
			"tokens":     []string{"seed-api-tok"},
		},
		"indexes": []string{"compliance"},
		"saved_searches": []map[string]any{
			{
				"name":     "Admin Login Rule",
				"search":   "index=compliance admin",
				"severity": "high",
			},
		},
		"events": []map[string]any{
			{
				"id":       "evt-seed-1",
				"index":    "compliance",
				"host":     "vault-01",
				"source":   "audit",
				"severity": "info",
				"message":  "Seeded audit baseline event",
			},
		},
		"alerts": []map[string]any{
			{
				"id":       "alert-seed-1",
				"title":    "Seeded Baseline Alert",
				"severity": "medium",
				"status":   "open",
			},
		},
	})
	if err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	// Create a persisted search job on tw1
	rec := doReq(t, tw1.Handler(), http.MethodPost, "https://splunk.simverse/services/search/jobs", map[string]any{
		"search": "index=compliance",
	}, bearerAuth("seed-api-tok"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create job on tw1 expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var jobResp struct {
		SID string `json:"sid"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &jobResp)

	// Reload a brand-new Twin instance backed by the same SQLite store
	tw2 := New("simverse", st)
	h2 := tw2.Handler()

	// Seeded token, event, job, saved search, alert, and index must all survive reload
	if rec := doReq(t, h2, http.MethodGet, "https://splunk.simverse/services/search/jobs/"+jobResp.SID+"/results", nil, bearerAuth("seed-api-tok")); rec.Code != http.StatusOK {
		t.Fatalf("expected persisted job results after reload, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, h2, http.MethodGet, "https://siem.simverse/api/v1/alerts/alert-seed-1", nil, bearerAuth("seed-api-tok")); rec.Code != http.StatusOK {
		t.Fatalf("expected persisted alert after reload, got %d", rec.Code)
	}
	if rec := doReq(t, h2, http.MethodPost, "https://hec.splunk.simverse/services/collector/event", map[string]any{
		"index": "compliance",
		"event": "admin privilege escalation",
	}, hecAuth("seed-hec-tok")); rec.Code != http.StatusOK {
		t.Fatalf("expected seeded HEC token to survive reload, got %d", rec.Code)
	}

	// Verify persisted saved search fired a second alert on tw2
	rec = doReq(t, h2, http.MethodGet, "https://siem.simverse/api/v1/alerts", nil, bearerAuth("seed-api-tok"))
	var alResp struct {
		Total int `json:"total"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &alResp)
	if alResp.Total != 2 {
		t.Fatalf("expected 2 alerts (1 seeded + 1 auto-fired after reload), got %d", alResp.Total)
	}

	// Reset clears all seeded credentials and mutable records
	if err := tw2.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	if rec := doReq(t, h2, http.MethodGet, "https://siem.simverse/api/v1/events", nil, bearerAuth("seed-api-tok")); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected seeded bearer token to be cleared after Reset, got %d", rec.Code)
	}
	rec = doReq(t, h2, http.MethodGet, "https://siem.simverse/api/v1/events", nil, bearerAuth(DefaultBearerToken))
	var evResp struct {
		Total int `json:"total"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &evResp)
	if evResp.Total != 0 {
		t.Fatalf("expected 0 events after Reset, got %d", evResp.Total)
	}
}

func TestNilStoreInMemoryOperation(t *testing.T) {
	ctx := context.Background()
	tw := New("simverse", nil)
	if tw.AuthStore() != nil {
		t.Fatalf("expected nil AuthStore when st == nil")
	}

	h := tw.Handler()

	// Seed custom creds and rule in memory mode
	if err := tw.Seed(ctx, map[string]any{
		"hec_token": "mem-hec",
		"saved_searches": []map[string]any{
			{"name": "Mem Rule", "search": "index=simverse critical", "severity": "critical"},
		},
	}); err != nil {
		t.Fatalf("Seed with nil store failed: %v", err)
	}

	// Subscribe to live TelemetryBus in memory mode
	bus := core.NewTelemetryBus(50)
	tw.SetTelemetryBus(bus)
	bus.Publish(core.TelemetryEvent{
		Timestamp: time.Now().UTC(),
		Source:    "db01",
		Category:  "database",
		Severity:  "critical",
		Message:   "Replication failure on primary",
	})

	// HEC ingestion works in memory mode
	if rec := doReq(t, h, http.MethodPost, "https://hec.splunk.simverse/services/collector/event", map[string]any{
		"event": "in-memory hec event",
	}, hecAuth("mem-hec")); rec.Code != http.StatusOK {
		t.Fatalf("HEC in memory mode expected 200, got %d", rec.Code)
	}

	// Search job + alerts work in memory mode
	rec := doReq(t, h, http.MethodGet, "https://siem.simverse/api/v1/alerts", nil, basicAuth(DefaultBasicUser, DefaultBasicPassword))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET alerts in memory mode expected 200, got %d", rec.Code)
	}
	var alResp struct {
		Alerts []Alert `json:"alerts"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &alResp)
	if len(alResp.Alerts) != 1 || alResp.Alerts[0].RuleName != "Mem Rule" {
		t.Fatalf("expected 1 auto-fired alert in memory mode, got %+v", alResp.Alerts)
	}

	// Reset and Close work cleanly in memory mode
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("Reset in memory mode failed: %v", err)
	}
	if err := tw.Close(ctx); err != nil {
		t.Fatalf("Close in memory mode failed: %v", err)
	}
}

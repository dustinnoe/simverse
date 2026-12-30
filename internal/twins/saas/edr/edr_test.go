package edr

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

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
)

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "edr_test.db")
	st, err := store.Open(context.Background(), "sqlite://"+filepath.ToSlash(dbPath))
	if err != nil {
		t.Fatalf("open sqlite store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func newTestTwin(t *testing.T) (*Twin, *core.TelemetryBus) {
	t.Helper()
	st := newTestStore(t)
	tw := New("simverse", st)
	bus := core.NewTelemetryBus(200)
	tw.SetTelemetryBus(bus)
	return tw, bus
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
				t.Fatalf("marshal request body: %v", err)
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

func bearerHeader(tok string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + tok}
}

func assertFalconUnauthorized(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d: %s", rec.Code, rec.Body.String())
	}
	var env struct {
		Meta   FalconMeta    `json:"meta"`
		Errors []FalconError `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode 401 body: %v (%s)", err, rec.Body.String())
	}
	if env.Meta.TraceID == "" || env.Meta.PoweredBy == "" {
		t.Fatalf("expected Falcon meta fields on 401, got %+v", env.Meta)
	}
	if len(env.Errors) == 0 || env.Errors[0].Code != 401 || env.Errors[0].Message == "" {
		t.Fatalf("expected Falcon 401 error entry, got %+v", env.Errors)
	}
}

func TestMetadataAndHealth(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "edr" {
		t.Fatalf("expected Name() == edr, got %q", tw.Name())
	}
	wantHosts := []string{"edr.simverse", "falcon.simverse", "api.crowdstrike.simverse"}
	gotHosts := tw.Hostnames()
	if len(gotHosts) != len(wantHosts) {
		t.Fatalf("expected hosts %v, got %v", wantHosts, gotHosts)
	}
	for i := range wantHosts {
		if gotHosts[i] != wantHosts[i] {
			t.Fatalf("host[%d]: want %q, got %q", i, wantHosts[i], gotHosts[i])
		}
	}

	// Custom TLD and empty TLD fallback
	custom := New("corp.local", nil)
	if custom.Hostnames()[2] != "api.crowdstrike.corp.local" {
		t.Fatalf("unexpected custom TLD hostnames: %v", custom.Hostnames())
	}
	emptyTLD := New("", nil)
	if emptyTLD.Hostnames()[0] != "edr.simverse" {
		t.Fatalf("unexpected empty TLD hostnames: %v", emptyTLD.Hostnames())
	}

	for _, p := range []string{"/", "/health"} {
		rec := doReq(t, tw.Handler(), http.MethodGet, "https://api.crowdstrike.simverse"+p, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", p, rec.Code)
		}
	}
}

func TestAuthenticationAndOAuth2(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()

	// 1. Missing Authorization -> 401 Falcon error
	rec := doReq(t, h, http.MethodGet, "https://api.crowdstrike.simverse/devices/queries/devices/v1", nil, nil)
	assertFalconUnauthorized(t, rec)

	// 2. Wrong schemes / invalid tokens -> 401 Falcon error
	badHeaders := []map[string]string{
		{"Authorization": "Basic YWRtaW46cGFzcw=="},
		{"Authorization": "Token " + DefaultBearerToken},
		{"Authorization": DefaultBearerToken},
		{"Authorization": "Bearer unknown-token"},
		{"X-API-Key": DefaultBearerToken},
	}
	for _, hdr := range badHeaders {
		rec = doReq(t, h, http.MethodGet, "https://api.crowdstrike.simverse/devices/queries/devices/v1", nil, hdr)
		assertFalconUnauthorized(t, rec)
	}

	// 3. Default pre-authorized Bearer token works
	rec = doReq(t, h, http.MethodGet, "https://api.crowdstrike.simverse/devices/queries/devices/v1", nil, bearerHeader(DefaultBearerToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default bearer token, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. POST /oauth2/token with wrong credentials -> 401 Falcon error
	badForm := url.Values{
		"client_id":     {"wrong-client"},
		"client_secret": {"wrong-secret"},
	}
	rec = doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/oauth2/token", badForm.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	assertFalconUnauthorized(t, rec)

	// 5. POST /oauth2/token with unsupported grant_type -> 400
	badGrant := url.Values{
		"grant_type":    {"password"},
		"client_id":     {DefaultClientID},
		"client_secret": {DefaultClientSecret},
	}
	rec = doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/oauth2/token", badGrant.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported grant_type, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. POST /oauth2/token (CrowdStrike Falcon form without grant_type) mints valid Bearer access_token
	form := url.Values{
		"client_id":     {DefaultClientID},
		"client_secret": {DefaultClientSecret},
	}
	rec = doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/oauth2/token", form.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /oauth2/token, got %d: %s", rec.Code, rec.Body.String())
	}
	var tokResp struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokResp); err != nil {
		t.Fatalf("decode oauth2/token response: %v", err)
	}
	if tokResp.AccessToken == "" || tokResp.TokenType != "bearer" || tokResp.ExpiresIn <= 0 {
		t.Fatalf("unexpected token response: %+v", tokResp)
	}

	// Minted token works across protected endpoints
	rec = doReq(t, h, http.MethodGet, "https://falcon.simverse/detects/queries/detects/v1", nil, bearerHeader(tokResp.AccessToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with minted token, got %d: %s", rec.Code, rec.Body.String())
	}

	// 7. POST /oauth2/revoke invalidates minted token
	revokeForm := url.Values{
		"client_id":     {DefaultClientID},
		"client_secret": {DefaultClientSecret},
		"token":         {tokResp.AccessToken},
	}
	rec = doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/oauth2/revoke", revokeForm.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /oauth2/revoke, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, http.MethodGet, "https://falcon.simverse/detects/queries/detects/v1", nil, bearerHeader(tokResp.AccessToken))
	assertFalconUnauthorized(t, rec)
}

func TestDevicesFilteringContainmentAndTelemetry(t *testing.T) {
	tw, bus := newTestTwin(t)
	h := tw.Handler()
	auth := bearerHeader(DefaultBearerToken)

	// 1. Query all default devices
	rec := doReq(t, h, http.MethodGet, "https://api.crowdstrike.simverse/devices/queries/devices/v1", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var queryResp struct {
		Meta      FalconMeta    `json:"meta"`
		Resources []string      `json:"resources"`
		Errors    []FalconError `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &queryResp); err != nil {
		t.Fatalf("decode query devices: %v", err)
	}
	if len(queryResp.Resources) != 3 || queryResp.Meta.Pagination == nil || queryResp.Meta.Pagination.Total != 3 {
		t.Fatalf("expected 3 default devices, got resources=%v pag=%+v", queryResp.Resources, queryResp.Meta.Pagination)
	}

	// 2. FQL filtering: hostname:'ws01', platform_name:'Windows', compound filters, wildcard
	filterCases := []struct {
		filter  string
		wantIDs []string
	}{
		{`hostname:'ws01'`, []string{"aid-ws01"}},
		{`platform_name:'Windows'`, []string{"aid-ws01"}},
		{`platform_name:'Linux'+status:'normal'`, []string{"aid-srv01"}},
		{`hostname:'ws01',hostname:'mac01'`, []string{"aid-mac01", "aid-ws01"}},
		{`platform_name:['Windows','Linux']`, []string{"aid-srv01", "aid-ws01"}},
		{`platform_name:!'Mac'`, []string{"aid-srv01", "aid-ws01"}},
		{`hostname:'*01'`, []string{"aid-mac01", "aid-srv01", "aid-ws01"}},
		{`status:'contained'`, []string{}},
	}
	for _, tc := range filterCases {
		u := "https://api.crowdstrike.simverse/devices/queries/devices/v1?filter=" + url.QueryEscape(tc.filter)
		rec = doReq(t, h, http.MethodGet, u, nil, auth)
		if rec.Code != http.StatusOK {
			t.Fatalf("filter %q expected 200, got %d: %s", tc.filter, rec.Code, rec.Body.String())
		}
		var qr struct {
			Resources []string `json:"resources"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &qr)
		if len(qr.Resources) != len(tc.wantIDs) {
			t.Fatalf("filter %q: want %v, got %v", tc.filter, tc.wantIDs, qr.Resources)
		}
		for i := range tc.wantIDs {
			if qr.Resources[i] != tc.wantIDs[i] {
				t.Fatalf("filter %q[%d]: want %q, got %q", tc.filter, i, tc.wantIDs[i], qr.Resources[i])
			}
		}
	}

	// Invalid FQL returns 400
	rec = doReq(t, h, http.MethodGet, "https://api.crowdstrike.simverse/devices/queries/devices/v1?filter="+url.QueryEscape("hostname'ws01'"), nil, auth)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed FQL, got %d", rec.Code)
	}

	// 3. GET and POST /devices/entities/devices/v2
	rec = doReq(t, h, http.MethodGet, "https://api.crowdstrike.simverse/devices/entities/devices/v2?ids=aid-ws01&ids=aid-missing", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET entities expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var devResp struct {
		Resources []Device      `json:"resources"`
		Errors    []FalconError `json:"errors"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &devResp)
	if len(devResp.Resources) != 1 || devResp.Resources[0].Hostname != "ws01" || len(devResp.Errors) != 1 {
		t.Fatalf("unexpected GET entities response: resources=%+v errors=%+v", devResp.Resources, devResp.Errors)
	}

	rec = doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/devices/entities/devices/v2", map[string]any{
		"ids": []string{"aid-ws01", "aid-srv01"},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST entities expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &devResp)
	if len(devResp.Resources) != 2 {
		t.Fatalf("expected 2 devices from POST entities, got %d", len(devResp.Resources))
	}

	// 4. Contain host -> updates status to "contained" & emits security telemetry
	rec = doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/devices/entities/devices-actions/v2?action_name=contain", map[string]any{
		"ids": []string{"aid-ws01"},
	}, auth)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("contain expected 202, got %d: %s", rec.Code, rec.Body.String())
	}

	// Query status:'contained' now returns aid-ws01
	rec = doReq(t, h, http.MethodGet, "https://api.crowdstrike.simverse/devices/queries/devices/v1?filter="+url.QueryEscape("status:'contained'"), nil, auth)
	_ = json.Unmarshal(rec.Body.Bytes(), &queryResp)
	if len(queryResp.Resources) != 1 || queryResp.Resources[0] != "aid-ws01" {
		t.Fatalf("expected aid-ws01 in contained filter, got %v", queryResp.Resources)
	}

	// Verify security telemetry event was emitted on TelemetryBus
	events := bus.Query(core.TelemetryFilter{Source: "edr", Category: "security"})
	if len(events) == 0 {
		t.Fatalf("expected security telemetry event after contain action")
	}
	if events[0].Fields["action"] != "contain" || events[0].Fields["status"] != "contained" || events[0].Fields["device_id"] != "aid-ws01" {
		t.Fatalf("unexpected contain telemetry fields: %+v", events[0])
	}

	// 5. Lift containment -> returns status to "normal"
	rec = doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/devices/entities/devices-actions/v2?action_name=lift_containment", map[string]any{
		"ids": []string{"aid-ws01"},
	}, auth)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("lift_containment expected 202, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://api.crowdstrike.simverse/devices/entities/devices/v2?ids=aid-ws01", nil, auth)
	_ = json.Unmarshal(rec.Body.Bytes(), &devResp)
	if len(devResp.Resources) != 1 || devResp.Resources[0].Status != "normal" {
		t.Fatalf("expected status normal after lift_containment, got %+v", devResp.Resources)
	}

	// 6. Hide & unhide host
	rec = doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/devices/entities/devices-actions/v2?action_name=hide_host", map[string]any{
		"ids": []string{"aid-mac01"},
	}, auth)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("hide_host expected 202, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://api.crowdstrike.simverse/devices/queries/devices/v1", nil, auth)
	_ = json.Unmarshal(rec.Body.Bytes(), &queryResp)
	if len(queryResp.Resources) != 2 {
		t.Fatalf("expected 2 visible devices after hide_host, got %v", queryResp.Resources)
	}
	rec = doReq(t, h, http.MethodGet, "https://api.crowdstrike.simverse/devices/queries/devices-hidden/v1", nil, auth)
	_ = json.Unmarshal(rec.Body.Bytes(), &queryResp)
	if len(queryResp.Resources) != 1 || queryResp.Resources[0] != "aid-mac01" {
		t.Fatalf("expected aid-mac01 in hidden query, got %v", queryResp.Resources)
	}

	rec = doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/devices/entities/devices-actions/v2?action_name=unhide_host", map[string]any{
		"ids": []string{"aid-mac01"},
	}, auth)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("unhide_host expected 202, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://api.crowdstrike.simverse/devices/queries/devices/v1", nil, auth)
	_ = json.Unmarshal(rec.Body.Bytes(), &queryResp)
	if len(queryResp.Resources) != 3 {
		t.Fatalf("expected 3 visible devices after unhide_host, got %v", queryResp.Resources)
	}

	// 7. Invalid action_name -> 400; unknown device ID -> 404
	rec = doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/devices/entities/devices-actions/v2?action_name=nuke", map[string]any{
		"ids": []string{"aid-ws01"},
	}, auth)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported action_name, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/devices/entities/devices-actions/v2?action_name=contain", map[string]any{
		"ids": []string{"aid-does-not-exist"},
	}, auth)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown device action, got %d", rec.Code)
	}
}

func TestDetectionsQuerySummariesAndPatch(t *testing.T) {
	tw, bus := newTestTwin(t)
	h := tw.Handler()
	auth := bearerHeader(DefaultBearerToken)

	// 1. Query detections with FQL and search q
	rec := doReq(t, h, http.MethodGet, "https://api.crowdstrike.simverse/detects/queries/detects/v1?filter="+url.QueryEscape("max_severity:>=80+device.hostname:'ws01'"), nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("query detects expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var qResp struct {
		Resources []string `json:"resources"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &qResp)
	if len(qResp.Resources) != 1 || qResp.Resources[0] != "ldt:aid-ws01:100001" {
		t.Fatalf("expected ldt:aid-ws01:100001, got %v", qResp.Resources)
	}

	// Contain ws01 first to verify detection summary reflects live device containment status
	_ = doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/devices/entities/devices-actions/v2?action_name=contain", map[string]any{
		"ids": []string{"aid-ws01"},
	}, auth)

	// 2. Fetch detection summary
	rec = doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/detects/entities/summaries/GET/v1", map[string]any{
		"ids": []string{"ldt:aid-ws01:100001"},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("summaries expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var sumResp struct {
		Resources []Detection `json:"resources"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &sumResp)
	if len(sumResp.Resources) != 1 || sumResp.Resources[0].Device.Status != "contained" {
		t.Fatalf("expected detection summary to show device contained, got %+v", sumResp.Resources)
	}

	// 3. PATCH detection status, assignee, comment, show_in_ui
	rec = doReq(t, h, http.MethodPatch, "https://api.crowdstrike.simverse/detects/entities/detects/v2", map[string]any{
		"ids":              []string{"ldt:aid-ws01:100001"},
		"status":           "true_positive",
		"assigned_to_uuid": "analyst-uuid-42",
		"comment":          "Confirmed LSASS credential dump via PowerShell; host contained.",
		"show_in_ui":       false,
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH detects expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/detects/entities/summaries/GET/v1", map[string]any{
		"ids": []string{"ldt:aid-ws01:100001"},
	}, auth)
	_ = json.Unmarshal(rec.Body.Bytes(), &sumResp)
	det := sumResp.Resources[0]
	if det.Status != "true_positive" || det.AssignedToUUID != "analyst-uuid-42" || det.ShowInUI != false || !strings.Contains(det.Comment, "LSASS") {
		t.Fatalf("unexpected patched detection: %+v", det)
	}

	// Verify telemetry emitted
	events := bus.Query(core.TelemetryFilter{Source: "edr", Category: "security"})
	foundPatch := false
	for _, ev := range events {
		if ev.Fields["detection_id"] == "ldt:aid-ws01:100001" && ev.Fields["status"] == "true_positive" {
			foundPatch = true
			break
		}
	}
	if !foundPatch {
		t.Fatalf("expected security telemetry for detection PATCH, got %+v", events)
	}

	// Invalid status -> 400
	rec = doReq(t, h, http.MethodPatch, "https://api.crowdstrike.simverse/detects/entities/detects/v2", map[string]any{
		"ids":    []string{"ldt:aid-ws01:100001"},
		"status": "bogus_status",
	}, auth)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid detection status, got %d", rec.Code)
	}
}

func TestIOCLifecycle(t *testing.T) {
	tw, _ := newTestTwin(t)
	h := tw.Handler()
	auth := bearerHeader(DefaultBearerToken)

	// 1. Create sha256, ipv4, domain indicators with prevent / detect / no_action
	rec := doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/iocs/entities/indicators/v1", map[string]any{
		"indicators": []map[string]any{
			{
				"type":        "sha256",
				"value":       "44D88612FEA8A8F36DE82E1278ABB02F00000000000000000000000000000001",
				"action":      "prevent",
				"severity":    "critical",
				"platforms":   []string{"windows", "linux"},
				"description": "Stage-2 beacon binary",
			},
			{
				"type":        "ipv4",
				"value":       "198.51.100.99",
				"action":      "detect",
				"severity":    "high",
				"description": "C2 server IP",
			},
			{
				"type":        "domain",
				"value":       "benign-sinkhole.example",
				"action":      "no_action",
				"severity":    "low",
				"description": "Monitoring only",
			},
		},
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST indicators expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var createResp struct {
		Resources []Indicator `json:"resources"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &createResp)
	if len(createResp.Resources) != 3 {
		t.Fatalf("expected 3 created indicators, got %d", len(createResp.Resources))
	}
	ipIOCID := createResp.Resources[1].ID

	// Duplicate returns 409 Conflict
	rec = doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/iocs/entities/indicators/v1", map[string]any{
		"indicators": []map[string]any{
			{"type": "ipv4", "value": "198.51.100.99", "action": "prevent"},
		},
	}, auth)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate indicator, got %d: %s", rec.Code, rec.Body.String())
	}

	// Invalid type / action returns 400
	rec = doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/iocs/entities/indicators/v1", map[string]any{
		"indicators": []map[string]any{
			{"type": "invalid_type", "value": "abc", "action": "prevent"},
		},
	}, auth)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid IOC type, got %d", rec.Code)
	}

	// 2. Query indicators by filter
	rec = doReq(t, h, http.MethodGet, "https://api.crowdstrike.simverse/iocs/queries/indicators/v1?filter="+url.QueryEscape("type:'ipv4'+action:'detect'"), nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("query indicators expected 200, got %d", rec.Code)
	}
	var qResp struct {
		Resources []string `json:"resources"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &qResp)
	if len(qResp.Resources) != 1 || qResp.Resources[0] != ipIOCID {
		t.Fatalf("expected [%s], got %v", ipIOCID, qResp.Resources)
	}

	// 3. GET entity by ID
	rec = doReq(t, h, http.MethodGet, "https://api.crowdstrike.simverse/iocs/entities/indicators/v1?ids="+ipIOCID, nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET indicator expected 200, got %d", rec.Code)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &createResp)
	if len(createResp.Resources) != 1 || createResp.Resources[0].Value != "198.51.100.99" {
		t.Fatalf("unexpected GET indicator: %+v", createResp.Resources)
	}

	// 4. PATCH indicator action to prevent
	rec = doReq(t, h, http.MethodPatch, "https://api.crowdstrike.simverse/iocs/entities/indicators/v1", map[string]any{
		"indicators": []map[string]any{
			{"id": ipIOCID, "action": "prevent"},
		},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH indicator expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. DELETE indicator and verify removal
	rec = doReq(t, h, http.MethodDelete, "https://api.crowdstrike.simverse/iocs/entities/indicators/v1?ids="+ipIOCID, nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE indicator expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, http.MethodGet, "https://api.crowdstrike.simverse/iocs/entities/indicators/v1?ids="+ipIOCID, nil, auth)
	var getAfter struct {
		Resources []Indicator   `json:"resources"`
		Errors    []FalconError `json:"errors"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &getAfter)
	if len(getAfter.Resources) != 0 || len(getAfter.Errors) != 1 {
		t.Fatalf("expected deleted indicator to return 404 error entry, got %+v / %+v", getAfter.Resources, getAfter.Errors)
	}
}

func TestRealTimeResponseWorkflowAndSessionLog(t *testing.T) {
	tw, bus := newTestTwin(t)
	h := tw.Handler()
	auth := bearerHeader(DefaultBearerToken)

	// 1. Start RTR session on aid-ws01
	rec := doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/real-time-response/entities/sessions/v1", map[string]any{
		"device_id": "aid-ws01",
	}, auth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create RTR session expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var sessResp struct {
		Resources []RTRSession `json:"resources"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &sessResp)
	if len(sessResp.Resources) != 1 || sessResp.Resources[0].SessionID == "" || sessResp.Resources[0].DeviceID != "aid-ws01" {
		t.Fatalf("unexpected RTR session: %+v", sessResp.Resources)
	}
	sessID := sessResp.Resources[0].SessionID

	runCmd := func(baseCmd, cmdStr string) RTRCommandRecord {
		t.Helper()
		rec := doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/real-time-response/entities/active-responder-command/v1", map[string]any{
			"session_id":     sessID,
			"device_id":      "aid-ws01",
			"base_command":   baseCmd,
			"command_string": cmdStr,
		}, auth)
		if rec.Code != http.StatusCreated {
			t.Fatalf("RTR %q expected 201, got %d: %s", cmdStr, rec.Code, rec.Body.String())
		}
		var cmdResp struct {
			Resources []RTRCommandRecord `json:"resources"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &cmdResp)
		if len(cmdResp.Resources) != 1 {
			t.Fatalf("RTR %q expected 1 command record, got %d", cmdStr, len(cmdResp.Resources))
		}
		return cmdResp.Resources[0]
	}

	// 2. ps -> shows powershell.exe (PID 4820)
	ps1 := runCmd("ps", "ps")
	if !strings.Contains(ps1.Stdout, "4820") || !strings.Contains(ps1.Stdout, "powershell.exe") {
		t.Fatalf("expected powershell.exe PID 4820 in ps output, got:\n%s", ps1.Stdout)
	}

	// 3. kill 4820 -> removes PID 4820 from subsequent ps
	killRes := runCmd("kill", "kill 4820")
	if !strings.Contains(killRes.Stdout, "4820") || killRes.Stderr != "" {
		t.Fatalf("expected successful kill 4820, got stdout=%q stderr=%q", killRes.Stdout, killRes.Stderr)
	}
	ps2 := runCmd("ps", "ps")
	if strings.Contains(ps2.Stdout, "4820") {
		t.Fatalf("expected PID 4820 removed after kill, got:\n%s", ps2.Stdout)
	}

	// 4. ls -> shows payload.exe; rm removes it
	ls1 := runCmd("ls", `ls C:\Users\Public`)
	if !strings.Contains(ls1.Stdout, "payload.exe") {
		t.Fatalf("expected payload.exe in ls output, got:\n%s", ls1.Stdout)
	}
	rmRes := runCmd("rm", `rm C:\Users\Public\payload.exe`)
	if !strings.Contains(rmRes.Stdout, "payload.exe") || rmRes.Stderr != "" {
		t.Fatalf("expected successful rm, got stdout=%q stderr=%q", rmRes.Stdout, rmRes.Stderr)
	}
	ls2 := runCmd("ls", `ls C:\Users\Public`)
	if strings.Contains(ls2.Stdout, "payload.exe") {
		t.Fatalf("expected payload.exe gone after rm, got:\n%s", ls2.Stdout)
	}

	// 5. netstat before & after containment
	ns1 := runCmd("netstat", "netstat")
	if !strings.Contains(ns1.Stdout, "198.51.100.99:443") {
		t.Fatalf("expected outbound C2 connection in netstat before containment, got:\n%s", ns1.Stdout)
	}
	_ = doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/devices/entities/devices-actions/v2?action_name=contain", map[string]any{
		"ids": []string{"aid-ws01"},
	}, auth)
	ns2 := runCmd("netstat", "netstat")
	if strings.Contains(ns2.Stdout, "198.51.100.99:443") || !strings.Contains(ns2.Stdout, "contained") {
		t.Fatalf("expected contained netstat output, got:\n%s", ns2.Stdout)
	}

	// 6. Session log persisted all 8 commands in order
	rec = doReq(t, h, http.MethodGet, "https://api.crowdstrike.simverse/real-time-response/entities/sessions/v1?ids="+sessID, nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET session expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &sessResp)
	if len(sessResp.Resources) != 1 || len(sessResp.Resources[0].Commands) != 8 {
		t.Fatalf("expected 8 persisted commands in session log, got %d", len(sessResp.Resources[0].Commands))
	}

	// 7. GET command by cloud_request_id works
	rec = doReq(t, h, http.MethodGet, "https://api.crowdstrike.simverse/real-time-response/entities/active-responder-command/v1?cloud_request_id="+killRes.CloudRequestID, nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET active-responder-command expected 200, got %d", rec.Code)
	}

	// 8. Unsupported RTR command -> 400
	rec = doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/real-time-response/entities/active-responder-command/v1", map[string]any{
		"session_id":     sessID,
		"base_command":   "format_disk",
		"command_string": "format_disk C:",
	}, auth)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported RTR command, got %d", rec.Code)
	}

	// Verify RTR telemetry events
	events := bus.Query(core.TelemetryFilter{Source: "edr", Category: "security"})
	if len(events) < 7 {
		t.Fatalf("expected RTR security telemetry events, got %d", len(events))
	}
}

func TestPersistenceAcrossReload(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "persist_edr.db")
	dsn := "sqlite://" + filepath.ToSlash(dbPath)
	ctx := context.Background()

	st1, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open st1: %v", err)
	}
	tw1 := New("simverse", st1)
	h1 := tw1.Handler()

	// Mint an OAuth token
	form := url.Values{"client_id": {DefaultClientID}, "client_secret": {DefaultClientSecret}}
	rec := doReq(t, h1, http.MethodPost, "https://api.crowdstrike.simverse/oauth2/token", form.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	var tokResp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &tokResp)
	mintedAuth := bearerHeader(tokResp.AccessToken)

	// Contain aid-ws01
	rec = doReq(t, h1, http.MethodPost, "https://api.crowdstrike.simverse/devices/entities/devices-actions/v2?action_name=contain", map[string]any{
		"ids": []string{"aid-ws01"},
	}, mintedAuth)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("contain expected 202, got %d", rec.Code)
	}

	// Create custom IOC
	rec = doReq(t, h1, http.MethodPost, "https://api.crowdstrike.simverse/iocs/entities/indicators/v1", map[string]any{
		"indicators": []map[string]any{
			{"id": "ioc-persist-1", "type": "ipv4", "value": "203.0.113.55", "action": "prevent"},
		},
	}, mintedAuth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create IOC expected 201, got %d", rec.Code)
	}

	// Start RTR session and kill PID 4820
	rec = doReq(t, h1, http.MethodPost, "https://api.crowdstrike.simverse/real-time-response/entities/sessions/v1", map[string]any{
		"device_id": "aid-ws01",
	}, mintedAuth)
	var sessResp struct {
		Resources []RTRSession `json:"resources"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &sessResp)
	sessID := sessResp.Resources[0].SessionID
	_ = doReq(t, h1, http.MethodPost, "https://api.crowdstrike.simverse/real-time-response/entities/active-responder-command/v1", map[string]any{
		"session_id":     sessID,
		"base_command":   "kill",
		"command_string": "kill 4820",
	}, mintedAuth)

	_ = st1.Close()

	// Reopen database with a brand new Twin instance
	st2, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open st2: %v", err)
	}
	defer func() { _ = st2.Close() }()
	tw2 := New("simverse", st2)
	h2 := tw2.Handler()

	// 1. Minted token still valid after reload
	rec = doReq(t, h2, http.MethodGet, "https://api.crowdstrike.simverse/devices/entities/devices/v2?ids=aid-ws01", nil, mintedAuth)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected minted token to persist across reload, got %d: %s", rec.Code, rec.Body.String())
	}
	var devResp struct {
		Resources []Device `json:"resources"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &devResp)
	if len(devResp.Resources) != 1 || devResp.Resources[0].Status != "contained" {
		t.Fatalf("expected aid-ws01 to remain contained after reload, got %+v", devResp.Resources)
	}

	// 2. Custom IOC persisted
	rec = doReq(t, h2, http.MethodGet, "https://api.crowdstrike.simverse/iocs/entities/indicators/v1?ids=ioc-persist-1", nil, mintedAuth)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected persisted IOC after reload, got %d", rec.Code)
	}
	var iocResp struct {
		Resources []Indicator `json:"resources"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &iocResp)
	if len(iocResp.Resources) != 1 || iocResp.Resources[0].Value != "203.0.113.55" {
		t.Fatalf("unexpected persisted IOC: %+v", iocResp.Resources)
	}

	// 3. RTR session log and killed process persisted
	rec = doReq(t, h2, http.MethodGet, "https://api.crowdstrike.simverse/real-time-response/entities/sessions/v1?ids="+sessID, nil, mintedAuth)
	_ = json.Unmarshal(rec.Body.Bytes(), &sessResp)
	if len(sessResp.Resources) != 1 || len(sessResp.Resources[0].Commands) != 1 {
		t.Fatalf("expected 1 persisted RTR command in session log after reload, got %+v", sessResp.Resources)
	}
	rec = doReq(t, h2, http.MethodPost, "https://api.crowdstrike.simverse/real-time-response/entities/active-responder-command/v1", map[string]any{
		"session_id":     sessID,
		"base_command":   "ps",
		"command_string": "ps",
	}, mintedAuth)
	var cmdResp struct {
		Resources []RTRCommandRecord `json:"resources"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &cmdResp)
	if strings.Contains(cmdResp.Resources[0].Stdout, "4820") {
		t.Fatalf("expected PID 4820 to remain terminated after reload, got:\n%s", cmdResp.Resources[0].Stdout)
	}
}

func TestSeedResetAndNilStore(t *testing.T) {
	ctx := context.Background()

	// 1. Nil store works cleanly without panics
	nilTwin := New("simverse", nil)
	if err := nilTwin.Seed(ctx, map[string]any{}); err != nil {
		t.Fatalf("empty Seed on nil store failed: %v", err)
	}
	rec := doReq(t, nilTwin.Handler(), http.MethodGet, "https://edr.simverse/devices/queries/devices/v1", nil, bearerHeader(DefaultBearerToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("nil store query devices expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if err := nilTwin.Reset(ctx); err != nil {
		t.Fatalf("Reset on nil store failed: %v", err)
	}

	// 2. Custom Seed & Reset on SQLite store
	tw, _ := newTestTwin(t)
	err := tw.Seed(ctx, map[string]any{
		"tokens": []string{"seeded-soc-bearer-token"},
		"oauth_clients": []map[string]any{
			{
				"client_id":     "soc-soar-client",
				"client_secret": "soc-soar-secret",
				"owner":         "SOAR Playbook",
			},
		},
		"devices": []map[string]any{
			{
				"device_id":     "aid-fin-01",
				"hostname":      "fin-laptop-01",
				"platform_name": "Windows",
				"local_ip":      "10.50.1.15",
				"status":        "normal",
			},
		},
		"detections": []map[string]any{
			{
				"detection_id": "ldt:aid-fin-01:9001",
				"device_id":    "aid-fin-01",
				"status":       "new",
				"max_severity": 85,
				"behaviors": []map[string]any{
					{
						"filename":     "mimikatz.exe",
						"tactic":       "Credential Access",
						"technique_id": "T1003",
						"severity":     85,
						"confidence":   99,
					},
				},
			},
		},
		"indicators": []map[string]any{
			{
				"id":     "ioc-seeded-1",
				"type":   "domain",
				"value":  "exfil.badactor.test",
				"action": "prevent",
			},
		},
	})
	if err != nil {
		t.Fatalf("custom Seed failed: %v", err)
	}

	h := tw.Handler()
	// Seeded Bearer token works
	rec = doReq(t, h, http.MethodGet, "https://edr.simverse/devices/queries/devices/v1", nil, bearerHeader("seeded-soc-bearer-token"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded bearer token, got %d: %s", rec.Code, rec.Body.String())
	}
	var qResp struct {
		Resources []string `json:"resources"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &qResp)
	if len(qResp.Resources) != 1 || qResp.Resources[0] != "aid-fin-01" {
		t.Fatalf("expected only seeded device aid-fin-01, got %v", qResp.Resources)
	}

	// Seeded OAuth client mints a token
	form := url.Values{"client_id": {"soc-soar-client"}, "client_secret": {"soc-soar-secret"}}
	rec = doReq(t, h, http.MethodPost, "https://api.crowdstrike.simverse/oauth2/token", form.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for seeded OAuth client, got %d: %s", rec.Code, rec.Body.String())
	}

	// Reset clears seeded token and custom devices, restoring default baseline
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	rec = doReq(t, h, http.MethodGet, "https://edr.simverse/devices/queries/devices/v1", nil, bearerHeader("seeded-soc-bearer-token"))
	assertFalconUnauthorized(t, rec)

	rec = doReq(t, h, http.MethodGet, "https://edr.simverse/devices/queries/devices/v1", nil, bearerHeader(DefaultBearerToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 after Reset with default token, got %d", rec.Code)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &qResp)
	if len(qResp.Resources) != 3 {
		t.Fatalf("expected 3 baseline devices restored after Reset, got %v", qResp.Resources)
	}
}

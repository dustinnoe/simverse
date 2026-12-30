package threatintel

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

func newTestTwin(t *testing.T) (*Twin, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://:memory:")
	if err != nil {
		t.Fatalf("open memory store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return New("simverse", st), st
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

func vtHeader(key string) map[string]string {
	return map[string]string{"x-apikey": key}
}

func abuseHeader(key string) map[string]string {
	return map[string]string{"Key": key}
}

func assertVTAuthError(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d: %s", rec.Code, rec.Body.String())
	}
	var env vtErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode VT error envelope: %v (%s)", err, rec.Body.String())
	}
	if env.Error.Code != "WrongCredentialsError" || env.Error.Message == "" {
		t.Fatalf("unexpected VT 401 envelope: %+v", env)
	}
}

func assertAbuseAuthError(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d: %s", rec.Code, rec.Body.String())
	}
	var env abuseErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode AbuseIPDB error envelope: %v (%s)", err, rec.Body.String())
	}
	if len(env.Errors) != 1 || env.Errors[0].Status != 401 || env.Errors[0].Detail == "" {
		t.Fatalf("unexpected AbuseIPDB 401 envelope: %+v", env)
	}
}

func TestMetadataAndHealth(t *testing.T) {
	twin, _ := newTestTwin(t)
	if twin.Name() != "threatintel" {
		t.Fatalf("expected Name() = threatintel, got %q", twin.Name())
	}
	wantHosts := []string{"threatintel.simverse", "virustotal.simverse", "abuseipdb.simverse"}
	gotHosts := twin.Hostnames()
	if len(gotHosts) != len(wantHosts) {
		t.Fatalf("want hosts %v, got %v", wantHosts, gotHosts)
	}
	for i := range wantHosts {
		if gotHosts[i] != wantHosts[i] {
			t.Fatalf("host[%d]: want %q, got %q", i, wantHosts[i], gotHosts[i])
		}
	}

	custom := New("corp.local", nil)
	if got := custom.Hostnames(); len(got) != 3 || got[0] != "threatintel.corp.local" || got[1] != "virustotal.corp.local" || got[2] != "abuseipdb.corp.local" {
		t.Fatalf("unexpected custom TLD hostnames: %v", got)
	}

	for _, p := range []string{"/", "/health"} {
		rec := doReq(t, twin.Handler(), http.MethodGet, "https://threatintel.simverse"+p, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", p, rec.Code)
		}
	}
}

func TestVendorAuthentication(t *testing.T) {
	twin, _ := newTestTwin(t)
	h := twin.Handler()

	// VirusTotal v3 auth failures
	vtFailureHeaders := []map[string]string{
		nil,
		{"x-apikey": "wrong-key"},
		{"Authorization": "Bearer wrong-key"},
		{"Authorization": "Basic YWRtaW46cGFzcw=="},
		{"Key": DefaultVirusTotalAPIKey},             // wrong header name for VT v3
		{"x-apikey": DefaultAbuseIPDBAPIKey},         // AbuseIPDB key rejected on VT v3
		{"Authorization": "Bearer " + DefaultAbuseIPDBAPIKey},
	}
	for _, hdrs := range vtFailureHeaders {
		rec := doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/ip_addresses/198.51.100.44", nil, hdrs)
		assertVTAuthError(t, rec)
	}

	// VirusTotal v3 auth successes (x-apikey and Bearer)
	for _, hdrs := range []map[string]string{
		vtHeader(DefaultVirusTotalAPIKey),
		{"Authorization": "Bearer " + DefaultVirusTotalAPIKey},
	} {
		rec := doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/ip_addresses/198.51.100.44", nil, hdrs)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 with VT creds %v, got %d: %s", hdrs, rec.Code, rec.Body.String())
		}
	}

	// AbuseIPDB v2 auth failures
	abuseFailureHeaders := []map[string]string{
		nil,
		{"Key": "wrong-key"},
		{"x-apikey": "wrong-key"},
		{"Authorization": "Bearer wrong-key"},
		{"Key": DefaultVirusTotalAPIKey},             // VT key rejected on AbuseIPDB v2
		{"x-apikey": DefaultVirusTotalAPIKey},
		{"Authorization": "Bearer " + DefaultVirusTotalAPIKey},
	}
	for _, hdrs := range abuseFailureHeaders {
		rec := doReq(t, h, http.MethodGet, "https://abuseipdb.simverse/api/v2/check?ipAddress=198.51.100.44", nil, hdrs)
		assertAbuseAuthError(t, rec)
	}

	// AbuseIPDB v2 auth successes (Key, x-apikey, Bearer)
	for _, hdrs := range []map[string]string{
		abuseHeader(DefaultAbuseIPDBAPIKey),
		{"x-apikey": DefaultAbuseIPDBAPIKey},
		{"Authorization": "Bearer " + DefaultAbuseIPDBAPIKey},
	} {
		rec := doReq(t, h, http.MethodGet, "https://abuseipdb.simverse/api/v2/check?ipAddress=198.51.100.44", nil, hdrs)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 with AbuseIPDB creds %v, got %d: %s", hdrs, rec.Code, rec.Body.String())
		}
	}

	// Admin API auth check
	rec := doReq(t, h, http.MethodPost, "https://threatintel.simverse/api/v1/indicators", map[string]any{"type": "ip", "value": "203.0.113.10"}, nil)
	assertVTAuthError(t, rec)
}

func TestPreseededIndicators(t *testing.T) {
	twin, _ := newTestTwin(t)
	h := twin.Handler()
	vt := vtHeader(DefaultVirusTotalAPIKey)
	ab := abuseHeader(DefaultAbuseIPDBAPIKey)

	// 1. Malicious IP 198.51.100.44 on VirusTotal v3
	rec := doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/ip_addresses/198.51.100.44", nil, vt)
	if rec.Code != http.StatusOK {
		t.Fatalf("VT GET malicious IP expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var vtIP struct {
		Data struct {
			Type       string `json:"type"`
			ID         string `json:"id"`
			Attributes struct {
				Tags              []string      `json:"tags"`
				Reputation        int           `json:"reputation"`
				LastAnalysisStats AnalysisStats `json:"last_analysis_stats"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &vtIP); err != nil {
		t.Fatalf("decode VT IP: %v", err)
	}
	if vtIP.Data.Type != "ip_address" || vtIP.Data.ID != "198.51.100.44" || vtIP.Data.Attributes.LastAnalysisStats.Malicious != 42 {
		t.Fatalf("unexpected VT malicious IP response: %+v", vtIP)
	}
	if len(vtIP.Data.Attributes.Tags) != 2 || vtIP.Data.Attributes.Tags[0] != "c2" || vtIP.Data.Attributes.Tags[1] != "exfiltration" {
		t.Fatalf("unexpected VT malicious IP tags: %v", vtIP.Data.Attributes.Tags)
	}

	// 2. Malicious IP 198.51.100.44 on AbuseIPDB v2 (verbose)
	rec = doReq(t, h, http.MethodGet, "https://abuseipdb.simverse/api/v2/check?ipAddress=198.51.100.44&verbose", nil, ab)
	if rec.Code != http.StatusOK {
		t.Fatalf("AbuseIPDB check malicious IP expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var abCheck struct {
		Data struct {
			IPAddress            string        `json:"ipAddress"`
			AbuseConfidenceScore int           `json:"abuseConfidenceScore"`
			TotalReports         int           `json:"totalReports"`
			IsWhitelisted        bool          `json:"isWhitelisted"`
			Reports              []AbuseReport `json:"reports"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &abCheck); err != nil {
		t.Fatalf("decode AbuseIPDB check: %v", err)
	}
	if abCheck.Data.AbuseConfidenceScore != 96 || abCheck.Data.TotalReports < 100 || len(abCheck.Data.Reports) == 0 {
		t.Fatalf("unexpected AbuseIPDB malicious IP data: %+v", abCheck.Data)
	}

	// 3. Malicious domain c2-beacon.bad.simverse
	rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/domains/c2-beacon.bad.simverse", nil, vt)
	if rec.Code != http.StatusOK {
		t.Fatalf("VT GET malicious domain expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var vtDom struct {
		Data struct {
			Type       string `json:"type"`
			ID         string `json:"id"`
			Attributes struct {
				LastAnalysisStats AnalysisStats `json:"last_analysis_stats"`
				LastDNSRecords    []DNSRecord   `json:"last_dns_records"`
			} `json:"attributes"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &vtDom)
	if vtDom.Data.Type != "domain" || vtDom.Data.Attributes.LastAnalysisStats.Malicious < 20 || len(vtDom.Data.Attributes.LastDNSRecords) == 0 {
		t.Fatalf("unexpected VT malicious domain: %+v", vtDom)
	}

	// 4. Malicious file SHA256 + EICAR (by SHA256, SHA1, and MD5)
	for _, tc := range []struct {
		hash       string
		wantSHA256 string
		minMal     int
	}{
		{PreseededMaliciousSHA256, PreseededMaliciousSHA256, 30},
		{EICARSHA256, EICARSHA256, 50},
		{EICARSHA1, EICARSHA256, 50},
		{EICARMD5, EICARSHA256, 50},
	} {
		rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/files/"+tc.hash, nil, vt)
		if rec.Code != http.StatusOK {
			t.Fatalf("VT GET file %s expected 200, got %d: %s", tc.hash, rec.Code, rec.Body.String())
		}
		var vtFile struct {
			Data struct {
				Type       string `json:"type"`
				ID         string `json:"id"`
				Attributes struct {
					LastAnalysisStats AnalysisStats `json:"last_analysis_stats"`
				} `json:"attributes"`
			} `json:"data"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &vtFile)
		if vtFile.Data.ID != tc.wantSHA256 || vtFile.Data.Attributes.LastAnalysisStats.Malicious < tc.minMal {
			t.Fatalf("unexpected VT file response for %s: %+v", tc.hash, vtFile)
		}
	}

	// 5. Clean indicators: 8.8.8.8 & github.simverse
	rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/ip_addresses/8.8.8.8", nil, vt)
	if rec.Code != http.StatusOK {
		t.Fatalf("VT GET 8.8.8.8 expected 200, got %d", rec.Code)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &vtIP)
	if vtIP.Data.Attributes.LastAnalysisStats.Malicious != 0 || vtIP.Data.Attributes.LastAnalysisStats.Harmless == 0 {
		t.Fatalf("expected clean 8.8.8.8 on VT, got %+v", vtIP.Data.Attributes)
	}

	rec = doReq(t, h, http.MethodGet, "https://abuseipdb.simverse/api/v2/check?ipAddress=8.8.8.8", nil, ab)
	if rec.Code != http.StatusOK {
		t.Fatalf("AbuseIPDB check 8.8.8.8 expected 200, got %d", rec.Code)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &abCheck)
	if abCheck.Data.AbuseConfidenceScore != 0 || !abCheck.Data.IsWhitelisted {
		t.Fatalf("expected clean whitelisted 8.8.8.8 on AbuseIPDB, got %+v", abCheck.Data)
	}

	rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/domains/github.simverse", nil, vt)
	if rec.Code != http.StatusOK {
		t.Fatalf("VT GET github.simverse expected 200, got %d", rec.Code)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &vtDom)
	if vtDom.Data.Attributes.LastAnalysisStats.Malicious != 0 || vtDom.Data.Attributes.LastAnalysisStats.Harmless == 0 {
		t.Fatalf("expected clean github.simverse, got %+v", vtDom.Data.Attributes)
	}

	// 6. Unknown / invalid lookups
	rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/ip_addresses/not-an-ip", nil, vt)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid VT IP, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/ip_addresses/1.1.1.1", nil, vt)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid unknown VT IP, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/files/00000000000000000000000000000000", nil, vt)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown file hash, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/domains/unknown.invalid", nil, vt)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown domain, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://abuseipdb.simverse/api/v2/check?ipAddress=not-an-ip", nil, ab)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for invalid AbuseIPDB IP, got %d", rec.Code)
	}
}

func TestVTURLsAnalysesAndComments(t *testing.T) {
	twin, _ := newTestTwin(t)
	bus := core.NewTelemetryBus(100)
	twin.SetTelemetryBus(bus)
	h := twin.Handler()
	vt := vtHeader(DefaultVirusTotalAPIKey)

	// 1. Submit malicious URL via form-urlencoded (exact VT v3 format)
	malURL := "https://c2-beacon.bad.simverse/payload/stage2.bin"
	form := url.Values{"url": {malURL}}.Encode()
	rec := doReq(t, h, http.MethodPost, "https://virustotal.simverse/api/v3/urls", form, map[string]string{
		"x-apikey":     DefaultVirusTotalAPIKey,
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v3/urls expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var submitResp struct {
		Data struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &submitResp); err != nil {
		t.Fatalf("decode submit URL: %v", err)
	}
	if submitResp.Data.Type != "analysis" || !strings.HasPrefix(submitResp.Data.ID, "u-") {
		t.Fatalf("unexpected analysis submission response: %+v", submitResp)
	}

	// 2. Fetch analysis via GET /api/v3/analyses/{id}
	rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/analyses/"+submitResp.Data.ID, nil, vt)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v3/analyses/{id} expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var analysisResp struct {
		Data struct {
			Type       string `json:"type"`
			ID         string `json:"id"`
			Attributes struct {
				Status string        `json:"status"`
				Stats  AnalysisStats `json:"stats"`
			} `json:"attributes"`
		} `json:"data"`
		Meta struct {
			URLInfo struct {
				ID  string `json:"id"`
				URL string `json:"url"`
			} `json:"url_info"`
		} `json:"meta"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &analysisResp)
	if analysisResp.Data.Attributes.Status != "completed" || analysisResp.Data.Attributes.Stats.Malicious < 20 || analysisResp.Meta.URLInfo.URL != malURL {
		t.Fatalf("unexpected analysis response: %+v", analysisResp)
	}

	// 3. Fetch URL report via both base64 URL ID and SHA-256 of URL
	urlID := analysisResp.Meta.URLInfo.ID
	for _, lookupID := range []string{urlID, sha256Hex(malURL)} {
		rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/urls/"+lookupID, nil, vt)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/v3/urls/%s expected 200, got %d: %s", lookupID, rec.Code, rec.Body.String())
		}
		var urlResp struct {
			Data struct {
				Type       string `json:"type"`
				ID         string `json:"id"`
				Attributes struct {
					URL               string        `json:"url"`
					TimesSubmitted    int           `json:"times_submitted"`
					LastAnalysisStats AnalysisStats `json:"last_analysis_stats"`
				} `json:"attributes"`
			} `json:"data"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &urlResp)
		if urlResp.Data.ID != urlID || urlResp.Data.Attributes.URL != malURL || urlResp.Data.Attributes.LastAnalysisStats.Malicious < 20 {
			t.Fatalf("unexpected URL report for %s: %+v", lookupID, urlResp)
		}
	}

	// 4. Submit clean URL via JSON and verify clean verdict
	rec = doReq(t, h, http.MethodPost, "https://virustotal.simverse/api/v3/urls", map[string]any{
		"url": "https://github.simverse/acme/payments-api",
	}, vt)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST clean URL expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &submitResp)
	rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/analyses/"+submitResp.Data.ID, nil, vt)
	_ = json.Unmarshal(rec.Body.Bytes(), &analysisResp)
	if analysisResp.Data.Attributes.Stats.Malicious != 0 {
		t.Fatalf("expected clean URL analysis, got %+v", analysisResp.Data.Attributes.Stats)
	}

	// 5. Comments on ip_addresses, domains, files (via MD5), and urls
	commentTargets := []struct {
		postPath string
		getPath  string
		text     string
		wantTag  string
	}{
		{
			postPath: "/api/v3/ip_addresses/198.51.100.44/comments",
			getPath:  "/api/v3/ip_addresses/198.51.100.44/comments",
			text:     "Observed active C2 callback from runner-04 #c2 #exfiltration",
			wantTag:  "c2",
		},
		{
			postPath: "/api/v3/domains/c2-beacon.bad.simverse/comments",
			getPath:  "/api/v3/domains/c2-beacon.bad.simverse/comments",
			text:     "Sinkholed in corporate DNS #beacon",
			wantTag:  "beacon",
		},
		{
			postPath: "/api/v3/files/" + EICARMD5 + "/comments",
			getPath:  "/api/v3/files/" + EICARSHA256 + "/comments",
			text:     "Standard EICAR verification payload #eicar",
			wantTag:  "eicar",
		},
		{
			postPath: "/api/v3/urls/" + urlID + "/comments",
			getPath:  "/api/v3/urls/" + urlID + "/comments",
			text:     "Blocked on egress proxy #proxy-block",
			wantTag:  "proxy-block",
		},
	}

	for _, ct := range commentTargets {
		rec = doReq(t, h, http.MethodPost, "https://virustotal.simverse"+ct.postPath, map[string]any{
			"data": map[string]any{
				"type": "comment",
				"attributes": map[string]any{
					"text": ct.text,
				},
			},
		}, vt)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST %s expected 200, got %d: %s", ct.postPath, rec.Code, rec.Body.String())
		}

		rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse"+ct.getPath, nil, vt)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d: %s", ct.getPath, rec.Code, rec.Body.String())
		}
		var listResp struct {
			Data []struct {
				Type       string `json:"type"`
				ID         string `json:"id"`
				Attributes struct {
					Text string   `json:"text"`
					Tags []string `json:"tags"`
				} `json:"attributes"`
			} `json:"data"`
			Meta struct {
				Count int `json:"count"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
			t.Fatalf("decode comments list: %v", err)
		}
		if listResp.Meta.Count != 1 || len(listResp.Data) != 1 || listResp.Data[0].Attributes.Text != ct.text {
			t.Fatalf("unexpected comments list for %s: %+v", ct.getPath, listResp)
		}
		foundTag := false
		for _, tag := range listResp.Data[0].Attributes.Tags {
			if tag == ct.wantTag {
				foundTag = true
			}
		}
		if !foundTag {
			t.Fatalf("expected hashtag %q in %v", ct.wantTag, listResp.Data[0].Attributes.Tags)
		}
	}

	// Verify telemetry events were emitted for URL submissions & comments
	events := bus.Query(core.TelemetryFilter{Source: "threatintel", Limit: 50})
	if len(events) < 6 {
		t.Fatalf("expected at least 6 telemetry events from URL submissions & comments, got %d", len(events))
	}
}

func TestAbuseIPDBReportBlacklistAndTelemetry(t *testing.T) {
	twin, _ := newTestTwin(t)
	bus := core.NewTelemetryBus(100)
	twin.SetTelemetryBus(bus)
	h := twin.Handler()
	ab := abuseHeader(DefaultAbuseIPDBAPIKey)

	// 1. Report existing IP 198.51.100.44 via form-urlencoded
	form := url.Values{
		"ip":         {"198.51.100.44"},
		"categories": {"14,15,20"},
		"comment":    {"SOAR automated containment report for C2 egress"},
	}.Encode()
	rec := doReq(t, h, http.MethodPost, "https://abuseipdb.simverse/api/v2/report", form, map[string]string{
		"Key":          DefaultAbuseIPDBAPIKey,
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v2/report expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var reportResp struct {
		Data struct {
			IPAddress            string `json:"ipAddress"`
			AbuseConfidenceScore int    `json:"abuseConfidenceScore"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &reportResp)
	if reportResp.Data.IPAddress != "198.51.100.44" || reportResp.Data.AbuseConfidenceScore <= 96 {
		t.Fatalf("expected abuseConfidenceScore > 96 after report, got %+v", reportResp.Data)
	}

	// Verify check reflects incremented totalReports (149) and new report in verbose output
	rec = doReq(t, h, http.MethodGet, "https://abuseipdb.simverse/api/v2/check?ipAddress=198.51.100.44&verbose", nil, ab)
	var checkResp struct {
		Data struct {
			AbuseConfidenceScore int           `json:"abuseConfidenceScore"`
			TotalReports         int           `json:"totalReports"`
			Reports              []AbuseReport `json:"reports"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &checkResp)
	if checkResp.Data.TotalReports != 149 || checkResp.Data.AbuseConfidenceScore != 100 {
		t.Fatalf("expected totalReports=149 score=100, got %+v", checkResp.Data)
	}
	if len(checkResp.Data.Reports) == 0 || !strings.Contains(checkResp.Data.Reports[0].Comment, "SOAR automated containment") {
		t.Fatalf("expected newest report comment in verbose output, got %+v", checkResp.Data.Reports)
	}

	// Verify TelemetryEvent was emitted!
	events := bus.Query(core.TelemetryFilter{Source: "threatintel", Category: "security", Limit: 10})
	if len(events) != 1 {
		t.Fatalf("expected 1 security telemetry event, got %d", len(events))
	}
	if events[0].Protocol != "abuseipdb" || events[0].Fields["ip"] != "198.51.100.44" || events[0].Fields["total_reports"] != 149 {
		t.Fatalf("unexpected telemetry event: %+v", events[0])
	}

	// 2. Report brand-new IP twice via JSON -> raises score 0 -> 25 -> 35
	for i := 0; i < 2; i++ {
		rec = doReq(t, h, http.MethodPost, "https://abuseipdb.simverse/api/v2/report", map[string]any{
			"ip":         "203.0.113.99",
			"categories": []int{18, 22},
			"comment":    "SSH brute-force attempt",
		}, ab)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/v2/report #%d expected 200, got %d: %s", i+1, rec.Code, rec.Body.String())
		}
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &reportResp)
	if reportResp.Data.AbuseConfidenceScore != 35 {
		t.Fatalf("expected score 35 after two reports on new IP, got %d", reportResp.Data.AbuseConfidenceScore)
	}

	// 3. Blacklist filtering by confidenceMinimum
	rec = doReq(t, h, http.MethodGet, "https://abuseipdb.simverse/api/v2/blacklist?confidenceMinimum=90", nil, ab)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v2/blacklist expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var blResp struct {
		Meta struct {
			GeneratedAt string `json:"generatedAt"`
		} `json:"meta"`
		Data []struct {
			IPAddress            string `json:"ipAddress"`
			AbuseConfidenceScore int    `json:"abuseConfidenceScore"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &blResp)
	if blResp.Meta.GeneratedAt == "" || len(blResp.Data) != 1 || blResp.Data[0].IPAddress != "198.51.100.44" {
		t.Fatalf("expected only 198.51.100.44 at confidenceMinimum=90, got %+v", blResp)
	}

	rec = doReq(t, h, http.MethodGet, "https://abuseipdb.simverse/api/v2/blacklist?confidenceMinimum=30", nil, ab)
	_ = json.Unmarshal(rec.Body.Bytes(), &blResp)
	if len(blResp.Data) != 2 || blResp.Data[0].IPAddress != "198.51.100.44" || blResp.Data[1].IPAddress != "203.0.113.99" {
		t.Fatalf("expected 2 IPs sorted by confidence at confidenceMinimum=30, got %+v", blResp.Data)
	}
}

func TestAdminIndicatorUpsertListAndDelete(t *testing.T) {
	twin, _ := newTestTwin(t)
	bus := core.NewTelemetryBus(100)
	twin.SetTelemetryBus(bus)
	h := twin.Handler()
	vt := vtHeader(DefaultVirusTotalAPIKey)
	ab := abuseHeader(DefaultAbuseIPDBAPIKey)

	// Upsert custom IP via /api/v1/indicators
	rec := doReq(t, h, http.MethodPost, "https://threatintel.simverse/api/v1/indicators", map[string]any{
		"type":                   "ip",
		"value":                  "203.0.113.77",
		"malicious":              29,
		"suspicious":             3,
		"harmless":               40,
		"reputation":             -65,
		"tags":                   []string{"scanner", "bruteforce"},
		"abuse_confidence_score": 91,
		"total_reports":          52,
		"country_code":           "NL",
		"isp":                    "Scanner Cloud BV",
		"asn":                    65077,
		"as_owner":               "Scanner Cloud BV",
	}, vt)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/indicators (ip) expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// Verify visible on both VT v3 and AbuseIPDB v2
	rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/ip_addresses/203.0.113.77", nil, vt)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"malicious":29`) {
		t.Fatalf("expected upserted IP on VT v3, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, http.MethodGet, "https://abuseipdb.simverse/api/v2/check?ipAddress=203.0.113.77", nil, ab)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"abuseConfidenceScore":91`) {
		t.Fatalf("expected upserted IP on AbuseIPDB v2, got %d: %s", rec.Code, rec.Body.String())
	}

	// Upsert custom domain, file, and URL
	rec = doReq(t, h, http.MethodPost, "https://threatintel.simverse/api/v1/indicators", map[string]any{
		"type":    "domain",
		"value":   "phish-login.bad.simverse",
		"verdict": "malicious",
		"tags":    []string{"phishing"},
	}, ab)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/indicators (domain) expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/domains/phish-login.bad.simverse", nil, vt)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"phishing"`) {
		t.Fatalf("expected upserted domain on VT v3, got %d: %s", rec.Code, rec.Body.String())
	}

	customSHA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	rec = doReq(t, h, http.MethodPost, "https://threatintel.simverse/api/v1/indicators", map[string]any{
		"type":            "file",
		"value":           customSHA,
		"md5":             "11111111111111111111111111111111",
		"verdict":         "malicious",
		"meaningful_name": "ransom.exe",
		"threat_label":    "ransomware.locksim/a",
	}, vt)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/indicators (file) expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/files/11111111111111111111111111111111", nil, vt)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ransom.exe") {
		t.Fatalf("expected upserted file via MD5 on VT v3, got %d: %s", rec.Code, rec.Body.String())
	}

	// List indicators and delete custom domain
	rec = doReq(t, h, http.MethodGet, "https://threatintel.simverse/api/v1/indicators?type=domain", nil, vt)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "phish-login.bad.simverse") {
		t.Fatalf("GET /api/v1/indicators?type=domain failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, http.MethodDelete, "https://threatintel.simverse/api/v1/indicators/domain/phish-login.bad.simverse", nil, vt)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE indicator expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/domains/phish-login.bad.simverse", nil, vt)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after deleting domain indicator, got %d", rec.Code)
	}
}

func TestPersistenceAcrossReload(t *testing.T) {
	ctx := context.Background()
	dsn := "sqlite://" + filepath.ToSlash(filepath.Join(t.TempDir(), "threatintel.db"))

	st1, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open sqlite store: %v", err)
	}
	twin1 := New("simverse", st1)

	// Seed a custom credential, upsert an indicator, submit a report, submit a URL, and post a comment
	if err := twin1.Seed(ctx, map[string]any{
		"vt_api_keys":        []string{"persisted-vt-key"},
		"abuseipdb_api_keys": []string{"persisted-ab-key"},
	}); err != nil {
		t.Fatalf("seed twin1: %v", err)
	}
	rec := doReq(t, twin1.Handler(), http.MethodPost, "https://threatintel.simverse/api/v1/indicators", map[string]any{
		"type":                   "ip",
		"value":                  "203.0.113.55",
		"malicious":              18,
		"abuse_confidence_score": 82,
		"tags":                   []string{"botnet"},
	}, vtHeader("persisted-vt-key"))
	if rec.Code != http.StatusOK {
		t.Fatalf("upsert on twin1 failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, twin1.Handler(), http.MethodPost, "https://abuseipdb.simverse/api/v2/report", map[string]any{
		"ip":         "203.0.113.55",
		"categories": []int{15},
		"comment":    "Persisted abuse report",
	}, abuseHeader("persisted-ab-key"))
	if rec.Code != http.StatusOK {
		t.Fatalf("report on twin1 failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, twin1.Handler(), http.MethodPost, "https://virustotal.simverse/api/v3/ip_addresses/203.0.113.55/comments", map[string]any{
		"data": map[string]any{"type": "comment", "attributes": map[string]any{"text": "Persisted analyst note #botnet"}},
	}, vtHeader("persisted-vt-key"))
	if rec.Code != http.StatusOK {
		t.Fatalf("comment on twin1 failed: %d %s", rec.Code, rec.Body.String())
	}
	if err := st1.Close(); err != nil {
		t.Fatalf("close st1: %v", err)
	}

	// Reopen SQLite file and construct a brand-new Twin instance
	st2, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("reopen sqlite store: %v", err)
	}
	defer st2.Close()
	twin2 := New("simverse", st2)

	// Verify seeded credentials survived reload
	rec = doReq(t, twin2.Handler(), http.MethodGet, "https://abuseipdb.simverse/api/v2/check?ipAddress=203.0.113.55&verbose", nil, abuseHeader("persisted-ab-key"))
	if rec.Code != http.StatusOK {
		t.Fatalf("reloaded AbuseIPDB check failed: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"abuseConfidenceScore":92`) || !strings.Contains(rec.Body.String(), "Persisted abuse report") {
		t.Fatalf("expected persisted score 92 and report, got %s", rec.Body.String())
	}

	rec = doReq(t, twin2.Handler(), http.MethodGet, "https://virustotal.simverse/api/v3/ip_addresses/203.0.113.55/comments", nil, vtHeader("persisted-vt-key"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Persisted analyst note #botnet") {
		t.Fatalf("expected persisted comment after reload, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestSeedAndReset(t *testing.T) {
	twin, _ := newTestTwin(t)
	ctx := context.Background()
	h := twin.Handler()

	// Empty Seed succeeds cleanly and keeps pre-seeded defaults
	if err := twin.Seed(ctx, map[string]any{}); err != nil {
		t.Fatalf("empty Seed failed: %v", err)
	}
	rec := doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/ip_addresses/198.51.100.44", nil, vtHeader(DefaultVirusTotalAPIKey))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected pre-seeded IP after empty seed, got %d", rec.Code)
	}

	// Seed custom creds, indicators, and comments
	err := twin.Seed(ctx, map[string]any{
		"vt_api_keys":        []string{"custom-vt-only"},
		"abuseipdb_api_keys": []string{"custom-ab-only"},
		"api_keys":           []string{"custom-shared-key"},
		"ips": []map[string]any{
			{
				"ip":                     "192.0.2.88",
				"verdict":                "malicious",
				"abuse_confidence_score": 94,
				"tags":                   []string{"tor", "scanner"},
			},
		},
		"domains": []map[string]any{
			{
				"domain":  "dropper.evil.simverse",
				"verdict": "malicious",
				"tags":    []string{"dropper"},
			},
		},
		"comments": []map[string]any{
			{
				"collection": "ip_addresses",
				"id":         "192.0.2.88",
				"text":       "Seeded threat intel note #tor",
			},
		},
	})
	if err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	// Provider-specific keys enforced properly
	rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/ip_addresses/192.0.2.88", nil, vtHeader("custom-vt-only"))
	if rec.Code != http.StatusOK {
		t.Fatalf("custom VT key expected 200, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/ip_addresses/192.0.2.88", nil, vtHeader("custom-ab-only"))
	assertVTAuthError(t, rec)
	rec = doReq(t, h, http.MethodGet, "https://abuseipdb.simverse/api/v2/check?ipAddress=192.0.2.88", nil, abuseHeader("custom-ab-only"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"abuseConfidenceScore":94`) {
		t.Fatalf("custom AbuseIPDB key expected 200 with score 94, got %d: %s", rec.Code, rec.Body.String())
	}
	// Shared api_keys accepted on both VT v3 and AbuseIPDB v2
	rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/domains/dropper.evil.simverse", nil, vtHeader("custom-shared-key"))
	if rec.Code != http.StatusOK {
		t.Fatalf("shared key on VT v3 expected 200, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://abuseipdb.simverse/api/v2/check?ipAddress=192.0.2.88", nil, abuseHeader("custom-shared-key"))
	if rec.Code != http.StatusOK {
		t.Fatalf("shared key on AbuseIPDB v2 expected 200, got %d", rec.Code)
	}

	// Mutate pre-seeded IP via report, then Reset
	rec = doReq(t, h, http.MethodPost, "https://abuseipdb.simverse/api/v2/report", map[string]any{
		"ip": "198.51.100.44", "categories": []int{15}, "comment": "Pre-reset report",
	}, abuseHeader(DefaultAbuseIPDBAPIKey))
	if rec.Code != http.StatusOK {
		t.Fatalf("report before reset failed: %d", rec.Code)
	}

	if err := twin.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}

	// Seeded keys are gone after Reset
	rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/ip_addresses/198.51.100.44", nil, vtHeader("custom-vt-only"))
	assertVTAuthError(t, rec)

	// Seeded domain is gone after Reset
	rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/domains/dropper.evil.simverse", nil, vtHeader(DefaultVirusTotalAPIKey))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for seeded domain after Reset, got %d", rec.Code)
	}

	// Pre-seeded 198.51.100.44 is restored to score 96 and 148 reports
	rec = doReq(t, h, http.MethodGet, "https://abuseipdb.simverse/api/v2/check?ipAddress=198.51.100.44", nil, abuseHeader(DefaultAbuseIPDBAPIKey))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"abuseConfidenceScore":96`) || !strings.Contains(rec.Body.String(), `"totalReports":148`) {
		t.Fatalf("expected baseline 198.51.100.44 restored after Reset, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestNilStoreMode(t *testing.T) {
	ctx := context.Background()
	twin := New("simverse", nil)
	bus := core.NewTelemetryBus(20)
	twin.SetTelemetryBus(bus)
	h := twin.Handler()

	// Pre-seeded query works with nil store
	rec := doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/ip_addresses/198.51.100.44", nil, vtHeader(DefaultVirusTotalAPIKey))
	if rec.Code != http.StatusOK {
		t.Fatalf("nil-store VT GET expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// Seed custom key + report + upsert + reset all work cleanly with nil store
	if err := twin.Seed(ctx, map[string]any{"vt_api_keys": []string{"nil-store-vt-key"}}); err != nil {
		t.Fatalf("nil-store Seed failed: %v", err)
	}
	rec = doReq(t, h, http.MethodPost, "https://abuseipdb.simverse/api/v2/report", map[string]any{
		"ip": "203.0.113.12", "categories": []int{14}, "comment": "Port scan",
	}, abuseHeader(DefaultAbuseIPDBAPIKey))
	if rec.Code != http.StatusOK {
		t.Fatalf("nil-store AbuseIPDB report expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/ip_addresses/203.0.113.12", nil, vtHeader("nil-store-vt-key"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"malicious":1`) {
		t.Fatalf("nil-store VT GET reported IP failed: %d %s", rec.Code, rec.Body.String())
	}

	if err := twin.Reset(ctx); err != nil {
		t.Fatalf("nil-store Reset failed: %v", err)
	}
	rec = doReq(t, h, http.MethodGet, "https://virustotal.simverse/api/v3/ip_addresses/198.51.100.44", nil, vtHeader("nil-store-vt-key"))
	assertVTAuthError(t, rec)
}

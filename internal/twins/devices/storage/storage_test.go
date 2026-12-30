package storage

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/sshserver"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/gosnmp/gosnmp"
	"golang.org/x/crypto/ssh"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	dsn := "sqlite://" + t.TempDir() + "/storage_test.db"
	st, err := store.Open(context.Background(), dsn)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestProfilesAndPorts(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("san01", netip.MustParseAddr("10.10.4.10"), "san01.net.simverse", st)

	if tw.Vendor() != "storage" {
		t.Fatalf("expected vendor storage, got %q", tw.Vendor())
	}
	if tw.ID() != "san01" || tw.IP().String() != "10.10.4.10" || tw.Hostname() != "san01.net.simverse" {
		t.Fatalf("unexpected identity: %s %s %s", tw.ID(), tw.IP(), tw.Hostname())
	}

	hookCalls := 0
	tw.SetServiceChangeHook(func() { hookCalls++ })

	cases := []struct {
		profile      string
		wantHTTPS    bool
		wantSSH      bool
		wantSNMP     bool
		wantCustom   map[uint16]string
		forbidCustom []uint16
	}{
		{
			profile:      "netapp_ontap",
			wantHTTPS:    true,
			wantSSH:      true,
			wantSNMP:     true,
			wantCustom:   map[uint16]string{},
			forbidCustom: []uint16{PortFTP, PortDSMHTTP, PortDSMHTTPS, PortS3HTTP, PortVeeamAPI},
		},
		{
			profile:      "synology_nas",
			wantHTTPS:    true,
			wantSSH:      true,
			wantSNMP:     true,
			wantCustom:   map[uint16]string{PortFTP: "ftp", PortDSMHTTP: "dsm_http", PortDSMHTTPS: "dsm_https"},
			forbidCustom: []uint16{PortS3HTTP, PortVeeamAPI},
		},
		{
			profile:      "minio_s3",
			wantHTTPS:    true,
			wantSSH:      false,
			wantSNMP:     false,
			wantCustom:   map[uint16]string{PortS3HTTP: "s3_http"},
			forbidCustom: []uint16{PortFTP, PortDSMHTTP, PortDSMHTTPS, PortVeeamAPI},
		},
		{
			profile:      "veeam_backup",
			wantHTTPS:    true,
			wantSSH:      false,
			wantSNMP:     false,
			wantCustom:   map[uint16]string{PortVeeamAPI: "veeam_api"},
			forbidCustom: []uint16{PortFTP, PortDSMHTTP, PortDSMHTTPS, PortS3HTTP},
		},
	}

	for _, tc := range cases {
		if err := tw.Seed(ctx, map[string]any{"profile": tc.profile}); err != nil {
			t.Fatalf("seed profile %s: %v", tc.profile, err)
		}
		if tw.ServiceEnabled("https") != tc.wantHTTPS ||
			tw.ServiceEnabled("ssh") != tc.wantSSH ||
			tw.ServiceEnabled("snmp") != tc.wantSNMP {
			t.Fatalf("profile %s: unexpected standard services https=%v ssh=%v snmp=%v",
				tc.profile, tw.ServiceEnabled("https"), tw.ServiceEnabled("ssh"), tw.ServiceEnabled("snmp"))
		}
		got := make(map[uint16]string)
		for _, cp := range tw.CustomPorts() {
			got[cp.Port] = cp.Name
		}
		for port, name := range tc.wantCustom {
			if got[port] != name {
				t.Fatalf("profile %s: expected custom port %d (%s), got %+v", tc.profile, port, name, got)
			}
		}
		for _, forbid := range tc.forbidCustom {
			if _, ok := got[forbid]; ok {
				t.Fatalf("profile %s: unexpected custom port %d in %+v", tc.profile, forbid, got)
			}
		}
	}

	if hookCalls != len(cases) {
		t.Fatalf("expected %d service change hook calls, got %d", len(cases), hookCalls)
	}
}

func signSigV4(req *http.Request, body []byte, accessKey, secretKey, region, service, amzDate string) {
	dateStamp := amzDate[:8]
	payloadSum := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(payloadSum[:])
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n",
		req.Host, payloadHash, amzDate)
	canonicalRequest := strings.Join([]string{
		req.Method,
		awsCanonicalURI(req.URL.Path),
		awsCanonicalQuery(req.URL.Query()),
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")
	crSum := sha256.Sum256([]byte(canonicalRequest))
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(crSum[:]),
	}, "\n")
	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))
	req.Header.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, scope, signedHeaders, sig,
	))
}

func TestS3ObjectStorageAPI(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("s3-01", netip.MustParseAddr("10.10.4.30"), "s3-01.net.simverse", st)
	bus := core.NewTelemetryBus(128)
	tw.SetTelemetryBus(bus)

	if err := tw.Seed(ctx, map[string]any{
		"profile":      "minio_s3",
		"require_auth": false,
	}); err != nil {
		t.Fatalf("seed minio_s3: %v", err)
	}

	// 1. GET / -> ListAllMyBucketsResult XML
	rec := httptest.NewRecorder()
	tw.HandleCustomHTTP(PortS3HTTP, rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status=%d body=%s", rec.Code, rec.Body.String())
	}
	var bucketsResp s3ListAllMyBucketsResult
	if err := xml.Unmarshal(rec.Body.Bytes(), &bucketsResp); err != nil {
		t.Fatalf("unmarshal buckets xml: %v", err)
	}
	if len(bucketsResp.Buckets) < 2 {
		t.Fatalf("expected seeded buckets, got %+v", bucketsResp.Buckets)
	}

	// 2. PUT /{bucket} -> create bucket
	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortS3HTTP, rec, httptest.NewRequest(http.MethodPut, "/archive", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /archive status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 3. PUT /{bucket}/{key} -> upload bytes + verify ETag MD5
	payload := []byte("sensitive financial export 2025-Q1")
	putReq := httptest.NewRequest(http.MethodPut, "/archive/reports/q1.txt", bytes.NewReader(payload))
	putReq.Header.Set("Content-Type", "text/plain")
	putReq.Header.Set("X-Amz-Meta-Author", "alice")
	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortS3HTTP, rec, putReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT object status=%d body=%s", rec.Code, rec.Body.String())
	}
	wantETag := `"` + md5Hex(payload) + `"`
	if got := rec.Header().Get("ETag"); got != wantETag {
		t.Fatalf("ETag mismatch: got %q want %q", got, wantETag)
	}

	// Upload a second key under a different prefix to test prefix filtering.
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodPut, "/archive/logs/app.log", strings.NewReader("ok")))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT second object status=%d", rec.Code)
	}

	// 4. GET /{bucket}?list-type=2&prefix=reports/ -> ListBucketResult v2 XML
	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortS3HTTP, rec, httptest.NewRequest(http.MethodGet, "/archive?list-type=2&prefix=reports/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /archive list status=%d body=%s", rec.Code, rec.Body.String())
	}
	var listResp s3ListBucketResult
	if err := xml.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal list xml: %v", err)
	}
	if listResp.KeyCount != 1 || len(listResp.Contents) != 1 || listResp.Contents[0].Key != "reports/q1.txt" {
		t.Fatalf("unexpected filtered list result: %+v", listResp)
	}

	// 5. HEAD /{bucket}/{key} and GET /{bucket}/{key}
	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortS3HTTP, rec, httptest.NewRequest(http.MethodHead, "/archive/reports/q1.txt", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") != wantETag || rec.Body.Len() != 0 {
		t.Fatalf("HEAD object failed: code=%d etag=%q bodyLen=%d", rec.Code, rec.Header().Get("ETag"), rec.Body.Len())
	}
	if rec.Header().Get("X-Amz-Meta-Author") != "alice" {
		t.Fatalf("expected X-Amz-Meta-Author=alice, got %q", rec.Header().Get("X-Amz-Meta-Author"))
	}

	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/archive/reports/q1.txt", nil))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), payload) {
		t.Fatalf("GET object mismatch: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// 6. DELETE /{bucket} while non-empty -> 409 BucketNotEmpty
	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortS3HTTP, rec, httptest.NewRequest(http.MethodDelete, "/archive", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on non-empty bucket delete, got %d", rec.Code)
	}

	// 7. DELETE /{bucket}/{key} -> 204 + telemetry event emitted
	bus.Clear()
	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortS3HTTP, rec, httptest.NewRequest(http.MethodDelete, "/archive/reports/q1.txt", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE object status=%d", rec.Code)
	}
	evts := bus.Query(core.TelemetryFilter{Source: "s3-01", Category: "audit", Severity: "warn"})
	if len(evts) == 0 || !strings.Contains(evts[0].Message, "archive/reports/q1.txt") {
		t.Fatalf("expected S3 delete telemetry event, got %+v", evts)
	}

	// Delete remaining object and then empty bucket.
	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortS3HTTP, rec, httptest.NewRequest(http.MethodDelete, "/archive/logs/app.log", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE second object status=%d", rec.Code)
	}
	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortS3HTTP, rec, httptest.NewRequest(http.MethodDelete, "/archive", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE empty bucket status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 8. Auth enforcement: require_auth=true with Bearer and AWS SigV4.
	if err := tw.Seed(ctx, map[string]any{
		"profile":      "minio_s3",
		"require_auth": true,
		"access_key":   "AKIASIMVERSE",
		"secret_key":   "supersecretkey123",
		"bearer_token": "tok-s3-xyz",
	}); err != nil {
		t.Fatalf("seed auth s3: %v", err)
	}
	bus.Clear()

	// Unauthenticated -> 403
	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortS3HTTP, rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 unauthenticated S3, got %d", rec.Code)
	}
	if len(bus.Query(core.TelemetryFilter{Source: "s3-01", Category: "auth"})) == 0 {
		t.Fatalf("expected auth failure telemetry event")
	}

	// Bearer token -> 200
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer tok-s3-xyz")
	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortS3HTTP, rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with bearer token, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Valid AWS SigV4 -> 200
	req = httptest.NewRequest(http.MethodGet, "/backups?list-type=2", nil)
	req.Host = "10.10.4.30:9000"
	signSigV4(req, nil, "AKIASIMVERSE", "supersecretkey123", "us-east-1", "s3", "20250115T080000Z")
	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortS3HTTP, rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid SigV4, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Bad SigV4 secret -> 403 SignatureDoesNotMatch
	req = httptest.NewRequest(http.MethodGet, "/backups?list-type=2", nil)
	req.Host = "10.10.4.30:9000"
	signSigV4(req, nil, "AKIASIMVERSE", "wrongsecret", "us-east-1", "s3", "20250115T080000Z")
	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortS3HTTP, rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "SignatureDoesNotMatch") {
		t.Fatalf("expected 403 SignatureDoesNotMatch, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestNetAppONTAPRESTAPI(t *testing.T) {
	st := openTestStore(t)
	tw := New("ontap01", netip.MustParseAddr("10.10.4.11"), "ontap01.net.simverse", st)
	bus := core.NewTelemetryBus(128)
	tw.SetTelemetryBus(bus)

	// Unauthenticated -> 401
	rec := httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/cluster", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	if len(bus.Query(core.TelemetryFilter{Source: "ontap01", Category: "auth"})) == 0 {
		t.Fatalf("expected ONTAP auth telemetry")
	}

	doReq := func(method, target, body string) *httptest.ResponseRecorder {
		var rdr *strings.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		} else {
			rdr = strings.NewReader("")
		}
		req := httptest.NewRequest(method, target, rdr)
		req.SetBasicAuth("admin", "simverse")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		tw.HandleHTTP(rr, req)
		return rr
	}

	// GET /api/cluster
	rec = doReq(http.MethodGet, "/api/cluster", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ontap01-cluster") {
		t.Fatalf("GET /api/cluster failed: %d %s", rec.Code, rec.Body.String())
	}

	// GET /api/svm/svms, /api/protocols/cifs/shares, /api/protocols/nfs/export-policies
	for _, ep := range []string{"/api/svm/svms", "/api/protocols/cifs/shares", "/api/protocols/nfs/export-policies"} {
		rec = doReq(http.MethodGet, ep, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s failed: %d %s", ep, rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode %s: %v", ep, err)
		}
		if out["num_records"].(float64) < 1 {
			t.Fatalf("expected >=1 records for %s, got %+v", ep, out)
		}
	}

	// POST /api/storage/volumes
	rec = doReq(http.MethodPost, "/api/storage/volumes", `{"name":"vol_hr","svm":{"name":"svm-corp"},"size":536870912000}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST volume failed: %d %s", rec.Code, rec.Body.String())
	}
	var createdVol map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &createdVol)
	volUUID := createdVol["uuid"].(string)
	if volUUID == "" {
		t.Fatalf("expected volume uuid")
	}

	// GET /api/storage/volumes/{uuid}
	rec = doReq(http.MethodGet, "/api/storage/volumes/"+volUUID, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "vol_hr") {
		t.Fatalf("GET volume by uuid failed: %d %s", rec.Code, rec.Body.String())
	}

	// POST /api/storage/volumes/{uuid}/snapshots
	rec = doReq(http.MethodPost, "/api/storage/volumes/"+volUUID+"/snapshots", `{"name":"pre_upgrade","comment":"manual test"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST snapshot failed: %d %s", rec.Code, rec.Body.String())
	}
	var createdSnap map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &createdSnap)
	snapUUID := createdSnap["uuid"].(string)

	// GET /api/storage/volumes/{uuid}/snapshots
	rec = doReq(http.MethodGet, "/api/storage/volumes/"+volUUID+"/snapshots", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "pre_upgrade") {
		t.Fatalf("GET snapshots failed: %d %s", rec.Code, rec.Body.String())
	}

	// DELETE /api/storage/volumes/{uuid}/snapshots/{snapUUID}
	rec = doReq(http.MethodDelete, "/api/storage/volumes/"+volUUID+"/snapshots/"+snapUUID, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE snapshot failed: %d %s", rec.Code, rec.Body.String())
	}

	// DELETE /api/storage/volumes/{uuid}
	rec = doReq(http.MethodDelete, "/api/storage/volumes/"+volUUID, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE volume failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(http.MethodGet, "/api/storage/volumes/"+volUUID, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after volume delete, got %d", rec.Code)
	}

	// Verify immutable SnapLock snapshot on vol_backups rejects deletion with 403 + critical telemetry.
	bus.Clear()
	rec = doReq(http.MethodDelete, "/api/storage/volumes/vol_backups/snapshots/weekly.2025-01-12_0015", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 deleting immutable ONTAP snapshot, got %d %s", rec.Code, rec.Body.String())
	}
	if len(bus.Query(core.TelemetryFilter{Source: "ontap01", Category: "security", Severity: "critical"})) == 0 {
		t.Fatalf("expected critical security telemetry for immutable ONTAP snapshot delete")
	}
}

func TestSynologyDSMWebAPI(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("nas01", netip.MustParseAddr("10.10.4.20"), "nas01.net.simverse", st)
	bus := core.NewTelemetryBus(64)
	tw.SetTelemetryBus(bus)

	if err := tw.Seed(ctx, map[string]any{"profile": "synology_nas"}); err != nil {
		t.Fatalf("seed synology: %v", err)
	}

	// 1. query.cgi SYNO.API.Info
	rec := httptest.NewRecorder()
	tw.HandleCustomHTTP(PortDSMHTTP, rec, httptest.NewRequest(http.MethodGet, "/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=all", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "SYNO.FileStation.List") {
		t.Fatalf("query.cgi failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. auth.cgi bad password -> error code 400
	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortDSMHTTPS, rec, httptest.NewRequest(http.MethodGet, "/webapi/auth.cgi?api=SYNO.API.Auth&version=3&method=login&account=admin&passwd=bad", nil))
	if !strings.Contains(rec.Body.String(), `"code":400`) {
		t.Fatalf("expected DSM error 400, got %s", rec.Body.String())
	}

	// 3. entry.cgi without sid -> error code 119
	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortDSMHTTP, rec, httptest.NewRequest(http.MethodGet, "/webapi/entry.cgi?api=SYNO.DSM.Info&version=2&method=getinfo", nil))
	if !strings.Contains(rec.Body.String(), `"code":119`) {
		t.Fatalf("expected DSM error 119, got %s", rec.Body.String())
	}

	// 4. auth.cgi valid login -> sid
	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortDSMHTTPS, rec, httptest.NewRequest(http.MethodGet, "/webapi/auth.cgi?api=SYNO.API.Auth&version=3&method=login&account=admin&passwd=simverse", nil))
	var loginResp struct {
		Success bool `json:"success"`
		Data    struct {
			SID string `json:"sid"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &loginResp); err != nil || !loginResp.Success || loginResp.Data.SID == "" {
		t.Fatalf("DSM login failed: %s", rec.Body.String())
	}
	sid := loginResp.Data.SID

	// 5. entry.cgi SYNO.DSM.Info, SYNO.Core.System, SYNO.FileStation.List
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/webapi/entry.cgi?api=SYNO.DSM.Info&version=2&method=getinfo&_sid="+sid, nil))
	if !strings.Contains(rec.Body.String(), "DS1821+") {
		t.Fatalf("SYNO.DSM.Info failed: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortDSMHTTP, rec, httptest.NewRequest(http.MethodGet, "/webapi/entry.cgi?api=SYNO.Core.System&version=3&method=info&_sid="+sid, nil))
	if !strings.Contains(rec.Body.String(), "AMD Ryzen V1500B") {
		t.Fatalf("SYNO.Core.System failed: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortDSMHTTP, rec, httptest.NewRequest(http.MethodGet, "/webapi/entry.cgi?api=SYNO.FileStation.List&version=2&method=list_share&_sid="+sid, nil))
	if !strings.Contains(rec.Body.String(), `"finance"`) {
		t.Fatalf("SYNO.FileStation.List list_share failed: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortDSMHTTP, rec, httptest.NewRequest(http.MethodGet, "/webapi/entry.cgi?api=SYNO.FileStation.List&version=2&method=list&folder_path=/finance&_sid="+sid, nil))
	if !strings.Contains(rec.Body.String(), "Q4-ledger.xlsx") {
		t.Fatalf("SYNO.FileStation.List list failed: %s", rec.Body.String())
	}

	// 6. Logout invalidates sid
	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortDSMHTTPS, rec, httptest.NewRequest(http.MethodGet, "/webapi/auth.cgi?api=SYNO.API.Auth&version=3&method=logout&_sid="+sid, nil))
	if !strings.Contains(rec.Body.String(), `"success":true`) {
		t.Fatalf("logout failed: %s", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortDSMHTTP, rec, httptest.NewRequest(http.MethodGet, "/webapi/entry.cgi?api=SYNO.DSM.Info&version=2&method=getinfo&_sid="+sid, nil))
	if !strings.Contains(rec.Body.String(), `"code":119`) {
		t.Fatalf("expected invalidated sid error 119 after logout, got %s", rec.Body.String())
	}
}

func TestVeeamBackupRESTAPI(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("vbr01", netip.MustParseAddr("10.10.4.40"), "vbr01.net.simverse", st)
	bus := core.NewTelemetryBus(128)
	tw.SetTelemetryBus(bus)

	if err := tw.Seed(ctx, map[string]any{"profile": "veeam_backup"}); err != nil {
		t.Fatalf("seed veeam: %v", err)
	}

	// 1. OAuth2 bad password -> 401
	form := url.Values{"grant_type": {"password"}, "username": {"admin"}, "password": {"wrong"}}
	req := httptest.NewRequest(http.MethodPost, "/api/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	tw.HandleCustomHTTP(PortVeeamAPI, rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad OAuth2 creds, got %d", rec.Code)
	}

	// 2. OAuth2 valid password -> Bearer token
	form.Set("password", "simverse")
	req = httptest.NewRequest(http.MethodPost, "/api/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	tw.HandleCustomHTTP(PortVeeamAPI, rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("OAuth2 token failed: %d %s", rec.Code, rec.Body.String())
	}
	var tokResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tokResp); err != nil || tokResp.AccessToken == "" || tokResp.TokenType != "bearer" {
		t.Fatalf("invalid token response: %s", rec.Body.String())
	}

	// Unauthenticated /api/v1/serverInfo -> 401
	rec = httptest.NewRecorder()
	tw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/serverInfo", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", rec.Code)
	}

	doAuth := func(method, target string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, nil)
		r.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
		rr := httptest.NewRecorder()
		tw.HandleCustomHTTP(PortVeeamAPI, rr, r)
		return rr
	}

	// 3. GET serverInfo, jobs, backups, restorePoints
	rec = doAuth(http.MethodGet, "/api/v1/serverInfo")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "12.2.0.334") {
		t.Fatalf("serverInfo failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doAuth(http.MethodGet, "/api/v1/jobs")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "job-dc-prod") {
		t.Fatalf("jobs failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Job start, stop, disable
	rec = doAuth(http.MethodPost, "/api/v1/jobs/job-dc-prod/start")
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"Working"`) {
		t.Fatalf("job start failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doAuth(http.MethodPost, "/api/v1/jobs/job-dc-prod/stop")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"Stopped"`) {
		t.Fatalf("job stop failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doAuth(http.MethodPost, "/api/v1/jobs/job-dc-prod/disable")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"isDisabled":true`) {
		t.Fatalf("job disable failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doAuth(http.MethodGet, "/api/v1/backups")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "bkp-dc-prod") {
		t.Fatalf("backups failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doAuth(http.MethodGet, "/api/v1/restorePoints")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "rp-dc-full-01") {
		t.Fatalf("restorePoints failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. DELETE immutable restore point -> HTTP 403 + CRITICAL security TelemetryEvent!
	bus.Clear()
	rec = doAuth(http.MethodDelete, "/api/v1/restorePoints/rp-dc-full-01")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on immutable restore point delete, got %d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "ImmutableRestorePoint") {
		t.Fatalf("expected ImmutableRestorePoint error, got %s", rec.Body.String())
	}
	critEvts := bus.Query(core.TelemetryFilter{Source: "vbr01", Category: "security", Severity: "critical"})
	if len(critEvts) == 0 || !strings.Contains(critEvts[0].Message, "rp-dc-full-01") {
		t.Fatalf("expected critical security telemetry event on immutable delete attempt, got %+v", critEvts)
	}
	// Verify immutable restore point was NOT deleted.
	rec = doAuth(http.MethodGet, "/api/v1/restorePoints/rp-dc-full-01")
	if rec.Code != http.StatusOK {
		t.Fatalf("immutable restore point should still exist, got %d", rec.Code)
	}

	// 6. DELETE mutable restore point -> HTTP 200 and removed
	rec = doAuth(http.MethodDelete, "/api/v1/restorePoints/rp-sql-inc-02")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 deleting mutable restore point, got %d body=%s", rec.Code, rec.Body.String())
	}
	rec = doAuth(http.MethodGet, "/api/v1/restorePoints/rp-sql-inc-02")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after mutable restore point deletion, got %d", rec.Code)
	}
}

func TestFTPWireProtocol(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := openTestStore(t)
	tw := New("nas02", netip.MustParseAddr("10.10.4.21"), "nas02.net.simverse", st)
	bus := core.NewTelemetryBus(64)
	tw.SetTelemetryBus(bus)
	if err := tw.Seed(ctx, map[string]any{"profile": "synology_nas"}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	c, s := net.Pipe()
	errCh := make(chan error, 1)
	go func() {
		errCh <- tw.HandleCustomTCP(ctx, PortFTP, s)
	}()
	defer c.Close()

	r := bufio.NewReader(c)
	readResp := func() string {
		t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("read ftp line: %v", err)
		}
		return line
	}
	sendCmd := func(cmd string) {
		t.Helper()
		if _, err := c.Write([]byte(cmd + "\r\n")); err != nil {
			t.Fatalf("write ftp cmd %q: %v", cmd, err)
		}
	}

	// Greeting 220
	if g := readResp(); !strings.HasPrefix(g, "220 ") || !strings.Contains(g, "Synology DiskStation") {
		t.Fatalf("unexpected greeting: %q", g)
	}

	// SYST
	sendCmd("SYST")
	if resp := readResp(); !strings.HasPrefix(resp, "215 ") {
		t.Fatalf("unexpected SYST: %q", resp)
	}

	// FEAT (multiline 211-... 211 End)
	sendCmd("FEAT")
	var featLines []string
	for {
		l := readResp()
		featLines = append(featLines, l)
		if strings.HasPrefix(l, "211 ") {
			break
		}
	}
	if !strings.Contains(strings.Join(featLines, ""), "UTF8") {
		t.Fatalf("unexpected FEAT: %v", featLines)
	}

	// NOOP
	sendCmd("NOOP")
	if resp := readResp(); !strings.HasPrefix(resp, "200 ") {
		t.Fatalf("unexpected NOOP: %q", resp)
	}

	// PWD before login -> 530
	sendCmd("PWD")
	if resp := readResp(); !strings.HasPrefix(resp, "530 ") {
		t.Fatalf("expected 530 before login, got %q", resp)
	}

	// Bad login -> 530 + auth telemetry
	sendCmd("USER admin")
	if resp := readResp(); !strings.HasPrefix(resp, "331 ") {
		t.Fatalf("expected 331, got %q", resp)
	}
	sendCmd("PASS wrong")
	if resp := readResp(); !strings.HasPrefix(resp, "530 ") {
		t.Fatalf("expected 530 on bad pass, got %q", resp)
	}

	// Good login -> 230
	sendCmd("USER admin")
	_ = readResp()
	sendCmd("PASS simverse")
	if resp := readResp(); !strings.HasPrefix(resp, "230 ") {
		t.Fatalf("expected 230 login, got %q", resp)
	}

	// PWD -> "/"
	sendCmd("PWD")
	if resp := readResp(); !strings.HasPrefix(resp, `257 "/"`) {
		t.Fatalf("expected 257 /, got %q", resp)
	}

	// CWD /finance -> 250, PWD -> "/finance"
	sendCmd("CWD /finance")
	if resp := readResp(); !strings.HasPrefix(resp, "250 ") {
		t.Fatalf("expected 250 CWD, got %q", resp)
	}
	sendCmd("PWD")
	if resp := readResp(); !strings.HasPrefix(resp, `257 "/finance"`) {
		t.Fatalf("expected 257 /finance, got %q", resp)
	}

	// CWD /missing -> 550
	sendCmd("CWD /missing")
	if resp := readResp(); !strings.HasPrefix(resp, "550 ") {
		t.Fatalf("expected 550 missing dir, got %q", resp)
	}

	// TYPE I -> 200
	sendCmd("TYPE I")
	if resp := readResp(); !strings.HasPrefix(resp, "200 ") {
		t.Fatalf("expected 200 TYPE I, got %q", resp)
	}

	// QUIT -> 221
	sendCmd("QUIT")
	if resp := readResp(); !strings.HasPrefix(resp, "221 ") {
		t.Fatalf("expected 221 QUIT, got %q", resp)
	}

	if err := <-errCh; err != nil {
		t.Fatalf("HandleCustomTCP returned error: %v", err)
	}
	if len(bus.Query(core.TelemetryFilter{Source: "nas02", Category: "auth"})) < 2 {
		t.Fatalf("expected FTP auth telemetry events")
	}
}

func runSSHExec(t *testing.T, tw *Twin, user, pass, cmd string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(pass)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}
	client, err := sshserver.DialPipe(ctx, tw.HandleSSH, cfg)
	if err != nil {
		return "", err
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	out, err := sess.CombinedOutput(cmd)
	return string(out), err
}

func TestSSHWireProtocol(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("ontap-ssh", netip.MustParseAddr("10.10.4.12"), "ontap-ssh.net.simverse", st)
	bus := core.NewTelemetryBus(64)
	tw.SetTelemetryBus(bus)

	// Invalid SSH password fails & emits auth telemetry.
	if _, err := runSSHExec(t, tw, "admin", "wrongpass", "cluster show"); err == nil {
		t.Fatalf("expected SSH auth failure with bad password")
	}
	if len(bus.Query(core.TelemetryFilter{Source: "ontap-ssh", Category: "auth", Severity: "warn"})) == 0 {
		t.Fatalf("expected SSH auth failure telemetry")
	}

	// ONTAP CLI commands over real SSH exec.
	for _, tc := range []struct {
		cmd  string
		want string
	}{
		{"cluster show", "ontap-ssh-01"},
		{"vserver show", "svm-corp"},
		{"volume show", "vol_finance"},
		{"snapshot show", "daily.2025-01-14_0010"},
	} {
		out, err := runSSHExec(t, tw, "admin", "simverse", tc.cmd)
		if err != nil {
			t.Fatalf("ONTAP ssh exec %q failed: %v", tc.cmd, err)
		}
		if !strings.Contains(out, tc.want) {
			t.Fatalf("ONTAP ssh exec %q: expected %q in output:\n%s", tc.cmd, tc.want, out)
		}
	}

	// Synology SSH profile.
	if err := tw.Seed(ctx, map[string]any{"profile": "synology_nas"}); err != nil {
		t.Fatalf("seed synology: %v", err)
	}
	out, err := runSSHExec(t, tw, "admin", "simverse", "cat /etc.defaults/VERSION")
	if err != nil || !strings.Contains(out, `model="DS1821+"`) {
		t.Fatalf("Synology ssh VERSION failed: err=%v out=%q", err, out)
	}
	out, err = runSSHExec(t, tw, "admin", "simverse", "synoshare --enum all")
	if err != nil || !strings.Contains(out, "finance") {
		t.Fatalf("Synology ssh synoshare failed: err=%v out=%q", err, out)
	}

	// MinIO profile has SSH disabled by default.
	if err := tw.Seed(ctx, map[string]any{"profile": "minio_s3"}); err != nil {
		t.Fatalf("seed minio: %v", err)
	}
	c, s := net.Pipe()
	_ = c.Close()
	if err := tw.HandleSSH(ctx, s); err == nil {
		t.Fatalf("expected error calling HandleSSH on minio_s3 with SSH disabled")
	}
}

func buildSNMPGetPDU(t *testing.T, community string, oid string) []byte {
	t.Helper()
	pkt := &gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: community,
		PDUType:   gosnmp.GetRequest,
		RequestID: 42,
		Variables: []gosnmp.SnmpPDU{
			{Name: oid, Type: gosnmp.Null},
		},
	}
	raw, err := pkt.MarshalMsg()
	if err != nil {
		t.Fatalf("marshal snmp pdu: %v", err)
	}
	return raw
}

func decodeSNMPResp(t *testing.T, raw []byte) *gosnmp.SnmpPacket {
	t.Helper()
	helper := &gosnmp.GoSNMP{Version: gosnmp.Version2c}
	pkt, err := helper.SnmpDecodePacket(raw)
	if err != nil {
		t.Fatalf("decode snmp resp: %v", err)
	}
	return pkt
}

func TestSNMPWireProtocol(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	tw := New("san-snmp", netip.MustParseAddr("10.10.4.13"), "san-snmp.net.simverse", st)

	// Wrong community silently dropped.
	resp, err := tw.HandleSNMP(ctx, buildSNMPGetPDU(t, "wrongcomm", ".1.3.6.1.2.1.1.1.0"))
	if err != nil || resp != nil {
		t.Fatalf("expected silent drop for wrong community, got resp=%v err=%v", resp, err)
	}

	// NetApp sysDescr and enterprise model OID.
	resp, err = tw.HandleSNMP(ctx, buildSNMPGetPDU(t, "public", ".1.3.6.1.2.1.1.1.0"))
	if err != nil || len(resp) == 0 {
		t.Fatalf("SNMP Get sysDescr failed: err=%v", err)
	}
	pkt := decodeSNMPResp(t, resp)
	if len(pkt.Variables) != 1 || !strings.Contains(string(pkt.Variables[0].Value.([]byte)), "NetApp") {
		t.Fatalf("unexpected NetApp sysDescr: %+v", pkt.Variables)
	}

	resp, err = tw.HandleSNMP(ctx, buildSNMPGetPDU(t, "public", ".1.3.6.1.4.1.789.1.1.5.0"))
	if err != nil || len(resp) == 0 {
		t.Fatalf("SNMP Get NetApp model failed: err=%v", err)
	}
	pkt = decodeSNMPResp(t, resp)
	if string(pkt.Variables[0].Value.([]byte)) != "AFF-A400" {
		t.Fatalf("expected AFF-A400, got %+v", pkt.Variables[0].Value)
	}

	// Synology SNMP enterprise OID.
	if err := tw.Seed(ctx, map[string]any{"profile": "synology_nas", "community": "nas-ro"}); err != nil {
		t.Fatalf("seed synology: %v", err)
	}
	resp, err = tw.HandleSNMP(ctx, buildSNMPGetPDU(t, "nas-ro", ".1.3.6.1.4.1.6574.1.5.1.0"))
	if err != nil || len(resp) == 0 {
		t.Fatalf("SNMP Get Synology model failed: err=%v", err)
	}
	pkt = decodeSNMPResp(t, resp)
	if string(pkt.Variables[0].Value.([]byte)) != "DS1821+" {
		t.Fatalf("expected DS1821+, got %+v", pkt.Variables[0].Value)
	}
}

func TestPersistenceResetNilStoreAndTLS(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	// 1. Persisted mutation survives reload into a fresh Twin instance.
	tw1 := New("persist01", netip.MustParseAddr("10.10.4.50"), "persist01.net.simverse", st)
	if err := tw1.Seed(ctx, map[string]any{
		"profile": "minio_s3",
		"tls":     map[string]any{"appliance_cert": true},
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	rec := httptest.NewRecorder()
	tw1.HandleHTTP(rec, httptest.NewRequest(http.MethodPut, "/persisted-bucket", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("create bucket failed: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	tw1.HandleHTTP(rec, httptest.NewRequest(http.MethodPut, "/persisted-bucket/hello.txt", strings.NewReader("world")))
	if rec.Code != http.StatusOK {
		t.Fatalf("put object failed: %d", rec.Code)
	}

	// Verify appliance TLS cert generation.
	tlsCfg := tw1.DeviceTLSConfig(nil)
	cert, err := tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "persist01.net.simverse"})
	if err != nil || cert == nil || len(cert.Certificate) == 0 {
		t.Fatalf("expected self-signed appliance cert, got err=%v", err)
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || parsed.Subject.CommonName != "persist01.net.simverse" {
		t.Fatalf("unexpected appliance cert subject: %v err=%v", parsed, err)
	}

	// Reload from the same store.
	tw2 := New("persist01", netip.MustParseAddr("10.10.4.50"), "persist01.net.simverse", st)
	rec = httptest.NewRecorder()
	tw2.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/persisted-bucket/hello.txt", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "world" {
		t.Fatalf("expected persisted object across reload, got %d %q", rec.Code, rec.Body.String())
	}

	// 2. Reset reverts to baseline netapp_ontap state.
	if err := tw2.Reset(ctx); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if !tw2.ServiceEnabled("ssh") || !tw2.ServiceEnabled("snmp") {
		t.Fatalf("expected default netapp_ontap services after reset")
	}

	// 3. Nil-store fallback works cleanly without panicking.
	memTw := New("mem01", netip.MustParseAddr("10.10.4.51"), "mem01.net.simverse", nil)
	if err := memTw.Seed(ctx, map[string]any{"profile": "veeam_backup", "require_auth": false}); err != nil {
		t.Fatalf("nil-store seed: %v", err)
	}
	rec = httptest.NewRecorder()
	memTw.HandleHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/serverInfo", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("nil-store HTTP failed: %d", rec.Code)
	}
	if err := memTw.Reset(ctx); err != nil {
		t.Fatalf("nil-store reset: %v", err)
	}
}

package contentful

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

const (
	hostCMA     = "api.contentful.simverse"
	hostCMABare = "contentful.simverse"
	hostCDA     = "cdn.contentful.simverse"
	hostCPA     = "preview.contentful.simverse"
)

func newTestTwin(t *testing.T) (*Twin, *store.Store) {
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
	return tw, st
}

func doHostReq(t *testing.T, tw *Twin, host, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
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
				t.Fatalf("marshal body: %v", err)
			}
			rdr = bytes.NewReader(b)
		}
	}
	req := httptest.NewRequest(method, "https://"+host+path, rdr)
	req.Host = host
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

func cmaHeaders(extra ...string) map[string]string {
	h := map[string]string{"Authorization": "Bearer " + DefaultCMAToken}
	for i := 0; i+1 < len(extra); i += 2 {
		h[extra[i]] = extra[i+1]
	}
	return h
}

func cdaHeaders() map[string]string {
	return map[string]string{"Authorization": "Bearer " + DefaultCDAToken}
}

func cpaHeaders() map[string]string {
	return map[string]string{"Authorization": "Bearer " + DefaultCPAToken}
}

func decodeBody[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response (%d) %q: %v", rec.Code, rec.Body.String(), err)
	}
	return out
}

func assertContentfulError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantID string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("expected status %d, got %d; body=%s", wantStatus, rec.Code, rec.Body.String())
	}
	errResp := decodeBody[ErrorResponse](t, rec)
	if errResp.Sys.Type != "Error" {
		t.Errorf("expected sys.type=Error, got %q", errResp.Sys.Type)
	}
	if errResp.Sys.ID != wantID {
		t.Errorf("expected sys.id=%q, got %q (body=%s)", wantID, errResp.Sys.ID, rec.Body.String())
	}
	if errResp.Message == "" {
		t.Errorf("expected non-empty error message")
	}
}

func TestTwinMetadataAndHealth(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "contentful" {
		t.Fatalf("Name() = %q, want contentful", tw.Name())
	}
	wantHosts := []string{
		"contentful.simverse",
		"api.contentful.simverse",
		"cdn.contentful.simverse",
		"preview.contentful.simverse",
	}
	got := tw.Hostnames()
	if len(got) != len(wantHosts) {
		t.Fatalf("Hostnames() = %v, want %v", got, wantHosts)
	}
	for i := range wantHosts {
		if got[i] != wantHosts[i] {
			t.Errorf("Hostnames()[%d] = %q, want %q", i, got[i], wantHosts[i])
		}
	}

	// Unauthenticated health endpoints work on all surfaces.
	for _, host := range wantHosts {
		for _, path := range []string{"/", "/health"} {
			rec := doHostReq(t, tw, host, http.MethodGet, path, nil, nil)
			if rec.Code != http.StatusOK {
				t.Errorf("GET https://%s%s = %d, want 200", host, path, rec.Code)
			}
		}
	}
}

func TestAuthenticationAndSurfaceIsolation(t *testing.T) {
	tw, _ := newTestTwin(t)

	// Create a space so CDA/CPA have a valid target resource.
	rec := doHostReq(t, tw, hostCMA, http.MethodPost, "/spaces", map[string]any{"id": "sp1", "name": "Prod"}, cmaHeaders())
	if rec.Code != http.StatusCreated {
		t.Fatalf("create space failed: %d %s", rec.Code, rec.Body.String())
	}

	// 1. Missing auth -> 401 AccessTokenInvalid across all hosts.
	for _, tc := range []struct {
		host string
		path string
	}{
		{hostCMA, "/spaces"},
		{hostCMABare, "/spaces"},
		{hostCDA, "/spaces/sp1/environments/master/entries"},
		{hostCPA, "/spaces/sp1/environments/master/entries"},
	} {
		r := doHostReq(t, tw, tc.host, http.MethodGet, tc.path, nil, nil)
		assertContentfulError(t, r, http.StatusUnauthorized, "AccessTokenInvalid")
		errResp := decodeBody[ErrorResponse](t, r)
		if errResp.Message != accessTokenInvalidMsg {
			t.Errorf("unexpected 401 message: got %q, want %q", errResp.Message, accessTokenInvalidMsg)
		}
	}

	// 2. Wrong auth scheme (Basic, Token, raw) -> 401 AccessTokenInvalid.
	for _, hdr := range []string{
		"Basic dXNlcjpwYXNz",
		"Token " + DefaultCMAToken,
		DefaultCMAToken,
	} {
		r := doHostReq(t, tw, hostCMA, http.MethodGet, "/spaces", nil, map[string]string{"Authorization": hdr})
		assertContentfulError(t, r, http.StatusUnauthorized, "AccessTokenInvalid")
	}
	// Wrong scheme on CDA even if access_token query param is present -> 401.
	r := doHostReq(t, tw, hostCDA, http.MethodGet, "/spaces/sp1/environments/master/entries?access_token="+DefaultCDAToken, nil, map[string]string{
		"Authorization": "Basic dXNlcjpwYXNz",
	})
	assertContentfulError(t, r, http.StatusUnauthorized, "AccessTokenInvalid")

	// 3. Invalid token -> 401.
	r = doHostReq(t, tw, hostCMA, http.MethodGet, "/spaces", nil, map[string]string{"Authorization": "Bearer CFPAT-nope"})
	assertContentfulError(t, r, http.StatusUnauthorized, "AccessTokenInvalid")

	// 4. Cross-surface token misuse -> 401 AccessTokenInvalid.
	// CDA token on CMA
	r = doHostReq(t, tw, hostCMA, http.MethodGet, "/spaces", nil, cdaHeaders())
	assertContentfulError(t, r, http.StatusUnauthorized, "AccessTokenInvalid")
	// CPA token on CMA
	r = doHostReq(t, tw, hostCMA, http.MethodGet, "/spaces", nil, cpaHeaders())
	assertContentfulError(t, r, http.StatusUnauthorized, "AccessTokenInvalid")
	// CMA token on CDA
	r = doHostReq(t, tw, hostCDA, http.MethodGet, "/spaces/sp1/environments/master/entries", nil, cmaHeaders())
	assertContentfulError(t, r, http.StatusUnauthorized, "AccessTokenInvalid")
	// CPA token on CDA
	r = doHostReq(t, tw, hostCDA, http.MethodGet, "/spaces/sp1/environments/master/entries", nil, cpaHeaders())
	assertContentfulError(t, r, http.StatusUnauthorized, "AccessTokenInvalid")
	// CDA token on CPA
	r = doHostReq(t, tw, hostCPA, http.MethodGet, "/spaces/sp1/environments/master/entries", nil, cdaHeaders())
	assertContentfulError(t, r, http.StatusUnauthorized, "AccessTokenInvalid")
	// CMA token via ?access_token= query param on CMA MUST fail (CMA only accepts Bearer header).
	r = doHostReq(t, tw, hostCMA, http.MethodGet, "/spaces?access_token="+DefaultCMAToken, nil, nil)
	assertContentfulError(t, r, http.StatusUnauthorized, "AccessTokenInvalid")

	// 5. Valid default credentials work on their documented surfaces & passing modes.
	// CMA on both api.contentful.simverse and contentful.simverse
	r = doHostReq(t, tw, hostCMA, http.MethodGet, "/spaces", nil, cmaHeaders())
	if r.Code != http.StatusOK {
		t.Fatalf("CMA api host GET /spaces = %d", r.Code)
	}
	r = doHostReq(t, tw, hostCMABare, http.MethodGet, "/spaces", nil, cmaHeaders())
	if r.Code != http.StatusOK {
		t.Fatalf("CMA bare host GET /spaces = %d", r.Code)
	}
	r = doHostReq(t, tw, hostCMA, http.MethodGet, "/users/me", nil, cmaHeaders())
	if r.Code != http.StatusOK {
		t.Fatalf("CMA GET /users/me = %d", r.Code)
	}

	// CDA via Bearer and via ?access_token=
	r = doHostReq(t, tw, hostCDA, http.MethodGet, "/spaces/sp1/environments/master/entries", nil, cdaHeaders())
	if r.Code != http.StatusOK {
		t.Fatalf("CDA Bearer GET entries = %d %s", r.Code, r.Body.String())
	}
	r = doHostReq(t, tw, hostCDA, http.MethodGet, "/spaces/sp1/environments/master/entries?access_token="+DefaultCDAToken, nil, nil)
	if r.Code != http.StatusOK {
		t.Fatalf("CDA query access_token GET entries = %d %s", r.Code, r.Body.String())
	}

	// CPA via Bearer and via ?access_token=
	r = doHostReq(t, tw, hostCPA, http.MethodGet, "/spaces/sp1/environments/master/entries", nil, cpaHeaders())
	if r.Code != http.StatusOK {
		t.Fatalf("CPA Bearer GET entries = %d %s", r.Code, r.Body.String())
	}
	r = doHostReq(t, tw, hostCPA, http.MethodGet, "/spaces/sp1/environments/master/entries?access_token="+DefaultCPAToken, nil, nil)
	if r.Code != http.StatusOK {
		t.Fatalf("CPA query access_token GET entries = %d %s", r.Code, r.Body.String())
	}

	// 6. Read-only enforcement on CDA & CPA -> 405 MethodNotAllowed.
	r = doHostReq(t, tw, hostCDA, http.MethodPost, "/spaces/sp1/environments/master/entries", map[string]any{}, cdaHeaders())
	assertContentfulError(t, r, http.StatusMethodNotAllowed, "MethodNotAllowed")
	r = doHostReq(t, tw, hostCPA, http.MethodDelete, "/spaces/sp1/environments/master/entries/foo", nil, cpaHeaders())
	assertContentfulError(t, r, http.StatusMethodNotAllowed, "MethodNotAllowed")

	// 7. Revoking a token immediately invalidates it.
	revoked, err := tw.AuthStore().RevokeByToken(context.Background(), DefaultCDAToken)
	if err != nil || !revoked {
		t.Fatalf("RevokeByToken failed: revoked=%v err=%v", revoked, err)
	}
	r = doHostReq(t, tw, hostCDA, http.MethodGet, "/spaces/sp1/environments/master/entries", nil, cdaHeaders())
	assertContentfulError(t, r, http.StatusUnauthorized, "AccessTokenInvalid")

	// 8. Seeded custom credentials per surface work.
	err = tw.Seed(context.Background(), map[string]any{
		"cma_tokens": []string{"CFPAT-custom-cma-1"},
		"cda_tokens": []string{"custom-cda-1"},
		"cpa_tokens": []string{"custom-cpa-1"},
	})
	if err != nil {
		t.Fatalf("seed custom tokens: %v", err)
	}
	r = doHostReq(t, tw, hostCMA, http.MethodGet, "/spaces", nil, map[string]string{"Authorization": "Bearer CFPAT-custom-cma-1"})
	if r.Code != http.StatusOK {
		t.Fatalf("custom CMA token failed: %d", r.Code)
	}
	r = doHostReq(t, tw, hostCDA, http.MethodGet, "/spaces/sp1/environments/master/entries?access_token=custom-cda-1", nil, nil)
	if r.Code != http.StatusOK {
		t.Fatalf("custom CDA token failed: %d", r.Code)
	}
	r = doHostReq(t, tw, hostCPA, http.MethodGet, "/spaces/sp1/environments/master/entries", nil, map[string]string{"Authorization": "Bearer custom-cpa-1"})
	if r.Code != http.StatusOK {
		t.Fatalf("custom CPA token failed: %d", r.Code)
	}
}

func TestSpacesEnvironmentsAndContentTypes(t *testing.T) {
	tw, _ := newTestTwin(t)

	// Missing space name -> 422 ValidationFailed.
	r := doHostReq(t, tw, hostCMA, http.MethodPost, "/spaces", map[string]any{}, cmaHeaders())
	assertContentfulError(t, r, http.StatusUnprocessableEntity, "ValidationFailed")

	// Create space -> automatically creates "master" environment.
	r = doHostReq(t, tw, hostCMA, http.MethodPost, "/spaces", map[string]any{"name": "Acme Marketing"}, cmaHeaders())
	if r.Code != http.StatusCreated {
		t.Fatalf("POST /spaces = %d %s", r.Code, r.Body.String())
	}
	sp := decodeBody[Space](t, r)
	if sp.Sys.ID == "" || sp.Name != "Acme Marketing" || sp.Sys.Version != 1 {
		t.Fatalf("unexpected space: %+v", sp)
	}

	// GET /spaces/{spaceId}
	r = doHostReq(t, tw, hostCMA, http.MethodGet, "/spaces/"+sp.Sys.ID, nil, cmaHeaders())
	if r.Code != http.StatusOK {
		t.Fatalf("GET /spaces/{id} = %d", r.Code)
	}
	// GET missing space -> 404 NotFound
	r = doHostReq(t, tw, hostCMA, http.MethodGet, "/spaces/nonexistent", nil, cmaHeaders())
	assertContentfulError(t, r, http.StatusNotFound, "NotFound")

	// List environments -> includes "master"
	r = doHostReq(t, tw, hostCMA, http.MethodGet, "/spaces/"+sp.Sys.ID+"/environments", nil, cmaHeaders())
	if r.Code != http.StatusOK {
		t.Fatalf("GET environments = %d", r.Code)
	}
	var envCol struct {
		Total int           `json:"total"`
		Items []Environment `json:"items"`
	}
	envCol = decodeBody[struct {
		Total int           `json:"total"`
		Items []Environment `json:"items"`
	}](t, r)
	if envCol.Total != 1 || envCol.Items[0].Sys.ID != "master" {
		t.Fatalf("expected master environment, got %+v", envCol)
	}

	// POST /spaces/{spaceId}/environments to create staging
	r = doHostReq(t, tw, hostCMA, http.MethodPost, "/spaces/"+sp.Sys.ID+"/environments", map[string]any{"id": "staging", "name": "Staging"}, cmaHeaders())
	if r.Code != http.StatusCreated {
		t.Fatalf("POST environments = %d %s", r.Code, r.Body.String())
	}
	env := decodeBody[Environment](t, r)
	if env.Sys.ID != "staging" || env.Name != "Staging" {
		t.Fatalf("unexpected environment: %+v", env)
	}

	// Create Content Type on staging
	ctBase := "/spaces/" + sp.Sys.ID + "/environments/staging/content_types"
	r = doHostReq(t, tw, hostCMA, http.MethodPost, ctBase, map[string]any{
		"id":           "blogPost",
		"name":         "Blog Post",
		"displayField": "title",
		"fields": []map[string]any{
			{"id": "title", "name": "Title", "type": "Symbol", "required": true},
			{"id": "views", "name": "Views", "type": "Integer"},
		},
	}, cmaHeaders())
	if r.Code != http.StatusCreated {
		t.Fatalf("POST content_types = %d %s", r.Code, r.Body.String())
	}
	ct := decodeBody[ContentType](t, r)
	if ct.Sys.ID != "blogPost" || ct.Sys.Version != 1 || ct.Sys.PublishedVersion != 0 {
		t.Fatalf("unexpected content type: %+v", ct)
	}

	// Draft Content Type is hidden on CDA, visible on CPA and CMA.
	r = doHostReq(t, tw, hostCDA, http.MethodGet, ctBase+"/blogPost", nil, cdaHeaders())
	assertContentfulError(t, r, http.StatusNotFound, "NotFound")
	r = doHostReq(t, tw, hostCPA, http.MethodGet, ctBase+"/blogPost", nil, cpaHeaders())
	if r.Code != http.StatusOK {
		t.Fatalf("CPA GET draft content_type = %d", r.Code)
	}

	// Update Content Type with missing/stale X-Contentful-Version -> 409 VersionMismatch.
	r = doHostReq(t, tw, hostCMA, http.MethodPut, ctBase+"/blogPost", map[string]any{"name": "Blog Post v2"}, cmaHeaders())
	assertContentfulError(t, r, http.StatusConflict, "VersionMismatch")
	r = doHostReq(t, tw, hostCMA, http.MethodPut, ctBase+"/blogPost", map[string]any{"name": "Blog Post v2"}, cmaHeaders("X-Contentful-Version", "99"))
	assertContentfulError(t, r, http.StatusConflict, "VersionMismatch")

	// Update Content Type with matching version -> 200, version increments to 2.
	r = doHostReq(t, tw, hostCMA, http.MethodPut, ctBase+"/blogPost", map[string]any{
		"name":         "Blog Post v2",
		"displayField": "title",
		"fields":       ct.Fields,
	}, cmaHeaders("X-Contentful-Version", "1"))
	if r.Code != http.StatusOK {
		t.Fatalf("PUT content_types = %d %s", r.Code, r.Body.String())
	}
	ct = decodeBody[ContentType](t, r)
	if ct.Sys.Version != 2 || ct.Name != "Blog Post v2" {
		t.Fatalf("unexpected updated content type: %+v", ct)
	}

	// Publish Content Type: stale version -> 409, valid version -> 200.
	r = doHostReq(t, tw, hostCMA, http.MethodPut, ctBase+"/blogPost/published", nil, cmaHeaders("X-Contentful-Version", "1"))
	assertContentfulError(t, r, http.StatusConflict, "VersionMismatch")
	r = doHostReq(t, tw, hostCMA, http.MethodPut, ctBase+"/blogPost/published", nil, cmaHeaders("X-Contentful-Version", "2"))
	if r.Code != http.StatusOK {
		t.Fatalf("publish content_type = %d %s", r.Code, r.Body.String())
	}
	ct = decodeBody[ContentType](t, r)
	if ct.Sys.PublishedVersion != 2 || ct.Sys.Version != 3 {
		t.Fatalf("unexpected published content type: %+v", ct)
	}

	// Now visible on CDA!
	r = doHostReq(t, tw, hostCDA, http.MethodGet, ctBase+"/blogPost", nil, cdaHeaders())
	if r.Code != http.StatusOK {
		t.Fatalf("CDA GET published content_type = %d %s", r.Code, r.Body.String())
	}

	// Delete Content Type -> 204, then 404.
	r = doHostReq(t, tw, hostCMA, http.MethodDelete, ctBase+"/blogPost", nil, cmaHeaders())
	if r.Code != http.StatusNoContent {
		t.Fatalf("DELETE content_type = %d", r.Code)
	}
	r = doHostReq(t, tw, hostCMA, http.MethodGet, ctBase+"/blogPost", nil, cmaHeaders())
	assertContentfulError(t, r, http.StatusNotFound, "NotFound")
}

func TestEntriesLifecycleVisibilityAndQuerying(t *testing.T) {
	tw, _ := newTestTwin(t)

	// Setup space.
	r := doHostReq(t, tw, hostCMA, http.MethodPost, "/spaces", map[string]any{"id": "docs", "name": "Docs"}, cmaHeaders())
	if r.Code != http.StatusCreated {
		t.Fatalf("create space: %d", r.Code)
	}

	entriesBase := "/spaces/docs/environments/master/entries"

	// Missing X-Contentful-Content-Type header -> 400 BadRequest.
	r = doHostReq(t, tw, hostCMA, http.MethodPost, entriesBase, map[string]any{
		"fields": map[string]any{"title": map[string]any{"en-US": "No CT"}},
	}, cmaHeaders())
	assertContentfulError(t, r, http.StatusBadRequest, "BadRequest")

	// Create draft entry.
	r = doHostReq(t, tw, hostCMA, http.MethodPost, entriesBase, map[string]any{
		"fields": map[string]any{
			"title": map[string]any{"en-US": "Launching Simverse"},
			"slug":  map[string]any{"en-US": "launching-simverse"},
			"rank":  map[string]any{"en-US": 10},
		},
	}, cmaHeaders("X-Contentful-Content-Type", "article"))
	if r.Code != http.StatusCreated {
		t.Fatalf("create entry: %d %s", r.Code, r.Body.String())
	}
	entry := decodeBody[Entry](t, r)
	if entry.Sys.Version != 1 || entry.Sys.PublishedVersion != 0 || entry.Sys.ContentType.Sys.ID != "article" {
		t.Fatalf("unexpected draft entry: %+v", entry)
	}

	// Visibility check for DRAFT:
	// - CMA sees it
	// - CPA sees it
	// - CDA does NOT see it (404 on single GET, 0 items on list)
	r = doHostReq(t, tw, hostCMA, http.MethodGet, entriesBase+"/"+entry.Sys.ID, nil, cmaHeaders())
	if r.Code != http.StatusOK {
		t.Fatalf("CMA GET draft = %d", r.Code)
	}
	r = doHostReq(t, tw, hostCPA, http.MethodGet, entriesBase+"/"+entry.Sys.ID, nil, cpaHeaders())
	if r.Code != http.StatusOK {
		t.Fatalf("CPA GET draft = %d", r.Code)
	}
	cpaDraft := decodeBody[Entry](t, r)
	if cpaDraft.Fields["title"] != "Launching Simverse" {
		t.Fatalf("expected flattened CPA title, got %#v", cpaDraft.Fields["title"])
	}
	r = doHostReq(t, tw, hostCDA, http.MethodGet, entriesBase+"/"+entry.Sys.ID, nil, cdaHeaders())
	assertContentfulError(t, r, http.StatusNotFound, "NotFound")
	r = doHostReq(t, tw, hostCDA, http.MethodGet, entriesBase, nil, cdaHeaders())
	cdaList := decodeBody[struct {
		Total int     `json:"total"`
		Items []Entry `json:"items"`
	}](t, r)
	if cdaList.Total != 0 {
		t.Fatalf("CDA should return 0 draft entries, got %d", cdaList.Total)
	}

	// Publish with stale version -> 409 VersionMismatch.
	r = doHostReq(t, tw, hostCMA, http.MethodPut, entriesBase+"/"+entry.Sys.ID+"/published", nil, cmaHeaders("X-Contentful-Version", "5"))
	assertContentfulError(t, r, http.StatusConflict, "VersionMismatch")

	// Publish with correct version (1) -> 200, version=2, publishedVersion=1.
	r = doHostReq(t, tw, hostCMA, http.MethodPut, entriesBase+"/"+entry.Sys.ID+"/published", nil, cmaHeaders("X-Contentful-Version", "1"))
	if r.Code != http.StatusOK {
		t.Fatalf("publish entry = %d %s", r.Code, r.Body.String())
	}
	entry = decodeBody[Entry](t, r)
	if entry.Sys.Version != 2 || entry.Sys.PublishedVersion != 1 || entry.Sys.PublishedCounter != 1 {
		t.Fatalf("unexpected published entry: %+v", entry)
	}

	// Now CDA sees the published entry!
	r = doHostReq(t, tw, hostCDA, http.MethodGet, entriesBase+"/"+entry.Sys.ID, nil, cdaHeaders())
	if r.Code != http.StatusOK {
		t.Fatalf("CDA GET published = %d %s", r.Code, r.Body.String())
	}
	cdaEntry := decodeBody[Entry](t, r)
	if cdaEntry.Fields["title"] != "Launching Simverse" || cdaEntry.Sys.Locale != "en-US" {
		t.Fatalf("unexpected CDA entry: %+v", cdaEntry)
	}
	// CDA with ?locale=* returns localized map.
	r = doHostReq(t, tw, hostCDA, http.MethodGet, entriesBase+"/"+entry.Sys.ID+"?locale=*", nil, cdaHeaders())
	cdaAllLoc := decodeBody[Entry](t, r)
	titleMap, ok := cdaAllLoc.Fields["title"].(map[string]any)
	if !ok || titleMap["en-US"] != "Launching Simverse" {
		t.Fatalf("expected locale map for locale=*, got %#v", cdaAllLoc.Fields["title"])
	}

	// Edit entry via CMA (creates unpublished draft changes):
	// Stale version (1) -> 409 VersionMismatch.
	r = doHostReq(t, tw, hostCMA, http.MethodPut, entriesBase+"/"+entry.Sys.ID, map[string]any{
		"fields": map[string]any{"title": map[string]any{"en-US": "Launching Simverse (Draft v2)"}},
	}, cmaHeaders("X-Contentful-Version", "1"))
	assertContentfulError(t, r, http.StatusConflict, "VersionMismatch")

	// Correct version (2) -> 200, version=3.
	r = doHostReq(t, tw, hostCMA, http.MethodPut, entriesBase+"/"+entry.Sys.ID, map[string]any{
		"fields": map[string]any{
			"title": map[string]any{"en-US": "Launching Simverse (Draft v2)"},
			"slug":  map[string]any{"en-US": "launching-simverse"},
			"rank":  map[string]any{"en-US": 10},
		},
	}, cmaHeaders("X-Contentful-Version", "2"))
	if r.Code != http.StatusOK {
		t.Fatalf("PUT entry = %d %s", r.Code, r.Body.String())
	}
	entry = decodeBody[Entry](t, r)
	if entry.Sys.Version != 3 {
		t.Fatalf("expected version 3, got %d", entry.Sys.Version)
	}

	// CDA still serves published snapshot; CPA serves the new draft!
	r = doHostReq(t, tw, hostCDA, http.MethodGet, entriesBase+"/"+entry.Sys.ID, nil, cdaHeaders())
	cdaSnapshot := decodeBody[Entry](t, r)
	if cdaSnapshot.Fields["title"] != "Launching Simverse" {
		t.Fatalf("CDA should still return published snapshot, got %#v", cdaSnapshot.Fields["title"])
	}
	r = doHostReq(t, tw, hostCPA, http.MethodGet, entriesBase+"/"+entry.Sys.ID, nil, cpaHeaders())
	cpaUpdated := decodeBody[Entry](t, r)
	if cpaUpdated.Fields["title"] != "Launching Simverse (Draft v2)" {
		t.Fatalf("CPA should return updated draft, got %#v", cpaUpdated.Fields["title"])
	}

	// Unpublish with stale version -> 409 VersionMismatch.
	r = doHostReq(t, tw, hostCMA, http.MethodDelete, entriesBase+"/"+entry.Sys.ID+"/published", nil, cmaHeaders("X-Contentful-Version", "2"))
	assertContentfulError(t, r, http.StatusConflict, "VersionMismatch")

	// Unpublish with current version (3) -> 200, hidden from CDA again.
	r = doHostReq(t, tw, hostCMA, http.MethodDelete, entriesBase+"/"+entry.Sys.ID+"/published", nil, cmaHeaders("X-Contentful-Version", "3"))
	if r.Code != http.StatusOK {
		t.Fatalf("unpublish entry = %d %s", r.Code, r.Body.String())
	}
	entry = decodeBody[Entry](t, r)
	if entry.Sys.PublishedVersion != 0 || entry.Sys.Version != 4 {
		t.Fatalf("unexpected unpublished entry: %+v", entry)
	}
	r = doHostReq(t, tw, hostCDA, http.MethodGet, entriesBase+"/"+entry.Sys.ID, nil, cdaHeaders())
	assertContentfulError(t, r, http.StatusNotFound, "NotFound")

	// Archive and Unarchive transitions.
	r = doHostReq(t, tw, hostCMA, http.MethodPut, entriesBase+"/"+entry.Sys.ID+"/archived", nil, cmaHeaders("X-Contentful-Version", "4"))
	if r.Code != http.StatusOK {
		t.Fatalf("archive entry = %d %s", r.Code, r.Body.String())
	}
	entry = decodeBody[Entry](t, r)
	if entry.Sys.ArchivedVersion != 4 || entry.Sys.Version != 5 {
		t.Fatalf("unexpected archived entry: %+v", entry)
	}
	// Archived entry is hidden from CPA as well.
	r = doHostReq(t, tw, hostCPA, http.MethodGet, entriesBase+"/"+entry.Sys.ID, nil, cpaHeaders())
	assertContentfulError(t, r, http.StatusNotFound, "NotFound")
	// Publishing an archived entry fails with 400 BadRequest.
	r = doHostReq(t, tw, hostCMA, http.MethodPut, entriesBase+"/"+entry.Sys.ID+"/published", nil, cmaHeaders("X-Contentful-Version", "5"))
	assertContentfulError(t, r, http.StatusBadRequest, "BadRequest")

	// Unarchive -> visible on CPA again.
	r = doHostReq(t, tw, hostCMA, http.MethodDelete, entriesBase+"/"+entry.Sys.ID+"/archived", nil, cmaHeaders("X-Contentful-Version", "5"))
	if r.Code != http.StatusOK {
		t.Fatalf("unarchive entry = %d %s", r.Code, r.Body.String())
	}
	r = doHostReq(t, tw, hostCPA, http.MethodGet, entriesBase+"/"+entry.Sys.ID, nil, cpaHeaders())
	if r.Code != http.StatusOK {
		t.Fatalf("CPA GET after unarchive = %d", r.Code)
	}

	// Querying: content_type, fields.<name>, limit, skip, order.
	for _, item := range []struct {
		id    string
		ct    string
		title string
		rank  int
		pub   bool
	}{
		{"e-alpha", "article", "Alpha Guide", 30, true},
		{"e-beta", "article", "Beta Guide", 20, true},
		{"e-gamma", "changelog", "Gamma Release", 5, true},
		{"e-delta", "article", "Delta Draft", 1, false},
	} {
		r = doHostReq(t, tw, hostCMA, http.MethodPut, entriesBase+"/"+item.id, map[string]any{
			"fields": map[string]any{
				"title": map[string]any{"en-US": item.title},
				"rank":  map[string]any{"en-US": item.rank},
			},
		}, cmaHeaders("X-Contentful-Content-Type", item.ct))
		if r.Code != http.StatusCreated {
			t.Fatalf("put %s = %d %s", item.id, r.Code, r.Body.String())
		}
		if item.pub {
			r = doHostReq(t, tw, hostCMA, http.MethodPut, entriesBase+"/"+item.id+"/published", nil, cmaHeaders("X-Contentful-Version", "1"))
			if r.Code != http.StatusOK {
				t.Fatalf("publish %s = %d", item.id, r.Code)
			}
		}
	}

	// Filter by content_type=article on CDA (only published articles: e-alpha, e-beta) + order by fields.rank asc.
	r = doHostReq(t, tw, hostCDA, http.MethodGet, entriesBase+"?content_type=article&order=fields.rank", nil, cdaHeaders())
	if r.Code != http.StatusOK {
		t.Fatalf("CDA query = %d %s", r.Code, r.Body.String())
	}
	res := decodeBody[struct {
		Total int     `json:"total"`
		Skip  int     `json:"skip"`
		Limit int     `json:"limit"`
		Items []Entry `json:"items"`
	}](t, r)
	if res.Total != 2 || len(res.Items) != 2 {
		t.Fatalf("expected 2 published articles on CDA, got %+v", res)
	}
	if res.Items[0].Sys.ID != "e-beta" || res.Items[1].Sys.ID != "e-alpha" {
		t.Fatalf("expected order [e-beta, e-alpha], got [%s, %s]", res.Items[0].Sys.ID, res.Items[1].Sys.ID)
	}

	// Same query on CPA includes drafts (e-delta rank=1, entry rank=10, e-beta rank=20, e-alpha rank=30) with skip=1&limit=2.
	r = doHostReq(t, tw, hostCPA, http.MethodGet, entriesBase+"?content_type=article&order=fields.rank&skip=1&limit=2", nil, cpaHeaders())
	res = decodeBody[struct {
		Total int     `json:"total"`
		Skip  int     `json:"skip"`
		Limit int     `json:"limit"`
		Items []Entry `json:"items"`
	}](t, r)
	if res.Total != 4 || res.Skip != 1 || res.Limit != 2 || len(res.Items) != 2 {
		t.Fatalf("unexpected paginated CPA result: total=%d skip=%d limit=%d len=%d", res.Total, res.Skip, res.Limit, len(res.Items))
	}

	// Filter by exact fields.title on CDA.
	r = doHostReq(t, tw, hostCDA, http.MethodGet, entriesBase+"?fields.title=Gamma+Release", nil, cdaHeaders())
	res = decodeBody[struct {
		Total int     `json:"total"`
		Skip  int     `json:"skip"`
		Limit int     `json:"limit"`
		Items []Entry `json:"items"`
	}](t, r)
	if res.Total != 1 || res.Items[0].Sys.ID != "e-gamma" {
		t.Fatalf("expected e-gamma, got %+v", res)
	}

	// Shorthand path without /environments/master works on CDA.
	r = doHostReq(t, tw, hostCDA, http.MethodGet, "/spaces/docs/entries?content_type=changelog", nil, cdaHeaders())
	res = decodeBody[struct {
		Total int     `json:"total"`
		Skip  int     `json:"skip"`
		Limit int     `json:"limit"`
		Items []Entry `json:"items"`
	}](t, r)
	if res.Total != 1 || res.Items[0].Sys.ID != "e-gamma" {
		t.Fatalf("shorthand /spaces/docs/entries failed: %+v", res)
	}

	// Delete entry -> 204.
	r = doHostReq(t, tw, hostCMA, http.MethodDelete, entriesBase+"/e-gamma", nil, cmaHeaders())
	if r.Code != http.StatusNoContent {
		t.Fatalf("DELETE entry = %d", r.Code)
	}
}

func TestAssetsLifecycleAndVisibility(t *testing.T) {
	tw, _ := newTestTwin(t)
	_ = doHostReq(t, tw, hostCMA, http.MethodPost, "/spaces", map[string]any{"id": "media", "name": "Media"}, cmaHeaders())

	assetsBase := "/spaces/media/environments/master/assets"
	r := doHostReq(t, tw, hostCMA, http.MethodPost, assetsBase, map[string]any{
		"fields": map[string]any{
			"title": map[string]any{"en-US": "Hero Image"},
			"file": map[string]any{
				"en-US": map[string]any{
					"contentType": "image/png",
					"fileName":    "hero.png",
					"upload":      "https://example.com/hero.png",
				},
			},
		},
	}, cmaHeaders())
	if r.Code != http.StatusCreated {
		t.Fatalf("POST asset = %d %s", r.Code, r.Body.String())
	}
	asset := decodeBody[Asset](t, r)

	// Process asset file -> 204, sets synthesized URL and increments version to 2.
	r = doHostReq(t, tw, hostCMA, http.MethodPut, assetsBase+"/"+asset.Sys.ID+"/files/en-US/process", nil, cmaHeaders("X-Contentful-Version", "1"))
	if r.Code != http.StatusNoContent {
		t.Fatalf("process asset = %d %s", r.Code, r.Body.String())
	}

	// Draft asset: hidden on CDA, visible on CPA.
	r = doHostReq(t, tw, hostCDA, http.MethodGet, assetsBase+"/"+asset.Sys.ID, nil, cdaHeaders())
	assertContentfulError(t, r, http.StatusNotFound, "NotFound")
	r = doHostReq(t, tw, hostCPA, http.MethodGet, assetsBase+"/"+asset.Sys.ID, nil, cpaHeaders())
	if r.Code != http.StatusOK {
		t.Fatalf("CPA GET draft asset = %d", r.Code)
	}

	// Publish asset with stale version (1) -> 409; valid version (2) -> 200.
	r = doHostReq(t, tw, hostCMA, http.MethodPut, assetsBase+"/"+asset.Sys.ID+"/published", nil, cmaHeaders("X-Contentful-Version", "1"))
	assertContentfulError(t, r, http.StatusConflict, "VersionMismatch")
	r = doHostReq(t, tw, hostCMA, http.MethodPut, assetsBase+"/"+asset.Sys.ID+"/published", nil, cmaHeaders("X-Contentful-Version", "2"))
	if r.Code != http.StatusOK {
		t.Fatalf("publish asset = %d %s", r.Code, r.Body.String())
	}

	// Now visible on CDA with mimetype_group=image filter!
	r = doHostReq(t, tw, hostCDA, http.MethodGet, assetsBase+"?mimetype_group=image", nil, cdaHeaders())
	if r.Code != http.StatusOK {
		t.Fatalf("CDA list assets = %d", r.Code)
	}
	assetList := decodeBody[struct {
		Total int     `json:"total"`
		Items []Asset `json:"items"`
	}](t, r)
	if assetList.Total != 1 || assetList.Items[0].Fields["title"] != "Hero Image" {
		t.Fatalf("unexpected CDA asset list: %+v", assetList)
	}

	// Unpublish asset -> hidden from CDA again.
	r = doHostReq(t, tw, hostCMA, http.MethodDelete, assetsBase+"/"+asset.Sys.ID+"/published", nil, cmaHeaders("X-Contentful-Version", "3"))
	if r.Code != http.StatusOK {
		t.Fatalf("unpublish asset = %d %s", r.Code, r.Body.String())
	}
	r = doHostReq(t, tw, hostCDA, http.MethodGet, assetsBase+"/"+asset.Sys.ID, nil, cdaHeaders())
	assertContentfulError(t, r, http.StatusNotFound, "NotFound")

	// Delete asset -> 204.
	r = doHostReq(t, tw, hostCMA, http.MethodDelete, assetsBase+"/"+asset.Sys.ID, nil, cmaHeaders())
	if r.Code != http.StatusNoContent {
		t.Fatalf("DELETE asset = %d", r.Code)
	}
}

func TestWebhooksCRUDAndDelivery(t *testing.T) {
	tw, _ := newTestTwin(t)
	_ = doHostReq(t, tw, hostCMA, http.MethodPost, "/spaces", map[string]any{"id": "web", "name": "Web"}, cmaHeaders())

	type receivedHook struct {
		Topic       string
		WebhookName string
		Signature   string
		CustomHdr   string
		Body        []byte
	}
	var (
		mu       sync.Mutex
		received []receivedHook
		ch       = make(chan receivedHook, 10)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ev := receivedHook{
			Topic:       r.Header.Get("X-Contentful-Topic"),
			WebhookName: r.Header.Get("X-Contentful-Webhook-Name"),
			Signature:   r.Header.Get("X-Contentful-Signature"),
			CustomHdr:   r.Header.Get("X-Deploy-Env"),
			Body:        body,
		}
		mu.Lock()
		received = append(received, ev)
		mu.Unlock()
		ch <- ev
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Create webhook definition subscribing to Entry.publish and Entry.unpublish.
	whBase := "/spaces/web/webhook_definitions"
	secret := "super-secret-signing-key"
	r := doHostReq(t, tw, hostCMA, http.MethodPost, whBase, map[string]any{
		"name":   "CI Rebuild",
		"url":    srv.URL,
		"topics": []string{"Entry.publish", "Entry.unpublish"},
		"headers": []map[string]any{
			{"key": "X-Deploy-Env", "value": "production"},
		},
		"secret": secret,
	}, cmaHeaders())
	if r.Code != http.StatusCreated {
		t.Fatalf("POST webhook_definitions = %d %s", r.Code, r.Body.String())
	}
	wh := decodeBody[WebhookDefinition](t, r)
	if wh.Sys.Version != 1 || wh.Name != "CI Rebuild" {
		t.Fatalf("unexpected webhook: %+v", wh)
	}

	// Update webhook with optimistic locking check.
	r = doHostReq(t, tw, hostCMA, http.MethodPut, whBase+"/"+wh.Sys.ID, map[string]any{
		"name":   "CI Rebuild v2",
		"url":    srv.URL,
		"topics": []string{"Entry.publish", "Entry.unpublish"},
		"headers": []map[string]any{
			{"key": "X-Deploy-Env", "value": "production"},
		},
		"secret": secret,
	}, cmaHeaders("X-Contentful-Version", "99"))
	assertContentfulError(t, r, http.StatusConflict, "VersionMismatch")

	r = doHostReq(t, tw, hostCMA, http.MethodPut, whBase+"/"+wh.Sys.ID, map[string]any{
		"name":   "CI Rebuild v2",
		"url":    srv.URL,
		"topics": []string{"Entry.publish", "Entry.unpublish"},
		"headers": []map[string]any{
			{"key": "X-Deploy-Env", "value": "production"},
		},
		"secret": secret,
	}, cmaHeaders("X-Contentful-Version", "1"))
	if r.Code != http.StatusOK {
		t.Fatalf("PUT webhook = %d %s", r.Code, r.Body.String())
	}

	// Create entry (Entry.create should NOT trigger the webhook).
	entriesBase := "/spaces/web/environments/master/entries"
	r = doHostReq(t, tw, hostCMA, http.MethodPost, entriesBase, map[string]any{
		"fields": map[string]any{"title": map[string]any{"en-US": "Release Notes"}},
	}, cmaHeaders("X-Contentful-Content-Type", "post"))
	if r.Code != http.StatusCreated {
		t.Fatalf("create entry = %d", r.Code)
	}
	entry := decodeBody[Entry](t, r)

	// Publish entry -> MUST fire ContentManagement.Entry.publish webhook!
	r = doHostReq(t, tw, hostCMA, http.MethodPut, entriesBase+"/"+entry.Sys.ID+"/published", nil, cmaHeaders("X-Contentful-Version", "1"))
	if r.Code != http.StatusOK {
		t.Fatalf("publish entry = %d", r.Code)
	}

	select {
	case ev := <-ch:
		if ev.Topic != "ContentManagement.Entry.publish" {
			t.Errorf("expected topic ContentManagement.Entry.publish, got %q", ev.Topic)
		}
		if ev.WebhookName != "CI Rebuild v2" {
			t.Errorf("expected webhook name CI Rebuild v2, got %q", ev.WebhookName)
		}
		if ev.CustomHdr != "production" {
			t.Errorf("expected custom header production, got %q", ev.CustomHdr)
		}
		wantSig := saasutil.HMACSHA256Hex(secret, ev.Body)
		if ev.Signature != wantSig {
			t.Errorf("signature mismatch: got %q, want %q", ev.Signature, wantSig)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for Entry.publish webhook")
	}

	// Unpublish entry -> MUST fire ContentManagement.Entry.unpublish webhook!
	r = doHostReq(t, tw, hostCMA, http.MethodDelete, entriesBase+"/"+entry.Sys.ID+"/published", nil, cmaHeaders("X-Contentful-Version", strconv.Itoa(2)))
	if r.Code != http.StatusOK {
		t.Fatalf("unpublish entry = %d", r.Code)
	}
	select {
	case ev := <-ch:
		if ev.Topic != "ContentManagement.Entry.unpublish" {
			t.Errorf("expected topic ContentManagement.Entry.unpublish, got %q", ev.Topic)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for Entry.unpublish webhook")
	}

	// Wait briefly for async delivery log writes, then verify webhook calls endpoint.
	time.Sleep(50 * time.Millisecond)
	r = doHostReq(t, tw, hostCMA, http.MethodGet, whBase+"/"+wh.Sys.ID+"/calls", nil, cmaHeaders())
	if r.Code != http.StatusOK {
		t.Fatalf("GET webhook calls = %d", r.Code)
	}

	// Delete webhook -> 204.
	r = doHostReq(t, tw, hostCMA, http.MethodDelete, whBase+"/"+wh.Sys.ID, nil, cmaHeaders())
	if r.Code != http.StatusNoContent {
		t.Fatalf("DELETE webhook = %d", r.Code)
	}
}

func TestSeedPersistenceAndReset(t *testing.T) {
	tw, st := newTestTwin(t)

	err := tw.Seed(context.Background(), map[string]any{
		"credentials": []map[string]any{
			{"kind": "cma", "token": "CFPAT-seeded-cma", "owner": "CI Bot"},
			{"kind": "cda", "token": "seeded-cda-token", "owner": "Web Frontend"},
			{"kind": "cpa", "token": "seeded-cpa-token", "owner": "Preview App"},
		},
		"spaces": []map[string]any{
			{
				"id":   "acme-cms",
				"name": "Acme CMS",
				"environments": []map[string]any{
					{"id": "staging", "name": "Staging"},
				},
			},
		},
		"content_types": []map[string]any{
			{
				"space_id":       "acme-cms",
				"environment_id": "master",
				"id":             "landingPage",
				"name":           "Landing Page",
				"displayField":   "headline",
				"published":      true,
				"fields": []map[string]any{
					{"id": "headline", "name": "Headline", "type": "Symbol", "required": true},
				},
			},
		},
		"entries": []map[string]any{
			{
				"space_id":     "acme-cms",
				"id":           "home-pub",
				"content_type": "landingPage",
				"published":    true,
				"fields": map[string]any{
					"headline": map[string]any{"en-US": "Welcome to Acme"},
				},
			},
			{
				"space_id":     "acme-cms",
				"id":           "home-draft",
				"content_type": "landingPage",
				"published":    false,
				"fields": map[string]any{
					"headline": map[string]any{"en-US": "Upcoming Q4 Campaign"},
				},
			},
		},
		"assets": []map[string]any{
			{
				"space_id":  "acme-cms",
				"id":        "logo-pub",
				"published": true,
				"fields": map[string]any{
					"title": map[string]any{"en-US": "Acme Logo"},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Seed failed: %v", err)
	}

	// Verify persistence by constructing a fresh Twin over the same store.
	tw2 := New("simverse", st)

	// CDA with seeded token sees ONLY the 1 published entry.
	r := doHostReq(t, tw2, hostCDA, http.MethodGet, "/spaces/acme-cms/environments/master/entries?access_token=seeded-cda-token", nil, nil)
	if r.Code != http.StatusOK {
		t.Fatalf("CDA seeded entries = %d %s", r.Code, r.Body.String())
	}
	cdaRes := decodeBody[struct {
		Total int     `json:"total"`
		Items []Entry `json:"items"`
	}](t, r)
	if cdaRes.Total != 1 || cdaRes.Items[0].Sys.ID != "home-pub" {
		t.Fatalf("expected only home-pub on CDA, got %+v", cdaRes)
	}

	// CPA with seeded token sees BOTH published and draft entries.
	r = doHostReq(t, tw2, hostCPA, http.MethodGet, "/spaces/acme-cms/environments/master/entries", nil, map[string]string{
		"Authorization": "Bearer seeded-cpa-token",
	})
	if r.Code != http.StatusOK {
		t.Fatalf("CPA seeded entries = %d %s", r.Code, r.Body.String())
	}
	cpaRes := decodeBody[struct {
		Total int     `json:"total"`
		Items []Entry `json:"items"`
	}](t, r)
	if cpaRes.Total != 2 {
		t.Fatalf("expected 2 entries on CPA, got %d", cpaRes.Total)
	}

	// Reset wipes all spaces, entries, assets, and seeded custom tokens.
	if err := tw2.Reset(context.Background()); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	r = doHostReq(t, tw2, hostCMA, http.MethodGet, "/spaces", nil, map[string]string{
		"Authorization": "Bearer CFPAT-seeded-cma",
	})
	assertContentfulError(t, r, http.StatusUnauthorized, "AccessTokenInvalid")

	// Built-in default CMA token still works after Reset and sees 0 spaces.
	r = doHostReq(t, tw2, hostCMA, http.MethodGet, "/spaces", nil, cmaHeaders())
	if r.Code != http.StatusOK {
		t.Fatalf("GET /spaces after Reset = %d", r.Code)
	}
	spRes := decodeBody[struct {
		Total int     `json:"total"`
		Items []Space `json:"items"`
	}](t, r)
	if spRes.Total != 0 {
		t.Fatalf("expected 0 spaces after Reset, got %d", spRes.Total)
	}
}

package greenhouse

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time verification that Twin satisfies core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

// Twin implements the high-fidelity Greenhouse Harvest API v1 SaaS twin
// (greenhouse.<tld>, harvest.greenhouse.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

func defaultCredentials() []saasutil.Credential {
	return []saasutil.Credential{
		{
			ID:     "default-greenhouse-harvest-key",
			Kind:   saasutil.AuthKindAPIKey,
			Token:  DefaultAPIKey,
			Owner:  "Greenhouse Harvest Admin",
			Scopes: []string{"jobs", "candidates", "applications", "offers", "scheduled_interviews", "scorecards"},
		},
	}
}

// New creates a new Greenhouse SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	tld = strings.TrimSpace(tld)
	if tld == "" {
		tld = "simverse"
	}
	repo := st.NewRepository("greenhouse")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse SaaS twin name.
func (t *Twin) Name() string { return "greenhouse" }

// Hostnames returns the virtual hostnames routed to the Greenhouse twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"greenhouse." + t.tld,
		"harvest.greenhouse." + t.tld,
	}
}

// Handler returns the HTTP handler for the Greenhouse Harvest API v1 endpoints.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset clears all persisted Greenhouse records, restoring only built-in defaults.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// AuthStore exposes the twin's persistent credential store for inspection and revocation.
func (t *Twin) AuthStore() *saasutil.AuthStore {
	return t.auth
}

// WebhookDeliveries returns all recorded outbound webhook delivery attempts.
func (t *Twin) WebhookDeliveries(ctx context.Context) ([]saasutil.WebhookDelivery, error) {
	return t.webhooks.ListDeliveries(ctx)
}

// AuditLogs returns all recorded On-Behalf-Of write audit entries.
func (t *Twin) AuditLogs(ctx context.Context) ([]AuditRecord, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	recs, err := t.repo.List(ctx, kindAuditLog)
	if err != nil {
		return nil, err
	}
	out := make([]AuditRecord, 0, len(recs))
	for _, rec := range recs {
		var a AuditRecord
		if err := json.Unmarshal(rec.Payload, &a); err == nil {
			out = append(out, a)
		}
	}
	return out, nil
}

// Seed populates initial credentials, jobs, stages, candidates, notes, applications,
// offers, scheduled interviews, scorecards, and webhooks.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindAPIKey); err != nil {
		return fmt.Errorf("seed greenhouse auth: %w", err)
	}

	counters := t.loadCountersLocked(ctx)
	now := store.NowUTC()

	// 1. Seed jobs (and inline or default stages).
	if rawJobs, ok := data["jobs"]; ok && rawJobs != nil {
		var jobMaps []map[string]any
		if err := decodeInto(rawJobs, &jobMaps); err != nil {
			return fmt.Errorf("decode seed jobs: %w", err)
		}
		for _, m := range jobMaps {
			job, inlineStages := buildSeedJob(m, &counters, now)
			if err := t.repo.Put(ctx, kindJob, idKey(job.ID), job); err != nil {
				return err
			}
			for _, stg := range inlineStages {
				if err := t.repo.Put(ctx, kindJobStage, idKey(stg.ID), stg); err != nil {
					return err
				}
			}
		}
	}

	// 2. Seed explicit top-level stages.
	if rawStages, ok := data["stages"]; ok && rawStages != nil {
		var stageMaps []map[string]any
		if err := decodeInto(rawStages, &stageMaps); err != nil {
			return fmt.Errorf("decode seed stages: %w", err)
		}
		for _, m := range stageMaps {
			stg := buildSeedStage(m, 0, 0, &counters, now)
			if stg.JobID == 0 {
				continue
			}
			if err := t.repo.Put(ctx, kindJobStage, idKey(stg.ID), stg); err != nil {
				return err
			}
		}
	}

	// Ensure every seeded job without explicit stages receives default Greenhouse pipeline stages.
	if jobs, err := t.listJobsLocked(ctx); err == nil {
		for _, j := range jobs {
			existingStages, _ := t.listStagesForJobLocked(ctx, j.ID)
			if len(existingStages) == 0 {
				for _, stg := range buildDefaultStages(j.ID, &counters, now) {
					if err := t.repo.Put(ctx, kindJobStage, idKey(stg.ID), stg); err != nil {
						return err
					}
				}
			}
		}
	}

	// 3. Seed candidates.
	if rawCands, ok := data["candidates"]; ok && rawCands != nil {
		var candMaps []map[string]any
		if err := decodeInto(rawCands, &candMaps); err != nil {
			return fmt.Errorf("decode seed candidates: %w", err)
		}
		for _, m := range candMaps {
			cand := buildSeedCandidate(m, &counters, now)
			if err := t.repo.Put(ctx, kindCandidate, idKey(cand.ID), cand); err != nil {
				return err
			}
		}
	}

	// 4. Seed activity notes (supports "notes" or "activity_notes").
	for _, key := range []string{"notes", "activity_notes"} {
		if rawNotes, ok := data[key]; ok && rawNotes != nil {
			var noteMaps []map[string]any
			if err := decodeInto(rawNotes, &noteMaps); err != nil {
				return fmt.Errorf("decode seed %s: %w", key, err)
			}
			for _, m := range noteMaps {
				note := buildSeedNote(m, &counters, now)
				if err := t.repo.Put(ctx, kindActivityNote, idKey(note.ID), note); err != nil {
					return err
				}
			}
		}
	}

	// 5. Seed applications.
	if rawApps, ok := data["applications"]; ok && rawApps != nil {
		var appMaps []map[string]any
		if err := decodeInto(rawApps, &appMaps); err != nil {
			return fmt.Errorf("decode seed applications: %w", err)
		}
		for _, m := range appMaps {
			app := t.buildSeedApplicationLocked(ctx, m, &counters, now)
			if err := t.repo.Put(ctx, kindApplication, idKey(app.ID), app); err != nil {
				return err
			}
		}
	}

	// 6. Seed offers.
	if rawOffers, ok := data["offers"]; ok && rawOffers != nil {
		var offerMaps []map[string]any
		if err := decodeInto(rawOffers, &offerMaps); err != nil {
			return fmt.Errorf("decode seed offers: %w", err)
		}
		for _, m := range offerMaps {
			off := buildSeedOffer(m, &counters, now)
			if err := t.repo.Put(ctx, kindOffer, idKey(off.ID), off); err != nil {
				return err
			}
		}
	}

	// 7. Seed scheduled interviews.
	if rawIV, ok := data["scheduled_interviews"]; ok && rawIV != nil {
		var ivMaps []map[string]any
		if err := decodeInto(rawIV, &ivMaps); err != nil {
			return fmt.Errorf("decode seed scheduled_interviews: %w", err)
		}
		for _, m := range ivMaps {
			iv := buildSeedScheduledInterview(m, &counters, now)
			if err := t.repo.Put(ctx, kindScheduledInterview, idKey(iv.ID), iv); err != nil {
				return err
			}
		}
	}

	// 8. Seed scorecards.
	if rawSC, ok := data["scorecards"]; ok && rawSC != nil {
		var scMaps []map[string]any
		if err := decodeInto(rawSC, &scMaps); err != nil {
			return fmt.Errorf("decode seed scorecards: %w", err)
		}
		for _, m := range scMaps {
			sc := buildSeedScorecard(m, &counters, now)
			if err := t.repo.Put(ctx, kindScorecard, idKey(sc.ID), sc); err != nil {
				return err
			}
		}
	}

	// 9. Seed webhooks.
	if rawWH, ok := data["webhooks"]; ok && rawWH != nil {
		var whMaps []map[string]any
		if err := decodeInto(rawWH, &whMaps); err != nil {
			return fmt.Errorf("decode seed webhooks: %w", err)
		}
		for _, m := range whMaps {
			wh := buildSeedWebhook(m, &counters, now)
			if err := t.repo.Put(ctx, kindWebhook, wh.ID, wh); err != nil {
				return err
			}
		}
	}

	return t.saveCountersLocked(ctx, counters)
}

func (t *Twin) loadCountersLocked(ctx context.Context) Counters {
	var c Counters
	if err := t.repo.Get(ctx, kindCounters, "default", &c); err != nil {
		return defaultCounters()
	}
	def := defaultCounters()
	if c.NextJobID == 0 {
		c.NextJobID = def.NextJobID
	}
	if c.NextStageID == 0 {
		c.NextStageID = def.NextStageID
	}
	if c.NextOpeningID == 0 {
		c.NextOpeningID = def.NextOpeningID
	}
	if c.NextCandidateID == 0 {
		c.NextCandidateID = def.NextCandidateID
	}
	if c.NextNoteID == 0 {
		c.NextNoteID = def.NextNoteID
	}
	if c.NextApplicationID == 0 {
		c.NextApplicationID = def.NextApplicationID
	}
	if c.NextOfferID == 0 {
		c.NextOfferID = def.NextOfferID
	}
	if c.NextScheduledInterviewID == 0 {
		c.NextScheduledInterviewID = def.NextScheduledInterviewID
	}
	if c.NextScorecardID == 0 {
		c.NextScorecardID = def.NextScorecardID
	}
	if c.NextWebhookID == 0 {
		c.NextWebhookID = def.NextWebhookID
	}
	return c
}

func (t *Twin) saveCountersLocked(ctx context.Context, c Counters) error {
	return t.repo.Put(ctx, kindCounters, "default", c)
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	// Unauthenticated health probe only for / and /health.
	if r.Method == http.MethodGet && (path == "/" || path == "/health") {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"service":     "simverse-greenhouse",
			"status":      "ok",
			"api_version": "v1",
		})
		return
	}

	if !strings.HasPrefix(path, "/v1/") && path != "/v1" {
		writeGreenhouseError(w, http.StatusNotFound, "Not found")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if _, ok := t.authenticate(r); !ok {
		writeAuthError(w)
		return
	}

	rel := strings.TrimPrefix(path, "/v1")
	t.routeAPIv1(w, r, rel)
}

// authenticate enforces Greenhouse Harvest API v1's documented HTTP Basic Auth ONLY:
// <api_key>: (API key as username, empty password). Bearer and all other schemes are rejected with 401.
func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, bool) {
	scheme, _ := saasutil.ParseAuthHeader(r)
	if !strings.EqualFold(scheme, "Basic") {
		return saasutil.Credential{}, false
	}

	user, pass, ok := saasutil.ExtractBasic(r)
	if !ok || strings.TrimSpace(user) == "" || pass != "" {
		return saasutil.Credential{}, false
	}

	creds, err := t.auth.ListEffective(r.Context())
	if err != nil {
		return saasutil.Credential{}, false
	}

	for _, c := range creds {
		if c.Kind == saasutil.AuthKindOAuthClient || c.Kind == saasutil.AuthKindOAuthRefresh {
			continue
		}
		matched := false
		switch {
		case c.Token != "" && c.Token == user:
			matched = true
		case c.Key != "" && c.Key == user:
			matched = true
		case c.Username != "" && c.Password == "" && c.Username == user:
			matched = true
		}
		if matched {
			if c.Revoked || c.IsExpired() {
				return c, false
			}
			return c, true
		}
	}
	return saasutil.Credential{}, false
}

func writeAuthError(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="Greenhouse Harvest API"`)
	saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]string{
		"message": "Invalid Basic Auth credentials",
	})
}

func writeGreenhouseError(w http.ResponseWriter, status int, msg string, errs ...FieldError) {
	if msg == "" {
		msg = http.StatusText(status)
	}
	resp := ErrorResponse{
		Message: msg,
	}
	if len(errs) > 0 {
		resp.Errors = errs
	}
	saasutil.WriteJSON(w, status, resp)
}

// parseOnBehalfOf extracts the optional numeric Greenhouse user ID from the On-Behalf-Of header.
func parseOnBehalfOf(r *http.Request) (*int64, error) {
	raw := strings.TrimSpace(r.Header.Get("On-Behalf-Of"))
	if raw == "" {
		return nil, nil
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return nil, fmt.Errorf("On-Behalf-Of header must be a positive integer user ID")
	}
	return &id, nil
}

func (t *Twin) recordAuditLocked(ctx context.Context, r *http.Request, onBehalfOf *int64, resource, resourceID string) {
	if onBehalfOf == nil {
		return
	}
	rec := AuditRecord{
		ID:         store.NewUUIDv7(),
		Method:     r.Method,
		Path:       r.URL.Path,
		OnBehalfOf: *onBehalfOf,
		Resource:   resource,
		ResourceID: resourceID,
		Timestamp:  store.NowUTC(),
	}
	_ = t.repo.Put(ctx, kindAuditLog, rec.ID, rec)
}

func (t *Twin) routeAPIv1(w http.ResponseWriter, r *http.Request, rel string) {
	trimmed := strings.Trim(rel, "/")
	if trimmed == "" {
		writeGreenhouseError(w, http.StatusNotFound, "Not found")
		return
	}
	parts := strings.Split(trimmed, "/")

	switch parts[0] {
	case "jobs":
		t.routeJobs(w, r, parts[1:])
	case "candidates":
		t.routeCandidates(w, r, parts[1:])
	case "applications":
		t.routeApplications(w, r, parts[1:])
	case "offers":
		t.routeOffers(w, r, parts[1:])
	case "scheduled_interviews":
		t.routeScheduledInterviews(w, r, parts[1:])
	case "scorecards":
		t.routeScorecards(w, r, parts[1:])
	case "webhooks":
		t.routeWebhooks(w, r, parts[1:])
	default:
		writeGreenhouseError(w, http.StatusNotFound, fmt.Sprintf("Endpoint %s not found", r.URL.Path))
	}
}

// parsePathID parses a numeric Greenhouse resource ID from a path segment.
func parsePathID(raw string) (int64, bool) {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

// paginateHarvest applies Greenhouse Harvest API page/per_page query pagination (1-based page,
// default per_page=100, max=500) and sets the Link header when a next page exists.
func paginateHarvest[T any](w http.ResponseWriter, r *http.Request, items []T) []T {
	perPage := saasutil.IntQuery(r, "per_page", 100, 500)
	if perPage <= 0 {
		perPage = 100
	}
	page := saasutil.IntQuery(r, "page", 1, 100000)
	if page <= 0 {
		page = 1
	}
	offset := (page - 1) * perPage
	paged, hasMore := saasutil.PaginateSlice(items, offset, perPage)
	if hasMore {
		q := r.URL.Query()
		q.Set("page", strconv.Itoa(page+1))
		q.Set("per_page", strconv.Itoa(perPage))
		scheme := "https"
		host := strings.TrimSpace(r.Host)
		if host == "" {
			host = "harvest.greenhouse.simverse"
		}
		nextURL := fmt.Sprintf("%s://%s%s?%s", scheme, host, r.URL.Path, q.Encode())
		w.Header().Set("Link", fmt.Sprintf(`<%s>; rel="next"`, nextURL))
	}
	return paged
}

// matchTimeFilter evaluates optional RFC3339 before/after query bounds against a timestamp string.
func matchTimeFilter(ts, afterStr, beforeStr string) bool {
	if afterStr == "" && beforeStr == "" {
		return true
	}
	tVal, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return true
	}
	if afterStr != "" {
		if after, err := time.Parse(time.RFC3339, afterStr); err == nil && !tVal.After(after) {
			return false
		}
	}
	if beforeStr != "" {
		if before, err := time.Parse(time.RFC3339, beforeStr); err == nil && !tVal.Before(before) {
			return false
		}
	}
	return true
}

// Persistence helpers (caller holds t.mu).

func (t *Twin) listJobsLocked(ctx context.Context) ([]Job, error) {
	recs, err := t.repo.List(ctx, kindJob)
	if err != nil {
		return nil, err
	}
	out := make([]Job, 0, len(recs))
	for _, rec := range recs {
		var j Job
		if err := json.Unmarshal(rec.Payload, &j); err == nil {
			normalizeJob(&j)
			out = append(out, j)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) getJobLocked(ctx context.Context, id int64) (Job, error) {
	var j Job
	err := t.repo.Get(ctx, kindJob, idKey(id), &j)
	if err == nil {
		normalizeJob(&j)
	}
	return j, err
}

func (t *Twin) listStagesForJobLocked(ctx context.Context, jobID int64) ([]JobStage, error) {
	recs, err := t.repo.List(ctx, kindJobStage)
	if err != nil {
		return nil, err
	}
	out := make([]JobStage, 0)
	for _, rec := range recs {
		var s JobStage
		if err := json.Unmarshal(rec.Payload, &s); err == nil && s.JobID == jobID {
			if s.Interviews == nil {
				s.Interviews = []StageInterview{}
			}
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (t *Twin) getStageLocked(ctx context.Context, id int64) (JobStage, error) {
	var s JobStage
	err := t.repo.Get(ctx, kindJobStage, idKey(id), &s)
	if err == nil && s.Interviews == nil {
		s.Interviews = []StageInterview{}
	}
	return s, err
}

func (t *Twin) listCandidatesLocked(ctx context.Context) ([]Candidate, error) {
	recs, err := t.repo.List(ctx, kindCandidate)
	if err != nil {
		return nil, err
	}
	out := make([]Candidate, 0, len(recs))
	for _, rec := range recs {
		var c Candidate
		if err := json.Unmarshal(rec.Payload, &c); err == nil {
			normalizeCandidate(&c)
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) getCandidateLocked(ctx context.Context, id int64) (Candidate, error) {
	var c Candidate
	err := t.repo.Get(ctx, kindCandidate, idKey(id), &c)
	if err == nil {
		normalizeCandidate(&c)
	}
	return c, err
}

func (t *Twin) listNotesForCandidateLocked(ctx context.Context, candidateID int64) ([]ActivityNote, error) {
	recs, err := t.repo.List(ctx, kindActivityNote)
	if err != nil {
		return nil, err
	}
	out := make([]ActivityNote, 0)
	for _, rec := range recs {
		var n ActivityNote
		if err := json.Unmarshal(rec.Payload, &n); err == nil && n.CandidateID == candidateID {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) listApplicationsLocked(ctx context.Context) ([]Application, error) {
	recs, err := t.repo.List(ctx, kindApplication)
	if err != nil {
		return nil, err
	}
	out := make([]Application, 0, len(recs))
	for _, rec := range recs {
		var a Application
		if err := json.Unmarshal(rec.Payload, &a); err == nil {
			normalizeApplication(&a)
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) getApplicationLocked(ctx context.Context, id int64) (Application, error) {
	var a Application
	err := t.repo.Get(ctx, kindApplication, idKey(id), &a)
	if err == nil {
		normalizeApplication(&a)
	}
	return a, err
}

func (t *Twin) listOffersLocked(ctx context.Context) ([]Offer, error) {
	recs, err := t.repo.List(ctx, kindOffer)
	if err != nil {
		return nil, err
	}
	out := make([]Offer, 0, len(recs))
	for _, rec := range recs {
		var o Offer
		if err := json.Unmarshal(rec.Payload, &o); err == nil {
			out = append(out, o)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) getOfferLocked(ctx context.Context, id int64) (Offer, error) {
	var o Offer
	err := t.repo.Get(ctx, kindOffer, idKey(id), &o)
	return o, err
}

func (t *Twin) listScheduledInterviewsLocked(ctx context.Context) ([]ScheduledInterview, error) {
	recs, err := t.repo.List(ctx, kindScheduledInterview)
	if err != nil {
		return nil, err
	}
	out := make([]ScheduledInterview, 0, len(recs))
	for _, rec := range recs {
		var iv ScheduledInterview
		if err := json.Unmarshal(rec.Payload, &iv); err == nil {
			if iv.Interviewers == nil {
				iv.Interviewers = []Interviewer{}
			}
			out = append(out, iv)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) getScheduledInterviewLocked(ctx context.Context, id int64) (ScheduledInterview, error) {
	var iv ScheduledInterview
	err := t.repo.Get(ctx, kindScheduledInterview, idKey(id), &iv)
	if err == nil && iv.Interviewers == nil {
		iv.Interviewers = []Interviewer{}
	}
	return iv, err
}

func (t *Twin) listScorecardsLocked(ctx context.Context) ([]Scorecard, error) {
	recs, err := t.repo.List(ctx, kindScorecard)
	if err != nil {
		return nil, err
	}
	out := make([]Scorecard, 0, len(recs))
	for _, rec := range recs {
		var sc Scorecard
		if err := json.Unmarshal(rec.Payload, &sc); err == nil {
			if sc.Attributes == nil {
				sc.Attributes = []ScorecardAttribute{}
			}
			if sc.Questions == nil {
				sc.Questions = []ScorecardQuestion{}
			}
			out = append(out, sc)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (t *Twin) getScorecardLocked(ctx context.Context, id int64) (Scorecard, error) {
	var sc Scorecard
	err := t.repo.Get(ctx, kindScorecard, idKey(id), &sc)
	if err == nil {
		if sc.Attributes == nil {
			sc.Attributes = []ScorecardAttribute{}
		}
		if sc.Questions == nil {
			sc.Questions = []ScorecardQuestion{}
		}
	}
	return sc, err
}

func (t *Twin) listWebhooksLocked(ctx context.Context) ([]Webhook, error) {
	recs, err := t.repo.List(ctx, kindWebhook)
	if err != nil {
		return nil, err
	}
	out := make([]Webhook, 0, len(recs))
	for _, rec := range recs {
		var wh Webhook
		if err := json.Unmarshal(rec.Payload, &wh); err == nil {
			out = append(out, wh)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

package greenhouse

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func buildSeedOffer(m map[string]any, counters *Counters, now string) Offer {
	id, ok := int64FromAny(m["id"])
	if !ok || id <= 0 {
		id = counters.NextOfferID
		counters.NextOfferID++
	} else if id >= counters.NextOfferID {
		counters.NextOfferID = id + 1
	}

	version := 1
	if v, ok := int64FromAny(m["version"]); ok && v > 0 {
		version = int(v)
	}
	appID, _ := int64FromAny(m["application_id"])
	jobID, _ := int64FromAny(m["job_id"])
	candID, _ := int64FromAny(m["candidate_id"])

	status := strings.ToLower(stringFromAny(m["status"]))
	if status == "" {
		status = "unresolved"
	}

	createdAt := stringFromAny(m["created_at"])
	if createdAt == "" {
		createdAt = now
	}
	updatedAt := stringFromAny(m["updated_at"])
	if updatedAt == "" {
		updatedAt = createdAt
	}

	off := Offer{
		ID:            id,
		Version:       version,
		ApplicationID: appID,
		JobID:         jobID,
		CandidateID:   candID,
		CreatedAt:     createdAt,
		UpdatedAt:     updatedAt,
		Status:        status,
	}
	if s := stringFromAny(m["sent_at"]); s != "" {
		off.SentAt = strPtr(s)
	}
	if s := stringFromAny(m["resolved_at"]); s != "" {
		off.ResolvedAt = strPtr(s)
	}
	if s := stringFromAny(m["starts_at"]); s != "" {
		off.StartsAt = strPtr(s)
	}
	if rawOp, ok := m["opening"]; ok && rawOp != nil {
		var op JobOpening
		if err := decodeInto(rawOp, &op); err == nil {
			off.Opening = &op
		}
	}
	if cf, ok := m["custom_fields"].(map[string]any); ok {
		off.CustomFields = cf
	}
	if kcf, ok := m["keyed_custom_fields"].(map[string]any); ok {
		off.KeyedCustomFields = kcf
	}
	if uid, ok := int64FromAny(m["created_by_user_id"]); ok && uid > 0 {
		off.CreatedByUserID = int64Ptr(uid)
	}
	if uid, ok := int64FromAny(m["updated_by_user_id"]); ok && uid > 0 {
		off.UpdatedByUserID = int64Ptr(uid)
	}
	return off
}

func parseInterviewTime(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		if dt := stringFromAny(x["date_time"]); dt != "" {
			return dt
		}
		if dt := stringFromAny(x["date"]); dt != "" {
			return dt
		}
	}
	return ""
}

func buildSeedScheduledInterview(m map[string]any, counters *Counters, now string) ScheduledInterview {
	id, ok := int64FromAny(m["id"])
	if !ok || id <= 0 {
		id = counters.NextScheduledInterviewID
		counters.NextScheduledInterviewID++
	} else if id >= counters.NextScheduledInterviewID {
		counters.NextScheduledInterviewID = id + 1
	}

	appID, _ := int64FromAny(m["application_id"])
	status := strings.ToLower(stringFromAny(m["status"]))
	if status == "" {
		status = "scheduled"
	}
	createdAt := stringFromAny(m["created_at"])
	if createdAt == "" {
		createdAt = now
	}
	updatedAt := stringFromAny(m["updated_at"])
	if updatedAt == "" {
		updatedAt = createdAt
	}

	iv := ScheduledInterview{
		ID:                   id,
		ApplicationID:        appID,
		ExternalEventID:      stringFromAny(m["external_event_id"]),
		Start:                InterviewTime{DateTime: parseInterviewTime(m["start"])},
		End:                  InterviewTime{DateTime: parseInterviewTime(m["end"])},
		Location:             stringFromAny(m["location"]),
		VideoConferencingURL: stringFromAny(m["video_conferencing_url"]),
		Status:               status,
		CreatedAt:            createdAt,
		UpdatedAt:            updatedAt,
		Interviewers:         []Interviewer{},
	}

	if rawInt, ok := m["interview"]; ok && rawInt != nil {
		var ref IDName
		if err := decodeInto(rawInt, &ref); err == nil && (ref.ID != 0 || ref.Name != "") {
			iv.Interview = &ref
		}
	} else if intID, ok := int64FromAny(m["interview_id"]); ok && intID > 0 {
		iv.Interview = &IDName{ID: intID, Name: "Interview " + strconv.FormatInt(intID, 10)}
	}
	if rawOrg, ok := m["organizer"]; ok && rawOrg != nil {
		var org UserRef
		if err := decodeInto(rawOrg, &org); err == nil && (org.ID != 0 || org.Name != "") {
			iv.Organizer = &org
		}
	}
	if rawIVs, ok := m["interviewers"]; ok && rawIVs != nil {
		_ = decodeInto(rawIVs, &iv.Interviewers)
	}
	if iv.Interviewers == nil {
		iv.Interviewers = []Interviewer{}
	}
	if uid, ok := int64FromAny(m["created_by_user_id"]); ok && uid > 0 {
		iv.CreatedByUserID = int64Ptr(uid)
	}
	if uid, ok := int64FromAny(m["updated_by_user_id"]); ok && uid > 0 {
		iv.UpdatedByUserID = int64Ptr(uid)
	}
	return iv
}

func buildSeedScorecard(m map[string]any, counters *Counters, now string) Scorecard {
	id, ok := int64FromAny(m["id"])
	if !ok || id <= 0 {
		id = counters.NextScorecardID
		counters.NextScorecardID++
	} else if id >= counters.NextScorecardID {
		counters.NextScorecardID = id + 1
	}

	candID, _ := int64FromAny(m["candidate_id"])
	appID, _ := int64FromAny(m["application_id"])
	createdAt := stringFromAny(m["created_at"])
	if createdAt == "" {
		createdAt = now
	}
	updatedAt := stringFromAny(m["updated_at"])
	if updatedAt == "" {
		updatedAt = createdAt
	}
	rec := strings.ToLower(stringFromAny(m["overall_recommendation"]))
	if rec == "" {
		rec = "no_decision"
	}

	sc := Scorecard{
		ID:                    id,
		CreatedAt:             createdAt,
		UpdatedAt:             updatedAt,
		Interview:             stringFromAny(m["interview"]),
		CandidateID:           candID,
		ApplicationID:         appID,
		InterviewedAt:         stringFromAny(m["interviewed_at"]),
		SubmittedAt:           stringFromAny(m["submitted_at"]),
		OverallRecommendation: rec,
		Attributes:            []ScorecardAttribute{},
		Questions:             []ScorecardQuestion{},
	}
	if rawStep, ok := m["interview_step"]; ok && rawStep != nil {
		var step IDName
		if err := decodeInto(rawStep, &step); err == nil && (step.ID != 0 || step.Name != "") {
			sc.InterviewStep = &step
		}
	}
	if rawSub, ok := m["submitted_by"]; ok && rawSub != nil {
		var u UserRef
		if err := decodeInto(rawSub, &u); err == nil {
			sc.SubmittedBy = &u
		}
	}
	if rawInt, ok := m["interviewer"]; ok && rawInt != nil {
		var u UserRef
		if err := decodeInto(rawInt, &u); err == nil {
			sc.Interviewer = &u
		}
	}
	if rawAttr, ok := m["attributes"]; ok && rawAttr != nil {
		_ = decodeInto(rawAttr, &sc.Attributes)
	}
	if rawQ, ok := m["questions"]; ok && rawQ != nil {
		_ = decodeInto(rawQ, &sc.Questions)
	}
	if sc.Attributes == nil {
		sc.Attributes = []ScorecardAttribute{}
	}
	if sc.Questions == nil {
		sc.Questions = []ScorecardQuestion{}
	}
	return sc
}

// Offers routes: GET /v1/offers, GET/PATCH /v1/offers/{id}

func (t *Twin) routeOffers(w http.ResponseWriter, r *http.Request, parts []string) {
	if len(parts) == 0 {
		if r.Method != http.MethodGet {
			writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		t.handleListOffers(w, r)
		return
	}

	offerID, ok := parsePathID(parts[0])
	if !ok {
		writeGreenhouseError(w, http.StatusNotFound, "Offer not found")
		return
	}

	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.handleGetOffer(w, r, offerID)
		case http.MethodPatch:
			t.handleUpdateOffer(w, r, offerID)
		default:
			writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	writeGreenhouseError(w, http.StatusNotFound, "Not found")
}

func (t *Twin) handleListOffers(w http.ResponseWriter, r *http.Request) {
	offers, err := t.listOffersLocked(r.Context())
	if err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to load offers")
		return
	}

	q := r.URL.Query()
	appFilter, hasApp := int64FromAny(q.Get("application_id"))
	statusFilter := strings.ToLower(strings.TrimSpace(q.Get("status")))
	createdAfter := strings.TrimSpace(q.Get("created_after"))
	createdBefore := strings.TrimSpace(q.Get("created_before"))

	filtered := make([]Offer, 0, len(offers))
	for _, o := range offers {
		if hasApp && o.ApplicationID != appFilter {
			continue
		}
		if statusFilter != "" && !strings.EqualFold(o.Status, statusFilter) {
			continue
		}
		if !matchTimeFilter(o.CreatedAt, createdAfter, createdBefore) {
			continue
		}
		filtered = append(filtered, o)
	}

	saasutil.WriteJSON(w, http.StatusOK, paginateHarvest(w, r, filtered))
}

func (t *Twin) handleListApplicationOffers(w http.ResponseWriter, r *http.Request, appID int64) {
	if _, err := t.getApplicationLocked(r.Context(), appID); err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Application not found")
		return
	}
	offers, err := t.listOffersLocked(r.Context())
	if err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to load offers")
		return
	}
	filtered := make([]Offer, 0)
	for _, o := range offers {
		if o.ApplicationID == appID {
			filtered = append(filtered, o)
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, paginateHarvest(w, r, filtered))
}

func (t *Twin) handleGetOffer(w http.ResponseWriter, r *http.Request, offerID int64) {
	off, err := t.getOfferLocked(r.Context(), offerID)
	if err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Offer not found")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, off)
}

func (t *Twin) handleUpdateOffer(w http.ResponseWriter, r *http.Request, offerID int64) {
	onBehalfOf, err := parseOnBehalfOf(r)
	if err != nil {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	off, err := t.getOfferLocked(r.Context(), offerID)
	if err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Offer not found")
		return
	}

	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGreenhouseError(w, http.StatusBadRequest, "Malformed JSON body")
		return
	}

	now := store.NowUTC()
	if v, ok := body["status"]; ok {
		st := strings.ToLower(stringFromAny(v))
		if st != "unresolved" && st != "accepted" && st != "rejected" && st != "deprecated" {
			writeGreenhouseError(w, http.StatusUnprocessableEntity, "Invalid parameters", FieldError{
				Message: "status must be one of: unresolved, accepted, rejected, deprecated",
				Field:   "status",
			})
			return
		}
		off.Status = st
		if (st == "accepted" || st == "rejected") && off.ResolvedAt == nil {
			off.ResolvedAt = strPtr(now)
		}
	}
	if v, ok := body["starts_at"]; ok {
		if s := stringFromAny(v); s != "" {
			off.StartsAt = strPtr(s)
		} else {
			off.StartsAt = nil
		}
	}
	if v, ok := body["sent_at"]; ok {
		if s := stringFromAny(v); s != "" {
			off.SentAt = strPtr(s)
		} else {
			off.SentAt = nil
		}
	}
	if v, ok := body["resolved_at"]; ok {
		if s := stringFromAny(v); s != "" {
			off.ResolvedAt = strPtr(s)
		} else {
			off.ResolvedAt = nil
		}
	}
	if v, ok := body["version"]; ok {
		if ver, ok := int64FromAny(v); ok && ver > 0 {
			off.Version = int(ver)
		}
	}
	if cf, ok := body["custom_fields"].(map[string]any); ok {
		off.CustomFields = cf
	}
	if kcf, ok := body["keyed_custom_fields"].(map[string]any); ok {
		off.KeyedCustomFields = kcf
	}

	off.UpdatedAt = now
	if onBehalfOf != nil {
		off.UpdatedByUserID = onBehalfOf
	}

	if err := t.repo.Put(r.Context(), kindOffer, idKey(off.ID), off); err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to update offer")
		return
	}

	t.recordAuditLocked(r.Context(), r, onBehalfOf, "offer", strconv.FormatInt(off.ID, 10))
	t.dispatchWebhookLocked(r.Context(), "offer_updated", map[string]any{"offer": off})
	saasutil.WriteJSON(w, http.StatusOK, off)
}

// Scheduled Interviews routes: GET/POST /v1/scheduled_interviews, GET/PATCH/DELETE /v1/scheduled_interviews/{id}

func (t *Twin) routeScheduledInterviews(w http.ResponseWriter, r *http.Request, parts []string) {
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListScheduledInterviews(w, r)
		case http.MethodPost:
			t.handleCreateScheduledInterview(w, r)
		default:
			writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	ivID, ok := parsePathID(parts[0])
	if !ok {
		writeGreenhouseError(w, http.StatusNotFound, "Scheduled interview not found")
		return
	}

	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.handleGetScheduledInterview(w, r, ivID)
		case http.MethodPatch:
			t.handleUpdateScheduledInterview(w, r, ivID)
		case http.MethodDelete:
			t.handleDeleteScheduledInterview(w, r, ivID)
		default:
			writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	writeGreenhouseError(w, http.StatusNotFound, "Not found")
}

func (t *Twin) handleListScheduledInterviews(w http.ResponseWriter, r *http.Request) {
	ivs, err := t.listScheduledInterviewsLocked(r.Context())
	if err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to load scheduled interviews")
		return
	}

	q := r.URL.Query()
	appFilter, hasApp := int64FromAny(q.Get("application_id"))
	startsAfter := strings.TrimSpace(q.Get("starts_after"))
	endsBefore := strings.TrimSpace(q.Get("ends_before"))
	createdAfter := strings.TrimSpace(q.Get("created_after"))
	updatedAfter := strings.TrimSpace(q.Get("updated_after"))

	filtered := make([]ScheduledInterview, 0, len(ivs))
	for _, iv := range ivs {
		if hasApp && iv.ApplicationID != appFilter {
			continue
		}
		if startsAfter != "" && !matchTimeFilter(iv.Start.DateTime, startsAfter, "") {
			continue
		}
		if endsBefore != "" && !matchTimeFilter(iv.End.DateTime, "", endsBefore) {
			continue
		}
		if !matchTimeFilter(iv.CreatedAt, createdAfter, "") {
			continue
		}
		if !matchTimeFilter(iv.UpdatedAt, updatedAfter, "") {
			continue
		}
		filtered = append(filtered, iv)
	}

	saasutil.WriteJSON(w, http.StatusOK, paginateHarvest(w, r, filtered))
}

func (t *Twin) handleListApplicationScheduledInterviews(w http.ResponseWriter, r *http.Request, appID int64) {
	if _, err := t.getApplicationLocked(r.Context(), appID); err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Application not found")
		return
	}
	ivs, err := t.listScheduledInterviewsLocked(r.Context())
	if err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to load scheduled interviews")
		return
	}
	filtered := make([]ScheduledInterview, 0)
	for _, iv := range ivs {
		if iv.ApplicationID == appID {
			filtered = append(filtered, iv)
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, paginateHarvest(w, r, filtered))
}

func (t *Twin) handleCreateScheduledInterview(w http.ResponseWriter, r *http.Request) {
	onBehalfOf, err := parseOnBehalfOf(r)
	if err != nil {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGreenhouseError(w, http.StatusBadRequest, "Malformed JSON body")
		return
	}

	appID, ok := int64FromAny(body["application_id"])
	if !ok || appID <= 0 {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, "Invalid parameters", FieldError{
			Message: "application_id is required",
			Field:   "application_id",
		})
		return
	}
	app, err := t.getApplicationLocked(r.Context(), appID)
	if err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Application not found")
		return
	}

	startStr := parseInterviewTime(body["start"])
	endStr := parseInterviewTime(body["end"])
	if startStr == "" || endStr == "" {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, "Invalid parameters", FieldError{
			Message: "start and end timestamps are required",
			Field:   "start",
		})
		return
	}

	counters := t.loadCountersLocked(r.Context())
	now := store.NowUTC()
	iv := buildSeedScheduledInterview(body, &counters, now)
	if onBehalfOf != nil {
		iv.CreatedByUserID = onBehalfOf
		iv.UpdatedByUserID = onBehalfOf
	}

	if err := t.repo.Put(r.Context(), kindScheduledInterview, idKey(iv.ID), iv); err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to save scheduled interview")
		return
	}

	app.LastActivityAt = now
	_ = t.repo.Put(r.Context(), kindApplication, idKey(app.ID), app)
	t.touchCandidateActivityLocked(r.Context(), app.CandidateID, now)
	_ = t.saveCountersLocked(r.Context(), counters)

	t.recordAuditLocked(r.Context(), r, onBehalfOf, "scheduled_interview", strconv.FormatInt(iv.ID, 10))
	saasutil.WriteJSON(w, http.StatusCreated, iv)
}

func (t *Twin) handleGetScheduledInterview(w http.ResponseWriter, r *http.Request, ivID int64) {
	iv, err := t.getScheduledInterviewLocked(r.Context(), ivID)
	if err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Scheduled interview not found")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, iv)
}

func (t *Twin) handleUpdateScheduledInterview(w http.ResponseWriter, r *http.Request, ivID int64) {
	onBehalfOf, err := parseOnBehalfOf(r)
	if err != nil {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	iv, err := t.getScheduledInterviewLocked(r.Context(), ivID)
	if err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Scheduled interview not found")
		return
	}

	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGreenhouseError(w, http.StatusBadRequest, "Malformed JSON body")
		return
	}

	if s := parseInterviewTime(body["start"]); s != "" {
		iv.Start = InterviewTime{DateTime: s}
	}
	if e := parseInterviewTime(body["end"]); e != "" {
		iv.End = InterviewTime{DateTime: e}
	}
	if v, ok := body["location"]; ok {
		iv.Location = stringFromAny(v)
	}
	if v, ok := body["video_conferencing_url"]; ok {
		iv.VideoConferencingURL = stringFromAny(v)
	}
	if v, ok := body["status"]; ok {
		st := strings.ToLower(stringFromAny(v))
		if st != "scheduled" && st != "awaiting_feedback" && st != "complete" {
			writeGreenhouseError(w, http.StatusUnprocessableEntity, "Invalid parameters", FieldError{
				Message: "status must be one of: scheduled, awaiting_feedback, complete",
				Field:   "status",
			})
			return
		}
		iv.Status = st
	}
	if rawIVs, ok := body["interviewers"]; ok && rawIVs != nil {
		var list []Interviewer
		if err := decodeInto(rawIVs, &list); err == nil {
			iv.Interviewers = list
		}
	}

	iv.UpdatedAt = store.NowUTC()
	if onBehalfOf != nil {
		iv.UpdatedByUserID = onBehalfOf
	}
	if err := t.repo.Put(r.Context(), kindScheduledInterview, idKey(iv.ID), iv); err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to update scheduled interview")
		return
	}
	t.recordAuditLocked(r.Context(), r, onBehalfOf, "scheduled_interview", strconv.FormatInt(iv.ID, 10))
	saasutil.WriteJSON(w, http.StatusOK, iv)
}

func (t *Twin) handleDeleteScheduledInterview(w http.ResponseWriter, r *http.Request, ivID int64) {
	onBehalfOf, err := parseOnBehalfOf(r)
	if err != nil {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if _, err := t.getScheduledInterviewLocked(r.Context(), ivID); err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Scheduled interview not found")
		return
	}
	if _, err := t.repo.Delete(r.Context(), kindScheduledInterview, idKey(ivID)); err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to delete scheduled interview")
		return
	}
	t.recordAuditLocked(r.Context(), r, onBehalfOf, "scheduled_interview", strconv.FormatInt(ivID, 10))
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"message": "Scheduled interview deleted"})
}

// Scorecards routes: GET /v1/scorecards, GET /v1/scorecards/{id}, GET /v1/applications/{id}/scorecards

func (t *Twin) routeScorecards(w http.ResponseWriter, r *http.Request, parts []string) {
	if r.Method != http.MethodGet {
		writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	if len(parts) == 0 {
		t.handleListScorecards(w, r)
		return
	}

	if len(parts) == 1 {
		scID, ok := parsePathID(parts[0])
		if !ok {
			writeGreenhouseError(w, http.StatusNotFound, "Scorecard not found")
			return
		}
		sc, err := t.getScorecardLocked(r.Context(), scID)
		if err != nil {
			writeGreenhouseError(w, http.StatusNotFound, "Scorecard not found")
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, sc)
		return
	}

	writeGreenhouseError(w, http.StatusNotFound, "Not found")
}

func (t *Twin) handleListScorecards(w http.ResponseWriter, r *http.Request) {
	scs, err := t.listScorecardsLocked(r.Context())
	if err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to load scorecards")
		return
	}

	q := r.URL.Query()
	appFilter, hasApp := int64FromAny(q.Get("application_id"))
	intFilter := strings.TrimSpace(q.Get("interview"))
	createdAfter := strings.TrimSpace(q.Get("created_after"))
	updatedAfter := strings.TrimSpace(q.Get("updated_after"))

	filtered := make([]Scorecard, 0, len(scs))
	for _, sc := range scs {
		if hasApp && sc.ApplicationID != appFilter {
			continue
		}
		if intFilter != "" && !strings.EqualFold(sc.Interview, intFilter) {
			continue
		}
		if !matchTimeFilter(sc.CreatedAt, createdAfter, "") {
			continue
		}
		if !matchTimeFilter(sc.UpdatedAt, updatedAfter, "") {
			continue
		}
		filtered = append(filtered, sc)
	}

	saasutil.WriteJSON(w, http.StatusOK, paginateHarvest(w, r, filtered))
}

func (t *Twin) handleListApplicationScorecards(w http.ResponseWriter, r *http.Request, appID int64) {
	if _, err := t.getApplicationLocked(r.Context(), appID); err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Application not found")
		return
	}
	scs, err := t.listScorecardsLocked(r.Context())
	if err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to load scorecards")
		return
	}
	filtered := make([]Scorecard, 0)
	for _, sc := range scs {
		if sc.ApplicationID == appID {
			filtered = append(filtered, sc)
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, paginateHarvest(w, r, filtered))
}

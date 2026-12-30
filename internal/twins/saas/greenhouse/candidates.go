package greenhouse

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func normalizeCandidate(c *Candidate) {
	if c.Attachments == nil {
		c.Attachments = []Attachment{}
	}
	if c.ApplicationIDs == nil {
		c.ApplicationIDs = []int64{}
	}
	if c.PhoneNumbers == nil {
		c.PhoneNumbers = []TypedValue{}
	}
	if c.Addresses == nil {
		c.Addresses = []TypedValue{}
	}
	if c.EmailAddresses == nil {
		c.EmailAddresses = []TypedValue{}
	}
	if c.WebsiteAddresses == nil {
		c.WebsiteAddresses = []TypedValue{}
	}
	if c.SocialMediaAddresses == nil {
		c.SocialMediaAddresses = []TypedValue{}
	}
	if c.Tags == nil {
		c.Tags = []string{}
	}
	if c.Applications == nil {
		c.Applications = []Application{}
	}
}

func buildSeedCandidate(m map[string]any, counters *Counters, now string) Candidate {
	id, ok := int64FromAny(m["id"])
	if !ok || id <= 0 {
		id = counters.NextCandidateID
		counters.NextCandidateID++
	} else if id >= counters.NextCandidateID {
		counters.NextCandidateID = id + 1
	}

	createdAt := stringFromAny(m["created_at"])
	if createdAt == "" {
		createdAt = now
	}
	updatedAt := stringFromAny(m["updated_at"])
	if updatedAt == "" {
		updatedAt = createdAt
	}
	lastActivity := stringFromAny(m["last_activity"])
	if lastActivity == "" {
		lastActivity = updatedAt
	}

	cand := Candidate{
		ID:           id,
		FirstName:    stringFromAny(m["first_name"]),
		LastName:     stringFromAny(m["last_name"]),
		Company:      stringFromAny(m["company"]),
		Title:        stringFromAny(m["title"]),
		CreatedAt:    createdAt,
		UpdatedAt:    updatedAt,
		LastActivity: lastActivity,
		IsPrivate:    boolFromAny(m["is_private"], false),
		CanEmail:     boolFromAny(m["can_email"], true),
		Tags:         parseStringSlice(m["tags"]),
	}

	if v := stringFromAny(m["photo_url"]); v != "" {
		cand.PhotoURL = strPtr(v)
	}
	if raw, ok := m["attachments"]; ok && raw != nil {
		_ = decodeInto(raw, &cand.Attachments)
	}
	if raw, ok := m["phone_numbers"]; ok && raw != nil {
		_ = decodeInto(raw, &cand.PhoneNumbers)
	}
	if raw, ok := m["addresses"]; ok && raw != nil {
		_ = decodeInto(raw, &cand.Addresses)
	}
	if raw, ok := m["email_addresses"]; ok && raw != nil {
		_ = decodeInto(raw, &cand.EmailAddresses)
	}
	// Support convenience "email" string shorthand in seed or creation payloads.
	if email := stringFromAny(m["email"]); email != "" && !candidateHasEmail(cand, email) {
		cand.EmailAddresses = append(cand.EmailAddresses, TypedValue{Value: email, Type: "personal"})
	}
	if raw, ok := m["website_addresses"]; ok && raw != nil {
		_ = decodeInto(raw, &cand.WebsiteAddresses)
	}
	if raw, ok := m["social_media_addresses"]; ok && raw != nil {
		_ = decodeInto(raw, &cand.SocialMediaAddresses)
	}
	if raw, ok := m["recruiter"]; ok && raw != nil {
		var u UserRef
		if err := decodeInto(raw, &u); err == nil && (u.ID != 0 || u.Name != "") {
			cand.Recruiter = &u
		}
	}
	if raw, ok := m["coordinator"]; ok && raw != nil {
		var u UserRef
		if err := decodeInto(raw, &u); err == nil && (u.ID != 0 || u.Name != "") {
			cand.Coordinator = &u
		}
	}
	if cf, ok := m["custom_fields"].(map[string]any); ok {
		cand.CustomFields = cf
	}
	if kcf, ok := m["keyed_custom_fields"].(map[string]any); ok {
		cand.KeyedCustomFields = kcf
	}
	if uid, ok := int64FromAny(m["created_by_user_id"]); ok && uid > 0 {
		cand.CreatedByUserID = int64Ptr(uid)
	}
	if uid, ok := int64FromAny(m["updated_by_user_id"]); ok && uid > 0 {
		cand.UpdatedByUserID = int64Ptr(uid)
	}

	normalizeCandidate(&cand)
	return cand
}

func buildSeedNote(m map[string]any, counters *Counters, now string) ActivityNote {
	id, ok := int64FromAny(m["id"])
	if !ok || id <= 0 {
		id = counters.NextNoteID
		counters.NextNoteID++
	} else if id >= counters.NextNoteID {
		counters.NextNoteID = id + 1
	}

	candID, _ := int64FromAny(m["candidate_id"])
	userID, _ := int64FromAny(m["user_id"])
	body := stringFromAny(m["body"])
	if body == "" {
		body = stringFromAny(m["message"])
	}
	vis := strings.ToLower(stringFromAny(m["visibility"]))
	if vis == "" {
		vis = "public"
	}
	createdAt := stringFromAny(m["created_at"])
	if createdAt == "" {
		createdAt = now
	}

	note := ActivityNote{
		ID:          id,
		CandidateID: candID,
		CreatedAt:   createdAt,
		UserID:      userID,
		Body:        body,
		Visibility:  vis,
		Private:     vis == "private" || vis == "admin_only",
	}
	if uid, ok := int64FromAny(m["created_by_user_id"]); ok && uid > 0 {
		note.CreatedByUserID = int64Ptr(uid)
	}
	return note
}

func candidateHasEmail(c Candidate, email string) bool {
	target := strings.ToLower(strings.TrimSpace(email))
	if target == "" {
		return false
	}
	for _, ea := range c.EmailAddresses {
		if strings.ToLower(strings.TrimSpace(ea.Value)) == target {
			return true
		}
	}
	return false
}

// hydrateCandidateLocked populates ApplicationIDs and Applications from persisted application records.
func (t *Twin) hydrateCandidateLocked(ctx context.Context, c Candidate) Candidate {
	normalizeCandidate(&c)
	apps, err := t.listApplicationsLocked(ctx)
	if err != nil {
		return c
	}
	c.ApplicationIDs = []int64{}
	c.Applications = []Application{}
	for _, a := range apps {
		if a.CandidateID == c.ID {
			c.ApplicationIDs = append(c.ApplicationIDs, a.ID)
			c.Applications = append(c.Applications, a)
		}
	}
	return c
}

func (t *Twin) routeCandidates(w http.ResponseWriter, r *http.Request, parts []string) {
	// GET /v1/candidates, POST /v1/candidates
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListCandidates(w, r)
		case http.MethodPost:
			t.handleCreateCandidate(w, r)
		default:
			writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	candID, ok := parsePathID(parts[0])
	if !ok {
		writeGreenhouseError(w, http.StatusNotFound, "Candidate not found")
		return
	}

	// GET/PATCH/DELETE /v1/candidates/{id}
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.handleGetCandidate(w, r, candID)
		case http.MethodPatch:
			t.handleUpdateCandidate(w, r, candID)
		case http.MethodDelete:
			t.handleDeleteCandidate(w, r, candID)
		default:
			writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	// POST /v1/candidates/{id}/applications
	if len(parts) == 2 && parts[1] == "applications" {
		if r.Method != http.MethodPost {
			writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		t.handleCreateApplicationForCandidate(w, r, candID)
		return
	}

	// GET /v1/candidates/{id}/activity_feed
	if len(parts) == 2 && parts[1] == "activity_feed" {
		if r.Method != http.MethodGet {
			writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		t.handleGetCandidateActivityFeed(w, r, candID)
		return
	}

	// GET/POST /v1/candidates/{id}/activity_feed/notes
	if len(parts) == 3 && parts[1] == "activity_feed" && parts[2] == "notes" {
		switch r.Method {
		case http.MethodGet:
			t.handleListCandidateNotes(w, r, candID)
		case http.MethodPost:
			t.handleCreateCandidateNote(w, r, candID)
		default:
			writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	writeGreenhouseError(w, http.StatusNotFound, "Not found")
}

func (t *Twin) handleListCandidates(w http.ResponseWriter, r *http.Request) {
	cands, err := t.listCandidatesLocked(r.Context())
	if err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to load candidates")
		return
	}
	apps, _ := t.listApplicationsLocked(r.Context())
	appsByCand := make(map[int64][]Application)
	for _, a := range apps {
		appsByCand[a.CandidateID] = append(appsByCand[a.CandidateID], a)
	}

	q := r.URL.Query()
	emailFilter := strings.ToLower(strings.TrimSpace(q.Get("email")))
	jobFilter, hasJob := int64FromAny(q.Get("job_id"))
	createdAfter := strings.TrimSpace(q.Get("created_after"))
	createdBefore := strings.TrimSpace(q.Get("created_before"))
	updatedAfter := strings.TrimSpace(q.Get("updated_after"))
	updatedBefore := strings.TrimSpace(q.Get("updated_before"))

	var idSet map[int64]bool
	if rawIDs := strings.TrimSpace(q.Get("candidate_ids")); rawIDs != "" {
		idSet = make(map[int64]bool)
		for _, tok := range strings.Split(rawIDs, ",") {
			if n, err := strconv.ParseInt(strings.TrimSpace(tok), 10, 64); err == nil {
				idSet[n] = true
			}
		}
	}

	filtered := make([]Candidate, 0, len(cands))
	for _, c := range cands {
		cApps := appsByCand[c.ID]
		c.ApplicationIDs = make([]int64, 0, len(cApps))
		c.Applications = make([]Application, 0, len(cApps))
		for _, a := range cApps {
			c.ApplicationIDs = append(c.ApplicationIDs, a.ID)
			c.Applications = append(c.Applications, a)
		}

		if idSet != nil && !idSet[c.ID] {
			continue
		}
		if emailFilter != "" && !candidateHasEmail(c, emailFilter) {
			continue
		}
		if hasJob && !candidateHasJob(c.Applications, jobFilter) {
			continue
		}
		if !matchTimeFilter(c.CreatedAt, createdAfter, createdBefore) {
			continue
		}
		if !matchTimeFilter(c.UpdatedAt, updatedAfter, updatedBefore) {
			continue
		}
		filtered = append(filtered, c)
	}

	saasutil.WriteJSON(w, http.StatusOK, paginateHarvest(w, r, filtered))
}

func candidateHasJob(apps []Application, jobID int64) bool {
	for _, a := range apps {
		for _, j := range a.Jobs {
			if j.ID == jobID {
				return true
			}
		}
	}
	return false
}

func (t *Twin) handleCreateCandidate(w http.ResponseWriter, r *http.Request) {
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

	firstName := stringFromAny(body["first_name"])
	lastName := stringFromAny(body["last_name"])
	if firstName == "" && lastName == "" {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, "Invalid parameters", FieldError{
			Message: "first_name or last_name is required",
			Field:   "first_name",
		})
		return
	}

	// Pre-validate any inline applications before saving candidate.
	var inlineApps []map[string]any
	if rawApps, ok := body["applications"]; ok && rawApps != nil {
		if err := decodeInto(rawApps, &inlineApps); err != nil {
			writeGreenhouseError(w, http.StatusBadRequest, "Invalid applications array")
			return
		}
		for _, am := range inlineApps {
			jobID, ok := int64FromAny(am["job_id"])
			if !ok || jobID <= 0 {
				writeGreenhouseError(w, http.StatusUnprocessableEntity, "Invalid parameters", FieldError{
					Message: "job_id is required for each application",
					Field:   "applications.job_id",
				})
				return
			}
			if _, err := t.getJobLocked(r.Context(), jobID); err != nil {
				writeGreenhouseError(w, http.StatusUnprocessableEntity, "Invalid parameters", FieldError{
					Message: "Referenced job_id not found",
					Field:   "applications.job_id",
				})
				return
			}
		}
	}

	counters := t.loadCountersLocked(r.Context())
	now := store.NowUTC()
	cand := buildSeedCandidate(body, &counters, now)
	if onBehalfOf != nil {
		cand.CreatedByUserID = onBehalfOf
		cand.UpdatedByUserID = onBehalfOf
	}

	if err := t.repo.Put(r.Context(), kindCandidate, idKey(cand.ID), cand); err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to save candidate")
		return
	}

	for _, am := range inlineApps {
		am["candidate_id"] = cand.ID
		app := t.buildSeedApplicationLocked(r.Context(), am, &counters, now)
		if onBehalfOf != nil {
			app.CreatedByUserID = onBehalfOf
			app.UpdatedByUserID = onBehalfOf
		}
		if err := t.repo.Put(r.Context(), kindApplication, idKey(app.ID), app); err != nil {
			writeGreenhouseError(w, http.StatusInternalServerError, "Failed to save candidate application")
			return
		}
		t.dispatchWebhookLocked(r.Context(), "new_candidate_application", map[string]any{
			"application": app,
			"candidate":   cand,
		})
	}

	if err := t.saveCountersLocked(r.Context(), counters); err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to save counters")
		return
	}

	t.recordAuditLocked(r.Context(), r, onBehalfOf, "candidate", strconv.FormatInt(cand.ID, 10))
	hydrated := t.hydrateCandidateLocked(r.Context(), cand)
	saasutil.WriteJSON(w, http.StatusCreated, hydrated)
}

func (t *Twin) handleGetCandidate(w http.ResponseWriter, r *http.Request, candID int64) {
	cand, err := t.getCandidateLocked(r.Context(), candID)
	if err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Candidate not found")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, t.hydrateCandidateLocked(r.Context(), cand))
}

func (t *Twin) handleUpdateCandidate(w http.ResponseWriter, r *http.Request, candID int64) {
	onBehalfOf, err := parseOnBehalfOf(r)
	if err != nil {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	cand, err := t.getCandidateLocked(r.Context(), candID)
	if err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Candidate not found")
		return
	}

	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGreenhouseError(w, http.StatusBadRequest, "Malformed JSON body")
		return
	}

	if v, ok := body["first_name"]; ok {
		cand.FirstName = stringFromAny(v)
	}
	if v, ok := body["last_name"]; ok {
		cand.LastName = stringFromAny(v)
	}
	if v, ok := body["company"]; ok {
		cand.Company = stringFromAny(v)
	}
	if v, ok := body["title"]; ok {
		cand.Title = stringFromAny(v)
	}
	if v, ok := body["is_private"]; ok {
		cand.IsPrivate = boolFromAny(v, cand.IsPrivate)
	}
	if v, ok := body["can_email"]; ok {
		cand.CanEmail = boolFromAny(v, cand.CanEmail)
	}
	if v, ok := body["phone_numbers"]; ok {
		var list []TypedValue
		if err := decodeInto(v, &list); err == nil {
			cand.PhoneNumbers = list
		}
	}
	if v, ok := body["addresses"]; ok {
		var list []TypedValue
		if err := decodeInto(v, &list); err == nil {
			cand.Addresses = list
		}
	}
	if v, ok := body["email_addresses"]; ok {
		var list []TypedValue
		if err := decodeInto(v, &list); err == nil {
			cand.EmailAddresses = list
		}
	}
	if v, ok := body["website_addresses"]; ok {
		var list []TypedValue
		if err := decodeInto(v, &list); err == nil {
			cand.WebsiteAddresses = list
		}
	}
	if v, ok := body["social_media_addresses"]; ok {
		var list []TypedValue
		if err := decodeInto(v, &list); err == nil {
			cand.SocialMediaAddresses = list
		}
	}
	if v, ok := body["tags"]; ok {
		cand.Tags = parseStringSlice(v)
	}
	if v, ok := body["recruiter"]; ok {
		if v == nil {
			cand.Recruiter = nil
		} else {
			var u UserRef
			if err := decodeInto(v, &u); err == nil {
				cand.Recruiter = &u
			}
		}
	}
	if v, ok := body["coordinator"]; ok {
		if v == nil {
			cand.Coordinator = nil
		} else {
			var u UserRef
			if err := decodeInto(v, &u); err == nil {
				cand.Coordinator = &u
			}
		}
	}
	if cf, ok := body["custom_fields"].(map[string]any); ok {
		cand.CustomFields = cf
	}
	if kcf, ok := body["keyed_custom_fields"].(map[string]any); ok {
		cand.KeyedCustomFields = kcf
	}

	now := store.NowUTC()
	cand.UpdatedAt = now
	cand.LastActivity = now
	if onBehalfOf != nil {
		cand.UpdatedByUserID = onBehalfOf
	}
	normalizeCandidate(&cand)

	if err := t.repo.Put(r.Context(), kindCandidate, idKey(cand.ID), cand); err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to update candidate")
		return
	}

	t.recordAuditLocked(r.Context(), r, onBehalfOf, "candidate", strconv.FormatInt(cand.ID, 10))
	saasutil.WriteJSON(w, http.StatusOK, t.hydrateCandidateLocked(r.Context(), cand))
}

func (t *Twin) handleDeleteCandidate(w http.ResponseWriter, r *http.Request, candID int64) {
	onBehalfOf, err := parseOnBehalfOf(r)
	if err != nil {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	if _, err := t.getCandidateLocked(r.Context(), candID); err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Candidate not found")
		return
	}

	ctx := r.Context()
	if _, err := t.repo.Delete(ctx, kindCandidate, idKey(candID)); err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to delete candidate")
		return
	}

	// Clean up candidate's notes and applications (plus dependent interviews/offers/scorecards).
	if notes, err := t.listNotesForCandidateLocked(ctx, candID); err == nil {
		for _, n := range notes {
			_, _ = t.repo.Delete(ctx, kindActivityNote, idKey(n.ID))
		}
	}

	deletedAppIDs := map[int64]bool{}
	if apps, err := t.listApplicationsLocked(ctx); err == nil {
		for _, a := range apps {
			if a.CandidateID == candID {
				deletedAppIDs[a.ID] = true
				_, _ = t.repo.Delete(ctx, kindApplication, idKey(a.ID))
			}
		}
	}
	if len(deletedAppIDs) > 0 {
		if offers, err := t.listOffersLocked(ctx); err == nil {
			for _, o := range offers {
				if deletedAppIDs[o.ApplicationID] {
					_, _ = t.repo.Delete(ctx, kindOffer, idKey(o.ID))
				}
			}
		}
		if ivs, err := t.listScheduledInterviewsLocked(ctx); err == nil {
			for _, iv := range ivs {
				if deletedAppIDs[iv.ApplicationID] {
					_, _ = t.repo.Delete(ctx, kindScheduledInterview, idKey(iv.ID))
				}
			}
		}
		if scs, err := t.listScorecardsLocked(ctx); err == nil {
			for _, sc := range scs {
				if deletedAppIDs[sc.ApplicationID] || sc.CandidateID == candID {
					_, _ = t.repo.Delete(ctx, kindScorecard, idKey(sc.ID))
				}
			}
		}
	}

	t.recordAuditLocked(ctx, r, onBehalfOf, "candidate", strconv.FormatInt(candID, 10))

	resp := map[string]any{
		"message": "Candidate was deleted.",
	}
	if onBehalfOf != nil {
		resp["on_behalf_of"] = *onBehalfOf
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) handleGetCandidateActivityFeed(w http.ResponseWriter, r *http.Request, candID int64) {
	if _, err := t.getCandidateLocked(r.Context(), candID); err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Candidate not found")
		return
	}
	notes, err := t.listNotesForCandidateLocked(r.Context(), candID)
	if err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to load activity feed")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"notes":      notes,
		"emails":     []any{},
		"activities": []any{},
	})
}

func (t *Twin) handleListCandidateNotes(w http.ResponseWriter, r *http.Request, candID int64) {
	if _, err := t.getCandidateLocked(r.Context(), candID); err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Candidate not found")
		return
	}
	notes, err := t.listNotesForCandidateLocked(r.Context(), candID)
	if err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to load notes")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, paginateHarvest(w, r, notes))
}

func (t *Twin) handleCreateCandidateNote(w http.ResponseWriter, r *http.Request, candID int64) {
	onBehalfOf, err := parseOnBehalfOf(r)
	if err != nil {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	cand, err := t.getCandidateLocked(r.Context(), candID)
	if err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Candidate not found")
		return
	}

	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGreenhouseError(w, http.StatusBadRequest, "Malformed JSON body")
		return
	}

	text := stringFromAny(body["body"])
	if text == "" {
		text = stringFromAny(body["message"])
	}
	if text == "" {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, "Invalid parameters", FieldError{
			Message: "body is required",
			Field:   "body",
		})
		return
	}

	vis := strings.ToLower(stringFromAny(body["visibility"]))
	if vis == "" {
		vis = "public"
	}
	if vis != "admin_only" && vis != "private" && vis != "public" {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, "Invalid parameters", FieldError{
			Message: "visibility must be one of: admin_only, private, public",
			Field:   "visibility",
		})
		return
	}

	userID, _ := int64FromAny(body["user_id"])
	if userID == 0 && onBehalfOf != nil {
		userID = *onBehalfOf
	}

	counters := t.loadCountersLocked(r.Context())
	now := store.NowUTC()
	note := ActivityNote{
		ID:              counters.NextNoteID,
		CandidateID:     candID,
		CreatedAt:       now,
		UserID:          userID,
		Body:            text,
		Visibility:      vis,
		Private:         vis == "private" || vis == "admin_only",
		CreatedByUserID: onBehalfOf,
	}
	counters.NextNoteID++

	if err := t.repo.Put(r.Context(), kindActivityNote, idKey(note.ID), note); err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to save note")
		return
	}
	cand.LastActivity = now
	cand.UpdatedAt = now
	if onBehalfOf != nil {
		cand.UpdatedByUserID = onBehalfOf
	}
	_ = t.repo.Put(r.Context(), kindCandidate, idKey(cand.ID), cand)
	_ = t.saveCountersLocked(r.Context(), counters)

	t.recordAuditLocked(r.Context(), r, onBehalfOf, "activity_note", strconv.FormatInt(note.ID, 10))
	saasutil.WriteJSON(w, http.StatusCreated, note)
}

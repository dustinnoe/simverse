package greenhouse

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func normalizeApplication(a *Application) {
	if a.Jobs == nil {
		a.Jobs = []IDName{}
	}
	if a.Answers == nil {
		a.Answers = []Answer{}
	}
	if a.Attachments == nil {
		a.Attachments = []Attachment{}
	}
	if a.Status == "" {
		a.Status = "active"
	}
}

func (t *Twin) buildSeedApplicationLocked(ctx context.Context, m map[string]any, counters *Counters, now string) Application {
	id, ok := int64FromAny(m["id"])
	if !ok || id <= 0 {
		id = counters.NextApplicationID
		counters.NextApplicationID++
	} else if id >= counters.NextApplicationID {
		counters.NextApplicationID = id + 1
	}

	candID, _ := int64FromAny(m["candidate_id"])
	appliedAt := stringFromAny(m["applied_at"])
	if appliedAt == "" {
		appliedAt = now
	}
	lastActivity := stringFromAny(m["last_activity_at"])
	if lastActivity == "" {
		lastActivity = appliedAt
	}

	status := strings.ToLower(stringFromAny(m["status"]))
	if status == "" {
		status = "active"
	}

	var jobs []IDName
	if rawJobs, ok := m["jobs"]; ok && rawJobs != nil {
		_ = decodeInto(rawJobs, &jobs)
	}
	var primaryJobID int64
	if jid, ok := int64FromAny(m["job_id"]); ok && jid > 0 {
		primaryJobID = jid
		if len(jobs) == 0 {
			jobName := fmt.Sprintf("Job %d", jid)
			if j, err := t.getJobLocked(ctx, jid); err == nil && j.Name != "" {
				jobName = j.Name
			}
			jobs = []IDName{{ID: jid, Name: jobName}}
		}
	} else if len(jobs) > 0 {
		primaryJobID = jobs[0].ID
		if jobs[0].Name == "" {
			if j, err := t.getJobLocked(ctx, primaryJobID); err == nil {
				jobs[0].Name = j.Name
			}
		}
	}

	var currentStage *IDName
	if rawStage, ok := m["current_stage"]; ok && rawStage != nil {
		var st IDName
		if err := decodeInto(rawStage, &st); err == nil && (st.ID != 0 || st.Name != "") {
			if st.Name == "" && st.ID != 0 {
				if loaded, err := t.getStageLocked(ctx, st.ID); err == nil {
					st.Name = loaded.Name
				}
			}
			currentStage = &st
		}
	} else if stgID, ok := int64FromAny(m["initial_stage_id"]); ok && stgID > 0 {
		if loaded, err := t.getStageLocked(ctx, stgID); err == nil {
			currentStage = &IDName{ID: loaded.ID, Name: loaded.Name}
		}
	} else if stgID, ok := int64FromAny(m["current_stage_id"]); ok && stgID > 0 {
		if loaded, err := t.getStageLocked(ctx, stgID); err == nil {
			currentStage = &IDName{ID: loaded.ID, Name: loaded.Name}
		}
	}
	// If active and no stage explicitly set, default to the job's first stage.
	if currentStage == nil && status == "active" && primaryJobID > 0 {
		if stages, err := t.listStagesForJobLocked(ctx, primaryJobID); err == nil && len(stages) > 0 {
			currentStage = &IDName{ID: stages[0].ID, Name: stages[0].Name}
		}
	}

	app := Application{
		ID:             id,
		CandidateID:    candID,
		Prospect:       boolFromAny(m["prospect"], false),
		AppliedAt:      appliedAt,
		LastActivityAt: lastActivity,
		Jobs:           jobs,
		Status:         status,
		CurrentStage:   currentStage,
	}

	if s := stringFromAny(m["rejected_at"]); s != "" {
		app.RejectedAt = strPtr(s)
	} else if status == "rejected" {
		app.RejectedAt = strPtr(lastActivity)
	}
	if rawLoc, ok := m["location"]; ok && rawLoc != nil {
		var loc LocationRef
		if err := decodeInto(rawLoc, &loc); err == nil && loc.Address != "" {
			app.Location = &loc
		}
	}
	if rawSrc, ok := m["source"]; ok && rawSrc != nil {
		var src IDName
		if err := decodeInto(rawSrc, &src); err == nil && (src.ID != 0 || src.Name != "") {
			app.Source = &src
		}
	} else if srcID, ok := int64FromAny(m["source_id"]); ok && srcID > 0 {
		app.Source = &IDName{ID: srcID, Name: fmt.Sprintf("Source %d", srcID)}
	}
	if rawCred, ok := m["credited_to"]; ok && rawCred != nil {
		var u UserRef
		if err := decodeInto(rawCred, &u); err == nil && (u.ID != 0 || u.Name != "") {
			app.CreditedTo = &u
		}
	}
	if rawRej, ok := m["rejection_reason"]; ok && rawRej != nil {
		var rej RejectionRef
		if err := decodeInto(rawRej, &rej); err == nil && (rej.ID != 0 || rej.Name != "") {
			app.RejectionReason = &rej
		}
	}
	if jpID, ok := int64FromAny(m["job_post_id"]); ok && jpID > 0 {
		app.JobPostID = int64Ptr(jpID)
	}
	if rawAns, ok := m["answers"]; ok && rawAns != nil {
		_ = decodeInto(rawAns, &app.Answers)
	}
	if rawAtt, ok := m["attachments"]; ok && rawAtt != nil {
		_ = decodeInto(rawAtt, &app.Attachments)
	}
	if cf, ok := m["custom_fields"].(map[string]any); ok {
		app.CustomFields = cf
	}
	if kcf, ok := m["keyed_custom_fields"].(map[string]any); ok {
		app.KeyedCustomFields = kcf
	}
	if sd := stringFromAny(m["start_date"]); sd != "" {
		app.StartDate = strPtr(sd)
	}
	if oid, ok := int64FromAny(m["opening_id"]); ok && oid > 0 {
		app.OpeningID = int64Ptr(oid)
	}
	if uid, ok := int64FromAny(m["created_by_user_id"]); ok && uid > 0 {
		app.CreatedByUserID = int64Ptr(uid)
	}
	if uid, ok := int64FromAny(m["updated_by_user_id"]); ok && uid > 0 {
		app.UpdatedByUserID = int64Ptr(uid)
	}

	normalizeApplication(&app)
	return app
}

func (t *Twin) routeApplications(w http.ResponseWriter, r *http.Request, parts []string) {
	// GET /v1/applications
	if len(parts) == 0 {
		if r.Method != http.MethodGet {
			writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		t.handleListApplications(w, r)
		return
	}

	appID, ok := parsePathID(parts[0])
	if !ok {
		writeGreenhouseError(w, http.StatusNotFound, "Application not found")
		return
	}

	// GET /v1/applications/{id}
	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		t.handleGetApplication(w, r, appID)
		return
	}

	// Sub-resources & actions under /v1/applications/{id}/...
	if len(parts) == 2 {
		switch parts[1] {
		case "advance":
			if r.Method != http.MethodPost {
				writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
				return
			}
			t.handleAdvanceApplication(w, r, appID)
		case "move":
			if r.Method != http.MethodPost {
				writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
				return
			}
			t.handleMoveApplication(w, r, appID)
		case "reject":
			if r.Method != http.MethodPost {
				writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
				return
			}
			t.handleRejectApplication(w, r, appID)
		case "hire":
			if r.Method != http.MethodPost {
				writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
				return
			}
			t.handleHireApplication(w, r, appID)
		case "scorecards":
			if r.Method != http.MethodGet {
				writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
				return
			}
			t.handleListApplicationScorecards(w, r, appID)
		case "offers":
			if r.Method != http.MethodGet {
				writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
				return
			}
			t.handleListApplicationOffers(w, r, appID)
		case "scheduled_interviews":
			if r.Method != http.MethodGet {
				writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
				return
			}
			t.handleListApplicationScheduledInterviews(w, r, appID)
		default:
			writeGreenhouseError(w, http.StatusNotFound, "Not found")
		}
		return
	}

	writeGreenhouseError(w, http.StatusNotFound, "Not found")
}

func (t *Twin) handleListApplications(w http.ResponseWriter, r *http.Request) {
	apps, err := t.listApplicationsLocked(r.Context())
	if err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to load applications")
		return
	}

	q := r.URL.Query()
	jobFilter, hasJob := int64FromAny(q.Get("job_id"))
	candFilter, hasCand := int64FromAny(q.Get("candidate_id"))
	statusFilter := strings.ToLower(strings.TrimSpace(q.Get("status")))
	createdAfter := strings.TrimSpace(q.Get("created_after"))
	createdBefore := strings.TrimSpace(q.Get("created_before"))
	lastActAfter := strings.TrimSpace(q.Get("last_activity_after"))

	filtered := make([]Application, 0, len(apps))
	for _, a := range apps {
		if hasJob && !containsIDName(a.Jobs, jobFilter) {
			continue
		}
		if hasCand && a.CandidateID != candFilter {
			continue
		}
		if statusFilter != "" && !strings.EqualFold(a.Status, statusFilter) {
			continue
		}
		if !matchTimeFilter(a.AppliedAt, createdAfter, createdBefore) {
			continue
		}
		if !matchTimeFilter(a.LastActivityAt, lastActAfter, "") {
			continue
		}
		filtered = append(filtered, a)
	}

	saasutil.WriteJSON(w, http.StatusOK, paginateHarvest(w, r, filtered))
}

func (t *Twin) handleGetApplication(w http.ResponseWriter, r *http.Request, appID int64) {
	app, err := t.getApplicationLocked(r.Context(), appID)
	if err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Application not found")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, app)
}

func (t *Twin) handleCreateApplicationForCandidate(w http.ResponseWriter, r *http.Request, candID int64) {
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

	jobID, ok := int64FromAny(body["job_id"])
	if !ok || jobID <= 0 {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, "Invalid parameters", FieldError{
			Message: "job_id is required",
			Field:   "job_id",
		})
		return
	}
	if _, err := t.getJobLocked(r.Context(), jobID); err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Job not found")
		return
	}

	if initStageID, hasInit := int64FromAny(body["initial_stage_id"]); hasInit && initStageID > 0 {
		stg, err := t.getStageLocked(r.Context(), initStageID)
		if err != nil || stg.JobID != jobID {
			writeGreenhouseError(w, http.StatusUnprocessableEntity, "Invalid parameters", FieldError{
				Message: "initial_stage_id does not belong to the specified job",
				Field:   "initial_stage_id",
			})
			return
		}
	}

	body["candidate_id"] = candID
	counters := t.loadCountersLocked(r.Context())
	now := store.NowUTC()
	app := t.buildSeedApplicationLocked(r.Context(), body, &counters, now)
	if onBehalfOf != nil {
		app.CreatedByUserID = onBehalfOf
		app.UpdatedByUserID = onBehalfOf
	}

	if err := t.repo.Put(r.Context(), kindApplication, idKey(app.ID), app); err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to save application")
		return
	}

	cand.LastActivity = now
	cand.UpdatedAt = now
	_ = t.repo.Put(r.Context(), kindCandidate, idKey(cand.ID), cand)
	_ = t.saveCountersLocked(r.Context(), counters)

	t.recordAuditLocked(r.Context(), r, onBehalfOf, "application", strconv.FormatInt(app.ID, 10))
	t.dispatchWebhookLocked(r.Context(), "new_candidate_application", map[string]any{
		"application": app,
		"candidate":   cand,
	})
	saasutil.WriteJSON(w, http.StatusCreated, app)
}

func decodeOptionalJSONBody(r *http.Request) (map[string]any, error) {
	if r.Body == nil {
		return map[string]any{}, nil
	}
	var body map[string]any
	err := saasutil.DecodeJSON(r, &body)
	if err == io.EOF {
		return map[string]any{}, nil
	}
	if err != nil {
		return nil, err
	}
	if body == nil {
		body = map[string]any{}
	}
	return body, nil
}

func (t *Twin) handleAdvanceApplication(w http.ResponseWriter, r *http.Request, appID int64) {
	onBehalfOf, err := parseOnBehalfOf(r)
	if err != nil {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	app, err := t.getApplicationLocked(r.Context(), appID)
	if err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Application not found")
		return
	}
	if app.Status != "active" {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, fmt.Sprintf("Cannot advance application with status %q", app.Status))
		return
	}

	body, err := decodeOptionalJSONBody(r)
	if err != nil {
		writeGreenhouseError(w, http.StatusBadRequest, "Malformed JSON body")
		return
	}

	if fromID, hasFrom := int64FromAny(body["from_stage_id"]); hasFrom && fromID > 0 {
		if app.CurrentStage == nil || app.CurrentStage.ID != fromID {
			writeGreenhouseError(w, http.StatusUnprocessableEntity, "Application is not in the specified from_stage_id", FieldError{
				Message: "from_stage_id does not match current_stage",
				Field:   "from_stage_id",
			})
			return
		}
	}

	if len(app.Jobs) == 0 {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, "Application has no associated job")
		return
	}

	stages, err := t.listStagesForJobLocked(r.Context(), app.Jobs[0].ID)
	if err != nil || len(stages) == 0 {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, "Job has no configured stages")
		return
	}

	nextIdx := 0
	if app.CurrentStage != nil {
		found := false
		for i, stg := range stages {
			if stg.ID == app.CurrentStage.ID {
				nextIdx = i + 1
				found = true
				break
			}
		}
		if !found {
			nextIdx = 0
		}
	}
	if nextIdx >= len(stages) {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, "Application is already in the final stage")
		return
	}

	prevStage := app.CurrentStage
	nextStage := stages[nextIdx]
	now := store.NowUTC()
	app.CurrentStage = &IDName{ID: nextStage.ID, Name: nextStage.Name}
	app.LastActivityAt = now
	if onBehalfOf != nil {
		app.UpdatedByUserID = onBehalfOf
	}

	if err := t.repo.Put(r.Context(), kindApplication, idKey(app.ID), app); err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to advance application")
		return
	}
	t.touchCandidateActivityLocked(r.Context(), app.CandidateID, now)
	t.recordAuditLocked(r.Context(), r, onBehalfOf, "application", strconv.FormatInt(app.ID, 10))

	t.dispatchWebhookLocked(r.Context(), "candidate_stage_change", map[string]any{
		"application":    app,
		"previous_stage": prevStage,
		"current_stage":  app.CurrentStage,
	})
	saasutil.WriteJSON(w, http.StatusOK, app)
}

func (t *Twin) handleMoveApplication(w http.ResponseWriter, r *http.Request, appID int64) {
	onBehalfOf, err := parseOnBehalfOf(r)
	if err != nil {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	app, err := t.getApplicationLocked(r.Context(), appID)
	if err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Application not found")
		return
	}
	if app.Status != "active" {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, fmt.Sprintf("Cannot move application with status %q", app.Status))
		return
	}

	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGreenhouseError(w, http.StatusBadRequest, "Malformed JSON body")
		return
	}

	toID, hasTo := int64FromAny(body["to_stage_id"])
	if !hasTo || toID <= 0 {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, "Invalid parameters", FieldError{
			Message: "to_stage_id is required",
			Field:   "to_stage_id",
		})
		return
	}

	if fromID, hasFrom := int64FromAny(body["from_stage_id"]); hasFrom && fromID > 0 {
		if app.CurrentStage == nil || app.CurrentStage.ID != fromID {
			writeGreenhouseError(w, http.StatusUnprocessableEntity, "Application is not in the specified from_stage_id", FieldError{
				Message: "from_stage_id does not match current_stage",
				Field:   "from_stage_id",
			})
			return
		}
	}

	targetStage, err := t.getStageLocked(r.Context(), toID)
	if err != nil {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, "Target stage not found", FieldError{
			Message: "to_stage_id does not exist",
			Field:   "to_stage_id",
		})
		return
	}
	if len(app.Jobs) > 0 && targetStage.JobID != app.Jobs[0].ID {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, "Target stage does not belong to application's job", FieldError{
			Message: "to_stage_id belongs to a different job",
			Field:   "to_stage_id",
		})
		return
	}

	prevStage := app.CurrentStage
	now := store.NowUTC()
	app.CurrentStage = &IDName{ID: targetStage.ID, Name: targetStage.Name}
	app.LastActivityAt = now
	if onBehalfOf != nil {
		app.UpdatedByUserID = onBehalfOf
	}

	if err := t.repo.Put(r.Context(), kindApplication, idKey(app.ID), app); err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to move application")
		return
	}
	t.touchCandidateActivityLocked(r.Context(), app.CandidateID, now)
	t.recordAuditLocked(r.Context(), r, onBehalfOf, "application", strconv.FormatInt(app.ID, 10))

	t.dispatchWebhookLocked(r.Context(), "candidate_stage_change", map[string]any{
		"application":    app,
		"previous_stage": prevStage,
		"current_stage":  app.CurrentStage,
	})
	saasutil.WriteJSON(w, http.StatusOK, app)
}

func (t *Twin) handleRejectApplication(w http.ResponseWriter, r *http.Request, appID int64) {
	onBehalfOf, err := parseOnBehalfOf(r)
	if err != nil {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	app, err := t.getApplicationLocked(r.Context(), appID)
	if err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Application not found")
		return
	}
	if app.Status != "active" {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, fmt.Sprintf("Cannot reject application with status %q", app.Status))
		return
	}

	body, err := decodeOptionalJSONBody(r)
	if err != nil {
		writeGreenhouseError(w, http.StatusBadRequest, "Malformed JSON body")
		return
	}

	now := store.NowUTC()
	app.Status = "rejected"
	app.RejectedAt = strPtr(now)
	app.LastActivityAt = now
	if onBehalfOf != nil {
		app.UpdatedByUserID = onBehalfOf
	}

	if rejID, ok := int64FromAny(body["rejection_reason_id"]); ok && rejID > 0 {
		reasonName := stringFromAny(body["rejection_reason"])
		if reasonName == "" {
			reasonName = fmt.Sprintf("Rejection Reason %d", rejID)
		}
		app.RejectionReason = &RejectionRef{
			ID:   rejID,
			Name: reasonName,
			Type: &IDName{ID: 1, Name: "We rejected them"},
		}
	} else if rawRej, ok := body["rejection_reason"]; ok && rawRej != nil {
		switch v := rawRej.(type) {
		case string:
			if strings.TrimSpace(v) != "" {
				app.RejectionReason = &RejectionRef{ID: 1, Name: strings.TrimSpace(v)}
			}
		default:
			var rej RejectionRef
			if err := decodeInto(rawRej, &rej); err == nil {
				app.RejectionReason = &rej
			}
		}
	}
	if notes := stringFromAny(body["notes"]); notes != "" {
		if app.RejectionDetails == nil {
			app.RejectionDetails = map[string]any{}
		}
		app.RejectionDetails["notes"] = notes
	}

	if err := t.repo.Put(r.Context(), kindApplication, idKey(app.ID), app); err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to reject application")
		return
	}
	t.touchCandidateActivityLocked(r.Context(), app.CandidateID, now)
	t.recordAuditLocked(r.Context(), r, onBehalfOf, "application", strconv.FormatInt(app.ID, 10))

	payload := map[string]any{"application": app}
	if cand, err := t.getCandidateLocked(r.Context(), app.CandidateID); err == nil {
		payload["candidate"] = cand
	}
	t.dispatchWebhookLocked(r.Context(), "reject_candidate", payload)
	saasutil.WriteJSON(w, http.StatusOK, app)
}

func (t *Twin) handleHireApplication(w http.ResponseWriter, r *http.Request, appID int64) {
	onBehalfOf, err := parseOnBehalfOf(r)
	if err != nil {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	app, err := t.getApplicationLocked(r.Context(), appID)
	if err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Application not found")
		return
	}
	if app.Status != "active" {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, fmt.Sprintf("Cannot hire application with status %q", app.Status))
		return
	}

	body, err := decodeOptionalJSONBody(r)
	if err != nil {
		writeGreenhouseError(w, http.StatusBadRequest, "Malformed JSON body")
		return
	}

	now := store.NowUTC()
	app.Status = "hired"
	app.CurrentStage = nil
	app.LastActivityAt = now
	if sd := stringFromAny(body["start_date"]); sd != "" {
		app.StartDate = strPtr(sd)
	}
	if oid, ok := int64FromAny(body["opening_id"]); ok && oid > 0 {
		app.OpeningID = int64Ptr(oid)
	}
	if crid, ok := int64FromAny(body["close_reason_id"]); ok && crid > 0 {
		app.CloseReasonID = int64Ptr(crid)
	}
	if onBehalfOf != nil {
		app.UpdatedByUserID = onBehalfOf
	}

	if err := t.repo.Put(r.Context(), kindApplication, idKey(app.ID), app); err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to hire application")
		return
	}
	t.touchCandidateActivityLocked(r.Context(), app.CandidateID, now)
	t.recordAuditLocked(r.Context(), r, onBehalfOf, "application", strconv.FormatInt(app.ID, 10))

	payload := map[string]any{
		"application": app,
	}
	if cand, err := t.getCandidateLocked(r.Context(), app.CandidateID); err == nil {
		payload["candidate"] = cand
	}
	t.dispatchWebhookLocked(r.Context(), "hire_candidate", payload)
	saasutil.WriteJSON(w, http.StatusOK, app)
}

func (t *Twin) touchCandidateActivityLocked(ctx context.Context, candID int64, now string) {
	if cand, err := t.getCandidateLocked(ctx, candID); err == nil {
		cand.LastActivity = now
		cand.UpdatedAt = now
		_ = t.repo.Put(ctx, kindCandidate, idKey(cand.ID), cand)
	}
}

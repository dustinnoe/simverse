package greenhouse

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

var defaultStageNames = []string{
	"Application Review",
	"Recruiter Screen",
	"Technical Interview",
	"Onsite Interview",
	"Offer",
}

func normalizeJob(j *Job) {
	if j.Departments == nil {
		j.Departments = []IDName{}
	}
	if j.Offices == nil {
		j.Offices = []IDName{}
	}
	if j.Openings == nil {
		j.Openings = []JobOpening{}
	}
	if j.Status == "" {
		j.Status = "open"
	}
}

func buildDefaultStages(jobID int64, counters *Counters, now string) []JobStage {
	stages := make([]JobStage, 0, len(defaultStageNames))
	for i, name := range defaultStageNames {
		stg := JobStage{
			ID:         counters.NextStageID,
			Name:       name,
			CreatedAt:  now,
			UpdatedAt:  now,
			JobID:      jobID,
			Priority:   i,
			Interviews: []StageInterview{},
		}
		counters.NextStageID++
		stages = append(stages, stg)
	}
	return stages
}

func buildSeedStage(m map[string]any, fallbackJobID int64, defaultPriority int, counters *Counters, now string) JobStage {
	id, ok := int64FromAny(m["id"])
	if !ok || id <= 0 {
		id = counters.NextStageID
		counters.NextStageID++
	} else if id >= counters.NextStageID {
		counters.NextStageID = id + 1
	}

	jobID, ok := int64FromAny(m["job_id"])
	if !ok || jobID <= 0 {
		jobID = fallbackJobID
	}

	prio := defaultPriority
	if p, ok := int64FromAny(m["priority"]); ok {
		prio = int(p)
	}

	createdAt := stringFromAny(m["created_at"])
	if createdAt == "" {
		createdAt = now
	}
	updatedAt := stringFromAny(m["updated_at"])
	if updatedAt == "" {
		updatedAt = createdAt
	}

	interviews := []StageInterview{}
	if rawIV, ok := m["interviews"]; ok && rawIV != nil {
		_ = decodeInto(rawIV, &interviews)
	}

	return JobStage{
		ID:         id,
		Name:       stringFromAny(m["name"]),
		CreatedAt:  createdAt,
		UpdatedAt:  updatedAt,
		JobID:      jobID,
		Priority:   prio,
		Interviews: interviews,
	}
}

func buildSeedJob(m map[string]any, counters *Counters, now string) (Job, []JobStage) {
	id, ok := int64FromAny(m["id"])
	if !ok || id <= 0 {
		id = counters.NextJobID
		counters.NextJobID++
	} else if id >= counters.NextJobID {
		counters.NextJobID = id + 1
	}

	status := strings.ToLower(stringFromAny(m["status"]))
	if status == "" {
		status = "open"
	}

	createdAt := stringFromAny(m["created_at"])
	if createdAt == "" {
		createdAt = now
	}
	updatedAt := stringFromAny(m["updated_at"])
	if updatedAt == "" {
		updatedAt = createdAt
	}

	var openedAt *string
	if s := stringFromAny(m["opened_at"]); s != "" {
		openedAt = strPtr(s)
	} else if status == "open" {
		openedAt = strPtr(createdAt)
	}

	var closedAt *string
	if s := stringFromAny(m["closed_at"]); s != "" {
		closedAt = strPtr(s)
	} else if status == "closed" {
		closedAt = strPtr(updatedAt)
	}

	departments := parseIDNameList(m["departments"], m["department_ids"], "Department")
	offices := parseIDNameList(m["offices"], m["office_ids"], "Office")

	openings := []JobOpening{}
	if rawOpen, ok := m["openings"]; ok && rawOpen != nil {
		_ = decodeInto(rawOpen, &openings)
		for i := range openings {
			if openings[i].ID == 0 {
				openings[i].ID = counters.NextOpeningID
				counters.NextOpeningID++
			} else if openings[i].ID >= counters.NextOpeningID {
				counters.NextOpeningID = openings[i].ID + 1
			}
			if openings[i].Status == "" {
				openings[i].Status = "open"
			}
		}
	} else if numOpen, ok := int64FromAny(m["number_of_openings"]); ok && numOpen > 0 {
		for i := int64(0); i < numOpen; i++ {
			oid := counters.NextOpeningID
			counters.NextOpeningID++
			openings = append(openings, JobOpening{
				ID:        oid,
				OpeningID: fmt.Sprintf("%d-%d", id, i+1),
				Status:    "open",
				OpenedAt:  createdAt,
			})
		}
	}

	job := Job{
		ID:            id,
		Name:          stringFromAny(m["name"]),
		RequisitionID: stringFromAny(m["requisition_id"]),
		Notes:         stringFromAny(m["notes"]),
		Confidential:  boolFromAny(m["confidential"], false),
		Status:        status,
		CreatedAt:     createdAt,
		OpenedAt:      openedAt,
		ClosedAt:      closedAt,
		UpdatedAt:     updatedAt,
		IsTemplate:    boolFromAny(m["is_template"], false),
		Departments:   departments,
		Offices:       offices,
		Openings:      openings,
	}
	if cf, ok := m["custom_fields"].(map[string]any); ok {
		job.CustomFields = cf
	}
	if kcf, ok := m["keyed_custom_fields"].(map[string]any); ok {
		job.KeyedCustomFields = kcf
	}
	if cid, ok := int64FromAny(m["copied_from_id"]); ok && cid > 0 {
		job.CopiedFromID = int64Ptr(cid)
	}
	if uid, ok := int64FromAny(m["created_by_user_id"]); ok && uid > 0 {
		job.CreatedByUserID = int64Ptr(uid)
	}
	if uid, ok := int64FromAny(m["updated_by_user_id"]); ok && uid > 0 {
		job.UpdatedByUserID = int64Ptr(uid)
	}
	normalizeJob(&job)

	var stages []JobStage
	if rawStages, ok := m["stages"]; ok && rawStages != nil {
		var stageMaps []map[string]any
		if err := decodeInto(rawStages, &stageMaps); err == nil {
			for i, sm := range stageMaps {
				stages = append(stages, buildSeedStage(sm, job.ID, i, counters, now))
			}
		}
	}
	return job, stages
}

func parseIDNameList(rawList any, rawIDs any, labelPrefix string) []IDName {
	out := []IDName{}
	if rawList != nil {
		if err := decodeInto(rawList, &out); err == nil && len(out) > 0 {
			return out
		}
	}
	if rawIDs != nil {
		var ids []int64
		if err := decodeInto(rawIDs, &ids); err == nil {
			for _, id := range ids {
				if id > 0 {
					out = append(out, IDName{
						ID:   id,
						Name: fmt.Sprintf("%s %d", labelPrefix, id),
					})
				}
			}
		}
	}
	return out
}

func (t *Twin) routeJobs(w http.ResponseWriter, r *http.Request, parts []string) {
	// GET /v1/jobs, POST /v1/jobs
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListJobs(w, r)
		case http.MethodPost:
			t.handleCreateJob(w, r)
		default:
			writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	jobID, ok := parsePathID(parts[0])
	if !ok {
		writeGreenhouseError(w, http.StatusNotFound, "Job not found")
		return
	}

	// GET /v1/jobs/{id}, PATCH /v1/jobs/{id}
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.handleGetJob(w, r, jobID)
		case http.MethodPatch:
			t.handleUpdateJob(w, r, jobID)
		default:
			writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	// GET /v1/jobs/{id}/stages
	if len(parts) == 2 && parts[1] == "stages" {
		if r.Method != http.MethodGet {
			writeGreenhouseError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		t.handleListJobStages(w, r, jobID)
		return
	}

	writeGreenhouseError(w, http.StatusNotFound, "Not found")
}

func (t *Twin) handleListJobs(w http.ResponseWriter, r *http.Request) {
	jobs, err := t.listJobsLocked(r.Context())
	if err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to load jobs")
		return
	}

	q := r.URL.Query()
	statusFilter := strings.ToLower(strings.TrimSpace(q.Get("status")))
	reqFilter := strings.TrimSpace(q.Get("requisition_id"))
	deptFilter, hasDept := int64FromAny(q.Get("department_id"))
	officeFilter, hasOffice := int64FromAny(q.Get("office_id"))
	createdAfter := strings.TrimSpace(q.Get("created_after"))
	createdBefore := strings.TrimSpace(q.Get("created_before"))
	updatedAfter := strings.TrimSpace(q.Get("updated_after"))
	updatedBefore := strings.TrimSpace(q.Get("updated_before"))

	filtered := make([]Job, 0, len(jobs))
	for _, j := range jobs {
		if statusFilter != "" && !strings.EqualFold(j.Status, statusFilter) {
			continue
		}
		if reqFilter != "" && j.RequisitionID != reqFilter {
			continue
		}
		if hasDept && !containsIDName(j.Departments, deptFilter) {
			continue
		}
		if hasOffice && !containsIDName(j.Offices, officeFilter) {
			continue
		}
		if !matchTimeFilter(j.CreatedAt, createdAfter, createdBefore) {
			continue
		}
		if !matchTimeFilter(j.UpdatedAt, updatedAfter, updatedBefore) {
			continue
		}
		filtered = append(filtered, j)
	}

	saasutil.WriteJSON(w, http.StatusOK, paginateHarvest(w, r, filtered))
}

func containsIDName(list []IDName, id int64) bool {
	for _, item := range list {
		if item.ID == id {
			return true
		}
	}
	return false
}

func (t *Twin) handleCreateJob(w http.ResponseWriter, r *http.Request) {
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

	name := stringFromAny(body["name"])
	if name == "" {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, "Invalid parameters", FieldError{
			Message: "name is required",
			Field:   "name",
		})
		return
	}

	status := strings.ToLower(stringFromAny(body["status"]))
	if status == "" {
		status = "open"
	}
	if status != "open" && status != "closed" && status != "draft" {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, "Invalid parameters", FieldError{
			Message: "status must be one of: open, closed, draft",
			Field:   "status",
		})
		return
	}
	body["status"] = status

	counters := t.loadCountersLocked(r.Context())
	now := store.NowUTC()
	job, inlineStages := buildSeedJob(body, &counters, now)
	if onBehalfOf != nil {
		job.CreatedByUserID = onBehalfOf
		job.UpdatedByUserID = onBehalfOf
	}

	if err := t.repo.Put(r.Context(), kindJob, idKey(job.ID), job); err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to save job")
		return
	}

	if len(inlineStages) == 0 {
		inlineStages = buildDefaultStages(job.ID, &counters, now)
	}
	for _, stg := range inlineStages {
		if err := t.repo.Put(r.Context(), kindJobStage, idKey(stg.ID), stg); err != nil {
			writeGreenhouseError(w, http.StatusInternalServerError, "Failed to save job stages")
			return
		}
	}

	if err := t.saveCountersLocked(r.Context(), counters); err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to save counters")
		return
	}

	t.recordAuditLocked(r.Context(), r, onBehalfOf, "job", strconv.FormatInt(job.ID, 10))
	t.dispatchWebhookLocked(r.Context(), "job_created", map[string]any{"job": job})
	saasutil.WriteJSON(w, http.StatusCreated, job)
}

func (t *Twin) handleGetJob(w http.ResponseWriter, r *http.Request, jobID int64) {
	job, err := t.getJobLocked(r.Context(), jobID)
	if err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Job not found")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, job)
}

func (t *Twin) handleUpdateJob(w http.ResponseWriter, r *http.Request, jobID int64) {
	onBehalfOf, err := parseOnBehalfOf(r)
	if err != nil {
		writeGreenhouseError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	job, err := t.getJobLocked(r.Context(), jobID)
	if err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Job not found")
		return
	}

	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeGreenhouseError(w, http.StatusBadRequest, "Malformed JSON body")
		return
	}

	now := store.NowUTC()
	if v, ok := body["name"]; ok {
		s := stringFromAny(v)
		if s == "" {
			writeGreenhouseError(w, http.StatusUnprocessableEntity, "Invalid parameters", FieldError{
				Message: "name cannot be empty",
				Field:   "name",
			})
			return
		}
		job.Name = s
	}
	if v, ok := body["requisition_id"]; ok {
		job.RequisitionID = stringFromAny(v)
	}
	if v, ok := body["notes"]; ok {
		job.Notes = stringFromAny(v)
	}
	if v, ok := body["confidential"]; ok {
		job.Confidential = boolFromAny(v, job.Confidential)
	}
	if v, ok := body["status"]; ok {
		st := strings.ToLower(stringFromAny(v))
		if st != "open" && st != "closed" && st != "draft" {
			writeGreenhouseError(w, http.StatusUnprocessableEntity, "Invalid parameters", FieldError{
				Message: "status must be one of: open, closed, draft",
				Field:   "status",
			})
			return
		}
		job.Status = st
		switch st {
		case "closed":
			job.ClosedAt = strPtr(now)
		case "open":
			if job.OpenedAt == nil {
				job.OpenedAt = strPtr(now)
			}
			job.ClosedAt = nil
		}
	}
	if _, ok := body["departments"]; ok || body["department_ids"] != nil {
		job.Departments = parseIDNameList(body["departments"], body["department_ids"], "Department")
	}
	if _, ok := body["offices"]; ok || body["office_ids"] != nil {
		job.Offices = parseIDNameList(body["offices"], body["office_ids"], "Office")
	}
	if cf, ok := body["custom_fields"].(map[string]any); ok {
		job.CustomFields = cf
	}
	if kcf, ok := body["keyed_custom_fields"].(map[string]any); ok {
		job.KeyedCustomFields = kcf
	}

	job.UpdatedAt = now
	if onBehalfOf != nil {
		job.UpdatedByUserID = onBehalfOf
	}

	if err := t.repo.Put(r.Context(), kindJob, idKey(job.ID), job); err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to update job")
		return
	}

	t.recordAuditLocked(r.Context(), r, onBehalfOf, "job", strconv.FormatInt(job.ID, 10))
	t.dispatchWebhookLocked(r.Context(), "job_updated", map[string]any{"job": job})
	saasutil.WriteJSON(w, http.StatusOK, job)
}

func (t *Twin) handleListJobStages(w http.ResponseWriter, r *http.Request, jobID int64) {
	if _, err := t.getJobLocked(r.Context(), jobID); err != nil {
		writeGreenhouseError(w, http.StatusNotFound, "Job not found")
		return
	}
	stages, err := t.listStagesForJobLocked(r.Context(), jobID)
	if err != nil {
		writeGreenhouseError(w, http.StatusInternalServerError, "Failed to load job stages")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, paginateHarvest(w, r, stages))
}

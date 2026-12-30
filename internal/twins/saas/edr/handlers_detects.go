package edr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

var validDetectionStatuses = map[string]bool{
	"new":            true,
	"in_progress":    true,
	"true_positive":  true,
	"false_positive": true,
	"ignored":        true,
	"closed":         true,
	"reopened":       true,
}

func (t *Twin) listDetectionsLocked(ctx context.Context) ([]Detection, error) {
	if err := t.ensureBootstrappedLocked(ctx); err != nil {
		return nil, err
	}
	recs, err := t.repo.List(ctx, kindDetection)
	if err != nil {
		return nil, err
	}
	out := make([]Detection, 0, len(recs))
	for _, rec := range recs {
		var det Detection
		if err := json.Unmarshal(rec.Payload, &det); err == nil {
			out = append(out, det)
		}
	}
	return out, nil
}

func (t *Twin) refreshDetectionDeviceLocked(ctx context.Context, det Detection) Detection {
	if det.Device.DeviceID == "" {
		return det
	}
	var dev Device
	if err := t.repo.Get(ctx, kindDevice, det.Device.DeviceID, &dev); err == nil {
		det.Device = deviceToSummary(dev)
	}
	return det
}

func detectionFieldResolver(det Detection) fqlFieldResolver {
	return func(field string) []string {
		switch field {
		case "detection_id", "id":
			return []string{det.DetectionID}
		case "cid":
			return []string{det.CID}
		case "status":
			return []string{det.Status}
		case "assigned_to_uuid":
			return []string{det.AssignedToUUID}
		case "assigned_to_name":
			return []string{det.AssignedToName}
		case "comment":
			return []string{det.Comment}
		case "show_in_ui":
			return []string{strconv.FormatBool(det.ShowInUI)}
		case "max_severity":
			return []string{strconv.Itoa(det.MaxSeverity)}
		case "max_severity_displayname":
			return []string{det.MaxSeverityDisplayName}
		case "max_confidence":
			return []string{strconv.Itoa(det.MaxConfidence)}
		case "device.device_id", "device_id":
			return []string{det.Device.DeviceID}
		case "device.hostname", "hostname":
			return []string{det.Device.Hostname}
		case "device.platform_name", "platform_name":
			return []string{det.Device.PlatformName}
		case "device.local_ip", "local_ip":
			return []string{det.Device.LocalIP}
		case "device.status":
			return []string{det.Device.Status}
		case "behaviors.tactic", "tactic":
			vals := make([]string, 0, len(det.Behaviors))
			for _, b := range det.Behaviors {
				vals = append(vals, b.Tactic)
			}
			return vals
		case "behaviors.technique_id", "technique_id":
			vals := make([]string, 0, len(det.Behaviors))
			for _, b := range det.Behaviors {
				vals = append(vals, b.TechniqueID)
			}
			return vals
		case "behaviors.filename", "filename":
			vals := make([]string, 0, len(det.Behaviors))
			for _, b := range det.Behaviors {
				vals = append(vals, b.Filename)
			}
			return vals
		default:
			return nil
		}
	}
}

func matchesDetectionSearch(det Detection, q string) bool {
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return true
	}
	haystacks := []string{
		det.DetectionID,
		det.Status,
		det.Comment,
		det.Device.DeviceID,
		det.Device.Hostname,
		det.Device.LocalIP,
		det.MaxSeverityDisplayName,
	}
	for _, b := range det.Behaviors {
		haystacks = append(haystacks, b.Filename, b.Filepath, b.Cmdline, b.UserName, b.Tactic, b.Technique, b.TechniqueID, b.Description)
	}
	for _, h := range haystacks {
		if strings.Contains(strings.ToLower(h), q) {
			return true
		}
	}
	return false
}

func (t *Twin) handleQueryDetections(w http.ResponseWriter, r *http.Request, start time.Time) {
	if r.Method != http.MethodGet {
		writeFalconError(w, start, http.StatusMethodNotAllowed, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	filterExpr := strings.TrimSpace(r.URL.Query().Get("filter"))
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	sortParam := strings.TrimSpace(r.URL.Query().Get("sort"))
	offset := saasutil.IntQuery(r, "offset", 0, 100000)
	limit := saasutil.IntQuery(r, "limit", 100, 5000)

	t.mu.Lock()
	detects, err := t.listDetectionsLocked(r.Context())
	if err == nil {
		for i := range detects {
			detects[i] = t.refreshDetectionDeviceLocked(r.Context(), detects[i])
		}
	}
	t.mu.Unlock()
	if err != nil {
		writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to load detections")
		return
	}

	filtered := make([]Detection, 0, len(detects))
	for _, det := range detects {
		if !matchesDetectionSearch(det, q) {
			continue
		}
		if filterExpr != "" {
			ok, ferr := matchFQL(filterExpr, detectionFieldResolver(det))
			if ferr != nil {
				writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, "invalid filter: "+ferr.Error())
				return
			}
			if !ok {
				continue
			}
		}
		filtered = append(filtered, det)
	}

	sortDetections(filtered, sortParam)

	total := len(filtered)
	page, _ := saasutil.PaginateSlice(filtered, offset, limit)
	ids := make([]string, 0, len(page))
	for _, det := range page {
		ids = append(ids, det.DetectionID)
	}

	writeFalconOK(w, start, http.StatusOK, ids, &FalconPagination{
		Offset: offset,
		Limit:  limit,
		Total:  total,
	})
}

func sortDetections(detects []Detection, sortParam string) {
	if sortParam == "" {
		sort.Slice(detects, func(i, j int) bool {
			return detects[i].DetectionID < detects[j].DetectionID
		})
		return
	}
	field, dir := parseSortParam(sortParam)
	desc := dir == "desc"
	sort.Slice(detects, func(i, j int) bool {
		switch field {
		case "max_severity":
			if desc {
				return detects[i].MaxSeverity > detects[j].MaxSeverity
			}
			return detects[i].MaxSeverity < detects[j].MaxSeverity
		case "created_timestamp":
			if desc {
				return detects[i].CreatedTimestamp > detects[j].CreatedTimestamp
			}
			return detects[i].CreatedTimestamp < detects[j].CreatedTimestamp
		case "status":
			if desc {
				return detects[i].Status > detects[j].Status
			}
			return detects[i].Status < detects[j].Status
		default:
			if desc {
				return detects[i].DetectionID > detects[j].DetectionID
			}
			return detects[i].DetectionID < detects[j].DetectionID
		}
	})
}

func (t *Twin) handleDetectionSummaries(w http.ResponseWriter, r *http.Request, start time.Time) {
	if r.Method != http.MethodPost {
		writeFalconError(w, start, http.StatusMethodNotAllowed, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req struct {
		IDs []string `json:"ids"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, "invalid JSON request body")
		return
	}
	if len(req.IDs) == 0 {
		writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, "ids list must not be empty")
		return
	}

	t.mu.Lock()
	if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
		t.mu.Unlock()
		writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to bootstrap detections")
		return
	}
	resources := make([]Detection, 0, len(req.IDs))
	var errs []FalconError
	seen := make(map[string]bool)
	for _, id := range req.IDs {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		var det Detection
		err := t.repo.Get(r.Context(), kindDetection, id, &det)
		if errors.Is(err, store.ErrNotFound) {
			errs = append(errs, FalconError{
				Code:    http.StatusNotFound,
				Message: fmt.Sprintf("detection not found: %s", id),
				ID:      id,
			})
			continue
		}
		if err != nil {
			t.mu.Unlock()
			writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to load detection")
			return
		}
		det = t.refreshDetectionDeviceLocked(r.Context(), det)
		resources = append(resources, det)
	}
	t.mu.Unlock()

	writeFalconOK(w, start, http.StatusOK, resources, nil, errs...)
}

func (t *Twin) handlePatchDetections(w http.ResponseWriter, r *http.Request, start time.Time, cred saasutil.Credential) {
	if r.Method != http.MethodPatch {
		writeFalconError(w, start, http.StatusMethodNotAllowed, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req struct {
		IDs            []string `json:"ids"`
		Status         *string  `json:"status"`
		AssignedToUUID *string  `json:"assigned_to_uuid"`
		Comment        *string  `json:"comment"`
		ShowInUI       *bool    `json:"show_in_ui"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, "invalid JSON request body")
		return
	}
	if len(req.IDs) == 0 {
		writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, "ids list must not be empty")
		return
	}
	if req.Status != nil {
		st := strings.ToLower(strings.TrimSpace(*req.Status))
		if !validDetectionStatuses[st] {
			writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, fmt.Sprintf("invalid detection status %q", *req.Status))
			return
		}
		*req.Status = st
	}

	now := store.NowUTC()
	var (
		updated []string
		errs    []FalconError
		events  []struct {
			message string
			fields  map[string]any
		}
	)

	t.mu.Lock()
	if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
		t.mu.Unlock()
		writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to bootstrap detections")
		return
	}

	seen := make(map[string]bool)
	for _, id := range req.IDs {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		var det Detection
		err := t.repo.Get(r.Context(), kindDetection, id, &det)
		if errors.Is(err, store.ErrNotFound) {
			errs = append(errs, FalconError{
				Code:    http.StatusNotFound,
				Message: fmt.Sprintf("detection not found: %s", id),
				ID:      id,
			})
			continue
		}
		if err != nil {
			t.mu.Unlock()
			writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to read detection")
			return
		}

		if req.Status != nil {
			det.Status = *req.Status
		}
		if req.AssignedToUUID != nil {
			det.AssignedToUUID = strings.TrimSpace(*req.AssignedToUUID)
		}
		if req.Comment != nil {
			det.Comment = *req.Comment
		}
		if req.ShowInUI != nil {
			det.ShowInUI = *req.ShowInUI
		}
		det.UpdatedTimestamp = now

		if err := t.repo.Put(r.Context(), kindDetection, det.DetectionID, det); err != nil {
			t.mu.Unlock()
			writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to update detection")
			return
		}
		updated = append(updated, det.DetectionID)
		events = append(events, struct {
			message string
			fields  map[string]any
		}{
			message: fmt.Sprintf("EDR detection %s updated: status=%s assigned_to=%s", det.DetectionID, det.Status, det.AssignedToUUID),
			fields: map[string]any{
				"detection_id":     det.DetectionID,
				"device_id":        det.Device.DeviceID,
				"hostname":         det.Device.Hostname,
				"status":           det.Status,
				"assigned_to_uuid": det.AssignedToUUID,
				"show_in_ui":       det.ShowInUI,
				"actor":            firstNonEmpty(cred.Owner, cred.ClientID, "simverse-edr"),
			},
		})
	}
	t.mu.Unlock()

	for _, ev := range events {
		t.emitTelemetry("security", "info", ev.message, ev.fields)
	}

	if len(updated) == 0 && len(errs) > 0 {
		writeFalconOK(w, start, http.StatusNotFound, []string{}, nil, errs...)
		return
	}
	writeFalconOK(w, start, http.StatusOK, updated, nil, errs...)
}

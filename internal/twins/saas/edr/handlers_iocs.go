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

var validIOCTypes = map[string]bool{
	"sha256": true,
	"md5":    true,
	"ipv4":   true,
	"ipv6":   true,
	"domain": true,
}

var validIOCActions = map[string]bool{
	"prevent":       true,
	"detect":        true,
	"no_action":     true,
	"allow":         true,
	"prevent_no_ui": true,
}

func normalizeIOCValue(iocType, val string) string {
	val = strings.TrimSpace(val)
	switch strings.ToLower(strings.TrimSpace(iocType)) {
	case "sha256", "md5", "domain", "ipv6":
		return strings.ToLower(val)
	default:
		return val
	}
}

func (t *Twin) listIndicatorsLocked(ctx context.Context) ([]Indicator, error) {
	if err := t.ensureBootstrappedLocked(ctx); err != nil {
		return nil, err
	}
	recs, err := t.repo.List(ctx, kindIndicator)
	if err != nil {
		return nil, err
	}
	out := make([]Indicator, 0, len(recs))
	for _, rec := range recs {
		var ioc Indicator
		if err := json.Unmarshal(rec.Payload, &ioc); err == nil {
			out = append(out, ioc)
		}
	}
	return out, nil
}

func indicatorFieldResolver(ioc Indicator) fqlFieldResolver {
	return func(field string) []string {
		switch field {
		case "id":
			return []string{ioc.ID}
		case "type":
			return []string{ioc.Type}
		case "value":
			return []string{ioc.Value}
		case "action":
			return []string{ioc.Action}
		case "severity":
			return []string{ioc.Severity}
		case "source":
			return []string{ioc.Source}
		case "description":
			return []string{ioc.Description}
		case "applied_globally":
			return []string{strconv.FormatBool(ioc.AppliedGlobally)}
		case "platforms":
			return ioc.Platforms
		case "tags":
			return ioc.Tags
		default:
			return nil
		}
	}
}

func (t *Twin) handleQueryIndicators(w http.ResponseWriter, r *http.Request, start time.Time) {
	if r.Method != http.MethodGet {
		writeFalconError(w, start, http.StatusMethodNotAllowed, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	filterExpr := strings.TrimSpace(r.URL.Query().Get("filter"))
	typeQ := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("type")))
	valueQ := strings.TrimSpace(r.URL.Query().Get("value"))
	actionQ := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("action")))
	sortParam := strings.TrimSpace(r.URL.Query().Get("sort"))
	offset := saasutil.IntQuery(r, "offset", 0, 100000)
	limit := saasutil.IntQuery(r, "limit", 100, 5000)

	t.mu.Lock()
	iocs, err := t.listIndicatorsLocked(r.Context())
	t.mu.Unlock()
	if err != nil {
		writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to load indicators")
		return
	}

	filtered := make([]Indicator, 0, len(iocs))
	for _, ioc := range iocs {
		if typeQ != "" && !strings.EqualFold(ioc.Type, typeQ) {
			continue
		}
		if valueQ != "" && !strings.EqualFold(ioc.Value, valueQ) {
			continue
		}
		if actionQ != "" && !strings.EqualFold(ioc.Action, actionQ) {
			continue
		}
		if filterExpr != "" {
			ok, ferr := matchFQL(filterExpr, indicatorFieldResolver(ioc))
			if ferr != nil {
				writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, "invalid filter: "+ferr.Error())
				return
			}
			if !ok {
				continue
			}
		}
		filtered = append(filtered, ioc)
	}

	sortIndicators(filtered, sortParam)

	total := len(filtered)
	page, _ := saasutil.PaginateSlice(filtered, offset, limit)
	ids := make([]string, 0, len(page))
	for _, ioc := range page {
		ids = append(ids, ioc.ID)
	}

	writeFalconOK(w, start, http.StatusOK, ids, &FalconPagination{
		Offset: offset,
		Limit:  limit,
		Total:  total,
	})
}

func sortIndicators(iocs []Indicator, sortParam string) {
	if sortParam == "" {
		sort.Slice(iocs, func(i, j int) bool {
			return iocs[i].ID < iocs[j].ID
		})
		return
	}
	field, dir := parseSortParam(sortParam)
	desc := dir == "desc"
	sort.Slice(iocs, func(i, j int) bool {
		var a, b string
		switch field {
		case "type":
			a, b = iocs[i].Type, iocs[j].Type
		case "value":
			a, b = iocs[i].Value, iocs[j].Value
		case "action":
			a, b = iocs[i].Action, iocs[j].Action
		case "created_on":
			a, b = iocs[i].CreatedOn, iocs[j].CreatedOn
		case "modified_on":
			a, b = iocs[i].ModifiedOn, iocs[j].ModifiedOn
		default:
			a, b = iocs[i].ID, iocs[j].ID
		}
		if desc {
			return a > b
		}
		return a < b
	})
}

func (t *Twin) handleIndicatorsEntities(w http.ResponseWriter, r *http.Request, start time.Time, cred saasutil.Credential) {
	switch r.Method {
	case http.MethodGet:
		t.handleGetIndicators(w, r, start)
	case http.MethodPost:
		t.handleCreateIndicators(w, r, start, cred)
	case http.MethodPatch:
		t.handlePatchIndicators(w, r, start, cred)
	case http.MethodDelete:
		t.handleDeleteIndicators(w, r, start, cred)
	default:
		writeFalconError(w, start, http.StatusMethodNotAllowed, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (t *Twin) handleGetIndicators(w http.ResponseWriter, r *http.Request, start time.Time) {
	ids := parseIDsQuery(r)
	filterExpr := strings.TrimSpace(r.URL.Query().Get("filter"))

	t.mu.Lock()
	if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
		t.mu.Unlock()
		writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to bootstrap indicators")
		return
	}

	if len(ids) == 0 {
		all, err := t.listIndicatorsLocked(r.Context())
		t.mu.Unlock()
		if err != nil {
			writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to list indicators")
			return
		}
		out := make([]Indicator, 0, len(all))
		for _, ioc := range all {
			if filterExpr != "" {
				ok, ferr := matchFQL(filterExpr, indicatorFieldResolver(ioc))
				if ferr != nil {
					writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, "invalid filter: "+ferr.Error())
					return
				}
				if !ok {
					continue
				}
			}
			out = append(out, ioc)
		}
		sortIndicators(out, "")
		writeFalconOK(w, start, http.StatusOK, out, nil)
		return
	}

	found := make([]Indicator, 0, len(ids))
	var errs []FalconError
	for _, id := range ids {
		var ioc Indicator
		err := t.repo.Get(r.Context(), kindIndicator, id, &ioc)
		if errors.Is(err, store.ErrNotFound) {
			errs = append(errs, FalconError{
				Code:    http.StatusNotFound,
				Message: fmt.Sprintf("indicator not found: %s", id),
				ID:      id,
			})
			continue
		}
		if err != nil {
			t.mu.Unlock()
			writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to read indicator")
			return
		}
		found = append(found, ioc)
	}
	t.mu.Unlock()

	writeFalconOK(w, start, http.StatusOK, found, nil, errs...)
}

type indicatorInput struct {
	ID              string   `json:"id"`
	Type            string   `json:"type"`
	Value           string   `json:"value"`
	Action          string   `json:"action"`
	Severity        string   `json:"severity"`
	Platforms       []string `json:"platforms"`
	AppliedGlobally *bool    `json:"applied_globally"`
	Description     string   `json:"description"`
	Source          string   `json:"source"`
	Expiration      string   `json:"expiration"`
	Tags            []string `json:"tags"`
}

func (t *Twin) handleCreateIndicators(w http.ResponseWriter, r *http.Request, start time.Time, cred saasutil.Credential) {
	var raw map[string]json.RawMessage
	if err := saasutil.DecodeJSON(r, &raw); err != nil {
		writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, "invalid JSON request body")
		return
	}

	var inputs []indicatorInput
	if listRaw, ok := raw["indicators"]; ok {
		if err := json.Unmarshal(listRaw, &inputs); err != nil {
			writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, "invalid indicators array")
			return
		}
	} else if _, hasType := raw["type"]; hasType {
		b, _ := json.Marshal(raw)
		var single indicatorInput
		if err := json.Unmarshal(b, &single); err != nil {
			writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, "invalid indicator object")
			return
		}
		inputs = []indicatorInput{single}
	}

	if len(inputs) == 0 {
		writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, "indicators list must not be empty")
		return
	}

	now := store.NowUTC()
	actor := firstNonEmpty(cred.Owner, cred.ClientID, "simverse-edr")
	var (
		created []Indicator
		errs    []FalconError
	)

	t.mu.Lock()
	existing, err := t.listIndicatorsLocked(r.Context())
	if err != nil {
		t.mu.Unlock()
		writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to load indicators")
		return
	}
	dupIndex := make(map[string]string, len(existing))
	for _, ex := range existing {
		dupIndex[ex.Type+"|"+ex.Value] = ex.ID
	}

	for _, in := range inputs {
		iocType := strings.ToLower(strings.TrimSpace(in.Type))
		if !validIOCTypes[iocType] {
			errs = append(errs, FalconError{
				Code:    http.StatusBadRequest,
				Message: fmt.Sprintf("unsupported indicator type %q (expected sha256, ipv4, domain, md5, or ipv6)", in.Type),
			})
			continue
		}
		val := normalizeIOCValue(iocType, in.Value)
		if val == "" {
			errs = append(errs, FalconError{
				Code:    http.StatusBadRequest,
				Message: "indicator value must not be empty",
			})
			continue
		}
		action := strings.ToLower(strings.TrimSpace(in.Action))
		if action == "" {
			action = "detect"
		}
		if !validIOCActions[action] {
			errs = append(errs, FalconError{
				Code:    http.StatusBadRequest,
				Message: fmt.Sprintf("unsupported indicator action %q (expected prevent, detect, no_action, allow, or prevent_no_ui)", in.Action),
			})
			continue
		}
		if prevID, exists := dupIndex[iocType+"|"+val]; exists {
			errs = append(errs, FalconError{
				Code:    http.StatusConflict,
				Message: fmt.Sprintf("indicator already exists for %s:%s", iocType, val),
				ID:      prevID,
			})
			continue
		}

		appliedGlobally := true
		if in.AppliedGlobally != nil {
			appliedGlobally = *in.AppliedGlobally
		}
		platforms := in.Platforms
		if len(platforms) == 0 {
			platforms = []string{"windows", "linux", "mac"}
		}
		severity := strings.ToLower(strings.TrimSpace(in.Severity))
		if severity == "" {
			severity = "medium"
		}
		ioc := Indicator{
			ID:              firstNonEmpty(in.ID, "ioc-"+saasutil.RandomID("", 8)),
			Type:            iocType,
			Value:           val,
			Action:          action,
			Severity:        severity,
			Platforms:       platforms,
			AppliedGlobally: appliedGlobally,
			Description:     in.Description,
			Source:          firstNonEmpty(in.Source, "api"),
			Expiration:      in.Expiration,
			Tags:            in.Tags,
			CreatedBy:       actor,
			CreatedOn:       now,
			ModifiedOn:      now,
		}
		if err := t.repo.Put(r.Context(), kindIndicator, ioc.ID, ioc); err != nil {
			t.mu.Unlock()
			writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to store indicator")
			return
		}
		dupIndex[ioc.Type+"|"+ioc.Value] = ioc.ID
		created = append(created, ioc)
	}
	t.mu.Unlock()

	for _, ioc := range created {
		t.emitTelemetry("security", "info", fmt.Sprintf("EDR IOC created: %s=%s action=%s", ioc.Type, ioc.Value, ioc.Action), map[string]any{
			"indicator_id": ioc.ID,
			"type":         ioc.Type,
			"value":        ioc.Value,
			"action":       ioc.Action,
			"severity":     ioc.Severity,
			"actor":        actor,
		})
	}

	if len(created) == 0 && len(errs) > 0 {
		status := errs[0].Code
		if status < 400 || status >= 600 {
			status = http.StatusBadRequest
		}
		writeFalconOK(w, start, status, []Indicator{}, nil, errs...)
		return
	}
	writeFalconOK(w, start, http.StatusCreated, created, nil, errs...)
}

func (t *Twin) handlePatchIndicators(w http.ResponseWriter, r *http.Request, start time.Time, cred saasutil.Credential) {
	var req struct {
		Indicators []struct {
			ID              string   `json:"id"`
			Action          *string  `json:"action"`
			Severity        *string  `json:"severity"`
			Description     *string  `json:"description"`
			Expiration      *string  `json:"expiration"`
			AppliedGlobally *bool    `json:"applied_globally"`
			Platforms       []string `json:"platforms"`
			Tags            []string `json:"tags"`
		} `json:"indicators"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, "invalid JSON request body")
		return
	}
	if len(req.Indicators) == 0 {
		writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, "indicators list must not be empty")
		return
	}

	now := store.NowUTC()
	var (
		updated []Indicator
		errs    []FalconError
	)

	t.mu.Lock()
	if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
		t.mu.Unlock()
		writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to bootstrap indicators")
		return
	}

	for _, patch := range req.Indicators {
		id := strings.TrimSpace(patch.ID)
		if id == "" {
			errs = append(errs, FalconError{Code: http.StatusBadRequest, Message: "indicator id is required"})
			continue
		}
		var ioc Indicator
		err := t.repo.Get(r.Context(), kindIndicator, id, &ioc)
		if errors.Is(err, store.ErrNotFound) {
			errs = append(errs, FalconError{Code: http.StatusNotFound, Message: "indicator not found: " + id, ID: id})
			continue
		}
		if err != nil {
			t.mu.Unlock()
			writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to read indicator")
			return
		}
		if patch.Action != nil {
			act := strings.ToLower(strings.TrimSpace(*patch.Action))
			if !validIOCActions[act] {
				errs = append(errs, FalconError{Code: http.StatusBadRequest, Message: fmt.Sprintf("unsupported indicator action %q", *patch.Action), ID: id})
				continue
			}
			ioc.Action = act
		}
		if patch.Severity != nil {
			ioc.Severity = strings.ToLower(strings.TrimSpace(*patch.Severity))
		}
		if patch.Description != nil {
			ioc.Description = *patch.Description
		}
		if patch.Expiration != nil {
			ioc.Expiration = *patch.Expiration
		}
		if patch.AppliedGlobally != nil {
			ioc.AppliedGlobally = *patch.AppliedGlobally
		}
		if patch.Platforms != nil {
			ioc.Platforms = patch.Platforms
		}
		if patch.Tags != nil {
			ioc.Tags = patch.Tags
		}
		ioc.ModifiedOn = now

		if err := t.repo.Put(r.Context(), kindIndicator, ioc.ID, ioc); err != nil {
			t.mu.Unlock()
			writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to save indicator")
			return
		}
		updated = append(updated, ioc)
	}
	t.mu.Unlock()

	if len(updated) == 0 && len(errs) > 0 {
		writeFalconOK(w, start, errs[0].Code, []Indicator{}, nil, errs...)
		return
	}
	writeFalconOK(w, start, http.StatusOK, updated, nil, errs...)
}

func (t *Twin) handleDeleteIndicators(w http.ResponseWriter, r *http.Request, start time.Time, cred saasutil.Credential) {
	ids := parseIDsQuery(r)
	filterExpr := strings.TrimSpace(r.URL.Query().Get("filter"))

	if len(ids) == 0 && filterExpr == "" && r.Body != nil {
		var body struct {
			IDs []string `json:"ids"`
		}
		if err := saasutil.DecodeJSON(r, &body); err == nil {
			for _, id := range body.IDs {
				if s := strings.TrimSpace(id); s != "" {
					ids = append(ids, s)
				}
			}
		}
	}

	if len(ids) == 0 && filterExpr == "" {
		writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, "ids or filter parameter is required")
		return
	}

	var (
		deleted []string
		errs    []FalconError
	)

	t.mu.Lock()
	if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
		t.mu.Unlock()
		writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to bootstrap indicators")
		return
	}

	if filterExpr != "" && len(ids) == 0 {
		all, err := t.listIndicatorsLocked(r.Context())
		if err != nil {
			t.mu.Unlock()
			writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to load indicators")
			return
		}
		for _, ioc := range all {
			ok, ferr := matchFQL(filterExpr, indicatorFieldResolver(ioc))
			if ferr != nil {
				t.mu.Unlock()
				writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, "invalid filter: "+ferr.Error())
				return
			}
			if ok {
				ids = append(ids, ioc.ID)
			}
		}
	}

	for _, id := range ids {
		ok, err := t.repo.Delete(r.Context(), kindIndicator, id)
		if err != nil {
			t.mu.Unlock()
			writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to delete indicator")
			return
		}
		if !ok {
			errs = append(errs, FalconError{
				Code:    http.StatusNotFound,
				Message: fmt.Sprintf("indicator not found: %s", id),
				ID:      id,
			})
			continue
		}
		deleted = append(deleted, id)
	}
	t.mu.Unlock()

	for _, id := range deleted {
		t.emitTelemetry("security", "info", fmt.Sprintf("EDR IOC deleted: %s", id), map[string]any{
			"indicator_id": id,
			"actor":        firstNonEmpty(cred.Owner, cred.ClientID, "simverse-edr"),
		})
	}

	if len(deleted) == 0 && len(errs) > 0 {
		writeFalconOK(w, start, http.StatusNotFound, []string{}, nil, errs...)
		return
	}
	if deleted == nil {
		deleted = []string{}
	}
	writeFalconOK(w, start, http.StatusOK, deleted, nil, errs...)
}

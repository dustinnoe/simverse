package hubspot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func parseAfterOffset(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

func parsePropertiesParam(r *http.Request) []string {
	vals := r.URL.Query()["properties"]
	if len(vals) == 0 {
		return nil
	}
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		for _, part := range strings.Split(v, ",") {
			p := strings.TrimSpace(part)
			if p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

func parseCSVQuery(r *http.Request, key string) []string {
	vals := r.URL.Query()[key]
	if len(vals) == 0 {
		return nil
	}
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		for _, part := range strings.Split(v, ",") {
			p := strings.TrimSpace(part)
			if p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

func filterObjectProperties(obj CRMObject, requested []string) map[string]string {
	if len(requested) == 0 {
		cp := make(map[string]string, len(obj.Properties))
		for k, v := range obj.Properties {
			cp[k] = v
		}
		return cp
	}
	out := make(map[string]string, len(requested)+3)
	// HubSpot CRM v3 always includes these three system properties alongside requested ones.
	for _, sys := range []string{"createdate", "hs_object_id", "lastmodifieddate"} {
		if v, ok := obj.Properties[sys]; ok {
			out[sys] = v
		}
	}
	for _, req := range requested {
		if v, ok := obj.Properties[req]; ok {
			out[req] = v
		}
	}
	return out
}

func (t *Twin) formatObjectResponse(ctx context.Context, objectType string, obj CRMObject, requestedProps []string, includeAssocs []string) map[string]any {
	resp := map[string]any{
		"id":         obj.ID,
		"properties": filterObjectProperties(obj, requestedProps),
		"createdAt":  obj.CreatedAt,
		"updatedAt":  obj.UpdatedAt,
		"archived":   obj.Archived,
	}
	if obj.Archived && obj.ArchivedAt != "" {
		resp["archivedAt"] = obj.ArchivedAt
	}
	if len(includeAssocs) > 0 {
		assocsMap := make(map[string]any)
		for _, rawTo := range includeAssocs {
			toType, ok := normalizeObjectType(rawTo)
			if !ok {
				continue
			}
			recs, err := t.listAssociationsFrom(ctx, objectType, obj.ID, toType)
			if err != nil || len(recs) == 0 {
				continue
			}
			results := make([]map[string]any, 0, len(recs))
			for _, ar := range recs {
				typeName := objectSingular(objectType) + "_to_" + objectSingular(toType)
				results = append(results, map[string]any{
					"id":   ar.ToID,
					"type": typeName,
				})
			}
			assocsMap[toType] = map[string]any{"results": results}
		}
		if len(assocsMap) > 0 {
			resp["associations"] = assocsMap
		}
	}
	return resp
}

func (t *Twin) listObjects(ctx context.Context, objectType string) ([]CRMObject, error) {
	recs, err := t.repo.List(ctx, kindObjectPrefix+objectType)
	if err != nil {
		return nil, err
	}
	out := make([]CRMObject, 0, len(recs))
	for _, rec := range recs {
		var obj CRMObject
		if err := json.Unmarshal(rec.Payload, &obj); err == nil {
			if obj.Properties == nil {
				obj.Properties = map[string]string{}
			}
			out = append(out, obj)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		ni, erri := strconv.ParseInt(out[i].ID, 10, 64)
		nj, errj := strconv.ParseInt(out[j].ID, 10, 64)
		if erri == nil && errj == nil {
			return ni < nj
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (t *Twin) findObject(ctx context.Context, objectType, idOrVal, idProperty string, includeArchived bool) (CRMObject, bool, error) {
	idProperty = strings.TrimSpace(idProperty)
	if idProperty == "" || strings.EqualFold(idProperty, "hs_object_id") || strings.EqualFold(idProperty, "id") {
		var obj CRMObject
		err := t.repo.Get(ctx, kindObjectPrefix+objectType, idOrVal, &obj)
		if errors.Is(err, store.ErrNotFound) {
			return CRMObject{}, false, nil
		}
		if err != nil {
			return CRMObject{}, false, err
		}
		if obj.Archived && !includeArchived {
			return CRMObject{}, false, nil
		}
		if obj.Properties == nil {
			obj.Properties = map[string]string{}
		}
		return obj, true, nil
	}

	// Lookup by custom/unique property (e.g. ?idProperty=email on contacts).
	objs, err := t.listObjects(ctx, objectType)
	if err != nil {
		return CRMObject{}, false, err
	}
	caseInsensitive := strings.EqualFold(idProperty, "email") || strings.EqualFold(idProperty, "domain")
	for _, obj := range objs {
		if obj.Archived && !includeArchived {
			continue
		}
		val, ok := obj.Properties[idProperty]
		if !ok {
			continue
		}
		if (caseInsensitive && strings.EqualFold(val, idOrVal)) || (!caseInsensitive && val == idOrVal) {
			return obj, true, nil
		}
	}
	return CRMObject{}, false, nil
}

// --- CRM v3 Objects Router ---

func (t *Twin) handleCRMObjects(w http.ResponseWriter, r *http.Request, rel string) {
	parts := strings.Split(strings.Trim(rel, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "CRM objectType is required")
		return
	}
	objectType, ok := normalizeObjectType(parts[0])
	if !ok {
		writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Unsupported CRM objectType: "+parts[0])
		return
	}

	// Collection: /crm/v3/objects/{type}
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.handleListCRMObjects(w, r, objectType)
		case http.MethodPost:
			t.handleCreateCRMObject(w, r, objectType)
		default:
			writeHubSpotError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
		return
	}

	// Search: /crm/v3/objects/{type}/search
	if len(parts) == 2 && parts[1] == "search" {
		if r.Method != http.MethodPost {
			writeHubSpotError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Search requires POST")
			return
		}
		t.handleSearchCRMObjects(w, r, objectType)
		return
	}

	// Batch: /crm/v3/objects/{type}/batch/{create|read|update|archive}
	if len(parts) == 3 && parts[1] == "batch" {
		if r.Method != http.MethodPost {
			writeHubSpotError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Batch endpoints require POST")
			return
		}
		switch parts[2] {
		case "create":
			t.handleBatchCreate(w, r, objectType)
		case "read":
			t.handleBatchRead(w, r, objectType)
		case "update":
			t.handleBatchUpdate(w, r, objectType)
		case "archive":
			t.handleBatchArchive(w, r, objectType)
		default:
			writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "Unknown batch action: "+parts[2])
		}
		return
	}

	// Single object: /crm/v3/objects/{type}/{id}
	if len(parts) == 2 {
		objectID := parts[1]
		switch r.Method {
		case http.MethodGet:
			t.handleGetCRMObject(w, r, objectType, objectID)
		case http.MethodPatch:
			t.handlePatchCRMObject(w, r, objectType, objectID)
		case http.MethodDelete:
			t.handleDeleteCRMObject(w, r, objectType, objectID)
		default:
			writeHubSpotError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
		return
	}

	writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "CRM object endpoint not found")
}

func (t *Twin) handleListCRMObjects(w http.ResponseWriter, r *http.Request, objectType string) {
	objs, err := t.listObjects(r.Context(), objectType)
	if err != nil {
		writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	wantArchived := strings.EqualFold(r.URL.Query().Get("archived"), "true")
	filtered := make([]CRMObject, 0, len(objs))
	for _, o := range objs {
		if o.Archived == wantArchived {
			filtered = append(filtered, o)
		}
	}

	limit := saasutil.IntQuery(r, "limit", 10, 100)
	offset := parseAfterOffset(r.URL.Query().Get("after"))
	page, hasMore := saasutil.PaginateSlice(filtered, offset, limit)

	reqProps := parsePropertiesParam(r)
	includeAssocs := parseCSVQuery(r, "associations")

	results := make([]map[string]any, 0, len(page))
	for _, o := range page {
		results = append(results, t.formatObjectResponse(r.Context(), objectType, o, reqProps, includeAssocs))
	}

	resp := map[string]any{"results": results}
	if hasMore {
		nextAfter := strconv.Itoa(offset + len(page))
		resp["paging"] = map[string]any{
			"next": map[string]any{
				"after": nextAfter,
				"link":  fmt.Sprintf("https://api.hubapi.%s/crm/v3/objects/%s?limit=%d&after=%s", t.tld, objectType, limit, nextAfter),
			},
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

type inlineAssociationInput struct {
	To           struct {
		ID string `json:"id"`
	} `json:"to"`
	ToObjectType string                 `json:"toObjectType,omitempty"`
	Types        []AssociationInputSpec `json:"types"`
}

type createObjectInput struct {
	Properties   map[string]any           `json:"properties"`
	Associations []inlineAssociationInput `json:"associations,omitempty"`
}

func (t *Twin) createObjectLocked(ctx context.Context, objectType string, input createObjectInput) (CRMObject, int, string, error) {
	props := make(map[string]string, len(input.Properties)+3)
	for k, v := range input.Properties {
		if v != nil {
			props[k] = fmt.Sprint(v)
		}
	}

	// Enforce unique contact email (HubSpot returns 409 CONFLICT on duplicate contact email).
	if objectType == "contacts" {
		if email := strings.TrimSpace(props["email"]); email != "" {
			if existing, found, err := t.findObject(ctx, "contacts", email, "email", false); err == nil && found {
				return CRMObject{}, http.StatusConflict, "Contact already exists. Existing ID: " + existing.ID, nil
			}
		}
	}

	id, err := t.nextID(ctx, "obj_"+objectType, 101)
	if err != nil {
		return CRMObject{}, http.StatusInternalServerError, "", err
	}
	now := nowISO()
	props["hs_object_id"] = id
	if props["createdate"] == "" {
		props["createdate"] = now
	}
	props["lastmodifieddate"] = now

	obj := CRMObject{
		ID:         id,
		Properties: props,
		CreatedAt:  now,
		UpdatedAt:  now,
		Archived:   false,
	}
	if err := t.repo.Put(ctx, kindObjectPrefix+objectType, id, obj); err != nil {
		return CRMObject{}, http.StatusInternalServerError, "", err
	}

	// Process inline associations if supplied.
	for _, assoc := range input.Associations {
		toID := strings.TrimSpace(assoc.To.ID)
		if toID == "" {
			continue
		}
		toType, ok := normalizeObjectType(assoc.ToObjectType)
		if !ok {
			inferredTypeID := 0
			if len(assoc.Types) > 0 {
				inferredTypeID = assoc.Types[0].AssociationTypeID
				if inferredTypeID == 0 {
					inferredTypeID = assoc.Types[0].TypeID
				}
			}
			toType = inferToObjectTypeFromAssocID(objectType, inferredTypeID)
		}
		specs := normalizeAssociationInputSpecs(objectType, toType, assoc.Types)
		_ = t.saveBidirectionalAssociation(ctx, objectType, id, toType, toID, specs)
	}

	t.dispatchWebhookEvents(ctx, objectSingular(objectType)+".creation", id, nil)
	return obj, http.StatusCreated, "", nil
}

func (t *Twin) handleCreateCRMObject(w http.ResponseWriter, r *http.Request, objectType string) {
	var req createObjectInput
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Invalid JSON payload")
		return
	}
	if req.Properties == nil {
		writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "properties object is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	obj, status, conflictMsg, err := t.createObjectLocked(r.Context(), objectType, req)
	if err != nil {
		writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if status == http.StatusConflict {
		writeHubSpotError(w, http.StatusConflict, "CONFLICT", conflictMsg)
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, t.formatObjectResponse(r.Context(), objectType, obj, nil, nil))
}

func (t *Twin) handleGetCRMObject(w http.ResponseWriter, r *http.Request, objectType, objectID string) {
	idProperty := r.URL.Query().Get("idProperty")
	includeArchived := strings.EqualFold(r.URL.Query().Get("archived"), "true")
	obj, found, err := t.findObject(r.Context(), objectType, objectID, idProperty, includeArchived)
	if err != nil {
		writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if !found {
		writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", fmt.Sprintf("Object not found: %s/%s", objectType, objectID))
		return
	}
	reqProps := parsePropertiesParam(r)
	includeAssocs := parseCSVQuery(r, "associations")
	saasutil.WriteJSON(w, http.StatusOK, t.formatObjectResponse(r.Context(), objectType, obj, reqProps, includeAssocs))
}

func (t *Twin) handlePatchCRMObject(w http.ResponseWriter, r *http.Request, objectType, objectID string) {
	var req struct {
		Properties map[string]any `json:"properties"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Invalid JSON payload")
		return
	}
	if req.Properties == nil {
		writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "properties object is required")
		return
	}

	idProperty := r.URL.Query().Get("idProperty")
	t.mu.Lock()
	defer t.mu.Unlock()
	obj, found, err := t.findObject(r.Context(), objectType, objectID, idProperty, false)
	if err != nil {
		writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if !found {
		writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", fmt.Sprintf("Object not found: %s/%s", objectType, objectID))
		return
	}

	changed := make(map[string]string)
	for k, v := range req.Properties {
		if k == "hs_object_id" || k == "createdate" {
			continue
		}
		var strVal string
		if v != nil {
			strVal = fmt.Sprint(v)
		}
		if obj.Properties[k] != strVal {
			changed[k] = strVal
		}
		obj.Properties[k] = strVal
	}
	now := nowISO()
	obj.UpdatedAt = now
	obj.Properties["lastmodifieddate"] = now
	obj.Properties["hs_object_id"] = obj.ID

	if err := t.repo.Put(r.Context(), kindObjectPrefix+objectType, obj.ID, obj); err != nil {
		writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if len(changed) > 0 {
		t.dispatchWebhookEvents(r.Context(), objectSingular(objectType)+".propertyChange", obj.ID, changed)
	}
	saasutil.WriteJSON(w, http.StatusOK, t.formatObjectResponse(r.Context(), objectType, obj, nil, nil))
}

func (t *Twin) handleDeleteCRMObject(w http.ResponseWriter, r *http.Request, objectType, objectID string) {
	idProperty := r.URL.Query().Get("idProperty")
	t.mu.Lock()
	defer t.mu.Unlock()
	obj, found, err := t.findObject(r.Context(), objectType, objectID, idProperty, false)
	if err != nil {
		writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if !found {
		writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", fmt.Sprintf("Object not found: %s/%s", objectType, objectID))
		return
	}

	now := nowISO()
	obj.Archived = true
	obj.ArchivedAt = now
	obj.UpdatedAt = now
	obj.Properties["lastmodifieddate"] = now
	if err := t.repo.Put(r.Context(), kindObjectPrefix+objectType, obj.ID, obj); err != nil {
		writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	t.dispatchWebhookEvents(r.Context(), objectSingular(objectType)+".deletion", obj.ID, nil)
	w.WriteHeader(http.StatusNoContent)
}

// --- CRM v3 Batch Endpoints ---

func (t *Twin) handleBatchCreate(w http.ResponseWriter, r *http.Request, objectType string) {
	var req struct {
		Inputs []createObjectInput `json:"inputs"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Invalid JSON payload")
		return
	}
	if len(req.Inputs) == 0 {
		writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "inputs array must not be empty")
		return
	}
	if len(req.Inputs) > 100 {
		writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Batch size exceeds maximum of 100 inputs")
		return
	}

	startedAt := nowISO()
	t.mu.Lock()
	defer t.mu.Unlock()

	results := make([]map[string]any, 0, len(req.Inputs))
	errs := make([]map[string]any, 0)
	for _, inp := range req.Inputs {
		if inp.Properties == nil {
			errs = append(errs, map[string]any{
				"status":   "error",
				"category": "VALIDATION_ERROR",
				"message":  "properties object is required",
			})
			continue
		}
		obj, status, conflictMsg, err := t.createObjectLocked(r.Context(), objectType, inp)
		if err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		if status == http.StatusConflict {
			errs = append(errs, map[string]any{
				"status":   "error",
				"category": "CONFLICT",
				"message":  conflictMsg,
			})
			continue
		}
		results = append(results, t.formatObjectResponse(r.Context(), objectType, obj, nil, nil))
	}

	resp := map[string]any{
		"status":      "COMPLETE",
		"results":     results,
		"startedAt":   startedAt,
		"completedAt": nowISO(),
	}
	statusCode := http.StatusCreated
	if len(errs) > 0 {
		resp["numErrors"] = len(errs)
		resp["errors"] = errs
		statusCode = http.StatusMultiStatus
	}
	saasutil.WriteJSON(w, statusCode, resp)
}

func (t *Twin) handleBatchRead(w http.ResponseWriter, r *http.Request, objectType string) {
	var req struct {
		Properties []string `json:"properties"`
		IDProperty string   `json:"idProperty"`
		Inputs     []struct {
			ID string `json:"id"`
		} `json:"inputs"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Invalid JSON payload")
		return
	}
	if len(req.Inputs) == 0 {
		writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "inputs array must not be empty")
		return
	}

	startedAt := nowISO()
	includeArchived := strings.EqualFold(r.URL.Query().Get("archived"), "true")
	results := make([]map[string]any, 0, len(req.Inputs))
	errs := make([]map[string]any, 0)

	for _, inp := range req.Inputs {
		obj, found, err := t.findObject(r.Context(), objectType, inp.ID, req.IDProperty, includeArchived)
		if err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		if !found {
			errs = append(errs, map[string]any{
				"status":   "error",
				"category": "OBJECT_NOT_FOUND",
				"message":  fmt.Sprintf("Could not get some %s objects, they may be deleted: %s", objectType, inp.ID),
			})
			continue
		}
		results = append(results, t.formatObjectResponse(r.Context(), objectType, obj, req.Properties, nil))
	}

	resp := map[string]any{
		"status":      "COMPLETE",
		"results":     results,
		"startedAt":   startedAt,
		"completedAt": nowISO(),
	}
	statusCode := http.StatusOK
	if len(errs) > 0 {
		resp["numErrors"] = len(errs)
		resp["errors"] = errs
		statusCode = http.StatusMultiStatus
	}
	saasutil.WriteJSON(w, statusCode, resp)
}

func (t *Twin) handleBatchUpdate(w http.ResponseWriter, r *http.Request, objectType string) {
	var req struct {
		Inputs []struct {
			ID         string         `json:"id"`
			IDProperty string         `json:"idProperty,omitempty"`
			Properties map[string]any `json:"properties"`
		} `json:"inputs"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Invalid JSON payload")
		return
	}
	if len(req.Inputs) == 0 {
		writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "inputs array must not be empty")
		return
	}

	startedAt := nowISO()
	t.mu.Lock()
	defer t.mu.Unlock()

	results := make([]map[string]any, 0, len(req.Inputs))
	errs := make([]map[string]any, 0)

	for _, inp := range req.Inputs {
		obj, found, err := t.findObject(r.Context(), objectType, inp.ID, inp.IDProperty, false)
		if err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		if !found {
			errs = append(errs, map[string]any{
				"status":   "error",
				"category": "OBJECT_NOT_FOUND",
				"message":  fmt.Sprintf("Object not found: %s/%s", objectType, inp.ID),
			})
			continue
		}
		changed := make(map[string]string)
		for k, v := range inp.Properties {
			if k == "hs_object_id" || k == "createdate" {
				continue
			}
			var strVal string
			if v != nil {
				strVal = fmt.Sprint(v)
			}
			if obj.Properties[k] != strVal {
				changed[k] = strVal
			}
			obj.Properties[k] = strVal
		}
		now := nowISO()
		obj.UpdatedAt = now
		obj.Properties["lastmodifieddate"] = now
		if err := t.repo.Put(r.Context(), kindObjectPrefix+objectType, obj.ID, obj); err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		if len(changed) > 0 {
			t.dispatchWebhookEvents(r.Context(), objectSingular(objectType)+".propertyChange", obj.ID, changed)
		}
		results = append(results, t.formatObjectResponse(r.Context(), objectType, obj, nil, nil))
	}

	resp := map[string]any{
		"status":      "COMPLETE",
		"results":     results,
		"startedAt":   startedAt,
		"completedAt": nowISO(),
	}
	statusCode := http.StatusOK
	if len(errs) > 0 {
		resp["numErrors"] = len(errs)
		resp["errors"] = errs
		statusCode = http.StatusMultiStatus
	}
	saasutil.WriteJSON(w, statusCode, resp)
}

func (t *Twin) handleBatchArchive(w http.ResponseWriter, r *http.Request, objectType string) {
	var req struct {
		Inputs []struct {
			ID string `json:"id"`
		} `json:"inputs"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Invalid JSON payload")
		return
	}
	if len(req.Inputs) == 0 {
		writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "inputs array must not be empty")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	now := nowISO()
	for _, inp := range req.Inputs {
		obj, found, err := t.findObject(r.Context(), objectType, inp.ID, "", false)
		if err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		if !found {
			continue
		}
		obj.Archived = true
		obj.ArchivedAt = now
		obj.UpdatedAt = now
		obj.Properties["lastmodifieddate"] = now
		if err := t.repo.Put(r.Context(), kindObjectPrefix+objectType, obj.ID, obj); err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		t.dispatchWebhookEvents(r.Context(), objectSingular(objectType)+".deletion", obj.ID, nil)
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- CRM v3 Search Endpoint (/crm/v3/objects/{type}/search) ---

type searchFilter struct {
	PropertyName string   `json:"propertyName"`
	Operator     string   `json:"operator"`
	Value        string   `json:"value,omitempty"`
	HighValue    string   `json:"highValue,omitempty"`
	Values       []string `json:"values,omitempty"`
}

type searchFilterGroup struct {
	Filters []searchFilter `json:"filters"`
}

type searchSortSpec struct {
	PropertyName string
	Descending   bool
}

func parseSearchSorts(raw []json.RawMessage) []searchSortSpec {
	out := make([]searchSortSpec, 0, len(raw))
	for _, item := range raw {
		var str string
		if err := json.Unmarshal(item, &str); err == nil && str != "" {
			desc := false
			if strings.HasPrefix(str, "-") {
				desc = true
				str = strings.TrimPrefix(str, "-")
			}
			out = append(out, searchSortSpec{PropertyName: str, Descending: desc})
			continue
		}
		var obj struct {
			PropertyName string `json:"propertyName"`
			Direction    string `json:"direction"`
		}
		if err := json.Unmarshal(item, &obj); err == nil && obj.PropertyName != "" {
			out = append(out, searchSortSpec{
				PropertyName: obj.PropertyName,
				Descending:   strings.EqualFold(obj.Direction, "DESCENDING") || strings.EqualFold(obj.Direction, "DESC"),
			})
		}
	}
	return out
}

func compareValues(a, b string) int {
	if fa, erra := strconv.ParseFloat(a, 64); erra == nil {
		if fb, errb := strconv.ParseFloat(b, 64); errb == nil {
			switch {
			case fa < fb:
				return -1
			case fa > fb:
				return 1
			default:
				return 0
			}
		}
	}
	if ta, erra := time.Parse(time.RFC3339, a); erra == nil {
		if tb, errb := time.Parse(time.RFC3339, b); errb == nil {
			switch {
			case ta.Before(tb):
				return -1
			case ta.After(tb):
				return 1
			default:
				return 0
			}
		}
	}
	la, lb := strings.ToLower(a), strings.ToLower(b)
	switch {
	case la < lb:
		return -1
	case la > lb:
		return 1
	default:
		return 0
	}
}

func matchesFilter(obj CRMObject, f searchFilter) bool {
	val, exists := obj.Properties[f.PropertyName]
	trimmed := strings.TrimSpace(val)
	hasProp := exists && trimmed != ""
	op := strings.ToUpper(strings.TrimSpace(f.Operator))

	switch op {
	case "EQ":
		return exists && strings.EqualFold(val, f.Value)
	case "NEQ":
		return !exists || !strings.EqualFold(val, f.Value)
	case "CONTAINS_TOKEN":
		return exists && strings.Contains(strings.ToLower(val), strings.ToLower(f.Value))
	case "NOT_CONTAINS_TOKEN":
		return !exists || !strings.Contains(strings.ToLower(val), strings.ToLower(f.Value))
	case "GT":
		return hasProp && compareValues(val, f.Value) > 0
	case "GTE":
		return hasProp && compareValues(val, f.Value) >= 0
	case "LT":
		return hasProp && compareValues(val, f.Value) < 0
	case "LTE":
		return hasProp && compareValues(val, f.Value) <= 0
	case "BETWEEN":
		return hasProp && compareValues(val, f.Value) >= 0 && compareValues(val, f.HighValue) <= 0
	case "HAS_PROPERTY":
		return hasProp
	case "NOT_HAS_PROPERTY":
		return !hasProp
	case "IN":
		if !exists {
			return false
		}
		for _, candidate := range f.Values {
			if strings.EqualFold(val, candidate) {
				return true
			}
		}
		return false
	case "NOT_IN":
		if !exists {
			return true
		}
		for _, candidate := range f.Values {
			if strings.EqualFold(val, candidate) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func matchesFilterGroups(obj CRMObject, groups []searchFilterGroup) bool {
	if len(groups) == 0 {
		return true
	}
	for _, g := range groups {
		allMatch := true
		for _, f := range g.Filters {
			if !matchesFilter(obj, f) {
				allMatch = false
				break
			}
		}
		if allMatch {
			return true
		}
	}
	return false
}

func matchesQuery(obj CRMObject, query string) bool {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return true
	}
	if strings.Contains(strings.ToLower(obj.ID), q) {
		return true
	}
	for _, v := range obj.Properties {
		if strings.Contains(strings.ToLower(v), q) {
			return true
		}
	}
	return false
}

func (t *Twin) handleSearchCRMObjects(w http.ResponseWriter, r *http.Request, objectType string) {
	var req struct {
		FilterGroups []searchFilterGroup `json:"filterGroups"`
		Query        string              `json:"query"`
		Sorts        []json.RawMessage   `json:"sorts"`
		Properties   []string            `json:"properties"`
		Limit        int                 `json:"limit"`
		After        any                 `json:"after"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Invalid JSON search request")
		return
	}

	objs, err := t.listObjects(r.Context(), objectType)
	if err != nil {
		writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}

	matched := make([]CRMObject, 0, len(objs))
	for _, o := range objs {
		if o.Archived {
			continue
		}
		if !matchesFilterGroups(o, req.FilterGroups) {
			continue
		}
		if !matchesQuery(o, req.Query) {
			continue
		}
		matched = append(matched, o)
	}

	sorts := parseSearchSorts(req.Sorts)
	if len(sorts) > 0 {
		sort.SliceStable(matched, func(i, j int) bool {
			for _, sp := range sorts {
				va := matched[i].Properties[sp.PropertyName]
				vb := matched[j].Properties[sp.PropertyName]
				cmp := compareValues(va, vb)
				if cmp == 0 {
					continue
				}
				if sp.Descending {
					return cmp > 0
				}
				return cmp < 0
			}
			return false
		})
	}

	limit := req.Limit
	if limit <= 0 {
		limit = 10
	}
	if limit > 100 {
		limit = 100
	}
	afterStr := ""
	if req.After != nil {
		afterStr = fmt.Sprint(req.After)
	}
	offset := parseAfterOffset(afterStr)
	page, hasMore := saasutil.PaginateSlice(matched, offset, limit)

	results := make([]map[string]any, 0, len(page))
	for _, o := range page {
		results = append(results, t.formatObjectResponse(r.Context(), objectType, o, req.Properties, nil))
	}

	resp := map[string]any{
		"total":   len(matched),
		"results": results,
	}
	if hasMore {
		resp["paging"] = map[string]any{
			"next": map[string]any{
				"after": strconv.Itoa(offset + len(page)),
			},
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

// --- Associations API v4 (/crm/v4/objects/{fromType}/{fromId}/associations/...) ---

func normalizeAssociationInputSpecs(fromType, toType string, inputs []AssociationInputSpec) []AssociationTypeSpec {
	if len(inputs) == 0 {
		return []AssociationTypeSpec{
			{
				Category: "HUBSPOT_DEFINED",
				TypeID:   defaultAssociationTypeID(fromType, toType),
				Label:    nil,
			},
		}
	}
	out := make([]AssociationTypeSpec, 0, len(inputs))
	for _, in := range inputs {
		cat := strings.TrimSpace(in.AssociationCategory)
		if cat == "" {
			cat = strings.TrimSpace(in.Category)
		}
		if cat == "" {
			cat = "HUBSPOT_DEFINED"
		}
		tid := in.AssociationTypeID
		if tid == 0 {
			tid = in.TypeID
		}
		if tid == 0 {
			tid = defaultAssociationTypeID(fromType, toType)
		}
		var lbl *string
		if s := strings.TrimSpace(in.Label); s != "" {
			lbl = &s
		}
		out = append(out, AssociationTypeSpec{
			Category: cat,
			TypeID:   tid,
			Label:    lbl,
		})
	}
	return out
}

func (t *Twin) saveBidirectionalAssociation(ctx context.Context, fromType, fromID, toType, toID string, specs []AssociationTypeSpec) error {
	fwd := AssociationRecord{
		FromType: fromType,
		FromID:   fromID,
		ToType:   toType,
		ToID:     toID,
		Types:    specs,
	}
	if err := t.repo.Put(ctx, kindAssociation, assocKey(fromType, fromID, toType, toID), fwd); err != nil {
		return err
	}

	revSpecs := make([]AssociationTypeSpec, len(specs))
	for i, sp := range specs {
		revTID := sp.TypeID
		if sp.Category == "HUBSPOT_DEFINED" {
			revTID = reverseAssociationTypeID(fromType, toType, sp.TypeID)
		}
		revSpecs[i] = AssociationTypeSpec{
			Category: sp.Category,
			TypeID:   revTID,
			Label:    sp.Label,
		}
	}
	rev := AssociationRecord{
		FromType: toType,
		FromID:   toID,
		ToType:   fromType,
		ToID:     fromID,
		Types:    revSpecs,
	}
	return t.repo.Put(ctx, kindAssociation, assocKey(toType, toID, fromType, fromID), rev)
}

func (t *Twin) listAssociationsFrom(ctx context.Context, fromType, fromID, toType string) ([]AssociationRecord, error) {
	recs, err := t.repo.List(ctx, kindAssociation)
	if err != nil {
		return nil, err
	}
	out := make([]AssociationRecord, 0)
	for _, rec := range recs {
		var ar AssociationRecord
		if err := json.Unmarshal(rec.Payload, &ar); err == nil {
			if ar.FromType == fromType && ar.FromID == fromID && ar.ToType == toType {
				out = append(out, ar)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ToID < out[j].ToID })
	return out, nil
}

func (t *Twin) handleAssociationsV4(w http.ResponseWriter, r *http.Request, rel string) {
	parts := strings.Split(strings.Trim(rel, "/"), "/")
	// Expected shapes:
	//   {fromType}/{fromId}/associations/{toType}
	//   {fromType}/{fromId}/associations/{toType}/{toId}
	//   {fromType}/{fromId}/associations/default/{toType}/{toId}
	if len(parts) < 4 || parts[2] != "associations" {
		writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "Invalid v4 associations path")
		return
	}
	fromType, ok := normalizeObjectType(parts[0])
	if !ok {
		writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Unsupported fromObjectType: "+parts[0])
		return
	}
	fromID := parts[1]

	// Handle /associations/default/{toType}/{toId}
	isDefaultShorthand := false
	rest := parts[3:]
	if len(rest) == 3 && rest[0] == "default" {
		isDefaultShorthand = true
		rest = rest[1:]
	}
	if len(rest) < 1 || len(rest) > 2 {
		writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", "Invalid v4 associations path")
		return
	}
	toType, ok := normalizeObjectType(rest[0])
	if !ok {
		writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Unsupported toObjectType: "+rest[0])
		return
	}

	// Verify source object exists.
	if _, found, err := t.findObject(r.Context(), fromType, fromID, "", false); err != nil {
		writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	} else if !found {
		writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", fmt.Sprintf("Source object not found: %s/%s", fromType, fromID))
		return
	}

	// Collection: GET /crm/v4/objects/{fromType}/{fromId}/associations/{toType}
	if len(rest) == 1 {
		if r.Method != http.MethodGet {
			writeHubSpotError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
			return
		}
		assocs, err := t.listAssociationsFrom(r.Context(), fromType, fromID, toType)
		if err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		limit := saasutil.IntQuery(r, "limit", 500, 500)
		offset := parseAfterOffset(r.URL.Query().Get("after"))
		page, hasMore := saasutil.PaginateSlice(assocs, offset, limit)
		results := make([]map[string]any, 0, len(page))
		for _, ar := range page {
			results = append(results, map[string]any{
				"toObjectId":       parseIDOrString(ar.ToID),
				"associationTypes": ar.Types,
			})
		}
		resp := map[string]any{"results": results}
		if hasMore {
			resp["paging"] = map[string]any{
				"next": map[string]any{
					"after": strconv.Itoa(offset + len(page)),
				},
			}
		}
		saasutil.WriteJSON(w, http.StatusOK, resp)
		return
	}

	// Specific pair: GET/PUT/DELETE /crm/v4/objects/{fromType}/{fromId}/associations/{toType}/{toId}
	toID := rest[1]
	switch r.Method {
	case http.MethodGet:
		var ar AssociationRecord
		err := t.repo.Get(r.Context(), kindAssociation, assocKey(fromType, fromID, toType, toID), &ar)
		if errors.Is(err, store.ErrNotFound) {
			writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", fmt.Sprintf("Association not found between %s/%s and %s/%s", fromType, fromID, toType, toID))
			return
		}
		if err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"fromObjectTypeId": objectTypeID(fromType),
			"fromObjectId":     parseIDOrString(fromID),
			"toObjectTypeId":   objectTypeID(toType),
			"toObjectId":       parseIDOrString(toID),
			"associationTypes": ar.Types,
		})

	case http.MethodPut:
		// Verify target object exists.
		if _, found, err := t.findObject(r.Context(), toType, toID, "", false); err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		} else if !found {
			writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", fmt.Sprintf("Target object not found: %s/%s", toType, toID))
			return
		}

		var inputs []AssociationInputSpec
		if !isDefaultShorthand && r.Body != nil {
			body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			if err != nil {
				writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Failed to read body")
				return
			}
			trimmed := strings.TrimSpace(string(body))
			if trimmed != "" && trimmed != "{}" {
				if err := json.Unmarshal(body, &inputs); err != nil {
					writeHubSpotError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Association body must be a JSON array of association specs")
					return
				}
			}
		}

		specs := normalizeAssociationInputSpecs(fromType, toType, inputs)
		t.mu.Lock()
		defer t.mu.Unlock()
		if err := t.saveBidirectionalAssociation(r.Context(), fromType, fromID, toType, toID, specs); err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}

		labels := make([]string, 0)
		for _, sp := range specs {
			if sp.Label != nil && *sp.Label != "" {
				labels = append(labels, *sp.Label)
			}
		}
		t.dispatchWebhookEvents(r.Context(), "object.associationChange", fromID, nil)
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"fromObjectTypeId": objectTypeID(fromType),
			"fromObjectId":     parseIDOrString(fromID),
			"toObjectTypeId":   objectTypeID(toType),
			"toObjectId":       parseIDOrString(toID),
			"labels":           labels,
			"associationTypes": specs,
		})

	case http.MethodDelete:
		t.mu.Lock()
		defer t.mu.Unlock()
		deletedFwd, err := t.repo.Delete(r.Context(), kindAssociation, assocKey(fromType, fromID, toType, toID))
		if err != nil {
			writeHubSpotError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
		_, _ = t.repo.Delete(r.Context(), kindAssociation, assocKey(toType, toID, fromType, fromID))
		if !deletedFwd {
			writeHubSpotError(w, http.StatusNotFound, "OBJECT_NOT_FOUND", fmt.Sprintf("Association not found between %s/%s and %s/%s", fromType, fromID, toType, toID))
			return
		}
		t.dispatchWebhookEvents(r.Context(), "object.associationChange", fromID, nil)
		w.WriteHeader(http.StatusNoContent)

	default:
		writeHubSpotError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
	}
}

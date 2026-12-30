package openai

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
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

// --- Models ---

func (t *Twin) listEffectiveModels(ctx context.Context) []Model {
	byID := make(map[string]Model)
	for _, m := range defaultModels() {
		byID[m.ID] = m
	}
	recs, err := t.repo.List(ctx, kindModel)
	if err == nil {
		for _, rec := range recs {
			var m Model
			if json.Unmarshal(rec.Payload, &m) == nil && m.ID != "" {
				byID[m.ID] = m
			}
		}
	}
	out := make([]Model, 0, len(byID))
	for _, m := range byID {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

func (t *Twin) findModel(ctx context.Context, id string) (Model, bool) {
	for _, m := range t.listEffectiveModels(ctx) {
		if m.ID == id {
			return m, true
		}
	}
	return Model{}, false
}

// modelAccessible reports whether model exists in the effective catalog or is explicitly
// targeted by a seeded completion rule.
func (t *Twin) modelAccessible(ctx context.Context, id string) bool {
	if _, ok := t.findModel(ctx, id); ok {
		return true
	}
	for _, rule := range t.loadRules(ctx) {
		if rule.Model != "" && rule.Model != "*" && strings.EqualFold(rule.Model, id) {
			return true
		}
	}
	return false
}

func (t *Twin) routeModels(w http.ResponseWriter, r *http.Request, parts []string) {
	if len(parts) == 0 {
		if r.Method != http.MethodGet {
			writeOpenAIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed. Use GET.", nil, nil)
			return
		}
		models := t.listEffectiveModels(r.Context())
		saasutil.WriteJSON(w, http.StatusOK, ListResponse[Model]{
			Object: "list",
			Data:   models,
		})
		return
	}

	modelID := strings.Join(parts, "/")
	switch r.Method {
	case http.MethodGet:
		m, ok := t.findModel(r.Context(), modelID)
		if !ok {
			writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("The model '%s' does not exist", modelID), strPtr("model"), strPtr("model_not_found"))
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, m)
	case http.MethodDelete:
		// Only allow deleting seeded/custom models (not built-in system models).
		var custom Model
		if err := t.repo.Get(r.Context(), kindModel, modelID, &custom); err != nil {
			if _, isBuiltIn := t.findModel(r.Context(), modelID); isBuiltIn {
				writeOpenAIError(w, http.StatusForbidden, "invalid_request_error", fmt.Sprintf("You do not have permission to delete built-in model '%s'.", modelID), strPtr("model"), nil)
				return
			}
			writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("The model '%s' does not exist", modelID), strPtr("model"), strPtr("model_not_found"))
			return
		}
		_, _ = t.repo.Delete(r.Context(), kindModel, modelID)
		saasutil.WriteJSON(w, http.StatusOK, DeleteResponse{
			ID:      modelID,
			Object:  "model",
			Deleted: true,
		})
	default:
		writeOpenAIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", nil, nil)
	}
}

// --- Files ---

func (t *Twin) routeFiles(w http.ResponseWriter, r *http.Request, parts []string, _ reqMeta) {
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.listFiles(w, r)
		case http.MethodPost:
			t.uploadFile(w, r)
		default:
			writeOpenAIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", nil, nil)
		}
		return
	}

	id := parts[0]
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.getFile(w, r, id)
		case http.MethodDelete:
			t.deleteFile(w, r, id)
		default:
			writeOpenAIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", nil, nil)
		}
		return
	}

	if len(parts) == 2 && parts[1] == "content" {
		if r.Method != http.MethodGet {
			writeOpenAIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed. Use GET.", nil, nil)
			return
		}
		t.getFileContent(w, r, id)
		return
	}

	writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Invalid URL (%s %s)", r.Method, r.URL.Path), nil, nil)
}

func (t *Twin) listFiles(w http.ResponseWriter, r *http.Request) {
	recs, err := t.repo.List(r.Context(), kindFile)
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "Failed to list files.", nil, nil)
		return
	}

	purposeFilter := strings.TrimSpace(r.URL.Query().Get("purpose"))
	files := make([]FileObject, 0, len(recs))
	for _, rec := range recs {
		var f FileObject
		if json.Unmarshal(rec.Payload, &f) != nil {
			continue
		}
		if purposeFilter != "" && !strings.EqualFold(f.Purpose, purposeFilter) {
			continue
		}
		files = append(files, f)
	}

	order := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("order")))
	if order == "asc" {
		sort.SliceStable(files, func(i, j int) bool {
			if files[i].CreatedAt != files[j].CreatedAt {
				return files[i].CreatedAt < files[j].CreatedAt
			}
			return files[i].ID < files[j].ID
		})
	} else {
		sort.SliceStable(files, func(i, j int) bool {
			if files[i].CreatedAt != files[j].CreatedAt {
				return files[i].CreatedAt > files[j].CreatedAt
			}
			return files[i].ID > files[j].ID
		})
	}

	page, hasMore := paginateByCursor(r, files, func(f FileObject) string { return f.ID }, 10000)
	resp := ListResponse[FileObject]{
		Object:  "list",
		Data:    page,
		HasMore: &hasMore,
	}
	if len(page) > 0 {
		first := page[0].ID
		last := page[len(page)-1].ID
		resp.FirstID = &first
		resp.LastID = &last
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) uploadFile(w http.ResponseWriter, r *http.Request) {
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))

	var purpose, filename, contentType string
	var contentBytes []byte

	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(16 << 20); err != nil {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "Could not parse multipart form data.", nil, nil)
			return
		}
		purpose = strings.TrimSpace(r.FormValue("purpose"))
		file, header, err := r.FormFile("file")
		if err != nil {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "Missing required parameter: 'file'.", strPtr("file"), strPtr("missing_required_parameter"))
			return
		}
		defer file.Close()
		b, err := io.ReadAll(io.LimitReader(file, 16<<20))
		if err != nil {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "Unable to read uploaded file.", strPtr("file"), nil)
			return
		}
		contentBytes = b
		if header != nil {
			filename = header.Filename
			contentType = header.Header.Get("Content-Type")
		}
	} else {
		var body struct {
			Purpose     string `json:"purpose"`
			Filename    string `json:"filename"`
			Content     string `json:"content"`
			ContentB64  string `json:"content_base64"`
			ContentType string `json:"content_type"`
		}
		if err := saasutil.DecodeJSON(r, &body); err != nil {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "We could not parse the JSON body of your request.", nil, nil)
			return
		}
		purpose = strings.TrimSpace(body.Purpose)
		filename = strings.TrimSpace(body.Filename)
		contentType = strings.TrimSpace(body.ContentType)
		if body.ContentB64 != "" {
			decoded, err := base64.StdEncoding.DecodeString(body.ContentB64)
			if err != nil {
				writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "Invalid base64 in 'content_base64'.", strPtr("content_base64"), nil)
				return
			}
			contentBytes = decoded
		} else {
			contentBytes = []byte(body.Content)
		}
	}

	if purpose == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "Missing required parameter: 'purpose'.", strPtr("purpose"), strPtr("missing_required_parameter"))
		return
	}
	if len(contentBytes) == 0 {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "Uploaded file must not be empty.", strPtr("file"), nil)
		return
	}
	if filename == "" {
		filename = "upload.jsonl"
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	fObj := FileObject{
		ID:        saasutil.RandomID("file-", 12),
		Object:    "file",
		Bytes:     int64(len(contentBytes)),
		CreatedAt: time.Now().Unix(),
		Filename:  filename,
		Purpose:   purpose,
		Status:    "processed",
	}
	ctx := r.Context()
	if err := t.repo.Put(ctx, kindFile, fObj.ID, fObj); err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "Failed to save file metadata.", nil, nil)
		return
	}
	if err := t.repo.Put(ctx, kindFileContent, fObj.ID, fileContentRecord{
		ID:          fObj.ID,
		ContentType: contentType,
		DataBase64:  base64.StdEncoding.EncodeToString(contentBytes),
	}); err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "Failed to save file content.", nil, nil)
		return
	}

	saasutil.WriteJSON(w, http.StatusOK, fObj)
}

func (t *Twin) getFile(w http.ResponseWriter, r *http.Request, id string) {
	var f FileObject
	if err := t.repo.Get(r.Context(), kindFile, id, &f); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such File object: %s", id), strPtr("id"), nil)
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "Failed to fetch file.", nil, nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, f)
}

func (t *Twin) getFileContent(w http.ResponseWriter, r *http.Request, id string) {
	var rec fileContentRecord
	if err := t.repo.Get(r.Context(), kindFileContent, id, &rec); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such File object: %s", id), strPtr("id"), nil)
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "Failed to read file content.", nil, nil)
		return
	}
	raw, err := base64.StdEncoding.DecodeString(rec.DataBase64)
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "Stored file content is corrupted.", nil, nil)
		return
	}
	ct := rec.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (t *Twin) deleteFile(w http.ResponseWriter, r *http.Request, id string) {
	deleted, err := t.repo.Delete(r.Context(), kindFile, id)
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "Failed to delete file.", nil, nil)
		return
	}
	if !deleted {
		writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such File object: %s", id), strPtr("id"), nil)
		return
	}
	_, _ = t.repo.Delete(r.Context(), kindFileContent, id)
	saasutil.WriteJSON(w, http.StatusOK, DeleteResponse{
		ID:      id,
		Object:  "file",
		Deleted: true,
	})
}

// --- Batches ---

func (t *Twin) routeBatches(w http.ResponseWriter, r *http.Request, parts []string, meta reqMeta) {
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.listBatches(w, r)
		case http.MethodPost:
			t.createBatch(w, r, meta)
		default:
			writeOpenAIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed.", nil, nil)
		}
		return
	}

	id := parts[0]
	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			writeOpenAIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed. Use GET.", nil, nil)
			return
		}
		t.getBatch(w, r, id)
		return
	}

	if len(parts) == 2 && parts[1] == "cancel" {
		if r.Method != http.MethodPost {
			writeOpenAIError(w, http.StatusMethodNotAllowed, "invalid_request_error", "Method not allowed. Use POST.", nil, nil)
			return
		}
		t.cancelBatch(w, r, id)
		return
	}

	writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("Invalid URL (%s %s)", r.Method, r.URL.Path), nil, nil)
}

func (t *Twin) listBatches(w http.ResponseWriter, r *http.Request) {
	recs, err := t.repo.List(r.Context(), kindBatch)
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "Failed to list batches.", nil, nil)
		return
	}
	batches := make([]BatchObject, 0, len(recs))
	for _, rec := range recs {
		var b BatchObject
		if json.Unmarshal(rec.Payload, &b) == nil {
			batches = append(batches, b)
		}
	}
	sort.SliceStable(batches, func(i, j int) bool {
		if batches[i].CreatedAt != batches[j].CreatedAt {
			return batches[i].CreatedAt > batches[j].CreatedAt
		}
		return batches[i].ID > batches[j].ID
	})

	page, hasMore := paginateByCursor(r, batches, func(b BatchObject) string { return b.ID }, 20)
	resp := ListResponse[BatchObject]{
		Object:  "list",
		Data:    page,
		HasMore: &hasMore,
	}
	if len(page) > 0 {
		first := page[0].ID
		last := page[len(page)-1].ID
		resp.FirstID = &first
		resp.LastID = &last
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) createBatch(w http.ResponseWriter, r *http.Request, _ reqMeta) {
	var req BatchCreateRequest
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "We could not parse the JSON body of your request.", nil, nil)
		return
	}

	req.InputFileID = strings.TrimSpace(req.InputFileID)
	req.Endpoint = strings.TrimSpace(req.Endpoint)
	req.CompletionWindow = strings.TrimSpace(req.CompletionWindow)

	if req.InputFileID == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "Missing required parameter: 'input_file_id'.", strPtr("input_file_id"), strPtr("missing_required_parameter"))
		return
	}
	if req.Endpoint == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "Missing required parameter: 'endpoint'.", strPtr("endpoint"), strPtr("missing_required_parameter"))
		return
	}
	switch req.Endpoint {
	case "/v1/chat/completions", "/v1/embeddings", "/v1/completions", "/v1/responses":
	default:
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("Invalid endpoint '%s'.", req.Endpoint), strPtr("endpoint"), nil)
		return
	}
	if req.CompletionWindow == "" {
		req.CompletionWindow = "24h"
	}
	if req.CompletionWindow != "24h" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "Invalid value for 'completion_window': only '24h' is supported.", strPtr("completion_window"), nil)
		return
	}

	ctx := r.Context()
	var inputFile FileObject
	if err := t.repo.Get(ctx, kindFile, req.InputFileID, &inputFile); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No such File object: %s", req.InputFileID), strPtr("input_file_id"), nil)
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "Failed to verify input file.", nil, nil)
		return
	}

	totalLines := 0
	var contentRec fileContentRecord
	if err := t.repo.Get(ctx, kindFileContent, req.InputFileID, &contentRec); err == nil {
		if raw, err := base64.StdEncoding.DecodeString(contentRec.DataBase64); err == nil {
			sc := bufio.NewScanner(bytes.NewReader(raw))
			for sc.Scan() {
				if strings.TrimSpace(sc.Text()) != "" {
					totalLines++
				}
			}
		}
	}

	now := time.Now().Unix()
	exp := now + 86400
	inProg := now
	meta := req.Metadata
	if meta == nil {
		meta = map[string]string{}
	}

	batch := BatchObject{
		ID:               saasutil.RandomID("batch_", 12),
		Object:           "batch",
		Endpoint:         req.Endpoint,
		Errors:           nil,
		InputFileID:      req.InputFileID,
		CompletionWindow: req.CompletionWindow,
		Status:           "in_progress",
		CreatedAt:        now,
		InProgressAt:     &inProg,
		ExpiresAt:        &exp,
		RequestCounts: BatchRequestCounts{
			Total:     totalLines,
			Completed: 0,
			Failed:    0,
		},
		Metadata: meta,
	}

	if err := t.repo.Put(ctx, kindBatch, batch.ID, batch); err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "Failed to create batch.", nil, nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, batch)
}

func (t *Twin) getBatch(w http.ResponseWriter, r *http.Request, id string) {
	var b BatchObject
	if err := t.repo.Get(r.Context(), kindBatch, id, &b); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No batch found with id '%s'.", id), nil, nil)
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "Failed to retrieve batch.", nil, nil)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, b)
}

func (t *Twin) cancelBatch(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	var b BatchObject
	if err := t.repo.Get(ctx, kindBatch, id, &b); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", fmt.Sprintf("No batch found with id '%s'.", id), nil, nil)
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "Failed to retrieve batch.", nil, nil)
		return
	}

	switch b.Status {
	case "validating", "in_progress", "finalizing":
	default:
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", fmt.Sprintf("Cannot cancel a batch with status '%s'.", b.Status), nil, nil)
		return
	}

	now := time.Now().Unix()
	b.Status = "cancelling"
	b.CancellingAt = &now

	if err := t.repo.Put(ctx, kindBatch, b.ID, b); err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "Failed to cancel batch.", nil, nil)
		return
	}

	t.emitWebhook(ctx, "batch.cancelled", map[string]any{"id": b.ID})
	saasutil.WriteJSON(w, http.StatusOK, b)
}

func paginateByCursor[T any](r *http.Request, items []T, idFn func(T) string, defaultLimit int) ([]T, bool) {
	limit := defaultLimit
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			if n > 100 && defaultLimit <= 100 {
				n = 100
			}
			limit = n
		}
	}
	after := strings.TrimSpace(r.URL.Query().Get("after"))
	filtered := items
	if after != "" {
		for i, item := range items {
			if idFn(item) == after {
				filtered = items[i+1:]
				break
			}
		}
	}
	hasMore := len(filtered) > limit
	if hasMore {
		filtered = filtered[:limit]
	}
	if filtered == nil {
		filtered = []T{}
	}
	return filtered, hasMore
}

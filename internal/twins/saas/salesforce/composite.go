package salesforce

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

const maxCompositeSubrequests = 25

var refExprRe = regexp.MustCompile(`@\{([^}]+)\}`)

type compositeRequestPayload struct {
	AllOrNone          bool                  `json:"allOrNone"`
	CollateSubrequests bool                  `json:"collateSubrequests"`
	CompositeRequest   []compositeSubrequest `json:"compositeRequest"`
}

type compositeSubrequest struct {
	Method      string            `json:"method"`
	URL         string            `json:"url"`
	ReferenceID string            `json:"referenceId"`
	HTTPHeaders map[string]string `json:"httpHeaders,omitempty"`
	Body        any               `json:"body,omitempty"`
}

type compositeSubresponse struct {
	Body           any               `json:"body"`
	HTTPHeaders    map[string]string `json:"httpHeaders"`
	HTTPStatusCode int               `json:"httpStatusCode"`
	ReferenceID    string            `json:"referenceId"`
}

// handleComposite implements POST /services/data/v{version}/composite.
// Subrequests are executed sequentially with @{referenceId.path} variable substitution
// and optional transactional allOrNone rollback.
func (t *Twin) handleComposite(w http.ResponseWriter, r *http.Request, _ string, subParts []string) {
	if len(subParts) > 0 {
		writeSFError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource does not exist")
		return
	}
	if r.Method != http.MethodPost {
		writeSFError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "HTTP Method '"+r.Method+"' not allowed")
		return
	}

	var req compositeRequestPayload
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeSFError(w, http.StatusBadRequest, "JSON_PARSER_ERROR", "Malformed composite JSON request body")
		return
	}
	if len(req.CompositeRequest) == 0 {
		writeSFError(w, http.StatusBadRequest, "INVALID_INPUT", "compositeRequest must contain at least one subrequest")
		return
	}
	if len(req.CompositeRequest) > maxCompositeSubrequests {
		writeSFError(w, http.StatusBadRequest, "LIMIT_EXCEEDED",
			fmt.Sprintf("Maximum number of subrequests (%d) exceeded", maxCompositeSubrequests))
		return
	}

	// Validate unique referenceIds and subrequest structure upfront.
	seenRef := make(map[string]bool, len(req.CompositeRequest))
	for i, sr := range req.CompositeRequest {
		if strings.TrimSpace(sr.ReferenceID) == "" {
			writeSFError(w, http.StatusBadRequest, "INVALID_INPUT",
				fmt.Sprintf("subrequest at index %d is missing referenceId", i))
			return
		}
		if seenRef[sr.ReferenceID] {
			writeSFError(w, http.StatusBadRequest, "PROCESSING_HALTED",
				fmt.Sprintf("Duplicate referenceId: %s", sr.ReferenceID))
			return
		}
		seenRef[sr.ReferenceID] = true
		if strings.TrimSpace(sr.Method) == "" || strings.TrimSpace(sr.URL) == "" {
			writeSFError(w, http.StatusBadRequest, "INVALID_INPUT",
				fmt.Sprintf("subrequest %q requires both method and url", sr.ReferenceID))
			return
		}
	}

	// Snapshot sObject state if allOrNone is requested so we can cleanly roll back on failure.
	var snapshot []store.Record
	if req.AllOrNone {
		t.mu.Lock()
		snapshot, _ = t.repo.List(r.Context(), kindSObject)
		t.mu.Unlock()
	}

	results := make([]compositeSubresponse, 0, len(req.CompositeRequest))
	refBodies := make(map[string]any, len(req.CompositeRequest))
	refStatus := make(map[string]int, len(req.CompositeRequest))

	halted := false
	for _, sr := range req.CompositeRequest {
		if halted {
			results = append(results, compositeSubresponse{
				Body: []APIError{{
					Message:   "The transaction was rolled back since another operation in the same transaction failed.",
					ErrorCode: "PROCESSING_HALTED",
				}},
				HTTPHeaders:    map[string]string{},
				HTTPStatusCode: http.StatusBadRequest,
				ReferenceID:    sr.ReferenceID,
			})
			continue
		}

		resolvedURL, err := resolveCompositeString(sr.URL, refBodies, refStatus)
		if err != nil {
			res := compositeSubresponse{
				Body: []APIError{{
					Message:   err.Error(),
					ErrorCode: "PROCESSING_HALTED",
				}},
				HTTPHeaders:    map[string]string{},
				HTTPStatusCode: http.StatusBadRequest,
				ReferenceID:    sr.ReferenceID,
			}
			results = append(results, res)
			refStatus[sr.ReferenceID] = res.HTTPStatusCode
			if req.AllOrNone {
				halted = true
			}
			continue
		}

		// Prevent recursive composite calls or non-data URLs.
		if !strings.HasPrefix(resolvedURL, "/services/data/v") || strings.Contains(strings.ToLower(resolvedURL), "/composite") {
			res := compositeSubresponse{
				Body: []APIError{{
					Message:   fmt.Sprintf("Invalid subrequest URL: %s", resolvedURL),
					ErrorCode: "INVALID_INPUT",
				}},
				HTTPHeaders:    map[string]string{},
				HTTPStatusCode: http.StatusBadRequest,
				ReferenceID:    sr.ReferenceID,
			}
			results = append(results, res)
			refStatus[sr.ReferenceID] = res.HTTPStatusCode
			if req.AllOrNone {
				halted = true
			}
			continue
		}

		resolvedBody, err := resolveCompositeValue(sr.Body, refBodies, refStatus)
		if err != nil {
			res := compositeSubresponse{
				Body: []APIError{{
					Message:   err.Error(),
					ErrorCode: "PROCESSING_HALTED",
				}},
				HTTPHeaders:    map[string]string{},
				HTTPStatusCode: http.StatusBadRequest,
				ReferenceID:    sr.ReferenceID,
			}
			results = append(results, res)
			refStatus[sr.ReferenceID] = res.HTTPStatusCode
			if req.AllOrNone {
				halted = true
			}
			continue
		}

		var bodyReader io.Reader
		if resolvedBody != nil {
			b, err := json.Marshal(resolvedBody)
			if err != nil {
				res := compositeSubresponse{
					Body: []APIError{{
						Message:   err.Error(),
						ErrorCode: "JSON_PARSER_ERROR",
					}},
					HTTPHeaders:    map[string]string{},
					HTTPStatusCode: http.StatusBadRequest,
					ReferenceID:    sr.ReferenceID,
				}
				results = append(results, res)
				refStatus[sr.ReferenceID] = res.HTTPStatusCode
				if req.AllOrNone {
					halted = true
				}
				continue
			}
			bodyReader = bytes.NewReader(b)
		}

		subHTTPReq := httptest.NewRequest(strings.ToUpper(sr.Method), resolvedURL, bodyReader).WithContext(r.Context())
		if authHdr := r.Header.Get("Authorization"); authHdr != "" {
			subHTTPReq.Header.Set("Authorization", authHdr)
		}
		if resolvedBody != nil {
			subHTTPReq.Header.Set("Content-Type", "application/json")
		}
		for hk, hv := range sr.HTTPHeaders {
			resolvedHV, err := resolveCompositeString(hv, refBodies, refStatus)
			if err == nil {
				subHTTPReq.Header.Set(hk, resolvedHV)
			}
		}

		rec := httptest.NewRecorder()
		t.serveHTTP(rec, subHTTPReq)

		respHeaders := make(map[string]string)
		if loc := rec.Header().Get("Location"); loc != "" {
			respHeaders["Location"] = loc
		}

		var parsedBody any
		if rec.Body.Len() > 0 {
			_ = json.Unmarshal(rec.Body.Bytes(), &parsedBody)
		}

		subResp := compositeSubresponse{
			Body:           parsedBody,
			HTTPHeaders:    respHeaders,
			HTTPStatusCode: rec.Code,
			ReferenceID:    sr.ReferenceID,
		}
		results = append(results, subResp)
		refBodies[sr.ReferenceID] = parsedBody
		refStatus[sr.ReferenceID] = rec.Code

		if req.AllOrNone && rec.Code >= 400 {
			halted = true
		}
	}

	// Roll back all sObject writes if allOrNone was set and any subrequest failed.
	if req.AllOrNone && halted {
		t.restoreSObjectSnapshot(r.Context(), snapshot)
		// Mark prior succeeded subrequests as rolled back per Salesforce docs.
		for i := range results {
			if results[i].HTTPStatusCode < 400 {
				results[i].HTTPStatusCode = http.StatusBadRequest
				results[i].HTTPHeaders = map[string]string{}
				results[i].Body = []APIError{{
					Message:   "The transaction was rolled back since another operation in the same transaction failed.",
					ErrorCode: "PROCESSING_HALTED",
				}}
			}
		}
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"compositeResponse": results,
	})
}

func (t *Twin) restoreSObjectSnapshot(ctx context.Context, snapshot []store.Record) {
	t.mu.Lock()
	defer t.mu.Unlock()

	current, err := t.repo.List(ctx, kindSObject)
	if err == nil {
		for _, rec := range current {
			_, _ = t.repo.Delete(ctx, kindSObject, rec.Key)
		}
	}
	for _, rec := range snapshot {
		var obj SObjectRecord
		if err := json.Unmarshal(rec.Payload, &obj); err == nil {
			_ = t.repo.Put(ctx, kindSObject, rec.Key, obj)
		}
	}
}

func resolveCompositeValue(v any, refBodies map[string]any, refStatus map[string]int) (any, error) {
	switch x := v.(type) {
	case nil:
		return nil, nil
	case string:
		return resolveCompositeString(x, refBodies, refStatus)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			rv, err := resolveCompositeValue(val, refBodies, refStatus)
			if err != nil {
				return nil, err
			}
			out[k] = rv
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			rv, err := resolveCompositeValue(item, refBodies, refStatus)
			if err != nil {
				return nil, err
			}
			out[i] = rv
		}
		return out, nil
	default:
		return v, nil
	}
}

func resolveCompositeString(s string, refBodies map[string]any, refStatus map[string]int) (string, error) {
	if !strings.Contains(s, "@{") {
		return s, nil
	}
	var resolveErr error
	replaced := refExprRe.ReplaceAllStringFunc(s, func(match string) string {
		if resolveErr != nil {
			return match
		}
		expr := strings.TrimSpace(match[2 : len(match)-1])
		val, err := evalReferenceExpr(expr, refBodies, refStatus)
		if err != nil {
			resolveErr = err
			return match
		}
		return fmt.Sprint(val)
	})
	if resolveErr != nil {
		return "", resolveErr
	}
	return replaced, nil
}

// evalReferenceExpr resolves expressions such as "refAccount.id" or "refQuery.records[0].Id".
func evalReferenceExpr(expr string, refBodies map[string]any, refStatus map[string]int) (any, error) {
	dotIdx := strings.IndexByte(expr, '.')
	if dotIdx <= 0 || dotIdx == len(expr)-1 {
		return nil, fmt.Errorf("Invalid reference specified: %s", expr)
	}
	refID := expr[:dotIdx]
	path := expr[dotIdx+1:]

	status, exists := refStatus[refID]
	if !exists {
		return nil, fmt.Errorf("Invalid reference specified. No value for %s found in %s", expr, refID)
	}
	if status >= 400 {
		return nil, fmt.Errorf("Invalid reference specified. Referenced subrequest %s failed", refID)
	}
	cur := refBodies[refID]
	if cur == nil {
		return nil, fmt.Errorf("Invalid reference specified. No body available for %s", refID)
	}

	segments := strings.Split(path, ".")
	for _, seg := range segments {
		fieldName := seg
		idx := -1
		if lb := strings.IndexByte(seg, '['); lb != -1 && strings.HasSuffix(seg, "]") {
			fieldName = seg[:lb]
			parsedIdx, err := strconv.Atoi(seg[lb+1 : len(seg)-1])
			if err != nil || parsedIdx < 0 {
				return nil, fmt.Errorf("Invalid array index in reference %s", expr)
			}
			idx = parsedIdx
		}

		if fieldName != "" {
			m, ok := cur.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("Invalid reference specified. Cannot traverse %s in %s", fieldName, expr)
			}
			val, found := m[fieldName]
			if !found {
				// Case-insensitive fallback (e.g. id vs Id).
				for k, v := range m {
					if strings.EqualFold(k, fieldName) {
						val = v
						found = true
						break
					}
				}
			}
			if !found {
				return nil, fmt.Errorf("Invalid reference specified. No value for %s found in %s", expr, refID)
			}
			cur = val
		}

		if idx >= 0 {
			arr, ok := cur.([]any)
			if !ok || idx >= len(arr) {
				return nil, fmt.Errorf("Invalid reference specified. Index %d out of bounds in %s", idx, expr)
			}
			cur = arr[idx]
		}
	}
	return cur, nil
}

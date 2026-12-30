package database

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (t *Twin) handleElasticsearchHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	w.Header().Set("X-Elastic-Product", "Elasticsearch")

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	authRequired := st.isAuthRequired()
	expectedUser := st.Username
	expectedPass := st.Password
	t.mu.Unlock()

	// Optional Basic Auth: enforce when configured, or reject if invalid credentials are supplied.
	user, pass, hasAuth := r.BasicAuth()
	if authRequired || hasAuth {
		valid := hasAuth &&
			(expectedUser == "" || user == expectedUser) &&
			(expectedPass == "" || pass == expectedPass)
		if !valid {
			t.emitEvent("warn", "elasticsearch", fmt.Sprintf("Elasticsearch authentication failed for user %q", user), map[string]any{
				"user":   user,
				"path":   r.URL.Path,
				"method": r.Method,
				"remote": r.RemoteAddr,
			})
			w.Header().Set("WWW-Authenticate", `Basic realm="security" charset="UTF-8"`)
			esWriteError(w, http.StatusUnauthorized, "security_exception", "unable to authenticate user")
			return
		}
	}

	path := strings.TrimSpace(r.URL.Path)
	if path == "" || path == "/" {
		t.esServeRoot(w, r)
		return
	}

	if path == "/_cluster/health" || strings.HasPrefix(path, "/_cluster/health/") {
		t.esServeClusterHealth(w, r)
		return
	}

	if path == "/_cat/indices" || strings.HasPrefix(path, "/_cat/indices/") {
		t.esServeCatIndices(w, r)
		return
	}

	if path == "/_search" {
		t.esServeSearch(w, r, "")
		return
	}

	trimmed := strings.Trim(path, "/")
	parts := strings.Split(trimmed, "/")
	indexName := parts[0]

	if len(parts) == 1 {
		switch r.Method {
		case http.MethodPut:
			t.esCreateIndex(w, r, indexName)
		case http.MethodDelete:
			t.esDeleteIndex(w, r, indexName)
		case http.MethodHead:
			t.esHeadIndex(w, r, indexName)
		case http.MethodGet:
			t.esGetIndex(w, r, indexName)
		default:
			esWriteError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		}
		return
	}

	op := parts[1]
	switch op {
	case "_doc", "_create":
		docID := ""
		if len(parts) >= 3 {
			docID = strings.Join(parts[2:], "/")
		}
		switch r.Method {
		case http.MethodPut, http.MethodPost:
			t.esUpsertDoc(w, r, indexName, docID, op == "_create")
		case http.MethodGet:
			if docID == "" {
				esWriteError(w, http.StatusBadRequest, "illegal_argument_exception", "missing document id")
				return
			}
			t.esGetDoc(w, r, indexName, docID)
		case http.MethodDelete:
			if docID == "" {
				esWriteError(w, http.StatusBadRequest, "illegal_argument_exception", "missing document id")
				return
			}
			t.esDeleteDoc(w, r, indexName, docID)
		default:
			esWriteError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		}
		return

	case "_search":
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			esWriteError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			return
		}
		t.esServeSearch(w, r, indexName)
		return
	}

	esWriteError(w, http.StatusNotFound, "not_found", fmt.Sprintf("no handler found for uri [%s] and method [%s]", r.URL.Path, r.Method))
}

func (t *Twin) esServeRoot(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	clusterName := st.ClusterName
	if clusterName == "" {
		clusterName = "simverse-es"
	}
	esWriteJSON(w, http.StatusOK, map[string]any{
		"name":         st.Hostname,
		"cluster_name": clusterName,
		"cluster_uuid": st.ClusterUUID,
		"version": map[string]any{
			"number":                           st.Version,
			"build_flavor":                     "default",
			"build_type":                       "tar",
			"build_hash":                       "98adf7bf6bb69b66ab95b761c9e5aadb0bb059a3",
			"build_date":                       "2024-09-19T10:06:03.564235954Z",
			"build_snapshot":                   false,
			"lucene_version":                   "9.11.1",
			"minimum_wire_compatibility_version": "7.17.0",
			"minimum_index_compatibility_version": "7.0.0",
		},
		"tagline": "You Know, for Search",
	})
}

func (t *Twin) esServeClusterHealth(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	shards := len(st.Indices)
	if shards == 0 {
		shards = 1
	}
	clusterName := st.ClusterName
	if clusterName == "" {
		clusterName = "simverse-es"
	}
	t.mu.Unlock()

	esWriteJSON(w, http.StatusOK, map[string]any{
		"cluster_name":                    clusterName,
		"status":                          "green",
		"timed_out":                       false,
		"number_of_nodes":                 1,
		"number_of_data_nodes":            1,
		"active_primary_shards":           shards,
		"active_shards":                   shards,
		"relocating_shards":               0,
		"initializing_shards":             0,
		"unassigned_shards":               0,
		"delayed_unassigned_shards":       0,
		"number_of_pending_tasks":         0,
		"number_of_in_flight_fetch":       0,
		"active_shards_percent_as_number": 100.0,
	})
}

func (t *Twin) esServeCatIndices(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	names := make([]string, 0, len(st.Indices))
	for k := range st.Indices {
		names = append(names, k)
	}
	sort.Strings(names)
	rows := make([]map[string]any, 0, len(names))
	for _, name := range names {
		idx := st.Indices[name]
		docCount := len(idx.Docs)
		sizeBytes := docCount * 512
		rows = append(rows, map[string]any{
			"health":         "green",
			"status":         "open",
			"index":          idx.Name,
			"uuid":           idx.UUID,
			"pri":            "1",
			"rep":            "0",
			"docs.count":     strconv.Itoa(docCount),
			"docs.deleted":   "0",
			"store.size":     fmt.Sprintf("%db", sizeBytes),
			"pri.store.size": fmt.Sprintf("%db", sizeBytes),
		})
	}
	t.mu.Unlock()

	format := strings.ToLower(r.URL.Query().Get("format"))
	if format == "json" || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") {
		esWriteJSON(w, http.StatusOK, rows)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=UTF-8")
	w.WriteHeader(http.StatusOK)
	if r.URL.Query().Has("v") {
		_, _ = io.WriteString(w, "health status index uuid pri rep docs.count docs.deleted store.size pri.store.size\n")
	}
	for _, row := range rows {
		_, _ = fmt.Fprintf(w, "%s %s %s %s %s %s %s %s %s %s\n",
			row["health"], row["status"], row["index"], row["uuid"],
			row["pri"], row["rep"], row["docs.count"], row["docs.deleted"],
			row["store.size"], row["pri.store.size"],
		)
	}
}

func (t *Twin) esCreateIndex(w http.ResponseWriter, r *http.Request, indexName string) {
	ctx := r.Context()
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	if _, exists := st.Indices[indexName]; exists {
		t.mu.Unlock()
		esWriteError(w, http.StatusBadRequest, "resource_already_exists_exception", fmt.Sprintf("index [%s] already exists", indexName))
		return
	}
	st.Indices[indexName] = &ESIndex{
		Name:      indexName,
		UUID:      deterministicUUID("index", t.id, indexName),
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		Docs:      make(map[string]ESDocument),
	}
	_ = t.saveStateLocked(ctx, st)
	t.mu.Unlock()

	esWriteJSON(w, http.StatusOK, map[string]any{
		"acknowledged":        true,
		"shards_acknowledged": true,
		"index":               indexName,
	})
}

func (t *Twin) esHeadIndex(w http.ResponseWriter, r *http.Request, indexName string) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	_, exists := st.Indices[indexName]
	t.mu.Unlock()
	if !exists {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (t *Twin) esGetIndex(w http.ResponseWriter, r *http.Request, indexName string) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	idx, exists := st.Indices[indexName]
	t.mu.Unlock()
	if !exists {
		esWriteError(w, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", indexName))
		return
	}
	esWriteJSON(w, http.StatusOK, map[string]any{
		idx.Name: map[string]any{
			"aliases":  map[string]any{},
			"mappings": map[string]any{},
			"settings": map[string]any{
				"index": map[string]any{
					"number_of_shards":   "1",
					"number_of_replicas": "0",
					"uuid":               idx.UUID,
					"creation_date":      idx.CreatedAt,
				},
			},
		},
	})
}

func (t *Twin) esDeleteIndex(w http.ResponseWriter, r *http.Request, indexName string) {
	ctx := r.Context()
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	idx, exists := st.Indices[indexName]
	if !exists {
		t.mu.Unlock()
		esWriteError(w, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", indexName))
		return
	}
	docCount := len(idx.Docs)
	delete(st.Indices, indexName)
	_ = t.saveStateLocked(ctx, st)
	t.mu.Unlock()

	t.emitEvent("warn", "elasticsearch", fmt.Sprintf("Elasticsearch index %q deleted (%d docs removed)", indexName, docCount), map[string]any{
		"action":     "delete_index",
		"index":      indexName,
		"docs_count": docCount,
		"remote":     r.RemoteAddr,
	})

	esWriteJSON(w, http.StatusOK, map[string]any{
		"acknowledged": true,
	})
}

func (t *Twin) esUpsertDoc(w http.ResponseWriter, r *http.Request, indexName, docID string, createOnly bool) {
	ctx := r.Context()
	body, err := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
	if err != nil {
		esWriteError(w, http.StatusBadRequest, "mapper_parsing_exception", "failed to read request body")
		return
	}
	var src map[string]any
	if err := json.Unmarshal(body, &src); err != nil {
		esWriteError(w, http.StatusBadRequest, "mapper_parsing_exception", "failed to parse JSON document")
		return
	}
	if docID == "" {
		var rnd [8]byte
		_, _ = rand.Read(rnd[:])
		docID = hex.EncodeToString(rnd[:])
	}

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	idx, exists := st.Indices[indexName]
	if !exists {
		idx = &ESIndex{
			Name:      indexName,
			UUID:      deterministicUUID("index", t.id, indexName),
			CreatedAt: time.Now().UTC().Format(time.RFC3339),
			Docs:      make(map[string]ESDocument),
		}
		st.Indices[indexName] = idx
	}
	prev, existed := idx.Docs[docID]
	if createOnly && existed {
		t.mu.Unlock()
		esWriteError(w, http.StatusConflict, "version_conflict_engine_exception", fmt.Sprintf("[%s]: document already exists", docID))
		return
	}
	ver := prev.Version + 1
	idx.Docs[docID] = ESDocument{
		ID:      docID,
		Version: ver,
		Source:  src,
	}
	_ = t.saveStateLocked(ctx, st)
	t.mu.Unlock()

	result := "created"
	status := http.StatusCreated
	if existed {
		result = "updated"
		status = http.StatusOK
	}
	esWriteJSON(w, status, map[string]any{
		"_index":   indexName,
		"_id":      docID,
		"_version": ver,
		"result":   result,
		"_shards": map[string]any{
			"total":      1,
			"successful": 1,
			"failed":     0,
		},
	})
}

func (t *Twin) esGetDoc(w http.ResponseWriter, r *http.Request, indexName, docID string) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	idx, exists := st.Indices[indexName]
	if !exists {
		t.mu.Unlock()
		esWriteError(w, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", indexName))
		return
	}
	doc, found := idx.Docs[docID]
	t.mu.Unlock()

	if !found {
		esWriteJSON(w, http.StatusNotFound, map[string]any{
			"_index": indexName,
			"_id":    docID,
			"found":  false,
		})
		return
	}
	esWriteJSON(w, http.StatusOK, map[string]any{
		"_index":   indexName,
		"_id":      doc.ID,
		"_version": doc.Version,
		"found":    true,
		"_source":  doc.Source,
	})
}

func (t *Twin) esDeleteDoc(w http.ResponseWriter, r *http.Request, indexName, docID string) {
	ctx := r.Context()
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	idx, exists := st.Indices[indexName]
	if !exists {
		t.mu.Unlock()
		esWriteError(w, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", indexName))
		return
	}
	prev, found := idx.Docs[docID]
	if !found {
		t.mu.Unlock()
		esWriteJSON(w, http.StatusNotFound, map[string]any{
			"_index":   indexName,
			"_id":      docID,
			"_version": 1,
			"result":   "not_found",
		})
		return
	}
	delete(idx.Docs, docID)
	_ = t.saveStateLocked(ctx, st)
	t.mu.Unlock()

	t.emitEvent("info", "elasticsearch", fmt.Sprintf("Elasticsearch document %s/%s deleted", indexName, docID), map[string]any{
		"action": "delete_doc",
		"index":  indexName,
		"doc_id": docID,
		"remote": r.RemoteAddr,
	})

	esWriteJSON(w, http.StatusOK, map[string]any{
		"_index":   indexName,
		"_id":      docID,
		"_version": prev.Version + 1,
		"result":   "deleted",
		"_shards": map[string]any{
			"total":      1,
			"successful": 1,
			"failed":     0,
		},
	})
}

func (t *Twin) esServeSearch(w http.ResponseWriter, r *http.Request, indexName string) {
	var bodyReq struct {
		Query map[string]any `json:"query"`
		Size  *int           `json:"size"`
		From  *int           `json:"from"`
	}
	if r.Body != nil {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &bodyReq); err != nil {
				esWriteError(w, http.StatusBadRequest, "parsing_exception", "invalid search query JSON")
				return
			}
		}
	}

	qParam := strings.TrimSpace(r.URL.Query().Get("q"))
	size := 100
	if bodyReq.Size != nil && *bodyReq.Size >= 0 {
		size = *bodyReq.Size
	} else if s := r.URL.Query().Get("size"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n >= 0 {
			size = n
		}
	}
	from := 0
	if bodyReq.From != nil && *bodyReq.From >= 0 {
		from = *bodyReq.From
	} else if f := r.URL.Query().Get("from"); f != "" {
		if n, err := strconv.Atoi(f); err == nil && n >= 0 {
			from = n
		}
	}

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	var targetIndices []*ESIndex
	if indexName != "" && indexName != "_all" && indexName != "*" {
		idx, ok := st.Indices[indexName]
		if !ok {
			t.mu.Unlock()
			esWriteError(w, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", indexName))
			return
		}
		targetIndices = []*ESIndex{idx}
	} else {
		names := make([]string, 0, len(st.Indices))
		for k := range st.Indices {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, n := range names {
			targetIndices = append(targetIndices, st.Indices[n])
		}
	}

	type hitEntry struct {
		index string
		doc   ESDocument
	}
	var allHits []hitEntry
	for _, idx := range targetIndices {
		ids := make([]string, 0, len(idx.Docs))
		for id := range idx.Docs {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			doc := idx.Docs[id]
			if esDocMatches(doc.Source, qParam, bodyReq.Query) {
				allHits = append(allHits, hitEntry{index: idx.Name, doc: doc})
			}
		}
	}
	t.mu.Unlock()

	total := len(allHits)
	start := min(from, total)
	end := min(start+size, total)
	paged := allHits[start:end]

	hitsOut := make([]map[string]any, 0, len(paged))
	for _, h := range paged {
		hitsOut = append(hitsOut, map[string]any{
			"_index":  h.index,
			"_id":     h.doc.ID,
			"_score":  1.0,
			"_source": h.doc.Source,
		})
	}

	var maxScore any
	if len(hitsOut) > 0 {
		maxScore = 1.0
	}

	esWriteJSON(w, http.StatusOK, map[string]any{
		"took":      1,
		"timed_out": false,
		"_shards": map[string]any{
			"total":      len(targetIndices),
			"successful": len(targetIndices),
			"skipped":    0,
			"failed":     0,
		},
		"hits": map[string]any{
			"total": map[string]any{
				"value":    total,
				"relation": "eq",
			},
			"max_score": maxScore,
			"hits":      hitsOut,
		},
	})
}

func esDocMatches(src map[string]any, qParam string, query map[string]any) bool {
	if qParam != "" && !esMatchQueryString(src, qParam) {
		return false
	}
	if len(query) == 0 {
		return true
	}
	return esEvalQuery(src, query)
}

func esMatchQueryString(src map[string]any, q string) bool {
	q = strings.TrimSpace(q)
	if q == "" || q == "*" || q == "*:*" {
		return true
	}
	if idx := strings.Index(q, ":"); idx > 0 {
		field := strings.TrimSpace(q[:idx])
		want := strings.Trim(strings.TrimSpace(q[idx+1:]), `"'`)
		val, ok := esLookupField(src, field)
		if !ok {
			return false
		}
		return strings.Contains(strings.ToLower(fmt.Sprint(val)), strings.ToLower(want))
	}
	needle := strings.ToLower(q)
	for _, v := range src {
		if strings.Contains(strings.ToLower(fmt.Sprint(v)), needle) {
			return true
		}
	}
	return false
}

func esEvalQuery(src map[string]any, query map[string]any) bool {
	if _, ok := query["match_all"]; ok {
		return true
	}
	if m, ok := query["match"].(map[string]any); ok {
		for field, rawSpec := range m {
			want := ""
			switch v := rawSpec.(type) {
			case map[string]any:
				want = fmt.Sprint(v["query"])
			default:
				want = fmt.Sprint(v)
			}
			val, exists := esLookupField(src, field)
			if !exists {
				return false
			}
			if !strings.Contains(strings.ToLower(fmt.Sprint(val)), strings.ToLower(want)) {
				return false
			}
		}
		return true
	}
	if tm, ok := query["term"].(map[string]any); ok {
		for field, rawSpec := range tm {
			want := ""
			switch v := rawSpec.(type) {
			case map[string]any:
				want = fmt.Sprint(v["value"])
			default:
				want = fmt.Sprint(v)
			}
			val, exists := esLookupField(src, field)
			if !exists || fmt.Sprint(val) != want {
				return false
			}
		}
		return true
	}
	if tms, ok := query["terms"].(map[string]any); ok {
		for field, rawVals := range tms {
			val, exists := esLookupField(src, field)
			if !exists {
				return false
			}
			got := fmt.Sprint(val)
			list, ok := rawVals.([]any)
			if !ok {
				return false
			}
			matched := false
			for _, cand := range list {
				if fmt.Sprint(cand) == got {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		}
		return true
	}
	if qs, ok := query["query_string"].(map[string]any); ok {
		return esMatchQueryString(src, fmt.Sprint(qs["query"]))
	}
	if bq, ok := query["bool"].(map[string]any); ok {
		if must, ok := bq["must"]; ok {
			for _, clause := range esAsQuerySlice(must) {
				if !esEvalQuery(src, clause) {
					return false
				}
			}
		}
		if filter, ok := bq["filter"]; ok {
			for _, clause := range esAsQuerySlice(filter) {
				if !esEvalQuery(src, clause) {
					return false
				}
			}
		}
		if mustNot, ok := bq["must_not"]; ok {
			for _, clause := range esAsQuerySlice(mustNot) {
				if esEvalQuery(src, clause) {
					return false
				}
			}
		}
		if should, ok := bq["should"]; ok {
			clauses := esAsQuerySlice(should)
			if len(clauses) > 0 {
				anyMatch := false
				for _, clause := range clauses {
					if esEvalQuery(src, clause) {
						anyMatch = true
						break
					}
				}
				if !anyMatch {
					return false
				}
			}
		}
		return true
	}
	return true
}

func esAsQuerySlice(v any) []map[string]any {
	switch x := v.(type) {
	case map[string]any:
		return []map[string]any{x}
	case []any:
		out := make([]map[string]any, 0, len(x))
		for _, item := range x {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	default:
		return nil
	}
}

func esLookupField(src map[string]any, field string) (any, bool) {
	// Support dot-separated nested lookup and `.keyword` suffix.
	field = strings.TrimSuffix(field, ".keyword")
	if v, ok := src[field]; ok {
		return v, true
	}
	parts := strings.Split(field, ".")
	var cur any = src
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[p]
		if !exists {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func esWriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func esWriteError(w http.ResponseWriter, status int, errType, reason string) {
	esWriteJSON(w, status, map[string]any{
		"error": map[string]any{
			"root_cause": []map[string]any{
				{
					"type":   errType,
					"reason": reason,
				},
			},
			"type":   errType,
			"reason": reason,
		},
		"status": status,
	})
}

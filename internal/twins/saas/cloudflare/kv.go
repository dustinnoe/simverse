package cloudflare

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func kvEntryKey(nsID, key string) string {
	return nsID + ":" + key
}

// tryRouteKVValue handles /client/v4/accounts/{account_id}/storage/kv/namespaces/{ns_id}/values/{key}
// using EscapedPath so percent-encoded keys (including slashes or colons) remain intact.
func (t *Twin) tryRouteKVValue(w http.ResponseWriter, r *http.Request, escapedPath string) bool {
	const prefix = "/client/v4/accounts/"
	rest := strings.TrimPrefix(escapedPath, prefix)
	const mid = "/storage/kv/namespaces/"
	midIdx := strings.Index(rest, mid)
	if midIdx <= 0 {
		return false
	}
	accountID := rest[:midIdx]
	afterMid := rest[midIdx+len(mid):]
	const valSep = "/values/"
	valIdx := strings.Index(afterMid, valSep)
	if valIdx <= 0 {
		return false
	}
	nsID := afterMid[:valIdx]
	rawKey := afterMid[valIdx+len(valSep):]
	key, err := url.PathUnescape(rawKey)
	if err != nil {
		key = rawKey
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, err := t.getKVNamespace(ctx, accountID, nsID); err != nil {
		writeCFError(w, http.StatusNotFound, 10013, "get: 'namespace not found'")
		return true
	}
	if key == "" {
		writeCFError(w, http.StatusBadRequest, 10012, "Key name cannot be empty")
		return true
	}

	switch r.Method {
	case http.MethodGet:
		t.handleKVGetValue(ctx, w, nsID, key)
	case http.MethodPut:
		t.handleKVPutValue(ctx, w, r, accountID, nsID, key)
	case http.MethodDelete:
		t.handleKVDeleteValue(ctx, w, nsID, key)
	default:
		writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
	}
	return true
}

func (t *Twin) routeKVNamespaces(w http.ResponseWriter, r *http.Request, accountID string, segs []string) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	// /client/v4/accounts/{account_id}/storage/kv/namespaces
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListKVNamespaces(ctx, w, r, accountID)
		case http.MethodPost:
			t.handleCreateKVNamespace(ctx, w, r, accountID)
		default:
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
		}
		return
	}

	nsID := segs[0]

	// /client/v4/accounts/{account_id}/storage/kv/namespaces/{ns_id}
	if len(segs) == 1 {
		switch r.Method {
		case http.MethodGet:
			ns, err := t.getKVNamespace(ctx, accountID, nsID)
			if err != nil {
				writeCFError(w, http.StatusNotFound, 10013, "namespace not found")
				return
			}
			writeCFSuccess(w, http.StatusOK, ns.Namespace, nil)
		case http.MethodPut:
			ns, err := t.getKVNamespace(ctx, accountID, nsID)
			if err != nil {
				writeCFError(w, http.StatusNotFound, 10013, "namespace not found")
				return
			}
			var body struct {
				Title string `json:"title"`
			}
			if err := saasutil.DecodeJSON(r, &body); err != nil || strings.TrimSpace(body.Title) == "" {
				writeCFError(w, http.StatusBadRequest, 10012, "title is required")
				return
			}
			ns.Namespace.Title = strings.TrimSpace(body.Title)
			_ = t.repo.Put(ctx, kindKVNamespace, nsID, ns)
			writeCFSuccess(w, http.StatusOK, map[string]any{}, nil)
		case http.MethodDelete:
			if _, err := t.getKVNamespace(ctx, accountID, nsID); err != nil {
				writeCFError(w, http.StatusNotFound, 10013, "namespace not found")
				return
			}
			// Cascade delete entries belonging to this namespace.
			for _, e := range t.listKVEntries(ctx, nsID) {
				_, _ = t.repo.Delete(ctx, kindKVEntry, kvEntryKey(nsID, e.Key))
			}
			_, _ = t.repo.Delete(ctx, kindKVNamespace, nsID)
			writeCFSuccess(w, http.StatusOK, map[string]any{}, nil)
		default:
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
		}
		return
	}

	// /client/v4/accounts/{account_id}/storage/kv/namespaces/{ns_id}/keys
	if len(segs) == 2 && segs[1] == "keys" {
		if r.Method != http.MethodGet {
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
			return
		}
		if _, err := t.getKVNamespace(ctx, accountID, nsID); err != nil {
			writeCFError(w, http.StatusNotFound, 10013, "namespace not found")
			return
		}
		t.handleKVListKeys(ctx, w, r, nsID)
		return
	}

	writeCFError(w, http.StatusNotFound, 7000, "No route for that URI")
}

func (t *Twin) handleListKVNamespaces(ctx context.Context, w http.ResponseWriter, r *http.Request, accountID string) {
	stored := t.listKVNamespaces(ctx, accountID)
	out := make([]KVNamespace, 0, len(stored))
	for _, s := range stored {
		out = append(out, s.Namespace)
	}
	page, perPage := parsePagination(r, 20, 100)
	paged, info := paginateCF(out, page, perPage)
	writeCFSuccess(w, http.StatusOK, paged, info)
}

func (t *Twin) handleCreateKVNamespace(ctx context.Context, w http.ResponseWriter, r *http.Request, accountID string) {
	var body struct {
		Title string `json:"title"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeCFError(w, http.StatusBadRequest, 10012, "Invalid JSON request body")
		return
	}
	title := strings.TrimSpace(body.Title)
	if title == "" {
		writeCFError(w, http.StatusBadRequest, 10012, "title is required")
		return
	}
	for _, existing := range t.listKVNamespaces(ctx, accountID) {
		if existing.Namespace.Title == title {
			writeCFError(w, http.StatusBadRequest, 10014, "a namespace with this account ID and title already exists")
			return
		}
	}

	nsID := newCFID()
	rec := storedKVNamespace{
		Namespace: KVNamespace{
			ID:                  nsID,
			AccountID:           accountID,
			Title:               title,
			SupportsURLEncoding: true,
		},
		AccountID: accountID,
	}
	if err := t.repo.Put(ctx, kindKVNamespace, nsID, rec); err != nil {
		writeCFError(w, http.StatusInternalServerError, 1000, "Failed to persist KV namespace")
		return
	}
	writeCFSuccess(w, http.StatusOK, rec.Namespace, nil)
}

func (t *Twin) handleKVPutValue(ctx context.Context, w http.ResponseWriter, r *http.Request, accountID, nsID, key string) {
	q := r.URL.Query()
	var expiration int64
	if expStr := strings.TrimSpace(q.Get("expiration")); expStr != "" {
		v, err := strconv.ParseInt(expStr, 10, 64)
		if err != nil || v <= 0 {
			writeCFError(w, http.StatusBadRequest, 10012, "Invalid expiration timestamp")
			return
		}
		expiration = v
	} else if ttlStr := strings.TrimSpace(q.Get("expiration_ttl")); ttlStr != "" {
		v, err := strconv.ParseInt(ttlStr, 10, 64)
		if err != nil || v <= 0 {
			writeCFError(w, http.StatusBadRequest, 10012, "Invalid expiration_ttl")
			return
		}
		expiration = time.Now().UTC().Unix() + v
	}

	var valueBytes []byte
	var metadata map[string]any
	contentType := strings.TrimSpace(r.Header.Get("Content-Type"))

	// Support Cloudflare's multipart/form-data upload (value + metadata) as well as raw body PUT.
	if mediaType, params, err := mime.ParseMediaType(contentType); err == nil && strings.HasPrefix(mediaType, "multipart/") {
		mr := multipart.NewReader(r.Body, params["boundary"])
		for {
			part, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				writeCFError(w, http.StatusBadRequest, 10012, "Malformed multipart body")
				return
			}
			partBytes, _ := io.ReadAll(io.LimitReader(part, 10<<20))
			switch part.FormName() {
			case "value":
				valueBytes = partBytes
				if pct := strings.TrimSpace(part.Header.Get("Content-Type")); pct != "" {
					contentType = pct
				} else {
					contentType = "application/octet-stream"
				}
			case "metadata":
				var m map[string]any
				if err := json.Unmarshal(partBytes, &m); err != nil {
					writeCFError(w, http.StatusBadRequest, 10012, "Invalid JSON in metadata part")
					return
				}
				metadata = m
			}
		}
	} else {
		var err error
		valueBytes, err = io.ReadAll(io.LimitReader(r.Body, 10<<20))
		if err != nil {
			writeCFError(w, http.StatusBadRequest, 10012, "Failed to read value body")
			return
		}
		if contentType == "" {
			contentType = "application/octet-stream"
		}
	}

	entry := storedKVEntry{
		NamespaceID: nsID,
		AccountID:   accountID,
		Key:         key,
		ValueBase64: base64.StdEncoding.EncodeToString(valueBytes),
		ContentType: contentType,
		Expiration:  expiration,
		Metadata:    metadata,
		UpdatedOn:   store.NowUTC(),
	}
	if err := t.repo.Put(ctx, kindKVEntry, kvEntryKey(nsID, key), entry); err != nil {
		writeCFError(w, http.StatusInternalServerError, 1000, "Failed to write KV value")
		return
	}
	writeCFSuccess(w, http.StatusOK, map[string]any{}, nil)
}

func (t *Twin) handleKVGetValue(ctx context.Context, w http.ResponseWriter, nsID, key string) {
	var entry storedKVEntry
	if err := t.repo.Get(ctx, kindKVEntry, kvEntryKey(nsID, key), &entry); err != nil {
		writeCFError(w, http.StatusNotFound, 10009, "get: 'key not found'")
		return
	}
	if entry.Expiration > 0 && time.Now().UTC().Unix() >= entry.Expiration {
		_, _ = t.repo.Delete(ctx, kindKVEntry, kvEntryKey(nsID, key))
		writeCFError(w, http.StatusNotFound, 10009, "get: 'key not found'")
		return
	}
	raw, err := base64.StdEncoding.DecodeString(entry.ValueBase64)
	if err != nil {
		writeCFError(w, http.StatusInternalServerError, 1000, "Failed to decode KV value")
		return
	}
	ct := entry.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (t *Twin) handleKVDeleteValue(ctx context.Context, w http.ResponseWriter, nsID, key string) {
	_, _ = t.repo.Delete(ctx, kindKVEntry, kvEntryKey(nsID, key))
	writeCFSuccess(w, http.StatusOK, map[string]any{}, nil)
}

func (t *Twin) handleKVListKeys(ctx context.Context, w http.ResponseWriter, r *http.Request, nsID string) {
	q := r.URL.Query()
	prefix := q.Get("prefix")
	limit := saasutil.IntQuery(r, "limit", 1000, 1000)
	if limit < 1 {
		limit = 1000
	}
	cursorStr := strings.TrimSpace(q.Get("cursor"))
	offset := 0
	if cursorStr != "" {
		if decoded, err := base64.StdEncoding.DecodeString(cursorStr); err == nil {
			if n, err := strconv.Atoi(string(decoded)); err == nil && n >= 0 {
				offset = n
			}
		} else if n, err := strconv.Atoi(cursorStr); err == nil && n >= 0 {
			offset = n
		}
	}

	nowUnix := time.Now().UTC().Unix()
	entries := t.listKVEntries(ctx, nsID)
	keys := make([]KVKeyInfo, 0, len(entries))
	for _, e := range entries {
		if e.Expiration > 0 && nowUnix >= e.Expiration {
			continue
		}
		if prefix != "" && !strings.HasPrefix(e.Key, prefix) {
			continue
		}
		keys = append(keys, KVKeyInfo{
			Name:       e.Key,
			Expiration: e.Expiration,
			Metadata:   e.Metadata,
		})
	}
	sortByString(keys, func(k KVKeyInfo) string { return k.Name })

	paged, hasMore := saasutil.PaginateSlice(keys, offset, limit)
	nextCursor := ""
	if hasMore {
		nextCursor = base64.StdEncoding.EncodeToString([]byte(strconv.Itoa(offset + len(paged))))
	}
	writeCFSuccess(w, http.StatusOK, paged, KVResultInfo{
		Count:  len(paged),
		Cursor: nextCursor,
	})
}

func (t *Twin) getKVNamespace(ctx context.Context, accountID, nsID string) (storedKVNamespace, error) {
	var ns storedKVNamespace
	if err := t.repo.Get(ctx, kindKVNamespace, nsID, &ns); err != nil {
		return storedKVNamespace{}, err
	}
	if ns.AccountID != accountID {
		return storedKVNamespace{}, store.ErrNotFound
	}
	return ns, nil
}

func (t *Twin) listKVNamespaces(ctx context.Context, accountID string) []storedKVNamespace {
	recs, _ := t.repo.List(ctx, kindKVNamespace)
	out := make([]storedKVNamespace, 0, len(recs))
	for _, r := range recs {
		var ns storedKVNamespace
		if err := json.Unmarshal(r.Payload, &ns); err == nil && ns.AccountID == accountID {
			out = append(out, ns)
		}
	}
	return out
}

func (t *Twin) listKVEntries(ctx context.Context, nsID string) []storedKVEntry {
	recs, _ := t.repo.List(ctx, kindKVEntry)
	out := make([]storedKVEntry, 0, len(recs))
	for _, r := range recs {
		var e storedKVEntry
		if err := json.Unmarshal(r.Payload, &e); err == nil && e.NamespaceID == nsID {
			out = append(out, e)
		}
	}
	return out
}

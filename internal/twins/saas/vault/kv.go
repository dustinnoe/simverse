package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func (t *Twin) handleKV(w http.ResponseWriter, r *http.Request, subPath string, tok TokenRecord) {
	// subPath has "/v1/secret/" already stripped (or is "" / "metadata" etc.)
	subPath = strings.TrimPrefix(subPath, "/")

	switch {
	case subPath == "data" || strings.HasPrefix(subPath, "data/"):
		secretPath := normalizeSecretPath(strings.TrimPrefix(subPath, "data"))
		if secretPath == "" {
			writeVaultError(w, http.StatusBadRequest, "secret path is required")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleKVDataGet(w, r, secretPath)
		case http.MethodPost, http.MethodPut:
			t.handleKVDataWrite(w, r, secretPath, tok)
		case http.MethodDelete:
			t.handleKVDataDelete(w, r, secretPath, tok)
		default:
			writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
		}

	case subPath == "metadata" || strings.HasPrefix(subPath, "metadata/"):
		secretPath := normalizeSecretPath(strings.TrimPrefix(subPath, "metadata"))
		isList := r.Method == "LIST" || strings.EqualFold(r.URL.Query().Get("list"), "true")
		if isList {
			t.handleKVMetadataList(w, r, secretPath)
			return
		}
		if secretPath == "" {
			writeVaultError(w, http.StatusBadRequest, "secret path is required")
			return
		}
		switch r.Method {
		case http.MethodGet:
			t.handleKVMetadataGet(w, r, secretPath)
		case http.MethodDelete:
			t.handleKVMetadataDelete(w, r, secretPath, tok)
		default:
			writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
		}

	case strings.HasPrefix(subPath, "destroy/"):
		secretPath := normalizeSecretPath(strings.TrimPrefix(subPath, "destroy/"))
		if secretPath == "" {
			writeVaultError(w, http.StatusBadRequest, "secret path is required")
			return
		}
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
			return
		}
		t.handleKVDestroy(w, r, secretPath, tok)

	case strings.HasPrefix(subPath, "delete/"):
		secretPath := normalizeSecretPath(strings.TrimPrefix(subPath, "delete/"))
		if secretPath == "" {
			writeVaultError(w, http.StatusBadRequest, "secret path is required")
			return
		}
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
			return
		}
		t.handleKVDeleteVersions(w, r, secretPath, tok)

	case strings.HasPrefix(subPath, "undelete/"):
		secretPath := normalizeSecretPath(strings.TrimPrefix(subPath, "undelete/"))
		if secretPath == "" {
			writeVaultError(w, http.StatusBadRequest, "secret path is required")
			return
		}
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
			return
		}
		t.handleKVUndeleteVersions(w, r, secretPath)

	default:
		writeVaultError(w, http.StatusNotFound, "unsupported KV v2 path")
	}
}

func normalizeSecretPath(p string) string {
	return strings.Trim(strings.TrimSpace(p), "/")
}

func cloneAnyMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	raw, err := json.Marshal(src)
	if err != nil {
		out := make(map[string]any, len(src))
		for k, v := range src {
			out[k] = v
		}
		return out
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		out = make(map[string]any, len(src))
		for k, v := range src {
			out[k] = v
		}
	}
	return out
}

func (t *Twin) writeKVSecretLocked(ctx context.Context, path string, data map[string]any, cas *int) (KVVersion, error) {
	now := store.NowUTC()
	var sec KVSecret
	err := t.db.Get(ctx, kindKVSecret, path, &sec)
	if errors.Is(err, store.ErrNotFound) {
		if cas != nil && *cas != 0 {
			return KVVersion{}, fmt.Errorf("check-and-set parameter did not match the current version")
		}
		sec = KVSecret{
			Path:           path,
			CurrentVersion: 0,
			OldestVersion:  1,
			CreatedTime:    now,
			UpdatedTime:    now,
			Versions:       make(map[int]KVVersion),
		}
	} else if err != nil {
		return KVVersion{}, err
	} else {
		if cas != nil && *cas != sec.CurrentVersion {
			return KVVersion{}, fmt.Errorf("check-and-set parameter did not match the current version")
		}
		if sec.Versions == nil {
			sec.Versions = make(map[int]KVVersion)
		}
	}

	nextVer := sec.CurrentVersion + 1
	ver := KVVersion{
		Version:      nextVer,
		Data:         cloneAnyMap(data),
		CreatedTime:  now,
		DeletionTime: "",
		Destroyed:    false,
	}
	sec.CurrentVersion = nextVer
	if sec.OldestVersion <= 0 {
		sec.OldestVersion = 1
	}
	sec.UpdatedTime = now
	sec.Versions[nextVer] = ver

	if err := t.db.Put(ctx, kindKVSecret, path, sec); err != nil {
		return KVVersion{}, err
	}
	return ver, nil
}

func (t *Twin) handleKVDataWrite(w http.ResponseWriter, r *http.Request, secretPath string, tok TokenRecord) {
	var body struct {
		Data    map[string]any `json:"data"`
		Options struct {
			CAS *int `json:"cas"`
		} `json:"options"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeVaultError(w, http.StatusBadRequest, "failed to parse JSON input")
		return
	}
	if body.Data == nil {
		writeVaultError(w, http.StatusBadRequest, "no data provided")
		return
	}

	t.mu.Lock()
	ver, err := t.writeKVSecretLocked(r.Context(), secretPath, body.Data, body.Options.CAS)
	t.mu.Unlock()
	if err != nil {
		if strings.Contains(err.Error(), "check-and-set") {
			writeVaultError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	t.emitSecurityEvent("info", fmt.Sprintf("Vault secret written: %s (v%d)", secretPath, ver.Version), map[string]any{
		"action":  "secret_write",
		"path":    secretPath,
		"version": ver.Version,
		"actor":   tok.DisplayName,
	})

	writeVaultData(w, http.StatusOK, map[string]any{
		"created_time":    ver.CreatedTime,
		"custom_metadata": nil,
		"deletion_time":   ver.DeletionTime,
		"destroyed":       ver.Destroyed,
		"version":         ver.Version,
	})
}

func (t *Twin) handleKVDataGet(w http.ResponseWriter, r *http.Request, secretPath string) {
	reqVer := 0
	if rawVer := strings.TrimSpace(r.URL.Query().Get("version")); rawVer != "" {
		v, err := strconv.Atoi(rawVer)
		if err != nil || v < 0 {
			writeVaultError(w, http.StatusBadRequest, "invalid version parameter")
			return
		}
		reqVer = v
	}

	t.mu.Lock()
	var sec KVSecret
	err := t.db.Get(r.Context(), kindKVSecret, secretPath, &sec)
	t.mu.Unlock()
	if errors.Is(err, store.ErrNotFound) {
		writeVaultError(w, http.StatusNotFound)
		return
	}
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	targetVer := reqVer
	if targetVer == 0 {
		targetVer = sec.CurrentVersion
	}
	ver, ok := sec.Versions[targetVer]
	if !ok {
		writeVaultError(w, http.StatusNotFound)
		return
	}

	meta := map[string]any{
		"created_time":    ver.CreatedTime,
		"custom_metadata": customMetadataOrNil(sec.CustomMetadata),
		"deletion_time":   ver.DeletionTime,
		"destroyed":       ver.Destroyed,
		"version":         ver.Version,
	}

	if ver.Destroyed || ver.DeletionTime != "" {
		writeVaultData(w, http.StatusNotFound, map[string]any{
			"data":     nil,
			"metadata": meta,
		})
		return
	}

	writeVaultData(w, http.StatusOK, map[string]any{
		"data":     ver.Data,
		"metadata": meta,
	})
}

func (t *Twin) handleKVDataDelete(w http.ResponseWriter, r *http.Request, secretPath string, tok TokenRecord) {
	t.mu.Lock()
	var sec KVSecret
	err := t.db.Get(r.Context(), kindKVSecret, secretPath, &sec)
	if errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		t.mu.Unlock()
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	now := store.NowUTC()
	verNum := sec.CurrentVersion
	if ver, ok := sec.Versions[verNum]; ok && !ver.Destroyed && ver.DeletionTime == "" {
		ver.DeletionTime = now
		sec.Versions[verNum] = ver
		sec.UpdatedTime = now
		if err := t.db.Put(r.Context(), kindKVSecret, secretPath, sec); err != nil {
			t.mu.Unlock()
			writeVaultError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	t.mu.Unlock()

	t.emitSecurityEvent("warn", fmt.Sprintf("Vault secret soft-deleted: %s (v%d)", secretPath, verNum), map[string]any{
		"action":  "secret_delete",
		"path":    secretPath,
		"version": verNum,
		"actor":   tok.DisplayName,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleKVDeleteVersions(w http.ResponseWriter, r *http.Request, secretPath string, tok TokenRecord) {
	var body struct {
		Versions []int `json:"versions"`
	}
	_ = saasutil.DecodeJSON(r, &body)
	if len(body.Versions) == 0 {
		writeVaultError(w, http.StatusBadRequest, "versions must be provided")
		return
	}

	t.mu.Lock()
	var sec KVSecret
	err := t.db.Get(r.Context(), kindKVSecret, secretPath, &sec)
	if errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		t.mu.Unlock()
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	now := store.NowUTC()
	for _, v := range body.Versions {
		if ver, ok := sec.Versions[v]; ok && !ver.Destroyed {
			ver.DeletionTime = now
			sec.Versions[v] = ver
		}
	}
	sec.UpdatedTime = now
	err = t.db.Put(r.Context(), kindKVSecret, secretPath, sec)
	t.mu.Unlock()
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	t.emitSecurityEvent("warn", fmt.Sprintf("Vault secret versions deleted: %s", secretPath), map[string]any{
		"action":   "secret_delete",
		"path":     secretPath,
		"versions": body.Versions,
		"actor":    tok.DisplayName,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleKVUndeleteVersions(w http.ResponseWriter, r *http.Request, secretPath string) {
	var body struct {
		Versions []int `json:"versions"`
	}
	_ = saasutil.DecodeJSON(r, &body)
	if len(body.Versions) == 0 {
		writeVaultError(w, http.StatusBadRequest, "versions must be provided")
		return
	}

	t.mu.Lock()
	var sec KVSecret
	err := t.db.Get(r.Context(), kindKVSecret, secretPath, &sec)
	if errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		t.mu.Unlock()
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	for _, v := range body.Versions {
		if ver, ok := sec.Versions[v]; ok && !ver.Destroyed {
			ver.DeletionTime = ""
			sec.Versions[v] = ver
		}
	}
	sec.UpdatedTime = store.NowUTC()
	err = t.db.Put(r.Context(), kindKVSecret, secretPath, sec)
	t.mu.Unlock()
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleKVDestroy(w http.ResponseWriter, r *http.Request, secretPath string, tok TokenRecord) {
	var body struct {
		Versions []int `json:"versions"`
	}
	_ = saasutil.DecodeJSON(r, &body)

	t.mu.Lock()
	var sec KVSecret
	err := t.db.Get(r.Context(), kindKVSecret, secretPath, &sec)
	if errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		t.mu.Unlock()
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	versions := body.Versions
	if len(versions) == 0 {
		for v := range sec.Versions {
			versions = append(versions, v)
		}
		sort.Ints(versions)
	}

	for _, v := range versions {
		if ver, ok := sec.Versions[v]; ok {
			ver.Destroyed = true
			ver.Data = nil
			sec.Versions[v] = ver
		}
	}
	sec.UpdatedTime = store.NowUTC()
	err = t.db.Put(r.Context(), kindKVSecret, secretPath, sec)
	t.mu.Unlock()
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	t.emitSecurityEvent("warn", fmt.Sprintf("Vault secret destroyed: %s", secretPath), map[string]any{
		"action":   "secret_destroy",
		"path":     secretPath,
		"versions": versions,
		"actor":    tok.DisplayName,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleKVMetadataGet(w http.ResponseWriter, r *http.Request, secretPath string) {
	t.mu.Lock()
	var sec KVSecret
	err := t.db.Get(r.Context(), kindKVSecret, secretPath, &sec)
	t.mu.Unlock()
	if errors.Is(err, store.ErrNotFound) {
		writeVaultError(w, http.StatusNotFound)
		return
	}
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	versionsOut := make(map[string]any, len(sec.Versions))
	for vNum, v := range sec.Versions {
		versionsOut[strconv.Itoa(vNum)] = map[string]any{
			"created_time":  v.CreatedTime,
			"deletion_time": v.DeletionTime,
			"destroyed":     v.Destroyed,
		}
	}

	writeVaultData(w, http.StatusOK, map[string]any{
		"cas_required":         false,
		"created_time":         sec.CreatedTime,
		"current_version":      sec.CurrentVersion,
		"custom_metadata":      customMetadataOrNil(sec.CustomMetadata),
		"delete_version_after": "0s",
		"max_versions":         0,
		"oldest_version":       sec.OldestVersion,
		"updated_time":         sec.UpdatedTime,
		"versions":             versionsOut,
	})
}

func (t *Twin) handleKVMetadataList(w http.ResponseWriter, r *http.Request, prefix string) {
	t.mu.Lock()
	recs, err := t.db.List(r.Context(), kindKVSecret)
	t.mu.Unlock()
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	prefixSlash := ""
	if prefix != "" {
		prefixSlash = prefix + "/"
	}

	seen := make(map[string]bool)
	keys := make([]string, 0)
	for _, rec := range recs {
		k := normalizeSecretPath(rec.Key)
		if prefixSlash != "" {
			if !strings.HasPrefix(k, prefixSlash) {
				continue
			}
			k = strings.TrimPrefix(k, prefixSlash)
		}
		if k == "" {
			continue
		}
		var entry string
		if idx := strings.IndexByte(k, '/'); idx >= 0 {
			entry = k[:idx+1]
		} else {
			entry = k
		}
		if !seen[entry] {
			seen[entry] = true
			keys = append(keys, entry)
		}
	}
	sort.Strings(keys)

	if len(keys) == 0 && prefix != "" {
		writeVaultError(w, http.StatusNotFound)
		return
	}

	writeVaultData(w, http.StatusOK, map[string]any{
		"keys": keys,
	})
}

func (t *Twin) handleKVMetadataDelete(w http.ResponseWriter, r *http.Request, secretPath string, tok TokenRecord) {
	t.mu.Lock()
	deleted, err := t.db.Delete(r.Context(), kindKVSecret, secretPath)
	t.mu.Unlock()
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if deleted {
		t.emitSecurityEvent("warn", fmt.Sprintf("Vault secret metadata destroyed: %s", secretPath), map[string]any{
			"action": "secret_destroy",
			"path":   secretPath,
			"actor":  tok.DisplayName,
		})
	}
	w.WriteHeader(http.StatusNoContent)
}

func customMetadataOrNil(m map[string]string) any {
	if len(m) == 0 {
		return nil
	}
	return m
}

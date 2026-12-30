package database

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"sort"
	"strings"
	"time"
)

// HandleHTTP serves the HTTPS (:443) admin status interface for all database profiles.
// When the active profile is elasticsearch, standard Elasticsearch REST paths are also
// served over HTTPS alongside /healthz and /api/v1/status.
func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	profile := st.Profile
	t.mu.Unlock()

	p := r.URL.Path
	if p == "/healthz" {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"id":      t.id,
			"profile": profile,
			"engine":  st.Engine,
			"version": st.Version,
		})
		return
	}

	if strings.HasPrefix(p, "/api/v1/") {
		t.handleAdminAPI(w, r)
		return
	}

	// For Elasticsearch profile over HTTPS, expose the full ES REST API as well.
	if profile == "elasticsearch" && p != "/status" {
		t.handleElasticsearchHTTP(w, r)
		return
	}

	switch p {
	case "/status":
		t.serveStatusJSON(w, r)
	case "", "/":
		t.serveStatusHTML(w, r)
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{
			"error": "not found",
			"path":  p,
		})
	}
}

func (t *Twin) handleAdminAPI(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/v1/status":
		t.serveStatusJSON(w, r)
	case "/api/v1/tables":
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		names := sortedTableNames(&st)
		tables := make([]map[string]any, 0, len(names))
		for _, name := range names {
			tbl := st.Tables[name]
			tables = append(tables, map[string]any{
				"name":      tbl.Name,
				"schema":    tbl.Schema,
				"columns":   tbl.Columns,
				"row_count": len(tbl.Rows),
			})
		}
		db := st.Database
		dbs := append([]string(nil), st.Databases...)
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"database":  db,
			"databases": dbs,
			"tables":    tables,
		})
	case "/api/v1/keys":
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		all := redisAllKeys(&st.Redis)
		keys := make([]map[string]any, 0, len(all))
		for _, k := range all {
			typ := "string"
			if _, ok := st.Redis.Hashes[k]; ok {
				typ = "hash"
			} else if _, ok := st.Redis.Lists[k]; ok {
				typ = "list"
			}
			keys = append(keys, map[string]any{"key": k, "type": typ})
		}
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"count": len(keys),
			"keys":  keys,
		})
	case "/api/v1/indices":
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		names := make([]string, 0, len(st.Indices))
		for k := range st.Indices {
			names = append(names, k)
		}
		sort.Strings(names)
		indices := make([]map[string]any, 0, len(names))
		for _, n := range names {
			idx := st.Indices[n]
			indices = append(indices, map[string]any{
				"name":       idx.Name,
				"uuid":       idx.UUID,
				"docs_count": len(idx.Docs),
				"created_at": idx.CreatedAt,
			})
		}
		cluster := st.ClusterName
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"cluster_name": cluster,
			"indices":      indices,
		})
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "endpoint not found"})
	}
}

func (t *Twin) serveStatusJSON(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	tablesCount := len(st.Tables)
	redisKeys := redisTotalKeys(&st.Redis)
	indicesCount := len(st.Indices)
	t.mu.Unlock()

	ports := t.CustomPorts()
	portList := make([]map[string]any, 0, len(ports)+1)
	for _, p := range ports {
		portList = append(portList, map[string]any{
			"name":    p.Name,
			"network": p.Network,
			"port":    p.Port,
		})
	}
	if t.ServiceEnabled("https") {
		portList = append(portList, map[string]any{
			"name":    "https",
			"network": "https",
			"port":    443,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"id":             t.id,
		"vendor":         t.Vendor(),
		"profile":        st.Profile,
		"engine":         st.Engine,
		"version":        st.Version,
		"version_banner": st.VersionBanner,
		"hostname":       st.Hostname,
		"ip":             t.ip.String(),
		"database":       st.Database,
		"cluster_name":   st.ClusterName,
		"auth_required":  st.isAuthRequired(),
		"uptime_seconds": int64(time.Since(t.startedAt).Seconds()),
		"tables_count":   tablesCount,
		"redis_keys":     redisKeys,
		"indices_count":  indicesCount,
		"active_ports":   portList,
	})
}

func (t *Twin) serveStatusHTML(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	tablesCount := len(st.Tables)
	redisKeys := redisTotalKeys(&st.Redis)
	indicesCount := len(st.Indices)
	t.mu.Unlock()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>%s - %s %s</title></head>
<body>
<h1>%s (%s %s)</h1>
<ul>
  <li><strong>Twin ID:</strong> %s</li>
  <li><strong>Profile:</strong> %s</li>
  <li><strong>IP:</strong> %s</li>
  <li><strong>Database / Cluster:</strong> %s</li>
  <li><strong>Tables:</strong> %d | <strong>Redis Keys:</strong> %d | <strong>ES Indices:</strong> %d</li>
</ul>
<p>JSON endpoints: <a href="/status">/status</a>, <a href="/api/v1/status">/api/v1/status</a>, <a href="/healthz">/healthz</a></p>
</body>
</html>`,
		html.EscapeString(st.Hostname),
		html.EscapeString(st.Engine),
		html.EscapeString(st.Version),
		html.EscapeString(st.Hostname),
		html.EscapeString(st.Engine),
		html.EscapeString(st.Version),
		html.EscapeString(t.id),
		html.EscapeString(st.Profile),
		html.EscapeString(t.ip.String()),
		html.EscapeString(firstNonEmpty(st.Database, st.ClusterName)),
		tablesCount,
		redisKeys,
		indicesCount,
	)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

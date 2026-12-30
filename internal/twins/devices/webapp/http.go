package webapp

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
)

func (t *Twin) serveHTTP(port uint16, w http.ResponseWriter, r *http.Request) {
	t.reqCount.Add(1)

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	applyGlobalHeaders(w, &st)

	// 1. Declarative / dynamically registered custom routes take highest precedence.
	if rt, ok := matchCustomRoute(st.Routes, r.Method, r.URL.Path); ok {
		t.serveCustomRoute(port, &st, rt, w, r)
		return
	}

	// 2. Shared authentication & route-management endpoints across all profiles.
	switch r.URL.Path {
	case "/login":
		t.handleLogin(port, st, w, r)
		return
	case "/logout":
		t.handleLogout(w, r)
		return
	case "/api/v1/me":
		t.handleMe(port, &st, w, r)
		return
	case "/api/v1/routes":
		t.handleRoutesAPI(port, &st, w, r)
		return
	}

	// 3. Profile-specific dispatch.
	switch st.effectiveProfile().ID {
	case "apache_php":
		t.serveApachePHP(port, st, w, r)
	case "iis_aspnet":
		t.serveIISAspNet(port, st, w, r)
	case "tomcat_java":
		t.serveTomcatJava(port, st, w, r)
	case "grafana_dash":
		t.serveGrafana(port, st, w, r)
	case "jenkins_ci":
		t.serveJenkins(port, st, w, r)
	default:
		t.serveNginxApp(port, st, w, r)
	}
}

func applyGlobalHeaders(w http.ResponseWriter, st *DeviceState) {
	if srv := st.effectiveServerHeader(); srv != "" {
		w.Header().Set("Server", srv)
	}
	if pby := st.effectivePoweredBy(); pby != "" {
		w.Header().Set("X-Powered-By", pby)
	}
	if len(st.ExtraHeaders) > 0 {
		keys := make([]string, 0, len(st.ExtraHeaders))
		for k := range st.ExtraHeaders {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if strings.TrimSpace(k) != "" {
				w.Header().Set(k, st.ExtraHeaders[k])
			}
		}
	}
}

func matchCustomRoute(routes []RouteConfig, method, reqPath string) (RouteConfig, bool) {
	upperMethod := strings.ToUpper(strings.TrimSpace(method))

	// Exact path matches first, preferring method-specific over wildcard method.
	var wildcardMatch *RouteConfig
	for i := range routes {
		rt := routes[i]
		if !routeMethodMatches(rt.Method, upperMethod) {
			continue
		}
		if rt.Path == reqPath {
			if rt.Method != "" && rt.Method != "*" {
				return rt, true
			}
			if wildcardMatch == nil {
				c := rt
				wildcardMatch = &c
			}
		}
	}
	if wildcardMatch != nil {
		return *wildcardMatch, true
	}

	// Prefix wildcard matches (e.g., "/static/*").
	bestLen := -1
	var best RouteConfig
	found := false
	for i := range routes {
		rt := routes[i]
		if !routeMethodMatches(rt.Method, upperMethod) {
			continue
		}
		if strings.HasSuffix(rt.Path, "/*") {
			prefix := strings.TrimSuffix(rt.Path, "*")
			if strings.HasPrefix(reqPath, prefix) && len(prefix) > bestLen {
				bestLen = len(prefix)
				best = rt
				found = true
			}
		}
	}
	return best, found
}

func routeMethodMatches(routeMethod, reqMethod string) bool {
	rm := strings.ToUpper(strings.TrimSpace(routeMethod))
	return rm == "" || rm == "*" || rm == reqMethod
}

func (t *Twin) serveCustomRoute(port uint16, st *DeviceState, rt RouteConfig, w http.ResponseWriter, r *http.Request) {
	if rt.RequireAuth {
		if _, ok := t.requireAuth(port, st, w, r, false, st.effectiveProfile().DisplayName); !ok {
			return
		}
	}
	for k, v := range rt.Headers {
		if strings.TrimSpace(k) != "" {
			w.Header().Set(k, v)
		}
	}
	ct := rt.ContentType
	if ct == "" {
		ct = "text/plain; charset=utf-8"
	}
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", ct)
	}
	status := rt.Status
	if status <= 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, rt.Body)
}

func (t *Twin) handleMe(port uint16, st *DeviceState, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	u, ok := t.requireAuth(port, st, w, r, false, st.effectiveProfile().DisplayName)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"username":     u.Username,
		"role":         u.Role,
		"display_name": u.DisplayName,
		"email":        u.Email,
		"profile":      st.Profile,
	})
}

func (t *Twin) handleRoutesAPI(port uint16, st *DeviceState, w http.ResponseWriter, r *http.Request) {
	u, ok := t.requireAuth(port, st, w, r, true, "Webapp Admin")
	if !ok {
		return
	}
	proto := requestProtocol(port, r, st.effectiveHTTPSPort())

	switch r.Method {
	case http.MethodGet:
		t.emitEvent("audit", "info", proto,
			"admin accessed dynamic routes list",
			map[string]any{
				"path":     r.URL.Path,
				"username": u.Username,
				"count":    len(st.Routes),
				"profile":  st.Profile,
			})
		writeJSON(w, http.StatusOK, map[string]any{
			"routes": st.Routes,
			"count":  len(st.Routes),
		})

	case http.MethodPost, http.MethodPut:
		var incoming RouteConfig
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&incoming); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid route JSON"})
			return
		}
		incoming = normalizeRoute(incoming)
		if incoming.Path == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "route path is required"})
			return
		}

		t.mu.Lock()
		cur := t.loadStateLocked(r.Context())
		updated := false
		for i := range cur.Routes {
			if cur.Routes[i].Path == incoming.Path && strings.EqualFold(cur.Routes[i].Method, incoming.Method) {
				cur.Routes[i] = incoming
				updated = true
				break
			}
		}
		if !updated {
			cur.Routes = append(cur.Routes, incoming)
		}
		err := t.saveStateLocked(r.Context(), cur)
		t.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to persist route"})
			return
		}

		action := "created"
		status := http.StatusCreated
		if updated {
			action = "updated"
			status = http.StatusOK
		}
		t.emitEvent("audit", "info", proto,
			fmt.Sprintf("custom route %s: %s %s", action, incoming.Method, incoming.Path),
			map[string]any{
				"action":       action,
				"route_method": incoming.Method,
				"route_path":   incoming.Path,
				"route_status": incoming.Status,
				"username":     u.Username,
				"profile":      st.Profile,
			})
		writeJSON(w, status, map[string]any{
			"status": action,
			"route":  incoming,
		})

	case http.MethodDelete:
		targetPath := strings.TrimSpace(r.URL.Query().Get("path"))
		targetMethod := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("method")))
		if targetPath == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "query parameter 'path' is required"})
			return
		}

		t.mu.Lock()
		cur := t.loadStateLocked(r.Context())
		filtered := make([]RouteConfig, 0, len(cur.Routes))
		removed := 0
		for _, rt := range cur.Routes {
			if rt.Path == targetPath && (targetMethod == "" || strings.EqualFold(rt.Method, targetMethod)) {
				removed++
				continue
			}
			filtered = append(filtered, rt)
		}
		cur.Routes = filtered
		err := t.saveStateLocked(r.Context(), cur)
		t.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to persist route deletion"})
			return
		}
		if removed == 0 {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "route not found"})
			return
		}
		t.emitEvent("audit", "info", proto,
			fmt.Sprintf("custom route deleted: %s", targetPath),
			map[string]any{
				"action":       "deleted",
				"route_path":   targetPath,
				"route_method": targetMethod,
				"removed":      removed,
				"username":     u.Username,
				"profile":      st.Profile,
			})
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "deleted",
			"path":    targetPath,
			"removed": removed,
		})

	default:
		w.Header().Set("Allow", "GET, POST, PUT, DELETE")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

func writeHTML(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func writeText(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

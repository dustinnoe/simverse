package webapp

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	sessionCookieName  = "simverse_session"
	grafanaCookieName  = "grafana_session"
	wpCookieName       = "wordpress_logged_in"
	tomcatCookieName   = "JSESSIONID"
)

type authResult struct {
	User      *UserConfig
	Method    string // "basic" | "bearer" | "api_key" | "cookie"
	Attempted bool
	Username  string
	Reason    string
}

func secureEquals(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func findUser(users []UserConfig, username string) *UserConfig {
	for i := range users {
		if strings.EqualFold(users[i].Username, username) {
			u := users[i]
			return &u
		}
	}
	return nil
}

func verifyPassword(users []UserConfig, username, password string) (*UserConfig, bool) {
	u := findUser(users, username)
	if u == nil {
		return nil, false
	}
	if u.Password != "" && secureEquals(u.Password, password) {
		return u, true
	}
	if u.APIKey != "" && secureEquals(u.APIKey, password) {
		return u, true
	}
	return nil, false
}

func findUserByAPIKey(users []UserConfig, token string) *UserConfig {
	if token == "" {
		return nil
	}
	for i := range users {
		if users[i].APIKey != "" && secureEquals(users[i].APIKey, token) {
			u := users[i]
			return &u
		}
	}
	return nil
}

func isAdminRole(role string) bool {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "admin", "administrator", "manager", "manager-gui", "manager-script", "superuser":
		return true
	default:
		return false
	}
}

func generateSessionToken() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return hex.EncodeToString([]byte(time.Now().UTC().Format(time.RFC3339Nano)))
	}
	return hex.EncodeToString(buf[:])
}

func authenticateRequest(st *DeviceState, r *http.Request) authResult {
	// 1. Authorization header (Basic or Bearer).
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if authHdr != "" {
		lower := strings.ToLower(authHdr)
		if strings.HasPrefix(lower, "basic ") {
			user, pass, ok := r.BasicAuth()
			if !ok {
				return authResult{Attempted: true, Method: "basic", Reason: "malformed_basic_header"}
			}
			if u, valid := verifyPassword(st.Users, user, pass); valid {
				return authResult{User: u, Method: "basic", Attempted: true, Username: u.Username}
			}
			return authResult{Attempted: true, Method: "basic", Username: user, Reason: "invalid_credentials"}
		}
		if strings.HasPrefix(lower, "bearer ") {
			token := strings.TrimSpace(authHdr[len("bearer "):])
			if u := findUserByAPIKey(st.Users, token); u != nil {
				return authResult{User: u, Method: "bearer", Attempted: true, Username: u.Username}
			}
			if sess, ok := st.Sessions[token]; ok {
				u := findUser(st.Users, sess.Username)
				if u == nil {
					u = &UserConfig{Username: sess.Username, Role: sess.Role}
				}
				return authResult{User: u, Method: "bearer", Attempted: true, Username: u.Username}
			}
			return authResult{Attempted: true, Method: "bearer", Reason: "invalid_bearer_token"}
		}
	}

	// 2. X-API-Key header.
	if apiKey := strings.TrimSpace(r.Header.Get("X-API-Key")); apiKey != "" {
		if u := findUserByAPIKey(st.Users, apiKey); u != nil {
			return authResult{User: u, Method: "api_key", Attempted: true, Username: u.Username}
		}
		return authResult{Attempted: true, Method: "api_key", Reason: "invalid_api_key"}
	}

	// 3. Session cookies.
	for _, cookieName := range []string{sessionCookieName, grafanaCookieName, wpCookieName, tomcatCookieName} {
		c, err := r.Cookie(cookieName)
		if err != nil || strings.TrimSpace(c.Value) == "" {
			continue
		}
		tok := strings.TrimSpace(c.Value)
		if sess, ok := st.Sessions[tok]; ok {
			u := findUser(st.Users, sess.Username)
			if u == nil {
				u = &UserConfig{Username: sess.Username, Role: sess.Role}
			}
			return authResult{User: u, Method: "cookie", Attempted: true, Username: u.Username}
		}
		return authResult{Attempted: true, Method: "cookie", Reason: "invalid_session_cookie"}
	}

	return authResult{}
}

func requestProtocol(port uint16, r *http.Request, httpsPort uint16) string {
	if r != nil && r.TLS != nil {
		return "https"
	}
	if port != 0 && port == httpsPort {
		return "https"
	}
	return "http"
}

func (t *Twin) createSession(r *http.Request, u *UserConfig) (string, error) {
	token := generateSessionToken()
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	if st.Sessions == nil {
		st.Sessions = make(map[string]SessionRecord)
	}
	st.Sessions[token] = SessionRecord{
		Token:     token,
		Username:  u.Username,
		Role:      u.Role,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	err := t.saveStateLocked(r.Context(), st)
	t.mu.Unlock()
	return token, err
}

func (t *Twin) handleLogin(port uint16, st DeviceState, w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "<!DOCTYPE html><html><head><title>Sign In</title></head><body>"+
			"<h1>Sign In</h1><form method=\"POST\" action=\"/login\">"+
			"<input name=\"username\" type=\"text\" placeholder=\"Username\"/>"+
			"<input name=\"password\" type=\"password\" placeholder=\"Password\"/>"+
			"<button type=\"submit\">Login</button></form></body></html>\n")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}

	username, password := extractLoginCredentials(r)
	u, ok := verifyPassword(st.Users, username, password)
	proto := requestProtocol(port, r, st.effectiveHTTPSPort())
	if !ok {
		t.emitEvent("security", "warn", proto,
			"web application login failed",
			map[string]any{
				"path":        r.URL.Path,
				"username":    username,
				"remote_addr": r.RemoteAddr,
				"profile":     st.Profile,
				"reason":      "invalid_credentials",
			})
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":   "unauthorized",
			"message": "invalid username or password",
		})
		return
	}

	token, err := t.createSession(r, u)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to create session"})
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	if st.effectiveProfile().ID == "grafana_dash" {
		http.SetCookie(w, &http.Cookie{
			Name:     grafanaCookieName,
			Value:    token,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		})
	}

	t.emitEvent("audit", "info", proto,
		"web application login succeeded",
		map[string]any{
			"path":        r.URL.Path,
			"username":    u.Username,
			"role":        u.Role,
			"remote_addr": r.RemoteAddr,
			"profile":     st.Profile,
		})

	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "authenticated",
		"message":    "Logged in",
		"username":   u.Username,
		"role":       u.Role,
		"session_id": token,
	})
}

func (t *Twin) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}

	var tokens []string
	for _, cookieName := range []string{sessionCookieName, grafanaCookieName, wpCookieName, tomcatCookieName} {
		if c, err := r.Cookie(cookieName); err == nil && c.Value != "" {
			tokens = append(tokens, c.Value)
		}
		http.SetCookie(w, &http.Cookie{
			Name:     cookieName,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
		})
	}

	if len(tokens) > 0 {
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		changed := false
		for _, tok := range tokens {
			if _, ok := st.Sessions[tok]; ok {
				delete(st.Sessions, tok)
				changed = true
			}
		}
		if changed {
			_ = t.saveStateLocked(r.Context(), st)
		}
		t.mu.Unlock()
	}

	writeJSON(w, http.StatusOK, map[string]any{"status": "logged_out"})
}

func extractLoginCredentials(r *http.Request) (string, string) {
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.Contains(ct, "application/json") {
		var payload struct {
			Username string `json:"username"`
			User     string `json:"user"`
			Log      string `json:"log"`
			Password string `json:"password"`
			Pwd      string `json:"pwd"`
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		_ = json.Unmarshal(body, &payload)
		u := payload.Username
		if u == "" {
			u = payload.User
		}
		if u == "" {
			u = payload.Log
		}
		p := payload.Password
		if p == "" {
			p = payload.Pwd
		}
		return strings.TrimSpace(u), p
	}

	_ = r.ParseForm()
	u := r.FormValue("username")
	if u == "" {
		u = r.FormValue("user")
	}
	if u == "" {
		u = r.FormValue("log")
	}
	p := r.FormValue("password")
	if p == "" {
		p = r.FormValue("pwd")
	}
	return strings.TrimSpace(u), p
}

// requireAuth verifies credentials for protected routes and emits security telemetry on failure.
func (t *Twin) requireAuth(port uint16, st *DeviceState, w http.ResponseWriter, r *http.Request, adminOnly bool, basicRealm string) (*UserConfig, bool) {
	res := authenticateRequest(st, r)
	proto := requestProtocol(port, r, st.effectiveHTTPSPort())
	if res.User == nil {
		reason := res.Reason
		if reason == "" {
			reason = "missing_credentials"
		}
		t.emitEvent("security", "warn", proto,
			"authentication required or failed",
			map[string]any{
				"path":        r.URL.Path,
				"method":      r.Method,
				"username":    res.Username,
				"auth_method": res.Method,
				"reason":      reason,
				"remote_addr": r.RemoteAddr,
				"profile":     st.Profile,
			})
		if basicRealm != "" {
			w.Header().Set("WWW-Authenticate", `Basic realm="`+basicRealm+`"`)
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":   "unauthorized",
			"message": "authentication required",
		})
		return nil, false
	}

	if adminOnly && !isAdminRole(res.User.Role) {
		t.emitEvent("security", "warn", proto,
			"forbidden admin endpoint access attempt",
			map[string]any{
				"path":        r.URL.Path,
				"method":      r.Method,
				"username":    res.User.Username,
				"role":        res.User.Role,
				"remote_addr": r.RemoteAddr,
				"profile":     st.Profile,
			})
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":   "forbidden",
			"message": "admin role required",
		})
		return nil, false
	}

	return res.User, true
}

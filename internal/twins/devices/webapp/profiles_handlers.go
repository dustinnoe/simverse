package webapp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// 1. nginx_app
// ---------------------------------------------------------------------------

func (t *Twin) serveNginxApp(port uint16, st DeviceState, w http.ResponseWriter, r *http.Request) {
	proto := requestProtocol(port, r, st.effectiveHTTPSPort())
	switch r.URL.Path {
	case "/":
		writeHTML(w, http.StatusOK, fmt.Sprintf(`<!DOCTYPE html>
<html>
<head><title>Welcome to nginx!</title></head>
<body>
<h1>Welcome to nginx!</h1>
<p>Host: %s (%s)</p>
<p>If you see this page, the nginx web server is successfully installed and working.</p>
</body>
</html>
`, html.EscapeString(st.Hostname), html.EscapeString(st.effectiveServerHeader())))

	case "/nginx_status":
		reqs := t.reqCount.Load()
		writeText(w, http.StatusOK, fmt.Sprintf(
			"Active connections: 1 \nserver accepts handled requests\n %d %d %d \nReading: 0 Writing: 1 Waiting: 0 \n",
			reqs, reqs, reqs,
		))

	case "/health", "/healthz", "/api/health", "/api/v1/health":
		writeJSON(w, http.StatusOK, map[string]any{
			"status":         "ok",
			"profile":        st.Profile,
			"server":         st.effectiveServerHeader(),
			"hostname":       st.Hostname,
			"uptime_seconds": int64(time.Since(t.startedAt).Seconds()),
		})

	case "/robots.txt":
		writeText(w, http.StatusOK, "User-agent: *\nDisallow: /admin/\nDisallow: /nginx_status\n")

	case "/admin", "/admin/":
		u, ok := t.requireAuth(port, &st, w, r, true, "Nginx Admin")
		if !ok {
			return
		}
		t.emitEvent("audit", "info", proto,
			"admin endpoint accessed",
			map[string]any{
				"path":        r.URL.Path,
				"username":    u.Username,
				"profile":     st.Profile,
				"remote_addr": r.RemoteAddr,
			})
		writeJSON(w, http.StatusOK, map[string]any{
			"status":   "ok",
			"admin":    u.Username,
			"hostname": st.Hostname,
			"server":   st.effectiveServerHeader(),
			"routes":   len(st.Routes),
		})

	default:
		writeHTML(w, http.StatusNotFound, fmt.Sprintf(
			"<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>%s</center></body></html>\n",
			html.EscapeString(st.effectiveServerHeader()),
		))
	}
}

// ---------------------------------------------------------------------------
// 2. apache_php (WordPress-style)
// ---------------------------------------------------------------------------

func (t *Twin) serveApachePHP(port uint16, st DeviceState, w http.ResponseWriter, r *http.Request) {
	proto := requestProtocol(port, r, st.effectiveHTTPSPort())
	p := r.URL.Path

	switch {
	case p == "/" || p == "/index.php":
		var postsHTML strings.Builder
		for _, post := range st.WPPosts {
			postsHTML.WriteString(fmt.Sprintf("<article><h2>%s</h2>%s</article>\n",
				html.EscapeString(post.Title), post.Content))
		}
		writeHTML(w, http.StatusOK, fmt.Sprintf(`<!DOCTYPE html>
<html lang="en-US">
<head>
<meta charset="UTF-8" />
<meta name="generator" content="WordPress 6.6.2" />
<link rel="https://api.w.org/" href="/wp-json/" />
<link rel="pingback" href="/xmlrpc.php" />
<title>%s &#8211; Intranet Portal</title>
</head>
<body>
<header><h1>%s</h1></header>
<main>%s</main>
<footer><a href="/wp-login.php">Log in</a></footer>
</body>
</html>
`, html.EscapeString(st.Hostname), html.EscapeString(st.Hostname), postsHTML.String()))

	case p == "/wp-login.php":
		if r.Method == http.MethodGet {
			writeHTML(w, http.StatusOK, fmt.Sprintf(`<!DOCTYPE html>
<html lang="en-US">
<head><title>Log In &lsaquo; %s &#8212; WordPress</title></head>
<body class="login">
<form name="loginform" id="loginform" action="/wp-login.php" method="post">
  <p><label for="user_login">Username or Email Address</label><input type="text" name="log" id="user_login" /></p>
  <p><label for="user_pass">Password</label><input type="password" name="pwd" id="user_pass" /></p>
  <p><input type="submit" name="wp-submit" value="Log In" /></p>
</form>
</body>
</html>
`, html.EscapeString(st.Hostname)))
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			writeText(w, http.StatusMethodNotAllowed, "Method Not Allowed\n")
			return
		}
		username, password := extractLoginCredentials(r)
		u, valid := verifyPassword(st.Users, username, password)
		if !valid {
			t.emitEvent("security", "warn", proto,
				"wordpress login failed",
				map[string]any{
					"path":        p,
					"username":    username,
					"remote_addr": r.RemoteAddr,
					"profile":     st.Profile,
				})
			writeHTML(w, http.StatusUnauthorized,
				`<div id="login_error"><strong>Error:</strong> The username or password you entered is incorrect.</div>`+"\n")
			return
		}
		token, err := t.createSession(r, u)
		if err != nil {
			writeText(w, http.StatusInternalServerError, "Internal Server Error\n")
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     wpCookieName,
			Value:    token,
			Path:     "/",
			HttpOnly: true,
		})
		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookieName,
			Value:    token,
			Path:     "/",
			HttpOnly: true,
		})
		t.emitEvent("audit", "info", proto,
			"wordpress login succeeded",
			map[string]any{
				"path":        p,
				"username":    u.Username,
				"role":        u.Role,
				"remote_addr": r.RemoteAddr,
				"profile":     st.Profile,
			})
		w.Header().Set("Location", "/wp-admin/")
		writeJSON(w, http.StatusOK, map[string]any{
			"status":     "authenticated",
			"username":   u.Username,
			"role":       u.Role,
			"redirect":   "/wp-admin/",
			"session_id": token,
		})

	case p == "/wp-admin" || strings.HasPrefix(p, "/wp-admin/"):
		u, ok := t.requireAuth(port, &st, w, r, false, "WordPress Admin")
		if !ok {
			return
		}
		t.emitEvent("audit", "info", proto,
			"wordpress admin panel accessed",
			map[string]any{
				"path":        p,
				"username":    u.Username,
				"role":        u.Role,
				"remote_addr": r.RemoteAddr,
				"profile":     st.Profile,
			})
		writeHTML(w, http.StatusOK, fmt.Sprintf(
			"<!DOCTYPE html><html><head><title>Dashboard &lsaquo; %s &#8212; WordPress</title></head>"+
				"<body><h1>WordPress Dashboard</h1><p>Logged in as %s (%s). Posts: %d</p></body></html>\n",
			html.EscapeString(st.Hostname), html.EscapeString(u.Username), html.EscapeString(u.Role), len(st.WPPosts),
		))

	case p == "/wp-json" || p == "/wp-json/":
		writeJSON(w, http.StatusOK, map[string]any{
			"name":        st.Hostname,
			"description": "Corporate Intranet Portal",
			"url":         "http://" + t.hostname,
			"namespaces":  []string{"oembed/1.0", "wp/v2"},
			"routes": map[string]any{
				"/wp/v2/users": map[string]any{"methods": []string{"GET"}},
				"/wp/v2/posts": map[string]any{"methods": []string{"GET", "POST"}},
			},
		})

	case p == "/wp-json/wp/v2/users":
		users := make([]map[string]any, 0, len(st.Users))
		for i, u := range st.Users {
			display := u.DisplayName
			if display == "" {
				display = u.Username
			}
			users = append(users, map[string]any{
				"id":          i + 1,
				"name":        display,
				"slug":        strings.ToLower(u.Username),
				"description": u.Role,
				"url":         "",
				"link":        fmt.Sprintf("http://%s/author/%s/", t.hostname, strings.ToLower(u.Username)),
			})
		}
		writeJSON(w, http.StatusOK, users)

	case p == "/wp-json/wp/v2/posts":
		if r.Method == http.MethodGet {
			out := make([]map[string]any, 0, len(st.WPPosts))
			for _, post := range st.WPPosts {
				out = append(out, map[string]any{
					"id":      post.ID,
					"date":    post.Date,
					"slug":    post.Slug,
					"status":  post.Status,
					"author":  post.Author,
					"title":   map[string]string{"rendered": post.Title},
					"content": map[string]string{"rendered": post.Content},
				})
			}
			writeJSON(w, http.StatusOK, out)
			return
		}
		if r.Method == http.MethodPost {
			u, ok := t.requireAuth(port, &st, w, r, false, "WordPress REST API")
			if !ok {
				return
			}
			var body struct {
				Title   string `json:"title"`
				Content string `json:"content"`
				Status  string `json:"status"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"code": "rest_invalid_json", "message": "Invalid JSON body"})
				return
			}
			if strings.TrimSpace(body.Title) == "" {
				body.Title = "Untitled Post"
			}
			if body.Status == "" {
				body.Status = "publish"
			}
			t.mu.Lock()
			cur := t.loadStateLocked(r.Context())
			nextID := 1
			for _, existing := range cur.WPPosts {
				if existing.ID >= nextID {
					nextID = existing.ID + 1
				}
			}
			post := WPPost{
				ID:      nextID,
				Title:   body.Title,
				Content: body.Content,
				Status:  body.Status,
				Author:  1,
				Slug:    strings.ToLower(strings.ReplaceAll(strings.TrimSpace(body.Title), " ", "-")),
				Date:    time.Now().UTC().Format(time.RFC3339),
			}
			cur.WPPosts = append(cur.WPPosts, post)
			err := t.saveStateLocked(r.Context(), cur)
			t.mu.Unlock()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to save post"})
				return
			}
			t.emitEvent("audit", "info", proto,
				"wordpress post created",
				map[string]any{
					"post_id":  post.ID,
					"title":    post.Title,
					"username": u.Username,
					"profile":  st.Profile,
				})
			writeJSON(w, http.StatusCreated, map[string]any{
				"id":      post.ID,
				"date":    post.Date,
				"slug":    post.Slug,
				"status":  post.Status,
				"title":   map[string]string{"rendered": post.Title},
				"content": map[string]string{"rendered": post.Content},
			})
			return
		}
		w.Header().Set("Allow", "GET, POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"code": "rest_no_route"})

	case p == "/xmlrpc.php":
		t.handleWordPressXMLRPC(port, &st, w, r)

	case p == "/robots.txt":
		writeText(w, http.StatusOK, "User-agent: *\nDisallow: /wp-admin/\nAllow: /wp-admin/admin-ajax.php\nSitemap: http://"+t.hostname+"/wp-sitemap.xml\n")

	case p == "/server-status":
		writeText(w, http.StatusOK, fmt.Sprintf(
			"Apache Server Status for %s\nServer Version: %s\nTotal Accesses: %d\nUptime: %d\n",
			st.Hostname, st.effectiveServerHeader(), t.reqCount.Load(), int64(time.Since(t.startedAt).Seconds()),
		))

	case p == "/health" || p == "/api/health" || p == "/api/v1/health":
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"profile": st.Profile,
			"server":  st.effectiveServerHeader(),
			"php":     st.effectivePoweredBy(),
		})

	default:
		writeHTML(w, http.StatusNotFound, fmt.Sprintf(
			"<!DOCTYPE HTML><html><head><title>404 Not Found</title></head><body><h1>Not Found</h1><p>The requested URL %s was not found on this server.</p><hr><address>%s Server at %s</address></body></html>\n",
			html.EscapeString(p), html.EscapeString(st.effectiveServerHeader()), html.EscapeString(t.hostname),
		))
	}
}

func (t *Twin) handleWordPressXMLRPC(port uint16, st *DeviceState, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeText(w, http.StatusMethodNotAllowed, "XML-RPC server accepts POST requests only.")
		return
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var call struct {
		MethodName string `xml:"methodName"`
		Params     []struct {
			Value struct {
				Str string `xml:"string"`
				Raw string `xml:",chardata"`
			} `xml:"value"`
		} `xml:"params>param"`
	}
	_ = xml.Unmarshal(raw, &call)
	methodName := strings.TrimSpace(call.MethodName)

	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	switch methodName {
	case "system.listMethods":
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<methodResponse><params><param><value><array><data>
  <value><string>system.listMethods</string></value>
  <value><string>system.multicall</string></value>
  <value><string>wp.getUsersBlogs</string></value>
  <value><string>pingback.ping</string></value>
</data></array></value></param></params></methodResponse>
`)
	case "wp.getUsersBlogs":
		var user, pass string
		if len(call.Params) >= 1 {
			user = strings.TrimSpace(call.Params[0].Value.Str)
			if user == "" {
				user = strings.TrimSpace(call.Params[0].Value.Raw)
			}
		}
		if len(call.Params) >= 2 {
			pass = strings.TrimSpace(call.Params[1].Value.Str)
			if pass == "" {
				pass = strings.TrimSpace(call.Params[1].Value.Raw)
			}
		}
		proto := requestProtocol(port, r, st.effectiveHTTPSPort())
		u, valid := verifyPassword(st.Users, user, pass)
		if !valid {
			t.emitEvent("security", "warn", proto,
				"xmlrpc authentication failed",
				map[string]any{
					"path":        r.URL.Path,
					"xmlrpc_call": methodName,
					"username":    user,
					"remote_addr": r.RemoteAddr,
					"profile":     st.Profile,
				})
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<methodResponse><fault><value><struct>
  <member><name>faultCode</name><value><int>403</int></value></member>
  <member><name>faultString</name><value><string>Incorrect username or password.</string></value></member>
</struct></value></fault></methodResponse>
`)
			return
		}
		t.emitEvent("audit", "info", proto,
			"xmlrpc wp.getUsersBlogs authenticated",
			map[string]any{
				"path":        r.URL.Path,
				"username":    u.Username,
				"remote_addr": r.RemoteAddr,
				"profile":     st.Profile,
			})
		isAdmin := "0"
		if isAdminRole(u.Role) {
			isAdmin = "1"
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<methodResponse><params><param><value><array><data><value><struct>
  <member><name>isAdmin</name><value><boolean>%s</boolean></value></member>
  <member><name>url</name><value><string>http://%s/</string></value></member>
  <member><name>blogid</name><value><string>1</string></value></member>
  <member><name>blogName</name><value><string>%s</string></value></member>
  <member><name>xmlrpc</name><value><string>http://%s/xmlrpc.php</string></value></member>
</struct></value></data></array></value></param></params></methodResponse>
`, isAdmin, html.EscapeString(t.hostname), html.EscapeString(st.Hostname), html.EscapeString(t.hostname)))

	default:
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<methodResponse><fault><value><struct>
  <member><name>faultCode</name><value><int>-32601</int></value></member>
  <member><name>faultString</name><value><string>server error. requested method %s does not exist.</string></value></member>
</struct></value></fault></methodResponse>
`, html.EscapeString(methodName)))
	}
}

// ---------------------------------------------------------------------------
// 3. iis_aspnet
// ---------------------------------------------------------------------------

func (t *Twin) serveIISAspNet(port uint16, st DeviceState, w http.ResponseWriter, r *http.Request) {
	proto := requestProtocol(port, r, st.effectiveHTTPSPort())
	lowerPath := strings.ToLower(r.URL.Path)

	switch lowerPath {
	case "/", "/default.aspx", "/index.html":
		writeHTML(w, http.StatusOK, fmt.Sprintf(`<!DOCTYPE html>
<html>
<head><title>IIS Windows Server - %s</title></head>
<body>
<h1>Internet Information Services (IIS 10.0)</h1>
<form method="post" action="/Default.aspx" id="form1">
  <input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="dDwtMTI3OTMzNDM4NDs7Pg==" />
  <p>Application Host: %s | Runtime: ASP.NET 4.0.30319</p>
</form>
</body>
</html>
`, html.EscapeString(st.Hostname), html.EscapeString(st.Hostname)))

	case "/health", "/healthz", "/api/health", "/api/v1/health":
		writeJSON(w, http.StatusOK, map[string]any{
			"status":     "Healthy",
			"server":     st.effectiveServerHeader(),
			"powered_by": st.effectivePoweredBy(),
			"hostname":   st.Hostname,
			"app_pool":   "DefaultAppPool",
		})

	case "/api/v1/status":
		writeJSON(w, http.StatusOK, map[string]any{
			"site":           "Default Web Site",
			"app_pool":       "DefaultAppPool",
			"clr_version":    "v4.0.30319",
			"server":         st.effectiveServerHeader(),
			"hostname":       st.Hostname,
			"requests_total": t.reqCount.Load(),
		})

	case "/admin", "/admin/":
		u, ok := t.requireAuth(port, &st, w, r, true, "IIS Management")
		if !ok {
			return
		}
		t.emitEvent("audit", "info", proto,
			"IIS admin endpoint accessed",
			map[string]any{
				"path":        r.URL.Path,
				"username":    u.Username,
				"remote_addr": r.RemoteAddr,
				"profile":     st.Profile,
			})
		writeJSON(w, http.StatusOK, map[string]any{
			"status":   "ok",
			"site":     "Default Web Site",
			"operator": u.Username,
		})

	case "/robots.txt":
		writeText(w, http.StatusOK, "User-agent: *\nDisallow: /Admin/\nDisallow: /App_Data/\n")

	default:
		writeHTML(w, http.StatusNotFound, fmt.Sprintf(
			"<!DOCTYPE html><html><head><title>404 - File or directory not found.</title></head><body><h1>Server Error in '/' Application.</h1><h2>404 - File or directory not found: %s</h2></body></html>\n",
			html.EscapeString(r.URL.Path),
		))
	}
}

// ---------------------------------------------------------------------------
// 4. tomcat_java
// ---------------------------------------------------------------------------

func (t *Twin) serveTomcatJava(port uint16, st DeviceState, w http.ResponseWriter, r *http.Request) {
	proto := requestProtocol(port, r, st.effectiveHTTPSPort())
	p := r.URL.Path

	switch {
	case p == "/" || p == "/index.jsp":
		writeHTML(w, http.StatusOK, fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head><title>Apache Tomcat/%s</title></head>
<body>
<h1>Apache Tomcat/%s</h1>
<p>If you're seeing this, you've successfully installed Tomcat on %s. Congratulations!</p>
<ul>
  <li><a href="/manager/html">Manager App</a></li>
  <li><a href="/manager/status">Server Status</a></li>
  <li><a href="/host-manager/html">Host Manager</a></li>
  <li><a href="/api/v1/health">Health API</a></li>
</ul>
</body>
</html>
`, html.EscapeString(st.effectiveProfile().Version), html.EscapeString(st.effectiveProfile().Version), html.EscapeString(st.Hostname)))

	case p == "/api/v1/health" || p == "/health" || p == "/api/health":
		writeJSON(w, http.StatusOK, map[string]any{
			"status":          "UP",
			"server":          st.effectiveServerHeader(),
			"tomcat_version":  st.effectiveProfile().Version,
			"jvm_version":     "21.0.5+11-LTS",
			"hostname":        st.Hostname,
			"deployed_apps":   len(st.TomcatApps),
			"uptime_seconds":  int64(time.Since(t.startedAt).Seconds()),
		})

	case p == "/manager/html" || strings.HasPrefix(p, "/manager/html/"):
		t.handleTomcatManagerHTML(port, &st, w, r)

	case p == "/manager/text/list":
		u, ok := t.requireAuth(port, &st, w, r, true, "Tomcat Manager Application")
		if !ok {
			return
		}
		t.emitEvent("audit", "info", proto,
			"tomcat manager text list accessed",
			map[string]any{
				"path":        p,
				"username":    u.Username,
				"remote_addr": r.RemoteAddr,
				"profile":     st.Profile,
			})
		var b strings.Builder
		b.WriteString("OK - Listed applications for virtual host [localhost]\n")
		for _, app := range st.TomcatApps {
			b.WriteString(fmt.Sprintf("%s:%s:%d:%s\n", app.Path, app.Status, app.Sessions, app.DisplayName))
		}
		writeText(w, http.StatusOK, b.String())

	case p == "/manager/status" || p == "/host-manager/html":
		u, ok := t.requireAuth(port, &st, w, r, true, "Tomcat Manager Application")
		if !ok {
			return
		}
		t.emitEvent("audit", "info", proto,
			"tomcat admin console accessed",
			map[string]any{
				"path":        p,
				"username":    u.Username,
				"remote_addr": r.RemoteAddr,
				"profile":     st.Profile,
			})
		writeHTML(w, http.StatusOK, fmt.Sprintf(
			"<!DOCTYPE html><html><head><title>Tomcat %s</title></head><body><h1>Apache Tomcat/%s</h1><p>Operator: %s | Host: %s | Deployed Applications: %d</p></body></html>\n",
			html.EscapeString(p), html.EscapeString(st.effectiveProfile().Version), html.EscapeString(u.Username), html.EscapeString(st.Hostname), len(st.TomcatApps),
		))

	case p == "/docs" || p == "/docs/":
		writeHTML(w, http.StatusOK, "<!DOCTYPE html><html><head><title>Apache Tomcat 10.1 Documentation</title></head><body><h1>Apache Tomcat 10.1 Documentation Index</h1></body></html>\n")

	case p == "/robots.txt":
		writeText(w, http.StatusOK, "User-agent: *\nDisallow: /manager/\nDisallow: /host-manager/\n")

	default:
		writeHTML(w, http.StatusNotFound, fmt.Sprintf(
			"<!doctype html><html><head><title>HTTP Status 404 – Not Found</title></head><body><h1>HTTP Status 404 – Not Found</h1><p><b>Type</b> Status Report</p><p><b>Message</b> The requested resource [%s] is not available</p><hr/><h3>Apache Tomcat/%s</h3></body></html>\n",
			html.EscapeString(p), html.EscapeString(st.effectiveProfile().Version),
		))
	}
}

func (t *Twin) handleTomcatManagerHTML(port uint16, st *DeviceState, w http.ResponseWriter, r *http.Request) {
	u, ok := t.requireAuth(port, st, w, r, true, "Tomcat Manager Application")
	if !ok {
		return
	}
	proto := requestProtocol(port, r, st.effectiveHTTPSPort())
	p := r.URL.Path

	if p == "/manager/html" && r.Method == http.MethodGet {
		t.emitEvent("audit", "info", proto,
			"tomcat manager accessed",
			map[string]any{
				"path":        p,
				"username":    u.Username,
				"remote_addr": r.RemoteAddr,
				"profile":     st.Profile,
			})
		var rows strings.Builder
		for _, app := range st.TomcatApps {
			rows.WriteString(fmt.Sprintf("<tr><td>%s</td><td>%s</td><td>%s</td><td>%d</td></tr>\n",
				html.EscapeString(app.Path), html.EscapeString(app.DisplayName), html.EscapeString(app.Status), app.Sessions))
		}
		writeHTML(w, http.StatusOK, fmt.Sprintf(`<!DOCTYPE html>
<html>
<head><title>/manager</title></head>
<body>
<h1>Tomcat Web Application Manager</h1>
<p>Message: OK</p>
<table><tr><th>Path</th><th>Display Name</th><th>Running</th><th>Sessions</th></tr>
%s</table>
</body>
</html>
`, rows.String()))
		return
	}

	action := strings.TrimPrefix(p, "/manager/html/")
	_ = r.ParseForm()
	appPath := strings.TrimSpace(r.FormValue("path"))
	if appPath == "" {
		appPath = strings.TrimSpace(r.FormValue("deployPath"))
	}
	if appPath != "" && !strings.HasPrefix(appPath, "/") {
		appPath = "/" + appPath
	}
	displayName := strings.TrimSpace(r.FormValue("displayName"))

	t.mu.Lock()
	cur := t.loadStateLocked(r.Context())
	msg := ""
	statusCode := http.StatusOK
	switch action {
	case "deploy":
		if appPath == "" {
			t.mu.Unlock()
			writeText(w, http.StatusBadRequest, "FAIL - Missing deploy path\n")
			return
		}
		if displayName == "" {
			displayName = strings.TrimPrefix(appPath, "/")
		}
		found := false
		for i := range cur.TomcatApps {
			if cur.TomcatApps[i].Path == appPath {
				cur.TomcatApps[i].DisplayName = displayName
				cur.TomcatApps[i].Status = "running"
				found = true
				break
			}
		}
		if !found {
			cur.TomcatApps = append(cur.TomcatApps, TomcatApp{
				Path:        appPath,
				DisplayName: displayName,
				Status:      "running",
				Version:     "1.0.0",
			})
		}
		msg = fmt.Sprintf("OK - Deployed application at context path [%s]", appPath)
	case "start", "stop", "reload":
		updated := false
		for i := range cur.TomcatApps {
			if cur.TomcatApps[i].Path == appPath {
				if action == "stop" {
					cur.TomcatApps[i].Status = "stopped"
				} else {
					cur.TomcatApps[i].Status = "running"
				}
				updated = true
				break
			}
		}
		if !updated {
			statusCode = http.StatusNotFound
			msg = fmt.Sprintf("FAIL - No context exists named [%s]", appPath)
		} else {
			msg = fmt.Sprintf("OK - %s application at context path [%s]", strings.ToUpper(action[:1])+action[1:], appPath)
		}
	case "undeploy":
		filtered := make([]TomcatApp, 0, len(cur.TomcatApps))
		removed := false
		for _, app := range cur.TomcatApps {
			if app.Path == appPath {
				removed = true
				continue
			}
			filtered = append(filtered, app)
		}
		if !removed {
			statusCode = http.StatusNotFound
			msg = fmt.Sprintf("FAIL - No context exists named [%s]", appPath)
		} else {
			cur.TomcatApps = filtered
			msg = fmt.Sprintf("OK - Undeployed application at context path [%s]", appPath)
		}
	default:
		t.mu.Unlock()
		writeText(w, http.StatusNotFound, "FAIL - Unknown manager action\n")
		return
	}
	if statusCode == http.StatusOK {
		_ = t.saveStateLocked(r.Context(), cur)
	}
	t.mu.Unlock()

	if statusCode == http.StatusOK {
		t.emitEvent("audit", "info", proto,
			fmt.Sprintf("tomcat manager %s: %s", action, appPath),
			map[string]any{
				"action":   action,
				"app_path": appPath,
				"username": u.Username,
				"profile":  st.Profile,
			})
	}
	writeHTML(w, statusCode, fmt.Sprintf("<!DOCTYPE html><html><body><h1>Tomcat Web Application Manager</h1><p>%s</p></body></html>\n", html.EscapeString(msg)))
}

// ---------------------------------------------------------------------------
// 5. grafana_dash
// ---------------------------------------------------------------------------

func (t *Twin) serveGrafana(port uint16, st DeviceState, w http.ResponseWriter, r *http.Request) {
	proto := requestProtocol(port, r, st.effectiveHTTPSPort())
	p := r.URL.Path

	switch {
	case p == "/":
		writeHTML(w, http.StatusOK, fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head><title>Grafana</title></head>
<body>
<div id="reactRoot"><h1>Grafana %s</h1><p>Instance: %s</p></div>
<script>window.grafanaBootData = {"settings":{"buildInfo":{"version":"%s"}}};</script>
</body>
</html>
`, html.EscapeString(st.effectiveProfile().Version), html.EscapeString(st.Hostname), html.EscapeString(st.effectiveProfile().Version)))

	case p == "/api/health":
		writeJSON(w, http.StatusOK, map[string]any{
			"commit":   "a1b2c3d4e5",
			"database": "ok",
			"version":  st.effectiveProfile().Version,
		})

	case p == "/api/login/ping":
		if _, ok := t.requireAuth(port, &st, w, r, false, "Grafana"); !ok {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"message": "Logged in"})

	case p == "/api/user":
		u, ok := t.requireAuth(port, &st, w, r, false, "Grafana")
		if !ok {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id":            1,
			"login":         u.Username,
			"email":         u.Email,
			"name":          u.DisplayName,
			"isGrafanaAdmin": isAdminRole(u.Role),
			"orgId":         1,
		})

	case p == "/api/search":
		if _, ok := t.requireAuth(port, &st, w, r, false, "Grafana"); !ok {
			return
		}
		query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("query")))
		tag := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("tag")))
		results := make([]map[string]any, 0, len(st.Dashboards))
		for _, d := range st.Dashboards {
			if query != "" && !strings.Contains(strings.ToLower(d.Title), query) && !strings.Contains(strings.ToLower(d.UID), query) {
				continue
			}
			if tag != "" {
				matchedTag := false
				for _, dt := range d.Tags {
					if strings.EqualFold(dt, tag) {
						matchedTag = true
						break
					}
				}
				if !matchedTag {
					continue
				}
			}
			results = append(results, map[string]any{
				"id":          d.ID,
				"uid":         d.UID,
				"title":       d.Title,
				"uri":         "db/" + d.UID,
				"url":         "/d/" + d.UID + "/" + d.UID,
				"type":        "dash-db",
				"tags":        d.Tags,
				"folderTitle": d.FolderTitle,
				"isStarred":   false,
			})
		}
		writeJSON(w, http.StatusOK, results)

	case strings.HasPrefix(p, "/api/dashboards/uid/"):
		uid := strings.TrimPrefix(p, "/api/dashboards/uid/")
		uid = strings.Trim(uid, "/")
		if r.Method == http.MethodGet {
			if _, ok := t.requireAuth(port, &st, w, r, false, "Grafana"); !ok {
				return
			}
			for _, d := range st.Dashboards {
				if d.UID == uid {
					writeJSON(w, http.StatusOK, map[string]any{
						"meta": map[string]any{
							"type":        "db",
							"canSave":     true,
							"canEdit":     true,
							"canAdmin":    true,
							"slug":        d.UID,
							"url":         "/d/" + d.UID + "/" + d.UID,
							"version":     d.Version,
							"updated":     d.UpdatedAt,
							"folderTitle": d.FolderTitle,
						},
						"dashboard": map[string]any{
							"id":            d.ID,
							"uid":           d.UID,
							"title":         d.Title,
							"tags":          d.Tags,
							"panels":        d.Panels,
							"version":       d.Version,
							"schemaVersion": 39,
						},
					})
					return
				}
			}
			writeJSON(w, http.StatusNotFound, map[string]any{"message": "Dashboard not found"})
			return
		}
		if r.Method == http.MethodDelete {
			u, ok := t.requireAuth(port, &st, w, r, true, "Grafana")
			if !ok {
				return
			}
			t.mu.Lock()
			cur := t.loadStateLocked(r.Context())
			filtered := make([]GrafanaDashboard, 0, len(cur.Dashboards))
			var deletedTitle string
			for _, d := range cur.Dashboards {
				if d.UID == uid {
					deletedTitle = d.Title
					continue
				}
				filtered = append(filtered, d)
			}
			if deletedTitle == "" {
				t.mu.Unlock()
				writeJSON(w, http.StatusNotFound, map[string]any{"message": "Dashboard not found"})
				return
			}
			cur.Dashboards = filtered
			_ = t.saveStateLocked(r.Context(), cur)
			t.mu.Unlock()

			t.emitEvent("audit", "info", proto,
				fmt.Sprintf("grafana dashboard deleted: %s", uid),
				map[string]any{
					"uid":      uid,
					"title":    deletedTitle,
					"username": u.Username,
					"profile":  st.Profile,
				})
			writeJSON(w, http.StatusOK, map[string]any{
				"title":   deletedTitle,
				"message": fmt.Sprintf("Dashboard %s deleted", deletedTitle),
			})
			return
		}
		w.Header().Set("Allow", "GET, DELETE")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"message": "Method not allowed"})

	case p == "/api/dashboards/db":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"message": "Method not allowed"})
			return
		}
		u, ok := t.requireAuth(port, &st, w, r, false, "Grafana")
		if !ok {
			return
		}
		var req struct {
			Dashboard struct {
				UID    string           `json:"uid"`
				Title  string           `json:"title"`
				Tags   []string         `json:"tags"`
				Panels []map[string]any `json:"panels"`
			} `json:"dashboard"`
			FolderTitle string `json:"folderTitle"`
			Overwrite   bool   `json:"overwrite"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"message": "Invalid JSON body"})
			return
		}
		if strings.TrimSpace(req.Dashboard.Title) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"message": "Dashboard title cannot be empty"})
			return
		}
		uid := strings.TrimSpace(req.Dashboard.UID)
		if uid == "" {
			uid = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(req.Dashboard.Title), " ", "-"))
		}
		nowStr := time.Now().UTC().Format(time.RFC3339)

		t.mu.Lock()
		cur := t.loadStateLocked(r.Context())
		var saved GrafanaDashboard
		updated := false
		maxID := 0
		for i := range cur.Dashboards {
			if cur.Dashboards[i].ID > maxID {
				maxID = cur.Dashboards[i].ID
			}
			if cur.Dashboards[i].UID == uid {
				cur.Dashboards[i].Title = req.Dashboard.Title
				cur.Dashboards[i].Tags = req.Dashboard.Tags
				if req.Dashboard.Panels != nil {
					cur.Dashboards[i].Panels = req.Dashboard.Panels
				}
				if req.FolderTitle != "" {
					cur.Dashboards[i].FolderTitle = req.FolderTitle
				}
				cur.Dashboards[i].Version++
				cur.Dashboards[i].UpdatedAt = nowStr
				saved = cur.Dashboards[i]
				updated = true
				break
			}
		}
		if !updated {
			folder := req.FolderTitle
			if folder == "" {
				folder = "General"
			}
			saved = GrafanaDashboard{
				ID:          maxID + 1,
				UID:         uid,
				Title:       req.Dashboard.Title,
				FolderTitle: folder,
				Tags:        req.Dashboard.Tags,
				Panels:      req.Dashboard.Panels,
				Version:     1,
				UpdatedAt:   nowStr,
			}
			cur.Dashboards = append(cur.Dashboards, saved)
		}
		err := t.saveStateLocked(r.Context(), cur)
		t.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"message": "Failed to persist dashboard"})
			return
		}

		t.emitEvent("audit", "info", proto,
			fmt.Sprintf("grafana dashboard saved: %s", saved.UID),
			map[string]any{
				"uid":      saved.UID,
				"title":    saved.Title,
				"version":  saved.Version,
				"username": u.Username,
				"profile":  st.Profile,
			})
		writeJSON(w, http.StatusOK, map[string]any{
			"id":      saved.ID,
			"uid":     saved.UID,
			"slug":    saved.UID,
			"status":  "success",
			"url":     "/d/" + saved.UID + "/" + saved.UID,
			"version": saved.Version,
		})

	case p == "/api/datasources":
		if r.Method == http.MethodGet {
			u, ok := t.requireAuth(port, &st, w, r, false, "Grafana")
			if !ok {
				return
			}
			t.emitEvent("audit", "info", proto,
				"grafana datasources queried",
				map[string]any{
					"path":     p,
					"username": u.Username,
					"count":    len(st.Datasources),
					"profile":  st.Profile,
				})
			writeJSON(w, http.StatusOK, st.Datasources)
			return
		}
		if r.Method == http.MethodPost {
			u, ok := t.requireAuth(port, &st, w, r, true, "Grafana")
			if !ok {
				return
			}
			var ds GrafanaDatasource
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&ds); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"message": "Invalid datasource JSON"})
				return
			}
			if strings.TrimSpace(ds.Name) == "" || strings.TrimSpace(ds.Type) == "" {
				writeJSON(w, http.StatusBadRequest, map[string]any{"message": "Datasource name and type are required"})
				return
			}
			t.mu.Lock()
			cur := t.loadStateLocked(r.Context())
			maxID := 0
			for _, existing := range cur.Datasources {
				if existing.ID > maxID {
					maxID = existing.ID
				}
			}
			ds.ID = maxID + 1
			if ds.UID == "" {
				ds.UID = fmt.Sprintf("ds-%d", ds.ID)
			}
			if ds.Access == "" {
				ds.Access = "proxy"
			}
			cur.Datasources = append(cur.Datasources, ds)
			err := t.saveStateLocked(r.Context(), cur)
			t.mu.Unlock()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"message": "Failed to persist datasource"})
				return
			}
			t.emitEvent("audit", "info", proto,
				fmt.Sprintf("grafana datasource created: %s", ds.Name),
				map[string]any{
					"datasource_id":   ds.ID,
					"datasource_name": ds.Name,
					"datasource_type": ds.Type,
					"username":        u.Username,
					"profile":         st.Profile,
				})
			writeJSON(w, http.StatusOK, map[string]any{
				"id":         ds.ID,
				"name":       ds.Name,
				"message":    "Datasource added",
				"datasource": ds,
			})
			return
		}
		w.Header().Set("Allow", "GET, POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"message": "Method not allowed"})

	case strings.HasPrefix(p, "/api/datasources/"):
		idStr := strings.Trim(strings.TrimPrefix(p, "/api/datasources/"), "/")
		dsID, err := strconv.Atoi(idStr)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"message": "Invalid datasource ID"})
			return
		}
		if r.Method == http.MethodGet {
			if _, ok := t.requireAuth(port, &st, w, r, false, "Grafana"); !ok {
				return
			}
			for _, ds := range st.Datasources {
				if ds.ID == dsID {
					writeJSON(w, http.StatusOK, ds)
					return
				}
			}
			writeJSON(w, http.StatusNotFound, map[string]any{"message": "Data source not found"})
			return
		}
		if r.Method == http.MethodDelete {
			u, ok := t.requireAuth(port, &st, w, r, true, "Grafana")
			if !ok {
				return
			}
			t.mu.Lock()
			cur := t.loadStateLocked(r.Context())
			filtered := make([]GrafanaDatasource, 0, len(cur.Datasources))
			var removedName string
			for _, ds := range cur.Datasources {
				if ds.ID == dsID {
					removedName = ds.Name
					continue
				}
				filtered = append(filtered, ds)
			}
			if removedName == "" {
				t.mu.Unlock()
				writeJSON(w, http.StatusNotFound, map[string]any{"message": "Data source not found"})
				return
			}
			cur.Datasources = filtered
			_ = t.saveStateLocked(r.Context(), cur)
			t.mu.Unlock()
			t.emitEvent("audit", "info", proto,
				fmt.Sprintf("grafana datasource deleted: %s", removedName),
				map[string]any{
					"datasource_id":   dsID,
					"datasource_name": removedName,
					"username":        u.Username,
					"profile":         st.Profile,
				})
			writeJSON(w, http.StatusOK, map[string]any{"message": "Data source deleted", "id": dsID})
			return
		}
		w.Header().Set("Allow", "GET, DELETE")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"message": "Method not allowed"})

	case p == "/api/org/users":
		u, ok := t.requireAuth(port, &st, w, r, true, "Grafana")
		if !ok {
			return
		}
		t.emitEvent("audit", "info", proto,
			"grafana org users admin endpoint accessed",
			map[string]any{
				"path":        p,
				"username":    u.Username,
				"remote_addr": r.RemoteAddr,
				"profile":     st.Profile,
			})
		orgUsers := make([]map[string]any, 0, len(st.Users))
		for i, usr := range st.Users {
			gRole := "Viewer"
			if isAdminRole(usr.Role) {
				gRole = "Admin"
			} else if strings.EqualFold(usr.Role, "editor") {
				gRole = "Editor"
			}
			orgUsers = append(orgUsers, map[string]any{
				"orgId":  1,
				"userId": i + 1,
				"email":  usr.Email,
				"name":   usr.DisplayName,
				"login":  usr.Username,
				"role":   gRole,
			})
		}
		writeJSON(w, http.StatusOK, orgUsers)

	case p == "/robots.txt":
		writeText(w, http.StatusOK, "User-agent: *\nDisallow: /\n")

	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"message": "Not found"})
	}
}

// ---------------------------------------------------------------------------
// 6. jenkins_ci
// ---------------------------------------------------------------------------

func (t *Twin) serveJenkins(port uint16, st DeviceState, w http.ResponseWriter, r *http.Request) {
	proto := requestProtocol(port, r, st.effectiveHTTPSPort())
	p := r.URL.Path

	switch {
	case p == "/":
		var list strings.Builder
		for _, j := range st.Jobs {
			list.WriteString(fmt.Sprintf("<li><a href=\"/job/%s/\">%s</a> (%s)</li>\n",
				html.EscapeString(j.Name), html.EscapeString(j.Name), html.EscapeString(j.Color)))
		}
		writeHTML(w, http.StatusOK, fmt.Sprintf(`<!DOCTYPE html>
<html>
<head><title>Dashboard [Jenkins]</title></head>
<body>
<h1>Jenkins %s</h1>
<p>Node: %s</p>
<ul>%s</ul>
</body>
</html>
`, html.EscapeString(st.effectiveProfile().Version), html.EscapeString(st.Hostname), list.String()))

	case p == "/api/json":
		// Reject invalid explicit credentials if provided.
		if authRes := authenticateRequest(&st, r); authRes.Attempted && authRes.User == nil {
			t.requireAuth(port, &st, w, r, false, "Jenkins")
			return
		}
		jobs := make([]map[string]any, 0, len(st.Jobs))
		for _, j := range st.Jobs {
			jobs = append(jobs, map[string]any{
				"_class": "org.jenkinsci.plugins.workflow.job.WorkflowJob",
				"name":   j.Name,
				"url":    fmt.Sprintf("http://%s/job/%s/", t.hostname, j.Name),
				"color":  j.Color,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"_class":          "hudson.model.Hudson",
			"mode":            "NORMAL",
			"nodeDescription": "the Jenkins controller's built-in node",
			"nodeName":        st.Hostname,
			"numExecutors":    4,
			"useCrumbs":       true,
			"useSecurity":     st.isAuthRequired(),
			"jobs":            jobs,
		})

	case p == "/crumbIssuer/api/json":
		if authRes := authenticateRequest(&st, r); authRes.Attempted && authRes.User == nil {
			t.requireAuth(port, &st, w, r, false, "Jenkins")
			return
		}
		sum := sha256.Sum256([]byte(t.id + ":" + st.Hostname + ":jenkins-crumb"))
		writeJSON(w, http.StatusOK, map[string]any{
			"_class":            "hudson.security.csrf.DefaultCrumbIssuer",
			"crumb":             hex.EncodeToString(sum[:16]),
			"crumbRequestField": "Jenkins-Crumb",
		})

	case strings.HasPrefix(p, "/job/"):
		t.handleJenkinsJob(port, &st, w, r)

	case p == "/createItem":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		u, ok := t.requireAuth(port, &st, w, r, true, "Jenkins")
		if !ok {
			return
		}
		name := strings.TrimSpace(r.URL.Query().Get("name"))
		if name == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "query parameter 'name' is required"})
			return
		}
		t.mu.Lock()
		cur := t.loadStateLocked(r.Context())
		for _, j := range cur.Jobs {
			if j.Name == name {
				t.mu.Unlock()
				writeJSON(w, http.StatusConflict, map[string]any{"error": "job already exists"})
				return
			}
		}
		newJob := JenkinsJob{
			Name:            name,
			Description:     "Created via Jenkins API",
			Color:           "notbuilt",
			Buildable:       true,
			NextBuildNumber: 1,
			Builds:          make([]JenkinsBuild, 0),
		}
		cur.Jobs = append(cur.Jobs, newJob)
		err := t.saveStateLocked(r.Context(), cur)
		t.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to persist job"})
			return
		}
		t.emitEvent("audit", "info", proto,
			fmt.Sprintf("jenkins job created: %s", name),
			map[string]any{
				"job":      name,
				"username": u.Username,
				"profile":  st.Profile,
			})
		writeJSON(w, http.StatusCreated, map[string]any{
			"status": "created",
			"name":   name,
			"url":    fmt.Sprintf("/job/%s/", name),
		})

	case p == "/manage" || p == "/manage/" || p == "/script" || p == "/scriptText":
		u, ok := t.requireAuth(port, &st, w, r, true, "Jenkins")
		if !ok {
			return
		}
		t.emitEvent("audit", "info", proto,
			fmt.Sprintf("jenkins admin endpoint accessed: %s", p),
			map[string]any{
				"path":        p,
				"username":    u.Username,
				"remote_addr": r.RemoteAddr,
				"profile":     st.Profile,
			})
		if p == "/script" || p == "/scriptText" {
			writeText(w, http.StatusOK, fmt.Sprintf("Result: Groovy script console accessed by %s on %s\n", u.Username, st.Hostname))
			return
		}
		writeHTML(w, http.StatusOK, fmt.Sprintf("<!DOCTYPE html><html><head><title>Manage Jenkins</title></head><body><h1>Manage Jenkins</h1><p>Logged in as %s</p></body></html>\n", html.EscapeString(u.Username)))

	case p == "/health" || p == "/api/health" || p == "/api/v1/health":
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"version": st.effectiveProfile().Version,
			"jobs":    len(st.Jobs),
		})

	case p == "/robots.txt":
		writeText(w, http.StatusOK, "User-agent: *\nDisallow: /\n")

	default:
		writeHTML(w, http.StatusNotFound, "<!DOCTYPE html><html><head><title>Error 404 Not Found</title></head><body><h2>HTTP ERROR 404 Not Found</h2></body></html>\n")
	}
}

func (t *Twin) handleJenkinsJob(port uint16, st *DeviceState, w http.ResponseWriter, r *http.Request) {
	proto := requestProtocol(port, r, st.effectiveHTTPSPort())
	rest := strings.TrimPrefix(r.URL.Path, "/job/")
	rest = strings.TrimSuffix(rest, "/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || parts[0] == "" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "job not found"})
		return
	}
	jobName := parts[0]
	tail := ""
	if len(parts) > 1 {
		tail = strings.Join(parts[1:], "/")
	}

	// POST /job/{name}/build or /job/{name}/buildWithParameters
	if tail == "build" || tail == "buildWithParameters" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required to trigger build"})
			return
		}
		triggeredBy := "anonymous"
		if st.isAuthRequired() {
			u, ok := t.requireAuth(port, st, w, r, false, "Jenkins")
			if !ok {
				return
			}
			triggeredBy = u.Username
		} else if authRes := authenticateRequest(st, r); authRes.Attempted {
			if authRes.User == nil {
				t.requireAuth(port, st, w, r, false, "Jenkins")
				return
			}
			triggeredBy = authRes.User.Username
		}

		params := make(map[string]string)
		for k, vals := range r.URL.Query() {
			if len(vals) > 0 {
				params[k] = vals[0]
			}
		}
		ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
		if strings.Contains(ct, "application/json") {
			var bodyMap map[string]any
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&bodyMap); err == nil {
				for k, v := range bodyMap {
					params[k] = fmt.Sprint(v)
				}
			}
		} else {
			_ = r.ParseForm()
			for k, vals := range r.PostForm {
				if len(vals) > 0 {
					params[k] = vals[0]
				}
			}
		}

		t.mu.Lock()
		cur := t.loadStateLocked(r.Context())
		idx := -1
		for i := range cur.Jobs {
			if cur.Jobs[i].Name == jobName {
				idx = i
				break
			}
		}
		if idx < 0 {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "job not found", "job": jobName})
			return
		}
		job := &cur.Jobs[idx]
		if !job.Buildable {
			t.mu.Unlock()
			writeJSON(w, http.StatusConflict, map[string]any{"error": "job is disabled", "job": jobName})
			return
		}
		buildNum := job.NextBuildNumber
		if buildNum <= 0 {
			buildNum = len(job.Builds) + 1
		}
		job.NextBuildNumber = buildNum + 1
		job.Color = "blue"

		var console strings.Builder
		console.WriteString(fmt.Sprintf("Started by user %s\n", triggeredBy))
		console.WriteString(fmt.Sprintf("Running on %s in /var/jenkins_home/workspace/%s\n", cur.Hostname, job.Name))
		if len(params) > 0 {
			console.WriteString(fmt.Sprintf("Parameters: %v\n", params))
		}
		console.WriteString(fmt.Sprintf("[Pipeline] build #%d executing...\nFinished: SUCCESS\n", buildNum))

		rec := JenkinsBuild{
			Number:        buildNum,
			Result:        "SUCCESS",
			Building:      false,
			Timestamp:     time.Now().UTC().UnixMilli(),
			Duration:      1240,
			TriggeredBy:   triggeredBy,
			Parameters:    params,
			ConsoleOutput: console.String(),
		}
		job.Builds = append(job.Builds, rec)
		err := t.saveStateLocked(r.Context(), cur)
		t.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to persist build"})
			return
		}

		t.emitEvent("audit", "info", proto,
			fmt.Sprintf("jenkins build triggered: %s #%d", jobName, buildNum),
			map[string]any{
				"job":          jobName,
				"build_number": buildNum,
				"triggered_by": triggeredBy,
				"parameters":   params,
				"remote_addr":  r.RemoteAddr,
				"profile":      st.Profile,
			})

		buildURL := fmt.Sprintf("/job/%s/%d/", jobName, buildNum)
		w.Header().Set("Location", buildURL)
		writeJSON(w, http.StatusCreated, map[string]any{
			"status":       "queued",
			"job":          jobName,
			"build_number": buildNum,
			"triggered_by": triggeredBy,
			"result":       rec.Result,
			"url":          buildURL,
			"parameters":   params,
		})
		return
	}

	// Read endpoints for /job/{name}
	if authRes := authenticateRequest(st, r); authRes.Attempted && authRes.User == nil {
		t.requireAuth(port, st, w, r, false, "Jenkins")
		return
	}

	var job *JenkinsJob
	for i := range st.Jobs {
		if st.Jobs[i].Name == jobName {
			j := st.Jobs[i]
			job = &j
			break
		}
	}
	if job == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "job not found", "job": jobName})
		return
	}

	switch {
	case tail == "" || tail == "api/json":
		if tail == "" {
			writeHTML(w, http.StatusOK, fmt.Sprintf(
				"<!DOCTYPE html><html><head><title>%s [Jenkins]</title></head><body><h1>Project %s</h1><p>%s</p><p>Builds: %d</p></body></html>\n",
				html.EscapeString(job.Name), html.EscapeString(job.Name), html.EscapeString(job.Description), len(job.Builds),
			))
			return
		}
		buildRefs := make([]map[string]any, 0, len(job.Builds))
		var lastBuild, lastSuccess map[string]any
		// Jenkins lists newest builds first.
		for i := len(job.Builds) - 1; i >= 0; i-- {
			b := job.Builds[i]
			ref := map[string]any{
				"_class": "org.jenkinsci.plugins.workflow.job.WorkflowRun",
				"number": b.Number,
				"url":    fmt.Sprintf("http://%s/job/%s/%d/", t.hostname, job.Name, b.Number),
			}
			buildRefs = append(buildRefs, ref)
			if lastBuild == nil {
				lastBuild = ref
			}
			if lastSuccess == nil && b.Result == "SUCCESS" {
				lastSuccess = ref
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"_class":              "org.jenkinsci.plugins.workflow.job.WorkflowJob",
			"name":                job.Name,
			"fullName":            job.Name,
			"description":         job.Description,
			"url":                 fmt.Sprintf("http://%s/job/%s/", t.hostname, job.Name),
			"buildable":           job.Buildable,
			"color":               job.Color,
			"nextBuildNumber":     job.NextBuildNumber,
			"builds":              buildRefs,
			"lastBuild":           lastBuild,
			"lastSuccessfulBuild": lastSuccess,
		})

	case len(parts) >= 2:
		num, err := strconv.Atoi(parts[1])
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "build not found"})
			return
		}
		var found *JenkinsBuild
		for i := range job.Builds {
			if job.Builds[i].Number == num {
				b := job.Builds[i]
				found = &b
				break
			}
		}
		if found == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "build not found"})
			return
		}
		sub := ""
		if len(parts) > 2 {
			sub = strings.Join(parts[2:], "/")
		}
		if sub == "consoleText" {
			writeText(w, http.StatusOK, found.ConsoleOutput)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"_class":      "org.jenkinsci.plugins.workflow.job.WorkflowRun",
			"number":      found.Number,
			"id":          strconv.Itoa(found.Number),
			"result":      found.Result,
			"building":    found.Building,
			"timestamp":   found.Timestamp,
			"duration":    found.Duration,
			"triggeredBy": found.TriggeredBy,
			"parameters":  found.Parameters,
			"url":         fmt.Sprintf("http://%s/job/%s/%d/", t.hostname, job.Name, found.Number),
		})

	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
	}
}

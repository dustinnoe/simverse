package ad_dc

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// userAPIView strips plaintext passwords from JSON API responses.
type userAPIView struct {
	SAMAccountName     string   `json:"sam_account_name"`
	CN                 string   `json:"cn"`
	DN                 string   `json:"dn"`
	UID                string   `json:"uid,omitempty"`
	UserPrincipalName  string   `json:"user_principal_name,omitempty"`
	DisplayName        string   `json:"display_name,omitempty"`
	GivenName          string   `json:"given_name,omitempty"`
	SN                 string   `json:"sn,omitempty"`
	Mail               string   `json:"mail,omitempty"`
	Title              string   `json:"title,omitempty"`
	Department         string   `json:"department,omitempty"`
	Description        string   `json:"description,omitempty"`
	UserAccountControl int      `json:"user_account_control"`
	Enabled            bool     `json:"enabled"`
	Locked             bool     `json:"locked"`
	FailedLogins       int      `json:"failed_logins"`
	MemberOf           []string `json:"member_of,omitempty"`
	SPNs               []string `json:"spns,omitempty"`
	SID                string   `json:"sid,omitempty"`
	WhenCreated        string   `json:"when_created,omitempty"`
	WhenChanged        string   `json:"when_changed,omitempty"`
}

func toUserView(u DirectoryUser) userAPIView {
	return userAPIView{
		SAMAccountName:     u.SAMAccountName,
		CN:                 u.CN,
		DN:                 u.DN,
		UID:                u.UID,
		UserPrincipalName:  u.UserPrincipalName,
		DisplayName:        u.DisplayName,
		GivenName:          u.GivenName,
		SN:                 u.SN,
		Mail:               u.Mail,
		Title:              u.Title,
		Department:         u.Department,
		Description:        u.Description,
		UserAccountControl: u.UserAccountControl,
		Enabled:            u.Enabled,
		Locked:             u.Locked,
		FailedLogins:       u.FailedLogins,
		MemberOf:           slices.Clone(u.MemberOf),
		SPNs:               slices.Clone(u.SPNs),
		SID:                u.SID,
		WhenCreated:        u.WhenCreated,
		WhenChanged:        u.WhenChanged,
	}
}

// HandleHTTP serves ADCS web enrollment (/certsrv/) and the directory JSON REST API
// (/api/v1/*) on both HTTP (:80) and HTTPS (:443).
func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	switch path {
	case "/", "/index.html":
		t.handleLandingHTML(w, r)
		return
	case "/healthz", "/status":
		t.handleHealthJSON(w, r)
		return
	}

	if path == "/certsrv" || strings.HasPrefix(path, "/certsrv/") {
		if !t.checkHTTPAuth(w, r) {
			return
		}
		t.handleCertSrv(w, r)
		return
	}

	if strings.HasPrefix(path, "/api/v1/") {
		if !t.checkHTTPAuth(w, r) {
			return
		}
		t.handleAPI(w, r)
		return
	}

	writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
}

func (t *Twin) checkHTTPAuth(w http.ResponseWriter, r *http.Request) bool {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	authRequired := st.AuthRequired
	domainName := st.Domain.Name
	t.mu.Unlock()

	user, pass, hasBasic := r.BasicAuth()
	if !hasBasic {
		if !authRequired {
			return true
		}
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm=%q`, domainName))
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		t.emitEvent("auth", "warn", "http", "HTTP API access denied: missing credentials", map[string]any{
			"path":        r.URL.Path,
			"remote_addr": r.RemoteAddr,
		})
		return false
	}

	t.mu.Lock()
	st = t.loadStateLocked(r.Context())
	idx := st.findUserIndexByIdentifier(user)
	ok := idx >= 0 && st.Users[idx].Enabled && !st.Users[idx].Locked && st.Users[idx].Password == pass
	t.mu.Unlock()

	if !ok {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm=%q`, domainName))
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		t.emitEvent("auth", "warn", "http", fmt.Sprintf("HTTP Basic Auth failed for %q", user), map[string]any{
			"username":    user,
			"path":        r.URL.Path,
			"remote_addr": r.RemoteAddr,
		})
		return false
	}
	return true
}

func (t *Twin) handleLandingHTML(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	p := st.effectiveProfile()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8" /><title>%s - %s</title></head>
<body>
  <h1>%s (%s)</h1>
  <p><strong>Profile:</strong> %s | <strong>Domain:</strong> %s (%s) | <strong>Realm:</strong> %s</p>
  <p><strong>Base DN:</strong> <code>%s</code> | <strong>OS:</strong> %s %s</p>
  <p><strong>Directory Objects:</strong> %d users, %d groups, %d computers, %d OUs, %d GPOs</p>
  <ul>
    <li><a href="/certsrv/">/certsrv/</a> — ADCS Web Enrollment</li>
    <li><a href="/api/v1/domain">/api/v1/domain</a> — Domain Metadata</li>
    <li><a href="/api/v1/users">/api/v1/users</a> — Directory Users</li>
    <li><a href="/api/v1/groups">/api/v1/groups</a> — Directory Groups</li>
    <li><a href="/api/v1/computers">/api/v1/computers</a> — Domain Computers</li>
    <li><a href="/api/v1/gpos">/api/v1/gpos</a> — Group Policy Objects</li>
  </ul>
</body>
</html>`,
		html.EscapeString(st.Domain.DNSHostName),
		html.EscapeString(p.DisplayName),
		html.EscapeString(p.DisplayName),
		html.EscapeString(st.Domain.DNSHostName),
		html.EscapeString(st.Profile),
		html.EscapeString(st.Domain.Name),
		html.EscapeString(st.Domain.NetBIOS),
		html.EscapeString(st.Domain.Realm),
		html.EscapeString(st.Domain.BaseDN),
		html.EscapeString(st.Domain.OSName),
		html.EscapeString(st.Domain.OSVersion),
		len(st.Users), len(st.Groups), len(st.Computers), len(st.OUs), len(st.GPOs),
	)
}

func (t *Twin) handleHealthJSON(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "ok",
		"id":       t.id,
		"vendor":   t.Vendor(),
		"profile":  st.Profile,
		"domain":   st.Domain.Name,
		"realm":    st.Domain.Realm,
		"base_dn":  st.Domain.BaseDN,
		"hostname": st.Domain.DNSHostName,
	})
}

func (t *Twin) handleCertSrv(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	adcsEnabled := st.serviceEnabled("adcs")
	t.mu.Unlock()

	if !adcsEnabled {
		writeJSON(w, http.StatusNotFound, map[string]string{
			"error": "Active Directory Certificate Services (ADCS) is not installed on this profile",
		})
		return
	}

	sub := strings.TrimPrefix(r.URL.Path, "/certsrv")
	switch sub {
	case "", "/", "/default.asp":
		var tmplItems strings.Builder
		for _, tmpl := range st.Domain.CertTemplates {
			fmt.Fprintf(&tmplItems, "<li>%s</li>", html.EscapeString(tmpl))
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8" /><title>Microsoft Active Directory Certificate Services - %s</title></head>
<body>
  <h1>Microsoft Active Directory Certificate Services</h1>
  <h2>Certification Authority: %s</h2>
  <p><strong>Status:</strong> Online | <strong>Domain:</strong> %s | <strong>Issued Certificates:</strong> %d</p>
  <h3>Published Certificate Templates</h3>
  <ul>%s</ul>
  <p><a href="/certsrv/certnew.cer">Download CA certificate</a> | <a href="/certsrv/status">JSON Status</a></p>
</body>
</html>`,
			html.EscapeString(st.Domain.CAName),
			html.EscapeString(st.Domain.CAName),
			html.EscapeString(st.Domain.Name),
			st.Domain.IssuedCerts,
			tmplItems.String(),
		)

	case "/status":
		writeJSON(w, http.StatusOK, map[string]any{
			"status":       "online",
			"ca_name":      st.Domain.CAName,
			"domain":       st.Domain.Name,
			"dns_hostname": st.Domain.DNSHostName,
			"templates":    st.Domain.CertTemplates,
			"issued_certs": st.Domain.IssuedCerts,
		})

	case "/certnew.cer":
		t.mu.Lock()
		cert, err := t.ensureApplianceCertLocked(st)
		t.mu.Unlock()
		if err != nil || cert == nil || len(cert.Certificate) == 0 {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load CA certificate"})
			return
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
		w.Header().Set("Content-Type", "application/pkix-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="certnew.cer"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(pemBytes)

	case "/enroll", "/certfnsh.asp":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		var req struct {
			Subject  string `json:"subject"`
			Template string `json:"template"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Template == "" {
			req.Template = "User"
		}
		if req.Subject == "" {
			req.Subject = "CN=enrolled-client." + st.Domain.Name
		}

		t.mu.Lock()
		st = t.loadStateLocked(r.Context())
		if len(st.Domain.CertTemplates) > 0 && !containsFold(st.Domain.CertTemplates, req.Template) {
			t.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown certificate template"})
			return
		}
		st.Domain.IssuedCerts++
		reqID := st.Domain.IssuedCerts
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "adcs", fmt.Sprintf("ADCS issued certificate #%d for %s (template %s)", reqID, req.Subject, req.Template), map[string]any{
			"request_id": reqID,
			"subject":    req.Subject,
			"template":   req.Template,
			"ca_name":    st.Domain.CAName,
		})
		writeJSON(w, http.StatusCreated, map[string]any{
			"request_id": reqID,
			"status":     "issued",
			"ca_name":    st.Domain.CAName,
			"subject":    req.Subject,
			"template":   req.Template,
			"issued_at":  time.Now().UTC().Format(time.RFC3339),
		})

	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "certsrv path not found"})
	}
}

func (t *Twin) handleAPI(w http.ResponseWriter, r *http.Request) {
	sub := strings.TrimPrefix(r.URL.Path, "/api/v1/")
	sub = strings.TrimSuffix(sub, "/")

	switch {
	case sub == "domain":
		t.handleAPIDomain(w, r)
	case sub == "users":
		t.handleAPIUsers(w, r)
	case strings.HasPrefix(sub, "users/"):
		t.handleAPIUserItem(w, r, strings.TrimPrefix(sub, "users/"))
	case sub == "groups":
		t.handleAPIGroups(w, r)
	case strings.HasPrefix(sub, "groups/"):
		t.handleAPIGroupItem(w, r, strings.TrimPrefix(sub, "groups/"))
	case sub == "computers":
		t.handleAPIComputers(w, r)
	case strings.HasPrefix(sub, "computers/"):
		t.handleAPIComputerItem(w, r, strings.TrimPrefix(sub, "computers/"))
	case sub == "ous":
		t.handleAPIOUs(w, r)
	case sub == "gpos":
		t.handleAPIGPOs(w, r)
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown API endpoint"})
	}
}

func (t *Twin) handleAPIDomain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"id":                   t.id,
		"vendor":               t.Vendor(),
		"profile":              st.Profile,
		"domain":               st.Domain.Name,
		"netbios":              st.Domain.NetBIOS,
		"realm":                st.Domain.Realm,
		"base_dn":              st.Domain.BaseDN,
		"dns_hostname":         st.Domain.DNSHostName,
		"domain_sid":           st.Domain.DomainSID,
		"os_name":              st.Domain.OSName,
		"os_version":           st.Domain.OSVersion,
		"domain_functionality": st.Domain.DomainFunctionality,
		"forest_functionality": st.Domain.ForestFunctionality,
		"dc_functionality":     st.Domain.DCFunctionality,
		"lockout_threshold":    st.Domain.LockoutThreshold,
		"adcs_enabled":         st.serviceEnabled("adcs"),
		"ca_name":              st.Domain.CAName,
		"counts": map[string]int{
			"users":     len(st.Users),
			"groups":    len(st.Groups),
			"computers": len(st.Computers),
			"ous":       len(st.OUs),
			"gpos":      len(st.GPOs),
		},
	})
}

func (t *Twin) handleAPIUsers(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		t.mu.Unlock()

		q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
		enabledFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("enabled")))

		out := make([]userAPIView, 0, len(st.Users))
		for _, u := range st.Users {
			if enabledFilter == "true" && !u.Enabled {
				continue
			}
			if enabledFilter == "false" && u.Enabled {
				continue
			}
			if q != "" &&
				!strings.Contains(strings.ToLower(u.SAMAccountName), q) &&
				!strings.Contains(strings.ToLower(u.CN), q) &&
				!strings.Contains(strings.ToLower(u.Mail), q) {
				continue
			}
			out = append(out, toUserView(u))
		}
		writeJSON(w, http.StatusOK, map[string]any{"users": out, "count": len(out)})

	case http.MethodPost:
		var req struct {
			SAMAccountName string   `json:"sam_account_name"`
			CN             string   `json:"cn"`
			DN             string   `json:"dn"`
			OUDN           string   `json:"ou_dn"`
			Password       string   `json:"password"`
			Mail           string   `json:"mail"`
			Title          string   `json:"title"`
			Department     string   `json:"department"`
			Description    string   `json:"description"`
			Enabled        *bool    `json:"enabled"`
			SPNs           []string `json:"spns"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		req.SAMAccountName = strings.TrimSpace(req.SAMAccountName)
		if req.SAMAccountName == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "sam_account_name is required"})
			return
		}
		if req.CN == "" {
			req.CN = req.SAMAccountName
		}
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		}

		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		if st.findUserIndexBySAM(req.SAMAccountName) >= 0 {
			t.mu.Unlock()
			writeJSON(w, http.StatusConflict, map[string]string{"error": "user already exists"})
			return
		}
		dn := strings.TrimSpace(req.DN)
		if dn == "" {
			parent := strings.TrimSpace(req.OUDN)
			if parent == "" {
				if st.effectiveProfile().IsActiveDirectory {
					parent = "OU=Employees," + st.Domain.BaseDN
				} else {
					parent = "ou=people," + st.Domain.BaseDN
				}
			}
			if st.effectiveProfile().IsActiveDirectory {
				dn = fmt.Sprintf("CN=%s,%s", req.CN, parent)
			} else {
				dn = fmt.Sprintf("uid=%s,%s", req.SAMAccountName, parent)
			}
		}
		now := time.Now().UTC().Format(time.RFC3339)
		u := DirectoryUser{
			SAMAccountName:     req.SAMAccountName,
			CN:                 req.CN,
			DN:                 dn,
			UID:                req.SAMAccountName,
			UserPrincipalName:  strings.ToLower(req.SAMAccountName) + "@" + st.Domain.Name,
			DisplayName:        req.CN,
			Mail:               req.Mail,
			Title:              req.Title,
			Department:         req.Department,
			Description:        req.Description,
			Password:           req.Password,
			UserAccountControl: UACNormalAccount,
			Enabled:            enabled,
			SPNs:               slices.Clone(req.SPNs),
			SID:                st.allocSID(),
			WhenCreated:        now,
			WhenChanged:        now,
		}
		if u.Mail == "" {
			u.Mail = strings.ToLower(u.SAMAccountName) + "@" + st.Domain.Name
		}
		u.syncUACFromFlags()
		st.Users = append(st.Users, u)
		st.syncGroupMemberships()
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "http", fmt.Sprintf("Directory user created: %s", u.SAMAccountName), map[string]any{
			"action":           "create_user",
			"sam_account_name": u.SAMAccountName,
			"dn":               u.DN,
		})
		writeJSON(w, http.StatusCreated, toUserView(u))

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (t *Twin) handleAPIUserItem(w http.ResponseWriter, r *http.Request, tail string) {
	parts := strings.SplitN(tail, "/", 2)
	sam, _ := url.PathUnescape(parts[0])
	action := ""
	if len(parts) == 2 {
		action = strings.ToLower(strings.TrimSpace(parts[1]))
	}

	if action == "" {
		switch r.Method {
		case http.MethodGet:
			t.mu.Lock()
			st := t.loadStateLocked(r.Context())
			idx := st.findUserIndexBySAM(sam)
			if idx < 0 {
				t.mu.Unlock()
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
				return
			}
			u := st.Users[idx]
			t.mu.Unlock()
			writeJSON(w, http.StatusOK, toUserView(u))

		case http.MethodDelete:
			t.mu.Lock()
			st := t.loadStateLocked(r.Context())
			idx := st.findUserIndexBySAM(sam)
			if idx < 0 {
				t.mu.Unlock()
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
				return
			}
			removed := st.Users[idx]
			st.Users = append(st.Users[:idx], st.Users[idx+1:]...)
			for gi := range st.Groups {
				st.Groups[gi].Members, _ = removeFold(st.Groups[gi].Members, removed.DN)
			}
			st.syncGroupMemberships()
			_ = t.saveStateLocked(r.Context(), st)
			t.mu.Unlock()

			t.emitEvent("audit", "warn", "http", fmt.Sprintf("Directory user deleted: %s", removed.SAMAccountName), map[string]any{
				"action":           "delete_user",
				"sam_account_name": removed.SAMAccountName,
				"dn":               removed.DN,
			})
			writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "sam_account_name": removed.SAMAccountName})

		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}
		return
	}

	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}

	switch action {
	case "disable":
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		idx := st.findUserIndexBySAM(sam)
		if idx < 0 {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		}
		st.Users[idx].Enabled = false
		st.Users[idx].syncUACFromFlags()
		st.Users[idx].WhenChanged = time.Now().UTC().Format(time.RFC3339)
		u := st.Users[idx]
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		t.emitEvent("audit", "warn", "http", fmt.Sprintf("User account disabled: %s", u.SAMAccountName), map[string]any{
			"action":               "disable_user",
			"sam_account_name":     u.SAMAccountName,
			"user_account_control": u.UserAccountControl,
		})
		writeJSON(w, http.StatusOK, toUserView(u))

	case "enable":
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		idx := st.findUserIndexBySAM(sam)
		if idx < 0 {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		}
		st.Users[idx].Enabled = true
		st.Users[idx].Locked = false
		st.Users[idx].FailedLogins = 0
		st.Users[idx].syncUACFromFlags()
		st.Users[idx].WhenChanged = time.Now().UTC().Format(time.RFC3339)
		u := st.Users[idx]
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "http", fmt.Sprintf("User account enabled: %s", u.SAMAccountName), map[string]any{
			"action":               "enable_user",
			"sam_account_name":     u.SAMAccountName,
			"user_account_control": u.UserAccountControl,
		})
		writeJSON(w, http.StatusOK, toUserView(u))

	case "unlock":
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		idx := st.findUserIndexBySAM(sam)
		if idx < 0 {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		}
		st.Users[idx].Locked = false
		st.Users[idx].FailedLogins = 0
		st.Users[idx].syncUACFromFlags()
		st.Users[idx].WhenChanged = time.Now().UTC().Format(time.RFC3339)
		u := st.Users[idx]
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "http", fmt.Sprintf("User account unlocked: %s", u.SAMAccountName), map[string]any{
			"action":           "unlock_user",
			"sam_account_name": u.SAMAccountName,
		})
		writeJSON(w, http.StatusOK, toUserView(u))

	case "reset-password":
		var req struct {
			Password string `json:"password"`
			Unlock   bool   `json:"unlock"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Password == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "non-empty password is required"})
			return
		}
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		idx := st.findUserIndexBySAM(sam)
		if idx < 0 {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		}
		st.Users[idx].Password = req.Password
		if req.Unlock {
			st.Users[idx].Locked = false
			st.Users[idx].FailedLogins = 0
			st.Users[idx].syncUACFromFlags()
		}
		st.Users[idx].WhenChanged = time.Now().UTC().Format(time.RFC3339)
		u := st.Users[idx]
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		t.emitEvent("audit", "warn", "http", fmt.Sprintf("Password reset for user: %s", u.SAMAccountName), map[string]any{
			"action":           "reset_password",
			"sam_account_name": u.SAMAccountName,
			"unlocked":         req.Unlock,
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"status":           "password_reset",
			"sam_account_name": u.SAMAccountName,
			"user":             toUserView(u),
		})

	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown user action"})
	}
}

func (t *Twin) handleAPIGroups(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"groups": st.Groups, "count": len(st.Groups)})

	case http.MethodPost:
		var req struct {
			CN          string   `json:"cn"`
			Description string   `json:"description"`
			DN          string   `json:"dn"`
			Members     []string `json:"members"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.CN) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cn is required"})
			return
		}
		req.CN = strings.TrimSpace(req.CN)

		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		if st.findGroupIndexByName(req.CN) >= 0 {
			t.mu.Unlock()
			writeJSON(w, http.StatusConflict, map[string]string{"error": "group already exists"})
			return
		}
		dn := strings.TrimSpace(req.DN)
		if dn == "" {
			if st.effectiveProfile().IsActiveDirectory {
				dn = fmt.Sprintf("CN=%s,CN=Users,%s", req.CN, st.Domain.BaseDN)
			} else {
				dn = fmt.Sprintf("cn=%s,ou=groups,%s", req.CN, st.Domain.BaseDN)
			}
		}
		g := DirectoryGroup{
			CN:             req.CN,
			SAMAccountName: req.CN,
			DN:             dn,
			Description:    req.Description,
			GroupType:      -2147483646,
			Members:        slices.Clone(req.Members),
			SID:            st.allocSID(),
		}
		st.Groups = append(st.Groups, g)
		st.syncGroupMemberships()
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "http", fmt.Sprintf("Directory group created: %s", g.CN), map[string]any{
			"action": "create_group",
			"cn":     g.CN,
			"dn":     g.DN,
		})
		writeJSON(w, http.StatusCreated, g)

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (t *Twin) handleAPIGroupItem(w http.ResponseWriter, r *http.Request, tail string) {
	parts := strings.Split(tail, "/")
	cn, _ := url.PathUnescape(parts[0])

	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		idx := st.findGroupIndexByName(cn)
		if idx < 0 {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "group not found"})
			return
		}
		g := st.Groups[idx]
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, g)
		return
	}

	if strings.ToLower(parts[1]) != "members" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown group subresource"})
		return
	}

	var memberRef string
	if len(parts) >= 3 {
		memberRef, _ = url.PathUnescape(strings.Join(parts[2:], "/"))
	}
	if memberRef == "" {
		memberRef = strings.TrimSpace(r.URL.Query().Get("member"))
	}
	if memberRef == "" && r.Body != nil {
		var body struct {
			Member string `json:"member"`
			DN     string `json:"dn"`
			User   string `json:"user"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch {
		case body.Member != "":
			memberRef = body.Member
		case body.DN != "":
			memberRef = body.DN
		case body.User != "":
			memberRef = body.User
		}
	}
	memberRef = strings.TrimSpace(memberRef)

	switch r.Method {
	case http.MethodPost:
		if memberRef == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "member DN or sAMAccountName is required"})
			return
		}
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		gIdx := st.findGroupIndexByName(cn)
		if gIdx < 0 {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "group not found"})
			return
		}
		memberDN := resolveMemberDN(st, memberRef)
		if !containsFold(st.Groups[gIdx].Members, memberDN) {
			st.Groups[gIdx].Members = append(st.Groups[gIdx].Members, memberDN)
		}
		st.syncGroupMemberships()
		g := st.Groups[gIdx]
		priv := st.isPrivilegedGroup(g)
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		sev := "info"
		if priv {
			sev = "warn"
		}
		t.emitEvent("audit", sev, "http", fmt.Sprintf("Added %s to group %s", memberDN, g.CN), map[string]any{
			"action":     "group_add_member",
			"group":      g.CN,
			"member_dn":  memberDN,
			"privileged": priv,
		})
		writeJSON(w, http.StatusOK, g)

	case http.MethodDelete:
		if memberRef == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "member DN or sAMAccountName is required"})
			return
		}
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		gIdx := st.findGroupIndexByName(cn)
		if gIdx < 0 {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "group not found"})
			return
		}
		memberDN := resolveMemberDN(st, memberRef)
		updated, removed := removeFold(st.Groups[gIdx].Members, memberDN)
		if !removed {
			updated, removed = removeFold(st.Groups[gIdx].Members, memberRef)
		}
		if !removed {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "member not in group"})
			return
		}
		st.Groups[gIdx].Members = updated
		st.syncGroupMemberships()
		g := st.Groups[gIdx]
		priv := st.isPrivilegedGroup(g)
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		sev := "info"
		if priv {
			sev = "warn"
		}
		t.emitEvent("audit", sev, "http", fmt.Sprintf("Removed %s from group %s", memberDN, g.CN), map[string]any{
			"action":     "group_remove_member",
			"group":      g.CN,
			"member_dn":  memberDN,
			"privileged": priv,
		})
		writeJSON(w, http.StatusOK, g)

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func resolveMemberDN(st DeviceState, ref string) string {
	if idx := st.findUserIndexByIdentifier(ref); idx >= 0 {
		return st.Users[idx].DN
	}
	if idx := st.findGroupIndexByName(ref); idx >= 0 {
		return st.Groups[idx].DN
	}
	if idx := st.findComputerIndexByName(ref); idx >= 0 {
		return st.Computers[idx].DN
	}
	return ref
}

func (t *Twin) handleAPIComputers(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"computers": st.Computers, "count": len(st.Computers)})

	case http.MethodPost:
		var req struct {
			CN                     string   `json:"cn"`
			DNSHostName            string   `json:"dns_hostname"`
			OperatingSystem        string   `json:"operating_system"`
			OperatingSystemVersion string   `json:"operating_system_version"`
			Description            string   `json:"description"`
			SPNs                   []string `json:"spns"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.CN) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cn is required"})
			return
		}
		req.CN = strings.TrimSpace(req.CN)
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		if st.findComputerIndexByName(req.CN) >= 0 {
			t.mu.Unlock()
			writeJSON(w, http.StatusConflict, map[string]string{"error": "computer already exists"})
			return
		}
		dn := fmt.Sprintf("CN=%s,OU=Workstations,%s", req.CN, st.Domain.BaseDN)
		if !st.effectiveProfile().IsActiveDirectory {
			dn = fmt.Sprintf("cn=%s,ou=hosts,%s", strings.ToLower(req.CN), st.Domain.BaseDN)
		}
		dnsHost := req.DNSHostName
		if dnsHost == "" {
			dnsHost = strings.ToLower(req.CN) + "." + st.Domain.Name
		}
		c := DirectoryComputer{
			CN:                     req.CN,
			SAMAccountName:         strings.ToUpper(req.CN) + "$",
			DN:                     dn,
			DNSHostName:            dnsHost,
			OperatingSystem:        req.OperatingSystem,
			OperatingSystemVersion: req.OperatingSystemVersion,
			Description:            req.Description,
			UserAccountControl:     UACWorkstationTrust,
			Enabled:                true,
			SPNs:                   slices.Clone(req.SPNs),
			SID:                    st.allocSID(),
		}
		st.Computers = append(st.Computers, c)
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "http", fmt.Sprintf("Computer object joined: %s", c.CN), map[string]any{
			"action": "create_computer",
			"cn":     c.CN,
			"dn":     c.DN,
		})
		writeJSON(w, http.StatusCreated, c)

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (t *Twin) handleAPIComputerItem(w http.ResponseWriter, r *http.Request, tail string) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	name, _ := url.PathUnescape(tail)
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	idx := st.findComputerIndexByName(name)
	if idx < 0 {
		t.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "computer not found"})
		return
	}
	c := st.Computers[idx]
	t.mu.Unlock()
	writeJSON(w, http.StatusOK, c)
}

func (t *Twin) handleAPIOUs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ous": st.OUs, "count": len(st.OUs)})
}

func (t *Twin) handleAPIGPOs(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"gpos": st.GPOs, "count": len(st.GPOs)})

	case http.MethodPost:
		var req GroupPolicy
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.DisplayName) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "display_name is required"})
			return
		}
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		if req.ID == "" {
			req.ID = fmt.Sprintf("{SIMVERSE-GPO-%04d}", len(st.GPOs)+1)
		}
		if req.DN == "" {
			req.DN = fmt.Sprintf("CN=%s,CN=Policies,CN=System,%s", req.ID, st.Domain.BaseDN)
		}
		if req.Status == "" {
			req.Status = "Enabled"
		}
		if req.VersionNumber == 0 {
			req.VersionNumber = 1
		}
		st.GPOs = append(st.GPOs, req)
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		t.emitEvent("audit", "warn", "http", fmt.Sprintf("Group Policy Object created: %s", req.DisplayName), map[string]any{
			"action":       "create_gpo",
			"gpo_id":       req.ID,
			"display_name": req.DisplayName,
		})
		writeJSON(w, http.StatusCreated, req)

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

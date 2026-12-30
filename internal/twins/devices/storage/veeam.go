package storage

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func (t *Twin) handleVeeamHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "Veeam-Backup-Replication/12.2")
	w.Header().Set("x-api-version", "1.2-rev0")

	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "" {
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"product":      "Veeam Backup & Replication REST API",
			"buildVersion": st.Veeam.BuildVersion,
			"tokenUrl":     "/api/oauth2/token",
		})
		return
	}

	if path == "/api/oauth2/token" {
		t.handleVeeamOAuthToken(w, r)
		return
	}

	// Authenticate /api/v1/* requests with Bearer token.
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	requireAuth := st.isAuthRequired()
	validToken := false
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(auth, "Bearer ") {
		tok := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		if _, ok := st.Veeam.Tokens[tok]; ok {
			validToken = true
		}
	}
	t.mu.Unlock()

	if requireAuth && !validToken {
		t.emitEvent("auth", "warn", "veeam", "Veeam REST API unauthorized request", map[string]any{
			"method":      r.Method,
			"path":        r.URL.Path,
			"remote_addr": r.RemoteAddr,
		})
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"errorCode": "Unauthorized",
			"message":   "Missing or invalid bearer token",
		})
		return
	}

	switch {
	case path == "/api/v1/serverInfo":
		t.handleVeeamServerInfo(w, r)
	case path == "/api/v1/jobs":
		t.handleVeeamJobs(w, r)
	case strings.HasPrefix(path, "/api/v1/jobs/"):
		t.handleVeeamJobAction(w, r, strings.TrimPrefix(path, "/api/v1/jobs/"))
	case path == "/api/v1/backups":
		t.handleVeeamBackups(w, r)
	case path == "/api/v1/restorePoints":
		t.handleVeeamRestorePoints(w, r)
	case strings.HasPrefix(path, "/api/v1/restorePoints/"):
		t.handleVeeamRestorePointByID(w, r, strings.TrimPrefix(path, "/api/v1/restorePoints/"))
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{
			"errorCode": "NotFound",
			"message":   "Endpoint not found: " + r.URL.Path,
		})
	}
}

func (t *Twin) handleVeeamOAuthToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"error":             "invalid_request",
			"error_description": "POST required",
		})
		return
	}

	var grantType, username, password, refreshToken string
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		var body struct {
			GrantType    string `json:"grant_type"`
			Username     string `json:"username"`
			Password     string `json:"password"`
			RefreshToken string `json:"refresh_token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		grantType = body.GrantType
		username = body.Username
		password = body.Password
		refreshToken = body.RefreshToken
	} else {
		_ = r.ParseForm()
		grantType = r.FormValue("grant_type")
		username = r.FormValue("username")
		password = r.FormValue("password")
		refreshToken = r.FormValue("refresh_token")
	}

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())

	switch strings.ToLower(strings.TrimSpace(grantType)) {
	case "password", "":
		validUser := subtle.ConstantTimeCompare([]byte(username), []byte(st.Username)) == 1
		validPass := subtle.ConstantTimeCompare([]byte(password), []byte(st.Password)) == 1
		if !validUser || !validPass {
			t.mu.Unlock()
			t.emitEvent("auth", "warn", "veeam", "Veeam OAuth2 password grant failed", map[string]any{
				"username":    username,
				"remote_addr": r.RemoteAddr,
			})
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":             "invalid_grant",
				"error_description": "Invalid username or password",
			})
			return
		}
	case "refresh_token":
		matchedUser := ""
		for _, tok := range st.Veeam.Tokens {
			if tok != nil && subtle.ConstantTimeCompare([]byte(tok.RefreshToken), []byte(refreshToken)) == 1 {
				matchedUser = tok.Username
				break
			}
		}
		if matchedUser == "" {
			t.mu.Unlock()
			t.emitEvent("auth", "warn", "veeam", "Veeam OAuth2 refresh_token grant failed", map[string]any{
				"remote_addr": r.RemoteAddr,
			})
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":             "invalid_grant",
				"error_description": "Invalid refresh token",
			})
			return
		}
		username = matchedUser
	default:
		t.mu.Unlock()
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "unsupported_grant_type",
			"error_description": "Unsupported grant_type: " + grantType,
		})
		return
	}

	now := time.Now().UTC()
	exp := now.Add(15 * time.Minute)
	tok := &VeeamToken{
		AccessToken:  generateRandomToken("vbr_", 20),
		RefreshToken: generateRandomToken("vbr_ref_", 20),
		Username:     username,
		IssuedAt:     now.Format(time.RFC3339),
		ExpiresAt:    exp.Format(time.RFC3339),
	}
	if st.Veeam.Tokens == nil {
		st.Veeam.Tokens = make(map[string]*VeeamToken)
	}
	st.Veeam.Tokens[tok.AccessToken] = tok
	_ = t.saveStateLocked(r.Context(), st)
	t.mu.Unlock()

	t.emitEvent("auth", "info", "veeam", fmt.Sprintf("Veeam OAuth2 token issued for %s", username), map[string]any{
		"username":    username,
		"remote_addr": r.RemoteAddr,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  tok.AccessToken,
		"token_type":    "bearer",
		"refresh_token": tok.RefreshToken,
		"expires_in":    900,
		".issued":       tok.IssuedAt,
		".expires":      tok.ExpiresAt,
	})
}

func (t *Twin) handleVeeamServerInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"errorCode": "MethodNotAllowed"})
		return
	}
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"vbrId":          st.Veeam.VBRID,
		"name":           st.Hostname,
		"buildVersion":   st.Veeam.BuildVersion,
		"patches":        []string{"P20250110"},
		"databaseVendor": st.Veeam.DatabaseType,
		"platform":       "Windows",
		"serial":         st.Serial,
	})
}

func (t *Twin) handleVeeamJobs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"errorCode": "MethodNotAllowed"})
		return
	}
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	jobs := append([]VeeamJob(nil), st.Veeam.Jobs...)
	t.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"data": jobs,
		"pagination": map[string]any{
			"total": len(jobs),
			"count": len(jobs),
			"skip":  0,
			"limit": 200,
		},
	})
}

func (t *Twin) handleVeeamJobAction(w http.ResponseWriter, r *http.Request, subpath string) {
	parts := strings.Split(subpath, "/")
	jobID := parts[0]

	// GET /api/v1/jobs/{id}
	if len(parts) == 1 && r.Method == http.MethodGet {
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		for _, j := range st.Veeam.Jobs {
			if j.ID == jobID {
				t.mu.Unlock()
				writeJSON(w, http.StatusOK, j)
				return
			}
		}
		t.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"errorCode": "NotFound", "message": "Job not found: " + jobID})
		return
	}

	if len(parts) != 2 || r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"errorCode": "MethodNotAllowed"})
		return
	}

	action := strings.ToLower(parts[1])
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	idx := -1
	for i, j := range st.Veeam.Jobs {
		if j.ID == jobID {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"errorCode": "NotFound", "message": "Job not found: " + jobID})
		return
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	job := &st.Veeam.Jobs[idx]
	switch action {
	case "start":
		job.Status = "Working"
		job.LastRun = nowStr
		updated := *job
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "veeam", fmt.Sprintf("Veeam backup job started: %s (%s)", updated.Name, updated.ID), map[string]any{
			"job_id":      updated.ID,
			"job_name":    updated.Name,
			"action":      "start",
			"remote_addr": r.RemoteAddr,
		})
		writeJSON(w, http.StatusCreated, map[string]any{
			"id":        generateRandomToken("sess-", 8),
			"jobId":     updated.ID,
			"name":      updated.Name,
			"state":     updated.Status,
			"startedAt": nowStr,
		})

	case "stop":
		job.Status = "Stopped"
		updated := *job
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		t.emitEvent("audit", "warn", "veeam", fmt.Sprintf("Veeam backup job stopped: %s (%s)", updated.Name, updated.ID), map[string]any{
			"job_id":      updated.ID,
			"job_name":    updated.Name,
			"action":      "stop",
			"remote_addr": r.RemoteAddr,
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"jobId":     updated.ID,
			"name":      updated.Name,
			"state":     updated.Status,
			"stoppedAt": nowStr,
		})

	case "disable":
		job.IsDisabled = true
		job.Status = "Inactive"
		updated := *job
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		t.emitEvent("security", "warn", "veeam", fmt.Sprintf("Veeam backup job disabled: %s (%s)", updated.Name, updated.ID), map[string]any{
			"job_id":      updated.ID,
			"job_name":    updated.Name,
			"action":      "disable",
			"remote_addr": r.RemoteAddr,
		})
		writeJSON(w, http.StatusOK, updated)

	case "enable":
		job.IsDisabled = false
		updated := *job
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "veeam", fmt.Sprintf("Veeam backup job enabled: %s (%s)", updated.Name, updated.ID), map[string]any{
			"job_id":      updated.ID,
			"job_name":    updated.Name,
			"action":      "enable",
			"remote_addr": r.RemoteAddr,
		})
		writeJSON(w, http.StatusOK, updated)

	default:
		t.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"errorCode": "NotFound", "message": "Unknown job action: " + action})
	}
}

func (t *Twin) handleVeeamBackups(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"errorCode": "MethodNotAllowed"})
		return
	}
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	backups := append([]VeeamBackup(nil), st.Veeam.Backups...)
	t.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"data": backups,
		"pagination": map[string]any{
			"total": len(backups),
			"count": len(backups),
			"skip":  0,
			"limit": 200,
		},
	})
}

func (t *Twin) handleVeeamRestorePoints(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"errorCode": "MethodNotAllowed"})
		return
	}
	backupFilter := strings.TrimSpace(r.URL.Query().Get("backupId"))
	nameFilter := strings.TrimSpace(r.URL.Query().Get("name"))

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	rps := make([]VeeamRestorePoint, 0, len(st.Veeam.RestorePoints))
	for _, rp := range st.Veeam.RestorePoints {
		if backupFilter != "" && rp.BackupID != backupFilter {
			continue
		}
		if nameFilter != "" && !strings.EqualFold(rp.Name, nameFilter) {
			continue
		}
		rps = append(rps, rp)
	}
	t.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"data": rps,
		"pagination": map[string]any{
			"total": len(rps),
			"count": len(rps),
			"skip":  0,
			"limit": 200,
		},
	})
}

func (t *Twin) handleVeeamRestorePointByID(w http.ResponseWriter, r *http.Request, rpID string) {
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		for _, rp := range st.Veeam.RestorePoints {
			if rp.ID == rpID {
				t.mu.Unlock()
				writeJSON(w, http.StatusOK, rp)
				return
			}
		}
		t.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"errorCode": "NotFound", "message": "Restore point not found: " + rpID})

	case http.MethodDelete:
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		idx := -1
		for i, rp := range st.Veeam.RestorePoints {
			if rp.ID == rpID {
				idx = i
				break
			}
		}
		if idx < 0 {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]any{"errorCode": "NotFound", "message": "Restore point not found: " + rpID})
			return
		}
		rp := st.Veeam.RestorePoints[idx]
		if rp.Immutable {
			t.mu.Unlock()
			t.emitEvent("security", "critical", "veeam",
				fmt.Sprintf("Blocked deletion attempt on immutable Veeam restore point %s (%s)", rp.ID, rp.Name),
				map[string]any{
					"restore_point_id": rp.ID,
					"backup_id":        rp.BackupID,
					"name":             rp.Name,
					"immutable":        true,
					"immutable_till":   rp.ImmutableTill,
					"remote_addr":      r.RemoteAddr,
				})
			writeJSON(w, http.StatusForbidden, map[string]any{
				"errorCode":  "ImmutableRestorePoint",
				"message":    "Restore point cannot be deleted because it is protected by immutability lock",
				"resourceId": rp.ID,
			})
			return
		}

		st.Veeam.RestorePoints = append(st.Veeam.RestorePoints[:idx], st.Veeam.RestorePoints[idx+1:]...)
		recomputeVeeamRestoreCounts(&st.Veeam)
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		t.emitEvent("security", "warn", "veeam",
			fmt.Sprintf("Veeam restore point deleted: %s (%s)", rp.ID, rp.Name),
			map[string]any{
				"restore_point_id": rp.ID,
				"backup_id":        rp.BackupID,
				"name":             rp.Name,
				"immutable":        false,
				"remote_addr":      r.RemoteAddr,
			})
		writeJSON(w, http.StatusOK, map[string]any{
			"deleted": true,
			"id":      rp.ID,
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"errorCode": "MethodNotAllowed"})
	}
}

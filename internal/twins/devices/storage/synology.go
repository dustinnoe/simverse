package storage

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"
)

var synoAPICatalog = map[string]map[string]any{
	"SYNO.API.Info": {
		"path":       "query.cgi",
		"minVersion": 1,
		"maxVersion": 1,
	},
	"SYNO.API.Auth": {
		"path":       "auth.cgi",
		"minVersion": 1,
		"maxVersion": 7,
	},
	"SYNO.DSM.Info": {
		"path":       "entry.cgi",
		"minVersion": 1,
		"maxVersion": 2,
	},
	"SYNO.Core.System": {
		"path":       "entry.cgi",
		"minVersion": 1,
		"maxVersion": 3,
	},
	"SYNO.FileStation.List": {
		"path":       "entry.cgi",
		"minVersion": 1,
		"maxVersion": 2,
	},
}

func (t *Twin) handleSynologyHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "nginx (Synology DSM)")

	switch r.URL.Path {
	case "/":
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"product":  "Synology DiskStation Manager",
			"hostname": st.Hostname,
			"model":    st.Model,
			"version":  "DSM " + st.SoftwareVersion,
			"webapi":   "/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=all",
		})
	case "/webapi/query.cgi":
		t.handleSynoQuery(w, r)
	case "/webapi/auth.cgi":
		t.handleSynoAuth(w, r)
	case "/webapi/entry.cgi":
		t.handleSynoEntry(w, r)
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{
			"success": false,
			"error":   map[string]any{"code": 102},
		})
	}
}

func synoParam(r *http.Request, key string) string {
	if v := r.URL.Query().Get(key); v != "" {
		return v
	}
	_ = r.ParseForm()
	return r.FormValue(key)
}

func (t *Twin) handleSynoQuery(w http.ResponseWriter, r *http.Request) {
	api := synoParam(r, "api")
	method := strings.ToLower(synoParam(r, "method"))
	if api != "" && api != "SYNO.API.Info" {
		writeSynoError(w, 102)
		return
	}
	if method != "" && method != "query" {
		writeSynoError(w, 103)
		return
	}

	queryParam := strings.TrimSpace(synoParam(r, "query"))
	data := make(map[string]any)
	if queryParam == "" || strings.EqualFold(queryParam, "all") {
		for k, v := range synoAPICatalog {
			data[k] = v
		}
	} else {
		for _, item := range strings.Split(queryParam, ",") {
			name := strings.TrimSpace(item)
			if entry, ok := synoAPICatalog[name]; ok {
				data[name] = entry
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data":    data,
	})
}

func (t *Twin) handleSynoAuth(w http.ResponseWriter, r *http.Request) {
	api := synoParam(r, "api")
	method := strings.ToLower(synoParam(r, "method"))
	if api != "" && api != "SYNO.API.Auth" {
		writeSynoError(w, 102)
		return
	}

	switch method {
	case "login":
		account := synoParam(r, "account")
		passwd := synoParam(r, "passwd")

		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		validUser := subtle.ConstantTimeCompare([]byte(account), []byte(st.Username)) == 1
		validPass := subtle.ConstantTimeCompare([]byte(passwd), []byte(st.Password)) == 1
		if !validUser || !validPass {
			t.mu.Unlock()
			t.emitEvent("auth", "warn", "synology_dsm", "Synology DSM login failed", map[string]any{
				"account":     account,
				"remote_addr": r.RemoteAddr,
			})
			writeSynoError(w, 400)
			return
		}
		sid := generateRandomToken("syno_", 16)
		did := generateRandomToken("did_", 12)
		if st.Synology.Sessions == nil {
			st.Synology.Sessions = make(map[string]string)
		}
		st.Synology.Sessions[sid] = account
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		t.emitEvent("auth", "info", "synology_dsm", fmt.Sprintf("Synology DSM login succeeded for %s", account), map[string]any{
			"account":     account,
			"remote_addr": r.RemoteAddr,
		})
		http.SetCookie(w, &http.Cookie{
			Name:     "id",
			Value:    sid,
			Path:     "/",
			HttpOnly: true,
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"data": map[string]any{
				"sid":            sid,
				"did":            did,
				"is_portal_port": false,
			},
		})

	case "logout":
		sid := extractSynoSID(r)
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		account := st.Synology.Sessions[sid]
		if sid != "" {
			delete(st.Synology.Sessions, sid)
			_ = t.saveStateLocked(r.Context(), st)
		}
		t.mu.Unlock()

		t.emitEvent("auth", "info", "synology_dsm", "Synology DSM logout", map[string]any{
			"account":     account,
			"remote_addr": r.RemoteAddr,
		})
		writeJSON(w, http.StatusOK, map[string]any{"success": true})

	default:
		writeSynoError(w, 103)
	}
}

func (t *Twin) handleSynoEntry(w http.ResponseWriter, r *http.Request) {
	api := synoParam(r, "api")
	method := strings.ToLower(synoParam(r, "method"))
	sid := extractSynoSID(r)

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	requireAuth := st.isAuthRequired()
	_, validSID := st.Synology.Sessions[sid]
	t.mu.Unlock()

	if requireAuth && !validSID {
		t.emitEvent("auth", "warn", "synology_dsm", "Synology DSM API request with invalid or missing SID", map[string]any{
			"api":         api,
			"method":      method,
			"remote_addr": r.RemoteAddr,
		})
		writeSynoError(w, 119)
		return
	}

	uptimeSec := int64(time.Since(t.startedAt).Seconds()) + 86400

	switch api {
	case "SYNO.DSM.Info":
		if method != "" && method != "getinfo" {
			writeSynoError(w, 103)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"data": map[string]any{
				"hostname":         st.Hostname,
				"model":            st.Model,
				"ram":              st.Synology.RAMMB,
				"serial":           st.Serial,
				"temperature":      st.Synology.Temperature,
				"temperature_warn": false,
				"time":             time.Now().UTC().Format("Mon Jan 02 15:04:05 2006"),
				"uptime":           uptimeSec,
				"version":          st.Synology.BuildNumber,
				"version_string":   "DSM " + st.SoftwareVersion,
			},
		})

	case "SYNO.Core.System":
		if method != "" && method != "info" {
			writeSynoError(w, 103)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"data": map[string]any{
				"cpu_clock_speed": 2200,
				"cpu_cores":       st.Synology.CPUCores,
				"cpu_family":      st.Synology.CPUFamily,
				"cpu_series":      "V1500B",
				"enabled_ntp":     true,
				"firmware_ver":    "DSM " + st.SoftwareVersion,
				"hostname":        st.Hostname,
				"model":           st.Model,
				"ram_size":        st.Synology.RAMMB,
				"serial":          st.Serial,
				"sys_temp":        st.Synology.Temperature,
				"sys_tempwarn":    false,
				"up_time":         fmt.Sprintf("%d:%02d:%02d", uptimeSec/3600, (uptimeSec%3600)/60, uptimeSec%60),
				"usb_dev":         []any{},
			},
		})

	case "SYNO.FileStation.List":
		switch method {
		case "list_share":
			shares := make([]map[string]any, 0, len(st.Synology.Shares))
			for _, sh := range st.Synology.Shares {
				shares = append(shares, map[string]any{
					"name":  sh.Name,
					"path":  sh.Path,
					"isdir": true,
					"additional": map[string]any{
						"description": sh.Description,
						"volume_path": sh.Volume,
					},
				})
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"success": true,
				"data": map[string]any{
					"offset": 0,
					"total":  len(shares),
					"shares": shares,
				},
			})

		case "list":
			folderPath := strings.TrimSpace(synoParam(r, "folder_path"))
			if folderPath == "" {
				writeSynoError(w, 101)
				return
			}
			for _, sh := range st.Synology.Shares {
				if strings.EqualFold(sh.Path, folderPath) || strings.EqualFold("/"+sh.Name, folderPath) {
					files := make([]map[string]any, 0, len(sh.Files))
					for _, f := range sh.Files {
						files = append(files, map[string]any{
							"name":  f.Name,
							"path":  f.Path,
							"isdir": f.IsDir,
							"additional": map[string]any{
								"size":  f.Size,
								"owner": map[string]any{"user": f.Owner, "group": "users"},
								"time":  map[string]any{"mtime": f.MTime},
							},
						})
					}
					writeJSON(w, http.StatusOK, map[string]any{
						"success": true,
						"data": map[string]any{
							"offset": 0,
							"total":  len(files),
							"files":  files,
						},
					})
					return
				}
			}
			writeSynoError(w, 408) // No such file or directory

		default:
			writeSynoError(w, 103)
		}

	default:
		writeSynoError(w, 102)
	}
}

func extractSynoSID(r *http.Request) string {
	if sid := synoParam(r, "_sid"); sid != "" {
		return sid
	}
	if sid := synoParam(r, "sid"); sid != "" {
		return sid
	}
	if c, err := r.Cookie("id"); err == nil && c.Value != "" {
		return c.Value
	}
	return ""
}

func writeSynoError(w http.ResponseWriter, code int) {
	writeJSON(w, http.StatusOK, map[string]any{
		"success": false,
		"error":   map[string]any{"code": code},
	})
}

func generateRandomToken(prefix string, nBytes int) string {
	buf := make([]byte, nBytes)
	_, _ = rand.Read(buf)
	return prefix + hex.EncodeToString(buf)
}

package storage

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func (t *Twin) handleONTAPHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "NetApp-ONTAP/9.15")

	if r.URL.Path == "/" {
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"product":      "NetApp ONTAP System Manager",
			"cluster_name": st.ONTAP.ClusterName,
			"model":        st.Model,
			"version":      st.SoftwareVersion,
			"api_root":     "/api/cluster",
		})
		return
	}

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	requireAuth := st.isAuthRequired()
	user := st.Username
	pass := st.Password
	t.mu.Unlock()

	if requireAuth {
		u, p, ok := r.BasicAuth()
		if !ok || subtle.ConstantTimeCompare([]byte(u), []byte(user)) != 1 ||
			subtle.ConstantTimeCompare([]byte(p), []byte(pass)) != 1 {
			t.emitEvent("auth", "warn", "ontap_rest", "NetApp ONTAP REST authentication failed", map[string]any{
				"username":    u,
				"path":        r.URL.Path,
				"remote_addr": r.RemoteAddr,
			})
			w.Header().Set("WWW-Authenticate", `Basic realm="ONTAP"`)
			writeONTAPError(w, http.StatusUnauthorized, "6", "not authorized for that command")
			return
		}
	}

	path := strings.TrimSuffix(r.URL.Path, "/")
	switch {
	case path == "/api/cluster":
		t.handleONTAPCluster(w, r)
	case path == "/api/storage/volumes":
		t.handleONTAPVolumesCollection(w, r)
	case strings.HasPrefix(path, "/api/storage/volumes/"):
		t.handleONTAPVolumeSubpath(w, r, strings.TrimPrefix(path, "/api/storage/volumes/"))
	case path == "/api/svm/svms":
		t.handleONTAPSVMs(w, r)
	case path == "/api/protocols/cifs/shares":
		t.handleONTAPCIFSShares(w, r)
	case path == "/api/protocols/nfs/export-policies":
		t.handleONTAPExportPolicies(w, r)
	default:
		writeONTAPError(w, http.StatusNotFound, "4", "entry doesn't exist: "+r.URL.Path)
	}
}

func (t *Twin) handleONTAPCluster(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeONTAPError(w, http.StatusMethodNotAllowed, "4", "method not allowed")
		return
	}
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"uuid":          st.ONTAP.ClusterUUID,
		"name":          st.ONTAP.ClusterName,
		"san_optimized": false,
		"location":      st.Location,
		"contact":       st.SNMP.SysContact,
		"timezone":      map[string]any{"name": st.ONTAP.Timezone},
		"version": map[string]any{
			"full":       st.ONTAP.VersionFull,
			"generation": 9,
			"major":      15,
			"minor":      1,
		},
		"management_interfaces": []map[string]any{
			{
				"name": "cluster_mgmt",
				"ip":   map[string]any{"address": t.ipString()},
			},
		},
		"nodes": []map[string]any{
			{
				"name":          st.ONTAP.NodeName,
				"model":         st.Model,
				"serial_number": st.Serial,
				"state":         "up",
			},
		},
		"_links": map[string]any{
			"self": map[string]any{"href": "/api/cluster"},
		},
	})
}

func (t *Twin) handleONTAPVolumesCollection(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		nameFilter := strings.TrimSpace(r.URL.Query().Get("name"))
		svmFilter := strings.TrimSpace(r.URL.Query().Get("svm.name"))
		stateFilter := strings.TrimSpace(r.URL.Query().Get("state"))

		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		records := make([]map[string]any, 0, len(st.ONTAP.Volumes))
		for _, v := range st.ONTAP.Volumes {
			if nameFilter != "" && v.Name != nameFilter {
				continue
			}
			if svmFilter != "" && v.SVMName != svmFilter {
				continue
			}
			if stateFilter != "" && v.State != stateFilter {
				continue
			}
			records = append(records, formatONTAPVolume(v))
		}
		t.mu.Unlock()

		writeJSON(w, http.StatusOK, map[string]any{
			"records":     records,
			"num_records": len(records),
			"_links": map[string]any{
				"self": map[string]any{"href": "/api/storage/volumes"},
			},
		})

	case http.MethodPost:
		var req struct {
			Name       string `json:"name"`
			Size       int64  `json:"size"`
			State      string `json:"state"`
			Style      string `json:"style"`
			SVM        struct {
				Name string `json:"name"`
				UUID string `json:"uuid"`
			} `json:"svm"`
			Aggregates []struct {
				Name string `json:"name"`
			} `json:"aggregates"`
			NAS struct {
				Path         string `json:"path"`
				ExportPolicy struct {
					Name string `json:"name"`
				} `json:"export_policy"`
			} `json:"nas"`
			SnapshotPolicy struct {
				Name string `json:"name"`
			} `json:"snapshot_policy"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeONTAPError(w, http.StatusBadRequest, "2", "invalid JSON request body")
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		if req.Name == "" {
			writeONTAPError(w, http.StatusBadRequest, "2", "missing required field: name")
			return
		}

		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		for _, existing := range st.ONTAP.Volumes {
			if existing.Name == req.Name {
				t.mu.Unlock()
				writeONTAPError(w, http.StatusConflict, "917504", "duplicate volume name: "+req.Name)
				return
			}
		}
		svmName := req.SVM.Name
		svmUUID := req.SVM.UUID
		if svmName == "" && svmUUID == "" && len(st.ONTAP.SVMs) > 0 {
			svmName = st.ONTAP.SVMs[0].Name
			svmUUID = st.ONTAP.SVMs[0].UUID
		} else {
			for _, s := range st.ONTAP.SVMs {
				if (svmName != "" && s.Name == svmName) || (svmUUID != "" && s.UUID == svmUUID) {
					svmName = s.Name
					svmUUID = s.UUID
					break
				}
			}
		}
		aggr := "aggr1_nvme"
		if len(req.Aggregates) > 0 && req.Aggregates[0].Name != "" {
			aggr = req.Aggregates[0].Name
		}
		size := req.Size
		if size <= 0 {
			size = 100 * 1024 * 1024 * 1024 // 100 GiB default
		}
		state := req.State
		if state == "" {
			state = "online"
		}
		style := req.Style
		if style == "" {
			style = "flexvol"
		}
		nasPath := req.NAS.Path
		if nasPath == "" {
			nasPath = "/" + req.Name
		}
		exportPol := req.NAS.ExportPolicy.Name
		if exportPol == "" {
			exportPol = "default"
		}
		snapPol := req.SnapshotPolicy.Name
		if snapPol == "" {
			snapPol = "default"
		}

		vol := ONTAPVolume{
			UUID:           deterministicUUID(fmt.Sprintf("%s:vol:%s:%d", t.id, req.Name, time.Now().UTC().UnixNano())),
			Name:           req.Name,
			SVMUUID:        svmUUID,
			SVMName:        svmName,
			Aggregate:      aggr,
			State:          state,
			Style:          style,
			SizeBytes:      size,
			UsedBytes:      0,
			NASPath:        nasPath,
			ExportPolicy:   exportPol,
			SnapshotPolicy: snapPol,
			CreateTime:     time.Now().UTC().Format(time.RFC3339),
			Snapshots:      []ONTAPSnapshot{},
		}
		st.ONTAP.Volumes = append(st.ONTAP.Volumes, vol)
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "ontap_rest", fmt.Sprintf("ONTAP volume created: %s (%s)", vol.Name, vol.UUID), map[string]any{
			"volume_uuid": vol.UUID,
			"volume_name": vol.Name,
			"svm":         vol.SVMName,
			"size_bytes":  vol.SizeBytes,
			"remote_addr": r.RemoteAddr,
		})
		writeJSON(w, http.StatusCreated, formatONTAPVolume(vol))

	default:
		writeONTAPError(w, http.StatusMethodNotAllowed, "4", "method not allowed")
	}
}

func (t *Twin) handleONTAPVolumeSubpath(w http.ResponseWriter, r *http.Request, subpath string) {
	parts := strings.Split(subpath, "/")
	volUUID := parts[0]

	// /api/storage/volumes/{uuid}
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.mu.Lock()
			st := t.loadStateLocked(r.Context())
			idx := findONTAPVolumeIndex(st.ONTAP.Volumes, volUUID)
			if idx < 0 {
				t.mu.Unlock()
				writeONTAPError(w, http.StatusNotFound, "4", "volume not found: "+volUUID)
				return
			}
			vol := st.ONTAP.Volumes[idx]
			t.mu.Unlock()
			writeJSON(w, http.StatusOK, formatONTAPVolume(vol))

		case http.MethodDelete:
			t.mu.Lock()
			st := t.loadStateLocked(r.Context())
			idx := findONTAPVolumeIndex(st.ONTAP.Volumes, volUUID)
			if idx < 0 {
				t.mu.Unlock()
				writeONTAPError(w, http.StatusNotFound, "4", "volume not found: "+volUUID)
				return
			}
			vol := st.ONTAP.Volumes[idx]
			st.ONTAP.Volumes = append(st.ONTAP.Volumes[:idx], st.ONTAP.Volumes[idx+1:]...)
			_ = t.saveStateLocked(r.Context(), st)
			t.mu.Unlock()

			t.emitEvent("security", "warn", "ontap_rest", fmt.Sprintf("ONTAP volume deleted: %s (%s)", vol.Name, vol.UUID), map[string]any{
				"volume_uuid": vol.UUID,
				"volume_name": vol.Name,
				"remote_addr": r.RemoteAddr,
			})
			writeJSON(w, http.StatusOK, map[string]any{
				"job": map[string]any{
					"uuid":    deterministicUUID(t.id + ":job:delvol:" + vol.UUID),
					"state":   "success",
					"message": "Deleted volume " + vol.Name,
				},
			})

		default:
			writeONTAPError(w, http.StatusMethodNotAllowed, "4", "method not allowed")
		}
		return
	}

	// /api/storage/volumes/{uuid}/snapshots[/{snap_uuid}]
	if parts[1] != "snapshots" {
		writeONTAPError(w, http.StatusNotFound, "4", "unsupported volume sub-resource: "+parts[1])
		return
	}

	if len(parts) == 2 {
		switch r.Method {
		case http.MethodGet:
			t.mu.Lock()
			st := t.loadStateLocked(r.Context())
			idx := findONTAPVolumeIndex(st.ONTAP.Volumes, volUUID)
			if idx < 0 {
				t.mu.Unlock()
				writeONTAPError(w, http.StatusNotFound, "4", "volume not found: "+volUUID)
				return
			}
			vol := st.ONTAP.Volumes[idx]
			records := make([]map[string]any, 0, len(vol.Snapshots))
			for _, sn := range vol.Snapshots {
				records = append(records, formatONTAPSnapshot(vol, sn))
			}
			t.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"records":     records,
				"num_records": len(records),
			})

		case http.MethodPost:
			var req struct {
				Name           string `json:"name"`
				Comment        string `json:"comment"`
				SnapLockExpiry string `json:"snaplock_expiry_time"`
				Immutable      bool   `json:"immutable"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeONTAPError(w, http.StatusBadRequest, "2", "invalid JSON request body")
				return
			}
			req.Name = strings.TrimSpace(req.Name)
			if req.Name == "" {
				writeONTAPError(w, http.StatusBadRequest, "2", "missing required field: name")
				return
			}

			t.mu.Lock()
			st := t.loadStateLocked(r.Context())
			idx := findONTAPVolumeIndex(st.ONTAP.Volumes, volUUID)
			if idx < 0 {
				t.mu.Unlock()
				writeONTAPError(w, http.StatusNotFound, "4", "volume not found: "+volUUID)
				return
			}
			for _, existing := range st.ONTAP.Volumes[idx].Snapshots {
				if existing.Name == req.Name {
					t.mu.Unlock()
					writeONTAPError(w, http.StatusConflict, "1638555", "snapshot already exists: "+req.Name)
					return
				}
			}
			snap := ONTAPSnapshot{
				UUID:           deterministicUUID(fmt.Sprintf("%s:snap:%s:%s:%d", t.id, volUUID, req.Name, time.Now().UTC().UnixNano())),
				Name:           req.Name,
				CreateTime:     time.Now().UTC().Format(time.RFC3339),
				SizeBytes:      256 * 1024 * 1024,
				Comment:        req.Comment,
				Immutable:      req.Immutable || req.SnapLockExpiry != "",
				SnapLockExpiry: req.SnapLockExpiry,
			}
			st.ONTAP.Volumes[idx].Snapshots = append(st.ONTAP.Volumes[idx].Snapshots, snap)
			vol := st.ONTAP.Volumes[idx]
			_ = t.saveStateLocked(r.Context(), st)
			t.mu.Unlock()

			t.emitEvent("audit", "info", "ontap_rest", fmt.Sprintf("ONTAP snapshot created: %s on %s", snap.Name, vol.Name), map[string]any{
				"volume_uuid":   vol.UUID,
				"volume_name":   vol.Name,
				"snapshot_uuid": snap.UUID,
				"snapshot_name": snap.Name,
				"remote_addr":   r.RemoteAddr,
			})
			writeJSON(w, http.StatusCreated, formatONTAPSnapshot(vol, snap))

		default:
			writeONTAPError(w, http.StatusMethodNotAllowed, "4", "method not allowed")
		}
		return
	}

	if len(parts) == 3 {
		snapID := parts[2]
		switch r.Method {
		case http.MethodGet:
			t.mu.Lock()
			st := t.loadStateLocked(r.Context())
			vIdx := findONTAPVolumeIndex(st.ONTAP.Volumes, volUUID)
			if vIdx < 0 {
				t.mu.Unlock()
				writeONTAPError(w, http.StatusNotFound, "4", "volume not found: "+volUUID)
				return
			}
			vol := st.ONTAP.Volumes[vIdx]
			sIdx := findONTAPSnapshotIndex(vol.Snapshots, snapID)
			if sIdx < 0 {
				t.mu.Unlock()
				writeONTAPError(w, http.StatusNotFound, "4", "snapshot not found: "+snapID)
				return
			}
			snap := vol.Snapshots[sIdx]
			t.mu.Unlock()
			writeJSON(w, http.StatusOK, formatONTAPSnapshot(vol, snap))

		case http.MethodDelete:
			t.mu.Lock()
			st := t.loadStateLocked(r.Context())
			vIdx := findONTAPVolumeIndex(st.ONTAP.Volumes, volUUID)
			if vIdx < 0 {
				t.mu.Unlock()
				writeONTAPError(w, http.StatusNotFound, "4", "volume not found: "+volUUID)
				return
			}
			vol := st.ONTAP.Volumes[vIdx]
			sIdx := findONTAPSnapshotIndex(vol.Snapshots, snapID)
			if sIdx < 0 {
				t.mu.Unlock()
				writeONTAPError(w, http.StatusNotFound, "4", "snapshot not found: "+snapID)
				return
			}
			snap := vol.Snapshots[sIdx]
			if snap.Immutable {
				t.mu.Unlock()
				t.emitEvent("security", "critical", "ontap_rest",
					fmt.Sprintf("Blocked deletion attempt on SnapLock immutable snapshot %s (%s) on volume %s", snap.Name, snap.UUID, vol.Name),
					map[string]any{
						"volume_uuid":     vol.UUID,
						"volume_name":     vol.Name,
						"snapshot_uuid":   snap.UUID,
						"snapshot_name":   snap.Name,
						"snaplock_expiry": snap.SnapLockExpiry,
						"remote_addr":     r.RemoteAddr,
					})
				writeONTAPError(w, http.StatusForbidden, "1638620", "snapshot is protected by SnapLock immutability lock")
				return
			}
			st.ONTAP.Volumes[vIdx].Snapshots = append(vol.Snapshots[:sIdx], vol.Snapshots[sIdx+1:]...)
			_ = t.saveStateLocked(r.Context(), st)
			t.mu.Unlock()

			t.emitEvent("security", "warn", "ontap_rest", fmt.Sprintf("ONTAP snapshot deleted: %s on %s", snap.Name, vol.Name), map[string]any{
				"volume_uuid":   vol.UUID,
				"volume_name":   vol.Name,
				"snapshot_uuid": snap.UUID,
				"snapshot_name": snap.Name,
				"remote_addr":   r.RemoteAddr,
			})
			writeJSON(w, http.StatusOK, map[string]any{
				"deleted":       true,
				"volume_uuid":   vol.UUID,
				"snapshot_uuid": snap.UUID,
				"snapshot_name": snap.Name,
			})

		default:
			writeONTAPError(w, http.StatusMethodNotAllowed, "4", "method not allowed")
		}
		return
	}

	writeONTAPError(w, http.StatusNotFound, "4", "entry doesn't exist")
}

func (t *Twin) handleONTAPSVMs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeONTAPError(w, http.StatusMethodNotAllowed, "4", "method not allowed")
		return
	}
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	records := make([]map[string]any, 0, len(st.ONTAP.SVMs))
	for _, svm := range st.ONTAP.SVMs {
		aggrs := make([]map[string]any, 0, len(svm.Aggregates))
		for _, a := range svm.Aggregates {
			aggrs = append(aggrs, map[string]any{"name": a})
		}
		records = append(records, map[string]any{
			"uuid":       svm.UUID,
			"name":       svm.Name,
			"state":      svm.State,
			"subtype":    svm.Subtype,
			"aggregates": aggrs,
			"cifs":       map[string]any{"enabled": svm.CIFSEnabled},
			"nfs":        map[string]any{"enabled": svm.NFSEnabled},
			"ip_interfaces": []map[string]any{
				{"name": svm.Name + "_lif1", "ip": map[string]any{"address": svm.IPAddress}},
			},
			"_links": map[string]any{
				"self": map[string]any{"href": "/api/svm/svms/" + svm.UUID},
			},
		})
	}
	t.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"records":     records,
		"num_records": len(records),
	})
}

func (t *Twin) handleONTAPCIFSShares(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeONTAPError(w, http.StatusMethodNotAllowed, "4", "method not allowed")
		return
	}
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	records := make([]map[string]any, 0, len(st.ONTAP.CIFSShares))
	for _, sh := range st.ONTAP.CIFSShares {
		records = append(records, map[string]any{
			"name":       sh.Name,
			"path":       sh.Path,
			"comment":    sh.Comment,
			"properties": sh.Properties,
			"svm": map[string]any{
				"uuid": sh.SVMUUID,
				"name": sh.SVMName,
			},
			"acls": []map[string]any{
				{"user_or_group": "Everyone", "permission": "full_control", "type": "windows"},
			},
		})
	}
	t.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"records":     records,
		"num_records": len(records),
	})
}

func (t *Twin) handleONTAPExportPolicies(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeONTAPError(w, http.StatusMethodNotAllowed, "4", "method not allowed")
		return
	}
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	records := make([]map[string]any, 0, len(st.ONTAP.ExportPolicies))
	for _, ep := range st.ONTAP.ExportPolicies {
		rules := make([]map[string]any, 0, len(ep.Rules))
		for _, rule := range ep.Rules {
			clients := make([]map[string]any, 0, len(rule.Clients))
			for _, c := range rule.Clients {
				clients = append(clients, map[string]any{"match": c})
			}
			rules = append(rules, map[string]any{
				"index":     rule.Index,
				"clients":   clients,
				"protocols": rule.Protocols,
				"ro_rule":   rule.RoRule,
				"rw_rule":   rule.RwRule,
				"superuser": rule.Superuser,
			})
		}
		records = append(records, map[string]any{
			"id":    ep.ID,
			"name":  ep.Name,
			"svm":   map[string]any{"uuid": ep.SVMUUID, "name": ep.SVMName},
			"rules": rules,
		})
	}
	t.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"records":     records,
		"num_records": len(records),
	})
}

func findONTAPVolumeIndex(vols []ONTAPVolume, uuidOrName string) int {
	for i, v := range vols {
		if v.UUID == uuidOrName || v.Name == uuidOrName {
			return i
		}
	}
	return -1
}

func findONTAPSnapshotIndex(snaps []ONTAPSnapshot, uuidOrName string) int {
	for i, sn := range snaps {
		if sn.UUID == uuidOrName || sn.Name == uuidOrName {
			return i
		}
	}
	return -1
}

func formatONTAPVolume(v ONTAPVolume) map[string]any {
	avail := v.SizeBytes - v.UsedBytes
	if avail < 0 {
		avail = 0
	}
	return map[string]any{
		"uuid":        v.UUID,
		"name":        v.Name,
		"state":       v.State,
		"style":       v.Style,
		"size":        v.SizeBytes,
		"create_time": v.CreateTime,
		"svm": map[string]any{
			"uuid": v.SVMUUID,
			"name": v.SVMName,
		},
		"aggregates": []map[string]any{
			{"name": v.Aggregate},
		},
		"space": map[string]any{
			"size":      v.SizeBytes,
			"used":      v.UsedBytes,
			"available": avail,
		},
		"nas": map[string]any{
			"path":          v.NASPath,
			"export_policy": map[string]any{"name": v.ExportPolicy},
		},
		"snapshot_policy": map[string]any{"name": v.SnapshotPolicy},
		"snapshot_count":  len(v.Snapshots),
		"_links": map[string]any{
			"self": map[string]any{"href": "/api/storage/volumes/" + v.UUID},
		},
	}
}

func formatONTAPSnapshot(v ONTAPVolume, sn ONTAPSnapshot) map[string]any {
	m := map[string]any{
		"uuid":        sn.UUID,
		"name":        sn.Name,
		"create_time": sn.CreateTime,
		"size":        sn.SizeBytes,
		"comment":     sn.Comment,
		"immutable":   sn.Immutable,
		"volume": map[string]any{
			"uuid": v.UUID,
			"name": v.Name,
		},
		"svm": map[string]any{
			"uuid": v.SVMUUID,
			"name": v.SVMName,
		},
		"_links": map[string]any{
			"self": map[string]any{"href": "/api/storage/volumes/" + v.UUID + "/snapshots/" + sn.UUID},
		},
	}
	if sn.SnapLockExpiry != "" {
		m["snaplock_expiry_time"] = sn.SnapLockExpiry
	}
	return m
}

func writeONTAPError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"message": msg,
			"code":    code,
		},
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

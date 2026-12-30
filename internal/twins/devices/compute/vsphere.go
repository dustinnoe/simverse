package compute

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func (t *Twin) handleVSphereHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "" {
		path = "/"
	}

	// Unauthenticated vSphere / ESXi SDK version discovery XML.
	if path == "/sdk/vimServiceVersions.xml" && r.Method == http.MethodGet {
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		t.mu.Unlock()
		ver := st.ProductVersion
		if strings.Count(ver, ".") == 2 {
			ver += ".0"
		}
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<namespaces version="1.0">
  <namespace>
    <name>urn:vim25</name>
    <version>%s</version>
    <priorVersions>
      <version>7.0.3.0</version>
      <version>7.0.2.0</version>
      <version>7.0.0.0</version>
    </priorVersions>
  </namespace>
</namespaces>
`, ver)
		return
	}

	if path == "/" && r.Method == http.MethodGet {
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"product": "VMware vCenter Server",
			"version": st.ProductVersion,
			"build":   st.Build,
			"api":     "/api/session",
		})
		return
	}

	// Session lifecycle endpoints.
	if path == "/api/session" {
		switch r.Method {
		case http.MethodPost:
			t.handleVSphereSessionCreate(w, r)
		case http.MethodGet:
			t.handleVSphereSessionGet(w, r)
		case http.MethodDelete:
			t.handleVSphereSessionDelete(w, r)
		default:
			writeVSphereError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		}
		return
	}

	// All /api/vcenter/* endpoints require a valid vmware-api-session-id header.
	if strings.HasPrefix(path, "/api/vcenter") {
		sess, ok := t.authenticateVSphereSession(r)
		if !ok {
			t.emitTelemetry("auth", "warn", "vsphere",
				fmt.Sprintf("VMware vSphere API unauthorized request to %s %s", r.Method, r.URL.Path),
				map[string]any{"method": r.Method, "path": r.URL.Path, "remote_addr": r.RemoteAddr})
			writeVSphereError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "This method requires authentication.")
			return
		}

		rest := strings.TrimPrefix(path, "/api/vcenter")
		switch {
		case rest == "/vm" && r.Method == http.MethodGet:
			t.handleVSphereListVMs(w, r)
		case strings.HasPrefix(rest, "/vm/"):
			t.handleVSphereVMSubpath(w, r, strings.TrimPrefix(rest, "/vm/"), sess.User)
		case rest == "/host" && r.Method == http.MethodGet:
			t.handleVSphereListHosts(w, r)
		case rest == "/datastore" && r.Method == http.MethodGet:
			t.handleVSphereListDatastores(w, r)
		case rest == "/network" && r.Method == http.MethodGet:
			t.handleVSphereListNetworks(w, r)
		default:
			writeVSphereError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Endpoint %s not found", path))
		}
		return
	}

	writeVSphereError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Path %s not found", path))
}

func (t *Twin) handleVSphereSessionCreate(w http.ResponseWriter, r *http.Request) {
	user, pass, ok := r.BasicAuth()
	if !ok {
		t.emitTelemetry("auth", "warn", "vsphere",
			"VMware vSphere session login missing Basic Auth credentials",
			map[string]any{"remote_addr": r.RemoteAddr})
		w.Header().Set("WWW-Authenticate", `Basic realm="VMware vCenter"`)
		writeVSphereError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "Basic authentication required.")
		return
	}

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	acc, valid := st.authenticateAccount(user, pass)
	if !valid {
		t.mu.Unlock()
		t.emitTelemetry("auth", "warn", "vsphere",
			fmt.Sprintf("VMware vSphere session login failed for user %q", user),
			map[string]any{"user": user, "remote_addr": r.RemoteAddr})
		writeVSphereError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "Invalid credentials.")
		return
	}

	now := time.Now().UTC().Format(time.RFC3339)
	token := randomToken(16)
	st.VSphereSessions = append(st.VSphereSessions, VSphereSession{
		ID:               token,
		User:             acc.UserName,
		CreatedTime:      now,
		LastAccessedTime: now,
	})
	err := t.saveStateLocked(r.Context(), st)
	t.mu.Unlock()
	if err != nil {
		writeVSphereError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	t.emitTelemetry("auth", "info", "vsphere",
		fmt.Sprintf("VMware vSphere session created for user %q", acc.UserName),
		map[string]any{"user": acc.UserName, "remote_addr": r.RemoteAddr})

	w.Header().Set("vmware-api-session-id", token)
	writeJSON(w, http.StatusCreated, token)
}

func (t *Twin) handleVSphereSessionGet(w http.ResponseWriter, r *http.Request) {
	sess, ok := t.authenticateVSphereSession(r)
	if !ok {
		writeVSphereError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "Invalid or missing session ID.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":               sess.User,
		"created_time":       sess.CreatedTime,
		"last_accessed_time": sess.LastAccessedTime,
	})
}

func (t *Twin) handleVSphereSessionDelete(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.Header.Get("vmware-api-session-id"))
	if token == "" {
		writeVSphereError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "Missing vmware-api-session-id header.")
		return
	}

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	foundIdx := -1
	var user string
	for i, s := range st.VSphereSessions {
		if s.ID == token {
			foundIdx = i
			user = s.User
			break
		}
	}
	if foundIdx < 0 {
		t.mu.Unlock()
		writeVSphereError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "Invalid session ID.")
		return
	}
	st.VSphereSessions = append(st.VSphereSessions[:foundIdx], st.VSphereSessions[foundIdx+1:]...)
	err := t.saveStateLocked(r.Context(), st)
	t.mu.Unlock()
	if err != nil {
		writeVSphereError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", err.Error())
		return
	}

	t.emitTelemetry("auth", "info", "vsphere",
		fmt.Sprintf("VMware vSphere session deleted for user %q", user),
		map[string]any{"user": user})
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) authenticateVSphereSession(r *http.Request) (VSphereSession, bool) {
	token := strings.TrimSpace(r.Header.Get("vmware-api-session-id"))
	if token == "" {
		return VSphereSession{}, false
	}
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()
	for _, s := range st.VSphereSessions {
		if s.ID == token {
			return s, true
		}
	}
	return VSphereSession{}, false
}

func (t *Twin) handleVSphereListVMs(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	qPower := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("power_states")))
	qName := strings.TrimSpace(r.URL.Query().Get("names"))

	out := make([]map[string]any, 0, len(st.VSphereVMs))
	for _, vm := range st.VSphereVMs {
		if qPower != "" && vm.PowerState != qPower {
			continue
		}
		if qName != "" && vm.Name != qName {
			continue
		}
		out = append(out, map[string]any{
			"vm":              vm.VM,
			"name":            vm.Name,
			"power_state":     vm.PowerState,
			"cpu_count":       vm.CPUCount,
			"memory_size_MiB": vm.MemorySizeMiB,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (t *Twin) handleVSphereVMSubpath(w http.ResponseWriter, r *http.Request, subpath, actor string) {
	parts := strings.Split(subpath, "/")
	vmID := parts[0]

	if len(parts) == 1 && r.Method == http.MethodGet {
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		t.mu.Unlock()
		for _, vm := range st.VSphereVMs {
			if vm.VM == vmID {
				writeJSON(w, http.StatusOK, map[string]any{
					"vm":          vm.VM,
					"name":        vm.Name,
					"guest_OS":    vm.GuestOS,
					"power_state": vm.PowerState,
					"cpu": map[string]any{
						"count":                 vm.CPUCount,
						"cores_per_socket":      1,
						"hot_add_enabled":       false,
						"hot_remove_enabled":    false,
					},
					"memory": map[string]any{
						"size_MiB":        vm.MemorySizeMiB,
						"hot_add_enabled": false,
					},
					"hardware": map[string]any{
						"version":        vm.HardwareVersion,
						"upgrade_policy": "NEVER",
					},
					"host":       vm.Host,
					"datastore":  vm.Datastore,
					"network":    vm.Network,
					"ip_address": vm.IPAddress,
				})
				return
			}
		}
		writeVSphereError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("VM %q not found", vmID))
		return
	}

	if len(parts) == 2 && parts[1] == "power" && r.Method == http.MethodGet {
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		t.mu.Unlock()
		for _, vm := range st.VSphereVMs {
			if vm.VM == vmID {
				writeJSON(w, http.StatusOK, map[string]any{"state": vm.PowerState})
				return
			}
		}
		writeVSphereError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("VM %q not found", vmID))
		return
	}

	if len(parts) == 3 && parts[1] == "power" && r.Method == http.MethodPost {
		action := strings.ToLower(parts[2])
		_, err := t.applyVSphereVMPower(r.Context(), vmID, action, "vsphere", actor)
		if err != nil {
			if strings.Contains(err.Error(), "not found") {
				writeVSphereError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
				return
			}
			writeVSphereError(w, http.StatusBadRequest, "INVALID_ARGUMENT", err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	writeVSphereError(w, http.StatusNotFound, "NOT_FOUND", fmt.Sprintf("Unsupported VM endpoint %q", r.URL.Path))
}

func (t *Twin) applyVSphereVMPower(ctx context.Context, vmKey, action, protocol, actor string) (VSphereVM, error) {
	var targetState string
	severity := "info"
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "start", "on":
		targetState = "POWERED_ON"
		severity = "info"
	case "stop", "off":
		targetState = "POWERED_OFF"
		severity = "warn"
	case "reset":
		targetState = "POWERED_ON"
		severity = "warn"
	case "suspend":
		targetState = "SUSPENDED"
		severity = "info"
	default:
		return VSphereVM{}, fmt.Errorf("unsupported VM power action %q", action)
	}

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	idx := -1
	for i, vm := range st.VSphereVMs {
		if vm.VM == vmKey || fmt.Sprintf("%d", vm.Vmid) == vmKey || vm.Name == vmKey {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.mu.Unlock()
		return VSphereVM{}, fmt.Errorf("VM %q not found", vmKey)
	}

	prevState := st.VSphereVMs[idx].PowerState
	st.VSphereVMs[idx].PowerState = targetState
	if strings.ToLower(strings.TrimSpace(action)) == "reset" {
		st.VSphereVMs[idx].ResetCount++
	}
	updated := st.VSphereVMs[idx]
	err := t.saveStateLocked(ctx, st)
	t.mu.Unlock()
	if err != nil {
		return VSphereVM{}, err
	}

	t.emitTelemetry("audit", severity, protocol,
		fmt.Sprintf("vSphere VM %s (%s) power action %s by %s (%s -> %s)",
			updated.VM, updated.Name, action, actor, prevState, targetState),
		map[string]any{
			"vm":                   updated.VM,
			"name":                 updated.Name,
			"action":               action,
			"previous_power_state": prevState,
			"power_state":          targetState,
			"actor":                actor,
		})
	return updated, nil
}

func (t *Twin) handleVSphereListHosts(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()
	writeJSON(w, http.StatusOK, st.VSphereHosts)
}

func (t *Twin) handleVSphereListDatastores(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()
	writeJSON(w, http.StatusOK, st.VSphereDatastores)
}

func (t *Twin) handleVSphereListNetworks(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()
	writeJSON(w, http.StatusOK, st.VSphereNetworks)
}

func writeVSphereError(w http.ResponseWriter, status int, errType, msg string) {
	writeJSON(w, status, map[string]any{
		"error_type": errType,
		"messages": []map[string]any{
			{
				"id":              "com.vmware.vapi.std.errors." + strings.ToLower(errType),
				"default_message": msg,
			},
		},
	})
}

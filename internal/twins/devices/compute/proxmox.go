package compute

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (t *Twin) handleProxmoxHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "" {
		path = "/"
	}

	if path == "/" && r.Method == http.MethodGet {
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"product": "Proxmox Virtual Environment",
			"version": st.ProductVersion,
			"api":     "/api2/json/access/ticket",
		})
		return
	}

	if path == "/api2/json/access/ticket" && r.Method == http.MethodPost {
		t.handleProxmoxTicketCreate(w, r)
		return
	}

	if !strings.HasPrefix(path, "/api2/json") {
		writeJSON(w, http.StatusNotFound, map[string]any{"data": nil, "message": "not found"})
		return
	}

	actor, ok := t.authenticateProxmox(r)
	if !ok {
		t.emitTelemetry("auth", "warn", "proxmox",
			fmt.Sprintf("Proxmox VE API unauthorized request to %s %s", r.Method, r.URL.Path),
			map[string]any{"method": r.Method, "path": r.URL.Path, "remote_addr": r.RemoteAddr})
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"data":    nil,
			"message": "authentication failure",
		})
		return
	}

	rest := strings.TrimPrefix(path, "/api2/json")
	switch {
	case rest == "/version" && r.Method == http.MethodGet:
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		t.mu.Unlock()
		release := st.ProductVersion
		if parts := strings.Split(release, "."); len(parts) >= 2 {
			release = parts[0] + "." + parts[1]
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"version": st.ProductVersion,
				"release": release,
				"repoid":  st.Build,
			},
		})

	case rest == "/nodes" && r.Method == http.MethodGet:
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		t.mu.Unlock()
		nodes := make([]map[string]any, 0, len(st.ProxmoxNodes))
		for _, n := range st.ProxmoxNodes {
			nodes = append(nodes, map[string]any{
				"id":      "node/" + n.Node,
				"node":    n.Node,
				"type":    "node",
				"status":  n.Status,
				"cpu":     n.CPU,
				"maxcpu":  n.MaxCPU,
				"mem":     n.Mem,
				"maxmem":  n.MaxMem,
				"disk":    n.Disk,
				"maxdisk": n.MaxDisk,
				"uptime":  n.Uptime,
				"level":   "",
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": nodes})

	case strings.HasPrefix(rest, "/nodes/"):
		t.handleProxmoxNodesSubpath(w, r, strings.TrimPrefix(rest, "/nodes/"), actor)

	case rest == "/cluster/resources" && r.Method == http.MethodGet:
		t.handleProxmoxClusterResources(w, r)

	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"data": nil, "message": "not implemented"})
	}
}

func (t *Twin) handleProxmoxTicketCreate(w http.ResponseWriter, r *http.Request) {
	var username, password, realm string
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
			Realm    string `json:"realm"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		username, password, realm = body.Username, body.Password, body.Realm
	} else {
		_ = r.ParseForm()
		username = r.FormValue("username")
		password = r.FormValue("password")
		realm = r.FormValue("realm")
	}

	username = strings.TrimSpace(username)
	if realm != "" && !strings.Contains(username, "@") {
		username = username + "@" + strings.TrimSpace(realm)
	}

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	matchedUser := ""
	if acc, ok := st.authenticateAccount(username, password); ok {
		matchedUser = acc.UserName
	} else if !strings.Contains(username, "@") {
		if acc, ok := st.authenticateAccount(username+"@pam", password); ok {
			matchedUser = acc.UserName
		}
	} else if strings.HasSuffix(username, "@pam") {
		baseUser := strings.TrimSuffix(username, "@pam")
		if _, ok := st.authenticateAccount(baseUser, password); ok {
			matchedUser = username
		}
	}

	if matchedUser == "" {
		t.mu.Unlock()
		t.emitTelemetry("auth", "warn", "proxmox",
			fmt.Sprintf("Proxmox VE ticket login failed for user %q", username),
			map[string]any{"user": username, "remote_addr": r.RemoteAddr})
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"data":    nil,
			"message": "authentication failure",
		})
		return
	}

	if !strings.Contains(matchedUser, "@") {
		matchedUser += "@pam"
	}
	now := time.Now().UTC()
	ticket := fmt.Sprintf("PVE:%s:%X::%s", matchedUser, now.Unix(), randomToken(16))
	csrf := fmt.Sprintf("%X:%s", now.Unix(), randomToken(12))

	st.ProxmoxTickets = append(st.ProxmoxTickets, ProxmoxTicket{
		Ticket:    ticket,
		CSRFToken: csrf,
		Username:  matchedUser,
		CreatedAt: now.Format(time.RFC3339),
	})
	err := t.saveStateLocked(r.Context(), st)
	t.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"data": nil, "message": err.Error()})
		return
	}

	t.emitTelemetry("auth", "info", "proxmox",
		fmt.Sprintf("Proxmox VE ticket issued for user %q", matchedUser),
		map[string]any{"user": matchedUser, "remote_addr": r.RemoteAddr})

	http.SetCookie(w, &http.Cookie{
		Name:     "PVEAuthCookie",
		Value:    ticket,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"username":            matchedUser,
			"ticket":              ticket,
			"CSRFPreventionToken": csrf,
		},
	})
}

func (t *Twin) authenticateProxmox(r *http.Request) (string, bool) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	// Check PVEAPIToken header if configured.
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(authHdr, "PVEAPIToken=") {
		tok := strings.TrimPrefix(authHdr, "PVEAPIToken=")
		if st.ProxmoxAPIToken != "" && tok == st.ProxmoxAPIToken {
			return "api-token", true
		}
		return "", false
	}

	var ticket string
	if c, err := r.Cookie("PVEAuthCookie"); err == nil && c.Value != "" {
		ticket = c.Value
	} else if strings.HasPrefix(authHdr, "PVEAuthCookie=") {
		ticket = strings.TrimPrefix(authHdr, "PVEAuthCookie=")
	}
	if ticket == "" {
		return "", false
	}

	for _, pt := range st.ProxmoxTickets {
		if pt.Ticket == ticket {
			// Enforce CSRFPreventionToken on state-changing requests authenticated via cookie.
			if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete {
				csrf := strings.TrimSpace(r.Header.Get("CSRFPreventionToken"))
				if csrf != pt.CSRFToken {
					return "", false
				}
			}
			return pt.Username, true
		}
	}
	return "", false
}

func (t *Twin) handleProxmoxNodesSubpath(w http.ResponseWriter, r *http.Request, subpath, actor string) {
	parts := strings.Split(subpath, "/")
	if len(parts) < 2 {
		writeJSON(w, http.StatusNotFound, map[string]any{"data": nil, "message": "not found"})
		return
	}
	nodeName := parts[0]

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	nodeExists := false
	for _, n := range st.ProxmoxNodes {
		if n.Node == nodeName {
			nodeExists = true
			break
		}
	}
	if !nodeExists {
		writeJSON(w, http.StatusNotFound, map[string]any{"data": nil, "message": fmt.Sprintf("node %q not found", nodeName)})
		return
	}

	if parts[1] != "qemu" {
		writeJSON(w, http.StatusNotFound, map[string]any{"data": nil, "message": "not found"})
		return
	}

	// GET /api2/json/nodes/{node}/qemu
	if len(parts) == 2 && r.Method == http.MethodGet {
		out := make([]map[string]any, 0)
		for _, vm := range st.ProxmoxVMs {
			if vm.Node != nodeName {
				continue
			}
			out = append(out, proxmoxVMMap(vm))
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": out})
		return
	}

	// /api2/json/nodes/{node}/qemu/{vmid}/status/{action}
	if len(parts) == 5 && parts[3] == "status" {
		vmid, err := strconv.Atoi(parts[2])
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"data": nil, "message": "invalid vmid"})
			return
		}
		action := strings.ToLower(parts[4])

		if action == "current" && r.Method == http.MethodGet {
			for _, vm := range st.ProxmoxVMs {
				if vm.Node == nodeName && vm.VMID == vmid {
					writeJSON(w, http.StatusOK, map[string]any{"data": proxmoxVMMap(vm)})
					return
				}
			}
			writeJSON(w, http.StatusNotFound, map[string]any{"data": nil, "message": fmt.Sprintf("VM %d not found", vmid)})
			return
		}

		if r.Method == http.MethodPost {
			upid, _, err := t.applyProxmoxVMPower(r.Context(), nodeName, vmid, action, "proxmox", actor)
			if err != nil {
				if strings.Contains(err.Error(), "not found") {
					writeJSON(w, http.StatusNotFound, map[string]any{"data": nil, "message": err.Error()})
					return
				}
				writeJSON(w, http.StatusBadRequest, map[string]any{"data": nil, "message": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"data": upid})
			return
		}
	}

	writeJSON(w, http.StatusNotFound, map[string]any{"data": nil, "message": "not found"})
}

func (t *Twin) applyProxmoxVMPower(ctx context.Context, nodeName string, vmid int, action, protocol, actor string) (string, ProxmoxVM, error) {
	act := strings.ToLower(strings.TrimSpace(action))
	var targetStatus string
	severity := "info"
	taskName := ""
	switch act {
	case "start":
		targetStatus = "running"
		severity = "info"
		taskName = "qmstart"
	case "stop":
		targetStatus = "stopped"
		severity = "warn"
		taskName = "qmstop"
	case "reboot":
		targetStatus = "running"
		severity = "warn"
		taskName = "qmreboot"
	default:
		return "", ProxmoxVM{}, fmt.Errorf("unsupported Proxmox VM action %q", action)
	}

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	idx := -1
	for i, vm := range st.ProxmoxVMs {
		if vm.VMID == vmid && (nodeName == "" || vm.Node == nodeName) {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.mu.Unlock()
		return "", ProxmoxVM{}, fmt.Errorf("QEMU VM %d not found", vmid)
	}

	prevStatus := st.ProxmoxVMs[idx].Status
	st.ProxmoxVMs[idx].Status = targetStatus
	if targetStatus == "running" {
		if st.ProxmoxVMs[idx].PID == 0 {
			st.ProxmoxVMs[idx].PID = 14000 + vmid
		}
		if st.ProxmoxVMs[idx].Mem == 0 {
			st.ProxmoxVMs[idx].Mem = st.ProxmoxVMs[idx].MaxMem / 2
		}
		if st.ProxmoxVMs[idx].Uptime == 0 {
			st.ProxmoxVMs[idx].Uptime = 1
		}
		if act == "reboot" {
			st.ProxmoxVMs[idx].ResetCount++
			st.ProxmoxVMs[idx].Uptime = 1
		}
	} else {
		st.ProxmoxVMs[idx].PID = 0
		st.ProxmoxVMs[idx].Mem = 0
		st.ProxmoxVMs[idx].CPU = 0
		st.ProxmoxVMs[idx].Uptime = 0
	}
	updated := st.ProxmoxVMs[idx]
	err := t.saveStateLocked(ctx, st)
	t.mu.Unlock()
	if err != nil {
		return "", ProxmoxVM{}, err
	}

	nowHex := fmt.Sprintf("%08X", time.Now().UTC().Unix())
	upid := fmt.Sprintf("UPID:%s:00001A2B:00012345:%s:%s:%d:%s:", updated.Node, nowHex, taskName, updated.VMID, actor)

	t.emitTelemetry("audit", severity, protocol,
		fmt.Sprintf("Proxmox QEMU VM %d (%s) action %s on node %s by %s (%s -> %s)",
			updated.VMID, updated.Name, act, updated.Node, actor, prevStatus, targetStatus),
		map[string]any{
			"node":            updated.Node,
			"vmid":            updated.VMID,
			"name":            updated.Name,
			"action":          act,
			"previous_status": prevStatus,
			"status":          targetStatus,
			"actor":           actor,
			"upid":            upid,
		})
	return upid, updated, nil
}

func (t *Twin) handleProxmoxClusterResources(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	filterType := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("type")))
	res := make([]map[string]any, 0, len(st.ProxmoxNodes)+len(st.ProxmoxVMs)+len(st.ProxmoxStorages))

	if filterType == "" || filterType == "node" {
		for _, n := range st.ProxmoxNodes {
			res = append(res, map[string]any{
				"id":      "node/" + n.Node,
				"type":    "node",
				"node":    n.Node,
				"status":  n.Status,
				"cpu":     n.CPU,
				"maxcpu":  n.MaxCPU,
				"mem":     n.Mem,
				"maxmem":  n.MaxMem,
				"disk":    n.Disk,
				"maxdisk": n.MaxDisk,
				"uptime":  n.Uptime,
			})
		}
	}
	if filterType == "" || filterType == "qemu" || filterType == "vm" {
		for _, vm := range st.ProxmoxVMs {
			entry := proxmoxVMMap(vm)
			entry["id"] = fmt.Sprintf("qemu/%d", vm.VMID)
			entry["type"] = "qemu"
			entry["node"] = vm.Node
			res = append(res, entry)
		}
	}
	if filterType == "" || filterType == "storage" {
		for _, s := range st.ProxmoxStorages {
			res = append(res, map[string]any{
				"id":         fmt.Sprintf("storage/%s/%s", s.Node, s.Storage),
				"type":       "storage",
				"node":       s.Node,
				"storage":    s.Storage,
				"plugintype": s.Plugin,
				"status":     s.Status,
				"disk":       s.Disk,
				"maxdisk":    s.MaxDisk,
				"content":    s.Content,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": res})
}

func proxmoxVMMap(vm ProxmoxVM) map[string]any {
	return map[string]any{
		"vmid":    vm.VMID,
		"name":    vm.Name,
		"status":  vm.Status,
		"cpus":    vm.CPUs,
		"maxcpu":  vm.CPUs,
		"cpu":     vm.CPU,
		"mem":     vm.Mem,
		"maxmem":  vm.MaxMem,
		"disk":    vm.Disk,
		"maxdisk": vm.MaxDisk,
		"uptime":  vm.Uptime,
		"pid":     vm.PID,
	}
}

package bmc

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// HandleCustomHTTP implements core.CustomHTTPTwin so HTTP (:80) serves the same
// DMTF Redfish REST API and diagnostics as HTTPS (:443).
func (t *Twin) HandleCustomHTTP(_ uint16, w http.ResponseWriter, r *http.Request) {
	t.HandleHTTP(w, r)
}

// HandleHTTP serves the DMTF Redfish REST API (/redfish/v1/...) and diagnostic /status.
func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	path := normalizeRedfishPath(r.URL.Path)

	switch {
	case path == "/":
		http.Redirect(w, r, "/redfish/v1", http.StatusFound)
		return
	case path == "/status":
		t.handleStatus(w, r)
		return
	case path == "/redfish":
		writeRedfishJSON(w, http.StatusOK, map[string]any{
			"v1": "/redfish/v1/",
		})
		return
	case path == "/redfish/v1":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeRedfishError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Only GET is allowed on ServiceRoot")
			return
		}
		t.handleServiceRoot(w, r)
		return
	case path == "/redfish/v1/SessionService/Sessions" && r.Method == http.MethodPost:
		// Session creation is unauthenticated per DMTF Redfish specification.
		t.handleCreateSession(w, r)
		return
	}

	if !strings.HasPrefix(path, "/redfish/v1/") {
		writeRedfishError(w, http.StatusNotFound, "ResourceMissingAtURI", fmt.Sprintf("Resource %s not found", path))
		return
	}

	// All other /redfish/v1/... endpoints require X-Auth-Token or HTTP Basic Auth.
	actor, ok := t.authenticateRedfishRequest(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="Redfish"`)
		writeRedfishError(w, http.StatusUnauthorized, "InsufficientPrivilege", "Authentication required via X-Auth-Token or HTTP Basic Auth")
		return
	}

	rel := strings.TrimPrefix(path, "/redfish/v1/")
	parts := strings.Split(rel, "/")

	switch parts[0] {
	case "SessionService":
		t.routeSessionService(w, r, parts[1:], actor)
	case "Systems":
		t.routeSystems(w, r, parts[1:], actor)
	case "Chassis":
		t.routeChassis(w, r, parts[1:])
	case "Managers":
		t.routeManagers(w, r, parts[1:], actor)
	case "AccountService":
		t.routeAccountService(w, r, parts[1:], actor)
	case "UpdateService":
		t.routeUpdateService(w, r, parts[1:])
	default:
		writeRedfishError(w, http.StatusNotFound, "ResourceMissingAtURI", fmt.Sprintf("Resource %s not found", path))
	}
}

func normalizeRedfishPath(p string) string {
	if p == "" {
		return "/"
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func writeRedfishJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("OData-Version", "4.0")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeRedfishError(w http.ResponseWriter, status int, code, message string) {
	writeRedfishJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":    "Base.1.15.0." + code,
			"message": message,
			"@Message.ExtendedInfo": []map[string]any{
				{
					"MessageId": "Base.1.15.0." + code,
					"Message":   message,
					"Severity":  "Critical",
				},
			},
		},
	})
}

func (t *Twin) authenticateRedfishRequest(r *http.Request) (string, bool) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	if token := strings.TrimSpace(r.Header.Get("X-Auth-Token")); token != "" {
		if sess, ok := st.findSessionByToken(token); ok {
			return sess.UserName, true
		}
		t.emitTelemetry("auth", "warn", "redfish",
			fmt.Sprintf("Redfish authentication failed: invalid X-Auth-Token on %s %s", r.Method, r.URL.Path),
			map[string]any{
				"method":      r.Method,
				"path":        r.URL.Path,
				"auth_method": "session_token",
				"remote_addr": r.RemoteAddr,
			})
		return "", false
	}

	if user, pass, hasBasic := r.BasicAuth(); hasBasic {
		if acc, ok := st.authenticateUser(user, pass); ok {
			return acc.UserName, true
		}
		t.emitTelemetry("auth", "warn", "redfish",
			fmt.Sprintf("Redfish HTTP Basic authentication failed for user %q on %s %s", user, r.Method, r.URL.Path),
			map[string]any{
				"user":        user,
				"method":      r.Method,
				"path":        r.URL.Path,
				"auth_method": "basic",
				"remote_addr": r.RemoteAddr,
			})
		return "", false
	}

	t.emitTelemetry("auth", "warn", "redfish",
		fmt.Sprintf("Unauthenticated Redfish access attempt on %s %s", r.Method, r.URL.Path),
		map[string]any{
			"method":      r.Method,
			"path":        r.URL.Path,
			"auth_method": "none",
			"remote_addr": r.RemoteAddr,
		})
	return "", false
}

func (t *Twin) handleStatus(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	writeRedfishJSON(w, http.StatusOK, map[string]any{
		"id":               t.id,
		"vendor":           "bmc",
		"profile":          st.Profile,
		"ip":               t.ip.String(),
		"hostname":         t.hostname,
		"manufacturer":     st.Manufacturer,
		"model":            st.Model,
		"bmc_name":         st.BMCName,
		"firmware_version": st.FirmwareVersion,
		"bios_version":     st.BiosVersion,
		"serial_number":    st.SerialNumber,
		"power_state":      st.PowerState,
		"system_id":        st.SystemID,
		"chassis_id":       st.ChassisID,
		"manager_id":       st.ManagerID,
		"sel_count":        len(st.SELEntries),
		"account_count":    len(st.Accounts),
		"active_sessions":  len(st.Sessions),
	})
}

func (t *Twin) handleServiceRoot(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	writeRedfishJSON(w, http.StatusOK, map[string]any{
		"@odata.type":    "#ServiceRoot.v1_15_0.ServiceRoot",
		"@odata.id":      "/redfish/v1",
		"Id":             "RootService",
		"Name":           "Root Service",
		"RedfishVersion": "1.18.0",
		"UUID":           st.UUID,
		"Vendor":         st.Manufacturer,
		"Product":        st.Model,
		"Systems":        map[string]string{"@odata.id": "/redfish/v1/Systems"},
		"Chassis":        map[string]string{"@odata.id": "/redfish/v1/Chassis"},
		"Managers":       map[string]string{"@odata.id": "/redfish/v1/Managers"},
		"SessionService": map[string]string{"@odata.id": "/redfish/v1/SessionService"},
		"AccountService": map[string]string{"@odata.id": "/redfish/v1/AccountService"},
		"UpdateService":  map[string]string{"@odata.id": "/redfish/v1/UpdateService"},
		"Links": map[string]any{
			"Sessions": map[string]string{"@odata.id": "/redfish/v1/SessionService/Sessions"},
		},
	})
}

// -----------------------------------------------------------------------------
// SessionService
// -----------------------------------------------------------------------------

func (t *Twin) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UserName string `json:"UserName"`
		Password string `json:"Password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeRedfishError(w, http.StatusBadRequest, "MalformedJSON", "Invalid JSON session payload")
		return
	}

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	acc, ok := st.authenticateUser(req.UserName, req.Password)
	if !ok {
		t.mu.Unlock()
		t.emitTelemetry("auth", "warn", "redfish",
			fmt.Sprintf("Redfish session login failed for user %q", req.UserName),
			map[string]any{
				"user":        req.UserName,
				"auth_method": "session_login",
				"remote_addr": r.RemoteAddr,
			})
		writeRedfishError(w, http.StatusUnauthorized, "InvalidCredentials", "Invalid UserName or Password")
		return
	}

	tokenBytes := make([]byte, 16)
	_, _ = rand.Read(tokenBytes)
	token := hex.EncodeToString(tokenBytes)

	if st.NextSessionID <= 0 {
		st.NextSessionID = len(st.Sessions) + 1
	}
	sid := fmt.Sprintf("%d", st.NextSessionID)
	st.NextSessionID++

	sess := Session{
		ID:          sid,
		Token:       token,
		UserName:    acc.UserName,
		RoleID:      acc.RoleID,
		CreatedTime: time.Now().UTC().Format(time.RFC3339),
	}
	st.Sessions = append(st.Sessions, sess)
	if err := t.saveStateLocked(r.Context(), st); err != nil {
		t.mu.Unlock()
		writeRedfishError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	t.mu.Unlock()

	t.emitTelemetry("auth", "info", "redfish",
		fmt.Sprintf("Redfish session %s created for user %q", sid, acc.UserName),
		map[string]any{
			"session_id": sid,
			"user":       acc.UserName,
			"role":       acc.RoleID,
		})

	loc := "/redfish/v1/SessionService/Sessions/" + sid
	w.Header().Set("X-Auth-Token", token)
	w.Header().Set("Location", loc)
	writeRedfishJSON(w, http.StatusCreated, map[string]any{
		"@odata.type": "#Session.v1_6_0.Session",
		"@odata.id":   loc,
		"Id":          sess.ID,
		"Name":        "User Session",
		"Description": "Redfish Manager Session",
		"UserName":    sess.UserName,
		"CreatedTime": sess.CreatedTime,
	})
}

func (t *Twin) routeSessionService(w http.ResponseWriter, r *http.Request, parts []string, actor string) {
	ctx := r.Context()
	if len(parts) == 0 {
		if r.Method != http.MethodGet {
			writeRedfishError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed")
			return
		}
		writeRedfishJSON(w, http.StatusOK, map[string]any{
			"@odata.type":    "#SessionService.v1_1_8.SessionService",
			"@odata.id":      "/redfish/v1/SessionService",
			"Id":             "SessionService",
			"Name":           "Session Service",
			"ServiceEnabled": true,
			"SessionTimeout": 1800,
			"Status":         map[string]string{"State": "Enabled", "Health": "OK"},
			"Sessions":       map[string]string{"@odata.id": "/redfish/v1/SessionService/Sessions"},
		})
		return
	}

	if parts[0] != "Sessions" {
		writeRedfishError(w, http.StatusNotFound, "ResourceMissingAtURI", "SessionService resource not found")
		return
	}

	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			writeRedfishError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed")
			return
		}
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		t.mu.Unlock()
		members := make([]map[string]string, 0, len(st.Sessions))
		for _, s := range st.Sessions {
			members = append(members, map[string]string{
				"@odata.id": "/redfish/v1/SessionService/Sessions/" + s.ID,
			})
		}
		writeRedfishJSON(w, http.StatusOK, map[string]any{
			"@odata.type":         "#SessionCollection.SessionCollection",
			"@odata.id":           "/redfish/v1/SessionService/Sessions",
			"Name":                "Session Collection",
			"Members@odata.count": len(members),
			"Members":             members,
		})
		return
	}

	sid := parts[1]
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		t.mu.Unlock()
		for _, s := range st.Sessions {
			if s.ID == sid {
				writeRedfishJSON(w, http.StatusOK, map[string]any{
					"@odata.type": "#Session.v1_6_0.Session",
					"@odata.id":   "/redfish/v1/SessionService/Sessions/" + s.ID,
					"Id":          s.ID,
					"Name":        "User Session",
					"UserName":    s.UserName,
					"CreatedTime": s.CreatedTime,
				})
				return
			}
		}
		writeRedfishError(w, http.StatusNotFound, "ResourceMissingAtURI", "Session not found")

	case http.MethodDelete:
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		idx := -1
		var removed Session
		for i, s := range st.Sessions {
			if s.ID == sid {
				idx = i
				removed = s
				break
			}
		}
		if idx < 0 {
			t.mu.Unlock()
			writeRedfishError(w, http.StatusNotFound, "ResourceMissingAtURI", "Session not found")
			return
		}
		st.Sessions = append(st.Sessions[:idx], st.Sessions[idx+1:]...)
		err := t.saveStateLocked(ctx, st)
		t.mu.Unlock()
		if err != nil {
			writeRedfishError(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		t.emitTelemetry("auth", "info", "redfish",
			fmt.Sprintf("Redfish session %s deleted by %s", sid, actor),
			map[string]any{
				"session_id": sid,
				"user":       removed.UserName,
				"actor":      actor,
			})
		writeRedfishJSON(w, http.StatusOK, map[string]any{
			"@odata.type": "#Session.v1_6_0.Session",
			"@odata.id":   "/redfish/v1/SessionService/Sessions/" + removed.ID,
			"Id":          removed.ID,
			"UserName":    removed.UserName,
		})

	default:
		writeRedfishError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed")
	}
}

// -----------------------------------------------------------------------------
// Systems
// -----------------------------------------------------------------------------

func (t *Twin) routeSystems(w http.ResponseWriter, r *http.Request, parts []string, actor string) {
	ctx := r.Context()
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	if len(parts) == 0 {
		if r.Method != http.MethodGet {
			writeRedfishError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed")
			return
		}
		writeRedfishJSON(w, http.StatusOK, map[string]any{
			"@odata.type":         "#ComputerSystemCollection.ComputerSystemCollection",
			"@odata.id":           "/redfish/v1/Systems",
			"Name":                "Computer System Collection",
			"Members@odata.count": 1,
			"Members": []map[string]string{
				{"@odata.id": "/redfish/v1/Systems/" + st.SystemID},
			},
		})
		return
	}

	if parts[0] != st.SystemID {
		writeRedfishError(w, http.StatusNotFound, "ResourceMissingAtURI", fmt.Sprintf("System %q not found", parts[0]))
		return
	}

	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			writeRedfishJSON(w, http.StatusOK, renderComputerSystem(st))
		case http.MethodPatch:
			t.handlePatchSystem(w, r, actor)
		default:
			writeRedfishError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed")
		}
		return
	}

	if len(parts) == 3 && parts[1] == "Actions" && parts[2] == "ComputerSystem.Reset" {
		if r.Method != http.MethodPost {
			writeRedfishError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Only POST is allowed for ComputerSystem.Reset")
			return
		}
		var req struct {
			ResetType string `json:"ResetType"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeRedfishError(w, http.StatusBadRequest, "MalformedJSON", "Invalid JSON payload for ComputerSystem.Reset")
			return
		}
		powerState, err := t.applyPowerAction(ctx, req.ResetType, "redfish", actor)
		if err != nil {
			writeRedfishError(w, http.StatusBadRequest, "ActionParameterValueNotInList", err.Error())
			return
		}
		writeRedfishJSON(w, http.StatusOK, map[string]any{
			"PowerState": powerState,
			"ResetType":  req.ResetType,
			"@Message.ExtendedInfo": []map[string]any{
				{
					"MessageId": "Base.1.15.0.Success",
					"Message":   fmt.Sprintf("ComputerSystem.Reset (%s) completed; PowerState is %s", req.ResetType, powerState),
					"Severity":  "OK",
				},
			},
		})
		return
	}

	writeRedfishError(w, http.StatusNotFound, "ResourceMissingAtURI", "System sub-resource not found")
}

func renderComputerSystem(st DeviceState) map[string]any {
	sysState := "Enabled"
	if st.PowerState == "Off" {
		sysState = "StandbyOffline"
	}
	sysPath := "/redfish/v1/Systems/" + st.SystemID
	return map[string]any{
		"@odata.type":  "#ComputerSystem.v1_20_0.ComputerSystem",
		"@odata.id":    sysPath,
		"Id":           st.SystemID,
		"Name":         "System",
		"SystemType":   "Physical",
		"Manufacturer": st.Manufacturer,
		"Model":        st.Model,
		"SKU":          st.SKU,
		"SerialNumber": st.SerialNumber,
		"AssetTag":     st.AssetTag,
		"UUID":         st.UUID,
		"HostName":     st.Hostname,
		"PowerState":   st.PowerState,
		"IndicatorLED": st.IndicatorLED,
		"BiosVersion":  st.BiosVersion,
		"Status": map[string]string{
			"State":  sysState,
			"Health": st.Health,
		},
		"ProcessorSummary": map[string]any{
			"Count":     st.ProcessorCount,
			"CoreCount": st.CoreCount,
			"Model":     st.ProcessorModel,
			"Status": map[string]string{
				"State":  sysState,
				"Health": st.Health,
			},
		},
		"MemorySummary": map[string]any{
			"TotalSystemMemoryGiB": st.MemoryGiB,
			"Status": map[string]string{
				"State":  sysState,
				"Health": st.Health,
			},
		},
		"Boot": map[string]any{
			"BootSourceOverrideEnabled": st.Boot.Enabled,
			"BootSourceOverrideTarget":  st.Boot.Target,
			"BootSourceOverrideMode":    st.Boot.Mode,
			"BootSourceOverrideTarget@Redfish.AllowableValues": []string{
				"None", "Pxe", "Hdd", "Cd", "BiosSetup", "Usb", "UefiTarget",
			},
		},
		"Actions": map[string]any{
			"#ComputerSystem.Reset": map[string]any{
				"target": sysPath + "/Actions/ComputerSystem.Reset",
				"ResetType@Redfish.AllowableValues": []string{
					"On", "ForceOff", "GracefulShutdown", "ForceRestart", "GracefulRestart", "PowerCycle",
				},
			},
		},
		"Links": map[string]any{
			"Chassis":   []map[string]string{{"@odata.id": "/redfish/v1/Chassis/" + st.ChassisID}},
			"ManagedBy": []map[string]string{{"@odata.id": "/redfish/v1/Managers/" + st.ManagerID}},
		},
	}
}

func (t *Twin) handlePatchSystem(w http.ResponseWriter, r *http.Request, actor string) {
	var req struct {
		Boot *struct {
			BootSourceOverrideEnabled string `json:"BootSourceOverrideEnabled"`
			BootSourceOverrideTarget  string `json:"BootSourceOverrideTarget"`
			BootSourceOverrideMode    string `json:"BootSourceOverrideMode"`
		} `json:"Boot"`
		IndicatorLED string `json:"IndicatorLED"`
		HostName     string `json:"HostName"`
		AssetTag     string `json:"AssetTag"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeRedfishError(w, http.StatusBadRequest, "MalformedJSON", "Invalid JSON payload for System PATCH")
		return
	}

	validBootEnabled := map[string]bool{"Disabled": true, "Once": true, "Continuous": true}
	validBootTarget := map[string]bool{"None": true, "Pxe": true, "Hdd": true, "Cd": true, "BiosSetup": true, "Usb": true, "UefiTarget": true}
	validBootMode := map[string]bool{"UEFI": true, "Legacy": true}
	validLED := map[string]bool{"Off": true, "Lit": true, "Blinking": true}

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	changed := false
	if req.Boot != nil {
		if req.Boot.BootSourceOverrideEnabled != "" {
			if !validBootEnabled[req.Boot.BootSourceOverrideEnabled] {
				t.mu.Unlock()
				writeRedfishError(w, http.StatusBadRequest, "PropertyValueNotInList", "Invalid BootSourceOverrideEnabled value")
				return
			}
			st.Boot.Enabled = req.Boot.BootSourceOverrideEnabled
			changed = true
		}
		if req.Boot.BootSourceOverrideTarget != "" {
			if !validBootTarget[req.Boot.BootSourceOverrideTarget] {
				t.mu.Unlock()
				writeRedfishError(w, http.StatusBadRequest, "PropertyValueNotInList", "Invalid BootSourceOverrideTarget value")
				return
			}
			st.Boot.Target = req.Boot.BootSourceOverrideTarget
			changed = true
		}
		if req.Boot.BootSourceOverrideMode != "" {
			if !validBootMode[req.Boot.BootSourceOverrideMode] {
				t.mu.Unlock()
				writeRedfishError(w, http.StatusBadRequest, "PropertyValueNotInList", "Invalid BootSourceOverrideMode value")
				return
			}
			st.Boot.Mode = req.Boot.BootSourceOverrideMode
			changed = true
		}
	}
	if req.IndicatorLED != "" {
		if !validLED[req.IndicatorLED] {
			t.mu.Unlock()
			writeRedfishError(w, http.StatusBadRequest, "PropertyValueNotInList", "Invalid IndicatorLED value")
			return
		}
		st.IndicatorLED = req.IndicatorLED
		changed = true
	}
	if req.HostName != "" {
		st.Hostname = req.HostName
		changed = true
	}
	if req.AssetTag != "" {
		st.AssetTag = req.AssetTag
		changed = true
	}
	if changed {
		msg := fmt.Sprintf("System %s updated via Redfish by %s (Boot=%s/%s/%s)",
			st.SystemID, actor, st.Boot.Enabled, st.Boot.Target, st.Boot.Mode)
		st.appendSEL("OK", "System Boot", msg)
		if err := t.saveStateLocked(r.Context(), st); err != nil {
			t.mu.Unlock()
			writeRedfishError(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
	}
	t.mu.Unlock()

	if changed {
		t.emitTelemetry("audit", "info", "redfish",
			fmt.Sprintf("System %s configuration patched by %s", st.SystemID, actor),
			map[string]any{
				"system_id":   st.SystemID,
				"boot_target": st.Boot.Target,
				"boot_mode":   st.Boot.Mode,
				"boot_enable": st.Boot.Enabled,
				"actor":       actor,
			})
	}
	writeRedfishJSON(w, http.StatusOK, renderComputerSystem(st))
}

// -----------------------------------------------------------------------------
// Chassis, Thermal & Power
// -----------------------------------------------------------------------------

func (t *Twin) routeChassis(w http.ResponseWriter, r *http.Request, parts []string) {
	if r.Method != http.MethodGet {
		writeRedfishError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Only GET is supported on Chassis resources")
		return
	}
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	if len(parts) == 0 {
		writeRedfishJSON(w, http.StatusOK, map[string]any{
			"@odata.type":         "#ChassisCollection.ChassisCollection",
			"@odata.id":           "/redfish/v1/Chassis",
			"Name":                "Chassis Collection",
			"Members@odata.count": 1,
			"Members": []map[string]string{
				{"@odata.id": "/redfish/v1/Chassis/" + st.ChassisID},
			},
		})
		return
	}

	if parts[0] != st.ChassisID {
		writeRedfishError(w, http.StatusNotFound, "ResourceMissingAtURI", fmt.Sprintf("Chassis %q not found", parts[0]))
		return
	}

	basePath := "/redfish/v1/Chassis/" + st.ChassisID
	if len(parts) == 1 {
		writeRedfishJSON(w, http.StatusOK, map[string]any{
			"@odata.type":  "#Chassis.v1_22_0.Chassis",
			"@odata.id":    basePath,
			"Id":           st.ChassisID,
			"Name":         "Computer System Chassis",
			"ChassisType":  "RackMount",
			"Manufacturer": st.Manufacturer,
			"Model":        st.Model,
			"SKU":          st.SKU,
			"SerialNumber": st.SerialNumber,
			"AssetTag":     st.AssetTag,
			"PowerState":   st.PowerState,
			"IndicatorLED": st.IndicatorLED,
			"Status": map[string]string{
				"State":  "Enabled",
				"Health": st.Health,
			},
			"Thermal": map[string]string{"@odata.id": basePath + "/Thermal"},
			"Power":   map[string]string{"@odata.id": basePath + "/Power"},
			"Links": map[string]any{
				"ComputerSystems": []map[string]string{{"@odata.id": "/redfish/v1/Systems/" + st.SystemID}},
				"ManagedBy":       []map[string]string{{"@odata.id": "/redfish/v1/Managers/" + st.ManagerID}},
			},
		})
		return
	}

	switch parts[1] {
	case "Thermal":
		inletTemp, exhaustTemp, cpu1Temp, cpu2Temp := 24, 38, 52, 50
		fanRPM := 4800
		fanState := "Enabled"
		if st.PowerState == "Off" {
			inletTemp, exhaustTemp, cpu1Temp, cpu2Temp = 23, 25, 26, 26
			fanRPM = 0
			fanState = "StandbyOffline"
		}
		writeRedfishJSON(w, http.StatusOK, map[string]any{
			"@odata.type": "#Thermal.v1_7_1.Thermal",
			"@odata.id":   basePath + "/Thermal",
			"Id":          "Thermal",
			"Name":        "Thermal",
			"Temperatures": []map[string]any{
				{
					"@odata.id":              basePath + "/Thermal#/Temperatures/0",
					"MemberId":               "0",
					"Name":                   "System Board Inlet Temp",
					"SensorNumber":           1,
					"ReadingCelsius":         inletTemp,
					"UpperThresholdNonCritical": 42,
					"UpperThresholdCritical": 47,
					"PhysicalContext":        "Intake",
					"Status":                 map[string]string{"State": "Enabled", "Health": "OK"},
				},
				{
					"@odata.id":              basePath + "/Thermal#/Temperatures/1",
					"MemberId":               "1",
					"Name":                   "System Board Exhaust Temp",
					"SensorNumber":           2,
					"ReadingCelsius":         exhaustTemp,
					"UpperThresholdNonCritical": 70,
					"UpperThresholdCritical": 75,
					"PhysicalContext":        "Exhaust",
					"Status":                 map[string]string{"State": "Enabled", "Health": "OK"},
				},
				{
					"@odata.id":              basePath + "/Thermal#/Temperatures/2",
					"MemberId":               "2",
					"Name":                   "CPU1 Temp",
					"SensorNumber":           3,
					"ReadingCelsius":         cpu1Temp,
					"UpperThresholdNonCritical": 88,
					"UpperThresholdCritical": 95,
					"PhysicalContext":        "CPU",
					"Status":                 map[string]string{"State": fanState, "Health": "OK"},
				},
				{
					"@odata.id":              basePath + "/Thermal#/Temperatures/3",
					"MemberId":               "3",
					"Name":                   "CPU2 Temp",
					"SensorNumber":           4,
					"ReadingCelsius":         cpu2Temp,
					"UpperThresholdNonCritical": 88,
					"UpperThresholdCritical": 95,
					"PhysicalContext":        "CPU",
					"Status":                 map[string]string{"State": fanState, "Health": "OK"},
				},
			},
			"Fans": []map[string]any{
				{
					"@odata.id":    basePath + "/Thermal#/Fans/0",
					"MemberId":     "0",
					"Name":         "System Board Fan1A",
					"Reading":      fanRPM,
					"ReadingUnits": "RPM",
					"Status":       map[string]string{"State": fanState, "Health": "OK"},
				},
				{
					"@odata.id":    basePath + "/Thermal#/Fans/1",
					"MemberId":     "1",
					"Name":         "System Board Fan1B",
					"Reading":      fanRPM + 120,
					"ReadingUnits": "RPM",
					"Status":       map[string]string{"State": fanState, "Health": "OK"},
				},
				{
					"@odata.id":    basePath + "/Thermal#/Fans/2",
					"MemberId":     "2",
					"Name":         "System Board Fan2A",
					"Reading":      fanRPM,
					"ReadingUnits": "RPM",
					"Status":       map[string]string{"State": fanState, "Health": "OK"},
				},
				{
					"@odata.id":    basePath + "/Thermal#/Fans/3",
					"MemberId":     "3",
					"Name":         "System Board Fan2B",
					"Reading":      fanRPM + 80,
					"ReadingUnits": "RPM",
					"Status":       map[string]string{"State": fanState, "Health": "OK"},
				},
			},
		})

	case "Power":
		consumedWatts := 245
		psu1Out, psu2Out := 125, 120
		if st.PowerState == "Off" {
			consumedWatts = 18
			psu1Out, psu2Out = 10, 8
		}
		writeRedfishJSON(w, http.StatusOK, map[string]any{
			"@odata.type": "#Power.v1_7_1.Power",
			"@odata.id":   basePath + "/Power",
			"Id":          "Power",
			"Name":        "Power",
			"PowerControl": []map[string]any{
				{
					"@odata.id":          basePath + "/Power#/PowerControl/0",
					"MemberId":           "0",
					"Name":               "System Power Control",
					"PowerConsumedWatts": consumedWatts,
					"PowerCapacityWatts": 1600,
					"PowerMetrics": map[string]any{
						"IntervalInMin":       60,
						"MinConsumedWatts":    consumedWatts - 12,
						"MaxConsumedWatts":    consumedWatts + 35,
						"AverageConsumedWatts": consumedWatts,
					},
					"Status": map[string]string{"State": "Enabled", "Health": "OK"},
				},
			},
			"PowerSupplies": []map[string]any{
				{
					"@odata.id":           basePath + "/Power#/PowerSupplies/0",
					"MemberId":            "0",
					"Name":                "PSU1",
					"PowerSupplyType":     "AC",
					"LineInputVoltage":    208,
					"PowerCapacityWatts":  800,
					"LastPowerOutputWatts": psu1Out,
					"Model":               "PWR SPLY,800W,RDNT",
					"Manufacturer":        st.Manufacturer,
					"Status":              map[string]string{"State": "Enabled", "Health": "OK"},
				},
				{
					"@odata.id":           basePath + "/Power#/PowerSupplies/1",
					"MemberId":            "1",
					"Name":                "PSU2",
					"PowerSupplyType":     "AC",
					"LineInputVoltage":    208,
					"PowerCapacityWatts":  800,
					"LastPowerOutputWatts": psu2Out,
					"Model":               "PWR SPLY,800W,RDNT",
					"Manufacturer":        st.Manufacturer,
					"Status":              map[string]string{"State": "Enabled", "Health": "OK"},
				},
			},
			"Voltages": []map[string]any{
				{
					"@odata.id":      basePath + "/Power#/Voltages/0",
					"MemberId":       "0",
					"Name":           "System Board 12V Rail",
					"ReadingVolts":   12.08,
					"PhysicalContext": "SystemBoard",
					"Status":         map[string]string{"State": "Enabled", "Health": "OK"},
				},
				{
					"@odata.id":      basePath + "/Power#/Voltages/1",
					"MemberId":       "1",
					"Name":           "System Board 5V Rail",
					"ReadingVolts":   5.02,
					"PhysicalContext": "SystemBoard",
					"Status":         map[string]string{"State": "Enabled", "Health": "OK"},
				},
			},
		})

	default:
		writeRedfishError(w, http.StatusNotFound, "ResourceMissingAtURI", "Chassis sub-resource not found")
	}
}

// -----------------------------------------------------------------------------
// Managers & SEL LogServices
// -----------------------------------------------------------------------------

func (t *Twin) routeManagers(w http.ResponseWriter, r *http.Request, parts []string, actor string) {
	ctx := r.Context()
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	if len(parts) == 0 {
		if r.Method != http.MethodGet {
			writeRedfishError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed")
			return
		}
		writeRedfishJSON(w, http.StatusOK, map[string]any{
			"@odata.type":         "#ManagerCollection.ManagerCollection",
			"@odata.id":           "/redfish/v1/Managers",
			"Name":                "Manager Collection",
			"Members@odata.count": 1,
			"Members": []map[string]string{
				{"@odata.id": "/redfish/v1/Managers/" + st.ManagerID},
			},
		})
		return
	}

	if parts[0] != st.ManagerID {
		writeRedfishError(w, http.StatusNotFound, "ResourceMissingAtURI", fmt.Sprintf("Manager %q not found", parts[0]))
		return
	}

	mgrPath := "/redfish/v1/Managers/" + st.ManagerID
	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			writeRedfishError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed")
			return
		}
		writeRedfishJSON(w, http.StatusOK, map[string]any{
			"@odata.type":     "#Manager.v1_18_0.Manager",
			"@odata.id":       mgrPath,
			"Id":              st.ManagerID,
			"Name":            st.BMCName,
			"ManagerType":     "BMC",
			"Manufacturer":    st.Manufacturer,
			"Model":           st.BMCName,
			"FirmwareVersion": st.FirmwareVersion,
			"UUID":            st.UUID,
			"DateTime":        time.Now().UTC().Format(time.RFC3339),
			"Status": map[string]string{
				"State":  "Enabled",
				"Health": st.Health,
			},
			"CommandShell": map[string]any{
				"ServiceEnabled":        st.serviceEnabled("ssh"),
				"ConnectTypesSupported": []string{"SSH"},
			},
			"LogServices": map[string]string{
				"@odata.id": mgrPath + "/LogServices",
			},
			"Links": map[string]any{
				"ManagerForServers": []map[string]string{{"@odata.id": "/redfish/v1/Systems/" + st.SystemID}},
				"ManagerForChassis": []map[string]string{{"@odata.id": "/redfish/v1/Chassis/" + st.ChassisID}},
			},
		})
		return
	}

	if parts[1] != "LogServices" {
		writeRedfishError(w, http.StatusNotFound, "ResourceMissingAtURI", "Manager sub-resource not found")
		return
	}

	if len(parts) == 2 {
		writeRedfishJSON(w, http.StatusOK, map[string]any{
			"@odata.type":         "#LogServiceCollection.LogServiceCollection",
			"@odata.id":           mgrPath + "/LogServices",
			"Name":                "Log Service Collection",
			"Members@odata.count": 1,
			"Members": []map[string]string{
				{"@odata.id": mgrPath + "/LogServices/Sel"},
			},
		})
		return
	}

	if !strings.EqualFold(parts[2], "Sel") {
		writeRedfishError(w, http.StatusNotFound, "ResourceMissingAtURI", "LogService not found")
		return
	}

	selPath := mgrPath + "/LogServices/Sel"
	if len(parts) == 3 {
		writeRedfishJSON(w, http.StatusOK, map[string]any{
			"@odata.type":        "#LogService.v1_4_0.LogService",
			"@odata.id":          selPath,
			"Id":                 "Sel",
			"Name":               "System Event Log",
			"MaxNumberOfRecords": 2048,
			"OverWritePolicy":    "WrapsWhenFull",
			"ServiceEnabled":     true,
			"Entries":            map[string]string{"@odata.id": selPath + "/Entries"},
			"Actions": map[string]any{
				"#LogService.ClearLog": map[string]string{
					"target": selPath + "/Actions/LogService.ClearLog",
				},
			},
		})
		return
	}

	if parts[3] == "Entries" {
		if r.Method != http.MethodGet {
			writeRedfishError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Only GET is allowed on SEL Entries")
			return
		}
		if len(parts) == 4 {
			members := make([]map[string]any, 0, len(st.SELEntries))
			for _, e := range st.SELEntries {
				members = append(members, renderSELEntry(selPath, e))
			}
			writeRedfishJSON(w, http.StatusOK, map[string]any{
				"@odata.type":         "#LogEntryCollection.LogEntryCollection",
				"@odata.id":           selPath + "/Entries",
				"Name":                "System Event Log Entries",
				"Members@odata.count": len(members),
				"Members":             members,
			})
			return
		}
		eid := parts[4]
		for _, e := range st.SELEntries {
			if e.ID == eid {
				writeRedfishJSON(w, http.StatusOK, renderSELEntry(selPath, e))
				return
			}
		}
		writeRedfishError(w, http.StatusNotFound, "ResourceMissingAtURI", "SEL entry not found")
		return
	}

	if len(parts) == 5 && parts[3] == "Actions" && parts[4] == "LogService.ClearLog" {
		if r.Method != http.MethodPost {
			writeRedfishError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Only POST is allowed for LogService.ClearLog")
			return
		}
		t.mu.Lock()
		st = t.loadStateLocked(ctx)
		clearedCount := len(st.SELEntries)
		st.SELEntries = []SELEntry{}
		err := t.saveStateLocked(ctx, st)
		t.mu.Unlock()
		if err != nil {
			writeRedfishError(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		t.emitTelemetry("security", "warn", "redfish",
			fmt.Sprintf("BMC System Event Log (SEL) cleared by %s (%d entries removed)", actor, clearedCount),
			map[string]any{
				"action":        "LogService.ClearLog",
				"actor":         actor,
				"cleared_count": clearedCount,
			})
		writeRedfishJSON(w, http.StatusOK, map[string]any{
			"@Message.ExtendedInfo": []map[string]any{
				{
					"MessageId": "Base.1.15.0.Success",
					"Message":   "System Event Log cleared",
					"Severity":  "OK",
				},
			},
		})
		return
	}

	writeRedfishError(w, http.StatusNotFound, "ResourceMissingAtURI", "LogService sub-resource not found")
}

func renderSELEntry(selPath string, e SELEntry) map[string]any {
	return map[string]any{
		"@odata.type": "#LogEntry.v1_15_0.LogEntry",
		"@odata.id":   selPath + "/Entries/" + e.ID,
		"Id":          e.ID,
		"Name":        "SEL Entry " + e.ID,
		"EntryType":   e.EntryType,
		"Severity":    e.Severity,
		"Created":     e.Created,
		"Message":     e.Message,
		"SensorType":  e.SensorType,
	}
}

// -----------------------------------------------------------------------------
// AccountService
// -----------------------------------------------------------------------------

func (t *Twin) routeAccountService(w http.ResponseWriter, r *http.Request, parts []string, actor string) {
	ctx := r.Context()
	if len(parts) == 0 {
		if r.Method != http.MethodGet {
			writeRedfishError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed")
			return
		}
		writeRedfishJSON(w, http.StatusOK, map[string]any{
			"@odata.type":       "#AccountService.v1_13_0.AccountService",
			"@odata.id":         "/redfish/v1/AccountService",
			"Id":                "AccountService",
			"Name":              "Account Service",
			"ServiceEnabled":    true,
			"MinPasswordLength": 4,
			"MaxPasswordLength": 64,
			"Status":            map[string]string{"State": "Enabled", "Health": "OK"},
			"Accounts":          map[string]string{"@odata.id": "/redfish/v1/AccountService/Accounts"},
		})
		return
	}

	if parts[0] != "Accounts" {
		writeRedfishError(w, http.StatusNotFound, "ResourceMissingAtURI", "AccountService sub-resource not found")
		return
	}

	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.mu.Lock()
			st := t.loadStateLocked(ctx)
			t.mu.Unlock()
			members := make([]map[string]string, 0, len(st.Accounts))
			for _, a := range st.Accounts {
				members = append(members, map[string]string{
					"@odata.id": "/redfish/v1/AccountService/Accounts/" + a.ID,
				})
			}
			writeRedfishJSON(w, http.StatusOK, map[string]any{
				"@odata.type":         "#ManagerAccountCollection.ManagerAccountCollection",
				"@odata.id":           "/redfish/v1/AccountService/Accounts",
				"Name":                "Accounts Collection",
				"Members@odata.count": len(members),
				"Members":             members,
			})

		case http.MethodPost:
			var req struct {
				UserName string `json:"UserName"`
				Password string `json:"Password"`
				RoleId   string `json:"RoleId"`
				Enabled  *bool  `json:"Enabled"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeRedfishError(w, http.StatusBadRequest, "MalformedJSON", "Invalid JSON account payload")
				return
			}
			req.UserName = strings.TrimSpace(req.UserName)
			if req.UserName == "" || req.Password == "" {
				writeRedfishError(w, http.StatusBadRequest, "PropertyMissing", "UserName and Password are required")
				return
			}
			if req.RoleId == "" {
				req.RoleId = "Operator"
			}
			enabled := true
			if req.Enabled != nil {
				enabled = *req.Enabled
			}

			t.mu.Lock()
			st := t.loadStateLocked(ctx)
			for _, existing := range st.Accounts {
				if strings.EqualFold(existing.UserName, req.UserName) {
					t.mu.Unlock()
					writeRedfishError(w, http.StatusConflict, "ResourceAlreadyExists", fmt.Sprintf("Account %q already exists", req.UserName))
					return
				}
			}
			if st.NextAccountID <= 0 {
				st.NextAccountID = len(st.Accounts) + 1
			}
			aid := fmt.Sprintf("%d", st.NextAccountID)
			st.NextAccountID++
			acc := Account{
				ID:       aid,
				UserName: req.UserName,
				Password: req.Password,
				RoleID:   req.RoleId,
				Enabled:  enabled,
			}
			st.Accounts = append(st.Accounts, acc)
			st.appendSEL("OK", "User Account", fmt.Sprintf("BMC account %q (role=%s) created by %s", acc.UserName, acc.RoleID, actor))
			err := t.saveStateLocked(ctx, st)
			t.mu.Unlock()
			if err != nil {
				writeRedfishError(w, http.StatusInternalServerError, "InternalError", err.Error())
				return
			}

			t.emitTelemetry("audit", "warn", "redfish",
				fmt.Sprintf("BMC account %q created with role %s by %s", acc.UserName, acc.RoleID, actor),
				map[string]any{
					"action":     "account_create",
					"account_id": acc.ID,
					"username":   acc.UserName,
					"role":       acc.RoleID,
					"actor":      actor,
				})
			loc := "/redfish/v1/AccountService/Accounts/" + acc.ID
			w.Header().Set("Location", loc)
			writeRedfishJSON(w, http.StatusCreated, renderManagerAccount(acc))

		default:
			writeRedfishError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed")
		}
		return
	}

	aid := parts[1]
	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		t.mu.Unlock()
		for _, a := range st.Accounts {
			if a.ID == aid {
				writeRedfishJSON(w, http.StatusOK, renderManagerAccount(a))
				return
			}
		}
		writeRedfishError(w, http.StatusNotFound, "ResourceMissingAtURI", "Account not found")

	case http.MethodPatch:
		var req struct {
			Password string `json:"Password"`
			RoleId   string `json:"RoleId"`
			Enabled  *bool  `json:"Enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeRedfishError(w, http.StatusBadRequest, "MalformedJSON", "Invalid JSON account patch payload")
			return
		}
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		idx := -1
		for i, a := range st.Accounts {
			if a.ID == aid {
				idx = i
				break
			}
		}
		if idx < 0 {
			t.mu.Unlock()
			writeRedfishError(w, http.StatusNotFound, "ResourceMissingAtURI", "Account not found")
			return
		}
		if req.Password != "" {
			st.Accounts[idx].Password = req.Password
		}
		if req.RoleId != "" {
			st.Accounts[idx].RoleID = req.RoleId
		}
		if req.Enabled != nil {
			st.Accounts[idx].Enabled = *req.Enabled
		}
		updated := st.Accounts[idx]
		st.appendSEL("OK", "User Account", fmt.Sprintf("BMC account %q modified by %s", updated.UserName, actor))
		err := t.saveStateLocked(ctx, st)
		t.mu.Unlock()
		if err != nil {
			writeRedfishError(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		t.emitTelemetry("audit", "warn", "redfish",
			fmt.Sprintf("BMC account %q modified by %s", updated.UserName, actor),
			map[string]any{
				"action":     "account_update",
				"account_id": updated.ID,
				"username":   updated.UserName,
				"role":       updated.RoleID,
				"enabled":    updated.Enabled,
				"actor":      actor,
			})
		writeRedfishJSON(w, http.StatusOK, renderManagerAccount(updated))

	case http.MethodDelete:
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		idx := -1
		var removed Account
		for i, a := range st.Accounts {
			if a.ID == aid {
				idx = i
				removed = a
				break
			}
		}
		if idx < 0 {
			t.mu.Unlock()
			writeRedfishError(w, http.StatusNotFound, "ResourceMissingAtURI", "Account not found")
			return
		}
		st.Accounts = append(st.Accounts[:idx], st.Accounts[idx+1:]...)
		st.appendSEL("Warning", "User Account", fmt.Sprintf("BMC account %q deleted by %s", removed.UserName, actor))
		err := t.saveStateLocked(ctx, st)
		t.mu.Unlock()
		if err != nil {
			writeRedfishError(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		t.emitTelemetry("audit", "warn", "redfish",
			fmt.Sprintf("BMC account %q deleted by %s", removed.UserName, actor),
			map[string]any{
				"action":     "account_delete",
				"account_id": removed.ID,
				"username":   removed.UserName,
				"actor":      actor,
			})
		writeRedfishJSON(w, http.StatusOK, renderManagerAccount(removed))

	default:
		writeRedfishError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed")
	}
}

func renderManagerAccount(a Account) map[string]any {
	return map[string]any{
		"@odata.type": "#ManagerAccount.v1_10_0.ManagerAccount",
		"@odata.id":   "/redfish/v1/AccountService/Accounts/" + a.ID,
		"Id":          a.ID,
		"Name":        "User Account",
		"UserName":    a.UserName,
		"Password":    nil,
		"RoleId":      a.RoleID,
		"Enabled":     a.Enabled,
		"Locked":      false,
	}
}

// -----------------------------------------------------------------------------
// UpdateService / FirmwareInventory
// -----------------------------------------------------------------------------

func (t *Twin) routeUpdateService(w http.ResponseWriter, r *http.Request, parts []string) {
	if r.Method != http.MethodGet {
		writeRedfishError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Only GET is supported on UpdateService resources")
		return
	}
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	if len(parts) == 0 {
		writeRedfishJSON(w, http.StatusOK, map[string]any{
			"@odata.type":       "#UpdateService.v1_11_0.UpdateService",
			"@odata.id":         "/redfish/v1/UpdateService",
			"Id":                "UpdateService",
			"Name":              "Update Service",
			"ServiceEnabled":    true,
			"Status":            map[string]string{"State": "Enabled", "Health": "OK"},
			"FirmwareInventory": map[string]string{"@odata.id": "/redfish/v1/UpdateService/FirmwareInventory"},
		})
		return
	}

	if parts[0] != "FirmwareInventory" {
		writeRedfishError(w, http.StatusNotFound, "ResourceMissingAtURI", "UpdateService sub-resource not found")
		return
	}

	if len(parts) == 1 {
		members := make([]map[string]string, 0, len(st.FirmwareInventory))
		for _, fw := range st.FirmwareInventory {
			members = append(members, map[string]string{
				"@odata.id": "/redfish/v1/UpdateService/FirmwareInventory/" + fw.ID,
			})
		}
		writeRedfishJSON(w, http.StatusOK, map[string]any{
			"@odata.type":         "#SoftwareInventoryCollection.SoftwareInventoryCollection",
			"@odata.id":           "/redfish/v1/UpdateService/FirmwareInventory",
			"Name":                "Firmware Inventory Collection",
			"Members@odata.count": len(members),
			"Members":             members,
		})
		return
	}

	fid := parts[1]
	for _, fw := range st.FirmwareInventory {
		if fw.ID == fid {
			writeRedfishJSON(w, http.StatusOK, map[string]any{
				"@odata.type": "#SoftwareInventory.v1_9_0.SoftwareInventory",
				"@odata.id":   "/redfish/v1/UpdateService/FirmwareInventory/" + fw.ID,
				"Id":          fw.ID,
				"Name":        fw.Name,
				"Description": fw.Description,
				"Version":     fw.Version,
				"Updateable":  fw.Updateable,
				"Status":      map[string]string{"State": "Enabled", "Health": "OK"},
			})
			return
		}
	}
	writeRedfishError(w, http.StatusNotFound, "ResourceMissingAtURI", fmt.Sprintf("Firmware item %q not found", fid))
}

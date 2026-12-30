package edr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func (t *Twin) listDevicesLocked(ctx context.Context) ([]Device, error) {
	if err := t.ensureBootstrappedLocked(ctx); err != nil {
		return nil, err
	}
	recs, err := t.repo.List(ctx, kindDevice)
	if err != nil {
		return nil, err
	}
	out := make([]Device, 0, len(recs))
	for _, rec := range recs {
		var d Device
		if err := json.Unmarshal(rec.Payload, &d); err == nil {
			out = append(out, d)
		}
	}
	return out, nil
}

func deviceFieldResolver(d Device) fqlFieldResolver {
	return func(field string) []string {
		switch field {
		case "device_id", "aid", "id":
			return []string{d.DeviceID}
		case "cid":
			return []string{d.CID}
		case "hostname":
			return []string{d.Hostname}
		case "platform_name", "platform":
			return []string{d.PlatformName}
		case "os_version":
			return []string{d.OSVersion}
		case "os_build":
			return []string{d.OSBuild}
		case "product_type_desc":
			return []string{d.ProductTypeDesc}
		case "local_ip":
			return []string{d.LocalIP}
		case "external_ip":
			return []string{d.ExternalIP}
		case "mac_address":
			return []string{d.MACAddress}
		case "machine_domain":
			return []string{d.MachineDomain}
		case "site_name":
			return []string{d.SiteName}
		case "agent_version":
			return []string{d.AgentVersion}
		case "status":
			return []string{d.Status}
		case "hidden":
			return []string{strconv.FormatBool(d.Hidden)}
		case "tags":
			return d.Tags
		case "groups":
			return d.Groups
		case "ou":
			return d.OU
		case "first_seen":
			return []string{d.FirstSeen}
		case "last_seen":
			return []string{d.LastSeen}
		default:
			return nil
		}
	}
}

func (t *Twin) handleQueryDevices(w http.ResponseWriter, r *http.Request, start time.Time, hiddenOnly bool) {
	if r.Method != http.MethodGet {
		writeFalconError(w, start, http.StatusMethodNotAllowed, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	filterExpr := strings.TrimSpace(r.URL.Query().Get("filter"))
	sortParam := strings.TrimSpace(r.URL.Query().Get("sort"))
	offset := saasutil.IntQuery(r, "offset", 0, 100000)
	limit := saasutil.IntQuery(r, "limit", 100, 5000)

	t.mu.Lock()
	devices, err := t.listDevicesLocked(r.Context())
	t.mu.Unlock()
	if err != nil {
		writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to load devices")
		return
	}

	explicitHidden := fqlMentionsField(filterExpr, "hidden")
	filtered := make([]Device, 0, len(devices))
	for _, d := range devices {
		if hiddenOnly {
			if !d.Hidden {
				continue
			}
		} else if !explicitHidden && d.Hidden {
			continue
		}
		if filterExpr != "" {
			ok, ferr := matchFQL(filterExpr, deviceFieldResolver(d))
			if ferr != nil {
				writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, "invalid filter: "+ferr.Error())
				return
			}
			if !ok {
				continue
			}
		}
		filtered = append(filtered, d)
	}

	sortDevices(filtered, sortParam)

	total := len(filtered)
	page, _ := saasutil.PaginateSlice(filtered, offset, limit)
	ids := make([]string, 0, len(page))
	for _, d := range page {
		ids = append(ids, d.DeviceID)
	}

	writeFalconOK(w, start, http.StatusOK, ids, &FalconPagination{
		Offset: offset,
		Limit:  limit,
		Total:  total,
	})
}

func sortDevices(devices []Device, sortParam string) {
	if sortParam == "" {
		sort.Slice(devices, func(i, j int) bool {
			return devices[i].DeviceID < devices[j].DeviceID
		})
		return
	}
	field, dir := parseSortParam(sortParam)
	desc := dir == "desc"
	sort.Slice(devices, func(i, j int) bool {
		var a, b string
		switch field {
		case "hostname":
			a, b = strings.ToLower(devices[i].Hostname), strings.ToLower(devices[j].Hostname)
		case "platform_name":
			a, b = strings.ToLower(devices[i].PlatformName), strings.ToLower(devices[j].PlatformName)
		case "status":
			a, b = strings.ToLower(devices[i].Status), strings.ToLower(devices[j].Status)
		case "last_seen":
			a, b = devices[i].LastSeen, devices[j].LastSeen
		case "first_seen":
			a, b = devices[i].FirstSeen, devices[j].FirstSeen
		default:
			a, b = devices[i].DeviceID, devices[j].DeviceID
		}
		if desc {
			return a > b
		}
		return a < b
	})
}

func parseSortParam(s string) (field, dir string) {
	s = strings.ToLower(strings.TrimSpace(s))
	if idx := strings.LastIndexAny(s, ".|"); idx > 0 {
		return s[:idx], s[idx+1:]
	}
	return s, "asc"
}

func (t *Twin) handleGetDevicesEntities(w http.ResponseWriter, r *http.Request, start time.Time) {
	var ids []string
	switch r.Method {
	case http.MethodGet:
		ids = parseIDsQuery(r)
	case http.MethodPost:
		var req struct {
			IDs []string `json:"ids"`
		}
		if err := saasutil.DecodeJSON(r, &req); err != nil {
			writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, "invalid JSON request body")
			return
		}
		seen := make(map[string]bool)
		for _, id := range req.IDs {
			id = strings.TrimSpace(id)
			if id != "" && !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	default:
		writeFalconError(w, start, http.StatusMethodNotAllowed, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if len(ids) == 0 {
		writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, "ids parameter is required")
		return
	}

	t.mu.Lock()
	if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
		t.mu.Unlock()
		writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to bootstrap devices")
		return
	}
	found := make([]Device, 0, len(ids))
	var errs []FalconError
	for _, id := range ids {
		var d Device
		err := t.repo.Get(r.Context(), kindDevice, id, &d)
		if errors.Is(err, store.ErrNotFound) {
			errs = append(errs, FalconError{
				Code:    http.StatusNotFound,
				Message: fmt.Sprintf("device not found: %s", id),
				ID:      id,
			})
			continue
		}
		if err != nil {
			t.mu.Unlock()
			writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to read device")
			return
		}
		found = append(found, d)
	}
	t.mu.Unlock()

	writeFalconOK(w, start, http.StatusOK, found, nil, errs...)
}

func (t *Twin) handleDevicesActions(w http.ResponseWriter, r *http.Request, start time.Time, cred saasutil.Credential) {
	if r.Method != http.MethodPost {
		writeFalconError(w, start, http.StatusMethodNotAllowed, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req struct {
		ActionName string   `json:"action_name"`
		IDs        []string `json:"ids"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, "invalid JSON request body")
		return
	}

	actionName := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("action_name")))
	if actionName == "" {
		actionName = strings.ToLower(strings.TrimSpace(req.ActionName))
	}
	switch actionName {
	case "contain", "lift_containment", "hide_host", "unhide_host":
	default:
		writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, fmt.Sprintf("unsupported action_name %q (expected contain, lift_containment, hide_host, or unhide_host)", actionName))
		return
	}

	ids := make([]string, 0, len(req.IDs))
	seen := make(map[string]bool)
	for _, id := range req.IDs {
		id = strings.TrimSpace(id)
		if id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		writeFalconError(w, start, http.StatusBadRequest, http.StatusBadRequest, "ids list must not be empty")
		return
	}

	now := store.NowUTC()
	var (
		resources []DeviceActionResource
		errs      []FalconError
		events    []struct {
			severity string
			message  string
			fields   map[string]any
		}
	)

	t.mu.Lock()
	if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
		t.mu.Unlock()
		writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to bootstrap devices")
		return
	}

	for _, id := range ids {
		var d Device
		err := t.repo.Get(r.Context(), kindDevice, id, &d)
		if errors.Is(err, store.ErrNotFound) {
			errs = append(errs, FalconError{
				Code:    http.StatusNotFound,
				Message: fmt.Sprintf("device not found: %s", id),
				ID:      id,
			})
			continue
		}
		if err != nil {
			t.mu.Unlock()
			writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to load device")
			return
		}

		prevStatus := d.Status
		prevHidden := d.Hidden
		severity := "info"
		switch actionName {
		case "contain":
			d.Status = "contained"
			severity = "warn"
		case "lift_containment":
			d.Status = "normal"
			severity = "info"
		case "hide_host":
			d.Hidden = true
			severity = "warn"
		case "unhide_host":
			d.Hidden = false
			severity = "info"
		}
		d.ModifiedTimestamp = now
		d.LastSeen = now

		if err := t.repo.Put(r.Context(), kindDevice, d.DeviceID, d); err != nil {
			t.mu.Unlock()
			writeFalconError(w, start, http.StatusInternalServerError, http.StatusInternalServerError, "failed to save device")
			return
		}

		resources = append(resources, DeviceActionResource{
			ID:   d.DeviceID,
			Path: "/devices/entities/devices/v2?ids=" + d.DeviceID,
		})
		events = append(events, struct {
			severity string
			message  string
			fields   map[string]any
		}{
			severity: severity,
			message:  fmt.Sprintf("EDR host action %s applied to %s (%s): status=%s hidden=%t", actionName, d.Hostname, d.DeviceID, d.Status, d.Hidden),
			fields: map[string]any{
				"action":          actionName,
				"device_id":       d.DeviceID,
				"hostname":        d.Hostname,
				"platform_name":   d.PlatformName,
				"local_ip":        d.LocalIP,
				"previous_status": prevStatus,
				"status":          d.Status,
				"previous_hidden": prevHidden,
				"hidden":          d.Hidden,
				"actor":           firstNonEmpty(cred.Owner, cred.ClientID, "simverse-edr"),
			},
		})
	}
	t.mu.Unlock()

	for _, ev := range events {
		t.emitTelemetry("security", ev.severity, ev.message, ev.fields)
	}

	if len(resources) == 0 && len(errs) > 0 {
		writeFalconOK(w, start, http.StatusNotFound, []DeviceActionResource{}, nil, errs...)
		return
	}
	writeFalconOK(w, start, http.StatusAccepted, resources, nil, errs...)
}

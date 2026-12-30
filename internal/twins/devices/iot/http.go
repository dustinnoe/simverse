package iot

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// HandleHTTP serves HTTP (:80) and HTTPS (:443) endpoints including ONVIF SOAP,
// Axis VAPIX (/axis-cgi/param.cgi), Hikvision ISAPI (/ISAPI/System/deviceInfo),
// and the unified IoT REST API (/api/v1/*).
func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	switch {
	case path == "/":
		t.handleIndex(w, r)
	case path == "/healthz":
		t.handleHealthz(w, r)
	case path == "/status":
		t.handleInfo(w, r, false)
	case path == "/onvif/device_service":
		t.handleONVIF(w, r)
	case path == "/axis-cgi/param.cgi":
		t.handleAxisParamCGI(w, r)
	case path == "/ISAPI/System/deviceInfo":
		t.handleHikvisionDeviceInfo(w, r)
	case path == "/api/v1/info":
		t.handleInfo(w, r, true)
	case path == "/api/v1/topics" || strings.HasPrefix(path, "/api/v1/topics/"):
		t.handleTopicsAPI(w, r)
	case path == "/api/v1/sensors" || strings.HasPrefix(path, "/api/v1/sensors/"):
		t.handleSensorsAPI(w, r)
	case path == "/api/v1/doors" || strings.HasPrefix(path, "/api/v1/doors/"):
		t.handleDoorsAPI(w, r)
	case path == "/api/v1/firmware":
		t.handleFirmwareAPI(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (t *Twin) checkBasicAuth(w http.ResponseWriter, r *http.Request, st DeviceState, optionalWhenNoHeader bool) bool {
	if !st.isHTTPAuthRequired() {
		return true
	}
	u, p, ok := r.BasicAuth()
	if !ok {
		if optionalWhenNoHeader && r.Header.Get("Authorization") == "" {
			return true
		}
		t.emitEvent("auth", "warn", "http", fmt.Sprintf("HTTP auth required for %s %s", r.Method, r.URL.Path), map[string]any{
			"path":   r.URL.Path,
			"method": r.Method,
		})
		w.Header().Set("WWW-Authenticate", `Basic realm="Simverse IoT"`)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return false
	}
	if u != st.Username || p != st.Password {
		t.emitEvent("auth", "warn", "http", fmt.Sprintf("HTTP basic auth failed for user %q on %s", u, r.URL.Path), map[string]any{
			"username": u,
			"path":     r.URL.Path,
			"method":   r.Method,
		})
		w.Header().Set("WWW-Authenticate", `Basic realm="Simverse IoT"`)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid credentials"})
		return false
	}
	return true
}

func (t *Twin) handleIndex(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8" /><title>%s - %s</title></head>
<body>
<h1>%s (%s)</h1>
<p>Hostname: %s | Firmware: %s | Serial: %s</p>
<p>Location: %s</p>
</body>
</html>`,
		xmlEscape(st.Model), xmlEscape(st.Hostname),
		xmlEscape(st.Manufacturer), xmlEscape(st.Model),
		xmlEscape(st.Hostname), xmlEscape(st.Firmware.Version), xmlEscape(st.Serial),
		xmlEscape(st.Location),
	)
}

func (t *Twin) handleHealthz(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"id":      t.id,
		"vendor":  "iot",
		"profile": st.Profile,
	})
}

func (t *Twin) handleInfo(w http.ResponseWriter, r *http.Request, requireAuth bool) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	if requireAuth && !t.checkBasicAuth(w, r, st, false) {
		return
	}

	protocols := make([]string, 0, 6)
	for _, proto := range []string{"http", "https", "snmp", "rtsp", "mqtt", "bacnet"} {
		if st.serviceEnabled(proto) {
			protocols = append(protocols, proto)
		}
	}
	info := map[string]any{
		"id":             t.id,
		"vendor":         "iot",
		"profile":        st.Profile,
		"manufacturer":   st.Manufacturer,
		"model":          st.Model,
		"device_type":    st.DeviceType,
		"serial":         st.Serial,
		"mac_address":    st.MACAddress,
		"ip":             t.ipString(),
		"hostname":       st.Hostname,
		"fqdn":           t.hostname,
		"location":       st.Location,
		"firmware":       st.Firmware,
		"uptime_seconds": int(time.Since(t.startedAt).Seconds()),
		"protocols":      protocols,
		"bacnet":         st.BACnet,
		"mqtt_enabled":   st.serviceEnabled("mqtt"),
	}
	if st.serviceEnabled("rtsp") {
		info["rtsp_url"] = fmt.Sprintf("rtsp://%s:%d%s", t.ipString(), PortRTSP, st.RTSPPath)
	}
	writeJSON(w, http.StatusOK, info)
}

// -----------------------------------------------------------------------------
// ONVIF Device Management SOAP (/onvif/device_service)
// -----------------------------------------------------------------------------

func (t *Twin) handleONVIF(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	bodyStr := string(bodyBytes)
	low := strings.ToLower(bodyStr)
	soapAction := strings.ToLower(r.Header.Get("SOAPAction"))

	isCapabilities := strings.Contains(low, "getcapabilities") || strings.Contains(soapAction, "getcapabilities")
	isDeviceInfo := strings.Contains(low, "getdeviceinformation") || strings.Contains(soapAction, "getdeviceinformation")

	// Per ONVIF Core Spec, GetCapabilities is pre-auth; GetDeviceInformation validates auth if provided or configured.
	if isCapabilities {
		if !t.checkBasicAuth(w, r, st, true) {
			return
		}
		xaddr := fmt.Sprintf("http://%s/onvif/device_service", t.ipString())
		mediaAddr := fmt.Sprintf("http://%s/onvif/media_service", t.ipString())
		resp := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tds="http://www.onvif.org/ver10/device/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema">
  <s:Body>
    <tds:GetCapabilitiesResponse>
      <tds:Capabilities>
        <tt:Device>
          <tt:XAddr>%s</tt:XAddr>
          <tt:System>
            <tt:DiscoveryResolve>true</tt:DiscoveryResolve>
            <tt:FirmwareUpgrade>true</tt:FirmwareUpgrade>
          </tt:System>
        </tt:Device>
        <tt:Media>
          <tt:XAddr>%s</tt:XAddr>
          <tt:StreamingCapabilities>
            <tt:RTPMulticast>false</tt:RTPMulticast>
            <tt:RTP_TCP>true</tt:RTP_TCP>
            <tt:RTP_RTSP_TCP>true</tt:RTP_RTSP_TCP>
          </tt:StreamingCapabilities>
        </tt:Media>
      </tds:Capabilities>
    </tds:GetCapabilitiesResponse>
  </s:Body>
</s:Envelope>`, xmlEscape(xaddr), xmlEscape(mediaAddr))
		w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(resp))
		return
	}

	if isDeviceInfo || r.Method == http.MethodGet {
		if !t.checkBasicAuth(w, r, st, false) {
			return
		}
		resp := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tds="http://www.onvif.org/ver10/device/wsdl">
  <s:Body>
    <tds:GetDeviceInformationResponse>
      <tds:Manufacturer>%s</tds:Manufacturer>
      <tds:Model>%s</tds:Model>
      <tds:FirmwareVersion>%s</tds:FirmwareVersion>
      <tds:SerialNumber>%s</tds:SerialNumber>
      <tds:HardwareId>%s</tds:HardwareId>
    </tds:GetDeviceInformationResponse>
  </s:Body>
</s:Envelope>`,
			xmlEscape(st.Manufacturer),
			xmlEscape(st.Model),
			xmlEscape(st.Firmware.Version),
			xmlEscape(st.Serial),
			xmlEscape(st.Firmware.HardwareID),
		)
		w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(resp))
		return
	}

	w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Reason><s:Text xml:lang="en">Action Not Supported</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>`))
}

// -----------------------------------------------------------------------------
// Axis VAPIX (/axis-cgi/param.cgi)
// -----------------------------------------------------------------------------

func (t *Twin) handleAxisParamCGI(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	if !t.checkBasicAuth(w, r, st, false) {
		return
	}

	_ = r.ParseForm()
	action := strings.ToLower(strings.TrimSpace(r.FormValue("action")))
	if action == "" {
		action = "list"
	}

	switch action {
	case "update":
		updated := make(map[string]string)
		t.mu.Lock()
		st = t.loadStateLocked(r.Context())
		for k, vals := range r.Form {
			if strings.EqualFold(k, "action") || len(vals) == 0 {
				continue
			}
			val := vals[0]
			paramKey := k
			if !strings.HasPrefix(paramKey, "root.") {
				paramKey = "root." + paramKey
			}
			st.Params[paramKey] = val
			updated[paramKey] = val
			if strings.EqualFold(paramKey, "root.Network.HostName") {
				st.Hostname = val
			}
		}
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		if len(updated) > 0 {
			t.emitEvent("iot", "info", "http", fmt.Sprintf("Axis VAPIX updated %d parameter(s)", len(updated)), map[string]any{
				"params": updated,
			})
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK\n"))

	default: // "list"
		group := strings.TrimSpace(r.FormValue("group"))
		all := map[string]string{
			"root.Brand.Brand":                        st.Manufacturer,
			"root.Brand.ProdFullName":                 fmt.Sprintf("%s %s", st.Model, st.DeviceType),
			"root.Brand.ProdShortName":                st.Model,
			"root.Brand.ProdType":                     st.DeviceType,
			"root.Properties.API.HTTP.Version":        "3",
			"root.Properties.Firmware.Version":        st.Firmware.Version,
			"root.Properties.Firmware.BuildDate":      st.Firmware.ReleaseDate,
			"root.Properties.System.SerialNumber":     st.Serial,
			"root.Properties.System.HardwareID":       st.Firmware.HardwareID,
			"root.Network.HostName":                   st.Hostname,
			"root.Network.eth0.IPAddress":             t.ipString(),
			"root.Network.eth0.MACAddress":            st.MACAddress,
		}
		for k, v := range st.Params {
			all[k] = v
		}

		keys := make([]string, 0, len(all))
		for k := range all {
			if matchAxisParamGroup(k, group) {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)

		var b strings.Builder
		for _, k := range keys {
			fmt.Fprintf(&b, "%s=%s\n", k, all[k])
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(b.String()))
	}
}

func matchAxisParamGroup(key, group string) bool {
	if group == "" || group == "*" {
		return true
	}
	normGroup := strings.TrimSuffix(strings.TrimSuffix(group, ".*"), ".")
	if !strings.HasPrefix(strings.ToLower(normGroup), "root.") {
		normGroup = "root." + normGroup
	}
	lowKey := strings.ToLower(key)
	lowGroup := strings.ToLower(normGroup)
	return lowKey == lowGroup || strings.HasPrefix(lowKey, lowGroup+".")
}

// -----------------------------------------------------------------------------
// Hikvision ISAPI (/ISAPI/System/deviceInfo)
// -----------------------------------------------------------------------------

type hikvisionDeviceInfoXML struct {
	XMLName              xml.Name `xml:"DeviceInfo"`
	Version              string   `xml:"version,attr"`
	XMLNS                string   `xml:"xmlns,attr"`
	DeviceName           string   `xml:"deviceName"`
	DeviceID             string   `xml:"deviceID"`
	Model                string   `xml:"model"`
	SerialNumber         string   `xml:"serialNumber"`
	MACAddress           string   `xml:"macAddress"`
	FirmwareVersion      string   `xml:"firmwareVersion"`
	FirmwareReleasedDate string   `xml:"firmwareReleasedDate"`
	EncoderVersion       string   `xml:"encoderVersion"`
	DeviceType           string   `xml:"deviceType"`
	HardwareVersion      string   `xml:"hardwareVersion"`
	TelecontrolID        int      `xml:"telecontrolID"`
}

func (t *Twin) handleHikvisionDeviceInfo(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	if !t.checkBasicAuth(w, r, st, false) {
		return
	}

	if r.Method == http.MethodPut {
		var req struct {
			DeviceName string `xml:"deviceName"`
		}
		if err := xml.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
			w.Header().Set("Content-Type", "application/xml; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`<ResponseStatus version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema"><statusCode>4</statusCode><statusString>Invalid XML Content</statusString></ResponseStatus>`))
			return
		}
		if strings.TrimSpace(req.DeviceName) != "" {
			t.mu.Lock()
			st = t.loadStateLocked(r.Context())
			st.Hostname = strings.TrimSpace(req.DeviceName)
			_ = t.saveStateLocked(r.Context(), st)
			t.mu.Unlock()
			t.emitEvent("iot", "info", "http", fmt.Sprintf("ISAPI deviceName updated to %q", st.Hostname), map[string]any{
				"device_name": st.Hostname,
			})
		}
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><ResponseStatus version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema"><requestURL>/ISAPI/System/deviceInfo</requestURL><statusCode>1</statusCode><statusString>OK</statusString><subStatusCode>ok</subStatusCode></ResponseStatus>`))
		return
	}

	payload := hikvisionDeviceInfoXML{
		Version:              "2.0",
		XMLNS:                "http://www.hikvision.com/ver20/XMLSchema",
		DeviceName:           st.Hostname,
		DeviceID:             t.id,
		Model:                st.Model,
		SerialNumber:         st.Serial,
		MACAddress:           st.MACAddress,
		FirmwareVersion:      st.Firmware.Version,
		FirmwareReleasedDate: st.Firmware.ReleaseDate,
		EncoderVersion:       "V5.0 build 240812",
		DeviceType:           st.DeviceType,
		HardwareVersion:      st.Firmware.HardwareID,
		TelecontrolID:        88,
	}
	out, _ := xml.MarshalIndent(payload, "", "  ")
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(out)
}

// -----------------------------------------------------------------------------
// REST API: /api/v1/topics
// -----------------------------------------------------------------------------

func (t *Twin) handleTopicsAPI(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	if !t.checkBasicAuth(w, r, st, false) {
		return
	}

	subTopic := strings.TrimPrefix(r.URL.Path, "/api/v1/topics")
	subTopic = strings.TrimPrefix(subTopic, "/")

	switch r.Method {
	case http.MethodGet:
		if subTopic != "" {
			msg, ok := st.Topics[subTopic]
			if !ok {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "topic not found"})
				return
			}
			writeJSON(w, http.StatusOK, msg)
			return
		}
		list := make([]TopicMessage, 0, len(st.Topics))
		for _, m := range st.Topics {
			list = append(list, m)
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Topic < list[j].Topic })
		writeJSON(w, http.StatusOK, map[string]any{
			"count":  len(list),
			"topics": list,
		})

	case http.MethodPost, http.MethodPut:
		var req struct {
			Topic    string `json:"topic"`
			Payload  string `json:"payload"`
			QoS      uint8  `json:"qos"`
			Retained *bool  `json:"retained"`
			Retain   *bool  `json:"retain"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
			return
		}
		if req.Topic == "" {
			req.Topic = subTopic
		}
		req.Topic = strings.TrimSpace(req.Topic)
		if req.Topic == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "topic is required"})
			return
		}
		retain := true
		if req.Retained != nil {
			retain = *req.Retained
		} else if req.Retain != nil {
			retain = *req.Retain
		}
		msg := t.storeAndFanoutTopic(r.Context(), req.Topic, req.Payload, req.QoS, retain, "http-api", 0)
		t.emitEvent("iot", "info", "mqtt", fmt.Sprintf("HTTP topic publish to %s (%d bytes)", msg.Topic, len(msg.Payload)), map[string]any{
			"topic":    msg.Topic,
			"payload":  msg.Payload,
			"retained": msg.Retained,
			"via":      "http",
		})
		writeJSON(w, http.StatusOK, msg)

	case http.MethodDelete:
		if subTopic == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "topic path required"})
			return
		}
		t.mu.Lock()
		st = t.loadStateLocked(r.Context())
		_, existed := st.Topics[subTopic]
		delete(st.Topics, subTopic)
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()
		if !existed {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "topic not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": subTopic})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

// -----------------------------------------------------------------------------
// REST API: /api/v1/sensors
// -----------------------------------------------------------------------------

func (t *Twin) handleSensorsAPI(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	if !t.checkBasicAuth(w, r, st, false) {
		return
	}

	sensorName := strings.TrimPrefix(r.URL.Path, "/api/v1/sensors")
	sensorName = strings.TrimPrefix(sensorName, "/")

	switch r.Method {
	case http.MethodGet:
		if sensorName != "" {
			sr, ok := st.Sensors[sensorName]
			if !ok {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "sensor not found"})
				return
			}
			writeJSON(w, http.StatusOK, sr)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"device_id": t.id,
			"sensors":   st.Sensors,
		})

	case http.MethodPut, http.MethodPost:
		now := time.Now().UTC().Format(time.RFC3339)
		if sensorName != "" {
			var req struct {
				Value  *float64 `json:"value"`
				Unit   string   `json:"unit"`
				Status string   `json:"status"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
				return
			}
			if req.Value == nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "value is required"})
				return
			}
			t.mu.Lock()
			st = t.loadStateLocked(r.Context())
			sr := st.Sensors[sensorName]
			sr.Name = sensorName
			sr.Value = *req.Value
			if req.Unit != "" {
				sr.Unit = req.Unit
			}
			if req.Status != "" {
				sr.Status = req.Status
			} else if sr.Status == "" {
				sr.Status = "ok"
			}
			sr.UpdatedAt = now
			st.Sensors[sensorName] = sr
			_ = t.saveStateLocked(r.Context(), st)
			t.mu.Unlock()

			t.emitEvent("iot", "info", "http", fmt.Sprintf("Sensor %s updated to %g %s", sr.Name, sr.Value, sr.Unit), map[string]any{
				"sensor": sr.Name,
				"value":  sr.Value,
				"unit":   sr.Unit,
			})
			writeJSON(w, http.StatusOK, sr)
			return
		}

		// Bulk update: accept either {"sensors": {...}} or {"name": "...", "value": 23.5} or {"temperature_c": 23.5}.
		var raw map[string]any
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&raw); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
			return
		}
		if len(raw) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "empty payload"})
			return
		}

		updated := make(map[string]SensorReading)
		t.mu.Lock()
		st = t.loadStateLocked(r.Context())

		if nameVal, ok := raw["name"].(string); ok && nameVal != "" {
			if valNum, ok := raw["value"].(float64); ok {
				sr := st.Sensors[nameVal]
				sr.Name = nameVal
				sr.Value = valNum
				if u, ok := raw["unit"].(string); ok && u != "" {
					sr.Unit = u
				}
				if s, ok := raw["status"].(string); ok && s != "" {
					sr.Status = s
				} else if sr.Status == "" {
					sr.Status = "ok"
				}
				sr.UpdatedAt = now
				st.Sensors[nameVal] = sr
				updated[nameVal] = sr
			}
		} else {
			source := raw
			if nested, ok := raw["sensors"].(map[string]any); ok {
				source = nested
			}
			for k, v := range source {
				switch val := v.(type) {
				case float64:
					sr := st.Sensors[k]
					sr.Name = k
					sr.Value = val
					if sr.Status == "" {
						sr.Status = "ok"
					}
					sr.UpdatedAt = now
					st.Sensors[k] = sr
					updated[k] = sr
				case map[string]any:
					sr := st.Sensors[k]
					sr.Name = k
					if f, ok := val["value"].(float64); ok {
						sr.Value = f
					}
					if u, ok := val["unit"].(string); ok && u != "" {
						sr.Unit = u
					}
					if s, ok := val["status"].(string); ok && s != "" {
						sr.Status = s
					} else if sr.Status == "" {
						sr.Status = "ok"
					}
					sr.UpdatedAt = now
					st.Sensors[k] = sr
					updated[k] = sr
				}
			}
		}
		_ = t.saveStateLocked(r.Context(), st)
		sensorsCopy := st.Sensors
		t.mu.Unlock()

		if len(updated) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "no valid sensor updates provided"})
			return
		}
		t.emitEvent("iot", "info", "http", fmt.Sprintf("Updated %d sensor reading(s)", len(updated)), map[string]any{
			"updated": updated,
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"device_id": t.id,
			"sensors":   sensorsCopy,
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

// -----------------------------------------------------------------------------
// REST API: /api/v1/doors (Access Control lock/unlock + badge swipe log)
// -----------------------------------------------------------------------------

func (t *Twin) handleDoorsAPI(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	if !t.checkBasicAuth(w, r, st, false) {
		return
	}

	sub := strings.TrimPrefix(r.URL.Path, "/api/v1/doors")
	sub = strings.TrimPrefix(sub, "/")

	switch r.Method {
	case http.MethodGet:
		if sub == "swipes" {
			writeJSON(w, http.StatusOK, map[string]any{
				"count":     len(st.SwipeLog),
				"swipe_log": st.SwipeLog,
			})
			return
		}
		if sub != "" {
			for _, d := range st.Doors {
				if d.ID == sub {
					writeJSON(w, http.StatusOK, d)
					return
				}
			}
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "door not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"doors":     st.Doors,
			"swipe_log": st.SwipeLog,
		})

	case http.MethodPost, http.MethodPut:
		var req struct {
			DoorID     string `json:"door_id"`
			Action     string `json:"action"` // "lock" | "unlock" | "swipe"
			BadgeID    string `json:"badge_id"`
			Cardholder string `json:"cardholder"`
			Granted    *bool  `json:"granted"`
			Reason     string `json:"reason"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req)

		// Support /api/v1/doors/{door_id}/{action}
		if sub != "" {
			parts := strings.Split(sub, "/")
			if len(parts) >= 1 && req.DoorID == "" {
				req.DoorID = parts[0]
			}
			if len(parts) >= 2 && req.Action == "" {
				req.Action = parts[1]
			}
		}

		action := strings.ToLower(strings.TrimSpace(req.Action))
		if action == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "action is required (lock, unlock, swipe)"})
			return
		}

		now := time.Now().UTC().Format(time.RFC3339)

		t.mu.Lock()
		st = t.loadStateLocked(r.Context())
		if len(st.Doors) == 0 {
			st.Doors = []DoorState{{
				ID:        "door-1",
				Name:      "Primary Door",
				State:     "locked",
				UpdatedAt: now,
			}}
		}
		doorIdx := -1
		if req.DoorID == "" {
			doorIdx = 0
		} else {
			for i := range st.Doors {
				if st.Doors[i].ID == req.DoorID {
					doorIdx = i
					break
				}
			}
		}
		if doorIdx < 0 {
			t.mu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "door not found"})
			return
		}

		door := &st.Doors[doorIdx]
		var swipe *BadgeSwipe
		switch action {
		case "unlock":
			door.State = "unlocked"
			door.UpdatedAt = now
			if req.BadgeID != "" {
				door.LastBadge = req.BadgeID
			}
		case "lock":
			door.State = "locked"
			door.ForcedOpen = false
			door.HeldOpen = false
			door.UpdatedAt = now
		case "swipe":
			granted := true
			if req.Granted != nil {
				granted = *req.Granted
			}
			reason := req.Reason
			if reason == "" {
				if granted {
					reason = "valid_credential"
				} else {
					reason = "access_denied"
				}
			}
			badge := req.BadgeID
			if badge == "" {
				badge = "HID-UNKNOWN"
			}
			entry := BadgeSwipe{
				ID:         fmt.Sprintf("swp-%04d", len(st.SwipeLog)+1),
				DoorID:     door.ID,
				BadgeID:    badge,
				Cardholder: req.Cardholder,
				Granted:    granted,
				Reason:     reason,
				Timestamp:  now,
			}
			st.SwipeLog = append(st.SwipeLog, entry)
			swipe = &entry
			if granted {
				door.State = "unlocked"
				door.LastBadge = badge
				door.UpdatedAt = now
			}
		default:
			t.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unsupported door action"})
			return
		}

		doorCopy := *door
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		// Mirror door state to MQTT topic when MQTT is enabled.
		if st.serviceEnabled("mqtt") {
			payloadBytes, _ := json.Marshal(map[string]any{
				"door_id": doorCopy.ID,
				"state":   doorCopy.State,
				"action":  action,
			})
			t.storeAndFanoutTopic(r.Context(), fmt.Sprintf("building/access/%s/state", doorCopy.ID), string(payloadBytes), 0, true, t.id, 0)
		}

		sev := "info"
		if action == "unlock" || (swipe != nil && !swipe.Granted) {
			sev = "warn"
		}
		t.emitEvent("security", sev, "http", fmt.Sprintf("Door %s action=%s state=%s", doorCopy.ID, action, doorCopy.State), map[string]any{
			"door_id": doorCopy.ID,
			"action":  action,
			"state":   doorCopy.State,
			"badge":   req.BadgeID,
		})

		resp := map[string]any{
			"door": doorCopy,
		}
		if swipe != nil {
			resp["swipe"] = swipe
		}
		writeJSON(w, http.StatusOK, resp)

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

// -----------------------------------------------------------------------------
// REST API: /api/v1/firmware
// -----------------------------------------------------------------------------

func (t *Twin) handleFirmwareAPI(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	if !t.checkBasicAuth(w, r, st, false) {
		return
	}

	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, st.Firmware)

	case http.MethodPost, http.MethodPut:
		var req struct {
			Version     string `json:"version"`
			ReleaseDate string `json:"release_date"`
			SHA256      string `json:"sha256"`
			ImageURL    string `json:"image_url"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
			return
		}
		req.Version = strings.TrimSpace(req.Version)
		if req.Version == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "version is required"})
			return
		}

		now := time.Now().UTC().Format(time.RFC3339)

		t.mu.Lock()
		st = t.loadStateLocked(r.Context())
		prevVer := st.Firmware.Version
		st.Firmware.Version = req.Version
		if req.ReleaseDate != "" {
			st.Firmware.ReleaseDate = req.ReleaseDate
		} else {
			st.Firmware.ReleaseDate = time.Now().UTC().Format("2006-01-02")
		}
		st.Firmware.LastUpdated = now
		st.Firmware.UpgradeHistory = append(st.Firmware.UpgradeHistory, FirmwareUpgrade{
			FromVersion: prevVer,
			ToVersion:   req.Version,
			SHA256:      req.SHA256,
			ImageURL:    req.ImageURL,
			Timestamp:   now,
		})
		st.SNMP.SysDescr = fmt.Sprintf("%s %s; Firmware %s", st.Manufacturer, st.Model, st.Firmware.Version)
		_ = t.saveStateLocked(r.Context(), st)
		fwCopy := st.Firmware
		t.mu.Unlock()

		t.emitEvent("audit", "warn", "http", fmt.Sprintf("Firmware upgraded from %s to %s", prevVer, req.Version), map[string]any{
			"from_version": prevVer,
			"to_version":   req.Version,
			"sha256":       req.SHA256,
			"image_url":    req.ImageURL,
		})
		writeJSON(w, http.StatusOK, fwCopy)

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

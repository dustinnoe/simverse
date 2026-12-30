package iot

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// TopicMessage represents the latest or retained MQTT payload stored for a topic.
type TopicMessage struct {
	Topic     string `json:"topic"`
	Payload   string `json:"payload"`
	QoS       uint8  `json:"qos"`
	Retained  bool   `json:"retained"`
	ClientID  string `json:"client_id,omitempty"`
	UpdatedAt string `json:"updated_at"`
}

// SensorReading represents a named telemetry/control point on the IoT device.
type SensorReading struct {
	Name      string  `json:"name"`
	Value     float64 `json:"value"`
	Unit      string  `json:"unit"`
	Status    string  `json:"status,omitempty"`
	UpdatedAt string  `json:"updated_at"`
}

// DoorState represents a physical access-controlled door managed by a badge controller.
type DoorState struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	State      string `json:"state"` // "locked" | "unlocked"
	ForcedOpen bool   `json:"forced_open"`
	HeldOpen   bool   `json:"held_open"`
	LastBadge  string `json:"last_badge,omitempty"`
	UpdatedAt  string `json:"updated_at"`
}

// BadgeSwipe represents an immutable access-control swipe log entry.
type BadgeSwipe struct {
	ID         string `json:"id"`
	DoorID     string `json:"door_id"`
	BadgeID    string `json:"badge_id"`
	Cardholder string `json:"cardholder"`
	Granted    bool   `json:"granted"`
	Reason     string `json:"reason,omitempty"`
	Timestamp  string `json:"timestamp"`
}

// FirmwareUpgrade records a firmware update event.
type FirmwareUpgrade struct {
	FromVersion string `json:"from_version"`
	ToVersion   string `json:"to_version"`
	SHA256      string `json:"sha256,omitempty"`
	ImageURL    string `json:"image_url,omitempty"`
	Timestamp   string `json:"timestamp"`
}

// FirmwareInfo stores current firmware metadata and upgrade history.
type FirmwareInfo struct {
	Version        string            `json:"version"`
	ReleaseDate    string            `json:"release_date"`
	HardwareID     string            `json:"hardware_id"`
	Bootloader     string            `json:"bootloader"`
	LastUpdated    string            `json:"last_updated"`
	UpgradeHistory []FirmwareUpgrade `json:"upgrade_history,omitempty"`
}

// SNMPConfig holds SNMPv1/v2c responder configuration.
type SNMPConfig struct {
	Enabled     *bool  `json:"enabled,omitempty"`
	Community   string `json:"community,omitempty"`
	SysDescr    string `json:"sys_descr,omitempty"`
	SysObjectID string `json:"sys_object_id,omitempty"`
	SysContact  string `json:"sys_contact,omitempty"`
	SysLocation string `json:"sys_location,omitempty"`
}

// BACnetConfig holds BACnet/IP identity fields.
type BACnetConfig struct {
	DeviceID   uint32 `json:"device_id,omitempty"`
	VendorID   uint16 `json:"vendor_id,omitempty"`
	ObjectName string `json:"object_name,omitempty"`
}

// ServicesConfig allows per-instance overrides of protocol listeners.
type ServicesConfig struct {
	HTTP   *bool `json:"http,omitempty"`
	HTTPS  *bool `json:"https,omitempty"`
	SNMP   *bool `json:"snmp,omitempty"`
	RTSP   *bool `json:"rtsp,omitempty"`
	MQTT   *bool `json:"mqtt,omitempty"`
	BACnet *bool `json:"bacnet,omitempty"`
}

// TLSConfig configures optional vendor self-signed TLS certificates.
type TLSConfig struct {
	ApplianceCert bool `json:"appliance_cert,omitempty"`
}

// DeviceState is the full persisted state of an IoT device twin.
type DeviceState struct {
	Profile          string                   `json:"profile"`
	Hostname         string                   `json:"hostname"`
	Manufacturer     string                   `json:"manufacturer"`
	Model            string                   `json:"model"`
	DeviceType       string                   `json:"device_type"`
	Serial           string                   `json:"serial"`
	MACAddress       string                   `json:"mac_address"`
	Location         string                   `json:"location"`
	Username         string                   `json:"username"`
	Password         string                   `json:"password"`
	AuthRequired     *bool                    `json:"auth_required,omitempty"`
	MQTTAuthRequired bool                     `json:"mqtt_auth_required,omitempty"`
	RTSPPath         string                   `json:"rtsp_path"`
	RTSPServer       string                   `json:"rtsp_server"`
	Firmware         FirmwareInfo             `json:"firmware"`
	Topics           map[string]TopicMessage  `json:"topics"`
	Sensors          map[string]SensorReading `json:"sensors"`
	Doors            []DoorState              `json:"doors,omitempty"`
	SwipeLog         []BadgeSwipe             `json:"swipe_log,omitempty"`
	Params           map[string]string        `json:"params,omitempty"`
	SNMP             SNMPConfig               `json:"snmp"`
	BACnet           BACnetConfig             `json:"bacnet"`
	Services         ServicesConfig           `json:"services"`
	TLS              TLSConfig                `json:"tls"`
}

func boolPtr(v bool) *bool { return &v }

func (st *DeviceState) effectiveProfile() Profile {
	return ResolveProfile(st.Profile)
}

func (st *DeviceState) effectiveCommunity() string {
	if strings.TrimSpace(st.SNMP.Community) != "" {
		return st.SNMP.Community
	}
	return "public"
}

func (st *DeviceState) isHTTPAuthRequired() bool {
	if st.AuthRequired != nil {
		return *st.AuthRequired
	}
	return st.Username != "" || st.Password != ""
}

func (st *DeviceState) serviceEnabled(proto string) bool {
	p := st.effectiveProfile()
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "http":
		if st.Services.HTTP != nil {
			return *st.Services.HTTP
		}
		return p.EnableHTTP
	case "https":
		if st.Services.HTTPS != nil {
			return *st.Services.HTTPS
		}
		return p.EnableHTTPS
	case "snmp":
		if st.SNMP.Enabled != nil {
			return *st.SNMP.Enabled
		}
		if st.Services.SNMP != nil {
			return *st.Services.SNMP
		}
		return p.EnableSNMP
	case "rtsp":
		if st.Services.RTSP != nil {
			return *st.Services.RTSP
		}
		return p.EnableRTSP
	case "mqtt":
		if st.Services.MQTT != nil {
			return *st.Services.MQTT
		}
		return p.EnableMQTT
	case "bacnet":
		if st.Services.BACnet != nil {
			return *st.Services.BACnet
		}
		return p.EnableBACnet
	default:
		return false
	}
}

func baselineStateForProfile(id, hostname, ipStr string, p Profile) DeviceState {
	shortHost := strings.SplitN(hostname, ".", 2)[0]
	if shortHost == "" {
		shortHost = id
	}
	now := time.Date(2025, 1, 15, 8, 0, 0, 0, time.UTC).Format(time.RFC3339)

	st := DeviceState{
		Profile:      p.ID,
		Hostname:     shortHost,
		Manufacturer: p.Manufacturer,
		Model:        p.Model,
		DeviceType:   p.DeviceType,
		Serial:       deterministicSerial(id, p.ID),
		MACAddress:   deterministicMAC(id, p.ID),
		Location:     p.DefaultLocation,
		Username:     "admin",
		Password:     "simverse",
		RTSPPath:     p.RTSPPath,
		RTSPServer:   p.RTSPServer,
		Firmware: FirmwareInfo{
			Version:     p.FirmwareVersion,
			ReleaseDate: p.ReleaseDate,
			HardwareID:  p.HardwareID,
			Bootloader:  p.Bootloader,
			LastUpdated: now,
		},
		Topics:  make(map[string]TopicMessage),
		Sensors: make(map[string]SensorReading),
		Params:  make(map[string]string),
		SNMP: SNMPConfig{
			Community:   "public",
			SysDescr:    p.SysDescr,
			SysObjectID: p.SysObjectID,
			SysContact:  "facilities@simverse.local",
			SysLocation: p.DefaultLocation,
		},
		BACnet: BACnetConfig{
			DeviceID:   p.BACnetDeviceID,
			VendorID:   p.BACnetVendorID,
			ObjectName: shortHost,
		},
	}

	switch p.ID {
	case "axis_camera":
		st.Sensors["temperature_c"] = SensorReading{Name: "temperature_c", Value: 36.4, Unit: "C", Status: "ok", UpdatedAt: now}
		st.Sensors["ir_lux"] = SensorReading{Name: "ir_lux", Value: 245.0, Unit: "lux", Status: "day", UpdatedAt: now}
		st.Sensors["motion_detected"] = SensorReading{Name: "motion_detected", Value: 0, Unit: "bool", Status: "clear", UpdatedAt: now}
		st.Params["root.Image.I0.Appearance.Resolution"] = "1920x1080"
		st.Params["root.Image.I0.Stream.FPS"] = "30"
		st.Params["root.Image.I0.Stream.H264.Profile"] = "high"
		st.Params["root.Network.ZeroConf.Enabled"] = "yes"
	case "hikvision_nvr":
		st.Sensors["temperature_c"] = SensorReading{Name: "temperature_c", Value: 41.2, Unit: "C", Status: "ok", UpdatedAt: now}
		st.Sensors["hdd_usage_pct"] = SensorReading{Name: "hdd_usage_pct", Value: 64.5, Unit: "%", Status: "ok", UpdatedAt: now}
		st.Sensors["active_channels"] = SensorReading{Name: "active_channels", Value: 12, Unit: "channels", Status: "recording", UpdatedAt: now}
	case "mqtt_gateway":
		st.Sensors["temperature_c"] = SensorReading{Name: "temperature_c", Value: 22.8, Unit: "C", Status: "ok", UpdatedAt: now}
		st.Sensors["humidity_pct"] = SensorReading{Name: "humidity_pct", Value: 44.0, Unit: "%RH", Status: "ok", UpdatedAt: now}
		st.Sensors["power_watts"] = SensorReading{Name: "power_watts", Value: 1840.5, Unit: "W", Status: "normal", UpdatedAt: now}
		st.Topics["building/gateway/status"] = TopicMessage{
			Topic:     "building/gateway/status",
			Payload:   `{"status":"online","uptime_s":86400,"connected_nodes":14}`,
			QoS:       0,
			Retained:  true,
			ClientID:  id,
			UpdatedAt: now,
		}
		st.Topics["building/floor2/temperature"] = TopicMessage{
			Topic:     "building/floor2/temperature",
			Payload:   "22.8",
			QoS:       0,
			Retained:  true,
			ClientID:  id,
			UpdatedAt: now,
		}
	case "badge_controller":
		st.Sensors["cabinet_tamper"] = SensorReading{Name: "cabinet_tamper", Value: 0, Unit: "bool", Status: "closed", UpdatedAt: now}
		st.Sensors["battery_volts"] = SensorReading{Name: "battery_volts", Value: 13.4, Unit: "V", Status: "ok", UpdatedAt: now}
		st.Doors = []DoorState{
			{
				ID:        "door-1",
				Name:      "North Lobby Main Entry",
				State:     "locked",
				LastBadge: "HID-004819",
				UpdatedAt: now,
			},
			{
				ID:        "door-2",
				Name:      "Server Room Mantrap",
				State:     "locked",
				LastBadge: "HID-001042",
				UpdatedAt: now,
			},
		}
		st.SwipeLog = []BadgeSwipe{
			{
				ID:         "swp-0001",
				DoorID:     "door-1",
				BadgeID:    "HID-004819",
				Cardholder: "Alice Rivera",
				Granted:    true,
				Reason:     "valid_credential",
				Timestamp:  now,
			},
		}
		st.Topics["building/access/door-1/state"] = TopicMessage{
			Topic:     "building/access/door-1/state",
			Payload:   `{"door_id":"door-1","state":"locked"}`,
			QoS:       0,
			Retained:  true,
			ClientID:  id,
			UpdatedAt: now,
		}
	case "smart_thermostat":
		st.Sensors["temperature_c"] = SensorReading{Name: "temperature_c", Value: 21.5, Unit: "C", Status: "ok", UpdatedAt: now}
		st.Sensors["setpoint_c"] = SensorReading{Name: "setpoint_c", Value: 22.0, Unit: "C", Status: "heating_idle", UpdatedAt: now}
		st.Sensors["humidity_pct"] = SensorReading{Name: "humidity_pct", Value: 46.2, Unit: "%RH", Status: "ok", UpdatedAt: now}
		st.Sensors["co2_ppm"] = SensorReading{Name: "co2_ppm", Value: 520.0, Unit: "ppm", Status: "good", UpdatedAt: now}
		st.Topics["building/hvac/zone2/temperature"] = TopicMessage{
			Topic:     "building/hvac/zone2/temperature",
			Payload:   "21.5",
			QoS:       0,
			Retained:  true,
			ClientID:  id,
			UpdatedAt: now,
		}
		st.Topics["building/hvac/zone2/setpoint"] = TopicMessage{
			Topic:     "building/hvac/zone2/setpoint",
			Payload:   "22.0",
			QoS:       0,
			Retained:  true,
			ClientID:  id,
			UpdatedAt: now,
		}
	}

	if ipStr != "" {
		st.Params["root.Network.eth0.IPAddress"] = ipStr
	}
	return st
}

// seedConfig represents supported configuration fields accepted by Twin.Seed.
type seedConfig struct {
	Profile          string                   `json:"profile"`
	Hostname         string                   `json:"hostname"`
	Manufacturer     string                   `json:"manufacturer"`
	Model            string                   `json:"model"`
	DeviceType       string                   `json:"device_type"`
	Serial           string                   `json:"serial"`
	MACAddress       string                   `json:"mac_address"`
	Location         string                   `json:"location"`
	Username         *string                  `json:"username"`
	Password         *string                  `json:"password"`
	AuthRequired     *bool                    `json:"auth_required"`
	MQTTAuthRequired *bool                    `json:"mqtt_auth_required"`
	Community        string                   `json:"community"`
	FirmwareVersion  string                   `json:"firmware_version"`
	RTSPPath         string                   `json:"rtsp_path"`
	BACnetDeviceID   *uint32                  `json:"bacnet_device_id"`
	BACnetVendorID   *uint16                  `json:"bacnet_vendor_id"`
	Topics           map[string]any           `json:"topics"`
	Sensors          map[string]any           `json:"sensors"`
	Doors            []DoorState              `json:"doors"`
	Params           map[string]string        `json:"params"`
	SNMP             *SNMPConfig              `json:"snmp"`
	BACnet           *BACnetConfig            `json:"bacnet"`
	Services         *ServicesConfig          `json:"services"`
	TLS              *TLSConfig               `json:"tls"`
}

func decodeSeed(data map[string]any) (seedConfig, error) {
	var cfg seedConfig
	if len(data) == 0 {
		return cfg, nil
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return cfg, fmt.Errorf("marshal iot seed: %w", err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("decode iot seed: %w", err)
	}
	return cfg, nil
}

package bmc

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Account represents a local BMC user account shared across Redfish and SSH.
type Account struct {
	ID       string `json:"id"`
	UserName string `json:"username"`
	Password string `json:"password"`
	RoleID   string `json:"role_id"` // Administrator | Operator | ReadOnly
	Enabled  bool   `json:"enabled"`
}

// Session represents an authenticated Redfish X-Auth-Token session.
type Session struct {
	ID          string `json:"id"`
	Token       string `json:"token"`
	UserName    string `json:"username"`
	RoleID      string `json:"role_id"`
	CreatedTime string `json:"created_time"`
}

// BootConfig stores Redfish ComputerSystem.Boot override settings.
type BootConfig struct {
	Enabled string `json:"enabled"` // Disabled | Once | Continuous
	Target  string `json:"target"`  // None | Pxe | Hdd | Cd | BiosSetup | Usb | UefiTarget
	Mode    string `json:"mode"`    // UEFI | Legacy
}

// SELEntry represents a single BMC System Event Log (SEL) record.
type SELEntry struct {
	ID         string `json:"id"`
	Created    string `json:"created"`
	Severity   string `json:"severity"` // OK | Warning | Critical
	Message    string `json:"message"`
	SensorType string `json:"sensor_type"`
	EntryType  string `json:"entry_type"`
}

// FirmwareItem represents an entry under /redfish/v1/UpdateService/FirmwareInventory.
type FirmwareItem struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Updateable  bool   `json:"updateable"`
	Description string `json:"description"`
}

// ServicesConfig toggles individual protocol listeners on the BMC twin.
type ServicesConfig struct {
	HTTPS *bool `json:"https,omitempty"`
	HTTP  *bool `json:"http,omitempty"`
	SSH   *bool `json:"ssh,omitempty"`
	SNMP  *bool `json:"snmp,omitempty"`
	IPMI  *bool `json:"ipmi,omitempty"`
}

// SNMPConfig configures SNMPv1/v2c metadata and community string.
type SNMPConfig struct {
	Community   string `json:"community,omitempty"`
	SysDescr    string `json:"sys_descr,omitempty"`
	SysObjectID string `json:"sys_object_id,omitempty"`
	SysLocation string `json:"sys_location,omitempty"`
	SysContact  string `json:"sys_contact,omitempty"`
}

// TLSConfig configures optional vendor self-signed appliance certificates.
type TLSConfig struct {
	ApplianceCert bool `json:"appliance_cert,omitempty"`
}

// DeviceState is the complete persisted state of a BMC twin.
type DeviceState struct {
	Profile           string         `json:"profile"`
	Hostname          string         `json:"hostname"`
	Manufacturer      string         `json:"manufacturer"`
	Model             string         `json:"model"`
	SKU               string         `json:"sku"`
	BMCName           string         `json:"bmc_name"`
	FirmwareVersion   string         `json:"firmware_version"`
	BiosVersion       string         `json:"bios_version"`
	SerialNumber      string         `json:"serial_number"`
	UUID              string         `json:"uuid"`
	MACAddress        string         `json:"mac_address"`
	AssetTag          string         `json:"asset_tag"`
	SystemID          string         `json:"system_id"`
	ChassisID         string         `json:"chassis_id"`
	ManagerID         string         `json:"manager_id"`
	PowerState        string         `json:"power_state"` // On | Off
	IndicatorLED      string         `json:"indicator_led"`
	Health            string         `json:"health"` // OK | Warning | Critical
	ProcessorModel    string         `json:"processor_model"`
	ProcessorCount    int            `json:"processor_count"`
	CoreCount         int            `json:"core_count"`
	MemoryGiB         int            `json:"memory_gib"`
	Boot              BootConfig     `json:"boot"`
	Accounts          []Account      `json:"accounts"`
	NextAccountID     int            `json:"next_account_id"`
	Sessions          []Session      `json:"sessions"`
	NextSessionID     int            `json:"next_session_id"`
	SELEntries        []SELEntry     `json:"sel_entries"`
	NextSELID         int            `json:"next_sel_id"`
	FirmwareInventory []FirmwareItem `json:"firmware_inventory"`
	Services          ServicesConfig `json:"services"`
	SNMP              SNMPConfig     `json:"snmp"`
	TLS               TLSConfig      `json:"tls"`
	ResetCount        int            `json:"reset_count"`
}

func boolPtr(v bool) *bool { return &v }

func (s DeviceState) serviceEnabled(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "https":
		return s.Services.HTTPS == nil || *s.Services.HTTPS
	case "http":
		return s.Services.HTTP == nil || *s.Services.HTTP
	case "ssh":
		return s.Services.SSH == nil || *s.Services.SSH
	case "snmp":
		return s.Services.SNMP == nil || *s.Services.SNMP
	case "ipmi":
		return s.Services.IPMI == nil || *s.Services.IPMI
	default:
		return false
	}
}

func (s DeviceState) effectiveProfile() Profile {
	return ResolveProfile(s.Profile)
}

func (s DeviceState) effectiveCommunity() string {
	if strings.TrimSpace(s.SNMP.Community) != "" {
		return s.SNMP.Community
	}
	return "public"
}

func (s *DeviceState) appendSEL(severity, sensorType, message string) SELEntry {
	if s.NextSELID <= 0 {
		s.NextSELID = len(s.SELEntries) + 1
	}
	entry := SELEntry{
		ID:         fmt.Sprintf("%d", s.NextSELID),
		Created:    time.Now().UTC().Format(time.RFC3339),
		Severity:   severity,
		Message:    message,
		SensorType: sensorType,
		EntryType:  "SEL",
	}
	s.NextSELID++
	s.SELEntries = append(s.SELEntries, entry)
	return entry
}

func (s DeviceState) authenticateUser(username, password string) (Account, bool) {
	for _, acc := range s.Accounts {
		if !acc.Enabled {
			continue
		}
		if acc.UserName == username && acc.Password == password {
			return acc, true
		}
	}
	return Account{}, false
}

func (s DeviceState) findSessionByToken(token string) (Session, bool) {
	if token == "" {
		return Session{}, false
	}
	for _, sess := range s.Sessions {
		if sess.Token == token {
			return sess, true
		}
	}
	return Session{}, false
}

type seedPayload struct {
	Profile         string          `json:"profile"`
	Hostname        string          `json:"hostname"`
	Model           string          `json:"model"`
	Manufacturer    string          `json:"manufacturer"`
	FirmwareVersion string          `json:"firmware_version"`
	BiosVersion     string          `json:"bios_version"`
	SerialNumber    string          `json:"serial_number"`
	Serial          string          `json:"serial"`
	AssetTag        string          `json:"asset_tag"`
	PowerState      string          `json:"power_state"`
	Health          string          `json:"health"`
	Username        string          `json:"username"`
	Password        string          `json:"password"`
	Community       string          `json:"community"`
	Accounts        []Account       `json:"accounts"`
	Boot            *BootConfig     `json:"boot"`
	Services        *ServicesConfig `json:"services"`
	SNMP            *SNMPConfig     `json:"snmp"`
	TLS             *TLSConfig      `json:"tls"`
}

func decodeSeed(data map[string]any) (seedPayload, error) {
	var sp seedPayload
	if len(data) == 0 {
		return sp, nil
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return sp, fmt.Errorf("encode bmc seed: %w", err)
	}
	if err := json.Unmarshal(raw, &sp); err != nil {
		return sp, fmt.Errorf("decode bmc seed: %w", err)
	}
	return sp, nil
}

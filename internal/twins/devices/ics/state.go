package ics

import (
	"encoding/json"
	"fmt"
	"strings"
)

// PLC operational modes.
const (
	ModeRun     = "RUN"
	ModeStop    = "STOP"
	ModeProgram = "PROGRAM"
)

// DefaultAddressSpaceSize defines the default number of Modbus coils/registers exposed (0..1023).
const DefaultAddressSpaceSize = 1024

// ServicesConfig allows per-protocol listener overrides in scenario YAML.
type ServicesConfig struct {
	Modbus     *bool `json:"modbus,omitempty"`
	S7comm     *bool `json:"s7comm,omitempty"`
	OPCUA      *bool `json:"opcua,omitempty"`
	EtherNetIP *bool `json:"ethernetip,omitempty"`
	HTTP       *bool `json:"http,omitempty"`
	HTTPS      *bool `json:"https,omitempty"`
	SNMP       *bool `json:"snmp,omitempty"`
}

// SNMPConfig controls SNMPv1/v2c metadata for the ICS twin.
type SNMPConfig struct {
	Enabled     *bool  `json:"enabled,omitempty"`
	Community   string `json:"community,omitempty"`
	SysDescr    string `json:"sys_descr,omitempty"`
	SysObjectID string `json:"sys_object_id,omitempty"`
	SysLocation string `json:"sys_location,omitempty"`
	SysContact  string `json:"sys_contact,omitempty"`
}

// TLSConfig controls optional self-signed vendor TLS certificate behavior.
type TLSConfig struct {
	ApplianceCert bool `json:"appliance_cert,omitempty"`
}

// DeviceState holds the full persisted runtime state of an ICS PLC or SCADA HMI twin.
type DeviceState struct {
	Profile          string            `json:"profile"`
	Hostname         string            `json:"hostname"`
	VendorName       string            `json:"vendor_name"`
	Model            string            `json:"model"`
	OrderNumber      string            `json:"order_number"`
	ProductCode      string            `json:"product_code"`
	Firmware         string            `json:"firmware"`
	Serial           string            `json:"serial"`
	PlantID          string            `json:"plant_id"`
	Mode             string            `json:"mode"` // RUN | STOP | PROGRAM
	UnitID           uint8             `json:"unit_id"`
	StrictUnitID     bool              `json:"strict_unit_id,omitempty"`
	AddressSpaceSize int               `json:"address_space_size"`
	Coils            map[uint16]bool   `json:"coils"`
	DiscreteInputs   map[uint16]bool   `json:"discrete_inputs"`
	HoldingRegisters map[uint16]uint16 `json:"holding_registers"`
	InputRegisters   map[uint16]uint16 `json:"input_registers"`
	Services         ServicesConfig    `json:"services"`
	SNMP             SNMPConfig        `json:"snmp"`
	TLS              TLSConfig         `json:"tls"`
}

func (s DeviceState) effectiveProfile() Profile {
	return ResolveProfile(s.Profile, s.Model)
}

func (s DeviceState) effectiveCommunity() string {
	if strings.TrimSpace(s.SNMP.Community) != "" {
		return s.SNMP.Community
	}
	return "public"
}

func (s DeviceState) effectiveAddressSpace() int {
	if s.AddressSpaceSize > 0 {
		return s.AddressSpaceSize
	}
	return DefaultAddressSpaceSize
}

func (s DeviceState) effectiveMode() string {
	switch strings.ToUpper(strings.TrimSpace(s.Mode)) {
	case ModeRun:
		return ModeRun
	case ModeStop:
		return ModeStop
	case ModeProgram:
		return ModeProgram
	default:
		return ModeRun
	}
}

func (s DeviceState) modbusEnabled() bool {
	if s.Services.Modbus != nil {
		return *s.Services.Modbus
	}
	return s.effectiveProfile().EnableModbus
}

func (s DeviceState) s7commEnabled() bool {
	if s.Services.S7comm != nil {
		return *s.Services.S7comm
	}
	return s.effectiveProfile().EnableS7comm
}

func (s DeviceState) opcuaEnabled() bool {
	if s.Services.OPCUA != nil {
		return *s.Services.OPCUA
	}
	return s.effectiveProfile().EnableOPCUA
}

func (s DeviceState) ethernetIPEnabled() bool {
	if s.Services.EtherNetIP != nil {
		return *s.Services.EtherNetIP
	}
	return s.effectiveProfile().EnableEtherNetIP
}

func (s DeviceState) httpEnabled() bool {
	if s.Services.HTTP != nil {
		return *s.Services.HTTP
	}
	return s.effectiveProfile().EnableHTTP
}

func (s DeviceState) httpsEnabled() bool {
	if s.Services.HTTPS != nil {
		return *s.Services.HTTPS
	}
	return s.effectiveProfile().EnableHTTPS
}

func (s DeviceState) snmpEnabled() bool {
	if s.SNMP.Enabled != nil {
		return *s.SNMP.Enabled
	}
	if s.Services.SNMP != nil {
		return *s.Services.SNMP
	}
	return s.effectiveProfile().EnableSNMP
}

func (s DeviceState) activeProtocolNames() []string {
	var protos []string
	if s.modbusEnabled() {
		protos = append(protos, "modbus")
	}
	if s.s7commEnabled() {
		protos = append(protos, "s7comm")
	}
	if s.opcuaEnabled() {
		protos = append(protos, "opcua")
	}
	if s.ethernetIPEnabled() {
		protos = append(protos, "ethernetip")
	}
	if s.httpEnabled() {
		protos = append(protos, "http")
	}
	if s.httpsEnabled() {
		protos = append(protos, "https")
	}
	if s.snmpEnabled() {
		protos = append(protos, "snmp")
	}
	return protos
}

func validateMode(mode string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(mode)) {
	case ModeRun:
		return ModeRun, nil
	case ModeStop:
		return ModeStop, nil
	case ModeProgram:
		return ModeProgram, nil
	default:
		return "", fmt.Errorf("invalid PLC mode %q: expected RUN, STOP, or PROGRAM", mode)
	}
}

type seedConfig struct {
	Profile          string            `json:"profile"`
	Hostname         string            `json:"hostname"`
	VendorName       string            `json:"vendor_name"`
	Model            string            `json:"model"`
	OrderNumber      string            `json:"order_number"`
	ProductCode      string            `json:"product_code"`
	Firmware         string            `json:"firmware"`
	Serial           string            `json:"serial"`
	PlantID          string            `json:"plant_id"`
	Mode             string            `json:"mode"`
	UnitID           *uint8            `json:"unit_id"`
	StrictUnitID     *bool             `json:"strict_unit_id"`
	AddressSpaceSize int               `json:"address_space_size"`
	Community        string            `json:"community"`
	Coils            map[uint16]bool   `json:"coils"`
	DiscreteInputs   map[uint16]bool   `json:"discrete_inputs"`
	HoldingRegisters map[uint16]uint16 `json:"holding_registers"`
	InputRegisters   map[uint16]uint16 `json:"input_registers"`
	Services         *ServicesConfig   `json:"services"`
	SNMP             *SNMPConfig       `json:"snmp"`
	TLS              *TLSConfig        `json:"tls"`
}

func decodeSeed(data map[string]any) (seedConfig, error) {
	var cfg seedConfig
	if len(data) == 0 {
		return cfg, nil
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return cfg, fmt.Errorf("marshal ics seed: %w", err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("decode ics seed: %w", err)
	}
	return cfg, nil
}

func cloneState(st DeviceState) DeviceState {
	out := st
	out.Coils = make(map[uint16]bool, len(st.Coils))
	for k, v := range st.Coils {
		out.Coils[k] = v
	}
	out.DiscreteInputs = make(map[uint16]bool, len(st.DiscreteInputs))
	for k, v := range st.DiscreteInputs {
		out.DiscreteInputs[k] = v
	}
	out.HoldingRegisters = make(map[uint16]uint16, len(st.HoldingRegisters))
	for k, v := range st.HoldingRegisters {
		out.HoldingRegisters[k] = v
	}
	out.InputRegisters = make(map[uint16]uint16, len(st.InputRegisters))
	for k, v := range st.InputRegisters {
		out.InputRegisters[k] = v
	}
	return out
}

func boolPtr(v bool) *bool { return &v }

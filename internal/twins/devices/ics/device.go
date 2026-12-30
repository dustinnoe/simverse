package ics

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/snmpserver"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/gosnmp/gosnmp"
)

// Compile-time interface assertions ensuring Twin implements all required Simverse interfaces.
var (
	_ core.DeviceTwin            = (*Twin)(nil)
	_ core.PortPolicyTwin        = (*Twin)(nil)
	_ core.CustomPortsTwin       = (*Twin)(nil)
	_ core.CustomTCPTwin         = (*Twin)(nil)
	_ core.CustomHTTPTwin        = (*Twin)(nil)
	_ core.TelemetryAware        = (*Twin)(nil)
	_ core.ServiceChangeNotifier = (*Twin)(nil)
	_ core.TLSCertTwin           = (*Twin)(nil)
)

const (
	PortHTTP       uint16 = 80
	PortS7comm     uint16 = 102
	PortModbusTCP  uint16 = 502
	PortOPCUA      uint16 = 4840
	PortEtherNetIP uint16 = 44818
)

// Twin simulates an OT/ICS PLC or SCADA HMI station (Siemens SIMATIC S7-1500,
// Rockwell Automation ControlLogix 5580, Schneider Electric Modicon M580, or SCADA HMI)
// across Modbus TCP, Siemens S7comm, OPC-UA Binary, EtherNet/IP, HTTP/HTTPS HMI & API, and SNMP.
type Twin struct {
	id        string
	ip        netip.Addr
	hostname  string
	repo      *store.RecordRepository
	startedAt time.Time

	mu              sync.Mutex
	memState        DeviceState
	hasMemState     bool
	telemetry       *core.TelemetryBus
	onServiceChange func()
	applianceCert   *tls.Certificate
}

// New creates an OT/ICS device twin backed by st (or in-memory if st is nil),
// defaulting to the siemens_s7_1500 profile.
func New(id string, ip netip.Addr, hostname string, st *store.Store) *Twin {
	if strings.TrimSpace(hostname) == "" {
		hostname = id + ".ot.simverse"
	}
	var repo *store.RecordRepository
	if st != nil {
		repo = st.NewRepository("device:" + id)
	}
	t := &Twin{
		id:        id,
		ip:        ip,
		hostname:  hostname,
		repo:      repo,
		startedAt: time.Now().UTC(),
	}
	_ = t.ensureBaseline(context.Background())
	return t
}

func (t *Twin) ID() string       { return t.id }
func (t *Twin) Vendor() string   { return "ics" }
func (t *Twin) IP() netip.Addr   { return t.ip }
func (t *Twin) Hostname() string { return t.hostname }

// SetTelemetryBus implements core.TelemetryAware.
func (t *Twin) SetTelemetryBus(bus *core.TelemetryBus) {
	t.mu.Lock()
	t.telemetry = bus
	t.mu.Unlock()
}

// SetServiceChangeHook implements core.ServiceChangeNotifier.
func (t *Twin) SetServiceChangeHook(fn func()) {
	t.mu.Lock()
	t.onServiceChange = fn
	t.mu.Unlock()
}

func (t *Twin) emitTelemetry(category, severity, protocol, message string, fields map[string]any) {
	t.mu.Lock()
	bus := t.telemetry
	t.mu.Unlock()
	if bus == nil {
		return
	}
	bus.Publish(core.TelemetryEvent{
		Source:   t.id,
		Category: category,
		Severity: severity,
		Protocol: protocol,
		Message:  message,
		Fields:   fields,
	})
}

// ServiceEnabled implements core.PortPolicyTwin for built-in Simverse protocols.
func (t *Twin) ServiceEnabled(proto string) bool {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()

	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "https":
		return st.httpsEnabled()
	case "snmp":
		return st.snmpEnabled()
	case "ssh":
		return false
	default:
		return false
	}
}

// CustomPorts implements core.CustomPortsTwin, declaring active OT/ICS and HTTP ports
// for the configured profile.
func (t *Twin) CustomPorts() []core.CustomPort {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()

	var ports []core.CustomPort
	if st.modbusEnabled() {
		ports = append(ports, core.CustomPort{Name: "modbus", Network: "tcp", Port: PortModbusTCP})
	}
	if st.s7commEnabled() {
		ports = append(ports, core.CustomPort{Name: "s7comm", Network: "tcp", Port: PortS7comm})
	}
	if st.opcuaEnabled() {
		ports = append(ports, core.CustomPort{Name: "opcua", Network: "tcp", Port: PortOPCUA})
	}
	if st.ethernetIPEnabled() {
		ports = append(ports, core.CustomPort{Name: "ethernetip", Network: "tcp", Port: PortEtherNetIP})
	}
	if st.httpEnabled() {
		ports = append(ports, core.CustomPort{Name: "http", Network: "http", Port: PortHTTP})
	}
	return ports
}

// HandleCustomTCP implements core.CustomTCPTwin, dispatching Modbus TCP (:502),
// Siemens S7comm (:102), OPC-UA Binary (:4840), and EtherNet/IP (:44818).
func (t *Twin) HandleCustomTCP(ctx context.Context, port uint16, conn net.Conn) error {
	defer conn.Close()
	switch port {
	case PortModbusTCP:
		return t.handleModbusTCP(ctx, conn)
	case PortS7comm:
		return t.handleS7commTCP(ctx, conn)
	case PortOPCUA:
		return t.handleOPCUATCP(ctx, conn)
	case PortEtherNetIP:
		return t.handleEtherNetIPTCP(ctx, conn)
	default:
		return fmt.Errorf("ics twin %s: unsupported TCP port %d", t.id, port)
	}
}

// HandleCustomHTTP implements core.CustomHTTPTwin for plaintext HTTP (:80).
func (t *Twin) HandleCustomHTTP(_ uint16, w http.ResponseWriter, r *http.Request) {
	t.HandleHTTP(w, r)
}

// HandleSSH implements core.DeviceTwin. ICS twins do not expose SSH by default.
func (t *Twin) HandleSSH(_ context.Context, conn net.Conn) error {
	if conn != nil {
		_ = conn.Close()
	}
	return fmt.Errorf("ssh is disabled on ics twin %s", t.id)
}

// HandleSNMP implements core.DeviceTwin using snmpserver.ServePDU with vendor-realistic MIB-II
// and ENTITY-MIB values.
func (t *Twin) HandleSNMP(ctx context.Context, pdu []byte) ([]byte, error) {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	return snmpserver.ServePDU(pdu, st.effectiveCommunity(), t.buildMIB(st))
}

func (t *Twin) buildMIB(st DeviceState) map[string]gosnmp.SnmpPDU {
	p := st.effectiveProfile()
	uptimeTicks := uint32(time.Since(t.startedAt).Milliseconds() / 10)
	sysObjID := st.SNMP.SysObjectID
	if sysObjID == "" {
		sysObjID = p.SysObjectID
	}
	if !strings.HasPrefix(sysObjID, ".") {
		sysObjID = "." + sysObjID
	}
	sysDescr := st.SNMP.SysDescr
	if sysDescr == "" {
		sysDescr = p.SysDescr
	}
	ifaces := p.InterfaceNames
	if len(ifaces) == 0 {
		ifaces = []string{"eth0"}
	}

	mib := map[string]gosnmp.SnmpPDU{
		// MIB-II System Group
		"1.3.6.1.2.1.1.1.0": {Type: gosnmp.OctetString, Value: sysDescr},
		"1.3.6.1.2.1.1.2.0": {Type: gosnmp.ObjectIdentifier, Value: sysObjID},
		"1.3.6.1.2.1.1.3.0": {Type: gosnmp.TimeTicks, Value: uptimeTicks},
		"1.3.6.1.2.1.1.4.0": {Type: gosnmp.OctetString, Value: st.SNMP.SysContact},
		"1.3.6.1.2.1.1.5.0": {Type: gosnmp.OctetString, Value: st.Hostname},
		"1.3.6.1.2.1.1.6.0": {Type: gosnmp.OctetString, Value: st.SNMP.SysLocation},
		"1.3.6.1.2.1.1.7.0": {Type: gosnmp.Integer, Value: 72},
		"1.3.6.1.2.1.2.1.0": {Type: gosnmp.Integer, Value: len(ifaces)},

		// ENTITY-MIB (RFC 4133)
		"1.3.6.1.2.1.47.1.1.1.1.2.1":  {Type: gosnmp.OctetString, Value: st.Model},
		"1.3.6.1.2.1.47.1.1.1.1.9.1":  {Type: gosnmp.OctetString, Value: st.Firmware},
		"1.3.6.1.2.1.47.1.1.1.1.11.1": {Type: gosnmp.OctetString, Value: st.Serial},
		"1.3.6.1.2.1.47.1.1.1.1.12.1": {Type: gosnmp.OctetString, Value: st.VendorName},
		"1.3.6.1.2.1.47.1.1.1.1.13.1": {Type: gosnmp.OctetString, Value: st.OrderNumber},
	}

	for i, name := range ifaces {
		idx := i + 1
		mib[fmt.Sprintf("1.3.6.1.2.1.2.2.1.1.%d", idx)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: idx}
		mib[fmt.Sprintf("1.3.6.1.2.1.2.2.1.2.%d", idx)] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: name}
		mib[fmt.Sprintf("1.3.6.1.2.1.2.2.1.7.%d", idx)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: 1} // up
		mib[fmt.Sprintf("1.3.6.1.2.1.2.2.1.8.%d", idx)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: 1} // up
	}
	return mib
}

// DeviceTLSConfig implements core.TLSCertTwin, optionally serving a vendor-branded self-signed
// certificate when config.tls.appliance_cert is true.
func (t *Twin) DeviceTLSConfig(fallback *tls.Config) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			t.mu.Lock()
			st := t.loadStateLocked(context.Background())
			useAppliance := st.TLS.ApplianceCert
			var cert *tls.Certificate
			var err error
			if useAppliance {
				cert, err = t.ensureApplianceCertLocked(st)
			}
			t.mu.Unlock()

			if useAppliance {
				return cert, err
			}
			if fallback != nil && fallback.GetCertificate != nil {
				return fallback.GetCertificate(hello)
			}
			return nil, fmt.Errorf("no fallback TLS certificate configured for %s", t.id)
		},
	}
}

func (t *Twin) ensureApplianceCertLocked(st DeviceState) (*tls.Certificate, error) {
	if t.applianceCert != nil {
		return t.applianceCert, nil
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ics appliance key: %w", err)
	}
	serialNum, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	subject := pkix.Name{
		CommonName:         st.Hostname,
		Organization:       []string{st.VendorName},
		OrganizationalUnit: []string{st.Model},
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serialNum,
		Subject:               subject,
		Issuer:                subject,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{t.hostname},
	}
	if t.ip.IsValid() {
		tmpl.IPAddresses = []net.IP{net.IP(t.ip.Unmap().AsSlice())}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("create ics appliance cert: %w", err)
	}
	t.applianceCert = &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	return t.applianceCert, nil
}

func (t *Twin) baselineStateForProfile(p Profile) DeviceState {
	shortHost := strings.SplitN(t.hostname, ".", 2)[0]
	if shortHost == "" {
		shortHost = t.id
	}
	return DeviceState{
		Profile:          p.ID,
		Hostname:         shortHost,
		VendorName:       p.VendorName,
		Model:            p.Model,
		OrderNumber:      p.OrderNumber,
		ProductCode:      p.ProductCode,
		Firmware:         p.Firmware,
		Serial:           deterministicSerial(t.id, p.SerialPrefix),
		PlantID:          p.DefaultPlantID,
		Mode:             ModeRun,
		UnitID:           1,
		AddressSpaceSize: DefaultAddressSpaceSize,
		// Realistic initial OT process image:
		// Coils: 0=MainPump, 1=IntakeValve, 2=HeaterEnable, 3=EmergencyStop(false)
		Coils: map[uint16]bool{
			0: true,
			1: true,
			2: false,
			3: false,
		},
		// Discrete Inputs: 0=PowerOK, 1=SafetyInterlockClosed, 2=HighLevelAlarm(false)
		DiscreteInputs: map[uint16]bool{
			0: true,
			1: true,
			2: false,
		},
		// Holding Registers: 0=PumpSpeedRPM, 1=TempSetpointTenthsC, 2=PressureSetpointPSI, 3=ValvePositionPct
		HoldingRegisters: map[uint16]uint16{
			0: 1450,
			1: 650,
			2: 120,
			3: 75,
		},
		// Input Registers: 0=MeasuredTempTenthsC, 1=MeasuredPressurePSI, 2=FlowRateLPM, 3=BusVoltageDeciV
		InputRegisters: map[uint16]uint16{
			0: 642,
			1: 118,
			2: 320,
			3: 240,
		},
		SNMP: SNMPConfig{
			Community:   "public",
			SysDescr:    p.SysDescr,
			SysObjectID: p.SysObjectID,
			SysLocation: p.DefaultLocation,
			SysContact:  "ot-ops@simverse.local",
		},
	}
}

func (t *Twin) baselineState() DeviceState {
	return t.baselineStateForProfile(ResolveProfile(ProfileSiemensS71500, ""))
}

func (t *Twin) ensureBaseline(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.repo == nil {
		if !t.hasMemState {
			t.memState = t.baselineState()
			t.hasMemState = true
		}
		return nil
	}
	var st DeviceState
	if err := t.repo.Get(ctx, "state", "current", &st); errors.Is(err, store.ErrNotFound) {
		base := t.baselineState()
		t.memState = cloneState(base)
		t.hasMemState = true
		return t.repo.Put(ctx, "state", "current", base)
	}
	return nil
}

func (t *Twin) loadStateLocked(ctx context.Context) DeviceState {
	var st DeviceState
	if t.repo != nil {
		if err := t.repo.Get(ctx, "state", "current", &st); err != nil {
			st = t.baselineState()
			_ = t.repo.Put(ctx, "state", "current", st)
		}
	} else {
		if !t.hasMemState {
			t.memState = t.baselineState()
			t.hasMemState = true
		}
		st = cloneState(t.memState)
	}

	p := st.effectiveProfile()
	if st.Profile == "" {
		st.Profile = p.ID
	}
	if st.VendorName == "" {
		st.VendorName = p.VendorName
	}
	if st.Model == "" {
		st.Model = p.Model
	}
	if st.OrderNumber == "" {
		st.OrderNumber = p.OrderNumber
	}
	if st.ProductCode == "" {
		st.ProductCode = p.ProductCode
	}
	if st.Firmware == "" {
		st.Firmware = p.Firmware
	}
	if st.Serial == "" {
		st.Serial = deterministicSerial(t.id, p.SerialPrefix)
	}
	if st.PlantID == "" {
		st.PlantID = p.DefaultPlantID
	}
	st.Mode = st.effectiveMode()
	if st.AddressSpaceSize <= 0 {
		st.AddressSpaceSize = DefaultAddressSpaceSize
	}
	if st.Coils == nil {
		st.Coils = make(map[uint16]bool)
	}
	if st.DiscreteInputs == nil {
		st.DiscreteInputs = make(map[uint16]bool)
	}
	if st.HoldingRegisters == nil {
		st.HoldingRegisters = make(map[uint16]uint16)
	}
	if st.InputRegisters == nil {
		st.InputRegisters = make(map[uint16]uint16)
	}
	if st.SNMP.Community == "" {
		st.SNMP.Community = "public"
	}
	if st.SNMP.SysDescr == "" {
		st.SNMP.SysDescr = p.SysDescr
	}
	if st.SNMP.SysObjectID == "" {
		st.SNMP.SysObjectID = p.SysObjectID
	}
	if st.SNMP.SysLocation == "" {
		st.SNMP.SysLocation = p.DefaultLocation
	}
	if st.SNMP.SysContact == "" {
		st.SNMP.SysContact = "ot-ops@simverse.local"
	}
	return st
}

func (t *Twin) saveStateLocked(ctx context.Context, st DeviceState) error {
	t.memState = cloneState(st)
	t.hasMemState = true
	if t.repo == nil {
		return nil
	}
	return t.repo.Put(ctx, "state", "current", st)
}

// Reset restores the ICS twin to its default baseline state.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	if t.repo != nil {
		if err := t.repo.ClearTwin(ctx); err != nil {
			t.mu.Unlock()
			return err
		}
	}
	t.applianceCert = nil
	base := t.baselineState()
	err := t.saveStateLocked(ctx, base)
	hook := t.onServiceChange
	t.mu.Unlock()

	if err == nil && hook != nil {
		hook()
	}
	return err
}

// Seed hydrates the ICS twin state from scenario YAML configuration.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	cfg, err := decodeSeed(data)
	if err != nil {
		return err
	}

	p := ResolveProfile(cfg.Profile, cfg.Model)
	st := t.baselineStateForProfile(p)

	if cfg.Hostname != "" {
		st.Hostname = strings.TrimSpace(cfg.Hostname)
	}
	if cfg.VendorName != "" {
		st.VendorName = strings.TrimSpace(cfg.VendorName)
	}
	if cfg.Model != "" {
		st.Model = strings.TrimSpace(cfg.Model)
	}
	if cfg.OrderNumber != "" {
		st.OrderNumber = strings.TrimSpace(cfg.OrderNumber)
	}
	if cfg.ProductCode != "" {
		st.ProductCode = strings.TrimSpace(cfg.ProductCode)
	}
	if cfg.Firmware != "" {
		st.Firmware = strings.TrimSpace(cfg.Firmware)
	}
	if cfg.Serial != "" {
		st.Serial = strings.TrimSpace(cfg.Serial)
	}
	if cfg.PlantID != "" {
		st.PlantID = strings.TrimSpace(cfg.PlantID)
	}
	if cfg.Mode != "" {
		mode, err := validateMode(cfg.Mode)
		if err != nil {
			return err
		}
		st.Mode = mode
	}
	if cfg.UnitID != nil {
		st.UnitID = *cfg.UnitID
	}
	if cfg.StrictUnitID != nil {
		st.StrictUnitID = *cfg.StrictUnitID
	}
	if cfg.AddressSpaceSize > 0 {
		st.AddressSpaceSize = cfg.AddressSpaceSize
	}
	if cfg.Community != "" {
		st.SNMP.Community = cfg.Community
	}
	if len(cfg.Coils) > 0 {
		for addr, val := range cfg.Coils {
			st.Coils[addr] = val
			if int(addr) >= st.AddressSpaceSize {
				st.AddressSpaceSize = int(addr) + 1
			}
		}
	}
	if len(cfg.DiscreteInputs) > 0 {
		for addr, val := range cfg.DiscreteInputs {
			st.DiscreteInputs[addr] = val
			if int(addr) >= st.AddressSpaceSize {
				st.AddressSpaceSize = int(addr) + 1
			}
		}
	}
	if len(cfg.HoldingRegisters) > 0 {
		for addr, val := range cfg.HoldingRegisters {
			st.HoldingRegisters[addr] = val
			if int(addr) >= st.AddressSpaceSize {
				st.AddressSpaceSize = int(addr) + 1
			}
		}
	}
	if len(cfg.InputRegisters) > 0 {
		for addr, val := range cfg.InputRegisters {
			st.InputRegisters[addr] = val
			if int(addr) >= st.AddressSpaceSize {
				st.AddressSpaceSize = int(addr) + 1
			}
		}
	}
	if cfg.Services != nil {
		if cfg.Services.Modbus != nil {
			st.Services.Modbus = boolPtr(*cfg.Services.Modbus)
		}
		if cfg.Services.S7comm != nil {
			st.Services.S7comm = boolPtr(*cfg.Services.S7comm)
		}
		if cfg.Services.OPCUA != nil {
			st.Services.OPCUA = boolPtr(*cfg.Services.OPCUA)
		}
		if cfg.Services.EtherNetIP != nil {
			st.Services.EtherNetIP = boolPtr(*cfg.Services.EtherNetIP)
		}
		if cfg.Services.HTTP != nil {
			st.Services.HTTP = boolPtr(*cfg.Services.HTTP)
		}
		if cfg.Services.HTTPS != nil {
			st.Services.HTTPS = boolPtr(*cfg.Services.HTTPS)
		}
		if cfg.Services.SNMP != nil {
			st.Services.SNMP = boolPtr(*cfg.Services.SNMP)
		}
	}
	if cfg.SNMP != nil {
		if cfg.SNMP.Enabled != nil {
			st.SNMP.Enabled = boolPtr(*cfg.SNMP.Enabled)
		}
		if cfg.SNMP.Community != "" {
			st.SNMP.Community = cfg.SNMP.Community
		}
		if cfg.SNMP.SysDescr != "" {
			st.SNMP.SysDescr = cfg.SNMP.SysDescr
		}
		if cfg.SNMP.SysObjectID != "" {
			st.SNMP.SysObjectID = cfg.SNMP.SysObjectID
		}
		if cfg.SNMP.SysLocation != "" {
			st.SNMP.SysLocation = cfg.SNMP.SysLocation
		}
		if cfg.SNMP.SysContact != "" {
			st.SNMP.SysContact = cfg.SNMP.SysContact
		}
	}
	if cfg.TLS != nil {
		st.TLS = *cfg.TLS
	}

	t.mu.Lock()
	t.applianceCert = nil
	err = t.saveStateLocked(ctx, st)
	hook := t.onServiceChange
	t.mu.Unlock()

	if err == nil && hook != nil {
		hook()
	}
	return err
}

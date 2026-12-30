package iot

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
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

// Compile-time interface assertions.
var (
	_ core.DeviceTwin            = (*Twin)(nil)
	_ core.PortPolicyTwin        = (*Twin)(nil)
	_ core.CustomPortsTwin       = (*Twin)(nil)
	_ core.CustomTCPTwin         = (*Twin)(nil)
	_ core.CustomUDPTwin         = (*Twin)(nil)
	_ core.CustomHTTPTwin        = (*Twin)(nil)
	_ core.TelemetryAware        = (*Twin)(nil)
	_ core.ServiceChangeNotifier = (*Twin)(nil)
	_ core.TLSCertTwin           = (*Twin)(nil)
)

const (
	PortHTTP   uint16 = 80
	PortRTSP   uint16 = 554
	PortMQTT   uint16 = 1883
	PortBACnet uint16 = 47808
)

// Twin simulates IoT and smart-building infrastructure devices (IP cameras, NVRs,
// MQTT gateways, access-control badge panels, and HVAC thermostats) across MQTT 3.1.1,
// RTSP, BACnet/IP, HTTP/HTTPS (ONVIF SOAP, Axis VAPIX, Hikvision ISAPI, REST), and SNMP.
type Twin struct {
	id        string
	ip        netip.Addr
	hostname  string
	repo      *store.RecordRepository
	startedAt time.Time

	mu              sync.Mutex
	state           DeviceState
	stateLoaded     bool
	telemetry       *core.TelemetryBus
	onServiceChange func()
	applianceCert   *tls.Certificate

	// Live protocol sessions (in-memory).
	mqttSubs     map[uint64]*mqttClientSub
	mqttSubSeq   uint64
	rtspSessions map[string]*rtspSession
	rtspSeq      uint64
}

// New creates an IoT & smart-building device twin (default profile: axis_camera).
// When st is non-nil, state is persisted in st.NewRepository("device:" + id).
func New(id string, ip netip.Addr, hostname string, st *store.Store) *Twin {
	if hostname == "" {
		hostname = id + ".net.simverse"
	}
	t := &Twin{
		id:           id,
		ip:           ip,
		hostname:     hostname,
		startedAt:    time.Now().UTC(),
		mqttSubs:     make(map[uint64]*mqttClientSub),
		rtspSessions: make(map[string]*rtspSession),
	}
	if st != nil {
		t.repo = st.NewRepository("device:" + id)
	}
	t.mu.Lock()
	_ = t.loadStateLocked(context.Background())
	t.mu.Unlock()
	return t
}

func (t *Twin) ID() string       { return t.id }
func (t *Twin) Vendor() string   { return "iot" }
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

func (t *Twin) emitEvent(category, severity, protocol, message string, fields map[string]any) {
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

func (t *Twin) baselineState() DeviceState {
	return baselineStateForProfile(t.id, t.hostname, t.ipString(), ResolveProfile(DefaultProfileID))
}

func (t *Twin) ipString() string {
	if t.ip.IsValid() {
		return t.ip.Unmap().String()
	}
	return "127.0.0.1"
}

func (t *Twin) loadStateLocked(ctx context.Context) DeviceState {
	if t.repo != nil {
		var st DeviceState
		err := t.repo.Get(ctx, "state", "current", &st)
		if err == nil {
			st = t.normalizeState(st)
			t.state = st
			t.stateLoaded = true
			return st
		}
		if !errors.Is(err, store.ErrNotFound) && t.stateLoaded {
			return t.state
		}
		st = t.baselineState()
		_ = t.repo.Put(ctx, "state", "current", st)
		t.state = st
		t.stateLoaded = true
		return st
	}
	if !t.stateLoaded {
		t.state = t.baselineState()
		t.stateLoaded = true
	}
	return t.state
}

func (t *Twin) saveStateLocked(ctx context.Context, st DeviceState) error {
	st = t.normalizeState(st)
	t.state = st
	t.stateLoaded = true
	if t.repo != nil {
		return t.repo.Put(ctx, "state", "current", st)
	}
	return nil
}

func (t *Twin) normalizeState(st DeviceState) DeviceState {
	p := st.effectiveProfile()
	if st.Profile == "" {
		st.Profile = p.ID
	}
	if st.Hostname == "" {
		shortHost := strings.SplitN(t.hostname, ".", 2)[0]
		if shortHost == "" {
			shortHost = t.id
		}
		st.Hostname = shortHost
	}
	if st.Manufacturer == "" {
		st.Manufacturer = p.Manufacturer
	}
	if st.Model == "" {
		st.Model = p.Model
	}
	if st.DeviceType == "" {
		st.DeviceType = p.DeviceType
	}
	if st.Serial == "" {
		st.Serial = deterministicSerial(t.id, p.ID)
	}
	if st.MACAddress == "" {
		st.MACAddress = deterministicMAC(t.id, p.ID)
	}
	if st.Location == "" {
		st.Location = p.DefaultLocation
	}
	if st.RTSPPath == "" {
		st.RTSPPath = p.RTSPPath
	}
	if st.RTSPServer == "" {
		st.RTSPServer = p.RTSPServer
	}
	if st.Firmware.Version == "" {
		st.Firmware.Version = p.FirmwareVersion
	}
	if st.Firmware.ReleaseDate == "" {
		st.Firmware.ReleaseDate = p.ReleaseDate
	}
	if st.Firmware.HardwareID == "" {
		st.Firmware.HardwareID = p.HardwareID
	}
	if st.Firmware.Bootloader == "" {
		st.Firmware.Bootloader = p.Bootloader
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
	if st.SNMP.SysContact == "" {
		st.SNMP.SysContact = "facilities@simverse.local"
	}
	if st.SNMP.SysLocation == "" {
		st.SNMP.SysLocation = st.Location
	}
	if st.BACnet.DeviceID == 0 {
		st.BACnet.DeviceID = p.BACnetDeviceID
	}
	if st.BACnet.VendorID == 0 {
		st.BACnet.VendorID = p.BACnetVendorID
	}
	if st.BACnet.ObjectName == "" {
		st.BACnet.ObjectName = st.Hostname
	}
	if st.Topics == nil {
		st.Topics = make(map[string]TopicMessage)
	}
	if st.Sensors == nil {
		st.Sensors = make(map[string]SensorReading)
	}
	if st.Params == nil {
		st.Params = make(map[string]string)
	}
	return st
}

// ServiceEnabled implements core.PortPolicyTwin for standard Simverse listeners (https, snmp, ssh).
func (t *Twin) ServiceEnabled(proto string) bool {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()

	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "https", "snmp":
		return st.serviceEnabled(proto)
	case "ssh":
		return false
	default:
		return false
	}
}

// CustomPorts implements core.CustomPortsTwin, advertising profile-appropriate L4/L7 ports.
func (t *Twin) CustomPorts() []core.CustomPort {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()

	ports := make([]core.CustomPort, 0, 4)
	if st.serviceEnabled("http") {
		ports = append(ports, core.CustomPort{Name: "http", Network: "http", Port: PortHTTP})
	}
	if st.serviceEnabled("rtsp") {
		ports = append(ports, core.CustomPort{Name: "rtsp", Network: "tcp", Port: PortRTSP})
	}
	if st.serviceEnabled("mqtt") {
		ports = append(ports, core.CustomPort{Name: "mqtt", Network: "tcp", Port: PortMQTT})
	}
	if st.serviceEnabled("bacnet") {
		ports = append(ports, core.CustomPort{Name: "bacnet", Network: "udp", Port: PortBACnet})
	}
	return ports
}

// HandleCustomTCP implements core.CustomTCPTwin for MQTT (:1883) and RTSP (:554).
func (t *Twin) HandleCustomTCP(ctx context.Context, port uint16, conn net.Conn) error {
	switch port {
	case PortMQTT:
		return t.handleMQTTConn(ctx, conn)
	case PortRTSP:
		return t.handleRTSPConn(ctx, conn)
	default:
		return fmt.Errorf("iot twin %s: unsupported tcp port %d", t.id, port)
	}
}

// HandleCustomUDP implements core.CustomUDPTwin for BACnet/IP (:47808).
func (t *Twin) HandleCustomUDP(ctx context.Context, port uint16, remoteAddr net.Addr, pkt []byte) ([]byte, error) {
	switch port {
	case PortBACnet:
		return t.handleBACnetPacket(ctx, remoteAddr, pkt)
	default:
		return nil, fmt.Errorf("iot twin %s: unsupported udp port %d", t.id, port)
	}
}

// HandleCustomHTTP implements core.CustomHTTPTwin for HTTP (:80).
func (t *Twin) HandleCustomHTTP(_ uint16, w http.ResponseWriter, r *http.Request) {
	t.HandleHTTP(w, r)
}

// HandleSSH satisfies core.DeviceTwin; SSH is disabled by default on IoT device twins.
func (t *Twin) HandleSSH(_ context.Context, conn net.Conn) error {
	if conn != nil {
		_ = conn.Close()
	}
	return fmt.Errorf("ssh is not enabled on iot device %s", t.id)
}

// HandleSNMP serves MIB-II system and interface objects via snmpserver.ServePDU.
func (t *Twin) HandleSNMP(ctx context.Context, pdu []byte) ([]byte, error) {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	return snmpserver.ServePDU(pdu, st.effectiveCommunity(), t.buildMIB(st))
}

func (t *Twin) buildMIB(st DeviceState) map[string]gosnmp.SnmpPDU {
	uptimeTicks := uint32(time.Since(t.startedAt).Milliseconds() / 10)
	sysObjID := st.SNMP.SysObjectID
	if sysObjID == "" {
		sysObjID = st.effectiveProfile().SysObjectID
	}
	if !strings.HasPrefix(sysObjID, ".") {
		sysObjID = "." + sysObjID
	}
	sysDescr := st.SNMP.SysDescr
	if sysDescr == "" {
		sysDescr = fmt.Sprintf("%s %s; Firmware %s", st.Manufacturer, st.Model, st.Firmware.Version)
	}
	sysLocation := st.SNMP.SysLocation
	if sysLocation == "" {
		sysLocation = st.Location
	}

	return map[string]gosnmp.SnmpPDU{
		"1.3.6.1.2.1.1.1.0":       {Type: gosnmp.OctetString, Value: sysDescr},
		"1.3.6.1.2.1.1.2.0":       {Type: gosnmp.ObjectIdentifier, Value: sysObjID},
		"1.3.6.1.2.1.1.3.0":       {Type: gosnmp.TimeTicks, Value: uptimeTicks},
		"1.3.6.1.2.1.1.4.0":       {Type: gosnmp.OctetString, Value: st.SNMP.SysContact},
		"1.3.6.1.2.1.1.5.0":       {Type: gosnmp.OctetString, Value: st.Hostname},
		"1.3.6.1.2.1.1.6.0":       {Type: gosnmp.OctetString, Value: sysLocation},
		"1.3.6.1.2.1.1.7.0":       {Type: gosnmp.Integer, Value: 72},
		"1.3.6.1.2.1.2.1.0":       {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.2.1":   {Type: gosnmp.OctetString, Value: "eth0"},
		"1.3.6.1.2.1.2.2.1.7.1":   {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.8.1":   {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.47.1.1.1.1.2.1":  {Type: gosnmp.OctetString, Value: st.Model},
		"1.3.6.1.2.1.47.1.1.1.1.10.1": {Type: gosnmp.OctetString, Value: st.Firmware.Version},
		"1.3.6.1.2.1.47.1.1.1.1.11.1": {Type: gosnmp.OctetString, Value: st.Serial},
	}
}

// DeviceTLSConfig implements core.TLSCertTwin.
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
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate iot cert key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	cn := t.hostname
	if cn == "" {
		cn = st.Hostname
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{st.Manufacturer},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{cn},
	}
	if t.ip.IsValid() {
		tmpl.IPAddresses = []net.IP{net.IP(t.ip.Unmap().AsSlice())}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	t.applianceCert = &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	return t.applianceCert, nil
}

// Reset restores baseline state, clears persisted records, and drops transient protocol sessions.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	if t.repo != nil {
		if err := t.repo.ClearTwin(ctx); err != nil {
			t.mu.Unlock()
			return err
		}
	}
	t.applianceCert = nil
	t.rtspSessions = make(map[string]*rtspSession)
	base := t.baselineState()
	err := t.saveStateLocked(ctx, base)
	hook := t.onServiceChange
	t.mu.Unlock()
	if err == nil && hook != nil {
		hook()
	}
	return err
}

// Seed hydrates the IoT device twin with profile defaults and scenario-specific overrides.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	cfg, err := decodeSeed(data)
	if err != nil {
		return err
	}

	p := ResolveProfile(cfg.Profile)
	st := baselineStateForProfile(t.id, t.hostname, t.ipString(), p)

	if cfg.Hostname != "" {
		st.Hostname = strings.TrimSpace(cfg.Hostname)
		st.BACnet.ObjectName = st.Hostname
	}
	if cfg.Manufacturer != "" {
		st.Manufacturer = strings.TrimSpace(cfg.Manufacturer)
	}
	if cfg.Model != "" {
		st.Model = strings.TrimSpace(cfg.Model)
	}
	if cfg.DeviceType != "" {
		st.DeviceType = strings.TrimSpace(cfg.DeviceType)
	}
	if cfg.Serial != "" {
		st.Serial = strings.TrimSpace(cfg.Serial)
	}
	if cfg.MACAddress != "" {
		st.MACAddress = strings.TrimSpace(cfg.MACAddress)
	}
	if cfg.Location != "" {
		st.Location = strings.TrimSpace(cfg.Location)
		st.SNMP.SysLocation = st.Location
	}
	if cfg.Username != nil {
		st.Username = *cfg.Username
	}
	if cfg.Password != nil {
		st.Password = *cfg.Password
	}
	if cfg.AuthRequired != nil {
		st.AuthRequired = boolPtr(*cfg.AuthRequired)
	}
	if cfg.MQTTAuthRequired != nil {
		st.MQTTAuthRequired = *cfg.MQTTAuthRequired
	}
	if cfg.Community != "" {
		st.SNMP.Community = cfg.Community
	}
	if cfg.FirmwareVersion != "" {
		st.Firmware.Version = strings.TrimSpace(cfg.FirmwareVersion)
		st.SNMP.SysDescr = fmt.Sprintf("%s %s; Firmware %s", st.Manufacturer, st.Model, st.Firmware.Version)
	}
	if cfg.RTSPPath != "" {
		st.RTSPPath = cfg.RTSPPath
	}
	if cfg.BACnetDeviceID != nil {
		st.BACnet.DeviceID = *cfg.BACnetDeviceID
	}
	if cfg.BACnetVendorID != nil {
		st.BACnet.VendorID = *cfg.BACnetVendorID
	}
	if cfg.BACnet != nil {
		if cfg.BACnet.DeviceID != 0 {
			st.BACnet.DeviceID = cfg.BACnet.DeviceID
		}
		if cfg.BACnet.VendorID != 0 {
			st.BACnet.VendorID = cfg.BACnet.VendorID
		}
		if cfg.BACnet.ObjectName != "" {
			st.BACnet.ObjectName = cfg.BACnet.ObjectName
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
		if cfg.SNMP.SysContact != "" {
			st.SNMP.SysContact = cfg.SNMP.SysContact
		}
		if cfg.SNMP.SysLocation != "" {
			st.SNMP.SysLocation = cfg.SNMP.SysLocation
		}
	}
	if cfg.Services != nil {
		st.Services = *cfg.Services
	}
	if cfg.TLS != nil {
		st.TLS = *cfg.TLS
	}

	now := time.Now().UTC().Format(time.RFC3339)
	for topic, rawVal := range cfg.Topics {
		switch v := rawVal.(type) {
		case string:
			st.Topics[topic] = TopicMessage{
				Topic:     topic,
				Payload:   v,
				Retained:  true,
				ClientID:  t.id,
				UpdatedAt: now,
			}
		default:
			b, _ := json.Marshal(v)
			var tm TopicMessage
			if err := json.Unmarshal(b, &tm); err == nil && (tm.Payload != "" || tm.Topic != "") {
				if tm.Topic == "" {
					tm.Topic = topic
				}
				if tm.UpdatedAt == "" {
					tm.UpdatedAt = now
				}
				st.Topics[topic] = tm
			} else {
				st.Topics[topic] = TopicMessage{
					Topic:     topic,
					Payload:   string(b),
					Retained:  true,
					ClientID:  t.id,
					UpdatedAt: now,
				}
			}
		}
	}

	for name, rawVal := range cfg.Sensors {
		switch v := rawVal.(type) {
		case float64:
			existing := st.Sensors[name]
			existing.Name = name
			existing.Value = v
			existing.UpdatedAt = now
			if existing.Status == "" {
				existing.Status = "ok"
			}
			st.Sensors[name] = existing
		default:
			b, _ := json.Marshal(v)
			var sr SensorReading
			if err := json.Unmarshal(b, &sr); err == nil {
				if sr.Name == "" {
					sr.Name = name
				}
				if sr.UpdatedAt == "" {
					sr.UpdatedAt = now
				}
				st.Sensors[name] = sr
			}
		}
	}

	if len(cfg.Doors) > 0 {
		doors := make([]DoorState, len(cfg.Doors))
		for i, d := range cfg.Doors {
			if d.ID == "" {
				d.ID = fmt.Sprintf("door-%d", i+1)
			}
			if d.State == "" {
				d.State = "locked"
			}
			if d.UpdatedAt == "" {
				d.UpdatedAt = now
			}
			doors[i] = d
		}
		st.Doors = doors
	}
	for k, v := range cfg.Params {
		st.Params[k] = v
	}

	t.mu.Lock()
	t.applianceCert = nil
	t.rtspSessions = make(map[string]*rtspSession)
	err = t.saveStateLocked(ctx, st)
	hook := t.onServiceChange
	t.mu.Unlock()

	if err == nil && hook != nil {
		hook()
	}
	return err
}

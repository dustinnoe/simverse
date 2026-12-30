package facility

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
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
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

// Twin simulates Data-Center Power (APC UPS, Eaton UPS, Raritan Smart PDU)
// and VoIP / Unified Communications (Asterisk/FreePBX, Cisco CUCM, Poly VVX 450)
// devices across SIP, SNMP, SSH, HTTP, and HTTPS.
type Twin struct {
	id        string
	ip        netip.Addr
	hostname  string
	repo      *store.RecordRepository
	startedAt time.Time

	mu              sync.Mutex
	memState        *DeviceState // fallback storage when st == nil
	telemetry       *core.TelemetryBus
	onServiceChange func()
	applianceCert   *tls.Certificate
}

// New creates a facility device twin defaulting to the apc_ups profile.
// When st is non-nil, mutable state is persisted in st.NewRepository("device:" + id).
func New(id string, ip netip.Addr, hostname string, st *store.Store) *Twin {
	if hostname == "" {
		hostname = id + ".net.simverse"
	}
	t := &Twin{
		id:        id,
		ip:        ip,
		hostname:  hostname,
		startedAt: time.Now().UTC(),
	}
	if st != nil {
		t.repo = st.NewRepository("device:" + id)
	}
	_ = t.ensureBaseline(context.Background())
	return t
}

func (t *Twin) ID() string       { return t.id }
func (t *Twin) Vendor() string   { return "facility" }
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

// ServiceEnabled implements core.PortPolicyTwin for built-in protocols (ssh, snmp, https).
func (t *Twin) ServiceEnabled(proto string) bool {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()
	return st.serviceEnabled(proto)
}

// CustomPorts implements core.CustomPortsTwin, declaring HTTP (:80) and SIP (:5060/udp, :5060/tcp).
func (t *Twin) CustomPorts() []core.CustomPort {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()

	ports := make([]core.CustomPort, 0, 3)
	if st.serviceEnabled("http") {
		ports = append(ports, core.CustomPort{
			Name:    "http",
			Network: "http",
			Port:    80,
		})
	}
	if st.serviceEnabled("sip_udp") {
		ports = append(ports, core.CustomPort{
			Name:    "sip_udp",
			Network: "udp",
			Port:    5060,
		})
	}
	if st.serviceEnabled("sip_tcp") {
		ports = append(ports, core.CustomPort{
			Name:    "sip_tcp",
			Network: "tcp",
			Port:    5060,
		})
	}
	return ports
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
		return nil, fmt.Errorf("generate facility appliance key: %w", err)
	}
	serialNum, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, fmt.Errorf("generate facility cert serial: %w", err)
	}
	p := st.effectiveProfile()
	cn := t.hostname
	if cn == "" {
		cn = st.Hostname
	}
	now := time.Now().UTC()
	subject := pkix.Name{
		CommonName:         cn,
		Organization:       []string{p.TLSCertOrg},
		OrganizationalUnit: []string{p.TLSCertOU},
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
	}
	if t.hostname != "" {
		tmpl.DNSNames = []string{t.hostname}
	}
	if t.ip.IsValid() {
		tmpl.IPAddresses = []net.IP{net.IP(t.ip.Unmap().AsSlice())}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create facility appliance cert: %w", err)
	}
	t.applianceCert = &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	return t.applianceCert, nil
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

func (t *Twin) baselineStateForProfile(p DeviceProfile) DeviceState {
	shortHost := strings.SplitN(t.hostname, ".", 2)[0]
	if shortHost == "" {
		shortHost = t.id
	}
	st := DeviceState{
		Profile:      p.ID,
		Category:     p.Category,
		Kind:         p.Kind,
		Hostname:     shortHost,
		Manufacturer: p.Manufacturer,
		Model:        p.Model,
		Firmware:     p.Firmware,
		AgentVersion: p.AgentVersion,
		Serial:       deterministicSerial(t.id, p.SerialPrefix),
		Username:     "admin",
		Password:     "simverse",
		SIPServer:    p.SIPServer,
		SNMP: SNMPConfig{
			Community:   "public",
			SysDescr:    p.SysDescr,
			SysObjectID: p.SysObjectID,
			SysLocation: "Simverse Data Center",
			SysContact:  "facilities@simverse.local",
		},
		SSH: SSHConfig{
			ServerVersion: p.SSHServerBanner,
		},
	}

	if p.Category == CategoryPower {
		ps, outlets := defaultPowerForProfile(p)
		st.Power = ps
		st.Outlets = outlets
		st.recalculatePower()
	} else {
		ipStr := "127.0.0.1"
		if t.ip.IsValid() {
			ipStr = t.ip.Unmap().String()
		}
		st.Extensions = defaultExtensionsForProfile(p, ipStr)
		st.Calls = []SIPCall{}
	}
	return st
}

func (t *Twin) baselineState() DeviceState {
	return t.baselineStateForProfile(ResolveProfile(ProfileAPCUPS))
}

func (t *Twin) ensureBaseline(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.repo == nil {
		if t.memState == nil {
			base := t.baselineState()
			t.memState = &base
		}
		return nil
	}
	var st DeviceState
	if err := t.repo.Get(ctx, "state", "current", &st); errors.Is(err, store.ErrNotFound) {
		return t.repo.Put(ctx, "state", "current", t.baselineState())
	}
	return nil
}

func (t *Twin) loadStateLocked(ctx context.Context) DeviceState {
	var st DeviceState
	if t.repo == nil {
		if t.memState == nil {
			base := t.baselineState()
			t.memState = &base
		}
		st = cloneState(*t.memState)
	} else {
		if err := t.repo.Get(ctx, "state", "current", &st); err != nil {
			st = t.baselineState()
			_ = t.repo.Put(ctx, "state", "current", st)
		}
	}
	p := st.effectiveProfile()
	if st.Profile == "" {
		st.Profile = p.ID
	}
	if st.Category == "" {
		st.Category = p.Category
	}
	if st.Kind == "" {
		st.Kind = p.Kind
	}
	if st.Manufacturer == "" {
		st.Manufacturer = p.Manufacturer
	}
	if st.Model == "" {
		st.Model = p.Model
	}
	if st.Firmware == "" {
		st.Firmware = p.Firmware
	}
	if st.AgentVersion == "" {
		st.AgentVersion = p.AgentVersion
	}
	if st.Serial == "" {
		st.Serial = deterministicSerial(t.id, p.SerialPrefix)
	}
	if st.SIPServer == "" && p.SIPServer != "" {
		st.SIPServer = p.SIPServer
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
	if st.SSH.ServerVersion == "" {
		st.SSH.ServerVersion = p.SSHServerBanner
	}
	return st
}

func (t *Twin) saveStateLocked(ctx context.Context, st DeviceState) error {
	if t.repo == nil {
		cp := cloneState(st)
		t.memState = &cp
		return nil
	}
	return t.repo.Put(ctx, "state", "current", st)
}

func cloneState(st DeviceState) DeviceState {
	if len(st.Outlets) > 0 {
		out := make([]Outlet, len(st.Outlets))
		copy(out, st.Outlets)
		st.Outlets = out
	}
	if len(st.Extensions) > 0 {
		exts := make([]SIPExtension, len(st.Extensions))
		copy(exts, st.Extensions)
		st.Extensions = exts
	}
	if len(st.Calls) > 0 {
		calls := make([]SIPCall, len(st.Calls))
		copy(calls, st.Calls)
		st.Calls = calls
	}
	return st
}

// Reset restores the facility twin to its clean baseline state.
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

// Seed configures the facility twin from scenario YAML or admin API payload.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("encode facility seed: %w", err)
	}
	var seed struct {
		Profile          string `json:"profile"`
		Hostname         string `json:"hostname"`
		Manufacturer     string `json:"manufacturer"`
		Model            string `json:"model"`
		Firmware         string `json:"firmware"`
		AgentVersion     string `json:"agent_version"`
		Serial           string `json:"serial"`
		Username         string `json:"username"`
		Password         string `json:"password"`
		Community        string `json:"community"`
		HTTPAuthRequired *bool  `json:"http_auth_required"`
		SIPServer        string `json:"sip_server"`
		Power            *struct {
			BatteryStatus      *int   `json:"battery_status"`
			BatteryCapacity    *int   `json:"battery_capacity"`
			BatteryRunTimeMins *int   `json:"battery_runtime_mins"`
			BatteryVoltageDC   *int   `json:"battery_voltage_dc"`
			BatteryTempC       *int   `json:"battery_temp_c"`
			SecondsOnBattery   *int   `json:"seconds_on_battery"`
			InputLineVoltage   *int   `json:"input_line_voltage"`
			InputFrequencyHz   *int   `json:"input_frequency_hz"`
			OutputVoltage      *int   `json:"output_voltage"`
			OutputFrequencyHz  *int   `json:"output_frequency_hz"`
			OutputLoadPct      *int   `json:"output_load_pct"`
			OutputStatus       *int   `json:"output_status"`
			OutputStatusText   string `json:"output_status_text"`
			RatedVA            *int   `json:"rated_va"`
			RatedWatts         *int   `json:"rated_watts"`
			AlarmsPresent      *int   `json:"alarms_present"`
		} `json:"power"`
		Outlets    []Outlet        `json:"outlets"`
		Extensions []SIPExtension  `json:"extensions"`
		Calls      []SIPCall       `json:"calls"`
		Services   *ServicesConfig `json:"services"`
		SNMP       *SNMPConfig     `json:"snmp"`
		SSH        *SSHConfig      `json:"ssh"`
		TLS        *TLSConfig      `json:"tls"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode facility seed: %w", err)
	}

	p := ResolveProfile(seed.Profile)
	st := t.baselineStateForProfile(p)

	if seed.Hostname != "" {
		st.Hostname = seed.Hostname
	}
	if seed.Manufacturer != "" {
		st.Manufacturer = seed.Manufacturer
	}
	if seed.Model != "" {
		st.Model = seed.Model
	}
	if seed.Firmware != "" {
		st.Firmware = seed.Firmware
	}
	if seed.AgentVersion != "" {
		st.AgentVersion = seed.AgentVersion
	}
	if seed.Serial != "" {
		st.Serial = seed.Serial
	}
	if seed.Username != "" {
		st.Username = seed.Username
	}
	if seed.Password != "" {
		st.Password = seed.Password
	}
	if seed.Community != "" {
		st.SNMP.Community = seed.Community
	}
	if seed.HTTPAuthRequired != nil {
		st.HTTPAuthRequired = *seed.HTTPAuthRequired
	}
	if seed.SIPServer != "" {
		st.SIPServer = seed.SIPServer
	}
	if len(seed.Outlets) > 0 {
		outlets := make([]Outlet, 0, len(seed.Outlets))
		for i, o := range seed.Outlets {
			if o.ID <= 0 {
				o.ID = i + 1
			}
			if o.Name == "" {
				o.Name = fmt.Sprintf("Outlet %d", o.ID)
			}
			if o.State == "" {
				o.State = "on"
			}
			if o.NominalWatts == 0 && o.Watts > 0 {
				o.NominalWatts = o.Watts
			}
			if o.NominalAmps == 0 && o.Amps > 0 {
				o.NominalAmps = o.Amps
			}
			outlets = append(outlets, o)
		}
		st.Outlets = outlets
	}
	if seed.Power != nil {
		if seed.Power.BatteryStatus != nil {
			st.Power.BatteryStatus = *seed.Power.BatteryStatus
		}
		if seed.Power.BatteryCapacity != nil {
			st.Power.BatteryCapacity = *seed.Power.BatteryCapacity
		}
		if seed.Power.BatteryRunTimeMins != nil {
			st.Power.BatteryRunTimeMins = *seed.Power.BatteryRunTimeMins
		}
		if seed.Power.BatteryVoltageDC != nil {
			st.Power.BatteryVoltageDC = *seed.Power.BatteryVoltageDC
		}
		if seed.Power.BatteryTempC != nil {
			st.Power.BatteryTempC = *seed.Power.BatteryTempC
		}
		if seed.Power.SecondsOnBattery != nil {
			st.Power.SecondsOnBattery = *seed.Power.SecondsOnBattery
		}
		if seed.Power.InputLineVoltage != nil {
			st.Power.InputLineVoltage = *seed.Power.InputLineVoltage
		}
		if seed.Power.InputFrequencyHz != nil {
			st.Power.InputFrequencyHz = *seed.Power.InputFrequencyHz
		}
		if seed.Power.OutputVoltage != nil {
			st.Power.OutputVoltage = *seed.Power.OutputVoltage
		}
		if seed.Power.OutputFrequencyHz != nil {
			st.Power.OutputFrequencyHz = *seed.Power.OutputFrequencyHz
		}
		if seed.Power.OutputStatus != nil {
			st.Power.OutputStatus = *seed.Power.OutputStatus
			st.Power.OutputStatusText = normalizeOutputStatusText(*seed.Power.OutputStatus, seed.Power.OutputStatusText)
		} else if seed.Power.OutputStatusText != "" {
			st.Power.OutputStatusText = seed.Power.OutputStatusText
		}
		if seed.Power.RatedVA != nil {
			st.Power.RatedVA = *seed.Power.RatedVA
		}
		if seed.Power.RatedWatts != nil {
			st.Power.RatedWatts = *seed.Power.RatedWatts
		}
		if seed.Power.AlarmsPresent != nil {
			st.Power.AlarmsPresent = *seed.Power.AlarmsPresent
		}
		if seed.Power.OutputLoadPct != nil {
			st.Power.OutputLoadPct = *seed.Power.OutputLoadPct
			st.Power.OutletLoadManagedBy = false
		}
	}
	st.recalculatePower()

	if len(seed.Extensions) > 0 {
		exts := make([]SIPExtension, 0, len(seed.Extensions))
		for _, ext := range seed.Extensions {
			if ext.Status == "" {
				if ext.Registered {
					ext.Status = "registered"
				} else {
					ext.Status = "unregistered"
				}
			} else if strings.EqualFold(ext.Status, "registered") {
				ext.Registered = true
			}
			exts = append(exts, ext)
		}
		st.Extensions = exts
	}
	if len(seed.Calls) > 0 {
		calls := make([]SIPCall, 0, len(seed.Calls))
		for _, c := range seed.Calls {
			if c.State == "" {
				c.State = "active"
			}
			if c.StartedAt == "" {
				c.StartedAt = time.Now().UTC().Format(time.RFC3339)
			}
			calls = append(calls, c)
		}
		st.Calls = calls
	}
	if seed.Services != nil {
		st.Services = *seed.Services
	}
	if seed.SNMP != nil {
		if seed.SNMP.Community != "" {
			st.SNMP.Community = seed.SNMP.Community
		}
		if seed.SNMP.SysDescr != "" {
			st.SNMP.SysDescr = seed.SNMP.SysDescr
		}
		if seed.SNMP.SysObjectID != "" {
			st.SNMP.SysObjectID = seed.SNMP.SysObjectID
		}
		if seed.SNMP.SysLocation != "" {
			st.SNMP.SysLocation = seed.SNMP.SysLocation
		}
		if seed.SNMP.SysContact != "" {
			st.SNMP.SysContact = seed.SNMP.SysContact
		}
	}
	if seed.SSH != nil && seed.SSH.ServerVersion != "" {
		st.SSH.ServerVersion = seed.SSH.ServerVersion
	}
	if seed.TLS != nil {
		st.TLS = *seed.TLS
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

// mutateOutlet applies "on", "off", or "reboot"/"cycle" to an outlet, persists the new state,
// and emits a TelemetryEvent. Shared by HTTP REST API and SSH CLI.
func (t *Twin) mutateOutlet(ctx context.Context, outletID int, action, protocol, actor string) (Outlet, PowerState, error) {
	act := strings.ToLower(strings.TrimSpace(action))
	switch act {
	case "on", "off", "reboot", "cycle":
	default:
		return Outlet{}, PowerState{}, fmt.Errorf("unsupported outlet action %q (expected on, off, or reboot)", action)
	}

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	if st.Category != CategoryPower {
		t.mu.Unlock()
		return Outlet{}, PowerState{}, fmt.Errorf("profile %q does not support switched outlets", st.Profile)
	}
	idx := -1
	for i := range st.Outlets {
		if st.Outlets[i].ID == outletID {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.mu.Unlock()
		return Outlet{}, PowerState{}, core.ErrNotFound
	}

	now := time.Now().UTC().Format(time.RFC3339)
	prevState := st.Outlets[idx].State
	severity := "info"
	switch act {
	case "on":
		st.Outlets[idx].State = "on"
	case "off":
		st.Outlets[idx].State = "off"
		severity = "warn"
	case "reboot", "cycle":
		st.Outlets[idx].State = "on"
		st.Outlets[idx].RebootCount++
		severity = "warn"
	}
	st.Outlets[idx].LastChanged = now
	st.Power.OutletLoadManagedBy = true
	st.recalculatePower()

	updated := st.Outlets[idx]
	power := st.Power
	err := t.saveStateLocked(ctx, st)
	t.mu.Unlock()

	if err != nil {
		return Outlet{}, PowerState{}, err
	}

	t.emitTelemetry("facility", severity, protocol,
		fmt.Sprintf("Outlet %d (%s) action=%s (prev=%s -> state=%s, total_watts=%.1fW, load=%d%%)",
			updated.ID, updated.Name, act, prevState, updated.State, power.TotalWatts, power.OutputLoadPct),
		map[string]any{
			"profile":        st.Profile,
			"outlet_id":      updated.ID,
			"outlet_name":    updated.Name,
			"action":         act,
			"previous_state": prevState,
			"state":          updated.State,
			"watts":          updated.Watts,
			"amps":           updated.Amps,
			"total_watts":    power.TotalWatts,
			"output_load":    power.OutputLoadPct,
			"reboot_count":   updated.RebootCount,
			"actor":          actor,
		},
	)

	return updated, power, nil
}

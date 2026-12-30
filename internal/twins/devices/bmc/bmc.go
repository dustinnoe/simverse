package bmc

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
	_ core.CustomUDPTwin         = (*Twin)(nil)
	_ core.CustomHTTPTwin        = (*Twin)(nil)
	_ core.TelemetryAware        = (*Twin)(nil)
	_ core.ServiceChangeNotifier = (*Twin)(nil)
	_ core.TLSCertTwin           = (*Twin)(nil)
)

// Twin simulates a bare-metal Out-of-Band Management controller (BMC) across
// DMTF Redfish REST API (:443/https, :80/http), IPMI v2.0 / RMCP (:623/udp),
// vendor-flavored SSH CLI (:22/tcp), and SNMPv1/v2c (:161/udp).
type Twin struct {
	id        string
	ip        netip.Addr
	hostname  string
	repo      *store.RecordRepository
	startedAt time.Time

	mu              sync.Mutex
	memState        *DeviceState
	telemetry       *core.TelemetryBus
	onServiceChange func()
	applianceCert   *tls.Certificate
}

// New creates a BMC device twin (defaulting to profile "dell_idrac9").
// When st is non-nil, mutable state is persisted under "device:<id>".
func New(id string, ip netip.Addr, hostname string, st *store.Store) *Twin {
	if hostname == "" {
		hostname = id + ".net.simverse"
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
func (t *Twin) Vendor() string   { return "bmc" }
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

// ServiceEnabled implements core.PortPolicyTwin.
func (t *Twin) ServiceEnabled(proto string) bool {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()
	return st.serviceEnabled(proto)
}

// CustomPorts implements core.CustomPortsTwin, exposing Redfish HTTP (:80/tcp)
// and IPMI/RMCP (:623/udp) alongside standard HTTPS (:443), SSH (:22), and SNMP (:161).
func (t *Twin) CustomPorts() []core.CustomPort {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()

	ports := make([]core.CustomPort, 0, 2)
	if st.serviceEnabled("http") {
		ports = append(ports, core.CustomPort{
			Name:    "http",
			Network: "http",
			Port:    80,
		})
	}
	if st.serviceEnabled("ipmi") {
		ports = append(ports, core.CustomPort{
			Name:    "ipmi",
			Network: "udp",
			Port:    623,
		})
	}
	return ports
}

// DeviceTLSConfig implements core.TLSCertTwin. When tls.appliance_cert is enabled,
// serves a vendor-branded self-signed BMC certificate; otherwise delegates to Simverse CA.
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
		return nil, fmt.Errorf("generate bmc appliance key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, fmt.Errorf("generate bmc cert serial: %w", err)
	}
	p := st.effectiveProfile()
	org := p.TLSOrg
	if org == "" {
		org = st.Manufacturer
	}
	cn := t.hostname
	if cn == "" {
		cn = st.Hostname
	}
	now := time.Now().UTC()
	subject := pkix.Name{
		CommonName:         cn,
		Organization:       []string{org},
		OrganizationalUnit: []string{st.BMCName},
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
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
		if ip := net.ParseIP(t.ip.Unmap().String()); ip != nil {
			tmpl.IPAddresses = []net.IP{ip}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create bmc appliance cert: %w", err)
	}
	t.applianceCert = &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	return t.applianceCert, nil
}

func (t *Twin) baselineStateForProfile(p Profile) DeviceState {
	shortHost := strings.SplitN(t.hostname, ".", 2)[0]
	if shortHost == "" {
		shortHost = t.id
	}
	now := time.Now().UTC().Format(time.RFC3339)
	return DeviceState{
		Profile:         p.ID,
		Hostname:        shortHost,
		Manufacturer:    p.Manufacturer,
		Model:           p.Model,
		SKU:             p.SKU,
		BMCName:         p.BMCName,
		FirmwareVersion: p.FirmwareVersion,
		BiosVersion:     p.BiosVersion,
		SerialNumber:    deterministicSerial(t.id, p.ID),
		UUID:            deterministicUUID(t.id, p.ID),
		MACAddress:      deterministicMAC(t.id),
		AssetTag:        "ASSET-" + strings.ToUpper(shortHost),
		SystemID:        p.SystemID,
		ChassisID:       p.ChassisID,
		ManagerID:       p.ManagerID,
		PowerState:      "On",
		IndicatorLED:    "Off",
		Health:          "OK",
		ProcessorModel:  p.ProcessorModel,
		ProcessorCount:  p.ProcessorCount,
		CoreCount:       p.CoreCount,
		MemoryGiB:       p.MemoryGiB,
		Boot: BootConfig{
			Enabled: "Disabled",
			Target:  "None",
			Mode:    "UEFI",
		},
		Accounts: []Account{
			{
				ID:       "1",
				UserName: p.DefaultUser,
				Password: p.DefaultPassword,
				RoleID:   "Administrator",
				Enabled:  true,
			},
		},
		NextAccountID: 2,
		Sessions:      []Session{},
		NextSessionID: 1,
		SELEntries: []SELEntry{
			{
				ID:         "1",
				Created:    now,
				Severity:   "OK",
				Message:    fmt.Sprintf("%s BMC initialized and system power is On.", p.BMCName),
				SensorType: "System Event",
				EntryType:  "SEL",
			},
		},
		NextSELID: 2,
		FirmwareInventory: []FirmwareItem{
			{
				ID:          "BMC",
				Name:        p.BMCName + " Firmware",
				Version:     p.FirmwareVersion,
				Updateable:  true,
				Description: fmt.Sprintf("%s %s Management Controller Firmware", p.Manufacturer, p.BMCName),
			},
			{
				ID:          "BIOS",
				Name:        "System BIOS",
				Version:     p.BiosVersion,
				Updateable:  true,
				Description: fmt.Sprintf("%s %s System BIOS", p.Manufacturer, p.Model),
			},
			{
				ID:          "NIC.1",
				Name:        "Integrated NIC 1",
				Version:     p.NICFirmware,
				Updateable:  true,
				Description: "Dual-Port 25GbE SFP28 Network Adapter",
			},
			{
				ID:          "RAID.1",
				Name:        "Storage Controller 1",
				Version:     p.RAIDFirmware,
				Updateable:  true,
				Description: "Hardware RAID / NVMe Storage Controller",
			},
		},
		SNMP: SNMPConfig{
			Community:   "public",
			SysDescr:    p.SNMPSysDescr,
			SysObjectID: p.SNMPSysObjectID,
			SysLocation: "Simverse Data Center Rack 01",
			SysContact:  "infra-ops@simverse.local",
		},
	}
}

func (t *Twin) baselineState() DeviceState {
	return t.baselineStateForProfile(ResolveProfile("dell_idrac9"))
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

	p := ResolveProfile(st.Profile)
	if st.Profile == "" {
		st.Profile = p.ID
	}
	if st.Manufacturer == "" {
		st.Manufacturer = p.Manufacturer
	}
	if st.Model == "" {
		st.Model = p.Model
	}
	if st.BMCName == "" {
		st.BMCName = p.BMCName
	}
	if st.FirmwareVersion == "" {
		st.FirmwareVersion = p.FirmwareVersion
	}
	if st.BiosVersion == "" {
		st.BiosVersion = p.BiosVersion
	}
	if st.SystemID == "" {
		st.SystemID = p.SystemID
	}
	if st.ChassisID == "" {
		st.ChassisID = p.ChassisID
	}
	if st.ManagerID == "" {
		st.ManagerID = p.ManagerID
	}
	if st.PowerState == "" {
		st.PowerState = "On"
	}
	if st.Health == "" {
		st.Health = "OK"
	}
	if st.SNMP.Community == "" {
		st.SNMP.Community = "public"
	}
	if st.SNMP.SysDescr == "" {
		st.SNMP.SysDescr = p.SNMPSysDescr
	}
	if st.SNMP.SysObjectID == "" {
		st.SNMP.SysObjectID = p.SNMPSysObjectID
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
	st.Accounts = append([]Account(nil), st.Accounts...)
	st.Sessions = append([]Session(nil), st.Sessions...)
	st.SELEntries = append([]SELEntry(nil), st.SELEntries...)
	st.FirmwareInventory = append([]FirmwareItem(nil), st.FirmwareInventory...)
	return st
}

// Reset restores the BMC twin to its default baseline state.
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

// Seed applies scenario configuration to the BMC twin and persists it.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	seed, err := decodeSeed(data)
	if err != nil {
		return err
	}

	p := ResolveProfile(seed.Profile)
	st := t.baselineStateForProfile(p)

	if seed.Hostname != "" {
		st.Hostname = strings.TrimSpace(seed.Hostname)
	}
	if seed.Manufacturer != "" {
		st.Manufacturer = strings.TrimSpace(seed.Manufacturer)
	}
	if seed.Model != "" {
		st.Model = strings.TrimSpace(seed.Model)
	}
	if seed.FirmwareVersion != "" {
		st.FirmwareVersion = strings.TrimSpace(seed.FirmwareVersion)
		for i := range st.FirmwareInventory {
			if st.FirmwareInventory[i].ID == "BMC" {
				st.FirmwareInventory[i].Version = st.FirmwareVersion
			}
		}
	}
	if seed.BiosVersion != "" {
		st.BiosVersion = strings.TrimSpace(seed.BiosVersion)
		for i := range st.FirmwareInventory {
			if st.FirmwareInventory[i].ID == "BIOS" {
				st.FirmwareInventory[i].Version = st.BiosVersion
			}
		}
	}
	if seed.SerialNumber != "" {
		st.SerialNumber = strings.TrimSpace(seed.SerialNumber)
	} else if seed.Serial != "" {
		st.SerialNumber = strings.TrimSpace(seed.Serial)
	}
	if seed.AssetTag != "" {
		st.AssetTag = strings.TrimSpace(seed.AssetTag)
	}
	if seed.PowerState != "" {
		switch strings.ToLower(strings.TrimSpace(seed.PowerState)) {
		case "on":
			st.PowerState = "On"
		case "off":
			st.PowerState = "Off"
		}
	}
	if seed.Health != "" {
		st.Health = strings.TrimSpace(seed.Health)
	}
	if seed.Username != "" && len(st.Accounts) > 0 {
		st.Accounts[0].UserName = seed.Username
	}
	if seed.Password != "" && len(st.Accounts) > 0 {
		st.Accounts[0].Password = seed.Password
	}
	if len(seed.Accounts) > 0 {
		accs := make([]Account, 0, len(seed.Accounts))
		for i, a := range seed.Accounts {
			if a.ID == "" {
				a.ID = fmt.Sprintf("%d", i+1)
			}
			if a.RoleID == "" {
				a.RoleID = "Administrator"
			}
			accs = append(accs, a)
		}
		st.Accounts = accs
		st.NextAccountID = len(accs) + 1
	}
	if seed.Boot != nil {
		if seed.Boot.Enabled != "" {
			st.Boot.Enabled = seed.Boot.Enabled
		}
		if seed.Boot.Target != "" {
			st.Boot.Target = seed.Boot.Target
		}
		if seed.Boot.Mode != "" {
			st.Boot.Mode = seed.Boot.Mode
		}
	}
	if seed.Services != nil {
		if seed.Services.HTTPS != nil {
			st.Services.HTTPS = boolPtr(*seed.Services.HTTPS)
		}
		if seed.Services.HTTP != nil {
			st.Services.HTTP = boolPtr(*seed.Services.HTTP)
		}
		if seed.Services.SSH != nil {
			st.Services.SSH = boolPtr(*seed.Services.SSH)
		}
		if seed.Services.SNMP != nil {
			st.Services.SNMP = boolPtr(*seed.Services.SNMP)
		}
		if seed.Services.IPMI != nil {
			st.Services.IPMI = boolPtr(*seed.Services.IPMI)
		}
	}
	if seed.Community != "" {
		st.SNMP.Community = seed.Community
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

// applyPowerAction applies a Redfish/SSH power transition, persists state, appends a SEL entry,
// and emits a TelemetryEvent.
func (t *Twin) applyPowerAction(ctx context.Context, resetType, protocol, actor string) (string, error) {
	var newState string
	var severity string
	switch resetType {
	case "On":
		newState = "On"
		severity = "info"
	case "ForceOff":
		newState = "Off"
		severity = "warn"
	case "GracefulShutdown":
		newState = "Off"
		severity = "info"
	case "ForceRestart":
		newState = "On"
		severity = "warn"
	case "GracefulRestart":
		newState = "On"
		severity = "info"
	case "PowerCycle":
		newState = "On"
		severity = "warn"
	default:
		return "", fmt.Errorf("unsupported ResetType %q", resetType)
	}

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	prevState := st.PowerState
	st.PowerState = newState
	if resetType == "ForceRestart" || resetType == "GracefulRestart" || resetType == "PowerCycle" {
		st.ResetCount++
	}
	selSev := "OK"
	if severity == "warn" {
		selSev = "Warning"
	}
	msg := fmt.Sprintf("System reset action %s executed via %s by %s (power: %s -> %s)",
		resetType, protocol, actor, prevState, newState)
	selEntry := st.appendSEL(selSev, "System ACPI Power State", msg)
	err := t.saveStateLocked(ctx, st)
	sysID := st.SystemID
	t.mu.Unlock()

	if err != nil {
		return "", err
	}

	t.emitTelemetry("audit", severity, protocol, msg, map[string]any{
		"action":               "ComputerSystem.Reset",
		"reset_type":           resetType,
		"system_id":            sysID,
		"previous_power_state": prevState,
		"power_state":          newState,
		"actor":                actor,
		"sel_entry_id":         selEntry.ID,
	})
	return newState, nil
}

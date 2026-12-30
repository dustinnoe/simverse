package printer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
)

const (
	PortHTTP      uint16 = 80
	PortHTTPS     uint16 = 443
	PortIPP       uint16 = 631
	PortJetDirect uint16 = 9100

	maxPersistedJobs = 200
)

// Compile-time interface assertions.
var (
	_ core.DeviceTwin            = (*Twin)(nil)
	_ core.PortPolicyTwin        = (*Twin)(nil)
	_ core.CustomPortsTwin       = (*Twin)(nil)
	_ core.CustomTCPTwin         = (*Twin)(nil)
	_ core.CustomHTTPTwin        = (*Twin)(nil)
	_ core.TelemetryAware        = (*Twin)(nil)
	_ core.ServiceChangeNotifier = (*Twin)(nil)
)

// Twin simulates enterprise network printers and multifunction copiers (HP LaserJet,
// Canon imageRUNNER ADVANCE, Ricoh IM, and Xerox AltaLink) across HP JetDirect/PJL (:9100/tcp),
// IPP RFC 8010/8011 (:631/http), SNMPv1/v2c Printer-MIB/Host-Resources-MIB (:161/udp),
// and Embedded Web Server (:80/http, :443/https).
type Twin struct {
	id        string
	ip        netip.Addr
	hostname  string
	repo      *store.RecordRepository
	startedAt time.Time

	mu              sync.Mutex
	memState        *DeviceState // fallback storage when st == nil
	bus             *core.TelemetryBus
	onServiceChange func()
}

// New creates a network printer device twin backed by the shared SQLite store (when non-nil).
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
func (t *Twin) Vendor() string   { return "printer" }
func (t *Twin) IP() netip.Addr   { return t.ip }
func (t *Twin) Hostname() string { return t.hostname }

// SetTelemetryBus implements core.TelemetryAware.
func (t *Twin) SetTelemetryBus(bus *core.TelemetryBus) {
	t.mu.Lock()
	t.bus = bus
	t.mu.Unlock()
}

// SetServiceChangeHook implements core.ServiceChangeNotifier.
func (t *Twin) SetServiceChangeHook(fn func()) {
	t.mu.Lock()
	t.onServiceChange = fn
	t.mu.Unlock()
}

// ServiceEnabled implements core.PortPolicyTwin for built-in standard listeners
// (SNMP :161/udp and HTTPS :443/tcp). Printers do not expose SSH by default.
func (t *Twin) ServiceEnabled(proto string) bool {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()

	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "snmp", "https":
		return st.serviceEnabled(proto)
	default:
		return false
	}
}

// CustomPorts implements core.CustomPortsTwin, advertising JetDirect (:9100/tcp),
// IPP (:631/http), and Embedded Web Server HTTP (:80/http).
func (t *Twin) CustomPorts() []core.CustomPort {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()

	ports := make([]core.CustomPort, 0, 3)
	if st.serviceEnabled("jetdirect") {
		ports = append(ports, core.CustomPort{
			Name:    "jetdirect",
			Network: "tcp",
			Port:    PortJetDirect,
		})
	}
	if st.serviceEnabled("ipp") {
		ports = append(ports, core.CustomPort{
			Name:    "ipp",
			Network: "http",
			Port:    PortIPP,
		})
	}
	if st.serviceEnabled("http") {
		ports = append(ports, core.CustomPort{
			Name:    "http",
			Network: "http",
			Port:    PortHTTP,
		})
	}
	return ports
}

// HandleSSH satisfies core.DeviceTwin; network printers do not expose an SSH shell.
func (t *Twin) HandleSSH(_ context.Context, conn net.Conn) error {
	if conn != nil {
		_ = conn.Close()
	}
	return fmt.Errorf("ssh is not enabled on printer twin %s", t.id)
}

// HandleCustomTCP implements core.CustomTCPTwin for JetDirect / AppSocket (:9100/tcp).
func (t *Twin) HandleCustomTCP(ctx context.Context, port uint16, conn net.Conn) error {
	switch port {
	case PortJetDirect:
		return t.handleJetDirect(ctx, conn)
	default:
		if conn != nil {
			_ = conn.Close()
		}
		return fmt.Errorf("unsupported custom tcp port %d on printer twin %s", port, t.id)
	}
}

// HandleCustomHTTP implements core.CustomHTTPTwin, dispatching :631 to IPP and :80 to EWS.
func (t *Twin) HandleCustomHTTP(port uint16, w http.ResponseWriter, r *http.Request) {
	switch port {
	case PortIPP:
		t.handleIPP(w, r)
	case PortHTTP:
		t.HandleHTTP(w, r)
	default:
		t.HandleHTTP(w, r)
	}
}

func (t *Twin) baselineStateForProfile(p Profile) DeviceState {
	shortHost := strings.SplitN(t.hostname, ".", 2)[0]
	if shortHost == "" {
		shortHost = t.id
	}
	serial := deterministicSerial(t.id, p.SerialPrefix)
	return DeviceState{
		Profile:          p.ID,
		Manufacturer:     p.Manufacturer,
		Model:            p.Model,
		Firmware:         p.Firmware,
		Hostname:         shortHost,
		Serial:           serial,
		MACAddress:       deterministicMAC(t.id, p.OUI),
		DisplayMessage:   p.DefaultDisplay,
		Online:           true,
		PageCount:        p.BasePageCount,
		SessionPageCount: 0,
		NextJobID:        1,
		Supplies:         cloneSupplies(p.DefaultSupplies),
		Trays:            defaultTrays(),
		Jobs:             []PrintJob{},
		SNMP: SNMPConfig{
			Community:   "public",
			SysObjectID: p.SysObjectID,
			SysLocation: "Building 1, Floor 2",
			SysContact:  "printops@simverse.local",
		},
	}
}

func (t *Twin) baselineState() DeviceState {
	return t.baselineStateForProfile(ResolveProfile("hp_laserjet", ""))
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
	if t.repo != nil {
		if err := t.repo.Get(ctx, "state", "current", &st); err != nil {
			st = t.baselineState()
			_ = t.repo.Put(ctx, "state", "current", st)
		}
	} else {
		if t.memState == nil {
			base := t.baselineState()
			t.memState = &base
		}
		st = cloneState(*t.memState)
	}
	return t.normalizeStateLocked(st)
}

func (t *Twin) saveStateLocked(ctx context.Context, st DeviceState) error {
	if t.repo != nil {
		return t.repo.Put(ctx, "state", "current", st)
	}
	cp := cloneState(st)
	t.memState = &cp
	return nil
}

func (t *Twin) normalizeStateLocked(st DeviceState) DeviceState {
	p := ResolveProfile(st.Profile, st.Model)
	if st.Profile == "" {
		st.Profile = p.ID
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
	if st.Hostname == "" {
		shortHost := strings.SplitN(t.hostname, ".", 2)[0]
		if shortHost == "" {
			shortHost = t.id
		}
		st.Hostname = shortHost
	}
	if st.Serial == "" {
		st.Serial = deterministicSerial(t.id, p.SerialPrefix)
	}
	if st.MACAddress == "" {
		st.MACAddress = deterministicMAC(t.id, p.OUI)
	}
	if st.NextJobID <= 0 {
		maxID := 0
		for _, j := range st.Jobs {
			if j.ID > maxID {
				maxID = j.ID
			}
		}
		st.NextJobID = maxID + 1
	}
	if len(st.Supplies) == 0 {
		st.Supplies = cloneSupplies(p.DefaultSupplies)
	}
	if len(st.Trays) == 0 {
		st.Trays = defaultTrays()
	}
	if st.Jobs == nil {
		st.Jobs = []PrintJob{}
	}
	if st.SNMP.Community == "" {
		st.SNMP.Community = "public"
	}
	if st.SNMP.SysObjectID == "" {
		st.SNMP.SysObjectID = p.SysObjectID
	}
	if st.SNMP.SysLocation == "" {
		st.SNMP.SysLocation = "Building 1, Floor 2"
	}
	if st.SNMP.SysContact == "" {
		st.SNMP.SysContact = "printops@simverse.local"
	}
	return st
}

func cloneState(st DeviceState) DeviceState {
	cp := st
	cp.Supplies = cloneSupplies(st.Supplies)
	cp.Trays = append([]PaperTray(nil), st.Trays...)
	cp.Jobs = append([]PrintJob(nil), st.Jobs...)
	return cp
}

// Reset restores the printer twin to its factory default baseline state.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	if t.repo != nil {
		if err := t.repo.ClearTwin(ctx); err != nil {
			t.mu.Unlock()
			return err
		}
	}
	base := t.baselineState()
	err := t.saveStateLocked(ctx, base)
	hook := t.onServiceChange
	t.mu.Unlock()
	if err == nil && hook != nil {
		hook()
	}
	return err
}

// Seed applies scenario configuration to the printer twin and persists the resulting state.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	var seed struct {
		Profile        string          `json:"profile"`
		Manufacturer   string          `json:"manufacturer"`
		Model          string          `json:"model"`
		Firmware       string          `json:"firmware"`
		Hostname       string          `json:"hostname"`
		Serial         string          `json:"serial"`
		MACAddress     string          `json:"mac_address"`
		DisplayMessage string          `json:"display_message"`
		Online         *bool           `json:"online"`
		PageCount      *int            `json:"page_count"`
		Community      string          `json:"community"`
		Location       string          `json:"location"`
		Contact        string          `json:"contact"`
		Supplies       []Supply        `json:"supplies"`
		Trays          []PaperTray     `json:"trays"`
		Jobs           []PrintJob      `json:"jobs"`
		SNMP           *SNMPConfig     `json:"snmp"`
		Services       *ServicesConfig `json:"services"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode printer seed: %w", err)
	}

	p := ResolveProfile(seed.Profile, seed.Model)
	st := t.baselineStateForProfile(p)

	if seed.Manufacturer != "" {
		st.Manufacturer = seed.Manufacturer
	}
	if seed.Model != "" {
		st.Model = seed.Model
	}
	if seed.Firmware != "" {
		st.Firmware = seed.Firmware
	}
	if seed.Hostname != "" {
		st.Hostname = seed.Hostname
	}
	if seed.Serial != "" {
		st.Serial = seed.Serial
	}
	if seed.MACAddress != "" {
		st.MACAddress = seed.MACAddress
	}
	if seed.DisplayMessage != "" {
		st.DisplayMessage = seed.DisplayMessage
	}
	if seed.Online != nil {
		st.Online = *seed.Online
	}
	if seed.PageCount != nil && *seed.PageCount >= 0 {
		st.PageCount = *seed.PageCount
	}
	if seed.Community != "" {
		st.SNMP.Community = seed.Community
	}
	if seed.Location != "" {
		st.SNMP.SysLocation = seed.Location
	}
	if seed.Contact != "" {
		st.SNMP.SysContact = seed.Contact
	}
	if len(seed.Supplies) > 0 {
		normalized := make([]Supply, len(seed.Supplies))
		for i, sup := range seed.Supplies {
			if sup.Index <= 0 {
				sup.Index = i + 1
			}
			if sup.MaxCapacity <= 0 {
				sup.MaxCapacity = 100
			}
			if sup.Level < 0 {
				sup.Level = 0
			}
			if sup.Level > sup.MaxCapacity {
				sup.Level = sup.MaxCapacity
			}
			normalized[i] = sup
		}
		st.Supplies = normalized
	}
	if len(seed.Trays) > 0 {
		normalized := make([]PaperTray, len(seed.Trays))
		for i, tray := range seed.Trays {
			if tray.Index <= 0 {
				tray.Index = i + 1
			}
			if tray.MaxCapacity <= 0 {
				tray.MaxCapacity = 550
			}
			normalized[i] = tray
		}
		st.Trays = normalized
	}
	if len(seed.Jobs) > 0 {
		maxID := 0
		normalized := make([]PrintJob, len(seed.Jobs))
		for i, j := range seed.Jobs {
			if j.ID <= 0 {
				j.ID = i + 1
			}
			if j.ID > maxID {
				maxID = j.ID
			}
			if j.State == "" {
				j.State = "completed"
			}
			if j.CreatedAt.IsZero() {
				j.CreatedAt = time.Now().UTC()
			}
			normalized[i] = j
		}
		st.Jobs = normalized
		st.NextJobID = maxID + 1
	}
	if seed.SNMP != nil {
		if seed.SNMP.Enabled != nil {
			st.SNMP.Enabled = boolPtr(*seed.SNMP.Enabled)
		}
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
	if seed.Services != nil {
		if seed.Services.JetDirect != nil {
			st.Services.JetDirect = boolPtr(*seed.Services.JetDirect)
		}
		if seed.Services.IPP != nil {
			st.Services.IPP = boolPtr(*seed.Services.IPP)
		}
		if seed.Services.HTTP != nil {
			st.Services.HTTP = boolPtr(*seed.Services.HTTP)
		}
		if seed.Services.HTTPS != nil {
			st.Services.HTTPS = boolPtr(*seed.Services.HTTPS)
		}
		if seed.Services.SNMP != nil {
			st.Services.SNMP = boolPtr(*seed.Services.SNMP)
		}
	}

	t.mu.Lock()
	err = t.saveStateLocked(ctx, st)
	hook := t.onServiceChange
	t.mu.Unlock()
	if err == nil && hook != nil {
		hook()
	}
	return err
}

func (t *Twin) publishTelemetry(category, severity, protocol, message string, fields map[string]any) {
	t.mu.Lock()
	bus := t.bus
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

type jobSubmission struct {
	Name     string
	User     string
	Protocol string
	Format   string
	State    string
	Pages    int
	Copies   int
	Bytes    int
	Preview  string
}

// recordPrintJob creates and persists a print job, updates life/session page counters,
// decrements toner supplies slightly, and emits a TelemetryEvent.
func (t *Twin) recordPrintJob(ctx context.Context, req jobSubmission) (PrintJob, DeviceState) {
	now := time.Now().UTC()
	if req.Name == "" {
		req.Name = "Untitled Document"
	}
	if req.User == "" {
		req.User = "anonymous"
	}
	if req.Format == "" {
		req.Format = "application/octet-stream"
	}
	if req.State == "" {
		req.State = "completed"
	}
	if req.Copies <= 0 {
		req.Copies = 1
	}
	if req.Pages <= 0 {
		req.Pages = 1
	}

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	job := PrintJob{
		ID:        st.NextJobID,
		Name:      req.Name,
		User:      req.User,
		Protocol:  req.Protocol,
		Format:    req.Format,
		State:     req.State,
		Pages:     req.Pages,
		Copies:    req.Copies,
		Bytes:     req.Bytes,
		Preview:   req.Preview,
		CreatedAt: now,
	}
	if job.IsTerminal() {
		job.CompletedAt = now
	}
	st.NextJobID++
	st.Jobs = append(st.Jobs, job)
	if len(st.Jobs) > maxPersistedJobs {
		st.Jobs = st.Jobs[len(st.Jobs)-maxPersistedJobs:]
	}

	totalImpressions := req.Pages * req.Copies
	st.PageCount += totalImpressions
	st.SessionPageCount += totalImpressions

	// Decrement Black toner by at least 1 unit per print job (and slightly more for multi-page jobs).
	blackDelta := 1
	if totalImpressions >= 10 {
		blackDelta = totalImpressions / 5
		if blackDelta > 5 {
			blackDelta = 5
		}
	}
	colorSupported := st.effectiveProfile().ColorSupported
	for i := range st.Supplies {
		c := strings.ToLower(st.Supplies[i].Color)
		if c == "black" || i == 0 {
			st.Supplies[i].Level -= blackDelta
			if st.Supplies[i].Level < 0 {
				st.Supplies[i].Level = 0
			}
		} else if colorSupported {
			// On color MFPs, decrement CMY slightly on color/multi-page prints.
			if st.Supplies[i].Level > 0 {
				st.Supplies[i].Level--
			}
		}
	}
	// Slightly decrement main paper tray.
	for i := range st.Trays {
		if st.Trays[i].Level > 0 {
			st.Trays[i].Level -= totalImpressions
			if st.Trays[i].Level < 0 {
				st.Trays[i].Level = 0
			}
			break
		}
	}

	_ = t.saveStateLocked(ctx, st)
	t.mu.Unlock()

	t.publishTelemetry(
		"audit",
		"info",
		req.Protocol,
		fmt.Sprintf("print job #%d %q accepted (%d pages, %d bytes)", job.ID, job.Name, totalImpressions, job.Bytes),
		map[string]any{
			"job_id":     job.ID,
			"job_name":   job.Name,
			"user":       job.User,
			"format":     job.Format,
			"state":      job.State,
			"pages":      totalImpressions,
			"bytes":      job.Bytes,
			"page_count": st.PageCount,
		},
	)
	return job, st
}

// setDisplayMessage updates the printer's live console LCD text, persists it, and publishes telemetry.
func (t *Twin) setDisplayMessage(ctx context.Context, msg, protocol, severity string) DeviceState {
	msg = strings.TrimSpace(msg)
	if len(msg) > 128 {
		msg = msg[:128]
	}

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	prev := st.DisplayMessage
	st.DisplayMessage = msg
	_ = t.saveStateLocked(ctx, st)
	t.mu.Unlock()

	t.publishTelemetry(
		"audit",
		severity,
		protocol,
		fmt.Sprintf("console display message updated to %q", msg),
		map[string]any{
			"previous_display": prev,
			"display_message":  msg,
		},
	)
	return st
}

// cancelJob cancels a persisted print job by ID.
// Returns (job, found, cancelable).
func (t *Twin) cancelJob(ctx context.Context, jobID int, protocol string) (PrintJob, bool, bool) {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	idx := -1
	for i := range st.Jobs {
		if st.Jobs[i].ID == jobID {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.mu.Unlock()
		return PrintJob{}, false, false
	}
	job := st.Jobs[idx]
	if job.IsTerminal() {
		t.mu.Unlock()
		return job, true, false
	}
	job.State = "canceled"
	job.CompletedAt = time.Now().UTC()
	st.Jobs[idx] = job
	_ = t.saveStateLocked(ctx, st)
	t.mu.Unlock()

	t.publishTelemetry(
		"audit",
		"info",
		protocol,
		fmt.Sprintf("print job #%d %q canceled", job.ID, job.Name),
		map[string]any{
			"job_id":   job.ID,
			"job_name": job.Name,
			"state":    job.State,
		},
	)
	return job, true, true
}

package netservices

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
	PortSMTP       uint16 = 25
	PortTACACS     uint16 = 49
	PortHTTP       uint16 = 80
	PortIMAP       uint16 = 143
	PortSubmission uint16 = 587
	PortRADIUSAuth uint16 = 1812
	PortRADIUSAcct uint16 = 1813
	PortProxy      uint16 = 3128
)

// Twin simulates core enterprise network services across four profiles:
// mail_server (SMTP/IMAP), web_proxy (Squid HTTP/CONNECT proxy),
// radius_aaa (FreeRADIUS + TACACS+), and dhcp_ipam (Infoblox NIOS WAPI).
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
}

// New creates a core enterprise network services device twin (default profile: mail_server).
// When st is non-nil, state is persisted in st.NewRepository("device:" + id).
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
	t.mu.Lock()
	_ = t.loadStateLocked(context.Background())
	t.mu.Unlock()
	return t
}

func (t *Twin) ID() string       { return t.id }
func (t *Twin) Vendor() string   { return "netservices" }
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

func (t *Twin) ipString() string {
	if t.ip.IsValid() {
		return t.ip.Unmap().String()
	}
	return "127.0.0.1"
}

func (t *Twin) baselineState() DeviceState {
	return baselineStateForProfile(t.id, t.hostname, t.ipString(), ResolveProfile(DefaultProfileID))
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
	if st.FQDN == "" {
		st.FQDN = t.hostname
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
	if st.ServiceRole == "" {
		st.ServiceRole = p.ServiceRole
	}
	if st.SoftwareVersion == "" {
		st.SoftwareVersion = p.SoftwareVersion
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
	if st.Mail.Domain == "" {
		st.Mail.Domain = "corp.simverse"
	}
	if st.Mail.Mailboxes == nil {
		st.Mail.Mailboxes = make(map[string]Mailbox)
	}
	if st.Mail.NextUID == 0 {
		st.Mail.NextUID = uint32(len(st.Mail.Messages)) + 1
	}
	if st.RADIUS.SharedSecret == "" {
		st.RADIUS.SharedSecret = "testing123"
	}
	if st.RADIUS.Users == nil {
		st.RADIUS.Users = make(map[string]AAAUser)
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
		st.SNMP.SysContact = "netops@simverse.local"
	}
	if st.SNMP.SysLocation == "" {
		st.SNMP.SysLocation = st.Location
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

	ports := make([]core.CustomPort, 0, 8)
	if st.serviceEnabled("http") {
		ports = append(ports, core.CustomPort{Name: "http", Network: "http", Port: PortHTTP})
	}
	if st.serviceEnabled("smtp") {
		ports = append(ports, core.CustomPort{Name: "smtp", Network: "tcp", Port: PortSMTP})
	}
	if st.serviceEnabled("submission") {
		ports = append(ports, core.CustomPort{Name: "submission", Network: "tcp", Port: PortSubmission})
	}
	if st.serviceEnabled("imap") {
		ports = append(ports, core.CustomPort{Name: "imap", Network: "tcp", Port: PortIMAP})
	}
	if st.serviceEnabled("proxy") {
		ports = append(ports, core.CustomPort{Name: "proxy", Network: "tcp", Port: PortProxy})
	}
	if st.serviceEnabled("radius_auth") {
		ports = append(ports, core.CustomPort{Name: "radius_auth", Network: "udp", Port: PortRADIUSAuth})
	}
	if st.serviceEnabled("radius_acct") {
		ports = append(ports, core.CustomPort{Name: "radius_acct", Network: "udp", Port: PortRADIUSAcct})
	}
	if st.serviceEnabled("tacacs") {
		ports = append(ports, core.CustomPort{Name: "tacacs", Network: "tcp", Port: PortTACACS})
	}
	return ports
}

// HandleCustomTCP implements core.CustomTCPTwin for SMTP (:25, :587), IMAP (:143),
// Squid Proxy (:3128), and TACACS+ (:49).
func (t *Twin) HandleCustomTCP(ctx context.Context, port uint16, conn net.Conn) error {
	switch port {
	case PortSMTP, PortSubmission:
		return t.handleSMTPConn(ctx, port, conn)
	case PortIMAP:
		return t.handleIMAPConn(ctx, conn)
	case PortProxy:
		return t.handleProxyConn(ctx, conn)
	case PortTACACS:
		return t.handleTACACSConn(ctx, conn)
	default:
		return fmt.Errorf("netservices twin %s: unsupported tcp port %d", t.id, port)
	}
}

// HandleCustomUDP implements core.CustomUDPTwin for RADIUS Auth (:1812) and RADIUS Acct (:1813).
func (t *Twin) HandleCustomUDP(ctx context.Context, port uint16, remoteAddr net.Addr, pkt []byte) ([]byte, error) {
	switch port {
	case PortRADIUSAuth, PortRADIUSAcct:
		return t.handleRADIUSPacket(ctx, port, remoteAddr, pkt)
	default:
		return nil, fmt.Errorf("netservices twin %s: unsupported udp port %d", t.id, port)
	}
}

// HandleCustomHTTP implements core.CustomHTTPTwin for HTTP (:80).
func (t *Twin) HandleCustomHTTP(_ uint16, w http.ResponseWriter, r *http.Request) {
	t.HandleHTTP(w, r)
}

// HandleSSH satisfies core.DeviceTwin; SSH is disabled by default on netservices appliances.
func (t *Twin) HandleSSH(_ context.Context, conn net.Conn) error {
	if conn != nil {
		_ = conn.Close()
	}
	return fmt.Errorf("ssh is not enabled on netservices device %s", t.id)
}

// HandleSNMP serves MIB-II system, interface, and entity objects via snmpserver.ServePDU.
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
		sysDescr = fmt.Sprintf("%s %s %s", st.Manufacturer, st.Model, st.SoftwareVersion)
	}
	sysLocation := st.SNMP.SysLocation
	if sysLocation == "" {
		sysLocation = st.Location
	}

	return map[string]gosnmp.SnmpPDU{
		"1.3.6.1.2.1.1.1.0":            {Type: gosnmp.OctetString, Value: sysDescr},
		"1.3.6.1.2.1.1.2.0":            {Type: gosnmp.ObjectIdentifier, Value: sysObjID},
		"1.3.6.1.2.1.1.3.0":            {Type: gosnmp.TimeTicks, Value: uptimeTicks},
		"1.3.6.1.2.1.1.4.0":            {Type: gosnmp.OctetString, Value: st.SNMP.SysContact},
		"1.3.6.1.2.1.1.5.0":            {Type: gosnmp.OctetString, Value: st.Hostname},
		"1.3.6.1.2.1.1.6.0":            {Type: gosnmp.OctetString, Value: sysLocation},
		"1.3.6.1.2.1.1.7.0":            {Type: gosnmp.Integer, Value: 72},
		"1.3.6.1.2.1.2.1.0":            {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.2.1":        {Type: gosnmp.OctetString, Value: "eth0"},
		"1.3.6.1.2.1.2.2.1.7.1":        {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.8.1":        {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.47.1.1.1.1.2.1":   {Type: gosnmp.OctetString, Value: st.Model},
		"1.3.6.1.2.1.47.1.1.1.1.10.1":  {Type: gosnmp.OctetString, Value: st.SoftwareVersion},
		"1.3.6.1.2.1.47.1.1.1.1.11.1":  {Type: gosnmp.OctetString, Value: st.Serial},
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
		return nil, fmt.Errorf("generate netservices cert key: %w", err)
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

// Reset restores baseline state, clears persisted records, and triggers service change notification.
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

// Seed hydrates the netservices device twin with profile defaults and scenario-specific overrides.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	cfg, err := decodeSeed(data)
	if err != nil {
		return err
	}

	p := ResolveProfile(cfg.Profile)
	st := baselineStateForProfile(t.id, t.hostname, t.ipString(), p)

	if cfg.Hostname != "" {
		st.Hostname = strings.TrimSpace(cfg.Hostname)
	}
	if cfg.Manufacturer != "" {
		st.Manufacturer = strings.TrimSpace(cfg.Manufacturer)
	}
	if cfg.Model != "" {
		st.Model = strings.TrimSpace(cfg.Model)
	}
	if cfg.SoftwareVersion != "" {
		st.SoftwareVersion = strings.TrimSpace(cfg.SoftwareVersion)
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
	if cfg.Community != "" {
		st.SNMP.Community = cfg.Community
	}
	if cfg.MailDomain != "" {
		st.Mail.Domain = strings.ToLower(strings.TrimSpace(cfg.MailDomain))
	}
	if cfg.SMTPAuthRequired != nil {
		st.Mail.SMTPAuthRequired = *cfg.SMTPAuthRequired
	}
	if len(cfg.Mailboxes) > 0 {
		st.Mail.Mailboxes = make(map[string]Mailbox, len(cfg.Mailboxes))
		for _, mb := range cfg.Mailboxes {
			addr := normalizeMailAddress(mb.Address, st.Mail.Domain)
			if addr == "" {
				continue
			}
			mb.Address = addr
			if mb.Password == "" {
				mb.Password = "simverse"
			}
			st.Mail.Mailboxes[addr] = mb
		}
	}
	if cfg.ProxyAuthReq != nil {
		st.Proxy.AuthRequired = *cfg.ProxyAuthReq
	}
	if cfg.ProxyUsername != nil {
		st.Proxy.Username = *cfg.ProxyUsername
	}
	if cfg.ProxyPassword != nil {
		st.Proxy.Password = *cfg.ProxyPassword
	}
	if cfg.BlockedDomains != nil {
		cleaned := make([]string, 0, len(cfg.BlockedDomains))
		for _, d := range cfg.BlockedDomains {
			if norm := normalizeDomain(d); norm != "" {
				cleaned = append(cleaned, norm)
			}
		}
		st.Proxy.BlockedDomains = cleaned
	}
	if cfg.SharedSecret != "" {
		st.RADIUS.SharedSecret = cfg.SharedSecret
	}
	if cfg.TACACSSecret != "" {
		st.RADIUS.TACACSSecret = cfg.TACACSSecret
	}
	if len(cfg.RADIUSUsers) > 0 {
		st.RADIUS.Users = make(map[string]AAAUser, len(cfg.RADIUSUsers))
		for _, u := range cfg.RADIUSUsers {
			name := strings.TrimSpace(u.Username)
			if name == "" {
				continue
			}
			u.Username = name
			if u.Enabled == nil {
				u.Enabled = boolPtr(true)
			}
			if u.PrivilegeLevel == 0 {
				u.PrivilegeLevel = 1
			}
			st.RADIUS.Users[name] = u
		}
	}
	if len(cfg.Networks) > 0 {
		nets := make([]IPAMNetwork, 0, len(cfg.Networks))
		for _, n := range cfg.Networks {
			if strings.TrimSpace(n.Network) == "" {
				continue
			}
			if n.NetworkView == "" {
				n.NetworkView = "default"
			}
			if n.Ref == "" {
				n.Ref = makeNetworkRef(n.Network, n.NetworkView)
			}
			nets = append(nets, n)
		}
		st.IPAM.Networks = nets
	}
	if len(cfg.Leases) > 0 {
		leases := make([]DHCPLease, 0, len(cfg.Leases))
		for _, l := range cfg.Leases {
			if strings.TrimSpace(l.Address) == "" {
				continue
			}
			if l.NetworkView == "" {
				l.NetworkView = "default"
			}
			if l.BindingState == "" {
				l.BindingState = "ACTIVE"
			}
			if l.Ref == "" {
				l.Ref = makeLeaseRef(l.Address, l.NetworkView)
			}
			leases = append(leases, l)
		}
		st.IPAM.Leases = leases
	}
	if len(cfg.DNSRecords) > 0 {
		recs := make([]DNSARecord, 0, len(cfg.DNSRecords))
		for _, r := range cfg.DNSRecords {
			if strings.TrimSpace(r.Name) == "" || strings.TrimSpace(r.IPv4Addr) == "" {
				continue
			}
			if r.View == "" {
				r.View = "default"
			}
			if r.TTL == 0 {
				r.TTL = 3600
			}
			if r.Ref == "" {
				r.Ref = makeRecordARef(r.Name, r.IPv4Addr, r.View)
			}
			recs = append(recs, r)
		}
		st.IPAM.DNSRecords = recs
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

func normalizeMailAddress(raw, defaultDomain string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "<")
	s = strings.TrimSuffix(s, ">")
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "@") && defaultDomain != "" {
		s = s + "@" + strings.ToLower(strings.TrimSpace(defaultDomain))
	}
	return s
}

func normalizeDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	if host, _, err := net.SplitHostPort(d); err == nil {
		d = host
	}
	d = strings.TrimPrefix(d, ".")
	d = strings.TrimSuffix(d, ".")
	return d
}

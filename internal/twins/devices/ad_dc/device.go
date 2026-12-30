package ad_dc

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
	PortHTTP     uint16 = 80
	PortKerberos uint16 = 88
	PortLDAP     uint16 = 389
	PortLDAPS    uint16 = 636
)

// Twin simulates an Active Directory Domain Controller (Windows Server 2022/2019)
// or OpenLDAP 2.6 Enterprise Directory Server across LDAP v3 (:389/tcp), LDAPS (:636/tcp),
// Kerberos KDC (:88/tcp, :88/udp), ADCS & REST HTTP/HTTPS (:80, :443), and SNMP (:161/udp).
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
	fallbackTLS     *tls.Config
	applianceCert   *tls.Certificate
}

// New creates an Active Directory Domain Controller / LDAP directory device twin
// (default profile: windows_ad_2022). When st is non-nil, state is persisted in
// st.NewRepository("device:" + id).
func New(id string, ip netip.Addr, hostname string, st *store.Store) *Twin {
	if hostname == "" {
		hostname = id + ".corp.simverse"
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
func (t *Twin) Vendor() string   { return "ad_dc" }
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
	return baselineStateForProfile(t.id, t.hostname, ResolveProfile(DefaultProfileID))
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
	if st.Domain.Name == "" {
		st.Domain.Name = p.DefaultDomain
	}
	if st.Domain.NetBIOS == "" {
		st.Domain.NetBIOS = p.DefaultNetBIOS
	}
	if st.Domain.Realm == "" {
		st.Domain.Realm = strings.ToUpper(st.Domain.Name)
	}
	if st.Domain.BaseDN == "" {
		st.Domain.BaseDN = domainToBaseDN(st.Domain.Name, p.IsActiveDirectory)
	}
	if st.Domain.DNSHostName == "" {
		st.Domain.DNSHostName = t.hostname
	}
	if st.Domain.ShortHostname == "" {
		st.Domain.ShortHostname = strings.ToUpper(strings.SplitN(st.Domain.DNSHostName, ".", 2)[0])
	}
	if st.Domain.DomainSID == "" {
		st.Domain.DomainSID = deterministicDomainSID(t.id, st.Domain.Name)
	}
	if st.Domain.OSName == "" {
		st.Domain.OSName = p.OSName
	}
	if st.Domain.OSVersion == "" {
		st.Domain.OSVersion = p.OSVersion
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
		st.SNMP.SysContact = "directory-ops@" + st.Domain.Name
	}
	if st.SNMP.SysLocation == "" {
		st.SNMP.SysLocation = "Core Datacenter"
	}
	if st.NextRID < 1100 {
		st.NextRID = 1200
	}
	st.syncGroupMemberships()
	return st
}

// ServiceEnabled implements core.PortPolicyTwin for built-in Simverse ports (https, snmp, ssh).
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

// CustomPorts implements core.CustomPortsTwin for HTTP (:80), LDAP (:389), LDAPS (:636),
// and Kerberos KDC (:88 TCP & UDP).
func (t *Twin) CustomPorts() []core.CustomPort {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()

	ports := make([]core.CustomPort, 0, 5)
	if st.serviceEnabled("http") {
		ports = append(ports, core.CustomPort{Name: "http", Network: "http", Port: PortHTTP})
	}
	if st.serviceEnabled("ldap") {
		ports = append(ports, core.CustomPort{Name: "ldap", Network: "tcp", Port: PortLDAP})
	}
	if st.serviceEnabled("ldaps") {
		ports = append(ports, core.CustomPort{Name: "ldaps", Network: "tcp", Port: PortLDAPS})
	}
	if st.serviceEnabled("kerberos") {
		ports = append(ports,
			core.CustomPort{Name: "kerberos", Network: "tcp", Port: PortKerberos},
			core.CustomPort{Name: "kerberos_udp", Network: "udp", Port: PortKerberos},
		)
	}
	return ports
}

// HandleCustomTCP implements core.CustomTCPTwin for LDAP (:389), LDAPS (:636), and Kerberos (:88).
func (t *Twin) HandleCustomTCP(ctx context.Context, port uint16, conn net.Conn) error {
	switch port {
	case PortLDAP:
		return t.handleLDAPConn(ctx, conn, false)
	case PortLDAPS:
		return t.handleLDAPSConn(ctx, conn)
	case PortKerberos:
		return t.handleKerberosTCP(ctx, conn)
	default:
		if conn != nil {
			_ = conn.Close()
		}
		return fmt.Errorf("ad_dc twin %s: unsupported tcp port %d", t.id, port)
	}
}

// HandleCustomUDP implements core.CustomUDPTwin for Kerberos KDC (:88/udp).
func (t *Twin) HandleCustomUDP(ctx context.Context, port uint16, remoteAddr net.Addr, pkt []byte) ([]byte, error) {
	switch port {
	case PortKerberos:
		return t.handleKerberosUDP(ctx, remoteAddr, pkt)
	default:
		return nil, fmt.Errorf("ad_dc twin %s: unsupported udp port %d", t.id, port)
	}
}

// HandleCustomHTTP implements core.CustomHTTPTwin for HTTP (:80).
func (t *Twin) HandleCustomHTTP(_ uint16, w http.ResponseWriter, r *http.Request) {
	t.HandleHTTP(w, r)
}

// HandleSSH satisfies core.DeviceTwin; SSH is disabled on AD DC twins.
func (t *Twin) HandleSSH(_ context.Context, conn net.Conn) error {
	if conn != nil {
		_ = conn.Close()
	}
	return fmt.Errorf("ssh is not enabled on ad_dc device %s", t.id)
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
		sysDescr = st.effectiveProfile().SysDescr
	}
	ifName := "Ethernet0"
	if !st.effectiveProfile().IsActiveDirectory {
		ifName = "eth0"
	}

	return map[string]gosnmp.SnmpPDU{
		"1.3.6.1.2.1.1.1.0":     {Type: gosnmp.OctetString, Value: sysDescr},
		"1.3.6.1.2.1.1.2.0":     {Type: gosnmp.ObjectIdentifier, Value: sysObjID},
		"1.3.6.1.2.1.1.3.0":     {Type: gosnmp.TimeTicks, Value: uptimeTicks},
		"1.3.6.1.2.1.1.4.0":     {Type: gosnmp.OctetString, Value: st.SNMP.SysContact},
		"1.3.6.1.2.1.1.5.0":     {Type: gosnmp.OctetString, Value: st.Domain.DNSHostName},
		"1.3.6.1.2.1.1.6.0":     {Type: gosnmp.OctetString, Value: st.SNMP.SysLocation},
		"1.3.6.1.2.1.1.7.0":     {Type: gosnmp.Integer, Value: 76},
		"1.3.6.1.2.1.2.1.0":     {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.2.1": {Type: gosnmp.OctetString, Value: ifName},
		"1.3.6.1.2.1.2.2.1.7.1": {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.8.1": {Type: gosnmp.Integer, Value: 1},
	}
}

// DeviceTLSConfig implements core.TLSCertTwin for HTTPS (:443) and captures the
// Simverse CA fallback config for LDAPS (:636).
func (t *Twin) DeviceTLSConfig(fallback *tls.Config) *tls.Config {
	t.mu.Lock()
	if fallback != nil {
		t.fallbackTLS = fallback
	}
	t.mu.Unlock()

	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			t.mu.Lock()
			st := t.loadStateLocked(context.Background())
			useAppliance := st.TLS.ApplianceCert
			var cert *tls.Certificate
			var err error
			if useAppliance || fallback == nil || fallback.GetCertificate == nil {
				cert, err = t.ensureApplianceCertLocked(st)
			}
			t.mu.Unlock()

			if useAppliance || fallback == nil || fallback.GetCertificate == nil {
				return cert, err
			}
			return fallback.GetCertificate(hello)
		},
	}
}

func (t *Twin) ldapsTLSConfig() (*tls.Config, error) {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	fb := t.fallbackTLS
	useAppliance := st.TLS.ApplianceCert
	if !useAppliance && fb != nil && fb.GetCertificate != nil {
		t.mu.Unlock()
		return &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: fb.GetCertificate,
		}, nil
	}
	cert, err := t.ensureApplianceCertLocked(st)
	t.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{*cert},
	}, nil
}

func (t *Twin) ensureApplianceCertLocked(st DeviceState) (*tls.Certificate, error) {
	if t.applianceCert != nil {
		return t.applianceCert, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ad_dc cert key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	cn := st.Domain.DNSHostName
	if cn == "" {
		cn = t.hostname
	}
	dnsNames := []string{cn}
	if t.hostname != "" && !containsFold(dnsNames, t.hostname) {
		dnsNames = append(dnsNames, t.hostname)
	}
	if st.Domain.Name != "" && !containsFold(dnsNames, st.Domain.Name) {
		dnsNames = append(dnsNames, st.Domain.Name)
	}
	org := st.Domain.NetBIOS
	if org == "" {
		org = "Simverse"
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{org},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              dnsNames,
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

// Reset restores baseline state and clears persisted repository records.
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

// Seed hydrates the AD DC / LDAP twin with profile defaults and scenario overrides.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	cfg, err := decodeSeed(data)
	if err != nil {
		return err
	}

	p := ResolveProfile(cfg.Profile)
	host := t.hostname
	if strings.TrimSpace(cfg.Hostname) != "" {
		host = strings.TrimSpace(cfg.Hostname)
	}
	st := baselineStateForProfile(t.id, host, p)

	// Apply domain/realm/BaseDN overrides and re-anchor default DNs if custom domain was set.
	oldBaseDN := st.Domain.BaseDN
	oldDomain := st.Domain.Name
	oldNetBIOS := st.Domain.NetBIOS

	if strings.TrimSpace(cfg.Domain) != "" {
		st.Domain.Name = strings.TrimSpace(cfg.Domain)
		if strings.TrimSpace(cfg.Realm) == "" {
			st.Domain.Realm = strings.ToUpper(st.Domain.Name)
		}
		if strings.TrimSpace(cfg.BaseDN) == "" {
			st.Domain.BaseDN = domainToBaseDN(st.Domain.Name, p.IsActiveDirectory)
		}
		if strings.TrimSpace(cfg.NetBIOS) == "" {
			st.Domain.NetBIOS = strings.ToUpper(strings.SplitN(st.Domain.Name, ".", 2)[0])
		}
		st.Domain.DomainSID = deterministicDomainSID(t.id, st.Domain.Name)
	}
	if strings.TrimSpace(cfg.NetBIOS) != "" {
		st.Domain.NetBIOS = strings.ToUpper(strings.TrimSpace(cfg.NetBIOS))
	}
	if strings.TrimSpace(cfg.Realm) != "" {
		st.Domain.Realm = strings.ToUpper(strings.TrimSpace(cfg.Realm))
	}
	if strings.TrimSpace(cfg.BaseDN) != "" {
		st.Domain.BaseDN = strings.TrimSpace(cfg.BaseDN)
	}
	if st.Domain.BaseDN != oldBaseDN || st.Domain.Name != oldDomain || st.Domain.NetBIOS != oldNetBIOS {
		rewriteDomainReferences(&st, oldBaseDN, oldDomain)
		if p.IsActiveDirectory {
			st.Domain.CAName = fmt.Sprintf("%s-%s-CA", st.Domain.NetBIOS, st.Domain.ShortHostname)
		}
	}

	if cfg.AdminPassword != "" {
		for i := range st.Users {
			if strings.EqualFold(st.Users[i].SAMAccountName, p.DefaultAdminUser) {
				st.Users[i].Password = cfg.AdminPassword
			}
		}
	}
	if cfg.AuthRequired != nil {
		st.AuthRequired = *cfg.AuthRequired
	}
	if cfg.LockoutThreshold != nil {
		st.Domain.LockoutThreshold = *cfg.LockoutThreshold
	}
	if strings.TrimSpace(cfg.CAName) != "" {
		st.Domain.CAName = strings.TrimSpace(cfg.CAName)
	}
	if len(cfg.CertTemplates) > 0 {
		st.Domain.CertTemplates = append([]string(nil), cfg.CertTemplates...)
	}
	if cfg.Community != "" {
		st.SNMP.Community = cfg.Community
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

	// Merge custom OUs.
	for _, ou := range cfg.OUs {
		if ou.Name == "" && ou.DN != "" {
			ou.Name = rdnValue(ou.DN)
		}
		if ou.DN == "" && ou.Name != "" {
			ou.DN = fmt.Sprintf("OU=%s,%s", ou.Name, st.Domain.BaseDN)
		}
		if ou.DN == "" {
			continue
		}
		if idx := st.findOUIndexByDN(ou.DN); idx >= 0 {
			st.OUs[idx] = ou
		} else {
			st.OUs = append(st.OUs, ou)
		}
	}

	// Merge custom Users.
	for _, u := range cfg.Users {
		if u.SAMAccountName == "" && u.UID != "" {
			u.SAMAccountName = u.UID
		}
		if u.SAMAccountName == "" {
			continue
		}
		if u.CN == "" {
			u.CN = u.SAMAccountName
		}
		if u.UID == "" {
			u.UID = u.SAMAccountName
		}
		if u.DN == "" {
			if p.IsActiveDirectory {
				u.DN = fmt.Sprintf("CN=%s,OU=Employees,%s", u.CN, st.Domain.BaseDN)
			} else {
				u.DN = fmt.Sprintf("uid=%s,ou=people,%s", u.UID, st.Domain.BaseDN)
			}
		}
		if u.UserPrincipalName == "" {
			u.UserPrincipalName = strings.ToLower(u.SAMAccountName) + "@" + st.Domain.Name
		}
		if u.Mail == "" {
			u.Mail = strings.ToLower(u.SAMAccountName) + "@" + st.Domain.Name
		}
		if u.DisplayName == "" {
			u.DisplayName = u.CN
		}
		if u.UserAccountControl == 0 {
			u.UserAccountControl = UACNormalAccount
			if !u.Enabled {
				u.UserAccountControl |= UACAccountDisable
			}
			if u.Locked {
				u.UserAccountControl |= UACLockout
			}
		} else {
			u.syncFlagsFromUAC()
		}
		if u.SID == "" {
			u.SID = st.allocSID()
		}
		if u.WhenCreated == "" {
			u.WhenCreated = now
		}
		if u.WhenChanged == "" {
			u.WhenChanged = now
		}
		if idx := st.findUserIndexBySAM(u.SAMAccountName); idx >= 0 {
			st.Users[idx] = u
		} else {
			st.Users = append(st.Users, u)
		}
	}

	// Merge custom Groups.
	for _, g := range cfg.Groups {
		if g.CN == "" {
			continue
		}
		if g.SAMAccountName == "" {
			g.SAMAccountName = g.CN
		}
		if g.DN == "" {
			if p.IsActiveDirectory {
				g.DN = fmt.Sprintf("CN=%s,CN=Users,%s", g.CN, st.Domain.BaseDN)
			} else {
				g.DN = fmt.Sprintf("cn=%s,ou=groups,%s", g.CN, st.Domain.BaseDN)
			}
		}
		if g.GroupType == 0 {
			g.GroupType = -2147483646
		}
		if g.SID == "" {
			g.SID = st.allocSID()
		}
		for i, m := range g.Members {
			g.Members[i] = resolveMemberDN(st, m)
		}
		if idx := st.findGroupIndexByName(g.CN); idx >= 0 {
			st.Groups[idx] = g
		} else {
			st.Groups = append(st.Groups, g)
		}
	}

	// Merge custom Computers.
	for _, c := range cfg.Computers {
		if c.CN == "" {
			continue
		}
		if c.SAMAccountName == "" {
			c.SAMAccountName = strings.ToUpper(c.CN) + "$"
		}
		if c.DN == "" {
			if p.IsActiveDirectory {
				c.DN = fmt.Sprintf("CN=%s,OU=Workstations,%s", c.CN, st.Domain.BaseDN)
			} else {
				c.DN = fmt.Sprintf("cn=%s,ou=hosts,%s", strings.ToLower(c.CN), st.Domain.BaseDN)
			}
		}
		if c.DNSHostName == "" {
			c.DNSHostName = strings.ToLower(c.CN) + "." + st.Domain.Name
		}
		if c.UserAccountControl == 0 {
			c.UserAccountControl = UACWorkstationTrust
			c.Enabled = true
		} else {
			c.Enabled = (c.UserAccountControl & UACAccountDisable) == 0
		}
		if c.SID == "" {
			c.SID = st.allocSID()
		}
		if idx := st.findComputerIndexByName(c.CN); idx >= 0 {
			st.Computers[idx] = c
		} else {
			st.Computers = append(st.Computers, c)
		}
	}

	// Merge custom GPOs.
	for _, gpo := range cfg.GPOs {
		if gpo.DisplayName == "" {
			continue
		}
		if gpo.ID == "" {
			gpo.ID = fmt.Sprintf("{SIMVERSE-GPO-%04d}", len(st.GPOs)+1)
		}
		if gpo.DN == "" {
			gpo.DN = fmt.Sprintf("CN=%s,CN=Policies,CN=System,%s", gpo.ID, st.Domain.BaseDN)
		}
		if gpo.Status == "" {
			gpo.Status = "Enabled"
		}
		st.GPOs = append(st.GPOs, gpo)
	}

	st.syncGroupMemberships()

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

func rewriteDomainReferences(st *DeviceState, oldBaseDN, oldDomain string) {
	replaceDN := func(s string) string {
		if oldBaseDN == "" || st.Domain.BaseDN == oldBaseDN {
			return s
		}
		if strings.HasSuffix(strings.ToLower(s), strings.ToLower(oldBaseDN)) {
			return s[:len(s)-len(oldBaseDN)] + st.Domain.BaseDN
		}
		return s
	}
	replaceDom := func(s string) string {
		if oldDomain == "" || st.Domain.Name == oldDomain {
			return s
		}
		return strings.ReplaceAll(s, oldDomain, st.Domain.Name)
	}

	for i := range st.OUs {
		st.OUs[i].DN = replaceDN(st.OUs[i].DN)
	}
	for i := range st.Users {
		st.Users[i].DN = replaceDN(st.Users[i].DN)
		st.Users[i].UserPrincipalName = replaceDom(st.Users[i].UserPrincipalName)
		st.Users[i].Mail = replaceDom(st.Users[i].Mail)
		for j := range st.Users[i].SPNs {
			st.Users[i].SPNs[j] = replaceDom(st.Users[i].SPNs[j])
		}
	}
	for i := range st.Groups {
		st.Groups[i].DN = replaceDN(st.Groups[i].DN)
		for j := range st.Groups[i].Members {
			st.Groups[i].Members[j] = replaceDN(st.Groups[i].Members[j])
		}
	}
	for i := range st.Computers {
		st.Computers[i].DN = replaceDN(st.Computers[i].DN)
		st.Computers[i].DNSHostName = replaceDom(st.Computers[i].DNSHostName)
		for j := range st.Computers[i].SPNs {
			st.Computers[i].SPNs[j] = replaceDom(st.Computers[i].SPNs[j])
		}
	}
	for i := range st.GPOs {
		st.GPOs[i].DN = replaceDN(st.GPOs[i].DN)
		for j := range st.GPOs[i].Links {
			st.GPOs[i].Links[j] = replaceDN(st.GPOs[i].Links[j])
		}
	}
}

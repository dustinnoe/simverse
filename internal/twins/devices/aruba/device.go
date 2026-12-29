package aruba

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/snmpserver"
	"github.com/dustinnoe/simverse/internal/sshserver"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/gosnmp/gosnmp"
	"golang.org/x/crypto/ssh"
)

// Twin simulates HPE Aruba networking and security appliances across four OS
// families: ArubaOS-CX switches, ArubaOS-Switch (ProCurve), ArubaOS wireless
// controllers/Instant APs, and ClearPass Policy Manager (CPPM).
type Twin struct {
	id        string
	ip        netip.Addr
	hostname  string
	repo      *store.RecordRepository
	startedAt time.Time

	mu              sync.Mutex
	applianceCert   *tls.Certificate
	onServiceChange func()
}

// New creates an HPE Aruba device twin backed by the shared SQLite store.
func New(id string, ip netip.Addr, hostname string, st *store.Store) *Twin {
	if hostname == "" {
		hostname = id + ".net.simverse"
	}
	return &Twin{
		id:        id,
		ip:        ip,
		hostname:  hostname,
		repo:      st.NewRepository("device:" + id),
		startedAt: time.Now().UTC(),
	}
}

func (t *Twin) ID() string          { return t.id }
func (t *Twin) Vendor() string      { return "aruba" }
func (t *Twin) IP() netip.Addr      { return t.ip }
func (t *Twin) Hostname() string    { return t.hostname }
func (t *Twin) Protocols() []string { return []string{"https", "ssh", "snmp"} }

// SetServiceChangeHook registers a callback invoked when Seed or Reset changes listeners.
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

	switch strings.ToLower(proto) {
	case "ssh":
		return st.Services.SSH == nil || *st.Services.SSH
	case "https":
		return st.Services.HTTPS == nil || *st.Services.HTTPS
	case "http":
		return st.Services.HTTP != nil && *st.Services.HTTP
	case "snmp":
		if st.SNMP.Enabled != nil {
			return *st.SNMP.Enabled
		}
		return st.Services.SNMP == nil || *st.Services.SNMP
	default:
		return false
	}
}

// ServicePort implements core.PortPolicyTwin.
func (t *Twin) ServicePort(proto string) int {
	switch strings.ToLower(proto) {
	case "ssh":
		return 22
	case "https":
		return 443
	case "http":
		return 80
	case "snmp":
		return 161
	default:
		return 0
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
			cached := t.applianceCert
			t.mu.Unlock()

			if !useAppliance {
				if fallback != nil && fallback.GetCertificate != nil {
					return fallback.GetCertificate(hello)
				}
				return nil, fmt.Errorf("no fallback TLS config for %s", t.id)
			}
			if cached != nil {
				return cached, nil
			}
			cert, err := generateArubaCert(st, t.ip)
			if err != nil {
				return nil, err
			}
			t.mu.Lock()
			t.applianceCert = cert
			t.mu.Unlock()
			return cert, nil
		},
	}
}

func generateArubaCert(st DeviceState, ip netip.Addr) (*tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate aruba key: %w", err)
	}
	serialNum, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serialNum,
		Subject: pkix.Name{
			Country:            []string{"US"},
			Province:           []string{"California"},
			Locality:           []string{"Santa Clara"},
			Organization:       []string{"Hewlett Packard Enterprise"},
			OrganizationalUnit: []string{"Aruba Networks"},
			CommonName:         st.Hostname,
		},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{st.Hostname},
	}
	if ip.IsValid() {
		tmpl.IPAddresses = []net.IP{net.IP(ip.AsSlice())}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("create aruba cert: %w", err)
	}
	return &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

func (t *Twin) loadStateLocked(ctx context.Context) DeviceState {
	var st DeviceState
	if err := t.repo.Get(ctx, "state", "current", &st); err != nil {
		st = t.baselineState()
		_ = t.repo.Put(ctx, "state", "current", st)
	}
	p := st.effectiveProfile()
	if st.Profile == "" {
		st.Profile = p.Name
	}
	if st.ProductFamily == "" {
		st.ProductFamily = p.ProductFamily
	}
	if st.Model == "" {
		st.Model = p.Model
	}
	if st.ShortModel == "" {
		st.ShortModel = p.ShortModel
	}
	if st.PartNumber == "" {
		st.PartNumber = p.PartNumber
	}
	if st.Version == "" {
		st.Version = p.DefaultVersion
	}
	if st.BuildDate == "" {
		st.BuildDate = p.BuildDate
	}
	if st.Serial == "" {
		st.Serial = deterministicSerial(t.id, p.SerialPrefix)
	}
	if st.BaseMAC == "" {
		st.BaseMAC = deterministicMAC(t.id, 0)
	}
	if st.SNMP.SysObjectID == "" {
		st.SNMP.SysObjectID = p.SysObjectID
	}
	return st
}

func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	if err := t.repo.ClearTwin(ctx); err != nil {
		t.mu.Unlock()
		return err
	}
	t.applianceCert = nil
	err := t.repo.Put(ctx, "state", "current", t.baselineState())
	hook := t.onServiceChange
	t.mu.Unlock()
	if hook != nil {
		hook()
	}
	return err
}

func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	seed, err := decodeSeed(data)
	if err != nil {
		return err
	}

	prof := InferProfile(seed.Profile, seed.ProductFamily, seed.Model)
	st := t.baselineStateForProfile(prof)

	if fam := NormalizeFamily(seed.ProductFamily); fam != "" {
		st.ProductFamily = fam
	}
	if seed.Model != "" {
		st.Model = strings.TrimSpace(seed.Model)
	}
	if seed.Version != "" {
		st.Version = strings.TrimSpace(seed.Version)
	}
	if seed.Hostname != "" {
		st.Hostname = seed.Hostname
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
		st.Community = seed.Community
		st.SNMP.Community = seed.Community
	}
	if len(seed.Interfaces) > 0 {
		ifaces := make([]Interface, len(seed.Interfaces))
		for i, iface := range seed.Interfaces {
			if iface.Index == 0 {
				iface.Index = i + 1
			}
			if iface.MACAddress == "" {
				iface.MACAddress = deterministicMAC(t.id, iface.Index)
			}
			ifaces[i] = iface
		}
		st.Interfaces = ifaces
	}
	if len(seed.InstalledHotfixes) > 0 {
		st.InstalledHotfixes = append([]string(nil), seed.InstalledHotfixes...)
	}
	if seed.SSH != nil {
		if seed.SSH.ServerVersion != "" {
			st.SSH.ServerVersion = seed.SSH.ServerVersion
		}
		st.SSH.PressAnyKey = seed.SSH.PressAnyKey
	}
	if seed.SNMP != nil {
		if seed.SNMP.Enabled != nil {
			st.SNMP.Enabled = boolPtr(*seed.SNMP.Enabled)
		}
		if seed.SNMP.Community != "" {
			st.SNMP.Community = seed.SNMP.Community
			st.Community = seed.SNMP.Community
		}
		if seed.SNMP.SysContact != "" {
			st.SNMP.SysContact = seed.SNMP.SysContact
		}
		if seed.SNMP.SysLocation != "" {
			st.SNMP.SysLocation = seed.SNMP.SysLocation
		}
		if seed.SNMP.SysObjectID != "" {
			st.SNMP.SysObjectID = seed.SNMP.SysObjectID
		}
	}
	if seed.Services != nil {
		if seed.Services.SSH != nil {
			st.Services.SSH = boolPtr(*seed.Services.SSH)
		}
		if seed.Services.HTTPS != nil {
			st.Services.HTTPS = boolPtr(*seed.Services.HTTPS)
		}
		if seed.Services.HTTP != nil {
			st.Services.HTTP = boolPtr(*seed.Services.HTTP)
		}
		if seed.Services.SNMP != nil {
			st.Services.SNMP = boolPtr(*seed.Services.SNMP)
		}
	}
	if seed.TLS != nil {
		st.TLS.ApplianceCert = seed.TLS.ApplianceCert
	}

	t.mu.Lock()
	t.applianceCert = nil
	err = t.repo.Put(ctx, "state", "current", st)
	hook := t.onServiceChange
	t.mu.Unlock()
	if hook != nil {
		hook()
	}
	return err
}

// -----------------------------------------------------------------------------
// HTTPS Management WebUI
// -----------------------------------------------------------------------------

func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	switch r.URL.Path {
	case "/":
		if st.effectiveFamily() == FamilyArubaCPPM {
			w.Header().Set("Location", "/tips/tipsLogin.action")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusFound)
			_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>Redirect</title></head><body>Redirecting to <a href="/tips/tipsLogin.action">/tips/tipsLogin.action</a></body></html>`))
			return
		}
		t.handleWebLogin(w, st)
	case "/login", "/tips/tipsLogin.action":
		t.handleWebLogin(w, st)
	case "/status", "/healthz":
		t.handleStatusJSON(w, st)
	default:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`<!DOCTYPE html>
<html><head><title>404 Not Found</title></head>
<body><h1>404 Not Found</h1><p>The requested resource was not found on this server.</p></body></html>`))
	}
}

func (t *Twin) handleWebLogin(w http.ResponseWriter, st DeviceState) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.WriteHeader(http.StatusOK)

	title := "Aruba Management Interface"
	switch st.effectiveFamily() {
	case FamilyArubaCX:
		title = "ArubaOS-CX Switch Web UI - " + st.ShortModel
	case FamilyArubaSwitch:
		title = "ArubaOS-Switch Web Management - " + st.ShortModel
	case FamilyArubaOS:
		title = "ArubaOS Wireless Management - " + st.ShortModel
	case FamilyArubaCPPM:
		title = "ClearPass Policy Manager"
	}

	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>%s</title>
</head>
<body>
  <h1>%s</h1>
  <p>%s (%s)</p>
  <form method="post" action="/login">
    <input type="text" name="username" placeholder="Username" />
    <input type="password" name="password" placeholder="Password" />
    <button type="submit">Sign In</button>
  </form>
</body>
</html>`, title, title, st.Hostname, st.Model)
}

func (t *Twin) handleStatusJSON(w http.ResponseWriter, st DeviceState) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":             t.id,
		"vendor":         "aruba",
		"profile":        st.Profile,
		"product_family": st.effectiveFamily(),
		"model":          st.Model,
		"version":        st.effectiveVersion(),
		"hostname":       st.Hostname,
		"serial":         st.Serial,
	})
}

// -----------------------------------------------------------------------------
// SNMPv1/v2c (MIB-II + ENTITY-MIB)
// -----------------------------------------------------------------------------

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

	mib := map[string]gosnmp.SnmpPDU{
		// MIB-II System Group
		"1.3.6.1.2.1.1.1.0": {Type: gosnmp.OctetString, Value: st.sysDescr()},
		"1.3.6.1.2.1.1.2.0": {Type: gosnmp.ObjectIdentifier, Value: sysObjID},
		"1.3.6.1.2.1.1.3.0": {Type: gosnmp.TimeTicks, Value: uptimeTicks},
		"1.3.6.1.2.1.1.4.0": {Type: gosnmp.OctetString, Value: st.SNMP.SysContact},
		"1.3.6.1.2.1.1.5.0": {Type: gosnmp.OctetString, Value: st.Hostname},
		"1.3.6.1.2.1.1.6.0": {Type: gosnmp.OctetString, Value: st.SNMP.SysLocation},
		"1.3.6.1.2.1.1.7.0": {Type: gosnmp.Integer, Value: 78},
		"1.3.6.1.2.1.2.1.0": {Type: gosnmp.Integer, Value: len(st.Interfaces)},

		// ENTITY-MIB (RFC 4133)
		"1.3.6.1.2.1.47.1.1.1.1.2.1":  {Type: gosnmp.OctetString, Value: st.Model},
		"1.3.6.1.2.1.47.1.1.1.1.10.1": {Type: gosnmp.OctetString, Value: st.effectiveVersion()},
		"1.3.6.1.2.1.47.1.1.1.1.11.1": {Type: gosnmp.OctetString, Value: st.Serial},
		"1.3.6.1.2.1.47.1.1.1.1.13.1": {Type: gosnmp.OctetString, Value: st.PartNumber},
	}

	for _, iface := range st.Interfaces {
		admin := 2
		if iface.AdminUp {
			admin = 1
		}
		oper := 2
		if iface.OperUp {
			oper = 1
		}
		mib[fmt.Sprintf("1.3.6.1.2.1.2.2.1.2.%d", iface.Index)] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: iface.Name}
		mib[fmt.Sprintf("1.3.6.1.2.1.2.2.1.7.%d", iface.Index)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: admin}
		mib[fmt.Sprintf("1.3.6.1.2.1.2.2.1.8.%d", iface.Index)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: oper}
	}
	return mib
}

// -----------------------------------------------------------------------------
// SSH CLI (ArubaOS-CX, ArubaOS-Switch, ArubaOS Wireless, ClearPass CPPM)
// -----------------------------------------------------------------------------

func (t *Twin) HandleSSH(ctx context.Context, conn net.Conn) error {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	opts := sshserver.ServerOptions{
		ServerVersion: st.effectiveSSHVersion(),
		NoClientAuth:  st.Username == "" && st.Password == "",
		RawExec:       true,
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if st.Username != "" && c.User() != st.Username {
				return nil, fmt.Errorf("invalid username %q", c.User())
			}
			if st.Password != "" && string(pass) != st.Password {
				return nil, fmt.Errorf("invalid password")
			}
			return &ssh.Permissions{}, nil
		},
	}

	return sshserver.ServeConnWithOptions(ctx, conn, opts, func(_ *ssh.Permissions, user string) sshserver.SessionHandler {
		if user == "" {
			user = st.Username
		}
		if user == "" {
			user = "admin"
		}
		return &arubaSession{
			twin:           t,
			user:           user,
			host:           st.Hostname,
			family:         st.effectiveFamily(),
			version:        st.effectiveVersion(),
			awaitingAnyKey: st.effectiveFamily() == FamilyArubaSwitch && st.SSH.PressAnyKey,
		}
	})
}

type arubaSession struct {
	twin           *Twin
	user           string
	host           string
	family         string
	version        string
	configMode     bool
	awaitingAnyKey bool
}

func (s *arubaSession) AwaitSingleKey() bool {
	return s.awaitingAnyKey
}

func (s *arubaSession) Banner() string {
	switch s.family {
	case FamilyArubaCPPM:
		shortVer := s.version
		if parts := strings.Split(shortVer, "."); len(parts) >= 3 {
			shortVer = strings.Join(parts[:3], ".")
		}
		return strings.Join([]string{
			"=======================================================================",
			fmt.Sprintf("                 ClearPass Policy Manager CLI v%s", shortVer),
			"                 Copyright (c) 2024 Hewlett Packard Enterprise",
			"=======================================================================",
		}, "\n")
	case FamilyArubaOS:
		return fmt.Sprintf("Aruba Operating System Software.\nNote: For diagnostics on aruba platforms, use show tech-support and show tech-support supplemental.")
	case FamilyArubaSwitch:
		if s.awaitingAnyKey {
			return "Hewlett Packard Enterprise ArubaOS-Switch Management Console"
		}
		return ""
	default:
		return ""
	}
}

func (s *arubaSession) Prompt() string {
	if s.awaitingAnyKey {
		return "Press any key to continue"
	}
	switch s.family {
	case FamilyArubaCPPM:
		return fmt.Sprintf("[%s@%s]# ", s.user, s.host)
	case FamilyArubaOS:
		if s.configMode {
			return fmt.Sprintf("(%s) (config) #", s.host)
		}
		return fmt.Sprintf("(%s) #", s.host)
	default: // ArubaOS-CX and ArubaOS-Switch
		if s.configMode {
			return fmt.Sprintf("%s(config)# ", s.host)
		}
		return fmt.Sprintf("%s# ", s.host)
	}
}

func (s *arubaSession) Exec(ctx context.Context, line string) (string, bool) {
	if s.awaitingAnyKey {
		s.awaitingAnyKey = false
		return "", false
	}
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", false
	}

	low := strings.ToLower(trimmed)
	if low == "exit" || low == "quit" || low == "logout" {
		if s.configMode {
			s.configMode = false
			return "", false
		}
		return "", true
	}

	switch s.family {
	case FamilyArubaCX:
		return s.execCX(ctx, trimmed)
	case FamilyArubaSwitch:
		return s.execSwitch(ctx, trimmed)
	case FamilyArubaOS:
		return s.execArubaOS(ctx, trimmed)
	case FamilyArubaCPPM:
		return s.execCPPM(ctx, trimmed)
	default:
		return s.execCX(ctx, trimmed)
	}
}

// --- ArubaOS-CX CLI ---

func (s *arubaSession) execCX(ctx context.Context, cmd string) (string, bool) {
	low := strings.ToLower(cmd)
	fields := strings.Fields(cmd)
	if s.configMode {
		switch {
		case low == "end":
			s.configMode = false
			return "", false
		case strings.HasPrefix(low, "hostname ") && len(fields) >= 2:
			s.setHostname(ctx, fields[1])
			return "", false
		default:
			return fmt.Sprintf("Invalid input: %s", cmd), false
		}
	}

	switch {
	case low == "enable":
		return "", false
	case low == "configure" || low == "configure terminal":
		s.configMode = true
		return "", false
	case low == "no page" || strings.HasPrefix(low, "terminal "):
		return "", false
	case low == "write memory":
		return "Copying configuration: [Success]", false
	case low == "show system":
		return s.renderCXShowSystem(ctx), false
	case low == "show version":
		return s.renderCXShowVersion(ctx), false
	case low == "show running-config":
		return s.renderGenericRunningConfig(ctx), false
	case low == "show interface brief" || low == "show interfaces brief":
		return s.renderInterfacesBrief(ctx), false
	case low == "show vlan":
		return "--------------------------------------------------------------------------------\nVLAN  Name                              Status  Reason                  Type\n--------------------------------------------------------------------------------\n1     DEFAULT_VLAN_1                    up      ok                      default\n10    Corp-Data                         up      ok                      static", false
	default:
		return fmt.Sprintf("Invalid input: %s", cmd), false
	}
}

func (s *arubaSession) renderCXShowSystem(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	return strings.Join([]string{
		fmt.Sprintf("Hostname            : %s", st.Hostname),
		fmt.Sprintf("System Description  : %s", st.sysDescr()),
		fmt.Sprintf("System Contact      : %s", st.SNMP.SysContact),
		fmt.Sprintf("System Location     : %s", st.SNMP.SysLocation),
		"",
		"Vendor              : Aruba",
		fmt.Sprintf("Product Name        : %s", st.Model),
		fmt.Sprintf("Chassis Serial Nbr  : %s", st.Serial),
		fmt.Sprintf("Base MAC Address    : %s", st.BaseMAC),
		fmt.Sprintf("AOS-CX Version      : %s", st.effectiveVersion()),
		"Time Zone           : UTC",
		fmt.Sprintf("Up Time             : %s", time.Since(s.twin.startedAt).Round(time.Second)),
		"CPU Util (%)        : 6",
		"Memory Usage (%)    : 31",
	}, "\n")
}

func (s *arubaSession) renderCXShowVersion(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	return strings.Join([]string{
		"-----------------------------------------------------------------------------",
		"ArubaOS-CX",
		"(c) Copyright 2017-2024 Hewlett Packard Enterprise Development LP",
		"-----------------------------------------------------------------------------",
		fmt.Sprintf("Version      : %s", st.effectiveVersion()),
		fmt.Sprintf("Build Date   : %s 12:00:00 UTC", st.BuildDate),
		"Build ID     : ArubaOS-CX:simverse",
		"Active Image : primary",
		"",
		"Service OS Version : FL.01.14.0001",
		"BIOS Version       : FL.01.0002",
	}, "\n")
}

// --- ArubaOS-Switch (ProCurve / AOS-S) CLI ---

func (s *arubaSession) execSwitch(ctx context.Context, cmd string) (string, bool) {
	low := strings.ToLower(cmd)
	fields := strings.Fields(cmd)
	if s.configMode {
		switch {
		case low == "end":
			s.configMode = false
			return "", false
		case strings.HasPrefix(low, "hostname ") && len(fields) >= 2:
			s.setHostname(ctx, strings.Trim(fields[1], `"`))
			return "", false
		default:
			return fmt.Sprintf("Invalid input: %s", cmd), false
		}
	}

	switch {
	case low == "enable":
		return "", false
	case low == "configure" || low == "configure terminal":
		s.configMode = true
		return "", false
	case low == "no page" || strings.HasPrefix(low, "terminal "):
		return "", false
	case low == "show aruba-central":
		return "Aruba Central Configuration\n\n  Aruba Central Status     : Disabled\n  Server URL               : None", false
	case low == "show system":
		return s.renderSwitchShowSystem(ctx), false
	case low == "show inventory":
		return s.renderSwitchShowInventory(ctx), false
	case low == "show lldp info local-device":
		return s.renderSwitchLLDP(ctx), false
	case low == "show version":
		return s.renderSwitchShowVersion(ctx), false
	case low == "show running-config":
		return s.renderGenericRunningConfig(ctx), false
	case low == "show interfaces brief":
		return s.renderInterfacesBrief(ctx), false
	default:
		return fmt.Sprintf("Invalid input: %s", cmd), false
	}
}

func (s *arubaSession) renderSwitchShowSystem(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	return strings.Join([]string{
		" Status and Counters - General System Information",
		"",
		fmt.Sprintf("  System Name        : %s", st.Hostname),
		fmt.Sprintf("  System Contact     : %s", st.SNMP.SysContact),
		fmt.Sprintf("  System Location    : %s", st.SNMP.SysLocation),
		"",
		fmt.Sprintf("  MAC Age Time (sec) : 300"),
		fmt.Sprintf("  Time Zone          : 0"),
		fmt.Sprintf("  Software revision  : %s   Base MAC Addr      : %s", st.effectiveVersion(), st.BaseMAC),
		fmt.Sprintf("  ROM Version        : WC.16.01.0008    Serial Number      : %s", st.Serial),
		fmt.Sprintf("  Up Time            : %s", time.Since(s.twin.startedAt).Round(time.Second)),
		"  CPU Util (%)       : 4",
		"  Memory   - Total   : 335,544,320",
		"             Free    : 221,459,251",
	}, "\n")
}

func (s *arubaSession) renderSwitchShowInventory(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	return fmt.Sprintf("Inventory Information\n  Chassis: %s (%s)\n  Serial Number: %s", st.Model, st.PartNumber, st.Serial)
}

func (s *arubaSession) renderSwitchLLDP(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	return strings.Join([]string{
		" LLDP Local Device Information",
		"",
		"  Chassis Type       : mac-address",
		fmt.Sprintf("  Chassis Id         : %s", st.BaseMAC),
		fmt.Sprintf("  System Name        : %s", st.Hostname),
		fmt.Sprintf("  System Description : %s, revision %s", st.Model, st.effectiveVersion()),
		"  System Capabilities Supported  : bridge, router",
		"  System Capabilities Enabled    : bridge, router",
	}, "\n")
}

func (s *arubaSession) renderSwitchShowVersion(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	return fmt.Sprintf("Image stamp:    /ws/swbuildm/rel_simverse/code/build/lakes(%s)\n                %s 10:00:00\n                %s\nBoot Image:     Primary",
		st.effectiveVersion(), st.BuildDate, st.effectiveVersion())
}

// --- ArubaOS Wireless Controller & Instant AP CLI ---

func (s *arubaSession) execArubaOS(ctx context.Context, cmd string) (string, bool) {
	low := strings.ToLower(cmd)
	fields := strings.Fields(cmd)
	if s.configMode {
		switch {
		case low == "end":
			s.configMode = false
			return "", false
		case strings.HasPrefix(low, "hostname ") && len(fields) >= 2:
			s.setHostname(ctx, fields[1])
			return "", false
		default:
			return "% Invalid input detected at '^' marker.", false
		}
	}

	switch {
	case low == "enable":
		return "", false
	case low == "configure" || low == "configure terminal":
		s.configMode = true
		return "", false
	case low == "no paging":
		return "", false
	case low == "show version":
		return s.renderArubaOSShowVersion(ctx), false
	case low == "show summary":
		return s.renderArubaOSShowSummary(ctx), false
	case low == "show activate":
		return s.renderArubaOSShowActivate(ctx), false
	case low == "show running-config":
		return s.renderGenericRunningConfig(ctx), false
	case low == "show ip interface brief":
		return s.renderInterfacesBrief(ctx), false
	default:
		return "% Invalid input detected at '^' marker.", false
	}
}

func (s *arubaSession) renderArubaOSShowVersion(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	return strings.Join([]string{
		"Aruba Operating System Software.",
		fmt.Sprintf("ArubaOS (MODEL: %s), Version %s", st.ShortModel, st.effectiveVersion()),
		"Website: http://www.arubanetworks.com",
		"(c) Copyright 2024 Hewlett Packard Enterprise Development LP.",
		fmt.Sprintf("Compiled on %s at 08:00:00 UTC (build 88921) by p4build", st.BuildDate),
		"FIPS Mode :disabled",
		fmt.Sprintf("Switch uptime is %s", time.Since(s.twin.startedAt).Round(time.Second)),
	}, "\n")
}

func (s *arubaSession) renderArubaOSShowSummary(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	return strings.Join([]string{
		fmt.Sprintf("Name                        : %s", st.Hostname),
		fmt.Sprintf("System Location             : %s", st.SNMP.SysLocation),
		fmt.Sprintf("Model                       : %s", st.ShortModel),
		fmt.Sprintf("Serial Number               : %s", st.Serial),
		fmt.Sprintf("Base MAC Address            : %s", st.BaseMAC),
		"Role                        : Master",
		fmt.Sprintf("Software Version            : %s", st.effectiveVersion()),
	}, "\n")
}

func (s *arubaSession) renderArubaOSShowActivate(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	return strings.Join([]string{
		"Activate Server       : device.arubanetworks.com",
		fmt.Sprintf("IAP Serial Number     :%s", st.Serial),
		fmt.Sprintf("IAP MAC Address       :%s", st.BaseMAC),
		"Activate Status       : Provisioned",
	}, "\n")
}

// --- ClearPass Policy Manager (CPPM) CLI ---

func (s *arubaSession) execCPPM(ctx context.Context, cmd string) (string, bool) {
	low := strings.ToLower(cmd)
	switch {
	case low == "show version" || strings.HasPrefix(low, "show version "):
		return s.renderCPPMShowVersion(ctx), false
	case low == "system update -l" || strings.HasPrefix(low, "system update"):
		return s.renderCPPMUpdateList(ctx), false
	case low == "show ip" || low == "show interface":
		return s.renderInterfacesBrief(ctx), false
	case low == "help" || low == "?":
		return "Commands: show version, system update -l, show ip, exit", false
	default:
		return fmt.Sprintf("ERROR: Unknown command '%s'", cmd), false
	}
}

func (s *arubaSession) renderCPPMShowVersion(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	return strings.Join([]string{
		"Policy Manager Platform",
		fmt.Sprintf("Policy Manager software version : %s", st.effectiveVersion()),
		fmt.Sprintf("Hardware Model                  : %s", st.ShortModel),
		fmt.Sprintf("Serial Number                   : %s", st.Serial),
		fmt.Sprintf("Hostname                        : %s", st.Hostname),
	}, "\n")
}

func (s *arubaSession) renderCPPMUpdateList(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	if len(st.InstalledHotfixes) == 0 {
		return "No updates installed."
	}
	var b strings.Builder
	b.WriteString("Installed Updates:\n")
	for _, hf := range st.InstalledHotfixes {
		fmt.Fprintf(&b, "  - %s\n", hf)
	}
	return strings.TrimRight(b.String(), "\n")
}

// --- Shared Helpers ---

func (s *arubaSession) setHostname(ctx context.Context, name string) {
	s.twin.mu.Lock()
	defer s.twin.mu.Unlock()
	st := s.twin.loadStateLocked(ctx)
	st.Hostname = name
	s.host = name
	_ = s.twin.repo.Put(ctx, "state", "current", st)
}

func (s *arubaSession) renderGenericRunningConfig(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var b strings.Builder
	fmt.Fprintf(&b, "hostname \"%s\"\n", st.Hostname)
	fmt.Fprintf(&b, "snmp-server community \"%s\" unrestricted\n", st.effectiveCommunity())
	for _, iface := range st.Interfaces {
		fmt.Fprintf(&b, "interface %s\n", iface.Name)
		if iface.Description != "" {
			fmt.Fprintf(&b, "    description %s\n", iface.Description)
		}
		if iface.IPAddress != "" {
			plen := iface.PrefixLen
			if plen == 0 {
				plen = 24
			}
			fmt.Fprintf(&b, "    ip address %s/%d\n", iface.IPAddress, plen)
		}
		b.WriteString("    exit\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func (s *arubaSession) renderInterfacesBrief(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var b strings.Builder
	b.WriteString("Interface            Status   IP Address           Description\n")
	b.WriteString("-------------------- -------- -------------------- --------------------\n")
	for _, iface := range st.Interfaces {
		status := "up"
		if !iface.AdminUp || !iface.OperUp {
			status = "down"
		}
		addr := "unassigned"
		if iface.IPAddress != "" {
			plen := iface.PrefixLen
			if plen == 0 {
				plen = 24
			}
			addr = fmt.Sprintf("%s/%d", iface.IPAddress, plen)
		}
		fmt.Fprintf(&b, "%-20s %-8s %-20s %s\n", iface.Name, status, addr, iface.Description)
	}
	return strings.TrimRight(b.String(), "\n")
}

package fortinet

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
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/snmpserver"
	"github.com/dustinnoe/simverse/internal/sshserver"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/gosnmp/gosnmp"
	"golang.org/x/crypto/ssh"
)

// Twin simulates Fortinet FortiOS appliances (FortiGate hardware & VM firewalls,
// FortiManager, FortiAnalyzer, FortiWeb, and FortiSwitch) across SSH CLI,
// HTTPS Management WebUI + FortiOS REST API v2, and SNMPv1/v2c.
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

// New creates a Fortinet FortiOS device twin backed by the shared SQLite store.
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

func (t *Twin) ID() string        { return t.id }
func (t *Twin) Vendor() string    { return "fortinet" }
func (t *Twin) IP() netip.Addr    { return t.ip }
func (t *Twin) Hostname() string  { return t.hostname }
func (t *Twin) Protocols() []string { return []string{"https", "ssh", "snmp"} }

// SetServiceChangeHook registers a callback invoked whenever Seed or Reset changes
// service or certificate configuration.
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

// DeviceTLSConfig implements core.TLSCertTwin. When tls.appliance_cert is enabled,
// serves a self-signed Fortinet appliance certificate (O=Fortinet, OU=FortiGate).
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
			cert, err := generateFortinetCert(st, t.ip)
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

func generateFortinetCert(st DeviceState, ip netip.Addr) (*tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate fortinet key: %w", err)
	}
	serialNum, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	ou := "FortiGate"
	switch st.effectiveFamily() {
	case FamilyFortiManager:
		ou = "FortiManager"
	case FamilyFortiAnalyzer:
		ou = "FortiAnalyzer"
	case FamilyFortiWeb:
		ou = "FortiWeb"
	case FamilyFortiSwitch:
		ou = "FortiSwitch"
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serialNum,
		Subject: pkix.Name{
			Country:            []string{"US"},
			Province:           []string{"California"},
			Locality:           []string{"Sunnyvale"},
			Organization:       []string{"Fortinet"},
			OrganizationalUnit: []string{ou},
			CommonName:         st.Serial,
		},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{st.Hostname, st.Serial},
	}
	if ip.IsValid() {
		tmpl.IPAddresses = []net.IP{net.IP(ip.AsSlice())}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("create fortinet cert: %w", err)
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
	if st.PlatformType == "" {
		st.PlatformType = p.PlatformType
	}
	if st.Version == "" {
		st.Version = p.DefaultVersion
	}
	if st.Build == "" {
		st.Build = p.DefaultBuild
	}
	if st.ReleaseDate == "" {
		st.ReleaseDate = p.DefaultDate
	}
	if st.ReleaseTag == "" {
		st.ReleaseTag = p.ReleaseTag
	}
	if st.Serial == "" {
		st.Serial = deterministicSerial(t.id, p.SerialPrefix)
	}
	if st.PartNumber == "" {
		st.PartNumber = p.PartNumber
	}
	if st.VDOM == "" {
		st.VDOM = "root"
	}
	if st.HAMode == "" {
		st.HAMode = "standalone"
	}
	if st.SNMP.SysObjectID == "" {
		st.SNMP.SysObjectID = p.SysObjectID
	}
	if st.APITokens == nil {
		st.APITokens = map[string]string{"simverse-forti-api-token": "admin"}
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
		st.Model = seed.Model
	}
	if seed.Version != "" {
		st.Version = strings.TrimPrefix(strings.TrimSpace(seed.Version), "v")
	}
	if seed.Build != "" {
		st.Build = strings.TrimSpace(seed.Build)
	}
	if seed.ReleaseDate != "" {
		st.ReleaseDate = strings.TrimSpace(seed.ReleaseDate)
	}
	if seed.ReleaseTag != "" {
		st.ReleaseTag = strings.TrimSpace(seed.ReleaseTag)
	}
	if seed.Hostname != "" {
		st.Hostname = seed.Hostname
	}
	if seed.Serial != "" {
		st.Serial = seed.Serial
	}
	if seed.VDOM != "" {
		st.VDOM = seed.VDOM
	}
	if seed.HAMode != "" {
		st.HAMode = seed.HAMode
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
			if iface.VDOM == "" {
				iface.VDOM = st.VDOM
			}
			if iface.IPAddress == "" {
				iface.IPAddress = "0.0.0.0"
			}
			if iface.SubnetMask == "" {
				if iface.IPAddress == "0.0.0.0" {
					iface.SubnetMask = "0.0.0.0"
				} else {
					iface.SubnetMask = "255.255.255.0"
				}
			}
			if iface.MACAddress == "" {
				iface.MACAddress = deterministicMAC(t.id, iface.Index)
			}
			ifaces[i] = iface
		}
		st.Interfaces = ifaces
	}
	if len(seed.FirewallPolicies) > 0 {
		st.FirewallPolicies = append([]FirewallPolicy(nil), seed.FirewallPolicies...)
	}
	if len(seed.StaticRoutes) > 0 {
		st.StaticRoutes = append([]StaticRoute(nil), seed.StaticRoutes...)
	}
	if seed.SSLVPN != nil {
		if seed.SSLVPN.Enabled != nil {
			st.SSLVPN.Enabled = boolPtr(*seed.SSLVPN.Enabled)
		}
		if seed.SSLVPN.Port > 0 {
			st.SSLVPN.Port = seed.SSLVPN.Port
		}
		if seed.SSLVPN.SourceIntf != "" {
			st.SSLVPN.SourceIntf = seed.SSLVPN.SourceIntf
		}
		if seed.SSLVPN.DefaultPortal != "" {
			st.SSLVPN.DefaultPortal = seed.SSLVPN.DefaultPortal
		}
		if seed.SSLVPN.Realm != "" {
			st.SSLVPN.Realm = seed.SSLVPN.Realm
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
	if seed.SSH != nil {
		if seed.SSH.ServerVersion != "" {
			st.SSH.ServerVersion = seed.SSH.ServerVersion
		}
		if seed.SSH.LoginDisclaimer != "" {
			st.SSH.LoginDisclaimer = seed.SSH.LoginDisclaimer
		}
	}
	if seed.SNMP != nil {
		if seed.SNMP.Enabled != nil {
			st.SNMP.Enabled = boolPtr(*seed.SNMP.Enabled)
			st.Services.SNMP = boolPtr(*seed.SNMP.Enabled)
		}
		if seed.SNMP.Community != "" {
			st.SNMP.Community = seed.SNMP.Community
			st.Community = seed.SNMP.Community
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
	err = t.repo.Put(ctx, "state", "current", st)
	hook := t.onServiceChange
	t.mu.Unlock()
	if hook != nil {
		hook()
	}
	return err
}

// -----------------------------------------------------------------------------
// HTTPS Management WebUI + FortiOS REST API v2 + SSL VPN Portal
// -----------------------------------------------------------------------------

func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	switch {
	case path == "/":
		w.Header().Set("Location", "/login")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>Redirect</title></head><body>Redirecting to <a href="/login">/login</a></body></html>`))
	case path == "/login" || path == "/ng/login":
		t.handleWebLogin(w, r)
	case path == "/remote/login":
		t.handleSSLVPNLogin(w, r)
	case strings.HasPrefix(path, "/api/v2/"):
		t.handleRESTv2(w, r)
	case path == "/robots.txt":
		t.handleRobotsJSON404(w, r)
	case path == "/status" || path == "/healthz":
		t.handleStatusJSON(w, r)
	default:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`<!DOCTYPE html>
<html><head><title>404 Not Found</title></head>
<body><h1>404 Not Found</h1><p>The requested resource was not found on this server.</p></body></html>`))
	}
}

func (t *Twin) handleWebLogin(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.WriteHeader(http.StatusOK)

	// FortiGate serves the FortiOS Neutrino WebUI grid icon; other Fortinet
	// appliances (FortiManager, FortiAnalyzer, FortiWeb, FortiSwitch) serve
	// their own product-specific management login markup.
	if st.effectiveFamily() == FamilyFortiGate {
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>%s</title>
</head>
<body class="login-page">
  <div class="login-box">
    <f-icon class="ftnt-fortinet-grid icon-xl"></f-icon>
    <h1>%s</h1>
    <p>%s</p>
    <form method="post" action="/logincheck" name="login">
      <input type="text" name="username" placeholder="Username" />
      <input type="password" name="secretkey" placeholder="Password" />
      <button type="submit">Login</button>
    </form>
  </div>
</body>
</html>`, st.Model, st.Model, st.Hostname)
		return
	}

	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>%s</title>
</head>
<body class="login-page">
  <div class="login-box">
    <h1>%s</h1>
    <p>%s</p>
    <form method="post" action="/login" name="login">
      <input type="text" name="username" placeholder="Username" />
      <input type="password" name="password" placeholder="Password" />
      <button type="submit">Login</button>
    </form>
  </div>
</body>
</html>`, st.Model, st.Model, st.Hostname)
}

func (t *Twin) handleSSLVPNLogin(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	if st.effectiveFamily() != FamilyFortiGate || !st.sslVPNEnabled() {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>`))
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head><title>SSL VPN Portal - %s</title></head>
<body>
  <div id="sslvpn-login">
    <h1>Please Login</h1>
    <form method="post" action="/remote/logincheck">
      <input type="text" name="username" />
      <input type="password" name="credential" />
      <button type="submit">Login</button>
    </form>
  </div>
</body>
</html>`, st.Hostname)
}

// handleRobotsJSON404 mirrors FortiOS 7.x's JSON 404 metadata response on /robots.txt.
func (t *Twin) handleRobotsJSON404(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	if st.effectiveFamily() != FamilyFortiGate {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>`))
		return
	}

	buildNum, _ := strconv.Atoi(st.effectiveBuild())
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":      404,
		"httpStatus":  "error",
		"serial":      st.Serial,
		"version":     "v" + st.effectiveVersion(),
		"build":       buildNum,
		"api_version": "",
	})
}

func (t *Twin) authenticateREST(r *http.Request, st DeviceState) bool {
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		tok := strings.TrimSpace(auth[7:])
		if _, ok := st.APITokens[tok]; ok {
			return true
		}
	}
	if tok := strings.TrimSpace(r.URL.Query().Get("access_token")); tok != "" {
		if _, ok := st.APITokens[tok]; ok {
			return true
		}
	}
	if u, p, ok := r.BasicAuth(); ok {
		return u == st.Username && p == st.Password
	}
	return false
}

func (t *Twin) handleRESTv2(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	if !t.authenticateREST(r, st) {
		w.Header().Set("WWW-Authenticate", `Basic realm="FortiOS REST API"`)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"http_status":401,"status":"error","message":"Authentication required"}`))
		return
	}

	buildNum, _ := strconv.Atoi(st.effectiveBuild())
	path := strings.TrimSuffix(r.URL.Path, "/")
	envelope := func(results any) map[string]any {
		return map[string]any{
			"http_method": r.Method,
			"status":      "success",
			"http_status": 200,
			"vdom":        st.VDOM,
			"serial":      st.Serial,
			"version":     "v" + st.effectiveVersion(),
			"build":       buildNum,
			"results":     results,
		}
	}

	switch path {
	case "/api/v2/monitor/system/status":
		_ = json.NewEncoder(w).Encode(envelope(map[string]any{
			"model_name":   st.Model,
			"model_number": st.PlatformType,
			"hostname":     st.Hostname,
			"serial":       st.Serial,
			"version":      "v" + st.effectiveVersion(),
			"build":        buildNum,
		}))
	case "/api/v2/cmdb/system/global":
		_ = json.NewEncoder(w).Encode(envelope(map[string]any{
			"hostname":    st.Hostname,
			"admin-sport": 443,
			"admin-ssh-port": 22,
		}))
	case "/api/v2/cmdb/system/interface":
		_ = json.NewEncoder(w).Encode(envelope(st.Interfaces))
	case "/api/v2/cmdb/firewall/policy":
		_ = json.NewEncoder(w).Encode(envelope(st.FirewallPolicies))
	default:
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"http_status": 404,
			"status":      "error",
			"message":     "Resource not found",
		})
	}
}

func (t *Twin) handleStatusJSON(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":             t.id,
		"vendor":         "fortinet",
		"profile":        st.Profile,
		"product_family": st.effectiveFamily(),
		"model":          st.Model,
		"version":        st.effectiveVersion(),
		"build":          st.effectiveBuild(),
		"serial":         st.Serial,
		"hostname":       st.Hostname,
		"ip":             t.ip.String(),
		"interfaces":     st.Interfaces,
	})
}

// -----------------------------------------------------------------------------
// SNMPv1/v2c (MIB-II + FORTINET-CORE-MIB + FORTINET-FORTIGATE-MIB + ENTITY-MIB)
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
		"1.3.6.1.2.1.1.1.0": {Type: gosnmp.OctetString, Value: st.fullModelVersionString()},
		"1.3.6.1.2.1.1.2.0": {Type: gosnmp.ObjectIdentifier, Value: sysObjID},
		"1.3.6.1.2.1.1.3.0": {Type: gosnmp.TimeTicks, Value: uptimeTicks},
		"1.3.6.1.2.1.1.4.0": {Type: gosnmp.OctetString, Value: st.SNMP.SysContact},
		"1.3.6.1.2.1.1.5.0": {Type: gosnmp.OctetString, Value: st.Hostname},
		"1.3.6.1.2.1.1.6.0": {Type: gosnmp.OctetString, Value: st.SNMP.SysLocation},
		"1.3.6.1.2.1.1.7.0": {Type: gosnmp.Integer, Value: 78},
		"1.3.6.1.2.1.2.1.0": {Type: gosnmp.Integer, Value: len(st.Interfaces)},

		// ENTITY-MIB (RFC 4133)
		"1.3.6.1.2.1.47.1.1.1.1.2.1":  {Type: gosnmp.OctetString, Value: st.Model},
		"1.3.6.1.2.1.47.1.1.1.1.10.1": {Type: gosnmp.OctetString, Value: st.versionBannerLine()},
		"1.3.6.1.2.1.47.1.1.1.1.11.1": {Type: gosnmp.OctetString, Value: st.Serial},
		"1.3.6.1.2.1.47.1.1.1.1.13.1": {Type: gosnmp.OctetString, Value: st.Model},

		// FORTINET-CORE-MIB (1.3.6.1.4.1.12356.100)
		"1.3.6.1.4.1.12356.100.1.1.1.0": {Type: gosnmp.OctetString, Value: st.Serial}, // fnSysSerial

		// FORTINET-FORTIGATE-MIB (1.3.6.1.4.1.12356.101)
		"1.3.6.1.4.1.12356.101.4.1.1.0": {Type: gosnmp.OctetString, Value: st.versionBannerLine()}, // fgSysVersion
		"1.3.6.1.4.1.12356.101.4.1.3.0": {Type: gosnmp.Gauge32, Value: uint(4)},                   // fgSysCpuUsage
		"1.3.6.1.4.1.12356.101.4.1.4.0": {Type: gosnmp.Gauge32, Value: uint(28)},                  // fgSysMemUsage
		"1.3.6.1.4.1.12356.101.4.1.8.0": {Type: gosnmp.Gauge32, Value: uint(1240)},                // fgSysSesCount
	}

	for _, iface := range st.Interfaces {
		status := 2
		if iface.AdminUp {
			status = 1
		}
		mib[fmt.Sprintf("1.3.6.1.2.1.2.2.1.2.%d", iface.Index)] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: iface.Name}
		mib[fmt.Sprintf("1.3.6.1.2.1.2.2.1.7.%d", iface.Index)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: status}
		mib[fmt.Sprintf("1.3.6.1.2.1.2.2.1.8.%d", iface.Index)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: status}
	}
	return mib
}

// -----------------------------------------------------------------------------
// SSH CLI (FortiOS)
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
		return &fortiSession{
			twin:               t,
			user:               user,
			host:               st.Hostname,
			disclaimer:         strings.TrimSpace(st.SSH.LoginDisclaimer),
			awaitingDisclaimer: strings.TrimSpace(st.SSH.LoginDisclaimer) != "",
		}
	})
}

type fortiSession struct {
	twin               *Twin
	user               string
	host               string
	configPath         string // e.g., "", "system global", "system interface", "firewall policy"
	editTarget         string // current `edit <entry>` name or ID
	disclaimer         string
	awaitingDisclaimer bool
}

func (s *fortiSession) Banner() string {
	if s.awaitingDisclaimer {
		return s.disclaimer
	}
	return ""
}

func (s *fortiSession) AwaitSingleKey() bool {
	return s.awaitingDisclaimer
}

func (s *fortiSession) Prompt() string {
	if s.awaitingDisclaimer {
		return "(Press 'a' to accept):"
	}
	if s.editTarget != "" {
		return fmt.Sprintf("%s (%s) # ", s.host, s.editTarget)
	}
	if s.configPath != "" {
		parts := strings.Fields(s.configPath)
		return fmt.Sprintf("%s (%s) # ", s.host, parts[len(parts)-1])
	}
	return fmt.Sprintf("%s # ", s.host)
}

func (s *fortiSession) Exec(ctx context.Context, line string) (string, bool) {
	stdout, stderr, _, exit := s.execDetailed(ctx, line)
	if stderr != "" {
		if stdout != "" {
			return stdout + "\n" + stderr, exit
		}
		return stderr, exit
	}
	return stdout, exit
}

func (s *fortiSession) execDetailed(ctx context.Context, line string) (string, string, uint32, bool) {
	trimmed := strings.TrimSpace(line)
	if s.awaitingDisclaimer {
		if strings.EqualFold(trimmed, "a") {
			s.awaitingDisclaimer = false
			return "", "", 0, false
		}
		return "", "Disclaimer not accepted. Closing connection.", 1, true
	}
	if trimmed == "" {
		return "", "", 0, false
	}

	// Handle FortiOS CLI pipe filters: "<cmd> | grep [-i|-v] <pattern>"
	baseCmd, grepFilter, hasGrep := splitFortiPipe(trimmed)
	stdout, stderr, code, exit := s.execCore(ctx, baseCmd)
	if hasGrep && code == 0 && stdout != "" {
		stdout = applyFortiGrep(stdout, grepFilter)
	}
	return stdout, stderr, code, exit
}

func splitFortiPipe(line string) (base string, filter string, hasGrep bool) {
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '|' {
			left := strings.TrimSpace(line[:i])
			right := strings.TrimSpace(line[i+1:])
			if strings.HasPrefix(strings.ToLower(right), "grep") {
				return left, strings.TrimSpace(right[4:]), true
			}
			return left, "", false
		}
	}
	return line, "", false
}

func applyFortiGrep(text, filter string) string {
	fields := strings.Fields(filter)
	caseInsens := false
	invert := false
	var patParts []string
	for _, f := range fields {
		if strings.HasPrefix(f, "-") && len(patParts) == 0 {
			if strings.Contains(f, "i") {
				caseInsens = true
			}
			if strings.Contains(f, "v") {
				invert = true
			}
			continue
		}
		patParts = append(patParts, f)
	}
	pat := strings.Trim(strings.Join(patParts, " "), `"'`)
	if pat == "" && !invert {
		return text
	}
	expr := pat
	if caseInsens {
		expr = "(?i)" + expr
	}
	re, err := regexp.Compile(expr)
	var out []string
	for _, line := range strings.Split(text, "\n") {
		var ok bool
		if err == nil {
			ok = re.MatchString(line)
		} else if caseInsens {
			ok = strings.Contains(strings.ToLower(line), strings.ToLower(pat))
		} else {
			ok = strings.Contains(line, pat)
		}
		if invert {
			ok = !ok
		}
		if ok {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

func (s *fortiSession) execCore(ctx context.Context, line string) (string, string, uint32, bool) {
	lower := strings.ToLower(strings.TrimSpace(line))
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return "", "", 0, false
	}

	// Handle stateful FortiOS config sub-mode (`config ...` / `edit ...` / `set ...` / `next` / `end`).
	if s.configPath != "" {
		switch lower {
		case "end":
			s.editTarget = ""
			s.configPath = ""
			return "", "", 0, false
		case "next":
			s.editTarget = ""
			return "", "", 0, false
		case "abort":
			s.editTarget = ""
			s.configPath = ""
			return "", "", 0, false
		case "show":
			return s.renderSectionShow(ctx, s.configPath), "", 0, false
		}
		if strings.HasPrefix(lower, "edit ") {
			s.editTarget = strings.Trim(strings.TrimSpace(line[5:]), `"'`)
			return "", "", 0, false
		}
		if strings.HasPrefix(lower, "set ") {
			return s.applyConfigSet(ctx, strings.TrimSpace(line[4:]))
		}
	}

	switch {
	case lower == "exit" || lower == "quit" || lower == "logout":
		return "", "", 0, true

	case lower == "get system status" || lower == "get sys status":
		return s.renderSystemStatus(ctx), "", 0, false

	case lower == "get system performance status" || lower == "get sys performance status":
		return s.renderPerformanceStatus(ctx), "", 0, false

	case lower == "get system interface" || lower == "get system interface physical":
		return s.renderGetSystemInterface(ctx), "", 0, false

	case lower == "get system ha status":
		return s.renderHAStatus(ctx), "", 0, false

	case lower == "get system arp":
		return s.renderARPTable(ctx), "", 0, false

	case lower == "get system admin":
		return s.renderSystemAdmin(ctx), "", 0, false

	case lower == "get router info routing-table all" || lower == "get router info routing-table static":
		return s.renderRoutingTable(ctx), "", 0, false

	case lower == "show system global" || lower == "show full-configuration system global":
		return s.renderShowSystemGlobal(ctx), "", 0, false

	case lower == "show system interface" || lower == "show full-configuration system interface":
		return s.renderShowSystemInterface(ctx), "", 0, false

	case lower == "show firewall policy" || lower == "show full-configuration firewall policy":
		return s.renderShowFirewallPolicy(ctx), "", 0, false

	case lower == "show vpn ssl settings" || lower == "show full-configuration vpn ssl settings":
		return s.renderShowSSLVPN(ctx), "", 0, false

	case lower == "show router static" || lower == "show full-configuration router static":
		return s.renderShowRouterStatic(ctx), "", 0, false

	case lower == "show full-configuration" || lower == "show":
		return s.renderFullConfiguration(ctx), "", 0, false

	case lower == "diagnose hardware deviceinfo nic" || strings.HasPrefix(lower, "diagnose hardware deviceinfo nic "):
		return s.renderDiagNIC(ctx), "", 0, false

	case lower == "diagnose sys top" || strings.HasPrefix(lower, "diagnose sys top "):
		return s.renderDiagSysTop(ctx), "", 0, false

	case strings.HasPrefix(lower, "config "):
		section := strings.ToLower(strings.TrimSpace(line[7:]))
		switch section {
		case "system global", "system interface", "firewall policy", "vpn ssl settings", "router static":
			s.configPath = section
			s.editTarget = ""
			return "", "", 0, false
		default:
			return "", fmt.Sprintf("Command fail. Return code -61 (unknown config section %q)", section), 1, false
		}

	default:
		return "", fmt.Sprintf("Unknown action 0\nCommand fail. Return code -61"), 1, false
	}
}

func (s *fortiSession) applyConfigSet(ctx context.Context, rest string) (string, string, uint32, bool) {
	parts := strings.Fields(rest)
	if len(parts) < 2 {
		return "", "Command fail. Return code -61", 1, false
	}
	key := strings.ToLower(parts[0])
	val := strings.Trim(strings.Join(parts[1:], " "), `"'`)

	s.twin.mu.Lock()
	defer s.twin.mu.Unlock()
	st := s.twin.loadStateLocked(ctx)

	switch s.configPath {
	case "system global":
		if key == "hostname" && val != "" {
			st.Hostname = val
			s.host = val
			_ = s.twin.repo.Put(ctx, "state", "current", st)
		}
		return "", "", 0, false

	case "system interface":
		if s.editTarget == "" {
			return "", "Command fail. Return code -61", 1, false
		}
		for i := range st.Interfaces {
			if strings.EqualFold(st.Interfaces[i].Name, s.editTarget) {
				switch key {
				case "alias":
					st.Interfaces[i].Alias = val
				case "status":
					st.Interfaces[i].AdminUp = strings.ToLower(val) != "down"
				case "ip":
					ipParts := strings.Fields(val)
					if len(ipParts) >= 2 {
						st.Interfaces[i].IPAddress = ipParts[0]
						st.Interfaces[i].SubnetMask = ipParts[1]
					}
				case "allowaccess":
					st.Interfaces[i].AllowAccess = val
				}
				_ = s.twin.repo.Put(ctx, "state", "current", st)
				return "", "", 0, false
			}
		}
		return "", fmt.Sprintf("entry not found in datasource: %s", s.editTarget), 1, false

	case "firewall policy":
		id, err := strconv.Atoi(s.editTarget)
		if err != nil {
			return "", "Command fail. Return code -61", 1, false
		}
		idx := -1
		for i := range st.FirewallPolicies {
			if st.FirewallPolicies[i].ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			st.FirewallPolicies = append(st.FirewallPolicies, FirewallPolicy{
				ID:       id,
				Name:     fmt.Sprintf("Policy-%d", id),
				SrcIntf:  "port1",
				DstIntf:  "wan1",
				SrcAddr:  "all",
				DstAddr:  "all",
				Action:   "accept",
				Service:  "ALL",
				Schedule: "always",
				Status:   "enable",
			})
			idx = len(st.FirewallPolicies) - 1
		}
		switch key {
		case "name":
			st.FirewallPolicies[idx].Name = val
		case "srcintf":
			st.FirewallPolicies[idx].SrcIntf = val
		case "dstintf":
			st.FirewallPolicies[idx].DstIntf = val
		case "srcaddr":
			st.FirewallPolicies[idx].SrcAddr = val
		case "dstaddr":
			st.FirewallPolicies[idx].DstAddr = val
		case "action":
			st.FirewallPolicies[idx].Action = strings.ToLower(val)
		case "service":
			st.FirewallPolicies[idx].Service = val
		case "status":
			st.FirewallPolicies[idx].Status = strings.ToLower(val)
		case "comments":
			st.FirewallPolicies[idx].Comments = val
		}
		_ = s.twin.repo.Put(ctx, "state", "current", st)
		return "", "", 0, false
	}
	return "", "", 0, false
}

func (s *fortiSession) renderSectionShow(ctx context.Context, section string) string {
	switch section {
	case "system global":
		return s.renderShowSystemGlobal(ctx)
	case "system interface":
		return s.renderShowSystemInterface(ctx)
	case "firewall policy":
		return s.renderShowFirewallPolicy(ctx)
	case "vpn ssl settings":
		return s.renderShowSSLVPN(ctx)
	case "router static":
		return s.renderShowRouterStatic(ctx)
	default:
		return ""
	}
}

func (s *fortiSession) renderSystemStatus(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	p := st.effectiveProfile()
	nowStr := time.Now().UTC().Format("Mon Jan _2 15:04:05 2006")

	switch st.effectiveFamily() {
	case FamilyFortiManager:
		return strings.Join([]string{
			fmt.Sprintf("Platform Type                   : %s", st.PlatformType),
			fmt.Sprintf("Platform Full Name              : %s", st.Model),
			fmt.Sprintf("Version                         : %s", st.versionBannerLine()),
			fmt.Sprintf("Serial Number                   : %s", st.Serial),
			"BIOS version                    : 04000002",
			fmt.Sprintf("System Part-Number              : %s", st.PartNumber),
			fmt.Sprintf("Hostname                        : %s", st.Hostname),
			"Max Number of Admin Domains     : 10",
			"Admin Domain Configuration      : Enabled",
			"FIPS Mode                       : Disabled",
			fmt.Sprintf("HA Mode                         : %s", st.HAMode),
			fmt.Sprintf("Branch Point                    : %s", st.effectiveBuild()),
			fmt.Sprintf("Release Version Information     : %s", st.effectiveTag()),
			fmt.Sprintf("Current Time                    : %s", nowStr),
			"x86-64 Applications             : Yes",
		}, "\n")

	case FamilyFortiAnalyzer:
		return strings.Join([]string{
			fmt.Sprintf("Platform Type                   : %s", st.PlatformType),
			fmt.Sprintf("Platform Full Name              : %s", st.Model),
			fmt.Sprintf("Version                         : %s", st.versionBannerLine()),
			fmt.Sprintf("Serial Number                   : %s", st.Serial),
			"BIOS version                    : 04000002",
			fmt.Sprintf("System Part-Number              : %s", st.PartNumber),
			fmt.Sprintf("Hostname                        : %s", st.Hostname),
			"Max Number of Admin Domains     : 100",
			"Admin Domain Configuration      : Enabled",
			"FIPS Mode                       : Disabled",
			fmt.Sprintf("Branch Point                    : %s", st.effectiveBuild()),
			fmt.Sprintf("Release Version Information     : %s", st.effectiveTag()),
			fmt.Sprintf("Current Time                    : %s", nowStr),
			"Disk Usage                      : Free 1850.20GB, Total 2048.00GB",
			"File System                     : Ext4",
		}, "\n")

	case FamilyFortiWeb:
		return strings.Join([]string{
			fmt.Sprintf("International Version: %s %s", st.Model, st.versionBannerLine()),
			fmt.Sprintf("Version: %s %s", st.Model, st.versionBannerLine()),
			fmt.Sprintf("Serial-Number: %s", st.Serial),
			"BIOS version: 04000002",
			"Log hard disk: Available",
			fmt.Sprintf("Hostname: %s", st.Hostname),
			"Operation Mode: Reverse Proxy",
			fmt.Sprintf("Current HA mode: %s", st.HAMode),
			fmt.Sprintf("System time: %s", nowStr),
		}, "\n")

	case FamilyFortiSwitch:
		return strings.Join([]string{
			fmt.Sprintf("Version: %s %s", st.Model, st.versionBannerLine()),
			fmt.Sprintf("Serial-Number: %s", st.Serial),
			"Firmware Signature: certified",
			"Boot: Warmboot",
			"BIOS version: 04000008",
			fmt.Sprintf("System Part-Number: %s", st.PartNumber),
			fmt.Sprintf("Burn in MAC: %s", deterministicMAC(s.twin.id, 0)),
			fmt.Sprintf("Hostname: %s", st.Hostname),
			"Security mode: none",
			"Distribution: International",
			fmt.Sprintf("Branch point: %s", st.effectiveBuild()),
			fmt.Sprintf("System time: %s", nowStr),
		}, "\n")

	default: // FortiGate
		return strings.Join([]string{
			fmt.Sprintf("Version: %s %s", st.Model, st.versionBannerLine()),
			"Security Level: 1",
			"Firmware Signature: certified",
			"Virus-DB: 92.01245(2026-06-01 04:10)",
			"Extended DB: 92.01245(2026-06-01 04:10)",
			"IPS-DB: 27.00814(2026-06-01 02:30)",
			"APP-DB: 27.00814(2026-06-01 02:30)",
			fmt.Sprintf("Serial-Number: %s", st.Serial),
			"License Status: Valid",
			fmt.Sprintf("CPU: %s", p.CPU),
			fmt.Sprintf("Processor: %d", p.Processors),
			"Log hard disk: Available",
			fmt.Sprintf("Hostname: %s", st.Hostname),
			"Private Encryption: Disable",
			"Operation Mode: NAT",
			fmt.Sprintf("Current virtual domain: %s", st.VDOM),
			"Max number of virtual domains: 10",
			"Virtual domains status: 1 in NAT mode, 0 in TP mode",
			"FIPS-CC mode: disable",
			fmt.Sprintf("Current HA mode: %s", st.HAMode),
			fmt.Sprintf("Branch point: %s", st.effectiveBuild()),
			fmt.Sprintf("Release Version Information: %s", st.effectiveTag()),
			fmt.Sprintf("System time: %s", nowStr),
		}, "\n")
	}
}

func (s *fortiSession) renderPerformanceStatus(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	p := st.effectiveProfile()

	memTotal := p.MemoryKB
	if memTotal == 0 {
		memTotal = 4194304
	}
	memUsed := (memTotal * 28) / 100
	memFree := memTotal - memUsed
	uptime := time.Since(s.twin.startedAt)
	days := int(uptime.Hours()) / 24
	hours := int(uptime.Hours()) % 24
	mins := int(uptime.Minutes()) % 60

	return strings.Join([]string{
		"CPU states: 2% user 1% system 0% nice 97% idle 0% iowait 0% irq 0% softirq",
		fmt.Sprintf("Memory: %dk total, %dk used (28.0%%), %dk free (72.0%%)", memTotal, memUsed, memFree),
		"Average network usage: 420 / 310 kbps in 1 minute, 390 / 280 kbps in 10 minutes, 350 / 260 kbps in 30 minutes",
		"Average sessions: 1240 sessions in 1 minute, 1210 sessions in 10 minutes, 1185 sessions in 30 minutes",
		"Average session setup rate: 18 sessions per second in last 1 minute",
		"Virus caught: 0 total in 1 minute",
		"IPS attacks blocked: 0 total in 1 minute",
		fmt.Sprintf("Uptime: %d days,  %d hours,  %d minutes", days, hours, mins),
	}, "\n")
}

func (s *fortiSession) renderGetSystemInterface(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var lines []string
	for _, iface := range st.Interfaces {
		status := "down"
		if iface.AdminUp {
			status = "up"
		}
		lines = append(lines, fmt.Sprintf("== [ %s ]", iface.Name))
		lines = append(lines, fmt.Sprintf("name: %s   mode: %s   ip: %s %s   status: %s   type: physical",
			iface.Name, iface.Mode, iface.IPAddress, iface.SubnetMask, status))
	}
	return strings.Join(lines, "\n")
}

func (s *fortiSession) renderShowSystemGlobal(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	return strings.Join([]string{
		"config system global",
		"    set admin-sport 443",
		"    set admin-ssh-port 22",
		"    set admin-telnet disable",
		fmt.Sprintf("    set hostname %q", st.Hostname),
		"    set timezone \"04\"",
		"    set strong-crypto enable",
		"end",
	}, "\n")
}

func (s *fortiSession) renderShowSystemInterface(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var lines []string
	lines = append(lines, "config system interface")
	for _, iface := range st.Interfaces {
		lines = append(lines, fmt.Sprintf("    edit %q", iface.Name))
		if iface.VDOM != "" {
			lines = append(lines, fmt.Sprintf("        set vdom %q", iface.VDOM))
		}
		if iface.IPAddress != "" && iface.IPAddress != "0.0.0.0" {
			lines = append(lines, fmt.Sprintf("        set ip %s %s", iface.IPAddress, iface.SubnetMask))
		}
		if iface.AllowAccess != "" {
			lines = append(lines, fmt.Sprintf("        set allowaccess %s", iface.AllowAccess))
		}
		if !iface.AdminUp {
			lines = append(lines, "        set status down")
		}
		if iface.Alias != "" {
			lines = append(lines, fmt.Sprintf("        set alias %q", iface.Alias))
		}
		if iface.Role != "" && iface.Role != "undefined" {
			lines = append(lines, fmt.Sprintf("        set role %s", iface.Role))
		}
		lines = append(lines, "        set type physical")
		lines = append(lines, "    next")
	}
	lines = append(lines, "end")
	return strings.Join(lines, "\n")
}

func (s *fortiSession) renderShowFirewallPolicy(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var lines []string
	lines = append(lines, "config firewall policy")
	for _, pol := range st.FirewallPolicies {
		lines = append(lines, fmt.Sprintf("    edit %d", pol.ID))
		if pol.Name != "" {
			lines = append(lines, fmt.Sprintf("        set name %q", pol.Name))
		}
		lines = append(lines, fmt.Sprintf("        set srcintf %q", pol.SrcIntf))
		lines = append(lines, fmt.Sprintf("        set dstintf %q", pol.DstIntf))
		lines = append(lines, fmt.Sprintf("        set action %s", pol.Action))
		lines = append(lines, fmt.Sprintf("        set srcaddr %q", pol.SrcAddr))
		lines = append(lines, fmt.Sprintf("        set dstaddr %q", pol.DstAddr))
		sched := pol.Schedule
		if sched == "" {
			sched = "always"
		}
		lines = append(lines, fmt.Sprintf("        set schedule %q", sched))
		lines = append(lines, fmt.Sprintf("        set service %q", pol.Service))
		if pol.NAT {
			lines = append(lines, "        set nat enable")
		}
		if pol.Status == "disable" {
			lines = append(lines, "        set status disable")
		}
		if pol.Comments != "" {
			lines = append(lines, fmt.Sprintf("        set comments %q", pol.Comments))
		}
		lines = append(lines, "    next")
	}
	lines = append(lines, "end")
	return strings.Join(lines, "\n")
}

func (s *fortiSession) renderShowSSLVPN(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	status := "disable"
	if st.sslVPNEnabled() {
		status = "enable"
	}
	port := st.SSLVPN.Port
	if port == 0 {
		port = 443
	}
	intf := st.SSLVPN.SourceIntf
	if intf == "" {
		intf = "wan1"
	}
	portal := st.SSLVPN.DefaultPortal
	if portal == "" {
		portal = "full-access"
	}
	return strings.Join([]string{
		"config vpn ssl settings",
		fmt.Sprintf("    set status %s", status),
		fmt.Sprintf("    set source-interface %q", intf),
		fmt.Sprintf("    set port %d", port),
		fmt.Sprintf("    set default-portal %q", portal),
		"end",
	}, "\n")
}

func (s *fortiSession) renderShowRouterStatic(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var lines []string
	lines = append(lines, "config router static")
	for _, rt := range st.StaticRoutes {
		lines = append(lines, fmt.Sprintf("    edit %d", rt.SeqNum))
		if rt.Dst != "" && rt.Dst != "0.0.0.0 0.0.0.0" {
			lines = append(lines, fmt.Sprintf("        set dst %s", rt.Dst))
		}
		lines = append(lines, fmt.Sprintf("        set gateway %s", rt.Gateway))
		lines = append(lines, fmt.Sprintf("        set device %q", rt.Device))
		lines = append(lines, "    next")
	}
	lines = append(lines, "end")
	return strings.Join(lines, "\n")
}

func (s *fortiSession) renderFullConfiguration(ctx context.Context) string {
	return strings.Join([]string{
		s.renderShowSystemGlobal(ctx),
		s.renderShowSystemInterface(ctx),
		s.renderShowFirewallPolicy(ctx),
		s.renderShowSSLVPN(ctx),
		s.renderShowRouterStatic(ctx),
	}, "\n")
}

func (s *fortiSession) renderHAStatus(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	return fmt.Sprintf("HA Health Status: OK\nModel: %s\nMode: %s\nPrimary: %s, %s",
		st.Model, st.HAMode, st.Hostname, st.Serial)
}

func (s *fortiSession) renderARPTable(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	iface := "port1"
	if len(st.Interfaces) > 0 {
		iface = st.Interfaces[0].Name
	}
	return fmt.Sprintf("Address           Age(min)   Hardware Addr      Interface\n10.10.1.1         0          00:09:0f:00:00:01  %s", iface)
}

func (s *fortiSession) renderSystemAdmin(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	return fmt.Sprintf("== [ %s ]\nname: %s   accprofile: super_admin   vdom: %s", st.Username, st.Username, st.VDOM)
}

func (s *fortiSession) renderRoutingTable(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var lines []string
	lines = append(lines, "Codes: K - kernel, C - connected, S - static, R - RIP, B - BGP")
	lines = append(lines, fmt.Sprintf("Routing table for VRF=0"))
	for _, rt := range st.StaticRoutes {
		lines = append(lines, fmt.Sprintf("S*      0.0.0.0/0 [10/0] via %s, %s, [1/0]", rt.Gateway, rt.Device))
	}
	for _, iface := range st.Interfaces {
		if iface.IPAddress != "" && iface.IPAddress != "0.0.0.0" {
			lines = append(lines, fmt.Sprintf("C       %s/24 is directly connected, %s", iface.IPAddress, iface.Name))
		}
	}
	return strings.Join(lines, "\n")
}

func (s *fortiSession) renderDiagNIC(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var lines []string
	for _, iface := range st.Interfaces {
		link := "down"
		if iface.AdminUp {
			link = "up"
		}
		lines = append(lines, fmt.Sprintf("Name: %s  MAC: %s  Link: %s  Speed: 1000Mbps Duplex: Full",
			iface.Name, iface.MACAddress, link))
	}
	return strings.Join(lines, "\n")
}

func (s *fortiSession) renderDiagSysTop(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	return fmt.Sprintf("Run Time: 12 days, 4 hours and 18 minutes\n0U, 0N, 1S, 99I, 0WA, 0HI, 0SI, 0ST; 4096T, 2940F\n          httpsd      142      S       0.2     2.1\n            sshd      188      S       0.1     0.8\n           snmpd      210      S       0.0     0.5\n           cmdbsvr    96       S       0.0     1.4 (%s)", st.Model)
}

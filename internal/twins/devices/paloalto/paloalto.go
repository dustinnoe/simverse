package paloalto

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/snmpserver"
	"github.com/dustinnoe/simverse/internal/sshserver"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/gosnmp/gosnmp"
	"golang.org/x/crypto/ssh"
)

// Twin implements a profile-driven Palo Alto Networks PAN-OS DeviceTwin
// (HTTPS Management WebUI + XML API, interactive/exec SSH CLI, SNMPv1/v2c, and optional appliance TLS cert).
type Twin struct {
	id              string
	ip              netip.Addr
	hostname        string
	repo            *store.RecordRepository
	startedAt       time.Time
	mu              sync.Mutex
	onServiceChange func()
	applianceCert   *tls.Certificate
}

// New creates a Palo Alto PAN-OS device twin (defaulting to profile "pa-3420").
func New(id string, ip netip.Addr, hostname string, st *store.Store) *Twin {
	t := &Twin{
		id:        id,
		ip:        ip,
		hostname:  hostname,
		repo:      st.NewRepository("device:" + id),
		startedAt: time.Now().UTC(),
	}
	_ = t.ensureBaseline(context.Background())
	return t
}

func (t *Twin) ID() string       { return t.id }
func (t *Twin) Vendor() string   { return "paloalto" }
func (t *Twin) IP() netip.Addr   { return t.ip }
func (t *Twin) Hostname() string { return t.hostname }

// ServiceEnabled implements core.PortPolicyTwin.
func (t *Twin) ServiceEnabled(proto string) bool {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()
	return st.serviceEnabled(proto)
}

// SetServiceChangeHook implements core.ServiceChangeNotifier.
func (t *Twin) SetServiceChangeHook(fn func()) {
	t.mu.Lock()
	t.onServiceChange = fn
	t.mu.Unlock()
}

// DeviceTLSConfig implements core.TLSCertTwin. When tls.appliance_cert is enabled,
// serves a self-signed certificate with O="Palo Alto Networks", OU="Support" (matching
// Nessus os_fingerprint_sslcert.nasl). Otherwise delegates to the Simverse Root CA.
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
		return nil, fmt.Errorf("generate paloalto appliance key: %w", err)
	}
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate paloalto cert serial: %w", err)
	}
	cn := t.hostname
	if cn == "" {
		cn = st.Hostname
	}
	now := time.Now().UTC()
	subject := pkix.Name{
		CommonName:         cn,
		Organization:       []string{"Palo Alto Networks"},
		OrganizationalUnit: []string{"Support"},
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
	if ip := net.ParseIP(t.ip.Unmap().String()); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create paloalto appliance cert: %w", err)
	}
	t.applianceCert = &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	return t.applianceCert, nil
}

func (t *Twin) baselineStateForProfile(p DeviceProfile) DeviceState {
	shortHost := strings.SplitN(t.hostname, ".", 2)[0]
	if shortHost == "" {
		shortHost = t.id
	}
	baseRules := []SecurityRule{
		{
			Name:        "allow-outbound-web",
			From:        "trust",
			To:          "untrust",
			Source:      "10.10.0.0/16",
			Destination: "any",
			Application: "web-browsing",
			Service:     "application-default",
			Action:      "allow",
		},
		{
			Name:        "intrazone-default",
			From:        "any",
			To:          "any",
			Source:      "any",
			Destination: "any",
			Application: "any",
			Service:     "any",
			Action:      "allow",
		},
	}
	return DeviceState{
		Profile:             p.ID,
		Hostname:            shortHost,
		Model:               p.Model,
		Family:              p.Family,
		Version:             p.DefaultVersion,
		Serial:              deterministicPANSerial(t.id, p.Model),
		MACAddress:          deterministicPANMAC(t.id+":mgmt", 0),
		Netmask:             "255.255.0.0",
		DefaultGateway:      defaultGatewayForIP(t.ip),
		CloudMode:           p.CloudMode,
		SystemMode:          p.SystemMode,
		OperationalMode:     p.OperationalMode,
		MultiVsys:           p.MultiVsys,
		AppVersion:          "8890-8932",
		AVVersion:           "4820-5335",
		ThreatVersion:       "8890-8932",
		WildFireVersion:     "901245-904610",
		URLFilteringVersion: "20241120.20150",
		GPClientVersion:     "6.2.4",
		LogDBVersion:        "11.1.3",
		Username:            "admin",
		Password:            "simverse",
		APIKey:              "SIMVERSE_PANOS_API_KEY",
		RunningRules:        append([]SecurityRule(nil), baseRules...),
		CandidateRules:      append([]SecurityRule(nil), baseRules...),
		AddressObjects: map[string]string{
			"corp-net": "10.10.0.0/16",
		},
		Interfaces: defaultInterfacesForProfile(p, t.id, t.ip),
		SNMP: SNMPConfig{
			Community:   "public",
			SysDescr:    p.SNMPSysDescr,
			SysObjectID: p.SNMPSysObjectID,
			SysLocation: "Simverse Lab",
			SysContact:  "netops@simverse.local",
		},
	}
}

func (t *Twin) baselineState() DeviceState {
	return t.baselineStateForProfile(ResolveProfile("pa-3420", ""))
}

func (t *Twin) ensureBaseline(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	var st DeviceState
	if err := t.repo.Get(ctx, "state", "current", &st); errors.Is(err, store.ErrNotFound) {
		return t.repo.Put(ctx, "state", "current", t.baselineState())
	}
	return nil
}

func (t *Twin) loadStateLocked(ctx context.Context) DeviceState {
	var st DeviceState
	if err := t.repo.Get(ctx, "state", "current", &st); err != nil {
		st = t.baselineState()
		_ = t.repo.Put(ctx, "state", "current", st)
	}
	// Backfill profile defaults for persisted state written by older Simverse versions.
	p := ResolveProfile(st.Profile, st.Model)
	if st.Profile == "" {
		st.Profile = p.ID
	}
	if st.Family == "" {
		st.Family = p.Family
	}
	if st.CloudMode == "" {
		st.CloudMode = p.CloudMode
	}
	if st.OperationalMode == "" {
		st.OperationalMode = p.OperationalMode
	}
	if st.MultiVsys == "" {
		st.MultiVsys = p.MultiVsys
	}
	if st.MACAddress == "" {
		st.MACAddress = deterministicPANMAC(t.id+":mgmt", 0)
	}
	if st.Netmask == "" {
		st.Netmask = "255.255.0.0"
	}
	if st.DefaultGateway == "" {
		st.DefaultGateway = defaultGatewayForIP(t.ip)
	}
	if st.SNMP.SysDescr == "" {
		st.SNMP.SysDescr = p.SNMPSysDescr
	}
	if st.SNMP.SysObjectID == "" {
		st.SNMP.SysObjectID = p.SNMPSysObjectID
	}
	if st.SNMP.Community == "" {
		st.SNMP.Community = "public"
	}
	if st.AddressObjects == nil {
		st.AddressObjects = make(map[string]string)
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
	if err == nil && hook != nil {
		hook()
	}
	return err
}

func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	var seed struct {
		Profile             string             `json:"profile"`
		Hostname            string             `json:"hostname"`
		Model               string             `json:"model"`
		Family              string             `json:"family"`
		Version             string             `json:"version"`
		Serial              string             `json:"serial"`
		MACAddress          string             `json:"mac_address"`
		Netmask             string             `json:"netmask"`
		DefaultGateway      string             `json:"default_gateway"`
		CloudMode           string             `json:"cloud_mode"`
		SystemMode          string             `json:"system_mode"`
		OperationalMode     string             `json:"operational_mode"`
		MultiVsys           string             `json:"multi_vsys"`
		Uptime              string             `json:"uptime"`
		AppVersion          string             `json:"app_version"`
		AVVersion           string             `json:"av_version"`
		ThreatVersion       string             `json:"threat_version"`
		WildFireVersion     string             `json:"wildfire_version"`
		URLFilteringVersion string             `json:"url_filtering_version"`
		GPClientVersion     string             `json:"gp_client_version"`
		LogDBVersion        string             `json:"logdb_version"`
		Username            string             `json:"username"`
		Password            string             `json:"password"`
		APIKey              string             `json:"api_key"`
		Community           string             `json:"community"` // top-level shorthand for snmp.community
		Rules               []SecurityRule     `json:"rules"`
		AddressObjects      map[string]string  `json:"address_objects"`
		Interfaces          []NetworkInterface `json:"interfaces"`
		VPN                 *VPNConfig         `json:"vpn"`
		Services            *ServicesConfig    `json:"services"`
		WebUI               *WebUIConfig       `json:"webui"`
		SSH                 *SSHConfig         `json:"ssh"`
		SNMP                *SNMPConfig        `json:"snmp"`
		TLS                 *TLSConfig         `json:"tls"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode paloalto seed: %w", err)
	}

	p := ResolveProfile(seed.Profile, seed.Model)
	st := t.baselineStateForProfile(p)

	if seed.Hostname != "" {
		st.Hostname = seed.Hostname
	}
	if seed.Model != "" {
		st.Model = seed.Model
	}
	if seed.Family != "" {
		st.Family = seed.Family
	}
	if seed.Version != "" {
		st.Version = seed.Version
	}
	if seed.Serial != "" {
		st.Serial = seed.Serial
	}
	if seed.MACAddress != "" {
		st.MACAddress = seed.MACAddress
	}
	if seed.Netmask != "" {
		st.Netmask = seed.Netmask
	}
	if seed.DefaultGateway != "" {
		st.DefaultGateway = seed.DefaultGateway
	}
	if seed.CloudMode != "" {
		st.CloudMode = seed.CloudMode
	}
	if seed.SystemMode != "" {
		st.SystemMode = seed.SystemMode
	}
	if seed.OperationalMode != "" {
		st.OperationalMode = seed.OperationalMode
	}
	if seed.MultiVsys != "" {
		st.MultiVsys = seed.MultiVsys
	}
	if seed.Uptime != "" {
		st.Uptime = seed.Uptime
	}
	if seed.AppVersion != "" {
		st.AppVersion = seed.AppVersion
	}
	if seed.AVVersion != "" {
		st.AVVersion = seed.AVVersion
	}
	if seed.ThreatVersion != "" {
		st.ThreatVersion = seed.ThreatVersion
	}
	if seed.WildFireVersion != "" {
		st.WildFireVersion = seed.WildFireVersion
	}
	if seed.URLFilteringVersion != "" {
		st.URLFilteringVersion = seed.URLFilteringVersion
	}
	if seed.GPClientVersion != "" {
		st.GPClientVersion = seed.GPClientVersion
	}
	if seed.LogDBVersion != "" {
		st.LogDBVersion = seed.LogDBVersion
	}
	if seed.Username != "" {
		st.Username = seed.Username
	}
	if seed.Password != "" {
		st.Password = seed.Password
	}
	if seed.APIKey != "" {
		st.APIKey = seed.APIKey
	}
	if seed.Community != "" {
		st.SNMP.Community = seed.Community
	}
	if len(seed.Rules) > 0 {
		normalized := make([]SecurityRule, 0, len(seed.Rules))
		for _, r := range seed.Rules {
			normalized = append(normalized, normalizeRule(r))
		}
		st.RunningRules = normalized
		st.CandidateRules = append([]SecurityRule(nil), normalized...)
	}
	for k, v := range seed.AddressObjects {
		st.AddressObjects[k] = v
	}
	if len(seed.Interfaces) > 0 {
		normalized := make([]NetworkInterface, 0, len(seed.Interfaces))
		for i, iface := range seed.Interfaces {
			if iface.ID == 0 {
				iface.ID = 16 + i
			}
			if iface.Vsys == 0 {
				iface.Vsys = 1
			}
			if iface.Forwarding == "" {
				iface.Forwarding = "vr:default"
			}
			if iface.MAC == "" {
				iface.MAC = deterministicPANMAC(t.id+":"+iface.Name, byte(i+1))
			}
			if iface.Speed == "" {
				if iface.isUp() {
					iface.Speed = "1000/full/up"
				} else {
					iface.Speed = "ukn/ukn/down"
				}
			}
			normalized = append(normalized, iface)
		}
		st.Interfaces = normalized
	}
	if seed.VPN != nil {
		st.VPN = *seed.VPN
	}
	if seed.Services != nil {
		st.Services = *seed.Services
	}
	if seed.WebUI != nil {
		st.WebUI = *seed.WebUI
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
	err = t.repo.Put(ctx, "state", "current", st)
	hook := t.onServiceChange
	t.mu.Unlock()

	if err == nil && hook != nil {
		hook()
	}
	return err
}

type kvField struct {
	key string
	val string
}

func (t *Twin) effectiveUptime(st DeviceState) string {
	if strings.TrimSpace(st.Uptime) != "" {
		return st.Uptime
	}
	d := time.Since(t.startedAt)
	if d < 0 {
		d = 0
	}
	days := int(d / (24 * time.Hour))
	d -= time.Duration(days) * 24 * time.Hour
	hours := int(d / time.Hour)
	d -= time.Duration(hours) * time.Hour
	mins := int(d / time.Minute)
	d -= time.Duration(mins) * time.Minute
	secs := int(d / time.Second)
	return fmt.Sprintf("%d days, %d:%02d:%02d", days, hours, mins, secs)
}

// systemInfoFields returns the canonical PAN-OS `show system info` fields used
// identically by both SSH CLI (`show system info`) and XML API (`<show><system><info/></system></show>`).
func (t *Twin) systemInfoFields(st DeviceState) []kvField {
	nowStr := time.Now().UTC().Format("Mon Jan 02 15:04:05 2006")
	uptime := t.effectiveUptime(st)
	fields := []kvField{
		{"hostname", st.Hostname},
		{"ip-address", t.ip.String()},
		{"public-ip-address", "unknown"},
		{"netmask", st.Netmask},
		{"default-gateway", st.DefaultGateway},
		{"is-dhcp", "no"},
		{"ipv6-address", "unknown"},
		{"ipv6-link-local-address", "fe80::21b:17ff:fe00:1/64"},
		{"ipv6-default-gateway", ""},
		{"mac-address", st.MACAddress},
		{"time", nowStr},
		{"uptime", uptime},
		{"devicename", st.Hostname},
		{"family", st.Family},
		{"model", st.Model},
		{"serial", st.Serial},
		{"cloud-mode", st.CloudMode},
		{"sw-version", st.Version},
		{"global-protect-client-package-version", st.GPClientVersion},
		{"app-version", st.AppVersion},
		{"av-version", st.AVVersion},
		{"threat-version", st.ThreatVersion},
		{"wildfire-version", st.WildFireVersion},
		{"url-filtering-version", st.URLFilteringVersion},
		{"logdb-version", st.LogDBVersion},
		{"platform-family", st.Family},
		{"vpn-disable-mode", "off"},
		{"multi-vsys", st.MultiVsys},
		{"operational-mode", st.OperationalMode},
	}
	if st.SystemMode != "" {
		fields = append(fields, kvField{"system-mode", st.SystemMode})
	}
	return fields
}

func (t *Twin) renderSystemInfoCLI(st DeviceState) string {
	fields := t.systemInfoFields(st)
	var b strings.Builder
	for i, f := range fields {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "%s: %s", f.key, f.val)
	}
	return b.String()
}

func (t *Twin) renderSystemInfoXML(st DeviceState) string {
	fields := t.systemInfoFields(st)
	var b strings.Builder
	b.WriteString(`<response status="success"><result><system>`)
	for _, f := range fields {
		fmt.Fprintf(&b, "<%s>%s</%s>", f.key, xmlEscape(f.val), f.key)
	}
	b.WriteString(`</system></result></response>`)
	return b.String()
}

// HandleHTTP serves the PAN-OS Management WebUI (/php/login.php, /unauth/php/change_password.php,
// /PAN_help/...), XML API (/api/ and optionally /esp/restapi.esp), and JSON diagnostics (/status).
func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	if st.sendPanWebServerHeader() {
		w.Header().Set("Server", "PanWeb Server/ -")
	}

	path := r.URL.Path

	switch {
	case path == "/status":
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":              t.id,
			"vendor":          "paloalto",
			"profile":         st.Profile,
			"ip":              t.ip.String(),
			"hostname":        t.hostname,
			"model":           st.Model,
			"family":          st.Family,
			"version":         st.Version,
			"serial":          st.Serial,
			"system_mode":     st.SystemMode,
			"running_rules":   st.RunningRules,
			"candidate_rules": st.CandidateRules,
			"interfaces":      st.Interfaces,
			"vpn":             st.VPN,
			"commit_count":    st.CommitCount,
		})
		return

	case path == "/":
		// Preserve compatibility if a client invokes XML API params directly on "/".
		if firstParam(r, "type") != "" {
			t.handleXMLAPI(w, r)
			return
		}
		w.Header().Set("Location", "/php/login.php")
		w.WriteHeader(http.StatusFound)
		return

	case path == "/php/login.php":
		t.handleWebUILogin(w, r, st)
		return

	case path == "/php/logout.php":
		w.Header().Set("Location", "/php/login.php")
		w.WriteHeader(http.StatusFound)
		return

	case path == "/PAN_help/en/wwhelp/wwhimpl/common/private/title.js":
		if st.exposePANHelp() {
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("document.writeln(\"<title>PAN_help</title>\");\n"))
			return
		}
		w.Header().Set("Location", "/php/logout.php")
		w.WriteHeader(http.StatusFound)
		return

	case path == "/unauth/php/change_password.php":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		body := fmt.Sprintf(`<!DOCTYPE html>
<html>
<head><title>Change Password</title></head>
<body>
<script type="text/javascript">
var PanConfig = {"cfg.platform.model":"%s","cfg.platform.family":"%s"};
</script>
</body>
</html>
`, jsonEscapeString(st.Model), jsonEscapeString(st.Family))
		_, _ = w.Write([]byte(body))
		return

	case path == "/api" || path == "/api/" || strings.HasPrefix(path, "/api/"):
		t.handleXMLAPI(w, r)
		return

	case path == "/esp/restapi.esp":
		if !st.allowLegacyRestAPI() {
			http.NotFound(w, r)
			return
		}
		t.handleXMLAPI(w, r)
		return

	default:
		http.NotFound(w, r)
		return
	}
}

func (t *Twin) handleWebUILogin(w http.ResponseWriter, r *http.Request, st DeviceState) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		user := r.FormValue("user")
		pass := r.FormValue("passwd")
		if user == st.Username && pass == st.Password {
			w.WriteHeader(http.StatusOK)
			if st.showDefaultCredsWarning() {
				_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>PAN-OS</title></head><body><div class="alert">Your device is still configured with the default admin account credentials.</div></body></html>`))
				return
			}
			_, _ = w.Write([]byte(fmt.Sprintf(`<!DOCTYPE html><html><head><title>%s</title></head><body><div>Logged in as %s</div></body></html>`, xmlEscape(st.Model), xmlEscape(user))))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>Login</title></head><body><!-- __LOGIN_PAGE_FOR_PANORAMA_BACKWARD_COMPATIBILITY__ --><div class="error">Invalid username or password</div></body></html>`))
		return
	}

	w.WriteHeader(http.StatusOK)
	title := "Login"
	if st.SystemMode == "panorama" || strings.EqualFold(st.Model, "Panorama") {
		title = "Panorama Login"
	}
	html := fmt.Sprintf(`<!DOCTYPE html>
<html>
<head>
<title>%s</title>
<!-- __LOGIN_PAGE_FOR_PANORAMA_BACKWARD_COMPATIBILITY__ -->
</head>
<body>
<form method="post" action="/php/login.php">
<input type="text" name="user" />
<input type="password" name="passwd" />
<input type="submit" name="ok" value="Login" />
</form>
</body>
</html>
`, xmlEscape(title))
	_, _ = w.Write([]byte(html))
}

func (t *Twin) handleXMLAPI(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_ = r.ParseForm()
	reqType := strings.ToLower(firstParam(r, "type"))
	if reqType == "" {
		writeXML(w, http.StatusBadRequest, `<response status="error"><msg><line>missing type parameter</line></msg></response>`)
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.loadStateLocked(ctx)

	switch reqType {
	case "keygen":
		user := firstParam(r, "user")
		pass := firstParam(r, "password")
		if user != st.Username || pass != st.Password {
			writeXML(w, http.StatusForbidden, `<response status="error" code="403"><result><msg>Invalid credentials.</msg></result></response>`)
			return
		}
		writeXML(w, http.StatusOK, fmt.Sprintf(`<response status="success"><result><key>%s</key></result></response>`, xmlEscape(st.APIKey)))

	case "op":
		if !t.checkAPIKey(r, st.APIKey) {
			writeXML(w, http.StatusForbidden, `<response status="error" code="403"><result><msg>Invalid API key</msg></result></response>`)
			return
		}
		cmd := strings.ToLower(firstParam(r, "cmd"))
		switch {
		case strings.Contains(cmd, "system") && strings.Contains(cmd, "info"):
			writeXML(w, http.StatusOK, t.renderSystemInfoXML(st))
		case strings.Contains(cmd, "security-policy"):
			writeXML(w, http.StatusOK, fmt.Sprintf(`<response status="success"><result><rules>%s</rules></result></response>`, renderRulesXML(st.RunningRules)))
		default:
			writeXML(w, http.StatusOK, `<response status="success"><result><msg>ok</msg></result></response>`)
		}

	case "config":
		if !t.checkAPIKey(r, st.APIKey) {
			writeXML(w, http.StatusForbidden, `<response status="error" code="403"><result><msg>Invalid API key</msg></result></response>`)
			return
		}
		action := strings.ToLower(firstParam(r, "action"))
		xpath := firstParam(r, "xpath")
		element := firstParam(r, "element")

		switch action {
		case "get", "show":
			writeXML(w, http.StatusOK, fmt.Sprintf(`<response status="success"><result><rules>%s</rules></result></response>`, renderRulesXML(st.RunningRules)))
		case "set", "edit":
			rule, err := parseRuleElementXML(element, xpath)
			if err != nil {
				writeXML(w, http.StatusBadRequest, fmt.Sprintf(`<response status="error"><msg><line>%s</line></msg></response>`, xmlEscape(err.Error())))
				return
			}
			st.CandidateRules = upsertRule(st.CandidateRules, rule)
			_ = t.repo.Put(ctx, "state", "current", st)
			writeXML(w, http.StatusOK, fmt.Sprintf(`<response status="success" code="20"><msg>command succeeded: rule %s staged in candidate config</msg></response>`, xmlEscape(rule.Name)))
		case "delete":
			name := extractEntryNameFromXPath(xpath)
			if name == "" {
				writeXML(w, http.StatusBadRequest, `<response status="error"><msg><line>missing @name in xpath</line></msg></response>`)
				return
			}
			st.CandidateRules = deleteRule(st.CandidateRules, name)
			_ = t.repo.Put(ctx, "state", "current", st)
			writeXML(w, http.StatusOK, fmt.Sprintf(`<response status="success" code="20"><msg>command succeeded: rule %s deleted from candidate config</msg></response>`, xmlEscape(name)))
		default:
			writeXML(w, http.StatusBadRequest, `<response status="error"><msg><line>unsupported config action</line></msg></response>`)
		}

	case "commit":
		if !t.checkAPIKey(r, st.APIKey) {
			writeXML(w, http.StatusForbidden, `<response status="error" code="403"><result><msg>Invalid API key</msg></result></response>`)
			return
		}
		st.RunningRules = append([]SecurityRule(nil), st.CandidateRules...)
		st.CommitCount++
		_ = t.repo.Put(ctx, "state", "current", st)
		writeXML(w, http.StatusOK, fmt.Sprintf(`<response status="success" code="19"><result><msg><line>Configuration committed successfully</line></msg><job>%d</job></result></response>`, st.CommitCount))

	default:
		writeXML(w, http.StatusBadRequest, `<response status="error"><msg><line>unsupported type</line></msg></response>`)
	}
}

func (t *Twin) checkAPIKey(r *http.Request, expected string) bool {
	if expected == "" {
		return true
	}
	key := firstParam(r, "key")
	if key == "" {
		key = r.Header.Get("X-PAN-KEY")
	}
	return key == expected
}

// HandleSSH serves an interactive or exec PAN-OS mock CLI sharing persistent state with the XML API.
func (t *Twin) HandleSSH(ctx context.Context, conn net.Conn) error {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	disclaimer := strings.TrimSpace(st.SSH.LoginDisclaimer)
	opts := sshserver.ServerOptions{
		ServerVersion: st.effectiveSSHServerVersion(),
		NoClientAuth:  st.Username == "" && st.Password == "" && disclaimer == "",
	}
	if disclaimer != "" {
		// PAN-OS enforces mandatory login banner acknowledgment via RFC 4256 keyboard-interactive.
		opts.KeyboardInteractiveCallback = func(c ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			ans, err := client("", disclaimer, []string{"Do you accept and acknowledge the statement above ? (yes/no) : "}, []bool{true})
			if err != nil {
				return nil, err
			}
			if len(ans) == 0 {
				return nil, fmt.Errorf("login disclaimer not acknowledged")
			}
			switch strings.ToLower(strings.TrimSpace(ans[0])) {
			case "yes", "y":
			default:
				return nil, fmt.Errorf("login disclaimer declined")
			}
			if st.Username == "" && st.Password == "" {
				return &ssh.Permissions{}, nil
			}
			pwAns, err := client("", "", []string{"Password: "}, []bool{false})
			if err != nil {
				return nil, err
			}
			if len(pwAns) == 0 {
				return nil, fmt.Errorf("missing password")
			}
			if st.Username != "" && c.User() != st.Username {
				return nil, fmt.Errorf("invalid username %q", c.User())
			}
			if st.Password != "" && pwAns[0] != st.Password {
				return nil, fmt.Errorf("invalid password")
			}
			return &ssh.Permissions{}, nil
		}
	} else {
		opts.PasswordCallback = func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if st.Username != "" && c.User() != st.Username {
				return nil, fmt.Errorf("invalid username %q", c.User())
			}
			if st.Password != "" && string(pass) != st.Password {
				return nil, fmt.Errorf("invalid password")
			}
			return &ssh.Permissions{}, nil
		}
	}

	return sshserver.ServeConnWithOptions(ctx, conn, opts, func(_ *ssh.Permissions, user string) sshserver.SessionHandler {
		if user == "" {
			user = st.Username
		}
		if user == "" {
			user = "admin"
		}
		return &panSession{
			twin:               t,
			user:               user,
			host:               st.Hostname,
			configOutputFormat: "set",
		}
	})
}

// HandleSNMP serves SNMPv1/v2c MIB-II and PAN-COMMON-MIB (1.3.6.1.4.1.25461) responses
// backed by the device's live profile, PAN-OS version, serial, and interfaces.
func (t *Twin) HandleSNMP(ctx context.Context, pdu []byte) ([]byte, error) {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	return snmpserver.ServePDU(pdu, st.SNMP.Community, t.buildMIB(st))
}

func (t *Twin) buildMIB(st DeviceState) map[string]gosnmp.SnmpPDU {
	uptimeTicks := uint32(time.Since(t.startedAt).Milliseconds() / 10)
	sysObjID := st.SNMP.SysObjectID
	if sysObjID != "" && !strings.HasPrefix(sysObjID, ".") {
		sysObjID = "." + sysObjID
	}

	// Build interface list: management (index 1) + configured data-plane interfaces.
	type snmpIface struct {
		index int
		name  string
		up    bool
	}
	ifaces := []snmpIface{{index: 1, name: "mgmt", up: true}}
	for i, iface := range st.Interfaces {
		ifaces = append(ifaces, snmpIface{
			index: i + 2,
			name:  iface.Name,
			up:    iface.isUp(),
		})
	}

	mib := map[string]gosnmp.SnmpPDU{
		// MIB-II System Group
		"1.3.6.1.2.1.1.1.0": {Type: gosnmp.OctetString, Value: st.SNMP.SysDescr},
		"1.3.6.1.2.1.1.2.0": {Type: gosnmp.ObjectIdentifier, Value: sysObjID},
		"1.3.6.1.2.1.1.3.0": {Type: gosnmp.TimeTicks, Value: uptimeTicks},
		"1.3.6.1.2.1.1.4.0": {Type: gosnmp.OctetString, Value: st.SNMP.SysContact},
		"1.3.6.1.2.1.1.5.0": {Type: gosnmp.OctetString, Value: st.Hostname},
		"1.3.6.1.2.1.1.6.0": {Type: gosnmp.OctetString, Value: st.SNMP.SysLocation},
		"1.3.6.1.2.1.1.7.0": {Type: gosnmp.Integer, Value: 72},
		"1.3.6.1.2.1.2.1.0": {Type: gosnmp.Integer, Value: len(ifaces)},

		// PAN-COMMON-MIB (1.3.6.1.4.1.25461.2.1.2.1.*)
		"1.3.6.1.4.1.25461.2.1.2.1.1.0":  {Type: gosnmp.OctetString, Value: st.Version},             // panSysSwVersion
		"1.3.6.1.4.1.25461.2.1.2.1.2.0":  {Type: gosnmp.OctetString, Value: st.Model},               // panSysHwVersion
		"1.3.6.1.4.1.25461.2.1.2.1.3.0":  {Type: gosnmp.OctetString, Value: st.Serial},              // panSysSerialNumber
		"1.3.6.1.4.1.25461.2.1.2.1.7.0":  {Type: gosnmp.OctetString, Value: st.AppVersion},          // panSysAppVersion
		"1.3.6.1.4.1.25461.2.1.2.1.8.0":  {Type: gosnmp.OctetString, Value: st.AVVersion},           // panSysAvVersion
		"1.3.6.1.4.1.25461.2.1.2.1.9.0":  {Type: gosnmp.OctetString, Value: st.ThreatVersion},       // panSysThreatVersion
		"1.3.6.1.4.1.25461.2.1.2.1.10.0": {Type: gosnmp.OctetString, Value: st.URLFilteringVersion}, // panSysUrlFilteringVersion
		"1.3.6.1.4.1.25461.2.1.2.1.17.0": {Type: gosnmp.OctetString, Value: st.WildFireVersion},     // panSysWildfireVersion
	}

	for _, iface := range ifaces {
		status := 2 // down
		if iface.up {
			status = 1 // up
		}
		mib[fmt.Sprintf("1.3.6.1.2.1.2.2.1.2.%d", iface.index)] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: iface.name}
		mib[fmt.Sprintf("1.3.6.1.2.1.2.2.1.7.%d", iface.index)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: status}
		mib[fmt.Sprintf("1.3.6.1.2.1.2.2.1.8.%d", iface.index)] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: status}
	}
	return mib
}

type panSession struct {
	twin               *Twin
	user               string
	host               string
	configMode         bool
	pagerOff           bool
	configOutputFormat string
}

func (s *panSession) Banner() string {
	return fmt.Sprintf("PAN-OS %s (Simverse Firewall Twin %s)", s.host, s.twin.IP())
}

func (s *panSession) Prompt() string {
	if s.configMode {
		return fmt.Sprintf("%s@%s# ", s.user, s.host)
	}
	return fmt.Sprintf("%s@%s> ", s.user, s.host)
}

func (s *panSession) Exec(ctx context.Context, line string) (string, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", false
	}

	// Support PAN-OS CLI pipe filter: "<command> | match <pattern>"
	baseCmd, matchFilter := splitPipeMatch(line)
	lower := strings.ToLower(baseCmd)

	var out string
	var exit bool

	switch {
	case lower == "exit" || lower == "quit":
		if s.configMode {
			s.configMode = false
			return "Exiting configuration mode", false
		}
		return "logout", true
	case lower == "configure":
		s.configMode = true
		return "Entering configuration mode", false
	case lower == "help" || lower == "?":
		return "Commands: show system info | show interface all | show interface management | show running security-policy | set cli pager off | set cli config-output-format set | configure | show network tunnel | show network ike gateway | show global-protect global-protect-gateway | set rulebase security rules <name> ... | delete rulebase security rules <name> | commit | exit", false
	case lower == "set cli pager off":
		s.pagerOff = true
		return "", false
	case lower == "set cli pager on":
		s.pagerOff = false
		return "", false
	case strings.HasPrefix(lower, "set cli config-output-format "):
		fmtVal := strings.TrimSpace(lower[len("set cli config-output-format "):])
		if fmtVal != "" {
			s.configOutputFormat = fmtVal
		}
		return "", false
	case lower == "show system info":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		out = s.twin.renderSystemInfoCLI(st)
	case lower == "show interface all":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		out = renderShowInterfaceAll(st)
	case lower == "show interface management":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		out = s.twin.renderShowInterfaceManagement(st)
	case lower == "show running security-policy":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		var b strings.Builder
		for _, r := range st.RunningRules {
			fmt.Fprintf(&b, "%q { from %s; source %s; to %s; destination %s; application %s; action %s; }\n",
				r.Name, r.From, r.Source, r.To, r.Destination, r.Application, r.Action)
		}
		out = strings.TrimRight(b.String(), "\n")
	case lower == "show network tunnel":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		out = renderIPsecTunnelsCLI(st.VPN.IPsecTunnels)
	case lower == "show network ike gateway":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		out = renderIKEGatewaysCLI(st.VPN.IKEGateways, s.twin.IP().String())
	case lower == "show global-protect global-protect-gateway":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		out = renderGlobalProtectGatewaysCLI(st.VPN.GlobalProtectGateways)
	case lower == "commit":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		st.RunningRules = append([]SecurityRule(nil), st.CandidateRules...)
		st.CommitCount++
		_ = s.twin.repo.Put(ctx, "state", "current", st)
		s.twin.mu.Unlock()
		return fmt.Sprintf("Configuration committed successfully (job %d)", st.CommitCount), false
	case strings.HasPrefix(lower, "set rulebase security rules "):
		rule := parseSetRuleCLI(baseCmd)
		if rule.Name == "" {
			return "Invalid syntax: set rulebase security rules <name> [from <z>] [to <z>] [source <ip>] [destination <ip>] [action <allow|deny>]", false
		}
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		st.CandidateRules = upsertRule(st.CandidateRules, rule)
		_ = s.twin.repo.Put(ctx, "state", "current", st)
		s.twin.mu.Unlock()
		return fmt.Sprintf("Rule %q updated in candidate configuration", rule.Name), false
	case strings.HasPrefix(lower, "delete rulebase security rules "):
		fields := strings.Fields(baseCmd)
		if len(fields) < 5 {
			return "Invalid syntax: delete rulebase security rules <name>", false
		}
		name := fields[4]
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		st.CandidateRules = deleteRule(st.CandidateRules, name)
		_ = s.twin.repo.Put(ctx, "state", "current", st)
		s.twin.mu.Unlock()
		return fmt.Sprintf("Rule %q deleted from candidate configuration", name), false
	default:
		return fmt.Sprintf("Unknown command: %s", line), false
	}

	if matchFilter != "" {
		out = applyPipeMatch(out, matchFilter)
	}
	return out, exit
}

func splitPipeMatch(line string) (string, string) {
	idx := strings.Index(line, "|")
	if idx < 0 {
		return line, ""
	}
	base := strings.TrimSpace(line[:idx])
	pipe := strings.TrimSpace(line[idx+1:])
	if strings.HasPrefix(strings.ToLower(pipe), "match ") {
		return base, strings.TrimSpace(pipe[len("match "):])
	}
	return line, ""
}

func applyPipeMatch(output, pattern string) string {
	lowPat := strings.ToLower(pattern)
	lines := strings.Split(output, "\n")
	matched := make([]string, 0, len(lines))
	for _, l := range lines {
		if strings.Contains(strings.ToLower(l), lowPat) {
			matched = append(matched, l)
		}
	}
	return strings.Join(matched, "\n")
}

func renderShowInterfaceAll(st DeviceState) string {
	var b strings.Builder
	fmt.Fprintf(&b, "total configured hardware interfaces: %d\n\n", len(st.Interfaces))
	b.WriteString("name                    id    speed/duplex/state        mac address\n")
	b.WriteString("--------------------------------------------------------------------------------\n")
	for _, iface := range st.Interfaces {
		speed := iface.Speed
		if speed == "" {
			if iface.isUp() {
				speed = "1000/full/up"
			} else {
				speed = "ukn/ukn/down"
			}
		}
		fmt.Fprintf(&b, "%-23s %-5d %-25s %s\n", iface.Name, iface.ID, speed, iface.MAC)
	}

	logical := make([]NetworkInterface, 0, len(st.Interfaces))
	for _, iface := range st.Interfaces {
		if iface.IPAddress != "" || iface.Zone != "" {
			logical = append(logical, iface)
		}
	}
	fmt.Fprintf(&b, "\ntotal configured logical interfaces: %d\n\n", len(logical))
	b.WriteString("name                id    vsys zone             forwarding               tag    address\n")
	b.WriteString("------------------- ----- ---- ---------------- ------------------------ ------ ------------------\n")
	for _, iface := range logical {
		addr := iface.IPAddress
		if addr == "" {
			addr = "N/A"
		}
		zone := iface.Zone
		if zone == "" {
			zone = "--"
		}
		fwd := iface.Forwarding
		if fwd == "" {
			fwd = "vr:default"
		}
		vsys := iface.Vsys
		if vsys == 0 {
			vsys = 1
		}
		fmt.Fprintf(&b, "%-19s %-5d %-4d %-16s %-24s %-6d %s\n",
			iface.Name, iface.ID, vsys, zone, fwd, iface.Tag, addr)
	}
	return strings.TrimRight(b.String(), "\n")
}

func (t *Twin) renderShowInterfaceManagement(st DeviceState) string {
	return fmt.Sprintf(`-------------------------------------------------------------------------------
Server host information:
Ip address: %s
Netmask: %s
Default gateway: %s
Ipv6 address: unknown
Ipv6 default gateway: 
Mac address: %s
-------------------------------------------------------------------------------
HW address:             %s
Link status:            Up
Duplex:                 Full
Speed:                  1000 Mbps
Link flaps:             0
MAC externally set:     No
RX packets:             142589
RX bytes:               18394821
RX errors:              0
RX dropped:             0
TX packets:             98432
TX bytes:               9482103
TX errors:              0
TX dropped:             0
-------------------------------------------------------------------------------`,
		t.ip.String(), st.Netmask, st.DefaultGateway, st.MACAddress, st.MACAddress)
}

func renderIPsecTunnelsCLI(tunnels []IPsecTunnel) string {
	if len(tunnels) == 0 {
		return ""
	}
	var b strings.Builder
	for _, tun := range tunnels {
		gw := tun.IKEGateway
		if gw == "" {
			gw = tun.Name + "-Gateway"
		}
		iface := tun.TunnelInterface
		if iface == "" {
			iface = "tunnel.1"
		}
		crypto := tun.CryptoProfile
		if crypto == "" {
			crypto = "default"
		}
		fmt.Fprintf(&b, "set network tunnel ipsec %s auto-key ike-gateway %s\n", tun.Name, gw)
		if tun.LocalSubnet != "" || tun.RemoteSubnet != "" {
			fmt.Fprintf(&b, "set network tunnel ipsec %s auto-key proxy-id %s-Traffic protocol any\n", tun.Name, tun.Name)
			if tun.LocalSubnet != "" {
				fmt.Fprintf(&b, "set network tunnel ipsec %s auto-key proxy-id %s-Traffic local %s\n", tun.Name, tun.Name, tun.LocalSubnet)
			}
			if tun.RemoteSubnet != "" {
				fmt.Fprintf(&b, "set network tunnel ipsec %s auto-key proxy-id %s-Traffic remote %s\n", tun.Name, tun.Name, tun.RemoteSubnet)
			}
		}
		fmt.Fprintf(&b, "set network tunnel ipsec %s auto-key ipsec-crypto-profile %s\n", tun.Name, crypto)
		fmt.Fprintf(&b, "set network tunnel ipsec %s tunnel-interface %s\n", tun.Name, iface)
	}
	return strings.TrimRight(b.String(), "\n")
}

func renderIKEGatewaysCLI(gateways []IKEGateway, fallbackLocalIP string) string {
	if len(gateways) == 0 {
		return ""
	}
	var b strings.Builder
	for _, gw := range gateways {
		ver := gw.Version
		if ver == "" {
			ver = "ikev2"
		}
		localIP := gw.LocalIP
		if localIP == "" {
			localIP = fallbackLocalIP
		}
		iface := gw.Interface
		if iface == "" {
			iface = "ethernet1/2"
		}
		crypto := gw.CryptoProfile
		if crypto == "" {
			crypto = "default"
		}
		fmt.Fprintf(&b, "set network ike gateway %s protocol %s ike-crypto-profile %s\n", gw.Name, ver, crypto)
		fmt.Fprintf(&b, "set network ike gateway %s protocol version %s\n", gw.Name, ver)
		fmt.Fprintf(&b, "set network ike gateway %s peer-address ip %s\n", gw.Name, gw.PeerIP)
		fmt.Fprintf(&b, "set network ike gateway %s local-address ip %s\n", gw.Name, localIP)
		fmt.Fprintf(&b, "set network ike gateway %s local-address interface %s\n", gw.Name, iface)
		fmt.Fprintf(&b, "set network ike gateway %s protocol-common nat-traversal enable no\n", gw.Name)
	}
	return strings.TrimRight(b.String(), "\n")
}

func renderGlobalProtectGatewaysCLI(gateways []GlobalProtectGateway) string {
	if len(gateways) == 0 {
		return ""
	}
	var b strings.Builder
	for _, gp := range gateways {
		authProf := gp.AuthProfile
		if authProf == "" {
			authProf = "GlobalProtect-AuthProfile"
		}
		tlsProf := gp.TLSProfile
		if tlsProf == "" {
			tlsProf = "GlobalProtect-TLS-Profile"
		}
		tunnelMode := "yes"
		if !gp.TunnelMode {
			// Default to tunnel-mode yes if omitted only when no other fields set?
			// Keep explicit bool, still emit roles/client-auth which Nessus matches.
			tunnelMode = "no"
		}
		fmt.Fprintf(&b, "set global-protect global-protect-gateway %s roles default login-lifetime days 30\n", gp.Name)
		fmt.Fprintf(&b, "set global-protect global-protect-gateway %s client-auth ClientAuth authentication-profile %s\n", gp.Name, authProf)
		fmt.Fprintf(&b, "set global-protect global-protect-gateway %s ssl-tls-service-profile %s\n", gp.Name, tlsProf)
		fmt.Fprintf(&b, "set global-protect global-protect-gateway %s tunnel-mode %s\n", gp.Name, tunnelMode)
		if gp.SplitTunnelRoute != "" {
			fmt.Fprintf(&b, "set global-protect global-protect-gateway %s remote-user-tunnel-configs Client_Auth split-tunneling access-route %s\n", gp.Name, gp.SplitTunnelRoute)
		}
		if gp.IPPool != "" {
			fmt.Fprintf(&b, "set global-protect global-protect-gateway %s remote-user-tunnel-configs Client_Auth ip-pool %s\n", gp.Name, gp.IPPool)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func parseSetRuleCLI(line string) SecurityRule {
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return SecurityRule{}
	}
	r := SecurityRule{Name: fields[4]}
	for i := 5; i+1 < len(fields); i += 2 {
		switch strings.ToLower(fields[i]) {
		case "from":
			r.From = fields[i+1]
		case "to":
			r.To = fields[i+1]
		case "source":
			r.Source = fields[i+1]
		case "destination":
			r.Destination = fields[i+1]
		case "application":
			r.Application = fields[i+1]
		case "service":
			r.Service = fields[i+1]
		case "action":
			r.Action = strings.ToLower(fields[i+1])
		}
	}
	return normalizeRule(r)
}

func normalizeRule(r SecurityRule) SecurityRule {
	if r.From == "" {
		r.From = "any"
	}
	if r.To == "" {
		r.To = "any"
	}
	if r.Source == "" {
		r.Source = "any"
	}
	if r.Destination == "" {
		r.Destination = "any"
	}
	if r.Application == "" {
		r.Application = "any"
	}
	if r.Service == "" {
		r.Service = "application-default"
	}
	if r.Action == "" {
		r.Action = "deny"
	}
	return r
}

func upsertRule(rules []SecurityRule, rule SecurityRule) []SecurityRule {
	for i := range rules {
		if rules[i].Name == rule.Name {
			rules[i] = rule
			return rules
		}
	}
	return append(rules, rule)
}

func deleteRule(rules []SecurityRule, name string) []SecurityRule {
	out := make([]SecurityRule, 0, len(rules))
	for _, r := range rules {
		if r.Name != name {
			out = append(out, r)
		}
	}
	return out
}

type xmlEntry struct {
	Name        string   `xml:"name,attr"`
	From        []string `xml:"from>member"`
	To          []string `xml:"to>member"`
	Source      []string `xml:"source>member"`
	Destination []string `xml:"destination>member"`
	Application []string `xml:"application>member"`
	Service     []string `xml:"service>member"`
	Action      string   `xml:"action"`
	Description string   `xml:"description"`
}

func parseRuleElementXML(element, xpath string) (SecurityRule, error) {
	var e xmlEntry
	if err := xml.Unmarshal([]byte(element), &e); err != nil {
		// Also accept fragment wrapped without <entry> if xpath supplies @name.
		wrapped := "<entry>" + element + "</entry>"
		if err2 := xml.Unmarshal([]byte(wrapped), &e); err2 != nil {
			return SecurityRule{}, fmt.Errorf("invalid PAN-OS XML element: %w", err)
		}
	}
	if e.Name == "" {
		e.Name = extractEntryNameFromXPath(xpath)
	}
	if e.Name == "" {
		return SecurityRule{}, fmt.Errorf("rule name required via <entry name=...> or xpath @name")
	}
	return normalizeRule(SecurityRule{
		Name:        e.Name,
		From:        firstOrEmpty(e.From),
		To:          firstOrEmpty(e.To),
		Source:      firstOrEmpty(e.Source),
		Destination: firstOrEmpty(e.Destination),
		Application: firstOrEmpty(e.Application),
		Service:     firstOrEmpty(e.Service),
		Action:      strings.TrimSpace(e.Action),
		Description: strings.TrimSpace(e.Description),
	}), nil
}

var xpathNameRe = regexp.MustCompile(`@name=['"]([^'"]+)['"]`)

func extractEntryNameFromXPath(xpath string) string {
	m := xpathNameRe.FindStringSubmatch(xpath)
	if len(m) == 2 {
		return m[1]
	}
	return ""
}

func renderRulesXML(rules []SecurityRule) string {
	sorted := append([]SecurityRule(nil), rules...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	var b strings.Builder
	for _, r := range sorted {
		fmt.Fprintf(&b,
			`<entry name="%s"><from><member>%s</member></from><to><member>%s</member></to><source><member>%s</member></source><destination><member>%s</member></destination><application><member>%s</member></application><service><member>%s</member></service><action>%s</action></entry>`,
			xmlEscape(r.Name), xmlEscape(r.From), xmlEscape(r.To), xmlEscape(r.Source),
			xmlEscape(r.Destination), xmlEscape(r.Application), xmlEscape(r.Service), xmlEscape(r.Action),
		)
	}
	return b.String()
}

func firstOrEmpty(s []string) string {
	if len(s) > 0 {
		return strings.TrimSpace(s[0])
	}
	return ""
}

func firstParam(r *http.Request, key string) string {
	if v := r.URL.Query().Get(key); v != "" {
		return v
	}
	return r.FormValue(key)
}

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func jsonEscapeString(s string) string {
	b, _ := json.Marshal(s)
	if len(b) >= 2 {
		return string(b[1 : len(b)-1])
	}
	return s
}

func writeXML(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

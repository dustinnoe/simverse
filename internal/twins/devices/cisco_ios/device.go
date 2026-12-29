package cisco_ios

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

	"github.com/dustinnoe/simverse/internal/snmpserver"
	"github.com/dustinnoe/simverse/internal/sshserver"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/gosnmp/gosnmp"
	"golang.org/x/crypto/ssh"
)

// Twin implements a unified, profile-driven Cisco network device twin supporting
// IOS, IOS XE, NX-OS, ASA, IOS XR, Firepower FTD, Viptela SD-WAN, ISE, AsyncOS, and WLC
// across SSH CLI (:22), SNMPv1/v2c (:161/udp), HTTPS/HTTP management WebUI (:443/:80),
// and optional appliance TLS certificates.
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

// New creates a Cisco network device twin (defaulting to classic Cisco IOS WS-C3850-24P).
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
func (t *Twin) Vendor() string   { return "cisco_ios" }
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
// serves a self-signed Cisco appliance certificate matching Nessus os_fingerprint_sslcert.nasl.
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
		return nil, fmt.Errorf("generate cisco appliance key: %w", err)
	}
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate cisco cert serial: %w", err)
	}
	cn := t.hostname
	if cn == "" {
		cn = st.Hostname
	}
	org := "Cisco Systems, Inc."
	ou := st.Model
	if st.effectiveOSFamily() == OSFamilyNXOS {
		// Matches Nessus os_fingerprint_sslcert.nasl Cisco NX-OS fingerprint.
		cn = "nxos"
		org = "Cisco Systems Inc."
		ou = "nsstg"
	}
	now := time.Now().UTC()
	subject := pkix.Name{
		CommonName:         cn,
		Organization:       []string{org},
		OrganizationalUnit: []string{ou},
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
		return nil, fmt.Errorf("create cisco appliance cert: %w", err)
	}
	t.applianceCert = &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	return t.applianceCert, nil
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
	// Backfill fields for legacy persisted state records cleanly.
	prof := st.effectiveProfile()
	if st.Profile == "" {
		st.Profile = prof.Name
	}
	if st.OSFamily == "" {
		st.OSFamily = prof.OSFamily
	}
	if st.Version == "" && st.IOSVersion != "" {
		st.Version = st.IOSVersion
	}
	if st.IOSVersion == "" && st.Version != "" {
		st.IOSVersion = st.Version
	}
	if st.Image == "" {
		st.Image = prof.DefaultImage
	}
	if st.Build == "" {
		st.Build = prof.DefaultBuild
	}
	if st.Serial == "" {
		st.Serial = deterministicSerial(t.id, prof.SerialPrefix)
	}
	if st.SSH.ServerVersion == "" {
		st.SSH.ServerVersion = prof.SSHServerVersion
	}
	if st.SNMP.SysObjectID == "" {
		st.SNMP.SysObjectID = prof.SysObjectID
	}
	if st.SNMP.Community == "" && st.Community != "" {
		st.SNMP.Community = st.Community
	}
	if st.Community == "" && st.SNMP.Community != "" {
		st.Community = st.SNMP.Community
	}
	if st.AsyncOSProduct == "" {
		st.AsyncOSProduct = prof.AsyncOSProduct
	}
	if st.ViptelaType == "" {
		st.ViptelaType = prof.ViptelaType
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

	prof := InferProfile(seed.Profile, seed.OSFamily, seed.Model)
	st := t.baselineStateForProfile(prof)

	if seed.OSFamily != "" {
		if fam := NormalizeOSFamily(seed.OSFamily); fam != "" {
			st.OSFamily = fam
		}
	}
	if seed.Hostname != "" {
		st.Hostname = seed.Hostname
	}
	if seed.Model != "" {
		st.Model = seed.Model
	}
	ver := strings.TrimSpace(seed.Version)
	if ver == "" {
		ver = strings.TrimSpace(seed.IOSVersion)
	}
	if ver != "" {
		st.Version = ver
		st.IOSVersion = ver
		// Re-render Viptela userauth banner with the overridden version if not explicitly set.
		if prof.SSHUserAuthBanner != "" && strings.Contains(prof.SSHUserAuthBanner, "%s") {
			st.SSH.UserAuthBanner = fmt.Sprintf(prof.SSHUserAuthBanner, ver)
		}
	}
	if seed.Build != "" {
		st.Build = seed.Build
	}
	if seed.Image != "" {
		st.Image = seed.Image
	}
	if seed.Serial != "" {
		st.Serial = seed.Serial
	}
	if len(seed.Patches) > 0 {
		st.Patches = append([]string(nil), seed.Patches...)
	}
	if seed.OperatingMode != "" {
		st.OperatingMode = seed.OperatingMode
	}
	if seed.AsyncOSProduct != "" {
		st.AsyncOSProduct = seed.AsyncOSProduct
	}
	if seed.ViptelaType != "" {
		st.ViptelaType = seed.ViptelaType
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
			if iface.IPAddress == "" {
				iface.IPAddress = "unassigned"
			}
			if iface.IPAddress != "unassigned" && iface.SubnetMask == "" {
				iface.SubnetMask = "255.255.255.0"
			}
			if iface.MACAddress == "" {
				iface.MACAddress = deterministicMAC(t.id, iface.Index)
			}
			ifaces[i] = iface
		}
		st.Interfaces = ifaces
	}
	if len(seed.ACLs) > 0 {
		st.ACLs = append([]string(nil), seed.ACLs...)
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
	}
	if seed.SSH != nil {
		if seed.SSH.ServerVersion != "" {
			st.SSH.ServerVersion = seed.SSH.ServerVersion
		}
		if seed.SSH.UserAuthBanner != "" {
			st.SSH.UserAuthBanner = seed.SSH.UserAuthBanner
		}
		if seed.SSH.Banner != "" {
			st.SSH.Banner = seed.SSH.Banner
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
		if seed.SNMP.SysLocation != "" {
			st.SNMP.SysLocation = seed.SNMP.SysLocation
		}
		if seed.SNMP.SysContact != "" {
			st.SNMP.SysContact = seed.SNMP.SysContact
		}
		if seed.SNMP.SysObjectID != "" {
			st.SNMP.SysObjectID = seed.SNMP.SysObjectID
		}
	}
	if seed.WebUI != nil {
		if seed.WebUI.ASASSLVPN != nil {
			st.WebUI.ASASSLVPN = boolPtr(*seed.WebUI.ASASSLVPN)
		}
		if seed.WebUI.ISEWebUI != nil {
			st.WebUI.ISEWebUI = boolPtr(*seed.WebUI.ISEWebUI)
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

// HandleHTTP serves Cisco appliance management WebUI surfaces (ASA SSL VPN, ISE WebUI/API)
// alongside the standard JSON diagnostics endpoint.
func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	path := r.URL.Path

	// Cisco ASA SSL VPN WebUI (cisco_asa_ssl_vpn_detect.nasl #42796)
	if st.asaSSLVPNEnabled() && (path == "/+CSCOE+/logon.html" || path == "/+webvpn+/index.html") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Server", "Cisco ASA")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html>
<head><title>SSL VPN Service - %s</title></head>
<body>
<script>document.cookie="webvpnlogin=1; path=/; secure";</script>
<form id="unicorn_form" method="post" action="/+webvpn+/index.html">
<input type="text" name="username" />
<input type="password" name="password" />
<input type="submit" value="Login" />
</form>
</body>
</html>`, st.Hostname)
		return
	}

	// Cisco ISE WebUI Login & MNT Version API (cisco_ise_webui_detect.nasl #80302)
	if st.iseWebUIEnabled() {
		if path == "/admin/login.jsp" || path == "/admin/" || path == "/admin" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Server", "Cisco ISE")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html>
<head><title>Identity Services Engine</title></head>
<body>
<script>
var ciscoLogoImageAlt="Cisco Identity Services Engine";
var userNameLabel="Username";
var passwordLabel="Password";
var loginButtonLabel="Login";
</script>
<h1>Cisco Identity Services Engine (%s)</h1>
<form method="post" action="/admin/LoginAction.do">
<input type="text" name="username" />
<input type="password" name="password" />
<button type="submit">Login</button>
</form>
</body>
</html>`, st.Hostname)
			return
		}
		if path == "/ise/mnt/api/Version" {
			user, pass, ok := r.BasicAuth()
			if !ok || user != st.Username || pass != st.Password {
				w.Header().Set("WWW-Authenticate", `Basic realm="Cisco ISE MnT API"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/xml; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><product name="Cisco Identity Services Engine"><version>%s</version></product>`, st.effectiveVersion())
			return
		}
	}

	if path == "/" || path == "/status" || path == "/healthz" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":          t.id,
			"vendor":      "cisco_ios",
			"profile":     st.Profile,
			"os_family":   st.effectiveOSFamily(),
			"ip":          t.ip.String(),
			"hostname":    t.hostname,
			"model":       st.Model,
			"ios_version": st.effectiveVersion(),
			"version":     st.effectiveVersion(),
			"serial":      st.Serial,
			"interfaces":  st.Interfaces,
			"acls":        st.ACLs,
		})
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(`<!DOCTYPE html>
<html><head><title>404 Not Found</title></head>
<body><h1>404 Not Found</h1><p>The requested resource was not found on this device.</p></body></html>`))
}

// HandleSSH serves a Cisco CLI session matching the configured OS family's SSH banner,
// userauth banner, prompt, and command outputs.
func (t *Twin) HandleSSH(ctx context.Context, conn net.Conn) error {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	fam := st.effectiveOSFamily()
	opts := sshserver.ServerOptions{
		ServerVersion: st.SSH.ServerVersion,
		// Cisco WLC enumeration plugin uses force_none_auth=TRUE (CSCve45024); allow none auth for WLC.
		NoClientAuth: fam == OSFamilyWLC || (st.Username == "" && st.Password == ""),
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
	if st.SSH.UserAuthBanner != "" {
		banner := st.SSH.UserAuthBanner
		opts.BannerCallback = func(_ ssh.ConnMetadata) string {
			return banner
		}
	}

	return sshserver.ServeConnWithOptions(ctx, conn, opts, func(_ *ssh.Permissions, user string) sshserver.SessionHandler {
		if user == "" {
			user = st.Username
		}
		return &iosSession{
			twin:       t,
			host:       st.Hostname,
			user:       user,
			osFamily:   fam,
			privileged: true,
		}
	})
}

// HandleSNMP decodes an SNMPv1/v2c GetRequest/GetNextRequest/GetBulkRequest PDU and encodes
// a response backed by the device's live MIB-II and ENTITY-MIB tables.
func (t *Twin) HandleSNMP(ctx context.Context, raw []byte) ([]byte, error) {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	return snmpserver.ServePDU(raw, st.effectiveCommunity(), t.buildMIB(st))
}

func (t *Twin) buildSysDescr(st DeviceState) string {
	ver := st.effectiveVersion()
	prof := st.effectiveProfile()
	switch st.effectiveOSFamily() {
	case OSFamilyIOSXE:
		return fmt.Sprintf("Cisco IOS Software [Cupertino], %s Software (%s), Version %s, RELEASE SOFTWARE (fc1)\nTechnical Support: http://www.cisco.com/techsupport\nCisco IOS-XE Software, Version %s",
			prof.PlatformFamily, st.Image, ver, ver)
	case OSFamilyNXOS:
		return fmt.Sprintf("Cisco NX-OS(tm) nxos, Software (nxos-64), Version %s, RELEASE SOFTWARE Copyright (c) 2002-2024 by Cisco Systems, Inc.\n%s",
			ver, prof.ChassisDescr)
	case OSFamilyASA:
		// os_fingerprint_snmp.nasl matches "^Cisco Adaptive Security Appliance Version ([0-9().]+)$"
		return fmt.Sprintf("Cisco Adaptive Security Appliance Version %s", ver)
	case OSFamilyIOSXR:
		return fmt.Sprintf("Cisco IOS XR Software (%s), Version %s\nCopyright (c) 2013-2024 by Cisco Systems, Inc.",
			prof.PlatformFamily, ver)
	case OSFamilyFTD:
		return fmt.Sprintf("Cisco Firepower Threat Defense, Version %s (Build %s), %s", ver, st.Build, st.Model)
	case OSFamilyViptela:
		return fmt.Sprintf("Viptela (tm) %s Operating System Software Version %s", st.ViptelaType, ver)
	case OSFamilyISE:
		return fmt.Sprintf("Cisco Identity Services Engine %s", ver)
	case OSFamilyAsyncOS:
		return fmt.Sprintf("%s %s AsyncOS Version %s", st.AsyncOSProduct, st.Model, ver)
	case OSFamilyWLC:
		// cisco_wlc_version.nasl checks "^Cisco Controller" on 1.3.6.1.2.1.1.1.0
		return "Cisco Controller"
	default:
		// Classic Cisco IOS (must NOT contain "IOS-XE" or "IOS XE")
		return fmt.Sprintf("Cisco IOS Software, %s Software (%s), Version %s, RELEASE SOFTWARE (fc1)",
			st.Model, st.Image, ver)
	}
}

func (t *Twin) buildMIB(st DeviceState) map[string]gosnmp.SnmpPDU {
	uptimeTicks := uint32(time.Since(t.startedAt).Milliseconds() / 10)
	prof := st.effectiveProfile()
	sysObjID := st.SNMP.SysObjectID
	if sysObjID == "" {
		sysObjID = prof.SysObjectID
	}
	if !strings.HasPrefix(sysObjID, ".") {
		sysObjID = "." + sysObjID
	}
	sysServices := prof.SysServices
	if sysServices == 0 {
		sysServices = 72
	}
	sysContact := st.SNMP.SysContact
	if sysContact == "" {
		sysContact = "netops@simverse.local"
	}
	sysLocation := st.SNMP.SysLocation
	if sysLocation == "" {
		sysLocation = "Simverse Lab Rack 1"
	}

	mib := map[string]gosnmp.SnmpPDU{
		"1.3.6.1.2.1.1.1.0": {
			Name:  ".1.3.6.1.2.1.1.1.0",
			Type:  gosnmp.OctetString,
			Value: t.buildSysDescr(st),
		},
		"1.3.6.1.2.1.1.2.0": {
			Name:  ".1.3.6.1.2.1.1.2.0",
			Type:  gosnmp.ObjectIdentifier,
			Value: sysObjID,
		},
		"1.3.6.1.2.1.1.3.0": {
			Name:  ".1.3.6.1.2.1.1.3.0",
			Type:  gosnmp.TimeTicks,
			Value: uptimeTicks,
		},
		"1.3.6.1.2.1.1.4.0": {
			Name:  ".1.3.6.1.2.1.1.4.0",
			Type:  gosnmp.OctetString,
			Value: sysContact,
		},
		"1.3.6.1.2.1.1.5.0": {
			Name:  ".1.3.6.1.2.1.1.5.0",
			Type:  gosnmp.OctetString,
			Value: st.Hostname,
		},
		"1.3.6.1.2.1.1.6.0": {
			Name:  ".1.3.6.1.2.1.1.6.0",
			Type:  gosnmp.OctetString,
			Value: sysLocation,
		},
		"1.3.6.1.2.1.1.7.0": {
			Name:  ".1.3.6.1.2.1.1.7.0",
			Type:  gosnmp.Integer,
			Value: sysServices,
		},
		"1.3.6.1.2.1.2.1.0": {
			Name:  ".1.3.6.1.2.1.2.1.0",
			Type:  gosnmp.Integer,
			Value: len(st.Interfaces),
		},
		// ENTITY-MIB (RFC 4133) — used by cisco_wlc_version.nasl (.10.1 version, .13.1 model) & asset inventory.
		"1.3.6.1.2.1.47.1.1.1.1.2.1": {
			Name:  ".1.3.6.1.2.1.47.1.1.1.1.2.1",
			Type:  gosnmp.OctetString,
			Value: prof.ChassisDescr,
		},
		"1.3.6.1.2.1.47.1.1.1.1.10.1": {
			Name:  ".1.3.6.1.2.1.47.1.1.1.1.10.1",
			Type:  gosnmp.OctetString,
			Value: st.effectiveVersion(),
		},
		"1.3.6.1.2.1.47.1.1.1.1.11.1": {
			Name:  ".1.3.6.1.2.1.47.1.1.1.1.11.1",
			Type:  gosnmp.OctetString,
			Value: st.Serial,
		},
		"1.3.6.1.2.1.47.1.1.1.1.13.1": {
			Name:  ".1.3.6.1.2.1.47.1.1.1.1.13.1",
			Type:  gosnmp.OctetString,
			Value: st.Model,
		},
	}

	for _, iface := range st.Interfaces {
		status := 2 // down
		if iface.AdminUp {
			status = 1 // up
		}
		descrOID := fmt.Sprintf("1.3.6.1.2.1.2.2.1.2.%d", iface.Index)
		adminOID := fmt.Sprintf("1.3.6.1.2.1.2.2.1.7.%d", iface.Index)
		operOID := fmt.Sprintf("1.3.6.1.2.1.2.2.1.8.%d", iface.Index)

		mib[descrOID] = gosnmp.SnmpPDU{Name: "." + descrOID, Type: gosnmp.OctetString, Value: iface.Name}
		mib[adminOID] = gosnmp.SnmpPDU{Name: "." + adminOID, Type: gosnmp.Integer, Value: status}
		mib[operOID] = gosnmp.SnmpPDU{Name: "." + operOID, Type: gosnmp.Integer, Value: status}
	}
	return mib
}

type iosSession struct {
	twin       *Twin
	host       string
	user       string
	osFamily   string
	privileged bool
	configMode bool
	curIface   string
	ftdExpert  bool
}

func (s *iosSession) Banner() string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(context.Background())
	s.twin.mu.Unlock()
	if st.SSH.Banner != "" {
		return st.SSH.Banner
	}
	switch s.osFamily {
	case OSFamilyIOSXE:
		return fmt.Sprintf("Cisco IOS XE %s (Simverse Twin %s)", s.host, s.twin.IP())
	case OSFamilyNXOS:
		return fmt.Sprintf("Cisco Nexus Operating System (NX-OS) Software\n%s (Simverse Twin %s)", s.host, s.twin.IP())
	case OSFamilyASA:
		return fmt.Sprintf("Cisco Adaptive Security Appliance %s (Simverse Twin %s)", s.host, s.twin.IP())
	case OSFamilyIOSXR:
		return fmt.Sprintf("Cisco IOS XR %s (Simverse Twin %s)", s.host, s.twin.IP())
	case OSFamilyFTD:
		// ssh_get_info2_cisco_firepower.static is_cisco_firepower() requires "Cisco Fire Linux OS" in post_login_buffer.
		return fmt.Sprintf("Copyright 2004-2024, Cisco and/or its affiliates. All rights reserved.\nCisco Fire Linux OS v%s (build %s)\n%s v%s (build %s)",
			st.effectiveVersion(), st.Build, st.Model, st.effectiveVersion(), st.Build)
	case OSFamilyViptela:
		return fmt.Sprintf("Welcome to Viptela CLI\n%s connected from %s using ssh", s.user, s.twin.IP())
	case OSFamilyISE:
		return fmt.Sprintf("Cisco Identity Services Engine (%s)", s.host)
	case OSFamilyAsyncOS:
		// ssh_get_info2_cisco_asyncos.static is_asyncos() requires "AsyncOS" in post_login_buffer.
		return fmt.Sprintf("Welcome to the %s (AsyncOS %s)", st.AsyncOSProduct, st.effectiveVersion())
	case OSFamilyWLC:
		return "Cisco Controller"
	default:
		return fmt.Sprintf("Cisco IOS %s (Simverse Switch Twin %s)", s.host, s.twin.IP())
	}
}

func (s *iosSession) Prompt() string {
	switch s.osFamily {
	case OSFamilyIOSXR:
		if s.curIface != "" {
			return fmt.Sprintf("RP/0/RP0/CPU0:%s(config-if)#", s.host)
		}
		if s.configMode {
			return fmt.Sprintf("RP/0/RP0/CPU0:%s(config)#", s.host)
		}
		return fmt.Sprintf("RP/0/RP0/CPU0:%s#", s.host)
	case OSFamilyFTD:
		if s.ftdExpert {
			return fmt.Sprintf("%s@%s:~$ ", s.user, s.host)
		}
		return "> "
	case OSFamilyViptela:
		return fmt.Sprintf("%s# ", s.host)
	case OSFamilyISE:
		return fmt.Sprintf("%s/admin# ", s.host)
	case OSFamilyAsyncOS:
		return fmt.Sprintf("%s> ", s.host)
	case OSFamilyWLC:
		// ssh_cisco_wlc_enumeration.nasl waits for "\n(Cisco Controller) >$"
		return "(Cisco Controller) >"
	default:
		if s.curIface != "" {
			return fmt.Sprintf("%s(config-if)#", s.host)
		}
		if s.configMode {
			return fmt.Sprintf("%s(config)#", s.host)
		}
		if s.privileged {
			return fmt.Sprintf("%s#", s.host)
		}
		return fmt.Sprintf("%s>", s.host)
	}
}

func (s *iosSession) Exec(ctx context.Context, line string) (string, bool) {
	stdout, stderr, _, exit := s.ExecDetailed(ctx, line)
	if stderr != "" {
		if stdout != "" {
			return stdout + "\n" + stderr, exit
		}
		return stderr, exit
	}
	return stdout, exit
}

// ExecDetailed implements sshserver.DetailedSessionHandler so unrecognized Cisco CLI commands
// write error diagnostics to stderr with a non-zero exit status on exec channels while still
// rendering inline on interactive PTY sessions.
func (s *iosSession) ExecDetailed(ctx context.Context, line string) (string, string, uint32, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", "", 0, false
	}

	// Non-IOS-style appliance CLIs (FTD, Viptela, ISE, AsyncOS, WLC)
	switch s.osFamily {
	case OSFamilyFTD:
		return s.execFTD(ctx, line)
	case OSFamilyViptela:
		return s.execViptela(ctx, line)
	case OSFamilyISE:
		return s.execISE(ctx, line)
	case OSFamilyAsyncOS:
		return s.execAsyncOS(ctx, line)
	case OSFamilyWLC:
		return s.execWLC(ctx, line)
	}

	// Standard Cisco IOS / IOS XE / NX-OS / ASA / IOS XR CLI
	// Strip Cisco CLI pipe filters (e.g., "show version | utility head -n 20") before command dispatch.
	if pipeIdx := strings.Index(line, "|"); pipeIdx > 0 {
		line = strings.TrimSpace(line[:pipeIdx])
	}
	resolved, errMsg := s.resolveIOSCommand(ctx, line)
	if errMsg != "" {
		return "", errMsg, 1, false
	}
	line = resolved
	lower := strings.ToLower(line)

	switch {
	case lower == "enable":
		s.privileged = true
		return "", "", 0, false
	case lower == "disable":
		s.curIface = ""
		s.configMode = false
		s.privileged = false
		return "", "", 0, false
	case lower == "end":
		s.curIface = ""
		s.configMode = false
		return "", "", 0, false
	case lower == "exit" || lower == "quit":
		if s.curIface != "" {
			s.curIface = ""
			return "", "", 0, false
		}
		if s.configMode {
			s.configMode = false
			return "", "", 0, false
		}
		return "Connection closed.", "", 0, true
	case lower == "configure terminal" || lower == "conf t":
		s.configMode = true
		return "Enter configuration commands, one per line. End with CNTL/Z.", "", 0, false
	case lower == "write memory" || lower == "wr":
		return "Building configuration...\n[OK]", "", 0, false
	case strings.HasPrefix(lower, "terminal ") || lower == "no terminal pager" || lower == "terminal pager 0":
		// Silent no-op for pager/width commands sent by operators and CLI clients.
		return "", "", 0, false
	case lower == "show version" || lower == "show version brief" || lower == "show ver":
		return s.renderShowVersion(ctx), "", 0, false
	case lower == "show inventory":
		return s.renderShowInventory(ctx), "", 0, false
	case lower == "show privilege":
		return "Current privilege level is 15", "", 0, false
	case lower == "show curpriv":
		return "Username : " + s.user + "\nCurrent privilege level : 15\nCurrent Mode/s : P_PRIV", "", 0, false
	case lower == "show ip interface brief":
		return s.renderShowIPInterfaceBrief(ctx), "", 0, false
	case lower == "show interface" || lower == "show interfaces":
		return s.renderShowInterfaces(ctx), "", 0, false
	case lower == "show access-lists":
		return s.renderShowAccessLists(ctx), "", 0, false
	case lower == "show running-config" || lower == "show running" || lower == "show running-config all" || lower == "show running all":
		return s.renderShowRunningConfig(ctx), "", 0, false
	case lower == "show install active":
		return s.renderShowInstallActive(ctx), "", 0, false
	case lower == "show platform":
		return s.renderShowPlatform(ctx), "", 0, false
	case lower == "show hardware":
		return s.renderShowVersion(ctx), "", 0, false
	case lower == "show idprom backplane" || lower == "show idprom chassis":
		return s.renderShowIDPROM(ctx), "", 0, false
	case lower == "show software authenticity running":
		return s.renderShowSoftwareAuthenticity(ctx), "", 0, false
	case lower == "show software version":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		return fmt.Sprintf("Software Version: %s", st.effectiveVersion()), "", 0, false
	case lower == "show vpn-sessiondb ratio protocol":
		return "Session Type: AnyConnect\nActive Sessions: 0\nPeak Sessions: 0", "", 0, false
	case strings.HasPrefix(lower, "interface "):
		target := strings.TrimSpace(line[len("interface "):])
		s.configMode = true
		s.curIface = target
		return "", "", 0, false
	case lower == "shutdown" && s.curIface != "":
		return s.setIfaceAdmin(ctx, s.curIface, false), "", 0, false
	case lower == "no shutdown" && s.curIface != "":
		return s.setIfaceAdmin(ctx, s.curIface, true), "", 0, false
	case strings.HasPrefix(lower, "description ") && s.curIface != "":
		desc := strings.TrimSpace(line[len("description "):])
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		for i := range st.Interfaces {
			if strings.EqualFold(st.Interfaces[i].Name, s.curIface) {
				st.Interfaces[i].Description = desc
			}
		}
		_ = s.twin.repo.Put(ctx, "state", "current", st)
		s.twin.mu.Unlock()
		return "", "", 0, false
	case strings.HasPrefix(lower, "deny ") || strings.HasPrefix(lower, "permit "):
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		st.ACLs = append(st.ACLs, line)
		_ = s.twin.repo.Put(ctx, "state", "current", st)
		s.twin.mu.Unlock()
		return "", "", 0, false
	default:
		return "", fmt.Sprintf("%% Invalid input detected: %s", line), 1, false
	}
}

func (s *iosSession) renderShowVersion(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	ver := st.effectiveVersion()
	prof := st.effectiveProfile()

	switch s.osFamily {
	case OSFamilyIOSXE:
		opMode := st.OperatingMode
		if opMode == "" {
			opMode = "Autonomous"
		}
		return strings.Join([]string{
			fmt.Sprintf("Cisco IOS XE Software, Version %s", ver),
			fmt.Sprintf("Cisco IOS Software [Cupertino], %s Software (%s), Version %s, RELEASE SOFTWARE (fc1)", prof.PlatformFamily, st.Image, ver),
			"Technical Support: http://www.cisco.com/techsupport",
			"Copyright (c) 1986-2024 by Cisco Systems, Inc.",
			"",
			fmt.Sprintf("%s uptime is 1 day, 4 hours, 12 minutes", st.Hostname),
			fmt.Sprintf("System image file is \"flash:%s.%s.SPA.bin\"", strings.ToLower(st.Image), ver),
			fmt.Sprintf("cisco %s (%s) processor with 1048576K/6147K bytes of memory.", st.Model, prof.CPU),
			fmt.Sprintf("Processor board ID %s", st.Serial),
			fmt.Sprintf("System Serial Number : %s", st.Serial),
			fmt.Sprintf("Router operating mode: %s", opMode),
			"Configuration register is 0x102",
		}, "\n")

	case OSFamilyNXOS:
		return strings.Join([]string{
			"Cisco Nexus Operating System (NX-OS) Software",
			"TAC support: http://www.cisco.com/tac",
			"Copyright (C) 2002-2024, Cisco and/or its affiliates.",
			"",
			"Software",
			"  BIOS: version 05.47",
			fmt.Sprintf("  NXOS: version %s", ver),
			fmt.Sprintf("  system: version %s", ver),
			fmt.Sprintf("  NXOS image file is: %s", st.Image),
			"",
			"Hardware",
			fmt.Sprintf("  cisco %s", prof.ChassisDescr),
			fmt.Sprintf("  %s with 16399900 kB of memory.", prof.CPU),
			fmt.Sprintf("  Processor Board ID %s", st.Serial),
			fmt.Sprintf("  Device name: %s", st.Hostname),
			"",
			"Kernel uptime is 1 day(s), 4 hour(s), 12 minute(s), 0 second(s)",
		}, "\n")

	case OSFamilyASA:
		// Note: cisco_asa_detect.nasl matches "Adaptive Security Appliance Software Version ([0-9.\-\(\)]+) " (requires a trailing space!)
		// and ssh_get_info2_cisco_asa.static extracts model from "Hardware:\s*(?:ASA\s*([^,]+?)?|(\w[^,]+))(?:,|\r\n|$)".
		hwModel := st.Model
		if strings.HasPrefix(hwModel, "ASA") && len(hwModel) > 3 && hwModel[3] >= '0' && hwModel[3] <= '9' {
			hwModel = "ASA " + hwModel[3:]
		}
		return strings.Join([]string{
			fmt.Sprintf("Cisco Adaptive Security Appliance Software Version %s <64-bit>", ver),
			"Firepower Extensible Operating System Version 2.12(0.498)",
			"Device Manager Version 7.18(1)152",
			"",
			fmt.Sprintf("System image file is \"disk0:/%s\"", st.Image),
			fmt.Sprintf("%s up 1 day 4 hours", st.Hostname),
			fmt.Sprintf("Hardware:   %s, 8192 MB RAM, CPU %s, 1 CPU (4 cores)", hwModel, prof.CPU),
			fmt.Sprintf("Serial Number: %s", st.Serial),
			"Licensed features for this platform:",
			"AnyConnect Premium Peers           : 250",
		}, "\n")

	case OSFamilyIOSXR:
		return strings.Join([]string{
			fmt.Sprintf("Cisco IOS XR Software, Version %s", ver),
			"Copyright (c) 2013-2024 by Cisco Systems, Inc.",
			"",
			fmt.Sprintf("System image file is \"bootflash:%s\"", st.Image),
			fmt.Sprintf("cisco %s (%s) processor with 16777216K bytes of memory.", st.Model, prof.CPU),
			fmt.Sprintf("%s uptime is 1 day, 4 hours, 12 minutes", st.Hostname),
		}, "\n")

	default:
		// Classic Cisco IOS — preserves "Cisco IOS Software, WS-C3850-24P" for complete_test.go
		// while matching every regex in cisco_ios_version.nasl (version, image, platform, feature set, model, serial).
		return strings.Join([]string{
			fmt.Sprintf("Cisco IOS Software, %s Software (%s), Version %s, RELEASE SOFTWARE (fc1)", st.Model, st.Image, ver),
			"Technical Support: http://www.cisco.com/techsupport",
			"Copyright (c) 1986-2024 by Cisco Systems, Inc.",
			fmt.Sprintf("%s uptime is 1 day, 4 hours", st.Hostname),
			"System image: flash:simverse-ios.bin",
			fmt.Sprintf("cisco %s (%s) processor with 524288K/6147K bytes of memory.", st.Model, prof.CPU),
			fmt.Sprintf("Processor board ID %s", st.Serial),
			"",
			"Device# PID                   SN",
			"-----------------------------------------",
			fmt.Sprintf("*1      %-21s %s", st.Model, st.Serial),
		}, "\n")
	}
}

func (s *iosSession) renderShowInventory(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	prof := st.effectiveProfile()

	if s.osFamily == OSFamilyASA {
		// Real Cisco ASA uses mixed-case "Name:" (matched by ssh_get_info2_cisco_asa.static).
		return fmt.Sprintf("Name: \"Chassis\", DESCR: \"%s\"\nPID: %s , VID: V01 , SN: %s",
			prof.ChassisDescr, st.Model, st.Serial)
	}
	name := "Chassis"
	if s.osFamily == OSFamilyIOSXR {
		name = "Rack 0"
	}
	return fmt.Sprintf("NAME: \"%s\", DESCR: \"%s\"\nPID: %s , VID: V01 , SN: %s",
		name, prof.ChassisDescr, st.Model, st.Serial)
}

func (s *iosSession) renderShowIPInterfaceBrief(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	var b strings.Builder
	b.WriteString("Interface                  IP-Address      OK? Method Status                Protocol\n")
	for _, iface := range st.Interfaces {
		status := "administratively down"
		proto := "down"
		if iface.AdminUp {
			status = "up"
			proto = "up"
		}
		fmt.Fprintf(&b, "%-26s %-15s YES manual %-21s %s\n", iface.Name, iface.IPAddress, status, proto)
	}
	return strings.TrimRight(b.String(), "\n")
}

func (s *iosSession) renderShowInterfaces(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	var b strings.Builder
	for _, iface := range st.Interfaces {
		state := "administratively down"
		proto := "down"
		if iface.AdminUp {
			state = "up"
			proto = "up"
		}
		mac := iface.MACAddress
		if mac == "" {
			mac = deterministicMAC(s.twin.id, iface.Index)
		}
		fmt.Fprintf(&b, "%s is %s, line protocol is %s\n", iface.Name, state, proto)
		fmt.Fprintf(&b, "  Hardware is Ethernet, address is %s (bia %s)\n", mac, mac)
		if iface.Description != "" {
			fmt.Fprintf(&b, "  Description: %s\n", iface.Description)
		}
		if iface.IPAddress != "" && iface.IPAddress != "unassigned" {
			fmt.Fprintf(&b, "  Internet address is %s/24\n", iface.IPAddress)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func (s *iosSession) renderShowAccessLists(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	var b strings.Builder
	b.WriteString("Extended IP access list SIMVERSE-ACL\n")
	for i, entry := range st.ACLs {
		fmt.Fprintf(&b, "    %d %s\n", (i+1)*10, entry)
	}
	return strings.TrimRight(b.String(), "\n")
}

func (s *iosSession) renderShowRunningConfig(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	var b strings.Builder
	fmt.Fprintf(&b, "hostname %s\n!\n", st.Hostname)
	for _, iface := range st.Interfaces {
		fmt.Fprintf(&b, "interface %s\n", iface.Name)
		if iface.Description != "" {
			fmt.Fprintf(&b, " description %s\n", iface.Description)
		}
		if iface.IPAddress != "" && iface.IPAddress != "unassigned" {
			mask := iface.SubnetMask
			if mask == "" {
				mask = "255.255.255.0"
			}
			fmt.Fprintf(&b, " ip address %s %s\n", iface.IPAddress, mask)
		}
		if !iface.AdminUp {
			b.WriteString(" shutdown\n")
		}
		b.WriteString("!\n")
	}
	b.WriteString("end")
	return b.String()
}

func (s *iosSession) renderShowInstallActive(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	if s.osFamily == OSFamilyIOSXR {
		return fmt.Sprintf("Active Packages:\n    %s-%s", st.Image, st.effectiveVersion())
	}
	return fmt.Sprintf("Boot Images:\n    NXOS Image: %s\nActive Packages:\n    none", st.Image)
}

func (s *iosSession) renderShowPlatform(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	if s.osFamily == OSFamilyIOSXR {
		return strings.Join([]string{
			"Node            Type                      State            Config State",
			"-----------------------------------------------------------------------------",
			fmt.Sprintf("0/RP0/CPU0      %s-RP-SE(Active)    IOS XR RUN       PWR,NSHUT,MON", st.Model),
			"0/0/CPU0        A9K-36x10GE-TR            IOS XR RUN       PWR,NSHUT,MON",
		}, "\n")
	}
	return fmt.Sprintf("Chassis type: %s\nSlot 0: %s (ok, active)", st.Model, st.Model)
}

func (s *iosSession) renderShowIDPROM(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	return fmt.Sprintf("IDPROM for chassis:\n  Product Number (PID) = %s\n  Serial Number        = %s", st.Model, st.Serial)
}

func (s *iosSession) renderShowSoftwareAuthenticity(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	return fmt.Sprintf("PACKAGE %s.%s.SPA.bin\n  Image type          : Production\n  Signer Information  : CiscoSystems", strings.ToLower(st.Image), st.effectiveVersion())
}

// -----------------------------------------------------------------------------
// Firepower Threat Defense (FTD) CLI
// -----------------------------------------------------------------------------

func (s *iosSession) execFTD(ctx context.Context, line string) (string, string, uint32, bool) {
	lower := strings.ToLower(strings.TrimSpace(line))
	if s.ftdExpert {
		switch {
		case lower == "exit" || lower == "logout":
			s.ftdExpert = false
			return "", "", 0, false
		case strings.HasPrefix(lower, "uname"):
			if strings.Contains(lower, "-r") && !strings.Contains(lower, "-a") {
				return "5.4.181-ftd", "", 0, false
			}
			return fmt.Sprintf("Linux %s 5.4.181-ftd #1 SMP x86_64 GNU/Linux", s.host), "", 0, false
		case lower == "id":
			return fmt.Sprintf("uid=1000(%s) gid=1000(%s) groups=1000(%s)", s.user, s.user, s.user), "", 0, false
		case lower == "cat /etc/sf/ims.conf":
			s.twin.mu.Lock()
			st := s.twin.loadStateLocked(ctx)
			s.twin.mu.Unlock()
			return fmt.Sprintf("MODEL=%s\nVERSION=%s\nBUILD=%s", st.Model, st.effectiveVersion(), st.Build), "", 0, false
		default:
			cmdName := strings.Fields(line)[0]
			return "", fmt.Sprintf("sh: %s: command not found", cmdName), 127, false
		}
	}

	switch {
	case lower == "exit" || lower == "quit" || lower == "logout":
		return "Connection closed.", "", 0, true
	case lower == "expert":
		s.ftdExpert = true
		return "", "", 0, false
	case lower == "show version":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		return strings.Join([]string{
			fmt.Sprintf("-----------------------[ %s ]-----------------------", st.Hostname),
			fmt.Sprintf("Model                     : %s (77) Version %s (Build %s)", st.Model, st.effectiveVersion(), st.Build),
			fmt.Sprintf("UUID                      : %s", deterministicUUID(s.twin.id)),
			"Rules update version      : 2024-09-12-001-vrt",
			"LSP version               : lsp-rel-20240912-1357",
			"VDB version               : 382",
			"----------------------------------------------------",
		}, "\n"), "", 0, false
	case lower == "show managers":
		return "Managed locally.", "", 0, false
	case lower == "show network":
		return fmt.Sprintf("===============[ System Information ]===============\nHostname                  : %s\nManagement IPv4           : %s\n", s.host, s.twin.IP()), "", 0, false
	case lower == "show inventory":
		return s.renderShowInventory(ctx), "", 0, false
	default:
		return "", fmt.Sprintf("Syntax error: Illegal command line: %s", line), 1, false
	}
}

// -----------------------------------------------------------------------------
// Cisco SD-WAN / Viptela CLI
// -----------------------------------------------------------------------------

func (s *iosSession) execViptela(ctx context.Context, line string) (string, string, uint32, bool) {
	// Viptela CLI clients may prepend "paginate false;" to commands.
	trimmed := strings.TrimSpace(line)
	if strings.Contains(trimmed, ";") {
		parts := strings.Split(trimmed, ";")
		var outs, errs []string
		var lastCode uint32
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" || strings.EqualFold(p, "paginate false") {
				continue
			}
			out, errOut, code, exit := s.execViptela(ctx, p)
			if out != "" {
				outs = append(outs, out)
			}
			if errOut != "" {
				errs = append(errs, errOut)
			}
			lastCode = code
			if exit {
				return strings.Join(outs, "\n"), strings.Join(errs, "\n"), lastCode, true
			}
		}
		return strings.Join(outs, "\n"), strings.Join(errs, "\n"), lastCode, false
	}

	lower := strings.ToLower(trimmed)
	switch {
	case lower == "exit" || lower == "quit":
		return "Connection closed.", "", 0, true
	case lower == "paginate false" || lower == "paginate true":
		return "", "", 0, false
	case lower == "show system status" || lower == "show version":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		vtype := st.ViptelaType
		if vtype == "" {
			vtype = "vedge"
		}
		return strings.Join([]string{
			fmt.Sprintf("Viptela (tm) %s Operating System Software", vtype),
			"Copyright (c) 2013-2024 by Viptela, Inc.",
			"Controller Compatibility:",
			fmt.Sprintf("Version: %s", st.effectiveVersion()),
			fmt.Sprintf("Build: %s", st.Build),
			"",
			"System logging to host  is disabled",
			"System logging to disk is enabled",
			"",
			"System state:            GREEN. All daemons up",
			fmt.Sprintf("Personality:             %s", vtype),
			fmt.Sprintf("Model name:              %s", st.Model),
			"Services:                None",
			"vManaged:                true",
			"Commit pending:          false",
			"Configuration template:  simverse-sdwan",
			fmt.Sprintf("Chassis serial number:   %s", st.Serial),
		}, "\n"), "", 0, false
	case lower == "show interface" || lower == "show ip interface brief":
		return s.renderShowIPInterfaceBrief(ctx), "", 0, false
	default:
		return "", fmt.Sprintf("syntax error: unknown command %s", trimmed), 1, false
	}
}

// -----------------------------------------------------------------------------
// Cisco Identity Services Engine (ADE-OS) CLI
// -----------------------------------------------------------------------------

func (s *iosSession) execISE(ctx context.Context, line string) (string, string, uint32, bool) {
	lower := strings.ToLower(strings.TrimSpace(line))
	switch {
	case lower == "exit" || lower == "quit":
		return "Connection closed.", "", 0, true
	case strings.HasPrefix(lower, "terminal "):
		return "", "", 0, false
	case lower == "show version" || lower == "show version history":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		build := st.Build
		if build == "" {
			build = "3.2.0.214"
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Cisco Application Deployment Engine OS Release: 3.2\n")
		fmt.Fprintf(&b, "ADE-OS Build Version: %s\n", build)
		fmt.Fprintf(&b, "ADE-OS System Architecture: x86_64\n\n")
		fmt.Fprintf(&b, "Copyright (c) 2009-2024 by Cisco Systems, Inc.\n")
		fmt.Fprintf(&b, "All rights reserved.\n\n")
		fmt.Fprintf(&b, "Cisco Identity Services Engine\n")
		fmt.Fprintf(&b, "---------------------------------------------\n")
		fmt.Fprintf(&b, "Version      : %s\n", st.effectiveVersion())
		fmt.Fprintf(&b, "Build Date   : Fri Mar 15 10:12:00 2024\n")
		fmt.Fprintf(&b, "Install Date : Mon Apr 01 08:00:00 2024\n")
		for _, patch := range st.Patches {
			p := strings.TrimSpace(patch)
			if p == "" {
				continue
			}
			fmt.Fprintf(&b, "\nCisco Identity Services Engine Patch\n")
			fmt.Fprintf(&b, "---------------------------------------------\n")
			fmt.Fprintf(&b, "Version      : %s\n", p)
			fmt.Fprintf(&b, "Install Date : Mon May 06 14:22:10 2024\n")
		}
		return strings.TrimRight(b.String(), "\n"), "", 0, false
	case lower == "show inventory":
		return s.renderShowInventory(ctx), "", 0, false
	case lower == "show interface" || lower == "show ip interface brief":
		return s.renderShowIPInterfaceBrief(ctx), "", 0, false
	default:
		return "", fmt.Sprintf("%% invalid command detected: %s", line), 1, false
	}
}

// -----------------------------------------------------------------------------
// Cisco AsyncOS (ESA / WSA / SMA) CLI
// -----------------------------------------------------------------------------

func (s *iosSession) execAsyncOS(ctx context.Context, line string) (string, string, uint32, bool) {
	lower := strings.ToLower(strings.TrimSpace(line))
	switch {
	case lower == "exit" || lower == "quit":
		return "Connection closed.", "", 0, true
	case lower == "version":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		return strings.Join([]string{
			fmt.Sprintf("Product: %s", st.AsyncOSProduct),
			fmt.Sprintf("Model: %s", st.Model),
			fmt.Sprintf("Version: %s", st.effectiveVersion()),
			"Build Date: 2024-06-18",
			"Install Date: 2024-07-01",
			fmt.Sprintf("Serial #: %s", st.Serial),
		}, "\n"), "", 0, false
	case lower == "status":
		return fmt.Sprintf("System Status: Online (%s)", s.host), "", 0, false
	default:
		return "", fmt.Sprintf("Unknown command: %s", line), 1, false
	}
}

// -----------------------------------------------------------------------------
// Cisco Wireless LAN Controller (AireOS) CLI
// -----------------------------------------------------------------------------

func (s *iosSession) execWLC(ctx context.Context, line string) (string, string, uint32, bool) {
	lower := strings.ToLower(strings.TrimSpace(line))
	switch {
	case lower == "logout" || lower == "exit" || lower == "quit":
		return "Connection closed.", "", 0, true
	case lower == "config paging disable" || lower == "config paging enable":
		return "", "", 0, false
	case lower == "show sysinfo":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		return strings.Join([]string{
			"Manufacturer's Name.............................. Cisco Systems Inc.",
			"Product Name..................................... Cisco Controller",
			fmt.Sprintf("Product Version.................................. %s", st.effectiveVersion()),
			fmt.Sprintf("Build Info....................................... %s", st.Build),
			fmt.Sprintf("System Name...................................... %s", st.Hostname),
			fmt.Sprintf("Machine Model.................................... %s", st.Model),
		}, "\n"), "", 0, false
	case lower == "show inventory":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		prof := st.effectiveProfile()
		return strings.Join([]string{
			fmt.Sprintf("NAME: \"Chassis\" , DESCR: \"%s\"", prof.ChassisDescr),
			fmt.Sprintf("PID: %s,  VID: V01,  SN: %s", st.Model, st.Serial),
			fmt.Sprintf("Machine Model.................................... %s", st.Model),
		}, "\n"), "", 0, false
	case lower == "show run-config" || lower == "show running-config":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		prof := st.effectiveProfile()
		return strings.Join([]string{
			"System Inventory",
			fmt.Sprintf("NAME: \"Chassis\" , DESCR: \"%s\"", prof.ChassisDescr),
			fmt.Sprintf("PID: %s,  VID: V01,  SN: %s", st.Model, st.Serial),
			"Product Name..................................... Cisco Controller",
			fmt.Sprintf("Product Version.................................. %s", st.effectiveVersion()),
			fmt.Sprintf("Build Info....................................... %s", st.Build),
			fmt.Sprintf("Machine Model.................................... %s", st.Model),
			fmt.Sprintf("System Name...................................... %s", st.Hostname),
		}, "\n"), "", 0, false
	default:
		return "", "Incorrect usage. Use the '?' or <TAB> key to list commands.", 1, false
	}
}

func (s *iosSession) setIfaceAdmin(ctx context.Context, name string, up bool) string {
	s.twin.mu.Lock()
	defer s.twin.mu.Unlock()
	st := s.twin.loadStateLocked(ctx)
	for i := range st.Interfaces {
		if strings.EqualFold(st.Interfaces[i].Name, name) {
			st.Interfaces[i].AdminUp = up
			_ = s.twin.repo.Put(ctx, "state", "current", st)
			if up {
				return fmt.Sprintf("%%LINK-3-UPDOWN: Interface %s, changed state to up", st.Interfaces[i].Name)
			}
			return fmt.Sprintf("%%LINK-5-CHANGED: Interface %s, changed state to administratively down", st.Interfaces[i].Name)
		}
	}
	return fmt.Sprintf("%% Interface %s not found", name)
}

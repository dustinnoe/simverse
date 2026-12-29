package juniper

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
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/snmpserver"
	"github.com/dustinnoe/simverse/internal/sshserver"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/gosnmp/gosnmp"
	"golang.org/x/crypto/ssh"
)

// Twin simulates Juniper Networks Junos OS platforms (SRX firewalls, MX routers,
// EX and QFX switches) across SSH CLI, HTTPS J-Web management UI, and SNMPv1/v2c.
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

// New creates a Juniper Junos OS device twin backed by the shared SQLite store.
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
func (t *Twin) Vendor() string      { return "juniper" }
func (t *Twin) IP() netip.Addr      { return t.ip }
func (t *Twin) Hostname() string    { return t.hostname }
func (t *Twin) Protocols() []string { return []string{"https", "ssh", "snmp"} }

// SetServiceChangeHook registers a callback invoked when Seed or Reset alters listeners.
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
			cert, err := generateJuniperCert(st, t.ip)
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

func generateJuniperCert(st DeviceState, ip netip.Addr) (*tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate juniper key: %w", err)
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
			Locality:           []string{"Sunnyvale"},
			Organization:       []string{"Juniper Networks, Inc."},
			OrganizationalUnit: []string{"Junos"},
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
		return nil, fmt.Errorf("create juniper cert: %w", err)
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
	if st.FRUModel == "" {
		st.FRUModel = p.FRUModel
	}
	if st.ChassisDesc == "" {
		st.ChassisDesc = p.ChassisDesc
	}
	if st.Version == "" {
		st.Version = p.DefaultVersion
	}
	if st.BuildDate == "" {
		st.BuildDate = p.BuildDate
	}
	if st.BuildTimestamp == "" {
		st.BuildTimestamp = p.BuildTimestamp
	}
	if st.Serial == "" {
		st.Serial = deterministicSerial(t.id, p.SerialPrefix)
	}
	if st.PartNumber == "" {
		st.PartNumber = p.PartNumber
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
		st.Model = strings.ToLower(strings.TrimSpace(seed.Model))
		st.FRUModel = strings.ToUpper(strings.TrimSpace(seed.Model))
		st.ChassisDesc = fmt.Sprintf("Juniper %s Internet Router", st.FRUModel)
	}
	if seed.Version != "" {
		st.Version = strings.TrimSpace(seed.Version)
	}
	if seed.BuildDate != "" {
		st.BuildDate = strings.TrimSpace(seed.BuildDate)
		st.BuildTimestamp = st.BuildDate + " 08:00:00 UTC"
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
			if iface.Physical == "" {
				iface.Physical = strings.SplitN(iface.Name, ".", 2)[0]
			}
			if iface.MACAddress == "" {
				iface.MACAddress = deterministicMAC(t.id, iface.Index)
			}
			ifaces[i] = iface
		}
		st.Interfaces = ifaces
	}
	if len(seed.SecurityPolicies) > 0 {
		st.SecurityPolicies = append([]SecurityPolicy(nil), seed.SecurityPolicies...)
	}
	if len(seed.StaticRoutes) > 0 {
		st.StaticRoutes = append([]StaticRoute(nil), seed.StaticRoutes...)
	}
	if seed.SSH != nil && seed.SSH.ServerVersion != "" {
		st.SSH.ServerVersion = seed.SSH.ServerVersion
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
// HTTPS J-Web Management UI
// -----------------------------------------------------------------------------

func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch path {
	case "/":
		t.handleJWebRoot(w, r)
	case "/login", "/index.php":
		t.handleJWebLogin(w, r)
	case "/status", "/healthz":
		t.handleStatusJSON(w, r)
	default:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`<!DOCTYPE html>
<html><head><title>404 Not Found</title></head>
<body><h1>404 Not Found</h1><p>The requested resource was not found on this server.</p></body></html>`))
	}
}

func (t *Twin) handleJWebRoot(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Juniper Web Device Manager - %s</title>
</head>
<body>
  <div class="jweb-title uppercase">Juniper Web Device Manager - %s</div>
  <p>Juniper Networks, Inc. (<a href="https://www.juniper.net">juniper.net</a>)</p>
  <form method="post" action="/login">
    <input type="text" name="username" placeholder="Username" />
    <input type="password" name="password" placeholder="Password" />
    <button type="submit">Log In</button>
  </form>
</body>
</html>`, st.FRUModel, st.FRUModel)
}

func (t *Twin) handleJWebLogin(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Log In - Juniper Web Device Manager</title>
</head>
<body>
  <div class="jweb-title uppercase">Juniper Web Device Manager - %s</div>
  <p>Hostname: %s | Juniper Networks</p>
  <form method="post" action="/login">
    <input type="text" name="username" />
    <input type="password" name="password" />
    <button type="submit">Log In</button>
  </form>
</body>
</html>`, st.FRUModel, st.Hostname)
}

func (t *Twin) handleStatusJSON(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":             t.id,
		"vendor":         "juniper",
		"profile":        st.Profile,
		"product_family": st.effectiveFamily(),
		"model":          st.FRUModel,
		"version":        st.effectiveVersion(),
		"hostname":       st.Hostname,
		"serial":         st.Serial,
	})
}

// -----------------------------------------------------------------------------
// SNMPv1/v2c (MIB-II + ENTITY-MIB + JUNIPER-MIB)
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
		"1.3.6.1.2.1.47.1.1.1.1.2.1":  {Type: gosnmp.OctetString, Value: st.ChassisDesc},
		"1.3.6.1.2.1.47.1.1.1.1.10.1": {Type: gosnmp.OctetString, Value: st.effectiveVersion()},
		"1.3.6.1.2.1.47.1.1.1.1.11.1": {Type: gosnmp.OctetString, Value: st.Serial},
		"1.3.6.1.2.1.47.1.1.1.1.13.1": {Type: gosnmp.OctetString, Value: st.FRUModel},

		// JUNIPER-MIB (1.3.6.1.4.1.2636.3.1)
		"1.3.6.1.4.1.2636.3.1.2.0": {Type: gosnmp.OctetString, Value: st.ChassisDesc}, // jnxBoxDescr
		"1.3.6.1.4.1.2636.3.1.3.0": {Type: gosnmp.OctetString, Value: st.Serial},      // jnxBoxSerialNo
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
// SSH CLI (Junos OS)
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
		return &junosSession{
			twin: t,
			user: user,
			host: st.Hostname,
			ver:  st.effectiveVersion(),
			ts:   st.effectiveBuildTimestamp(),
		}
	})
}

type junosSession struct {
	twin       *Twin
	user       string
	host       string
	ver        string
	ts         string
	configMode bool
	editPath   string
	pendingSet []string
}

func (s *junosSession) Banner() string {
	return fmt.Sprintf("--- JUNOS %s built %s", s.ver, s.ts)
}

func (s *junosSession) Prompt() string {
	if s.configMode {
		if s.editPath != "" {
			return fmt.Sprintf("[edit %s]\n%s@%s# ", s.editPath, s.user, s.host)
		}
		return fmt.Sprintf("[edit]\n%s@%s# ", s.user, s.host)
	}
	return fmt.Sprintf("%s@%s> ", s.user, s.host)
}

func (s *junosSession) Exec(ctx context.Context, line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", false
	}

	// Parse Junos CLI display/filter pipes: `| no-more`, `| display set`, `| match <pat>`, `| count`
	baseCmd, pipes := splitJunosPipes(trimmed)
	displaySet := false
	matchPat := ""
	countOnly := false
	for _, p := range pipes {
		lp := strings.ToLower(strings.TrimSpace(p))
		switch {
		case lp == "no-more":
			// Pagination is already disabled in simulation output.
		case lp == "display set":
			displaySet = true
		case lp == "count":
			countOnly = true
		case strings.HasPrefix(lp, "match "):
			matchPat = strings.Trim(strings.TrimSpace(p[6:]), `"'`)
		}
	}

	out, exit := s.execBase(ctx, strings.TrimSpace(baseCmd), displaySet)
	if matchPat != "" && out != "" {
		out = filterJunosMatch(out, matchPat)
	}
	if countOnly {
		if out == "" {
			return "Count: 0 lines", exit
		}
		return fmt.Sprintf("Count: %d lines", len(strings.Split(strings.TrimRight(out, "\n"), "\n"))), exit
	}
	return out, exit
}

func splitJunosPipes(line string) (string, []string) {
	var parts []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			cur.WriteByte(c)
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			cur.WriteByte(c)
			continue
		}
		if c == '|' {
			parts = append(parts, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	parts = append(parts, strings.TrimSpace(cur.String()))
	if len(parts) <= 1 {
		return parts[0], nil
	}
	return parts[0], parts[1:]
}

func filterJunosMatch(text, pat string) string {
	re, err := regexp.Compile(pat)
	var out []string
	for _, ln := range strings.Split(text, "\n") {
		if err == nil {
			if re.MatchString(ln) {
				out = append(out, ln)
			}
		} else if strings.Contains(ln, pat) {
			out = append(out, ln)
		}
	}
	return strings.Join(out, "\n")
}

func (s *junosSession) execBase(ctx context.Context, cmd string, displaySet bool) (string, bool) {
	low := strings.ToLower(cmd)
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return "", false
	}

	// Configuration mode commands
	if s.configMode {
		switch {
		case low == "exit" || low == "quit":
			if s.editPath != "" {
				s.editPath = ""
				return "", false
			}
			s.configMode = false
			s.pendingSet = nil
			return "Exiting configuration mode", false
		case low == "top":
			s.editPath = ""
			return "", false
		case strings.HasPrefix(low, "edit "):
			s.editPath = strings.TrimSpace(cmd[5:])
			return "", false
		case strings.HasPrefix(low, "set "):
			stmt := strings.TrimSpace(cmd[4:])
			if s.editPath != "" {
				stmt = s.editPath + " " + stmt
			}
			s.pendingSet = append(s.pendingSet, "set "+stmt)
			return "", false
		case low == "commit" || low == "commit and-quit":
			s.applyPendingCommit(ctx)
			msg := "commit complete"
			if low == "commit and-quit" {
				s.configMode = false
				s.editPath = ""
				msg += "\nExiting configuration mode"
			}
			return msg, false
		case low == "show" || strings.HasPrefix(low, "show "):
			return s.renderConfiguration(ctx, displaySet), false
		case strings.HasPrefix(low, "run "):
			return s.execOperational(ctx, strings.TrimSpace(cmd[4:]), displaySet)
		default:
			return "syntax error, expecting <command>.", false
		}
	}

	return s.execOperational(ctx, cmd, displaySet)
}

func (s *junosSession) applyPendingCommit(ctx context.Context) {
	if len(s.pendingSet) == 0 {
		return
	}
	s.twin.mu.Lock()
	defer s.twin.mu.Unlock()
	st := s.twin.loadStateLocked(ctx)
	for _, stmt := range s.pendingSet {
		st.ExtraSetLines = append(st.ExtraSetLines, stmt)
		fields := strings.Fields(stmt)
		// Handle `set system host-name <name>`
		if len(fields) >= 4 && strings.EqualFold(fields[1], "system") && strings.EqualFold(fields[2], "host-name") {
			st.Hostname = strings.Trim(fields[3], `"'`)
			s.host = st.Hostname
		}
	}
	s.pendingSet = nil
	_ = s.twin.repo.Put(ctx, "state", "current", st)
}

func (s *junosSession) execOperational(ctx context.Context, cmd string, displaySet bool) (string, bool) {
	low := strings.ToLower(strings.TrimSpace(cmd))
	switch {
	case low == "exit" || low == "quit":
		return "", true
	case low == "configure" || low == "edit":
		s.configMode = true
		s.editPath = ""
		return "Entering configuration mode", false
	case low == "set cli screen-length 0" || strings.HasPrefix(low, "set cli "):
		return "Screen length set to 0", false
	case low == "show version" || low == "show version detail" || low == "show version local detail" || strings.HasPrefix(low, "show version "):
		return s.renderShowVersion(ctx), false
	case low == "show chassis hardware" || low == "show chassis hardware extensive" || low == "show chassis hardware detail" || strings.HasPrefix(low, "show chassis hardware"):
		return s.renderChassisHardware(ctx), false
	case low == "show chassis routing-engine" || strings.HasPrefix(low, "show chassis routing-engine"):
		return s.renderRoutingEngine(ctx), false
	case low == "show chassis alarms" || low == "show system alarms":
		return "No alarms currently active", false
	case low == "show system uptime":
		return s.renderSystemUptime(ctx), false
	case low == "show system users":
		return fmt.Sprintf(" 1:00PM  up 1 day,  2:14, 1 user, load averages: 0.14, 0.12, 0.10\nUSER     TTY      FROM                              LOGIN@  IDLE WHAT\n%s    pts/0    10.10.254.3                      12:55PM     - -cli (cli)", s.user), false
	case low == "show interface" || low == "show interfaces" || low == "show interfaces detail":
		return s.renderInterfacesDetail(ctx), false
	case low == "show interfaces terse" || low == "show interface terse":
		return s.renderInterfacesTerse(ctx), false
	case low == "show route" || strings.HasPrefix(low, "show route "):
		return s.renderRoutes(ctx), false
	case low == "show configuration" || strings.HasPrefix(low, "show configuration "):
		return s.renderConfiguration(ctx, displaySet), false
	case low == "show security zones" || strings.HasPrefix(low, "show security zones"):
		return s.renderSecurityZones(ctx), false
	case low == "show security policies" || strings.HasPrefix(low, "show security policies"):
		return s.renderSecurityPolicies(ctx), false
	case low == "show snmp statistics":
		return "SNMP statistics:\n  Input:\n    Packets: 42, Bad versions: 0, Bad community names: 0\n  Output:\n    Packets: 42, Too bigs: 0, No such names: 0", false
	case low == "help" || low == "?":
		return "Operational commands: show version [detail], show chassis hardware [extensive], show chassis routing-engine, show interfaces [terse], show route, show configuration [| display set], show security zones, show security policies, configure, exit", false
	default:
		return "unknown command.", false
	}
}

func (s *junosSession) renderShowVersion(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	ver := st.effectiveVersion()
	ts := st.effectiveBuildTimestamp()
	compactDate := strings.ReplaceAll(st.effectiveBuildDate(), "-", "")

	suiteLine := fmt.Sprintf("JUNOS Software Release [%s]", ver)
	if st.effectiveFamily() == FamilyEX || st.effectiveFamily() == FamilyQFX {
		suiteLine = fmt.Sprintf("JUNOS EX  Software Suite [%s]", ver)
	}

	lines := []string{
		fmt.Sprintf("Hostname: %s", st.Hostname),
		fmt.Sprintf("Model: %s", st.Model),
		fmt.Sprintf("Junos: %s", ver),
		fmt.Sprintf("JUNOS OS Kernel 64-bit  [%s.081244_builder_stable_12]", compactDate),
		fmt.Sprintf("JUNOS OS libs [%s.081244_builder_stable_12]", compactDate),
		suiteLine,
		fmt.Sprintf("JUNOS Base OS Software Suite [%s]", ver),
		fmt.Sprintf("JUNOS Kernel Software Suite [%s]", ver),
		fmt.Sprintf("JUNOS Routing Software Suite [%s]", ver),
		fmt.Sprintf("JUNOS Platform Software Suite [%s]", ver),
		fmt.Sprintf("JUNOS Web Management Platform Package [%s]", ver),
		fmt.Sprintf("KERNEL %s built by builder on %s", ver, ts),
		fmt.Sprintf("MGD release %s built by builder on %s", ver, ts),
	}
	return strings.Join(lines, "\n")
}

func (s *junosSession) renderChassisHardware(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	return strings.Join([]string{
		"Hardware inventory:",
		"Item             Version  Part number  Serial number     Description",
		fmt.Sprintf("Chassis                                %-17s %s", st.Serial, st.FRUModel),
		fmt.Sprintf("  FRU Model Number: %s", st.FRUModel),
		fmt.Sprintf("Midplane         REV 12   %-12s %-17s %s", st.PartNumber, st.Serial, st.FRUModel),
		fmt.Sprintf("Routing Engine 0          BUILTIN      BUILTIN           RE-%s", st.FRUModel),
		fmt.Sprintf("FPC 0            REV 08   %-12s %-17s FPC", st.PartNumber, st.Serial),
		"  PIC 0                   BUILTIN      BUILTIN           Built-in Ethernet Ports",
		"Power Supply 0   REV 04   740-061234   1GA12345678       JPSU-650W-AC",
	}, "\n")
}

func (s *junosSession) renderRoutingEngine(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	p := st.effectiveProfile()
	mem := p.MemoryMB
	if mem == 0 {
		mem = 4096
	}
	startStr := s.twin.startedAt.Format("2006-01-02 15:04:05 UTC")
	uptime := time.Since(s.twin.startedAt).Round(time.Second)

	return strings.Join([]string{
		"Routing Engine status:",
		"  Slot 0:",
		"    Current state                  Master",
		"    Temperature                 36 degrees C / 96 degrees F",
		"    CPU temperature             41 degrees C / 105 degrees F",
		fmt.Sprintf("    DRAM                      %d MB", mem),
		"    Memory utilization          26 percent",
		"    CPU utilization:",
		"      User                       3 percent",
		"      Background                 0 percent",
		"      Kernel                     2 percent",
		"      Interrupt                  1 percent",
		"      Idle                      94 percent",
		fmt.Sprintf("    Model                          RE-%s", st.FRUModel),
		fmt.Sprintf("    Serial ID                      %s", st.Serial),
		fmt.Sprintf("    Start time                     %s", startStr),
		fmt.Sprintf("    Uptime                         %s", uptime),
		"    Last reboot reason             0x1:power cycle/failure",
		"    Load averages:                 1 minute   5 minute  15 minute",
		"                                       0.12       0.10       0.09",
	}, "\n")
}

func (s *junosSession) renderSystemUptime(ctx context.Context) string {
	now := time.Now().UTC()
	return fmt.Sprintf("Current time: %s\nTime Source:  NTP CLOCK\nSystem booted: %s (%s ago)",
		now.Format("2006-01-02 15:04:05 UTC"),
		s.twin.startedAt.Format("2006-01-02 15:04:05 UTC"),
		time.Since(s.twin.startedAt).Round(time.Second))
}

func (s *junosSession) renderInterfacesDetail(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var b strings.Builder
	for _, iface := range st.Interfaces {
		admin := "Enabled"
		if !iface.AdminUp {
			admin = "Administratively down"
		}
		link := "Up"
		if !iface.OperUp {
			link = "Down"
		}
		fmt.Fprintf(&b, "Physical interface: %s, %s, Physical link is %s\n", iface.Physical, admin, link)
		fmt.Fprintf(&b, "  Interface index: %d, SNMP ifIndex: %d\n", iface.Index+127, iface.Index)
		if iface.Description != "" {
			fmt.Fprintf(&b, "  Description: %s\n", iface.Description)
		}
		fmt.Fprintf(&b, "  Link-level type: Ethernet, MTU: 1514, Speed: 1000mbps\n")
		fmt.Fprintf(&b, "  Current address: %s, Hardware address: %s\n", iface.MACAddress, iface.MACAddress)
		fmt.Fprintf(&b, "  Logical interface %s (Index %d) (SNMP ifIndex %d)\n", iface.Name, iface.Index+320, iface.Index+500)
		if iface.IPAddress != "" {
			plen := iface.PrefixLen
			if plen == 0 {
				plen = 24
			}
			fmt.Fprintf(&b, "    Protocol inet, MTU: 1500\n")
			fmt.Fprintf(&b, "      Flags: Sendbcast-pkt-to-re\n")
			fmt.Fprintf(&b, "      Addresses, Flags: Is-Preferred Is-Primary\n")
			fmt.Fprintf(&b, "        Local: %s/%d\n", iface.IPAddress, plen)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func (s *junosSession) renderInterfacesTerse(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var b strings.Builder
	b.WriteString("Interface               Admin Link Proto    Local                 Remote\n")
	for _, iface := range st.Interfaces {
		adm := "up"
		if !iface.AdminUp {
			adm = "down"
		}
		lnk := "up"
		if !iface.OperUp {
			lnk = "down"
		}
		proto := "eth-switch"
		local := ""
		if iface.IPAddress != "" {
			proto = "inet"
			plen := iface.PrefixLen
			if plen == 0 {
				plen = 24
			}
			local = fmt.Sprintf("%s/%d", iface.IPAddress, plen)
		}
		fmt.Fprintf(&b, "%-23s %-5s %-4s %-8s %s\n", iface.Name, adm, lnk, proto, local)
	}
	return strings.TrimRight(b.String(), "\n")
}

func (s *junosSession) renderRoutes(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var b strings.Builder
	b.WriteString("inet.0: 4 destinations, 4 routes (4 active, 0 holddown, 0 hidden)\n")
	b.WriteString("+ = Active Route, - = Last Active, * = Both\n\n")
	for _, rt := range st.StaticRoutes {
		fmt.Fprintf(&b, "%-18s *[Static/5] 1d 02:14:00\n                    >  to %s via %s\n", rt.Destination, rt.NextHop, rt.Interface)
	}
	for _, iface := range st.Interfaces {
		if iface.IPAddress != "" {
			plen := iface.PrefixLen
			if plen == 0 {
				plen = 24
			}
			fmt.Fprintf(&b, "%s/%-10d *[Local/0] 1d 02:14:00\n                       Local via %s\n", iface.IPAddress, plen, iface.Name)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func (s *junosSession) renderConfiguration(ctx context.Context, displaySet bool) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	if displaySet {
		lines := []string{
			fmt.Sprintf("set version %s", st.effectiveVersion()),
			fmt.Sprintf("set system host-name %s", st.Hostname),
			"set system services ssh protocol-version v2",
			"set system services web-management https system-generated-certificate",
			fmt.Sprintf("set snmp community %s authorization read-only", st.effectiveCommunity()),
		}
		for _, iface := range st.Interfaces {
			if iface.Description != "" {
				lines = append(lines, fmt.Sprintf("set interfaces %s description \"%s\"", iface.Physical, iface.Description))
			}
			if iface.IPAddress != "" {
				plen := iface.PrefixLen
				if plen == 0 {
					plen = 24
				}
				lines = append(lines, fmt.Sprintf("set interfaces %s unit 0 family inet address %s/%d", iface.Physical, iface.IPAddress, plen))
			}
		}
		for _, rt := range st.StaticRoutes {
			lines = append(lines, fmt.Sprintf("set routing-options static route %s next-hop %s", rt.Destination, rt.NextHop))
		}
		for _, pol := range st.SecurityPolicies {
			lines = append(lines,
				fmt.Sprintf("set security policies from-zone %s to-zone %s policy %s match source-address %s", pol.FromZone, pol.ToZone, pol.Name, pol.SourceAddr),
				fmt.Sprintf("set security policies from-zone %s to-zone %s policy %s match destination-address %s", pol.FromZone, pol.ToZone, pol.Name, pol.DestAddr),
				fmt.Sprintf("set security policies from-zone %s to-zone %s policy %s match application %s", pol.FromZone, pol.ToZone, pol.Name, pol.Application),
				fmt.Sprintf("set security policies from-zone %s to-zone %s policy %s then %s", pol.FromZone, pol.ToZone, pol.Name, pol.Action),
			)
		}
		lines = append(lines, st.ExtraSetLines...)
		return strings.Join(lines, "\n")
	}

	var b strings.Builder
	fmt.Fprintf(&b, "## Last commit: %s by %s\n", s.twin.startedAt.Format("2006-01-02 15:04:05 UTC"), st.Username)
	fmt.Fprintf(&b, "version %s;\n", st.effectiveVersion())
	b.WriteString("system {\n")
	fmt.Fprintf(&b, "    host-name %s;\n", st.Hostname)
	b.WriteString("    services {\n")
	b.WriteString("        ssh {\n            protocol-version v2;\n        }\n")
	b.WriteString("        web-management {\n            https {\n                system-generated-certificate;\n            }\n        }\n")
	b.WriteString("    }\n}\n")
	b.WriteString("interfaces {\n")
	for _, iface := range st.Interfaces {
		fmt.Fprintf(&b, "    %s {\n", iface.Physical)
		if iface.Description != "" {
			fmt.Fprintf(&b, "        description \"%s\";\n", iface.Description)
		}
		if iface.IPAddress != "" {
			plen := iface.PrefixLen
			if plen == 0 {
				plen = 24
			}
			fmt.Fprintf(&b, "        unit 0 {\n            family inet {\n                address %s/%d;\n            }\n        }\n", iface.IPAddress, plen)
		}
		b.WriteString("    }\n")
	}
	b.WriteString("}\n")
	b.WriteString("snmp {\n")
	fmt.Fprintf(&b, "    community %s {\n        authorization read-only;\n    }\n", st.effectiveCommunity())
	b.WriteString("}")
	return b.String()
}

func (s *junosSession) renderSecurityZones(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	if st.effectiveFamily() != FamilySRX {
		return "error: command is not valid on this platform"
	}
	zones := map[string][]string{}
	for _, iface := range st.Interfaces {
		if iface.Zone != "" {
			zones[iface.Zone] = append(zones[iface.Zone], iface.Name)
		}
	}
	var b strings.Builder
	for _, z := range []string{"trust", "untrust", "dmz"} {
		ifaces := zones[z]
		if len(ifaces) == 0 {
			continue
		}
		fmt.Fprintf(&b, "Security zone: %s\n  Send reset for non-SYN session TCP packets: Off\n  Policy configurable: Yes\n  Interfaces bound: %d\n  Interfaces:\n", z, len(ifaces))
		for _, n := range ifaces {
			fmt.Fprintf(&b, "    %s\n", n)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func (s *junosSession) renderSecurityPolicies(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	if st.effectiveFamily() != FamilySRX {
		return "error: command is not valid on this platform"
	}
	var b strings.Builder
	for _, pol := range st.SecurityPolicies {
		fmt.Fprintf(&b, "From zone: %s, To zone: %s\n  Policy: %s, State: enabled\n    Source addresses: %s\n    Destination addresses: %s\n    Applications: %s\n    Action: %s\n",
			pol.FromZone, pol.ToZone, pol.Name, pol.SourceAddr, pol.DestAddr, pol.Application, pol.Action)
	}
	return strings.TrimRight(b.String(), "\n")
}
